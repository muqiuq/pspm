-- The browser challenge (docs/browser-challenge.md): PBC's proof of work, issued and checked
-- in nginx. No PHP, no database, no snapshot on the request path.
--
--   challenge: for each index i in 0 … count-1 a decimal nonce such that the lowercase hex
--              SHA-256 of salt .. ":" .. i .. ":" .. nonce starts with `difficulty` zeros.
--              sig = HMAC-SHA256(key, "pspm-challenge-v1|site|client key|salt|difficulty|count|expires|url")
--   pass:      cookie _pspm_pass = "v1.<expires>.<hex HMAC-SHA256(key, "pspm-pass-v1|site|client key|expires")>"
--
-- SHA-256, HMAC and random bytes come from the OpenSSL nginx is linked with (LuaJIT FFI):
-- Debian 13 has no lua-resty-string. The key is read in init_by_lua (the master, as root) and
-- kept in this module's state, which every worker inherits; it is never in a shared dict.
local ffi = require "ffi"
local C = ffi.C

local _M = {}

ffi.cdef [[
typedef struct evp_md_st EVP_MD;
const EVP_MD *EVP_sha256(void);
int EVP_Digest(const void *data, size_t count, unsigned char *md, unsigned int *size, const EVP_MD *type, void *impl);
unsigned char *HMAC(const EVP_MD *evp_md, const void *key, int key_len, const unsigned char *d, size_t n, unsigned char *md, unsigned int *md_len);
int RAND_bytes(unsigned char *buf, int num);
int CRYPTO_memcmp(const void *a, const void *b, size_t len);
]]

local md = ffi.new("unsigned char[32]")
local mdlen = ffi.new("unsigned int[1]")
local rnd = ffi.new("unsigned char[32]")
local HEX = {}
for i = 0, 255 do HEX[i] = string.format("%02x", i) end

local key = nil        -- the HMAC key (bytes)
local ready = false    -- crypto works and a key is set
local template = nil   -- page.html, read once per worker

-- Bounds and defaults of the settings (Validate::CHALLENGE in PHP); a damaged snapshot can
-- never make the challenge free.
local BOUNDS = {
    challenge_difficulty = { 1, 6, 4 },
    challenge_count_min = { 1, 10, 1 },
    challenge_count_max = { 1, 10, 5 },
    challenge_ttl = { 60, 1800, 300 },
    challenge_pass = { 3600, 2592000, 86400 },
}
_M.TTL_MAX = BOUNDS.challenge_ttl[2]

local CSP = "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src 'self'; "
    .. "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

-- ------------------------------------------------------------------ crypto

local function hex(p, n)
    local t = {}
    for i = 0, n - 1 do t[i + 1] = HEX[p[i]] end
    return table.concat(t)
end

-- The SHA-256 of s into md; true when it worked.
local function digest(s)
    return C.EVP_Digest(s, #s, md, mdlen, C.EVP_sha256(), nil) == 1
end

local function sha256_hex(s)
    if not digest(s) then return nil end
    return hex(md, 32)
end
_M.sha256_hex = sha256_hex

local function hmac_hex(k, s)
    if C.HMAC(C.EVP_sha256(), k, #k, s, #s, md, mdlen) == nil then return nil end
    return hex(md, 32)
end
_M.hmac_hex = hmac_hex

local function random_bytes(n)
    if C.RAND_bytes(rnd, n) ~= 1 then return nil end
    return ffi.string(rnd, n)
end

local function random_hex(n)
    if C.RAND_bytes(rnd, n) ~= 1 then return nil end
    return hex(rnd, n)
end

-- Constant-time comparison of two strings of the same length.
local function same(a, b)
    return type(a) == "string" and type(b) == "string" and #a == #b and C.CRYPTO_memcmp(a, b, #a) == 0
end

-- Does the hash in md start with d hex zeros?
local function zeros(d)
    local full = math.floor(d / 2)
    for i = 0, full - 1 do
        if md[i] ~= 0 then return false end
    end
    if d % 2 == 1 and md[full] >= 16 then return false end
    return true
end

-- Is the nonce a solution for this salt, index and difficulty?
function _M.solves(salt, index, nonce, d)
    return digest(salt .. ":" .. index .. ":" .. nonce) and zeros(d)
end

-- ------------------------------------------------------------------ key and settings

-- init_by_lua: the key from its file (written by install.sh, root only). Without it, a random
-- key in memory: challenges work, passes end at the next restart.
function _M.init(path)
    local ok, err = pcall(function()
        assert(sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 self-test failed")
        local k
        local f = path and path ~= "" and io.open(path, "r")
        if f then
            local raw = (f:read("*a") or ""):gsub("%s+", "")
            f:close()
            local dec = ngx.decode_base64(raw)
            if dec and #dec >= 32 then k = dec end
        end
        if not k then
            k = assert(random_bytes(32), "no random bytes")
            ngx.log(ngx.ERR, "pspm: no browser challenge key in ", tostring(path),
                "; using a temporary one (passes end at the next restart). Run install.sh to create it.")
        end
        key = k
    end)
    ready = ok
    if not ok then ngx.log(ngx.CRIT, "pspm: the browser challenge does not work: ", err) end
end

function _M.ready() return ready end

local function setting(name)
    local b = BOUNDS[name]
    local v = tonumber(ngx.shared.pspm_cfg:get(name) or "")
    if not v then return b[3] end
    v = math.floor(v)
    if v < b[1] then return b[1] end
    if v > b[2] then return b[2] end
    return v
end

function _M.settings()
    local lo, hi = setting("challenge_count_min"), setting("challenge_count_max")
    if hi < lo then hi = lo end
    return { difficulty = setting("challenge_difficulty"), count_min = lo, count_max = hi,
             ttl = setting("challenge_ttl"), pass = setting("challenge_pass") }
end

-- ------------------------------------------------------------------ the pass

local function pass_mac(site, ckey, expires)
    return hmac_hex(key, "pspm-pass-v1|" .. site .. "|" .. ckey .. "|" .. expires)
end

-- Does the request carry a valid pass for this site and client key? Every _pspm_pass cookie
-- counts (another host of the cookie domain could set one of its own).
local function pass_exp(site, ckey)
    if not ready or not site or site == "" then return nil end
    local ck = ngx.var.http_cookie
    if not ck or not ck:find("_pspm_pass=", 1, true) then return nil end
    local now, life = ngx.time(), _M.settings().pass
    local n = 0
    for part in ck:gmatch("[^;]+") do
        local v = part:match("^%s*_pspm_pass=(%S+)%s*$")   -- the whole name: not x_pspm_pass
        if v then
            n = n + 1
            if n > 4 then break end
            local exp, mac = v:match("^v1%.(%d+)%.(%x+)$")
            local e = tonumber(exp)
            -- never longer than the current lifetime: shortening the setting shortens every pass
            if e and #mac == 64 and e > now and e <= now + life and same(pass_mac(site, ckey, exp), mac:lower()) then
                return e
            end
        end
    end
    return nil
end

function _M.passed(site, ckey)
    return pass_exp(site, ckey) ~= nil
end

-- Was a valid pass issued at or after t (epoch)? A pass is issued for the lifetime, so its issue
-- time is its expiry less the lifetime. The challenge lock accepts only such a pass (gate.lua).
function _M.pass_since(site, ckey, t)
    local e = pass_exp(site, ckey)
    return e ~= nil and (e - _M.settings().pass) >= t
end

-- ------------------------------------------------------------------ the challenge

-- The return path: a path on this host, or "/".
local function return_path(u)
    if type(u) ~= "string" or #u > 2048 or u:sub(1, 1) ~= "/" or u:sub(1, 2) == "//"
        or u:find("\\", 1, true) or u:find("[%c ]") then
        return "/"
    end
    return u
end
_M.return_path = return_path

local function challenge_mac(site, ckey, salt, d, count, expires, url)
    return hmac_hex(key, table.concat({ "pspm-challenge-v1", site, ckey, salt, d, count, expires, url }, "|"))
end

local function esc(s)
    return (tostring(s):gsub("[&<>\"']", { ["&"] = "&amp;", ["<"] = "&lt;", [">"] = "&gt;", ['"'] = "&quot;", ["'"] = "&#39;" }))
end

local function page_headers(status)
    ngx.status = status
    local h = ngx.header
    h["Content-Type"] = "text/html; charset=utf-8"
    h["Cache-Control"] = "no-store"
    h["Content-Security-Policy"] = CSP
    h["X-Frame-Options"] = "DENY"
    h["X-Content-Type-Options"] = "nosniff"
    h["Referrer-Policy"] = "no-referrer"
    h["X-Robots-Tag"] = "noindex"
end

local FALLBACK = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Unavailable</title></head>'
    .. "<body><h1>Temporarily unavailable</h1><p>The browser check is not available. Please try again later.</p></body></html>"

local function load_template()
    if template then return template end
    local prefix = ngx.config.prefix()
    if prefix:sub(-1) ~= "/" then prefix = prefix .. "/" end
    -- outside static/challenge/, which nginx serves as it is
    local f = io.open(prefix .. "static/challenge-page.html", "r")
    if not f then return nil end
    template = f:read("*a")
    f:close()
    return template
end

-- Answer a browser navigation with a new challenge (403; gate.lua sets the outcome).
function _M.page(site, ckey)
    local tpl = ready and load_template()
    local s = ready and random_hex(16)
    if not tpl or not s then
        ngx.log(ngx.ERR, "pspm: cannot serve the browser challenge (page template or crypto missing)")
        page_headers(503)
        ngx.print(FALLBACK)
        return ngx.exit(ngx.HTTP_OK)
    end
    local cfg = _M.settings()
    local d = cfg.difficulty
    local count = cfg.count_min + string.byte(random_bytes(1) or "\0") % (cfg.count_max - cfg.count_min + 1)
    local expires = ngx.time() + cfg.ttl
    local url = return_path(ngx.var.request_uri)
    local sig = challenge_mac(site, ckey, s, d, count, expires, url)
    local html = tpl:gsub("{{(%w+)}}", { url = esc(url), salt = s, difficulty = tostring(d), count = tostring(count),
                                          expires = tostring(expires), sig = sig })
    page_headers(403)
    ngx.print(html)
    return ngx.exit(ngx.HTTP_OK)
end

-- ------------------------------------------------------------------ verification

local function failed(url)
    ngx.var.pspm_outcome = "challenge-invalid"
    page_headers(403)
    ngx.print('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        .. '<meta name="robots" content="noindex"><title>Browser check</title><link rel="stylesheet" href="/.pspm/challenge/challenge.css"></head>'
        .. '<body><main><h1>The browser check did not succeed</h1><p>It may have expired, or your address changed meanwhile.</p>'
        .. '<p><a class="pspm-button" href="' .. esc(url) .. '">Try again</a></p></main><small>PSPM</small></body></html>')
    return ngx.exit(ngx.HTTP_OK)
end

local function one(v)
    if type(v) == "table" then return nil end
    return v
end

-- POST /.pspm/challenge/verify (lua/challenge.lua): shape, MAC, expiry, nonces, single use;
-- then the pass and a 303 back to the page.
function _M.verify()
    local var = ngx.var
    if ngx.req.get_method() ~= "POST" then
        ngx.header["Allow"] = "POST"
        return ngx.exit(405)
    end
    if not ready then
        ngx.log(ngx.ERR, "pspm: a browser challenge solution arrived, but the challenge does not work")
        return ngx.exit(503)
    end
    ngx.req.read_body()
    local args = ngx.req.get_post_args(40)
    if type(args) ~= "table" then return failed("/") end
    local url = one(args.url)
    local back = return_path(url)
    -- 1. shape
    local salt, sig = one(args.salt), one(args.sig)
    local d, count, expires = one(args.difficulty), one(args.count), one(args.expires)
    local nonces = args["nonces[]"]
    if type(nonces) == "string" then nonces = { nonces } end
    if url ~= back or type(salt) ~= "string" or not salt:match("^[0-9a-f]+$") or #salt ~= 32
        or type(sig) ~= "string" or not sig:match("^[0-9a-f]+$") or #sig ~= 64
        or type(d) ~= "string" or not d:match("^[1-6]$")
        or type(count) ~= "string" or not count:match("^%d%d?$")
        or type(expires) ~= "string" or not expires:match("^%d+$") or #expires > 12
        or type(nonces) ~= "table" then
        return failed(back)
    end
    local dn, cn, en = tonumber(d), tonumber(count), tonumber(expires)
    if cn < 1 or cn > 10 or #nonces ~= cn then return failed(back) end
    for i = 1, cn do
        if type(nonces[i]) ~= "string" or not nonces[i]:match("^%d+$") or #nonces[i] > 16 then return failed(back) end
    end
    -- 2. the MAC: issued by this box, for this site and this client key
    local site, ckey = var.pspm_site or "", require("pspm").client_key(var.remote_addr)
    if site == "" or not same(challenge_mac(site, ckey, salt, dn, cn, en, url), sig) then return failed(back) end
    -- 3. expiry: a tab left open is not an attack, it gets a new challenge
    local now = ngx.time()
    if en > now + _M.TTL_MAX then return failed(back) end
    if en < now then
        var.pspm_outcome = "challenge-expired"
        return ngx.redirect(back, 303)
    end
    -- 4. the work
    for i = 1, cn do
        if not _M.solves(salt, i - 1, nonces[i], dn) then return failed(back) end
    end
    -- 5. single use
    local added, err = ngx.shared.pspm_pow_used:add(salt, 1, en - now + 1)
    if not added then
        if err ~= "exists" then ngx.log(ngx.ERR, "pspm: recording a used challenge failed: ", err) end
        return failed(back)
    end
    -- 6. the pass
    local exp = tostring(now + _M.settings().pass)
    local mac = pass_mac(site, ckey, exp)
    if not mac then return ngx.exit(503) end
    ngx.header["Set-Cookie"] = "_pspm_pass=v1." .. exp .. "." .. mac .. "; Path=/; Max-Age=" .. (tonumber(exp) - now)
        .. "; HttpOnly; SameSite=Lax" .. (var.https == "on" and "; Secure" or "")
    ngx.header["Cache-Control"] = "no-store"
    require("pspm").unlock(ckey)   -- a solved challenge ends the challenge lock (docs/security-hardening.md §1.3)
    var.pspm_outcome = "challenge-passed"
    return ngx.redirect(back, 303)
end

return _M
