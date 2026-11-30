-- Lua pieces that run without nginx, from the repository root: luajit tests/lua-check.lua
-- (tests/nginx-check.sh runs it in the test image). The issuer CN of an RFC 2253 DN as nginx
-- gives it (docs/security-hardening.md §10.3), client keys and network keys.
package.path = "lua/?.lua;" .. package.path
ngx = { shared = {}, var = {}, log = function() end, ERR = 4, CRIT = 2 }   -- enough to load the module
local pspm = require "pspm"
local n, fails = 0, 0
local function eq(got, want, what)
    n = n + 1
    if got ~= want then fails = fails + 1; print("FAIL " .. what .. ": got " .. tostring(got) .. ", want " .. tostring(want)) end
end

eq(pspm.issuer_cn("CN=Example Clients,O=PSPM"), "Example Clients", "issuer: a plain CN")
eq(pspm.issuer_cn("O=PSPM,CN=Example Clients"), "Example Clients", "issuer: the CN after another attribute")
eq(pspm.issuer_cn("CN=Z\\C3\\BCrich CA,O=X"), "Zürich CA", "issuer: non-ASCII bytes come as \\XX")
eq(pspm.issuer_cn("CN=Example\\, Inc. CA,O=X"), "Example, Inc. CA", "issuer: an escaped comma")
eq(pspm.issuer_cn("CN=a\\+b\\\"c\\\\d"), 'a+b"c\\d', "issuer: escaped +, quote and backslash")
eq(pspm.issuer_cn("O=No common name"), nil, "issuer: no CN")
eq(pspm.issuer_cn("OU=XCN=notcn,CN=real"), "real", "issuer: CN= inside another value is not the CN")
eq(pspm.issuer_cn(""), nil, "issuer: an empty DN")
eq(pspm.client_key("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64", "client key: IPv6 /64")
eq(pspm.client_key("203.0.113.9"), "203.0.113.9", "client key: an IPv4 address")
eq(pspm.net_key("203.0.113.9", 24), "203.0.113.0/24", "net key: IPv4 /24")
eq(pspm.net_key("2001:db8:1:2:3:4:5:6", 48), "2001:db8:1:0::/48", "net key: IPv6 /48")

-- load(): a block's firewall phase and its whole length come as two lines for one key
-- (docs/security-hardening.md §11.1); the longest expiry wins whatever the order, counted once
local function fake_dict()
    local store = {}
    return {
        set = function(_, k, v, ttl) store[k] = { v = v, ttl = ttl }; return true end,
        get = function(_, k) return store[k] and store[k].v end,
        delete = function(_, k) store[k] = nil end,
        get_keys = function() local ks = {}; for k in pairs(store) do ks[#ks + 1] = k end; return ks end,
        ttl = function(_, k) return store[k] and store[k].ttl end,
    }
end
ngx.time = os.time
local dir = os.tmpname(); os.remove(dir); os.execute("mkdir -p " .. dir)
local now = os.time()
local f = assert(io.open(dir .. "/blocked.tsv", "w"))
f:write("# pspm snapshot blocked\n# serial 7\n# lens4 32\n",
    "198.51.100.1/32\t" .. (now + 3600) .. "\tfw\n", "198.51.100.1/32\t" .. (now + 86400) .. "\tnginx\n",     -- fw first
    "198.51.100.2/32\t" .. (now + 86400) .. "\tnginx\n", "198.51.100.2/32\t" .. (now + 3600) .. "\tfw\n",     -- nginx first
    "198.51.100.3/32\t" .. (now - 10) .. "\tfw\n", "198.51.100.3/32\t" .. (now + 86400) .. "\tnginx\n",       -- the firewall phase is over
    "198.51.100.4/32\t0\tfw\n", "198.51.100.4/32\t" .. (now + 86400) .. "\tnginx\n",                             -- no expiry beats every expiry
    "198.51.100.5/32\t" .. (now + 60) .. "\tfw\n")
f:close()
ngx.shared.pspm_blocked, ngx.shared.pspm_meta = fake_dict(), fake_dict()
pspm.init(dir, nil)
local count, err = pspm.load("blocked")
local d = ngx.shared.pspm_blocked
eq(count, 5, "load: keys are counted, not lines" .. (err and (" (" .. err .. ")") or ""))
eq(d:ttl("198.51.100.1/32") >= 86000, true, "load: fw then nginx: the longer expiry stays")
eq(d:ttl("198.51.100.2/32") >= 86000, true, "load: nginx then fw: the longer expiry stays")
eq(d:ttl("198.51.100.3/32") >= 86000, true, "load: an ended firewall phase: the nginx line alone")
eq(d:ttl("198.51.100.4/32"), 0, "load: a line without expiry wins")
eq(d:ttl("198.51.100.5/32") <= 60, true, "load: a single line as before")
eq(ngx.shared.pspm_meta:get("blocked:count"), 5, "load: the meta count is the key count")
os.execute("rm -rf " .. dir)

print(n .. " lua checks, " .. fails .. " failed")
os.exit(fails == 0 and 0 or 1)
