-- PSPM shared Lua: client keys, snapshot loading, lookups (plan §7.5, §11.3).
-- Snapshot lines: key <TAB> expires-epoch (0 = never) <TAB> value. Header lines start with '#'.
local _M = {}
local cert_policy = require "cert_policy"

local DICTS = { cleared = "pspm_cleared", banned = "pspm_banned", blocked = "pspm_blocked",
                trusted = "pspm_trusted", certs = "pspm_cert_policy", traps = "pspm_traps", meta = "pspm_cfg" }
local state_dir = "/var/lib/pspm/state"

local bit = require "bit"
local band, lshift, rshift = bit.band, bit.lshift, bit.rshift

-- ------------------------------------------------------------------ addresses

-- IPv6 text -> eight 16-bit numbers, or nil.
local function v6_groups(ip)
    if ip:find(".", 1, true) then        -- IPv4-mapped tail (::ffff:1.2.3.4)
        local head, a, b, c, d = ip:match("^(.*:)(%d+)%.(%d+)%.(%d+)%.(%d+)$")
        if not head then return nil end
        ip = head .. string.format("%x:%x", tonumber(a) * 256 + tonumber(b), tonumber(c) * 256 + tonumber(d))
    end
    local left, right = ip, nil
    local p = ip:find("::", 1, true)
    if p then left, right = ip:sub(1, p - 1), ip:sub(p + 2) end
    local g = {}
    for x in left:gmatch("[^:]+") do g[#g + 1] = tonumber(x, 16) end
    local r = {}
    if right then for x in right:gmatch("[^:]+") do r[#r + 1] = tonumber(x, 16) end end
    if right then
        for _ = 1, 8 - #g - #r do g[#g + 1] = 0 end
        for _, x in ipairs(r) do g[#g + 1] = x end
    end
    if #g ~= 8 then return nil end
    return g
end
_M.v6_groups = v6_groups

-- The key a client is tracked under: the IPv4 address, or the IPv6 /64 as "a:b:c:d::/64".
-- Must match IP::clientKey() in PHP.
function _M.client_key(ip)
    if not ip:find(":", 1, true) then return ip end
    local g = v6_groups(ip)
    if not g then return ip end
    return string.format("%x:%x:%x:%x::/64", g[1], g[2], g[3], g[4])
end

local function v4_num(ip)
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    return ((tonumber(a) * 256 + tonumber(b)) * 256 + tonumber(c)) * 256 + tonumber(d)
end

-- The network key of ip at prefix length len, as State::cidrKey() builds it in PHP.
local function net_key(ip, len)
    if not ip:find(":", 1, true) then
        local n = v4_num(ip)
        if not n then return nil end
        local m = len == 0 and 0 or (4294967296 - 2 ^ (32 - len))
        n = n - n % (2 ^ (32 - len))
        if len == 0 then n = 0 end
        return string.format("%d.%d.%d.%d/%d", math.floor(n / 16777216) % 256, math.floor(n / 65536) % 256,
            math.floor(n / 256) % 256, n % 256, len)
    end
    local g = v6_groups(ip)
    if not g then return nil end
    if len > 64 then len = 64 end
    local out = {}
    for i = 1, 4 do
        local bits = len - (i - 1) * 16
        if bits >= 16 then out[i] = g[i]
        elseif bits <= 0 then out[i] = 0
        else out[i] = band(g[i], band(lshift(0xffff, 16 - bits), 0xffff)) end
    end
    return string.format("%x:%x:%x:%x::/%d", out[1], out[2], out[3], out[4], len)
end
_M.net_key = net_key

-- ------------------------------------------------------------------ lookups

-- Is ip inside any network of a CIDR dict (blocked, banned)? Returns the value or nil.
local function cidr_lookup(name, ip)
    local d = ngx.shared[DICTS[name]]
    if not d then return nil end
    local fam = ip:find(":", 1, true) and "6" or "4"
    local lens = ngx.shared.pspm_meta:get(name .. ":lens" .. fam)
    if not lens or lens == "" then return nil end
    for l in lens:gmatch("%d+") do
        local k = net_key(ip, tonumber(l))
        if k then
            local v = d:get(k)
            if v then return v end
        end
    end
    return nil
end

function _M.banned(ip) return cidr_lookup("banned", ip) end
function _M.trusted(ip) return cidr_lookup("trusted", ip) end
function _M.blocked(ip)
    return ngx.shared.pspm_pending:get(_M.client_key(ip)) or cidr_lookup("blocked", ip)
end

function _M.cleared(site, key)
    if not site or site == "" then return false end
    return ngx.shared.pspm_cleared:get(site .. "|" .. key) ~= nil
end

-- The CN of a DN as nginx gives it ($ssl_client_i_dn, RFC 2253): "CN=Z\C3\BCrich CA,O=X" is
-- "Zürich CA". \XX is a byte in hex, \c an escaped character, and the value ends at an
-- unescaped comma. The CN is the attribute at the start or after a comma, not "CN=" inside
-- another value. nil without a CN.
local function issuer_cn(dn)
    local s
    if dn:sub(1, 3) == "CN=" then s = 1 else
        local p = dn:find(",CN=", 1, true)
        if not p then return nil end
        s = p + 1
    end
    local i, out = s + 3, {}
    while i <= #dn do
        local c = dn:sub(i, i)
        if c == "\\" then
            local h = dn:sub(i + 1, i + 2)
            if h:match("^%x%x$") then out[#out + 1] = string.char(tonumber(h, 16)); i = i + 3
            else out[#out + 1] = dn:sub(i + 1, i + 1); i = i + 2 end
        elseif c == "," then break
        else out[#out + 1] = c; i = i + 1 end
    end
    return table.concat(out)
end
_M.issuer_cn = issuer_cn

-- Is name one of the "|"-separated names in list?
local function listed(list, name)
    if not list or list == "" or not name then return false end
    for cn in list:gmatch("[^|]+") do if cn == name then return true end end
    return false
end

-- A valid client certificate in scope for this site (plan §13.3). nginx verified it
-- against the CA bundle; the dict holds revocations and scopes by SHA-1 fingerprint.
function _M.cert_ok(site)
    local var = ngx.var
    if var.ssl_client_verify ~= "SUCCESS" then return false end
    local fp = var.ssl_client_fingerprint
    if not fp or fp == "" then return false end
    local policy = cert_policy.current()
    if not policy then return false end
    local issuer = issuer_cn(var.ssl_client_i_dn or "")
    -- A CA an admin deleted or stopped trusting is refused by its name until the next apply
    -- drops it from the bundle, whatever PSPM knows about the certificate (docs/security-hardening.md §10.3).
    if listed(policy.refused, issuer) then return false end
    local row = policy.rows[fp]
    if not row then
        -- Not issued by PSPM. With strict mode, a certificate from a CA that PSPM issues
        -- with is refused; one from a trust-only CA counts (plan §13.3).
        if not policy.strict then return true end
        if listed(policy.managed, issuer) then return false end
        return true
    end
    if row.expires > 0 and row.expires <= ngx.time() then return false end
    local v = row.scope
    if v == "revoked" then return false end
    if v == "all" then return true end
    for s in v:gmatch("[^,]+") do if s == site then return true end end
    return false
end

-- ------------------------------------------------------------------ request shape and the lock

-- How the request was made (docs/security-hardening.md §1.2), from the Fetch Metadata headers a
-- browser sets and no page can change: "none" (no Sec-Fetch-Mode: a script, a tool, an old
-- browser, anything over plain HTTP), "browser" (a browser on its own: same-origin, same-site
-- or none), or "xs" (a browser following another site's page: cross-site). IP::shape() in PHP
-- is the same rule.
function _M.shape()
    local var = ngx.var
    local mode = var.http_sec_fetch_mode
    if not mode or mode == "" then return "none" end
    local site = var.http_sec_fetch_site or ""
    if site == "cross-site" then return "xs" end
    if site == "same-origin" or site == "same-site" or site == "none" then return "browser" end
    return "none"
end

-- Addresses the blocks, the traps and the lock never touch on this site: the LAN, cleared for
-- the site, a certificate in scope, trusted; an authorised address on the sites of its
-- authorisation ("authorised:<site>|<site>", docs/security-hardening.md §5).
function _M.exempt(site, ip, key)
    if ngx.var.pspm_lan == "1" or _M.cleared(site, key) or _M.cert_ok(site) then return true end
    local t = _M.trusted(ip)
    if not t then return false end
    if t == "trusted" or t == "authorised" then return true end
    local list = t:match("^authorised:(.+)$")
    if not list or not site or site == "" then return false end
    for s in list:gmatch("[^|]+") do if s == site then return true end end
    return false
end

-- The challenge lock (docs/security-hardening.md §1.3): a locked client key is answered with the
-- browser challenge on every site until it solves one. In the dict only: a reload keeps the
-- locks, a restart ends them. hours: the lock's length, else the setting (meta snapshot, 24).
function _M.lock(key, hours)
    local d = ngx.shared.pspm_suspect
    if not d then return false end
    local h = tonumber(hours or "") or tonumber(ngx.shared.pspm_cfg:get("lock_hours") or "") or 24
    if h < 1 then h = 1 elseif h > 168 then h = 168 end
    return (d:set(key, ngx.time(), h * 3600))
end

-- When the key was locked (epoch), or nil.
function _M.locked(key)
    local d = ngx.shared.pspm_suspect
    return d and d:get(key) or nil
end

function _M.unlock(key)
    local d = ngx.shared.pspm_suspect
    if d then d:delete(key) end
end

function _M.locks()
    local d = ngx.shared.pspm_suspect
    return d and #d:get_keys(0) or 0
end

-- Block an address in nginx at once (trap hit, unknown-host rule). The scan job records it
-- within a minute and puts it into the firewall.
function _M.block_now(ip, why)
    -- A snapshot may be older than the request. Only retire this entry after
    -- publication of a durable block, a dismissal or an explicit removal.
    local ok, err = ngx.shared.pspm_pending:safe_set(_M.client_key(ip), ngx.now(), 86400)
    if not ok then ngx.log(ngx.ERR, "pspm: pending ", why, " block: ", err) end
end

local function reconcile_pending(releases)
    local pending = ngx.shared.pspm_pending
    if not pending then return end
    for _, key in ipairs(pending:get_keys(0)) do
        local ip = key:gsub("/64$", "")
        local at = pending:get(key)
        local resolved = cidr_lookup("blocked", ip)
        if at and not resolved then
            for len, values in pairs(releases) do
                local stamp = values[net_key(ip, len)]
                if stamp and stamp >= at then resolved = true; break end
            end
        end
        if resolved and at and at == pending:get(key) then pending:delete(key) end
    end
end

-- Honeypots: exact paths and prefixes per host (or "*"), cached per worker until the
-- snapshot serial changes. Returns "state:id" or nil.
local trap_serial, trap_exact, trap_prefix = nil, {}, {}
function _M.trap(host, uri)
    local serial = ngx.shared.pspm_meta:get("traps:serial")
    if serial ~= trap_serial then
        trap_exact, trap_prefix = {}, {}
        local d = ngx.shared.pspm_traps
        for _, k in ipairs(d:get_keys(0)) do
            local kind, h, path = k:match("^(%a+)|([^|]+)|(.+)$")
            local v = d:get(k)
            if kind == "exact" then trap_exact[h .. "|" .. path] = v
            elseif kind == "prefix" then trap_prefix[#trap_prefix + 1] = { h, path, v } end
        end
        trap_serial = serial
    end
    uri = (uri or ""):lower()
    host = (host or ""):lower()
    local v = trap_exact[host .. "|" .. uri] or trap_exact["*|" .. uri]
    if v then return v end
    for _, p in ipairs(trap_prefix) do
        if (p[1] == "*" or p[1] == host) and uri:sub(1, #p[2]) == p[2] then return p[3] end
    end
    return nil
end

-- Is trap id pinned? Pinned traps keep blocking while the trap breaker pauses the rest
-- (docs/security-hardening.md §3.1); the ids come with the traps snapshot ("# pinned 1,5").
local pinned_serial, pinned = nil, {}
function _M.trap_pinned(id)
    local m = ngx.shared.pspm_meta
    local serial = m:get("traps:serial")
    if serial ~= pinned_serial then
        pinned = {}
        for x in (m:get("traps:pinned") or ""):gmatch("[^,]+") do pinned[x] = true end
        pinned_serial = serial
    end
    return pinned[tostring(id)] == true
end

-- Deny the request the way the site wants it (403 / 404 / close / redirect).
function _M.deny()
    local var = ngx.var
    local mode = var.pspm_deny
    if mode == "404" then return ngx.exit(404) end
    if mode == "close" or mode == "444" then return ngx.exit(444) end
    if mode == "redirect" and var.pspm_deny_url ~= "" then return ngx.redirect(var.pspm_deny_url, 302) end
    return ngx.exit(403)
end

-- ------------------------------------------------------------------ snapshots

local function read_snapshot(name)
    local f = io.open(state_dir .. "/" .. name .. ".tsv", "r")
    if not f then return nil end
    local entries, meta, releases = {}, {}, {}
    local deny = name == "blocked" or name == "banned"
    local prefixes = { lens4 = {}, lens6 = {} }
    for line in f:lines() do
        if line:sub(1, 1) == "#" then
            local k, v = line:match("^#%s*(%S+)%s+(.*)$")
            if k == "release" then
                local cidr, len, stamp = v:match("^([%x.:]+/(%d+)) ([%d.]+)$")
                if cidr and tonumber(len) <= 64 then
                    releases[tonumber(len)] = releases[tonumber(len)] or {}
                    releases[tonumber(len)][cidr] = tonumber(stamp)
                end
            elseif k then meta[k] = v end
        else
            local key, exp, val = line:match("^([^\t]+)\t(%d+)\t(.*)$")
            if not key then f:close(); return nil, "invalid row" end
            if deny then
                local addr, bits = key:match("^([%x.:]+)/(%d+)$")
                local len = tonumber(bits)
                local v6 = addr and addr:find(":", 1, true)
                if not addr or len > (v6 and 64 or 32) or net_key(addr, len) ~= key
                    or (name == "blocked" and val ~= "fw" and val ~= "nginx")
                    or (name == "banned" and val ~= "login") then
                    f:close(); return nil, "invalid denial"
                end
                prefixes[v6 and "lens6" or "lens4"][len] = true
            end
            entries[#entries + 1] = { key, tonumber(exp), val }
        end
    end
    f:close()
    if meta.pspm ~= "snapshot " .. name or not (meta.serial or ""):match("^%d+$")
        or ((deny or meta.entries) and tonumber(meta.entries) ~= #entries) then
        return nil, "incomplete snapshot"
    end
    -- Derive the lookup lengths from validated rows. A missing header must
    -- never make a populated deny list invisible.
    if deny then
        for field, lengths in pairs(prefixes) do
            local order = {}
            for bits in pairs(lengths) do order[#order + 1] = bits end
            table.sort(order, function(a, b) return a > b end)
            meta[field] = table.concat(order, ",")
        end
    end
    return entries, meta, releases
end

-- Rebuild one dict in place: set the new keys first, then delete the stale ones, so no
-- grant goes missing during a sync.
function _M.load(name)
    if name == "certs" then return cert_policy.load(state_dir .. "/certs.tsv") end
    local d = ngx.shared[DICTS[name]]
    if not d then return nil, "no dict" end
    local entries, meta, releases = read_snapshot(name)
    if not entries then return nil, meta or "no file" end
    local now = ngx.time()
    local keep, n, skipped, best = {}, 0, 0, {}
    for _, e in ipairs(entries) do
        local key, exp, val = e[1], e[2], e[3]
        -- a key may come twice (a block's firewall phase and its whole length, docs/security-hardening.md §11.1):
        -- the longest expiry wins, whatever the order
        local longer = best[key] == nil or (best[key] ~= 0 and (exp == 0 or exp > best[key]))
        if (exp == 0 or exp > now) and longer then
            local ok, err = d:safe_set(key, val, exp == 0 and 0 or (exp - now))
            if ok then
                if not keep[key] then n = n + 1 end   -- keys, not lines
                keep[key] = true; best[key] = exp
            else skipped = skipped + 1 end
        end
    end
    if skipped > 0 then return nil, skipped .. " entries did not fit" end
    for _, k in ipairs(d:get_keys(0)) do
        if not keep[k] then d:delete(k) end
    end
    local m = ngx.shared.pspm_meta
    m:set(name .. ":serial", meta.serial or "0")
    m:set(name .. ":count", n)
    for k, v in pairs(meta) do
        if k ~= "serial" and k ~= "generated" and k ~= "pspm" then m:set(name .. ":" .. k, v) end
    end
    if name == "blocked" then reconcile_pending(releases) end
    return n
end

local function load_snapshots()
    local out = {}
    for name in pairs(DICTS) do
        local n, err = _M.load(name)
        if name == "certs" then
            out[name] = cert_policy.status()
            out[name].error = err
        else
            local m = ngx.shared.pspm_meta
            if err then m:set(name .. ":error", err) else m:delete(name .. ":error") end
            out[name] = { count = n, error = err, serial = ngx.shared.pspm_meta:get(name .. ":serial") }
        end
    end
    return out
end

-- Two nginx workers can receive sync requests together. Only one may read the files
-- and publish their contents at a time, so an older read cannot restore a revoked grant.
function _M.load_all()
    local m = ngx.shared.pspm_meta
    local locked, err = m:safe_add("snapshot_loader", true, 60)
    if not locked and err == "exists" and ngx.get_phase() == "content" then
        local deadline = ngx.now() + 2
        repeat
            ngx.sleep(0.01)
            locked, err = m:safe_add("snapshot_loader", true, 60)
        until locked or err ~= "exists" or ngx.now() >= deadline
    end
    if not locked then return nil, "snapshot loader: " .. err end
    local ok, result = pcall(load_snapshots)
    m:delete("snapshot_loader")
    if not ok then return nil, tostring(result) end
    return result
end

-- init_by_lua: remember where the snapshots are and load them, so nginx starts with the
-- last published state even when PHP and the database are down. The browser challenge reads
-- its key here, in the master (root), so the workers inherit it.
function _M.init(dir, challenge_key)
    if dir and dir ~= "" then state_dir = dir end
    local loaded, err = _M.load_all()
    if not loaded then ngx.log(ngx.ERR, "pspm: loading snapshots failed: ", err) end
    local okp, perr = pcall(function() require("pow").init(challenge_key) end)
    if not okp then ngx.log(ngx.CRIT, "pspm: the browser challenge does not load: ", perr) end
end

function _M.status()
    local out = {}
    local m = ngx.shared.pspm_meta
    for name in pairs(DICTS) do
        out[name] = { serial = m:get(name .. ":serial"), count = m:get(name .. ":count"), error = m:get(name .. ":error") }
    end
    out.blocked.count = #ngx.shared.pspm_blocked:get_keys(0)
    out.pending = { count = #ngx.shared.pspm_pending:get_keys(0) }
    out.certs = cert_policy.status()
    out.locks = { count = _M.locks() }
    return out
end

return _M
