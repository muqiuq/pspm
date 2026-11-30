-- Access phase (plan §7.5, §12.3): a banned address is refused; then the conditions of
-- the route (or else the site) in $pspm_allow are checked, and the sign-in at the site's
-- provider: "alternative" (OR) or "required" (AND). Shared-dict lookups and, for sign-in,
-- one local subrequest to oauth2-proxy. A policy with "challenge" answers a browser that
-- has no pass yet with the browser challenge instead of the denial (docs/browser-challenge.md).
local pspm = require "pspm"
-- a challenge that does not load never lets anyone in by "challenge", and never stops the other conditions
local pow_ok, pow = pcall(require, "pow")
if not pow_ok then
    pow = { passed = function() return false end, pass_since = function() return false end,
            page = function() return ngx.exit(503) end }
end
local var = ngx.var

-- Subrequests (the sign-in check's own) and the error pages were decided as the original
-- request; running again would overwrite the outcome the security log records. Any other
-- internal redirect, such as a backend's X-Accel-Redirect, lands in another location, and
-- that location's policy applies (docs/security-hardening.md §2).
if ngx.is_subrequest then return end
if ngx.req.is_internal() and (var.uri or ""):sub(1, 13) == "/.pspm/error/" then return end

-- The decision for the security log. A shadow or paused trap hit that block.lua let through
-- keeps its outcome, and the decision follows after a comma ("trap-shadow:7,public"), so
-- the scan job sees both (docs/security-hardening.md §4.2).
local function decide(v)
    local cur = var.pspm_outcome
    if cur and cur:find("^trap%-") then var.pspm_outcome = cur .. "," .. v else var.pspm_outcome = v end
end

local ip = var.remote_addr
if var.pspm_private ~= "1" and pspm.banned(ip) then
    decide("banned")
    return ngx.exit(403)
end

-- Session cookies of the sign-in never reach a backend: they are valid for the whole cookie
-- domain, so a backend that saw one could replay it against other sites (plan §12.4).
local function strip_signin_cookies()
    local ck = var.http_cookie
    if not ck or not ck:find("_pspm_", 1, true) then return end
    local keep = {}
    for part in ck:gmatch("[^;]+") do
        local p = part:gsub("^%s+", "")
        if p:sub(1, 6) ~= "_pspm_" then keep[#keep + 1] = p end
    end
    if #keep > 0 then ngx.req.set_header("Cookie", table.concat(keep, "; ")) else ngx.req.clear_header("Cookie") end
end

local function wants_html()
    local m = ngx.req.get_method()
    if m ~= "GET" and m ~= "HEAD" then return false end
    local accept = var.http_accept or ""
    return accept == "" or accept:find("text/html", 1, true) ~= nil
end

-- The sign-in check: 202 lets in (identity in variables for the headers), 401 sends a
-- browser to the sign-in host, 403 refuses, anything else fails closed with 503.
local function signin()
    local res = ngx.location.capture("/.pspm/signin/auth", { method = ngx.HTTP_GET, args = var.pspm_signin_args or "" })
    local st = res.status
    if st == 202 or st == 200 then
        local h = res.header
        var.pspm_user = h["X-Auth-Request-User"] or ""
        var.pspm_email = h["X-Auth-Request-Email"] or ""
        var.pspm_groups = h["X-Auth-Request-Groups"] or ""
        var.pspm_puser = h["X-Auth-Request-Preferred-Username"] or ""
        var.pspm_token = h["X-Auth-Request-Access-Token"] or ""
        decide("signin")
        strip_signin_cookies()
        return
    end
    if st == 401 then
        decide("signin-needed")
        if wants_html() or var.pspm_signin_nb401 == "0" then
            local back = "https://" .. var.host .. var.request_uri
            return ngx.redirect("https://" .. var.pspm_signin_host .. "/oauth2/start?rd=" .. ngx.escape_uri(back), 302)
        end
        return ngx.exit(401)
    end
    if st == 403 then
        decide("signin-denied")
        return ngx.exit(403)
    end
    ngx.log(ngx.ERR, "pspm: sign-in check answered ", st, " (oauth2-proxy down?)")
    decide("signin-unavailable")
    return ngx.exit(503)
end

local allow = var.pspm_allow or ""
local key = pspm.client_key(ip)

-- The challenge lock (docs/security-hardening.md §1.3): a locked address is answered with the
-- browser challenge on every site until it solves one; a pass issued after the lock lifts it.
-- Never on the admin UI, the challenge's own files, the ACME path, or addresses the site exempts.
local uri = var.uri or ""
if var.pspm_listener ~= "admin" and uri:sub(1, 17) ~= "/.pspm/challenge/" and uri:sub(1, 28) ~= "/.well-known/acme-challenge/" then
    local since = pspm.locked(key)
    if since and not pspm.exempt(var.pspm_site, ip, key) then
        if pow.pass_since(var.pspm_site, key, since) then
            pspm.unlock(key)
        else
            decide("locked")
            if wants_html() then return pow.page(var.pspm_site, key) end
            return ngx.exit(403)
        end
    end
end

local met = nil
local challenge = false   -- complete when nothing is met: the loop then saw every condition
for cond in allow:gmatch("[^,]+") do
    if cond == "public" then met = "public"
    elseif cond == "lan" and var.pspm_lan == "1" then met = "lan"
    elseif cond == "cleared" and pspm.cleared(var.pspm_site, key) then met = "cleared"
    elseif cond == "cert" and pspm.cert_ok(var.pspm_site) then met = "cert"
    elseif cond == "challenge" then
        challenge = true
        if pow.passed(var.pspm_site, key) then met = "challenge" end
    end
    if met then break end
end

-- Nothing let the request in: the browser challenge for a browser navigation when the policy
-- has it (everything else without a pass gets 403), otherwise the site's denial.
local function refuse()
    if challenge then
        decide("challenge-needed")
        if wants_html() then return pow.page(var.pspm_site, key) end
        return ngx.exit(403)
    end
    decide("denied")
    return pspm.deny()
end

local mode = var.pspm_signin or "none"
if mode == "required" then
    if not met then return refuse() end
    return signin()
end
if met then
    decide(met)
    strip_signin_cookies()
    return
end
if mode == "alternative" then return signin() end
return refuse()
