-- Rewrite phase, every public site server (plan §7.5, §15.5): blocked addresses are
-- refused unless they are on the LAN, cleared for this site, or present a valid
-- certificate in scope; an untrusted address that hits an active honeypot is blocked on
-- the spot. Private addresses always pass.
local pspm = require "pspm"
local var = ngx.var

if var.pspm_private == "1" or ngx.req.is_internal() then return end
local ip = var.remote_addr
local key = pspm.client_key(ip)
local exempt = nil
local function is_exempt()
    if exempt == nil then exempt = pspm.exempt(var.pspm_site, ip, key) end
    return exempt
end

if pspm.blocked(ip) and not is_exempt() then
    var.pspm_outcome = "blocked"
    return ngx.exit(444)
end

-- The port-80 server of a TLS site only redirects: no traps there. Browsers send no Sec-Fetch
-- headers over plain HTTP, so a victim could not be told from a scanner; a scanner that follows
-- the redirect meets the trap on HTTPS (docs/security-hardening.md §1.4).
if var.pspm_notraps == "1" then return end

if ngx.shared.pspm_cfg:get("traps_enabled") ~= "0" then
    local hit = pspm.trap(var.host, var.uri)
    if hit and not is_exempt() then
        local state, id = hit:match("^(%a+):(%d+)$")
        local pause = tonumber(ngx.shared.pspm_cfg:get("traps_pause_until") or "0") or 0
        if state == "active" and pause > ngx.time() and not pspm.trap_pinned(id) then
            -- the trap breaker (docs/security-hardening.md §3.1): matched and scored, not blocked
            var.pspm_outcome = "trap-paused:" .. id
        elseif state == "active" then
            if pspm.shape() == "xs" then
                -- A browser following another site's page: any page can make a visitor's browser
                -- request this, so it is never a block, only the challenge lock (docs/security-hardening.md §1.4).
                pspm.lock(key)
                var.pspm_outcome = "trap-lock:" .. id
            else
                pspm.block_now(ip, "trap")
                var.pspm_outcome = "trap:" .. id
            end
            return ngx.exit(444)
        else
            var.pspm_outcome = "trap-shadow:" .. (id or "?")
        end
    end
end
