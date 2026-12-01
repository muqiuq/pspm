-- GET /pspm-sync on 127.0.0.1:9080: reload the dicts from the snapshot files in place.
-- ?status=1 only reports what is loaded (serials and counts).
local pspm = require "pspm"

if ngx.var.remote_addr ~= "127.0.0.1" then return ngx.exit(403) end

-- Small JSON encoder for this flat structure (no lua-cjson dependency).
local function enc(v)
    local t = type(v)
    if t == "table" then
        local parts = {}
        for k, x in pairs(v) do parts[#parts + 1] = string.format("%q:%s", tostring(k), enc(x)) end
        table.sort(parts)
        return "{" .. table.concat(parts, ",") .. "}"
    elseif t == "number" then return tostring(v)
    elseif t == "nil" then return "null"
    elseif t == "boolean" then return v and "true" or "false"
    end
    return string.format("%q", tostring(v)):gsub("\\\n", "\\n")
end

local args = ngx.req.get_uri_args()
local out
if args.lock or args.unlock then
    -- the challenge lock from PHP: a watch verdict locks, an admin unlocks (docs/security-hardening.md §1.3)
    local key = args.lock or args.unlock
    if type(key) ~= "string" or not (key:match("^%d+%.%d+%.%d+%.%d+$") or key:match("^[%x:]+::/64$")) then
        ngx.status = 400
        ngx.header["Content-Type"] = "application/json"
        ngx.say('{"error":"not a client key"}')
        return
    end
    if args.lock then pspm.lock(key, type(args.hours) == "string" and args.hours or nil) else pspm.unlock(key) end
    out = { key = key, locked = args.lock and true or false, locks = pspm.locks() }
elseif args.status then out = { loaded = pspm.status() }
else
    local synced, err = pspm.load_all()
    out = { synced = synced, error = err }
end
ngx.header["Content-Type"] = "application/json"
ngx.say(enc(out))
