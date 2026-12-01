-- Publish the certificate rows and their issuer rules together. Workers cache a parsed copy
-- until one shared pointer selects a different, fully validated snapshot.
local M = {}
local cached_id, cached_policy

local function parse(data)
    if not data or not data:match("^# pspm snapshot certs\n") or data:sub(-1) ~= "\n" then
        return nil, "incomplete certificate snapshot"
    end
    local policy = { rows = {}, count = 0 }
    local headers = {}
    for line in data:gmatch("([^\n]+)\n") do
        if line:sub(1, 1) == "#" then
            local k, v = line:match("^# (%S+) (.*)$")
            if k then headers[k] = v end
        else
            local fp, exp, scope = line:match("^(%x+)\t(%d+)\t([^\t]+)$")
            if not fp or #fp ~= 40 then return nil, "invalid certificate row" end
            fp = fp:lower()
            if policy.rows[fp] then return nil, "duplicate certificate row" end
            policy.rows[fp] = { expires = tonumber(exp), scope = scope }
            policy.count = policy.count + 1
        end
    end
    if not (headers.serial or ""):match("^%d+$") or (headers.strict ~= "0" and headers.strict ~= "1")
        or headers.managed == nil or headers.refused_issuers == nil
        or not (headers.entries or ""):match("^%d+$") or tonumber(headers.entries) ~= policy.count then
        return nil, "incomplete certificate policy"
    end
    policy.serial, policy.strict = headers.serial, headers.strict == "1"
    policy.managed, policy.refused = headers.managed, headers.refused_issuers
    return policy
end

local function publish(d, file)
    local f, err = io.open(file, "rb")
    if not f then return nil, err end
    local data, read_err = f:read("*a")
    f:close()
    if not data then return nil, read_err end
    local id = ngx.md5(data)
    local previous = d:get("active")
    if id == previous then return M.current().count end
    local policy, problem = parse(data)
    if not policy then return nil, problem end
    -- safe_set never evicts the active policy to make room for a replacement.
    local ok
    ok, err = d:safe_set(id, data)
    if not ok then return nil, err end
    ok, err = d:safe_set("active", id)
    if not ok then d:delete(id); return nil, err end
    if previous then d:delete(previous) end
    cached_id, cached_policy = id, policy
    return policy.count
end

function M.load(file)
    local d = ngx.shared.pspm_cert_policy
    local ok, count, problem = pcall(publish, d, file)
    if not ok then problem, count = count, nil end
    if problem then
        d:safe_set("error", tostring(problem))
        ngx.log(ngx.ERR, "pspm: loading certificate policy: ", problem)
    else d:delete("error") end
    return count, problem
end

function M.current()
    local d = ngx.shared.pspm_cert_policy
    local id = d:get("active")
    if not id then return nil end
    if cached_id ~= id then
        local policy = parse(d:get(id))
        if not policy then return nil end
        cached_id, cached_policy = id, policy
    end
    return cached_policy
end

function M.status()
    local d = ngx.shared.pspm_cert_policy
    local policy = M.current()
    return { count = policy and policy.count, serial = policy and policy.serial, error = d:get("error"), ready = policy ~= nil }
end

return M
