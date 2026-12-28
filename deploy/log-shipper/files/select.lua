-- Decides which log lines leave the cluster: an allow list. Whatever is not named here stays on the node, because a
-- console can hold more than a security event (Vault prints its root token when it starts in dev mode).
-- Pod and container come from the file's path, which the container runtime writes, so a program can't choose them.

local AUDIT = '{"log":"audit",'
local APP = {["api"] = true, ["gateway"] = true, ["researcher"] = true}

local function json_string(value)
    value = value:gsub('[%c"\\]', function(c)
        if c == '"' or c == '\\' then return '\\' .. c end
        return string.format('\\u%04x', c:byte())
    end)
    return '"' .. value .. '"'
end

-- Tokens are renewed every few minutes by open pages: only their errors leave. Ids of sessions and tokens never do.
local ROUTINE = {["REFRESH_TOKEN"] = true, ["CODE_TO_TOKEN"] = true}
local SESSION_ID = {["sessionId"] = true, ["code_id"] = true, ["token_id"] = true, ["refresh_token_id"] = true,
                    ["authSessionParentId"] = true, ["authSessionTabId"] = true}

-- 2026-12-23 12:06:44,245 WARN  [org.keycloak.events] (executor-thread-2) type="LOGIN_ERROR", ipAddress="...", ...
local function keycloak_event(line)
    local fields = {}
    for key, value in line:match('%[org%.keycloak%.events%](.*)'):gmatch('([%w_]+)="([^"]*)"') do
        if key == "type" and ROUTINE[value] then return nil end
        if not SESSION_ID[key] then fields[#fields + 1] = json_string(key) .. ':' .. json_string(value) end
    end
    return '{' .. table.concat(fields, ',') .. '}'
end

function choose(tag, timestamp, record)
    local line = record["log"] or ""
    local namespace, pod, container = (record["path"] or ""):match("^/var/log/pods/([^_]+)_([^_]+)_[^/]+/([^/]+)/")
    local source, row = nil, line

    if namespace == "zta" and (APP[container] or (container or ""):match("^mcp%-")) then
        if line:sub(1, #AUDIT) == AUDIT then source = "audit" end
    elseif namespace == "zta" and container == "keycloak" then
        row = line:find("[org.keycloak.events]", 1, true) and keycloak_event(line)
        if row then source = "keycloak" end
    elseif namespace == "zta" and container == "opa" then
        if line:sub(1, 1) == "{" and line:find('"msg":"Decision Log"', 1, true) then source = "opa" end
    elseif namespace == "zta" and container == "vault" then
        if line:match('^{"') and line:match('"type":"re[qs]') then source = "vault" end
    elseif namespace == "falco" and container == "falco" then
        if line:sub(1, 1) == "{" then source = "falco" end
    end

    if source == nil then return -1, 0, 0 end
    return 2, 0, {Source = source, Session = os.getenv("SESSION"), Pod = pod, Container = container, Row = row}
end
