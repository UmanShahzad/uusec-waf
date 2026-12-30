---
--- VPNDetection (https://vpndetection.io/)
--- Blocks visitors on a VPN or Tor, on the paths you choose, such as a login or a registration page.
--- It does nothing until you set a key. A free one is enough for VPN, Tor and privacy relays.
--- Terms: https://vpndetection.io/terms, privacy: https://vpndetection.io/privacy
---
--[[
/uuwaf/conf/uuwaf.conf
resolver 1.1.1.1 valid=30s ipv6=off;
lua_ssl_trusted_certificate /etc/ssl/certs/ca-bundle.crt;
--]]
local ngx = ngx
local ngx_exit = ngx.exit
local ngx_log = ngx.log
local ngx_err = ngx.ERR
local ngx_kv = ngx.shared
local http = require("resty.http")
local ipmatcher = require("resty.ipmatcher")
local util = require("waf.util")

-- Your API key, from https://console.vpndetection.io
local api_key = ""
-- Checked when the path starts with one of these. {"/"} checks every request
local paths = { "/login", "/register", "/signup" }
-- What to block. A field the answer doesn't have was not checked, and never blocks
local blocked = {
    is_vpn = "VPN",
    is_tor = "Tor",
    -- is_relay = "privacy relay",
}
-- How long an address keeps its answer, in seconds
local cache_time = 86400
-- How long a visitor waits for the lookup at most, in milliseconds. When it fails the visitor passes
local timeout = 1000
-- Seconds before an address is asked about again after a failed lookup
local retry_after = 60

local _M = {
    version = 0.1,
    name = "vpndetection"
}

local private = ipmatcher.new({
    "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "::1", "fc00::/7", "fe80::/10"
})

local function on_checked_path(uri)
    uri = uri:lower()
    for _, path in ipairs(paths) do
        if uri:sub(1, #path) == path then
            return true
        end
    end
    return false
end

-- Returns what the address is ("VPN", "Tor", or "" for neither), or nil when the lookup failed
local function lookup(ip)
    local client = http.new()
    client:set_timeout(timeout)
    local res, err = client:request_uri("https://api.vpndetection.io/" .. ip, {
        headers = { ["Authorization"] = "Bearer " .. api_key, ["User-Agent"] = "uusec-waf" }
    })
    if not res or res.status ~= 200 then
        ngx_log(ngx_err, "vpndetection lookup failed: ", err or res.status)
        return nil
    end
    local answer = util.jsonDecode(res.body)
    if type(answer) ~= "table" then
        ngx_log(ngx_err, "vpndetection answer is not JSON")
        return nil
    end
    for field, label in pairs(blocked) do
        if answer[field] == true then
            return label
        end
    end
    return ""
end

function _M.req_post_filter(waf)
    if api_key == "" or not on_checked_path(waf.uri) or private:match(waf.ip) then
        return false
    end

    local cache = ngx_kv.ipCache
    local cache_key = "vpndetection-" .. waf.ip
    local label = cache:get(cache_key)
    if not label then
        label = lookup(waf.ip)
        cache:set(cache_key, label or "", label and cache_time or retry_after)
    end

    if label and label ~= "" then
        waf.msg = "vpndetection: " .. label
        waf.rule_id = 10002
        waf.deny = true
        ngx_exit(403)
        return true, true
    end

    return false
end

return _M
