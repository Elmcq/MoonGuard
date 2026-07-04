--[[
================================================================================
  MoonGuard.lua  —  MoonLoader Anti-Keylogger / Anti-Malware Static Scanner
  Version 1.1
================================================================================
  PURPOSE (DEFENSIVE ONLY):
    Performs *static analysis* on the .lua files in your MoonLoader folder and
    warns about patterns commonly abused by keyloggers, exfiltration scripts,
    and obfuscated malware.

    It NEVER modifies/deletes/quarantines files, never sends anything over the
    network, never hooks keystrokes, and never executes the code it scans.
    It ONLY reads files as text, matches heuristics, prints chat warnings, and
    writes a log.

  USAGE:
      /scan   -> manually rescan every .lua file (an auto-scan runs on load too)

  OUTPUT:
      - Color-coded warnings in SA:MP chat
      - Full report at:  moonloader/anti_malware_scan.log
      - Integrity database at: moonloader/integrity_db.json

  v1.1 ADDS:
      - Exact line-number detection + context for every rule (no placeholders)
      - SHA-256 integrity database (new/changed/removed file detection)
      - Improved chat + log formatting

  DESIGN GOAL: low false positives. Findings are weighted and a file is only
  flagged once its cumulative score crosses a threshold.
================================================================================
]]

script_name("MoonGuard")
script_author("Defensive Security")
script_version("1.1.0")

local ok_ml, moonloader = pcall(require, 'moonloader')

--------------------------------------------------------------------------------
-- CONFIGURATION
--------------------------------------------------------------------------------
local CONFIG = {
    scan_dir       = getWorkingDirectory(),                                   -- moonloader folder
    log_file       = getWorkingDirectory() .. "\\anti_malware_scan.log",
    warn_threshold = 5,    -- min score to raise a chat WARNING (amber)
    high_threshold = 12,   -- score above which a file is HIGH RISK (red)
    self_name      = "moonguard.lua",         -- skip this scanner itself
    max_file_size  = 4 * 1024 * 1024,         -- ignore huge files (perf)
}

--------------------------------------------------------------------------------
-- SA:MP CHAT OUTPUT HELPERS
--------------------------------------------------------------------------------
local COLOR = {
    info = "{9E9E9E}", warn = "{FFB300}", high = "{FF3B30}",
    ok   = "{4CAF50}", head = "{29B6F6}",
}

local function chat(text)
    if sampAddChatMessage and sampIsLocalPlayerSpawned then
        sampAddChatMessage(text, 0xFFFFFF)
    else
        print(text)
    end
end

--------------------------------------------------------------------------------
-- LOG FILE HELPERS
--------------------------------------------------------------------------------
local function log_line(line)
    local f = io.open(CONFIG.log_file, "a")
    if f then f:write(line .. "\n"); f:close() end
end

local function log_reset(header)
    local f = io.open(CONFIG.log_file, "w")
    if f then f:write(header .. "\n"); f:close() end
end

--------------------------------------------------------------------------------
-- DETECTION RULES
--   id, weight, desc, match(f) -> (true, evidence)
--   f = { text=<lowercased src>, raw=<original src>, lines=<count> }
--   Weights are conservative; gray-area primitives score low, genuine
--   malware markers score high. Suspicion is cumulative (stacking).
--------------------------------------------------------------------------------
local function count_matches(haystack, pattern)
    local n = 0
    for _ in haystack:gmatch(pattern) do n = n + 1 end
    return n
end

local function has(f, needle)
    return f.text:find(needle, 1, true) ~= nil
end

local RULES = {

    -- 1. loadstring/load: compiles arbitrary strings into code at runtime,
    --    the #1 way malware hides a payload that never appears in source.
    {
        id = "dynamic_code_exec", weight = 4,
        desc = "Runtime code compilation (loadstring/load) — can hide payloads.",
        match = function(f)
            local hits = count_matches(f.text, "loadstring%s*%(")
                       + count_matches(f.text, "[^%w_]load%s*%(")
            if hits > 0 then return true, hits .. " dynamic-load call(s)" end
        end
    },

    -- 2. string.dump: serializes a function to bytecode; paired with loadstring
    --    to ship precompiled, unreadable payloads. Rare in normal scripts.
    {
        id = "bytecode_dump", weight = 5,
        desc = "string.dump — extracts/ships bytecode, common in obfuscators.",
        match = function(f)
            if has(f, "string.dump") or f.text:find("%.dump%s*%(") then
                return true, "string.dump usage"
            end
        end
    },

    -- 3. debug abuse: sethook/getlocal/getupvalue can read another script's
    --    private state — exactly how a stealer spies on other scripts.
    --    debug.traceback alone is benign, so we only flag introspective calls.
    {
        id = "debug_abuse", weight = 4,
        desc = "Introspective debug.* calls — used to spy on other scripts.",
        match = function(f)
            local dangerous = {
                "debug.sethook","debug.getlocal","debug.setlocal",
                "debug.getupvalue","debug.setupvalue","debug.getregistry",
            }
            local found = {}
            for _, d in ipairs(dangerous) do if has(f, d) then found[#found+1]=d end end
            if #found > 0 then return true, table.concat(found, ", ") end
        end
    },

    -- 4. FFI: LuaJIT native access — arbitrary C calls / raw memory, the
    --    backbone of native keyloggers. Moderate weight; stacks with rule 9.
    {
        id = "ffi_native", weight = 4,
        desc = "FFI native access — raw memory / arbitrary C calls.",
        match = function(f)
            if has(f,"require('ffi')") or has(f,'require("ffi")')
               or has(f,"ffi.cdef") or has(f,"ffi.load")
               or f.text:find("[^%w_]ffi%s*%.") then
                return true, "ffi native interface"
            end
        end
    },

    -- 5. Networking: outbound HTTP/socket/requests is how stolen data leaves.
    --    Common in legit update checks, so low weight; escalates with 6/7/8.
    {
        id = "network_egress", weight = 3,
        desc = "Outbound networking — potential exfiltration channel.",
        match = function(f)
            local ind = {
                "http.request","https.request","socket.http",
                "require('socket",'require("socket',"require('ssl",'require("ssl',
                "requests.post","requests.get","downloadurltofile","geturldata",
            }
            local found = {}
            for _, i in ipairs(ind) do if has(f, i) then found[#found+1]=i end end
            if #found > 0 then return true, table.concat(found, ", ") end
        end
    },

    -- 6. Discord webhook: a hardcoded webhook is a near-certain exfil sink.
    --    Almost no legit reason for a game script to embed one. HIGH weight.
    {
        id = "discord_webhook", weight = 8,
        desc = "Hardcoded Discord webhook URL — classic exfiltration endpoint.",
        match = function(f)
            if f.text:find("discord%.com/api/webhooks")
               or f.text:find("discordapp%.com/api/webhooks")
               or f.text:find("canary%.discord%.com/api/webhooks")
               or f.text:find("ptb%.discord%.com/api/webhooks") then
                return true, "discord webhook endpoint"
            end
        end
    },

    -- 7. Telegram Bot API: api.telegram.org/bot<token>/sendMessage is a
    --    textbook exfil/command channel. HIGH weight.
    {
        id = "telegram_bot", weight = 8,
        desc = "Telegram Bot API URL — common exfiltration/command channel.",
        match = function(f)
            if f.text:find("api%.telegram%.org")
               or f.text:find("/bot%d+:[%w_-]+")
               or has(f, "sendmessage?chat_id") then
                return true, "telegram bot api endpoint"
            end
        end
    },

    -- 8. Base64 payloads: malware stores its real payload as a long base64 blob
    --    decoded then loadstring'd. We flag decode machinery, the canonical
    --    charset literal, and only *long* (>=200 char) inline blobs to avoid
    --    flagging short keys/icons.
    {
        id = "base64_payload", weight = 5,
        desc = "Base64 decode machinery or long encoded blob — often hides a payload.",
        match = function(f)
            local reasons = {}
            if has(f, "abcdefghijklmnopqrstuvwxyz0123456789+/") then
                reasons[#reasons+1] = "base64 alphabet literal"
            end
            for _, n in ipairs({"base64.decode","b64decode","from_base64","dec64"}) do
                if has(f, n) then reasons[#reasons+1]=n end
            end
            local longest = 0
            for blob in f.raw:gmatch("[A-Za-z0-9+/=]+") do
                if #blob > longest then longest = #blob end
            end
            if longest >= 200 then
                reasons[#reasons+1] = ("%d-char base64-like blob"):format(longest)
            end
            if #reasons > 0 then return true, table.concat(reasons, ", ") end
        end
    },

    -- 9. Keylogging APIs: the anti-KEYLOGGER core. Native keyloggers name
    --    Windows input APIs (usually via FFI cdef). Strong signal; stacks
    --    devastatingly with rule 4. HIGH weight.
    {
        id = "keylog_apis", weight = 7,
        desc = "Windows keyboard/input-capture API references — hallmark of keyloggers.",
        match = function(f)
            local apis = {
                "getasynckeystate","getkeystate","setwindowshookex",
                "getrawinputdata","registerrawinputdevices","keybd_event",
                "getforegroundwindow","getkeyboardstate",
            }
            local found = {}
            for _, a in ipairs(apis) do if has(f, a) then found[#found+1]=a end end
            if #found > 0 then return true, table.concat(found, ", ") end
        end
    },

    -- 10. Obfuscation: several weak statistical signals that legit code rarely
    --     trips together — dense byte escapes, packed 1000+ char lines,
    --     string.char spam, confusable-identifier gibberish (lIl1lI / OO0O0).
    {
        id = "obfuscation", weight = 6,
        desc = "Heavy obfuscation indicators (byte escapes, packed lines, string.char spam).",
        match = function(f)
            local reasons = {}
            local escapes = count_matches(f.raw, "\\x%x%x") + count_matches(f.raw, "\\%d%d%d")
            if escapes >= 40 then reasons[#reasons+1] = escapes .. " byte-escapes" end

            local longest_line = 0
            for line in (f.raw .. "\n"):gmatch("(.-)\n") do
                if #line > longest_line then longest_line = #line end
            end
            if longest_line >= 1000 then
                reasons[#reasons+1] = ("%d-char line"):format(longest_line)
            end

            local sc = count_matches(f.text, "string%.char%s*%(")
            if sc >= 15 then reasons[#reasons+1] = sc .. "x string.char" end

            local gib = count_matches(f.raw, "[lI1]I?[lI10O]?[lI10O][lI10O][lI10O][lI10O][lI10O]+")
            if gib >= 8 then reasons[#reasons+1] = "confusable-identifier gibberish" end

            if #reasons > 0 then return true, table.concat(reasons, ", ") end
        end
    },

    -- 11. System exec: os.execute/io.popen spawn shell commands; os.remove
    --     deletes files — used by droppers or to wipe traces. os.time/clock
    --     are fine, so we only target the dangerous calls.
    {
        id = "system_exec", weight = 5,
        desc = "Shell/process execution (os.execute/io.popen) or file deletion.",
        match = function(f)
            local found = {}
            for _, n in ipairs({"os.execute","io.popen","os.remove","os.rename"}) do
                if has(f, n) then found[#found+1]=n end
            end
            if #found > 0 then return true, table.concat(found, ", ") end
        end
    },
}

--==============================================================================
-- v1.1 UPGRADE BLOCK
--==============================================================================

--------------------------------------------------------------------------------
-- SECTION 4 — LINE-NUMBER TRACKING (exact lines, every match, no placeholders)
--------------------------------------------------------------------------------
-- Human-friendly labels for chat reasons (falls back to the raw id).
local RULE_LABELS = {
    dynamic_code_exec = "loadstring / dynamic code",
    bytecode_dump     = "string.dump",
    debug_abuse       = "debug library abuse",
    ffi_native        = "ffi",
    network_egress    = "suspicious HTTP",
    discord_webhook   = "Discord Webhook",
    telegram_bot      = "Telegram API",
    base64_payload    = "Base64 payload",
    keylog_apis       = "keylogging API",
    obfuscation       = "obfuscation",
    system_exec       = "system exec",
}

-- Longest contiguous base64-alphabet run in a string (used by the b64 locator).
local function longest_b64_run(s)
    local longest = 0
    for blob in s:gmatch("[A-Za-z0-9+/=]+") do
        if #blob > longest then longest = #blob end
    end
    return longest
end

-- Per-rule line locators. Each fn(low, raw) inspects ONE line (low = lowercased,
-- raw = original) and returns a short token string if that line triggers the
-- rule, else nil. These mirror each rule's own logic so that any file the rule
-- flags always resolves to at least one concrete line — eliminating "n/a".
local LOCATORS = {
    dynamic_code_exec = function(low)
        if low:find("loadstring", 1, true) then return "loadstring" end
        if low:find("load%s*%(") then return "load(" end
    end,
    bytecode_dump = function(low)
        if low:find("string.dump", 1, true) then return "string.dump" end
        if low:find("%.dump%s*%(") then return ".dump(" end
    end,
    debug_abuse = function(low)
        for _, d in ipairs({ "debug.sethook","debug.getlocal","debug.setlocal",
                             "debug.getupvalue","debug.setupvalue","debug.getregistry" }) do
            if low:find(d, 1, true) then return d end
        end
    end,
    ffi_native = function(low)
        for _, d in ipairs({ "require('ffi", 'require("ffi', "ffi.cdef", "ffi.load" }) do
            if low:find(d, 1, true) then return d end
        end
        if low:find("ffi%s*%.") then return "ffi." end
    end,
    network_egress = function(low)
        for _, d in ipairs({ "http.request","https.request","socket.http",
                             "require('socket",'require("socket',"requests.post",
                             "requests.get","downloadurltofile","geturldata" }) do
            if low:find(d, 1, true) then return d end
        end
    end,
    discord_webhook = function(low)
        if low:find("discord.com/api/webhooks", 1, true)
           or low:find("discordapp.com/api/webhooks", 1, true) then
            return "discord webhook"
        end
    end,
    telegram_bot = function(low)
        if low:find("api.telegram.org", 1, true) then return "api.telegram.org" end
        if low:find("/bot%d+:[%w_%-]+") then return "telegram bot token url" end
        if low:find("sendmessage?chat_id", 1, true) then return "telegram sendMessage" end
    end,
    base64_payload = function(low, raw)
        if low:find("abcdefghijklmnopqrstuvwxyz0123456789+/", 1, true) then
            return "base64 alphabet"
        end
        for _, d in ipairs({ "base64.decode","b64decode","from_base64","dec64" }) do
            if low:find(d, 1, true) then return d end
        end
        if longest_b64_run(raw) >= 200 then return "long base64 blob" end
    end,
    keylog_apis = function(low)
        for _, d in ipairs({ "getasynckeystate","getkeystate","setwindowshookex",
                             "getrawinputdata","registerrawinputdevices","keybd_event",
                             "getforegroundwindow","getkeyboardstate" }) do
            if low:find(d, 1, true) then return d end
        end
    end,
    obfuscation = function(low, raw)
        if raw:find("\\x%x%x") or raw:find("\\%d%d%d") then return "byte escape" end
        if #raw >= 1000 then return "packed long line" end
        if low:find("string%.char%s*%(") then return "string.char" end
        if raw:find("[lI1]I?[lI10O]?[lI10O][lI10O][lI10O][lI10O][lI10O]+") then
            return "confusable identifiers"
        end
    end,
    system_exec = function(low)
        for _, d in ipairs({ "os.execute","io.popen","os.remove","os.rename" }) do
            if low:find(d, 1, true) then return d end
        end
    end,
}

-- Split raw source into parallel 1-indexed arrays of raw + lowercased lines.
-- Single pass per file — negligible cost.
local function split_lines(raw)
    local rawl, lowl = {}, {}
    for line in (raw .. "\n"):gmatch("(.-)\n") do
        rawl[#rawl + 1] = line
        lowl[#lowl + 1] = line:lower()
    end
    return rawl, lowl
end

-- Run a rule's locator across every line, returning ALL matches:
-- { {line=n, text=<trimmed raw>, token=<what matched>}, ... }
local function locate_all(rule_id, rawl, lowl)
    local fn = LOCATORS[rule_id]
    local out = {}
    if not fn then return out end
    for n = 1, #rawl do
        local token = fn(lowl[n], rawl[n])
        if token then
            out[#out + 1] = {
                line  = n,
                text  = rawl[n]:match("^%s*(.-)%s*$"),
                token = token,
            }
        end
    end
    return out
end

-- Build a {before, hit, after} context window around a line number.
local function get_context(rawl, n)
    return { before = rawl[n - 1], hit = rawl[n], after = rawl[n + 1] }
end

--------------------------------------------------------------------------------
-- SECTION 2 — SHA-256 IMPLEMENTATION (pure Lua via LuaJIT bit lib)
--------------------------------------------------------------------------------
local bit = require('bit')
local band, bor, bxor, bnot = bit.band, bit.bor, bit.bxor, bit.bnot
local rshift, lshift, ror, tobit, tohex = bit.rshift, bit.lshift, bit.ror, bit.tobit, bit.tohex

-- Round constants (fractional parts of cube roots of the first 64 primes).
local SHA_K = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
}

-- Compute the lowercase hex SHA-256 digest of a string (file integrity hashing).
local function sha256(message)
    local h = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
               0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}
    local len = #message
    -- Pre-processing: append 0x80, pad to 56 mod 64, then append 64-bit length.
    local msg = message .. "\128"
    msg = msg .. string.rep("\0", (56 - (#msg % 64)) % 64)
    local bits = len * 8
    local function u32be(n)
        return string.char(band(rshift(n,24),0xff), band(rshift(n,16),0xff),
                           band(rshift(n,8),0xff), band(n,0xff))
    end
    msg = msg .. u32be(math.floor(bits / 4294967296)) .. u32be(bits % 4294967296)

    for chunk = 1, #msg, 64 do
        local w = {}
        for i = 0, 15 do
            local a,b,c,d = msg:byte(chunk + i*4, chunk + i*4 + 3)
            w[i] = bor(lshift(a,24), lshift(b,16), lshift(c,8), d)
        end
        for i = 16, 63 do
            local s0 = bxor(ror(w[i-15],7), ror(w[i-15],18), rshift(w[i-15],3))
            local s1 = bxor(ror(w[i-2],17), ror(w[i-2],19), rshift(w[i-2],10))
            w[i] = tobit(w[i-16] + s0 + w[i-7] + s1)
        end
        local a,b,c,d,e,f,g,hh = h[1],h[2],h[3],h[4],h[5],h[6],h[7],h[8]
        for i = 0, 63 do
            local S1  = bxor(ror(e,6), ror(e,11), ror(e,25))
            local ch  = bxor(band(e,f), band(bnot(e),g))
            local t1  = tobit(hh + S1 + ch + SHA_K[i+1] + w[i])
            local S0  = bxor(ror(a,2), ror(a,13), ror(a,22))
            local maj = bxor(band(a,b), band(a,c), band(b,c))
            local t2  = tobit(S0 + maj)
            hh=g; g=f; f=e; e=tobit(d+t1); d=c; c=b; b=a; a=tobit(t1+t2)
        end
        h[1]=tobit(h[1]+a); h[2]=tobit(h[2]+b); h[3]=tobit(h[3]+c); h[4]=tobit(h[4]+d)
        h[5]=tobit(h[5]+e); h[6]=tobit(h[6]+f); h[7]=tobit(h[7]+g); h[8]=tobit(h[8]+hh)
    end

    local out = {}
    for i = 1, 8 do out[i] = tohex(h[i]) end   -- tohex -> 8 lowercase hex chars each
    return table.concat(out)
end

--------------------------------------------------------------------------------
-- SECTION 1 — NEW HELPER FUNCTIONS (minimal self-contained JSON)
--------------------------------------------------------------------------------
-- Escape a string for JSON output.
local function json_escape(s)
    return (s:gsub('[%z\1-\31\\"]', function(c)
        local map = {['"']='\\"',['\\']='\\\\',['\n']='\\n',['\r']='\\r',['\t']='\\t'}
        return map[c] or string.format('\\u%04x', c:byte())
    end))
end

-- Encode the integrity DB { [name] = {path,hash,last_scan} } to pretty JSON.
local function json_encode_db(db)
    local names = {}
    for name in pairs(db) do names[#names + 1] = name end
    table.sort(names)   -- stable, diff-friendly ordering
    local parts = {}
    for _, name in ipairs(names) do
        local r = db[name]
        parts[#parts + 1] = string.format(
            '  "%s": {\n    "path": "%s",\n    "hash": "%s",\n    "last_scan": "%s"\n  }',
            json_escape(name), json_escape(r.path or ""),
            json_escape(r.hash or ""), json_escape(r.last_scan or ""))
    end
    return "{\n" .. table.concat(parts, ",\n") .. "\n}"
end

-- Small tolerant JSON decoder (objects/strings/numbers/bool/null/arrays).
-- Enough to reload a DB written by json_encode_db or lightly hand-edited.
local function json_decode(str)
    local pos = 1
    local function ws() pos = str:find("[^ \t\r\n]", pos) or (#str + 1) end
    local parse_value
    local function parse_string()
        pos = pos + 1
        local buf = {}
        while true do
            local c = str:sub(pos, pos)
            if c == '"' or c == "" then pos = pos + 1; break
            elseif c == '\\' then
                local n = str:sub(pos + 1, pos + 1)
                local m = {['"']='"',['\\']='\\',['/']='/',n='\n',r='\r',t='\t',b='\b',f='\f'}
                if n == 'u' then
                    buf[#buf+1] = string.char(tonumber(str:sub(pos+2,pos+5),16) % 256); pos = pos + 6
                else buf[#buf+1] = m[n] or n; pos = pos + 2 end
            else buf[#buf+1] = c; pos = pos + 1 end
        end
        return table.concat(buf)
    end
    local function parse_object()
        local obj = {}; pos = pos + 1; ws()
        if str:sub(pos,pos) == "}" then pos = pos + 1; return obj end
        while true do
            ws(); local key = parse_string(); ws()
            pos = pos + 1                       -- skip ':'
            ws(); obj[key] = parse_value(); ws()
            local c = str:sub(pos,pos); pos = pos + 1
            if c == "}" then break end
        end
        return obj
    end
    local function parse_array()
        local arr = {}; pos = pos + 1; ws()
        if str:sub(pos,pos) == "]" then pos = pos + 1; return arr end
        while true do
            ws(); arr[#arr+1] = parse_value(); ws()
            local c = str:sub(pos,pos); pos = pos + 1
            if c == "]" then break end
        end
        return arr
    end
    parse_value = function()
        ws(); local c = str:sub(pos, pos)
        if c == '"' then return parse_string()
        elseif c == "{" then return parse_object()
        elseif c == "[" then return parse_array()
        elseif c == "t" then pos = pos + 4; return true
        elseif c == "f" then pos = pos + 5; return false
        elseif c == "n" then pos = pos + 4; return nil
        else
            local num = str:match("^%-?%d+%.?%d*[eE]?[%+%-]?%d*", pos)
            pos = pos + #num; return tonumber(num)
        end
    end
    local ok, result = pcall(parse_value)
    return ok and result or {}
end

--------------------------------------------------------------------------------
-- SECTION 3 — INTEGRITY DATABASE
--------------------------------------------------------------------------------
local INTEGRITY_DB_PATH = getWorkingDirectory() .. "\\integrity_db.json"

-- Load the integrity DB from disk, or return an empty table on first run.
local function load_integrity_db()
    local f = io.open(INTEGRITY_DB_PATH, "r")
    if not f then return {} end
    local data = f:read("*a"); f:close()
    if not data or data == "" then return {} end
    return json_decode(data)
end

-- Persist the integrity DB back to disk.
local function save_integrity_db(db)
    local f = io.open(INTEGRITY_DB_PATH, "w")
    if f then f:write(json_encode_db(db)); f:close() end
end

--------------------------------------------------------------------------------
-- FILE DISCOVERY
--------------------------------------------------------------------------------
local function list_lua_files(dir)
    local files = {}
    if findFirstFile and findNextFile and findClose then
        local stack = { dir }
        while #stack > 0 do
            local current = table.remove(stack)
            local handle, name = findFirstFile(current .. "\\*")
            if handle then
                repeat
                    if name and name ~= "." and name ~= ".." then
                        local full = current .. "\\" .. name
                        if doesDirectoryExist and doesDirectoryExist(full) then
                            stack[#stack+1] = full
                        elseif name:lower():find("%.lua$") then
                            files[#files+1] = full
                        end
                    end
                    name = findNextFile(handle)
                until not name
                findClose(handle)
            end
        end
    else
        -- Fallback (read-only listing) if the MoonLoader FS API is absent.
        local p = io.popen and io.popen('dir /b /s "' .. dir .. '\\*.lua"')
        if p then
            for line in p:lines() do
                if line:lower():find("%.lua$") then files[#files+1] = line end
            end
            p:close()
        end
    end
    return files
end

local function read_file(path)
    local f = io.open(path, "rb")
    if not f then return nil end
    local size = f:seek("end"); f:seek("set", 0)
    if size and size > CONFIG.max_file_size then f:close(); return nil, "oversized" end
    local data = f:read("*a"); f:close()
    return data
end

--------------------------------------------------------------------------------
-- CORE SCAN
--------------------------------------------------------------------------------
local function basename(path) return path:match("[^\\/]+$") or path end

-- Classify a numeric score into a severity band.
local function severity_of(score)
    if score >= CONFIG.high_threshold then return "high"
    elseif score >= CONFIG.warn_threshold then return "warn"
    else return "info" end
end

--------------------------------------------------------------------------------
-- SECTION 5 — analyze_file()  (line-aware, every match resolved)
--------------------------------------------------------------------------------
-- Runs every rule (scoring unchanged), then resolves EVERY matching line for
-- each fired rule via LOCATORS. Each finding carries a non-empty `matches`
-- list, so no finding is ever without a concrete line number.
local function analyze_file(path, raw)
    local f = {
        raw   = raw,
        text  = raw:lower(),
        lines = select(2, raw:gsub("\n", "\n")) + 1,
    }
    local rawl, lowl = split_lines(raw)   -- parallel line arrays, one pass

    local findings, score = {}, 0
    for _, rule in ipairs(RULES) do
        local ok, evidence = rule.match(f)
        if ok then
            score = score + rule.weight
            local matches = locate_all(rule.id, rawl, lowl)
            for _, m in ipairs(matches) do
                m.context = get_context(rawl, m.line)
            end
            findings[#findings + 1] = {
                id       = rule.id,
                weight   = rule.weight,
                desc     = rule.desc,
                evidence = evidence or "",
                label    = RULE_LABELS[rule.id] or rule.id,
                matches  = matches,          -- guaranteed non-empty for real hits
            }
        end
    end
    return score, findings
end

--------------------------------------------------------------------------------
-- SECTION 6 — run_scan()  (static rules + SHA-256 integrity + rich output)
--------------------------------------------------------------------------------
local function run_scan()
    local started = (os and os.date) and os.date("%Y-%m-%d %H:%M:%S") or "?"
    log_reset("=== Anti-Malware Static Scan @ " .. started .. " ===")
    chat(COLOR.head .. "[MoonGuard] Scanning MoonLoader scripts...")

    local files = list_lua_files(CONFIG.scan_dir)
    log_line(("Directory: %s"):format(CONFIG.scan_dir))
    log_line(("Files found: %d"):format(#files))
    log_line("")

    local db, seen, integrity_events = load_integrity_db(), {}, {}
    local scanned, flagged, high = 0, 0, 0

    -- Join a finding's matched line numbers into a compact "12, 84, 140" string.
    local function line_list(fnd)
        local ns = {}
        for _, m in ipairs(fnd.matches) do ns[#ns + 1] = m.line end
        return table.concat(ns, ", ")
    end

    for _, path in ipairs(files) do
        local name = basename(path)
        if name:lower() ~= CONFIG.self_name then
            local raw, err = read_file(path)
            if raw then
                scanned = scanned + 1
                seen[name] = true

                -- Integrity: hash + compare against stored record.
                local hash = sha256(raw)
                local rec  = db[name]
                if not rec then
                    integrity_events[#integrity_events+1] = { kind="new", name=name, curr=hash }
                elseif rec.hash ~= hash then
                    integrity_events[#integrity_events+1] =
                        { kind="changed", name=name, prev=rec.hash, curr=hash }
                end
                db[name] = { path = path, hash = hash, last_scan = started }

                -- Static analysis (scoring unchanged).
                local score, findings = analyze_file(path, raw)
                local sev = severity_of(score)

                -- Rich per-file, per-line log block.
                if sev ~= "info" or #findings > 0 then
                    log_line("==================================================")
                    log_line((sev == "high" and "HIGH RISK") or
                             (sev == "warn" and "SUSPICIOUS") or "INFO")
                    log_line("")
                    log_line("File:\n" .. name)
                    log_line("")
                    log_line("Score:\n" .. score)
                    for _, fnd in ipairs(findings) do
                        for _, m in ipairs(fnd.matches) do
                            log_line("")
                            log_line("Rule:\n" .. fnd.id)
                            log_line("")
                            log_line("Line:\n" .. m.line)
                            log_line("")
                            log_line("Matched:\n" .. (m.text ~= "" and m.text or m.token))
                            log_line("")
                            log_line("Context:")
                            if m.context.before then
                                log_line(("%d %s"):format(m.line - 1, m.context.before))
                            end
                            log_line(("%d %s"):format(m.line, m.context.hit or ""))
                            if m.context.after then
                                log_line(("%d %s"):format(m.line + 1, m.context.after))
                            end
                        end
                    end
                    log_line("==================================================")
                    log_line("")
                end

                -- Clean chat block for flagged files (all line numbers per rule).
                if sev == "high" or sev == "warn" then
                    flagged = flagged + 1
                    if sev == "high" then high = high + 1 end
                    local c = (sev == "high") and COLOR.high or COLOR.warn
                    chat(COLOR.head .. "[MoonGuard]")
                    chat(c .. (sev == "high" and "HIGH RISK" or "SUSPICIOUS"))
                    chat(c .. "File: " .. name)
                    chat(c .. "Score: " .. score)
                    chat(c .. "Reasons:")
                    for _, fnd in ipairs(findings) do
                        local nums = line_list(fnd)
                        local label = (#fnd.matches > 1) and "Lines " or "Line "
                        chat(("%s   • %s   %s%s"):format(c, fnd.label, label, nums))
                    end
                end
            elseif err == "oversized" then
                log_line(("[SKIP] %s (exceeds size cap)"):format(path))
            end
        end
    end

    -- Detect removed files (in DB but not seen this run).
    for name, _ in pairs(db) do
        if not seen[name] and name:lower() ~= CONFIG.self_name then
            integrity_events[#integrity_events+1] = { kind="removed", name=name }
            db[name] = nil
        end
    end

    -- Report integrity events to chat + log.
    if #integrity_events > 0 then
        log_line("==================================================")
        log_line("INTEGRITY EVENTS")
        log_line("==================================================")
        chat(COLOR.head .. "[MoonGuard] Integrity changes:")
        for _, e in ipairs(integrity_events) do
            if e.kind == "new" then
                chat(COLOR.warn .. "   • New Lua file detected: " .. e.name)
                log_line(("[INTEGRITY] %s\nNew Lua file detected\nHash: %s"):format(e.name, e.curr))
            elseif e.kind == "changed" then
                chat(COLOR.high .. "   • Hash changed: " .. e.name)
                log_line(("[INTEGRITY] %s\nHash changed\nPrevious:\n%s\nCurrent:\n%s")
                    :format(e.name, e.prev, e.curr))
            elseif e.kind == "removed" then
                chat(COLOR.info .. "   • File removed: " .. e.name)
                log_line(("[INTEGRITY] %s\nFile removed"):format(e.name))
            end
            log_line("")
        end
    end

    -- Auto-update the integrity DB after the scan.
    save_integrity_db(db)

    local summary = ("Scan complete: %d scanned, %d flagged (%d high risk), %d integrity event(s)")
        :format(scanned, flagged, high, #integrity_events)
    log_line("=== " .. summary .. " ===")

    if flagged == 0 and #integrity_events == 0 then
        chat(COLOR.ok .. "[MoonGuard] " .. summary .. ". All clean.")
    else
        chat(COLOR.head .. "[MoonGuard] " .. summary .. ". Full report: anti_malware_scan.log")
    end
end

--------------------------------------------------------------------------------
-- COMMAND + MAIN LOOP
--------------------------------------------------------------------------------
function main()
    while not isSampAvailable() do wait(100) end

    sampRegisterChatCommand("scan", function()
        chat(COLOR.head .. "[MoonGuard] Manual scan requested.")
        run_scan()
    end)

    chat(COLOR.ok .. "[MoonGuard] Loaded. Type /scan to rescan at any time.")

    wait(1500)
    run_scan()

    while true do wait(1000) end  -- idle; all work is command-driven
end
