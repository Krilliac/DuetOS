#include "apps/browser/assistant_backend.h"

#include "crypto/wipe.h"
#include "security/persistence.h"
#include "sync/spinlock.h"

namespace duetos::apps::browser
{

namespace
{
using duetos::u32;
using duetos::u8;

struct RemoteLlmState
{
    char apiKey[kAssistantApiKeyMax] = {};
    u32 apiKeyLen = 0;
    bool apiKeyLoaded = false;
    char endpointUrl[kAssistantEndpointMax] = {};
    char model[kAssistantModelMax] = {};
    RemoteLlmTransport transport = nullptr;
    void* transportCtx = nullptr;
    bool configured = false;
    duetos::u64 configEpoch = 1u;
};

constinit RemoteLlmState g_remote{};
constinit duetos::sync::SpinLock g_remote_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = duetos::sync::kLockClassUnclassified};

void WipeRemoteLocked()
{
    duetos::crypto::VolatileZero(g_remote.apiKey, sizeof(g_remote.apiKey));
    g_remote.apiKeyLen = 0u;
    g_remote.apiKeyLoaded = false;
    duetos::crypto::VolatileZero(g_remote.endpointUrl, sizeof(g_remote.endpointUrl));
    duetos::crypto::VolatileZero(g_remote.model, sizeof(g_remote.model));
    g_remote.transport = nullptr;
    g_remote.transportCtx = nullptr;
    g_remote.configured = false;
    ++g_remote.configEpoch;
}

u32 BoundedStrLen(const char* s, u32 maxLen)
{
    if (s == nullptr)
        return 0u;
    u32 n = 0u;
    while (n < maxLen && s[n] != '\0')
        ++n;
    return n;
}

void CopyStr(char* dst, u32 cap, const char* src)
{
    if (dst == nullptr || cap == 0u)
        return;
    u32 i = 0u;
    if (src != nullptr)
    {
        for (; src[i] != '\0' && i + 1u < cap; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}

bool AppendStrBounded(char* dst, u32 cap, u32* pos, const char* s)
{
    if (dst == nullptr || pos == nullptr || s == nullptr || *pos >= cap)
        return false;
    for (u32 i = 0u; s[i] != '\0'; ++i)
    {
        if (*pos + 1u >= cap)
            return false;
        dst[(*pos)++] = s[i];
    }
    dst[*pos] = '\0';
    return true;
}

bool AppendBytesBounded(char* dst, u32 cap, u32* pos, const char* s, u32 len)
{
    if (dst == nullptr || pos == nullptr)
        return false;
    if (len > 0u && s == nullptr)
        return false;
    if (len >= cap || *pos + len >= cap)
        return false;
    for (u32 i = 0u; i < len; ++i)
        dst[(*pos)++] = s[i];
    dst[*pos] = '\0';
    return true;
}

bool AppendDecBounded(char* dst, u32 cap, u32* pos, u32 v)
{
    char tmp[16];
    u32 n = 0u;
    if (v == 0u)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v > 0u && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        }
    }
    while (n > 0u)
    {
        if (*pos + 1u >= cap)
            return false;
        dst[(*pos)++] = tmp[--n];
    }
    dst[*pos] = '\0';
    return true;
}

// `name` is lower case and ends in ':'.
bool IsHeaderLine(const char* line, u32 len, const char* name)
{
    u32 i = 0u;
    for (; name[i] != '\0'; ++i)
    {
        if (i >= len)
            return false;
        const char c = (line[i] >= 'A' && line[i] <= 'Z') ? static_cast<char>(line[i] + ('a' - 'A')) : line[i];
        if (c != name[i])
            return false;
    }
    return true;
}

constexpr duetos::u64 kUnreadableLength = ~0ull; // more than any reply buffer holds

// A Content-Length value: digits with optional blanks around them.
duetos::u64 ParseReplyLength(const char* s, u32 len)
{
    const auto blank = [](char c) { return c == ' ' || c == '\t' || c == '\r'; };
    u32 i = 0u;
    while (i < len && blank(s[i]))
        ++i;
    const u32 first = i;
    duetos::u64 v = 0u;
    for (; i < len && s[i] >= '0' && s[i] <= '9'; ++i)
    {
        v = v * 10u + static_cast<duetos::u64>(s[i] - '0');
        if (v > 0xFFFFFFFFull)
            return kUnreadableLength;
    }
    const bool digits = i > first;
    while (i < len && blank(s[i]))
        ++i;
    return (digits && i == len) ? v : kUnreadableLength;
}

bool IsHeaderSafe(const char* s, u32 len)
{
    if (s == nullptr || len == 0u)
        return false;
    for (u32 i = 0u; i < len; ++i)
    {
        const u8 uc = static_cast<u8>(s[i]);
        // Reject CTLs, whitespace (including SP 0x20), DEL, and non-ASCII.
        if (uc <= 0x20u || uc >= 0x7Fu)
            return false;
    }
    return true;
}

bool IsHostSafe(const char* s, u32 len)
{
    if (!IsHeaderSafe(s, len))
        return false;
    for (u32 i = 0u; i < len; ++i)
    {
        const char c = s[i];
        if (c == '/' || c == '?' || c == '#' || c == '@' || c == '\\')
            return false;
    }
    return true;
}

bool IsHttpsUrl(const char* url)
{
    if (url == nullptr)
        return false;
    static constexpr char kHttps[] = "https://";
    for (u32 i = 0u; i < 8u; ++i)
    {
        if (url[i] != kHttps[i])
            return false;
    }
    u32 i = 8u;
    u32 hostLen = 0u;
    bool inPort = false;
    u32 portDigits = 0u;
    bool inAuthority = true;
    for (; i < kAssistantEndpointMax && url[i] != '\0'; ++i)
    {
        const char c = url[i];
        const u8 uc = static_cast<u8>(c);
        if (uc <= 0x20u || uc >= 0x7Fu || c == '#')
            return false;
        if (inAuthority)
        {
            if (c == '/')
            {
                inAuthority = false;
            }
            else if (c == '@' || c == '?' || c == '#' || c == '\\')
            {
                return false;
            }
            else if (c == ':')
            {
                if (inPort || hostLen == 0u)
                    return false;
                inPort = true;
            }
            else if (inPort)
            {
                if (c < '0' || c > '9' || portDigits >= 5u)
                    return false;
                ++portDigits;
            }
            else
            {
                ++hostLen;
            }
        }
    }
    if (i >= kAssistantEndpointMax || url[i] != '\0')
        return false;
    if (hostLen == 0u)
        return false;
    if (inPort && portDigits == 0u)
        return false;
    return true;
}

bool ValidateSecretRecord(const AssistantSecretRecord& rec)
{
    if (rec.apiKeyLen == 0u || rec.apiKeyLen >= kAssistantApiKeyMax)
        return false;
    if (rec.apiKey[rec.apiKeyLen] != '\0')
        return false;
    if (!IsHeaderSafe(rec.apiKey, rec.apiKeyLen))
        return false;
    if (!IsHttpsUrl(rec.endpointUrl))
        return false;
    const u32 modelLen = BoundedStrLen(rec.model, kAssistantModelMax);
    if (modelLen == 0u || modelLen >= kAssistantModelMax || !IsHeaderSafe(rec.model, modelLen))
        return false;
    return true;
}

bool AppendJsonEscaped(char* dst, u32 cap, u32* pos, const char* s)
{
    if (dst == nullptr || pos == nullptr || s == nullptr)
        return false;
    for (u32 i = 0u; s[i] != '\0'; ++i)
    {
        const char c = s[i];
        const u8 uc = static_cast<u8>(c);
        if (c == '"' || c == '\\')
        {
            if (*pos + 2u >= cap)
                return false;
            dst[(*pos)++] = '\\';
            dst[(*pos)++] = c;
        }
        else if (c == '\n')
        {
            if (!AppendStrBounded(dst, cap, pos, "\\n"))
                return false;
        }
        else if (c == '\r')
        {
            if (!AppendStrBounded(dst, cap, pos, "\\r"))
                return false;
        }
        else if (c == '\t')
        {
            if (!AppendStrBounded(dst, cap, pos, "\\t"))
                return false;
        }
        else if (uc < 0x20u)
        {
            static constexpr char kHex[] = "0123456789abcdef";
            char esc[7] = {'\\', 'u', '0', '0', kHex[(uc >> 4u) & 0xFu], kHex[uc & 0xFu], '\0'};
            if (!AppendStrBounded(dst, cap, pos, esc))
                return false;
        }
        else
        {
            if (*pos + 1u >= cap)
                return false;
            dst[(*pos)++] = c;
        }
    }
    dst[*pos] = '\0';
    return true;
}

bool ExtractJsonStringField(const char* json, u32 jsonLen, const char* fieldName, char* out, u32 outCap)
{
    if (json == nullptr || fieldName == nullptr || out == nullptr || outCap == 0u)
        return false;
    const u32 flen = BoundedStrLen(fieldName, 64u);
    if (flen == 0u)
        return false;

    auto skipWs = [&](u32 p) -> u32
    {
        while (p < jsonLen && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n'))
            ++p;
        return p;
    };

    u32 i = 0u;
    while (i < jsonLen)
    {
        if (json[i] != '"')
        {
            ++i;
            continue;
        }
        // Consume the entire JSON string token atomically so substrings inside
        // string values can never be misinterpreted as object keys.
        const u32 strStart = i + 1u;
        u32 p = strStart;
        bool hasEscape = false;
        while (p < jsonLen && json[p] != '"')
        {
            if (json[p] == '\\')
            {
                hasEscape = true;
                p += 2u;
                continue;
            }
            ++p;
        }
        if (p >= jsonLen || json[p] != '"')
            return false; // Unterminated string literal.
        const u32 strEnd = p;
        const u32 afterStr = skipWs(strEnd + 1u);

        if (afterStr < jsonLen && json[afterStr] == ':')
        {
            // This string token is an object key.
            bool match = !hasEscape && (strEnd - strStart == flen);
            for (u32 k = 0u; match && k < flen; ++k)
            {
                if (json[strStart + k] != fieldName[k])
                    match = false;
            }
            const u32 valStart = skipWs(afterStr + 1u);
            if (match && valStart < jsonLen && json[valStart] == '"')
            {
                u32 vp = valStart + 1u;
                u32 o = 0u;
                while (vp < jsonLen && json[vp] != '"')
                {
                    char c = json[vp++];
                    if (c == '\\' && vp < jsonLen)
                    {
                        const char esc = json[vp++];
                        if (esc == 'n')
                            c = '\n';
                        else if (esc == 'r')
                            c = '\r';
                        else if (esc == 't')
                            c = '\t';
                        else
                            c = esc;
                    }
                    if (o + 1u < outCap)
                        out[o++] = c;
                }
                if (vp < jsonLen && json[vp] == '"')
                {
                    out[o] = '\0';
                    return o > 0u;
                }
                return false;
            }
            i = valStart;
            continue;
        }

        // Not followed by ':' — this was a string value; skip past it completely.
        i = afterStr;
    }
    return false;
}

} // namespace

bool AssistantSealApiKey(const AssistantSecretRecord& rec, const char* passphrase, u32 passLen,
                         const duetos::security::PersistenceParams& params, u8* outEnvelope, u32 outCap, u32* outLen)
{
    if (!ValidateSecretRecord(rec) || passphrase == nullptr || passLen == 0u || outEnvelope == nullptr ||
        outLen == nullptr)
    {
        return false;
    }
    return duetos::security::PersistenceEncode(reinterpret_cast<const u8*>(&rec), 1u,
                                               static_cast<u32>(sizeof(AssistantSecretRecord)), passphrase, passLen,
                                               params, outEnvelope, outCap, outLen);
}

bool AssistantUnsealApiKey(const u8* envelope, u32 envLen, const char* passphrase, u32 passLen,
                           AssistantApiKeyBuffer* outKey, char* outEndpoint, u32 endpointCap, char* outModel,
                           u32 modelCap)
{
    if (outKey == nullptr)
        return false;
    outKey->Clear();
    if (outEndpoint != nullptr && endpointCap > 0u)
        outEndpoint[0] = '\0';
    if (outModel != nullptr && modelCap > 0u)
        outModel[0] = '\0';
    if (envelope == nullptr || envLen == 0u || passphrase == nullptr || passLen == 0u)
        return false;

    AssistantSecretRecord rec{};
    duetos::crypto::ScopeWipe wipeRec(&rec, sizeof(rec));
    u32 recCount = 0u;
    u32 recSize = 0u;
    if (!duetos::security::PersistenceDecode(envelope, envLen, passphrase, passLen, reinterpret_cast<u8*>(&rec),
                                             static_cast<u32>(sizeof(rec)), &recCount, &recSize))
    {
        return false;
    }
    if (recCount != 1u || recSize != static_cast<u32>(sizeof(AssistantSecretRecord)))
        return false;
    if (!ValidateSecretRecord(rec))
        return false;

    for (u32 i = 0u; i < rec.apiKeyLen; ++i)
        outKey->key[i] = rec.apiKey[i];
    outKey->key[rec.apiKeyLen] = '\0';
    outKey->len = rec.apiKeyLen;
    outKey->loaded = true;
    if (outEndpoint != nullptr && endpointCap > 0u)
        CopyStr(outEndpoint, endpointCap, rec.endpointUrl);
    if (outModel != nullptr && modelCap > 0u)
        CopyStr(outModel, modelCap, rec.model);
    return true;
}

bool AssistantBuildLlmRequestJson(const char* model, const char* userMsg, char* outJson, u32 outCap, u32* outLen)
{
    if (outJson == nullptr || outCap == 0u || outLen == nullptr)
        return false;
    outJson[0] = '\0';
    *outLen = 0u;
    if (model == nullptr || model[0] == '\0' || userMsg == nullptr || userMsg[0] == '\0')
        return false;

    u32 pos = 0u;
    if (!AppendStrBounded(outJson, outCap, &pos, "{\"model\":\"") || !AppendJsonEscaped(outJson, outCap, &pos, model) ||
        !AppendStrBounded(outJson, outCap, &pos,
                          "\",\"max_tokens\":256,\"messages\":[{\"role\":\"user\",\"content\":\"") ||
        !AppendJsonEscaped(outJson, outCap, &pos, userMsg) || !AppendStrBounded(outJson, outCap, &pos, "\"}]}"))
    {
        outJson[0] = '\0';
        *outLen = 0u;
        return false;
    }
    *outLen = pos;
    return true;
}

bool AssistantBuildHttpsPostRequest(const char* host, const char* path, const char* apiKey, const char* bodyJson,
                                    u32 bodyLen, char* outReq, u32 outCap, u32* outLen)
{
    if (outReq == nullptr || outCap == 0u || outLen == nullptr)
        return false;
    outReq[0] = '\0';
    *outLen = 0u;

    const u32 hostLen = BoundedStrLen(host, 256u);
    const u32 pathLen = BoundedStrLen(path, 512u);
    const u32 keyLen = BoundedStrLen(apiKey, kAssistantApiKeyMax);
    if (hostLen == 0u || hostLen >= 256u || host[hostLen] != '\0')
        return false;
    if (pathLen == 0u || pathLen >= 512u || path[pathLen] != '\0')
        return false;
    if (keyLen == 0u || keyLen >= kAssistantApiKeyMax || apiKey[keyLen] != '\0')
        return false;
    if (!IsHostSafe(host, hostLen) || !IsHeaderSafe(path, pathLen) || path[0] != '/' || !IsHeaderSafe(apiKey, keyLen))
        return false;
    for (u32 i = 0u; i < pathLen; ++i)
    {
        if (path[i] == '#')
            return false;
    }
    if (bodyLen == 0u || bodyJson == nullptr)
        return false;

    u32 pos = 0u;
    if (!AppendStrBounded(outReq, outCap, &pos, "POST ") || !AppendBytesBounded(outReq, outCap, &pos, path, pathLen) ||
        !AppendStrBounded(outReq, outCap, &pos, " HTTP/1.1\r\nHost: ") ||
        !AppendBytesBounded(outReq, outCap, &pos, host, hostLen) ||
        !AppendStrBounded(outReq, outCap, &pos,
                          "\r\nUser-Agent: DuetOS-Browser/0.2\r\nAccept: application/json\r\n"
                          "Content-Type: application/json\r\nAuthorization: Bearer ") ||
        !AppendBytesBounded(outReq, outCap, &pos, apiKey, keyLen) ||
        !AppendStrBounded(outReq, outCap, &pos, "\r\nx-api-key: ") ||
        !AppendBytesBounded(outReq, outCap, &pos, apiKey, keyLen) ||
        !AppendStrBounded(outReq, outCap, &pos, "\r\nContent-Length: ") ||
        !AppendDecBounded(outReq, outCap, &pos, bodyLen) ||
        !AppendStrBounded(outReq, outCap, &pos, "\r\nConnection: close\r\n\r\n") ||
        !AppendBytesBounded(outReq, outCap, &pos, bodyJson, bodyLen))
    {
        duetos::crypto::VolatileZero(outReq, outCap);
        *outLen = 0u;
        return false;
    }
    *outLen = pos;
    return true;
}

bool AssistantParseHttpsResponse(const char* rawResp, u32 rawLen, u32* outStatus, const char** outBody, u32* outBodyLen)
{
    if (outStatus != nullptr)
        *outStatus = 0u;
    if (outBody != nullptr)
        *outBody = nullptr;
    if (outBodyLen != nullptr)
        *outBodyLen = 0u;
    if (rawResp == nullptr || rawLen < 12u)
        return false;
    if (rawResp[0] != 'H' || rawResp[1] != 'T' || rawResp[2] != 'T' || rawResp[3] != 'P' || rawResp[4] != '/')
        return false;

    u32 p = 5u;
    while (p < rawLen && rawResp[p] != ' ' && rawResp[p] != '\r' && rawResp[p] != '\n')
        ++p;
    if (p + 4u >= rawLen || rawResp[p] != ' ')
        return false;
    ++p;
    if (rawResp[p] < '0' || rawResp[p] > '9' || rawResp[p + 1u] < '0' || rawResp[p + 1u] > '9' ||
        rawResp[p + 2u] < '0' || rawResp[p + 2u] > '9')
    {
        return false;
    }
    const char afterCode = rawResp[p + 3u];
    if (afterCode != ' ' && afterCode != '\r' && afterCode != '\n')
        return false;
    const u32 status = static_cast<u32>(rawResp[p] - '0') * 100u + static_cast<u32>(rawResp[p + 1u] - '0') * 10u +
                       static_cast<u32>(rawResp[p + 2u] - '0');

    for (u32 i = p; i + 3u < rawLen; ++i)
    {
        if (rawResp[i] == '\r' && rawResp[i + 1u] == '\n' && rawResp[i + 2u] == '\r' && rawResp[i + 3u] == '\n')
        {
            const u32 bodyOff = i + 4u;
            if (outStatus != nullptr)
                *outStatus = status;
            if (outBody != nullptr)
                *outBody = rawResp + bodyOff;
            if (outBodyLen != nullptr)
                *outBodyLen = rawLen - bodyOff;
            return true;
        }
    }
    return false;
}

AssistantReplyEnd AssistantHttpReplyEnd(const char* rawResp, u32 rawLen)
{
    u32 head = 0u; // length of the header section
    for (u32 i = 0u; rawResp != nullptr && i + 3u < rawLen && head == 0u; ++i)
    {
        if (rawResp[i] == '\r' && rawResp[i + 1u] == '\n' && rawResp[i + 2u] == '\r' && rawResp[i + 3u] == '\n')
            head = i + 4u;
    }
    if (head == 0u)
        return AssistantReplyEnd::NotYet;

    bool chunked = false;
    bool sized = false;
    duetos::u64 want = 0u;
    for (u32 line = 0u; line < head;)
    {
        u32 end = line; // the header section ends in '\n'
        while (rawResp[end] != '\n')
            ++end;
        if (IsHeaderLine(rawResp + line, end - line, "transfer-encoding:"))
            chunked = true;
        if (IsHeaderLine(rawResp + line, end - line, "content-length:"))
        {
            constexpr u32 kNameLen = 15u;
            const duetos::u64 value = ParseReplyLength(rawResp + line + kNameLen, end - line - kNameLen);
            want = (!sized || value == want) ? value : kUnreadableLength;
            sized = true;
        }
        line = end + 1u;
    }

    if (chunked)
    {
        static constexpr char kLastChunk[] = "\r\n0\r\n\r\n";
        constexpr u32 kLast = sizeof(kLastChunk) - 1u;
        if (rawLen < head + kLast)
            return AssistantReplyEnd::NotYet;
        for (u32 i = 0u; i < kLast; ++i)
        {
            if (rawResp[rawLen - kLast + i] != kLastChunk[i])
                return AssistantReplyEnd::NotYet;
        }
        return AssistantReplyEnd::Complete;
    }
    if (sized)
        return (rawLen - head >= want) ? AssistantReplyEnd::Complete : AssistantReplyEnd::NotYet;
    return AssistantReplyEnd::AtClose;
}

bool AssistantExtractLlmReplyText(const char* jsonResp, u32 jsonLen, char* outReply, u32 outCap)
{
    if (outReply == nullptr || outCap == 0u)
        return false;
    outReply[0] = '\0';
    if (jsonResp == nullptr || jsonLen == 0u)
        return false;
    if (ExtractJsonStringField(jsonResp, jsonLen, "text", outReply, outCap))
        return true;
    return ExtractJsonStringField(jsonResp, jsonLen, "content", outReply, outCap);
}

bool AssistantRemoteConfigure(const AssistantSecretRecord& rec, RemoteLlmTransport transport, void* ctx)
{
    if (!ValidateSecretRecord(rec) || transport == nullptr)
        return false;
    const auto irq = duetos::sync::SpinLockAcquire(g_remote_lock);
    WipeRemoteLocked();
    for (u32 i = 0u; i < rec.apiKeyLen; ++i)
        g_remote.apiKey[i] = rec.apiKey[i];
    g_remote.apiKey[rec.apiKeyLen] = '\0';
    g_remote.apiKeyLen = rec.apiKeyLen;
    g_remote.apiKeyLoaded = true;
    CopyStr(g_remote.endpointUrl, kAssistantEndpointMax, rec.endpointUrl);
    CopyStr(g_remote.model, kAssistantModelMax, rec.model);
    g_remote.transport = transport;
    g_remote.transportCtx = ctx;
    g_remote.configured = true;
    duetos::sync::SpinLockRelease(g_remote_lock, irq);
    return true;
}

bool AssistantRemoteConfigureFromSealed(const u8* envelope, u32 envLen, const char* passphrase, u32 passLen,
                                        RemoteLlmTransport transport, void* ctx)
{
    if (transport == nullptr)
        return false;
    AssistantApiKeyBuffer tmpKey{};
    char ep[kAssistantEndpointMax] = {};
    char mdl[kAssistantModelMax] = {};
    if (!AssistantUnsealApiKey(envelope, envLen, passphrase, passLen, &tmpKey, ep, sizeof(ep), mdl, sizeof(mdl)))
        return false;

    AssistantSecretRecord rec{};
    duetos::crypto::ScopeWipe wipeRec(&rec, sizeof(rec));
    for (u32 i = 0u; i < tmpKey.len; ++i)
        rec.apiKey[i] = tmpKey.key[i];
    rec.apiKey[tmpKey.len] = '\0';
    rec.apiKeyLen = tmpKey.len;
    CopyStr(rec.endpointUrl, kAssistantEndpointMax, ep);
    CopyStr(rec.model, kAssistantModelMax, mdl);
    return AssistantRemoteConfigure(rec, transport, ctx);
}

void AssistantRemoteTeardown()
{
    const auto irq = duetos::sync::SpinLockAcquire(g_remote_lock);
    WipeRemoteLocked();
    duetos::sync::SpinLockRelease(g_remote_lock, irq);
}

bool AssistantRemoteIsConfigured()
{
    const auto irq = duetos::sync::SpinLockAcquire(g_remote_lock);
    const bool ok = g_remote.configured && g_remote.apiKeyLoaded && g_remote.transport != nullptr;
    duetos::sync::SpinLockRelease(g_remote_lock, irq);
    return ok;
}

bool AssistantRemoteQuery(const char* userMsg, char* out, u32 cap)
{
    if (out == nullptr || cap == 0u)
        return false;
    out[0] = '\0';
    if (userMsg == nullptr || userMsg[0] == '\0')
        return false;

    // Snapshot credentials and transport under g_remote_lock into local wiped
    // buffers so concurrent Configure / Teardown never tears the key or nulls
    // the function pointer mid-call. Callers passing a non-null transportCtx
    // must keep it alive until queries quiesce.
    char localKey[kAssistantApiKeyMax] = {};
    u32 localKeyLen = 0u;
    char localEndpoint[kAssistantEndpointMax] = {};
    char localModel[kAssistantModelMax] = {};
    duetos::crypto::ScopeWipe wipeKey(localKey, sizeof(localKey));
    duetos::crypto::ScopeWipe wipeEp(localEndpoint, sizeof(localEndpoint));
    duetos::crypto::ScopeWipe wipeModel(localModel, sizeof(localModel));
    RemoteLlmTransport transport = nullptr;
    void* transportCtx = nullptr;
    duetos::u64 startEpoch = 0u;
    {
        const auto irq = duetos::sync::SpinLockAcquire(g_remote_lock);
        if (!g_remote.configured || !g_remote.apiKeyLoaded || g_remote.transport == nullptr)
        {
            duetos::sync::SpinLockRelease(g_remote_lock, irq);
            return false;
        }
        localKeyLen = g_remote.apiKeyLen;
        for (u32 i = 0u; i < localKeyLen && i + 1u < sizeof(localKey); ++i)
            localKey[i] = g_remote.apiKey[i];
        localKey[localKeyLen] = '\0';
        CopyStr(localEndpoint, sizeof(localEndpoint), g_remote.endpointUrl);
        CopyStr(localModel, sizeof(localModel), g_remote.model);
        transport = g_remote.transport;
        transportCtx = g_remote.transportCtx;
        startEpoch = g_remote.configEpoch;
        duetos::sync::SpinLockRelease(g_remote_lock, irq);
    }

    char reqJson[kAssistantJsonReqCap] = {};
    u32 reqJsonLen = 0u;
    if (!AssistantBuildLlmRequestJson(localModel, userMsg, reqJson, sizeof(reqJson), &reqJsonLen))
        return false;

    RemoteLlmRequest req{};
    req.url = localEndpoint;
    req.apiKey = localKey;
    req.apiKeyLen = localKeyLen;
    req.bodyJson = reqJson;
    req.bodyLen = reqJsonLen;

    char respBuf[4096] = {};
    duetos::crypto::ScopeWipe wipeResp(respBuf, sizeof(respBuf));
    u32 respLen = 0u;
    u32 httpStatus = 0u;
    if (!transport(req, respBuf, sizeof(respBuf), &respLen, &httpStatus, transportCtx))
        return false;
    {
        const auto irq = duetos::sync::SpinLockAcquire(g_remote_lock);
        const bool stillCurrent = g_remote.configured && g_remote.configEpoch == startEpoch;
        duetos::sync::SpinLockRelease(g_remote_lock, irq);
        if (!stillCurrent)
            return false;
    }
    if (httpStatus < 200u || httpStatus >= 300u || respLen == 0u)
        return false;

    return AssistantExtractLlmReplyText(respBuf, respLen, out, cap);
}

} // namespace duetos::apps::browser
