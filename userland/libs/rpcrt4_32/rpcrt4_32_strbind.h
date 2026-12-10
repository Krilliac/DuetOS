/*
 * userland/libs/rpcrt4_32/rpcrt4_32_strbind.h
 *
 * Freestanding pure logic for rpcrt4's string surface: UUID <->
 * "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (lower-case, as
 * UuidToString writes it) and string bindings
 * "[ObjUuid@]ProtSeq:NetworkAddr[[Endpoint][,Options]]". Bounded,
 * allocation-free, C that also compiles as C++ for the hosted tests.
 * Only ncacn_ip_tcp is a supported protocol sequence; a well-formed
 * binding naming another one is RPC_S_PROTSEQ_NOT_SUPPORTED, a
 * malformed one RPC_S_INVALID_STRING_BINDING. Backslash escapes are
 * not supported and are rejected as malformed.
 */

#ifndef DUETOS_RPCRT4_32_STRBIND_H
#define DUETOS_RPCRT4_32_STRBIND_H

#include "rpcrt4_32_ndr.h"

#define RPC32_STRB_PROTSEQ_MAX 32u
#define RPC32_STRB_ADDR_MAX 128u
#define RPC32_STRB_EP_MAX 16u

static inline int RpcHexVal(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (c - 'A');
    return -1;
}

/* Exactly 36 characters in the 8-4-4-4-12 layout. Returns 1 on success. */
static inline int RpcUuidParseA(const char* s, RpcUuid* u)
{
    unsigned char b[16];
    unsigned bi = 0;
    for (unsigned i = 0; i < 36; ++i)
    {
        if (i == 8 || i == 13 || i == 18 || i == 23)
        {
            if (s[i] != '-')
                return 0;
            continue;
        }
        const int hi = RpcHexVal(s[i]);
        if (hi < 0)
            return 0;
        const int lo = RpcHexVal(s[i + 1]);
        if (lo < 0)
            return 0;
        b[bi++] = (unsigned char)((hi << 4) | lo);
        ++i;
    }
    if (s[36] != '\0')
        return 0;
    u->Data1 = ((unsigned)b[0] << 24) | ((unsigned)b[1] << 16) | ((unsigned)b[2] << 8) | (unsigned)b[3];
    u->Data2 = (unsigned short)(((unsigned)b[4] << 8) | (unsigned)b[5]);
    u->Data3 = (unsigned short)(((unsigned)b[6] << 8) | (unsigned)b[7]);
    for (unsigned i = 0; i < 8; ++i)
        u->Data4[i] = b[8 + i];
    return 1;
}

/* out receives 36 characters + NUL. */
static inline void RpcUuidFormatA(const RpcUuid* u, char* out)
{
    static const char kHex[] = "0123456789abcdef";
    unsigned char b[16];
    b[0] = (unsigned char)(u->Data1 >> 24);
    b[1] = (unsigned char)(u->Data1 >> 16);
    b[2] = (unsigned char)(u->Data1 >> 8);
    b[3] = (unsigned char)u->Data1;
    b[4] = (unsigned char)(u->Data2 >> 8);
    b[5] = (unsigned char)u->Data2;
    b[6] = (unsigned char)(u->Data3 >> 8);
    b[7] = (unsigned char)u->Data3;
    for (unsigned i = 0; i < 8; ++i)
        b[8 + i] = u->Data4[i];
    unsigned o = 0;
    for (unsigned i = 0; i < 16; ++i)
    {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out[o++] = '-';
        out[o++] = kHex[b[i] >> 4];
        out[o++] = kHex[b[i] & 0xFu];
    }
    out[o] = '\0';
}

typedef struct RpcStrBinding
{
    int has_obj;
    RpcUuid obj;
    char protseq[RPC32_STRB_PROTSEQ_MAX];
    char addr[RPC32_STRB_ADDR_MAX];
    char endpoint[RPC32_STRB_EP_MAX];
} RpcStrBinding;

static inline int RpcStrEq(const char* a, const char* b)
{
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

/* Copy s[from, to) into out (cap incl. NUL). Returns 0 if too long. */
static inline int RpcStrSlice(const char* s, unsigned from, unsigned to, char* out, unsigned cap)
{
    if (to - from + 1u > cap)
        return 0;
    for (unsigned i = from; i < to; ++i)
        out[i - from] = s[i];
    out[to - from] = '\0';
    return 1;
}

/* Decimal TCP port 1..65535. */
static inline int RpcParsePort(const char* s, unsigned* port)
{
    unsigned v = 0;
    unsigned n = 0;
    for (; s[n] != '\0'; ++n)
    {
        if (s[n] < '0' || s[n] > '9' || n >= 5)
            return 0;
        v = v * 10u + (unsigned)(s[n] - '0');
    }
    if (n == 0 || v == 0 || v > 0xFFFFu)
        return 0;
    *port = v;
    return 1;
}

static inline unsigned RpcParseStringBinding(const char* s, RpcStrBinding* b)
{
    RpcMemZero(b, (unsigned)sizeof(*b));
    if (s == 0)
        return RPC32_S_INVALID_STRING_BINDING;
    unsigned i = 0;
    unsigned len = 0;
    while (s[len] != '\0')
    {
        if (s[len] == '\\' || ++len > 512u)
            return RPC32_S_INVALID_STRING_BINDING;
    }
    unsigned at = len;
    for (unsigned k = 0; k < len; ++k)
    {
        if (s[k] == '@')
        {
            at = k;
            break;
        }
        if (s[k] == ':')
            break;
    }
    if (at < len)
    {
        char tmp[37];
        if (at != 36 || !RpcStrSlice(s, 0, at, tmp, (unsigned)sizeof(tmp)) || !RpcUuidParseA(tmp, &b->obj))
            return RPC32_S_INVALID_STRING_UUID;
        b->has_obj = !RpcUuidIsNil(&b->obj);
        i = at + 1u;
    }
    unsigned colon = i;
    while (colon < len && s[colon] != ':')
        ++colon;
    if (colon == len || colon == i)
        return RPC32_S_INVALID_STRING_BINDING;
    if (!RpcStrSlice(s, i, colon, b->protseq, RPC32_STRB_PROTSEQ_MAX))
        return RPC32_S_INVALID_STRING_BINDING;
    unsigned lb = colon + 1u;
    while (lb < len && s[lb] != '[')
        ++lb;
    if (!RpcStrSlice(s, colon + 1u, lb, b->addr, RPC32_STRB_ADDR_MAX))
        return RPC32_S_INVALID_STRING_BINDING;
    if (lb < len)
    {
        if (s[len - 1u] != ']')
            return RPC32_S_INVALID_STRING_BINDING;
        unsigned ep_end = lb + 1u;
        while (ep_end < len - 1u && s[ep_end] != ',')
            ++ep_end;
        unsigned ep_begin = lb + 1u;
        /* "endpoint=135" is accepted as well as the bare "135". */
        if (ep_end - ep_begin > 9u && s[ep_begin] == 'e')
        {
            static const char kKey[] = "endpoint=";
            unsigned k = 0;
            while (k < 9u && s[ep_begin + k] == kKey[k])
                ++k;
            if (k == 9u)
                ep_begin += 9u;
        }
        if (!RpcStrSlice(s, ep_begin, ep_end, b->endpoint, RPC32_STRB_EP_MAX))
            return RPC32_S_INVALID_ENDPOINT_FORMAT;
    }
    if (!RpcStrEq(b->protseq, "ncacn_ip_tcp"))
        return RPC32_S_PROTSEQ_NOT_SUPPORTED;
    unsigned port = 0;
    if (b->endpoint[0] != '\0' && !RpcParsePort(b->endpoint, &port))
        return RPC32_S_INVALID_ENDPOINT_FORMAT;
    return RPC32_S_OK;
}

/* Compose "[obj@]protseq:addr[[endpoint][,options]]" into out (or just
 * size it when out == NULL). Returns the length excluding NUL, or 0
 * when cap is too small. NULL components are omitted. */
static inline unsigned RpcComposeStringBinding(const char* obj, const char* protseq, const char* addr, const char* ep,
                                               const char* opts, char* out, unsigned cap)
{
    unsigned n = 0;
    const char* parts[6];
    unsigned np = 0;
    const int has_obj = obj != 0 && obj[0] != '\0';
    const int has_ep = ep != 0 && ep[0] != '\0';
    const int has_opts = opts != 0 && opts[0] != '\0';
    if (has_obj)
    {
        parts[np++] = obj;
        parts[np++] = "@";
    }
    parts[np++] = (protseq != 0) ? protseq : "";
    parts[np++] = ":";
    parts[np++] = (addr != 0) ? addr : "";
    for (unsigned p = 0; p < np; ++p)
    {
        for (const char* c = parts[p]; *c != '\0'; ++c)
        {
            if (out != 0)
            {
                if (n + 1u >= cap)
                    return 0;
                out[n] = *c;
            }
            ++n;
        }
    }
    if (has_ep || has_opts)
    {
        const char* tail[4];
        unsigned nt = 0;
        tail[nt++] = "[";
        if (has_ep)
            tail[nt++] = ep;
        if (has_opts)
        {
            tail[nt++] = ",";
            tail[nt++] = opts;
        }
        for (unsigned p = 0; p <= nt; ++p)
        {
            const char* c = (p < nt) ? tail[p] : "]";
            for (; *c != '\0'; ++c)
            {
                if (out != 0)
                {
                    if (n + 1u >= cap)
                        return 0;
                    out[n] = *c;
                }
                ++n;
            }
        }
    }
    if (out != 0)
    {
        if (n >= cap)
            return 0;
        out[n] = '\0';
    }
    return n;
}

#endif /* DUETOS_RPCRT4_32_STRBIND_H */
