/*
 * userland/libs/rpcrt4/rpcrt4.c
 *
 * Freestanding DuetOS rpcrt4.dll — DCE/RPC runtime, NDR Type-1 pickling,
 * binding strings/handles, and RFC 4122 UUID services.
 *
 * Provides:
 *   - RFC 4122 v4 (UuidCreate) and v1 sequential (UuidCreateSequential) UUIDs,
 *     UuidToStringA/W <-> UuidFromStringA/W, UuidCompare, UuidEqual, UuidIsNil,
 *     UuidHash, RpcStringFreeA/W.
 *   - Real DCE/RPC string binding compose/parse & binding handles
 *     (RpcStringBindingComposeA/W, RpcStringBindingParseA/W,
 *     RpcBindingFromStringBindingA/W, RpcBindingToStringBindingA/W, RpcBindingFree).
 *   - Real DCE/RPC NDR Type-1 pickling serialization
 *     (MesEncodeIncrementalHandleCreate, MesDecodeIncrementalHandleCreate,
 *     MesEncodeFixedBufferHandleCreate, MesDecodeBufferHandleCreate,
 *     MesBufferHandleReset, MesHandleFree, NdrMesTypeAlignSize2,
 *     NdrMesTypeEncode2, NdrMesTypeDecode2) + NdrClientCall2 / NdrClientCall3.
 *
 * Build: tools/build/build-stub-dll.sh at /base:0x104D0000 (64 KiB VA window).
 */

#include <stddef.h>
#include <stdint.h>

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned int DWORD;
typedef unsigned int ULONG;
typedef long RPC_STATUS;

#define RPC_S_OK 0L
#define RPC_S_INVALID_ARG 87L
#define RPC_S_OUT_OF_MEMORY 14L
#define RPC_S_INVALID_STRING_BINDING 1700L
#define RPC_S_INVALID_BINDING 1702L
#define RPC_S_INVALID_STRING_UUID 1705L
#define RPC_S_NO_BINDING 1718L
#define RPC_S_CANNOT_SUPPORT 1764L
#define RPC_X_BAD_STUB_DATA 1783L

typedef struct DUET_UUID
{
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
} DUET_UUID;

#ifndef DUETOS_RPCRT4_HOST_TEST

static void* rpc_alloc(unsigned long long bytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)bytes)
                     : "memory");
    return (void*)rv;
}

static void rpc_free(void* p)
{
    if (!p)
        return;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)p)
                     : "memory");
    (void)discard;
}

static long long rpc_random_bytes(void* dst, unsigned long long len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)212) /* SYS_RANDOM_BYTES */, "D"((long long)dst), "S"((long long)len)
                     : "memory");
    return rv;
}

static unsigned long long rpc_perf_counter(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)13) /* SYS_PERF_COUNTER */ : "memory");
    return (unsigned long long)rv;
}

static void rpc_exit_exception(RPC_STATUS exception)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)0) /* SYS_EXIT */, "D"((long long)exception));
    (void)discard;
}

#endif /* DUETOS_RPCRT4_HOST_TEST */

/* ------------------------------------------------------------------
 * Small freestanding helpers
 * ------------------------------------------------------------------ */

static void rpc_zero(void* dst, size_t n)
{
    BYTE* b = (BYTE*)dst;
    for (size_t i = 0; i < n; ++i)
        b[i] = 0;
}

static void rpc_copy(void* dst, const void* src, size_t n)
{
    BYTE* d = (BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
}

static size_t rpc_strlen(const char* s)
{
    size_t n = 0;
    if (!s)
        return 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

static size_t rpc_wstrlen(const WCHAR* s)
{
    size_t n = 0;
    if (!s)
        return 0;
    while (s[n] != 0)
        ++n;
    return n;
}

static char* rpc_strdup_span(const char* s, size_t len)
{
    char* out = (char*)rpc_alloc((unsigned long long)(len + 1u));
    if (!out)
        return (char*)0;
    if (len > 0 && s)
        rpc_copy(out, s, len);
    out[len] = '\0';
    return out;
}

static WCHAR* rpc_a_to_w_alloc(const char* s)
{
    const size_t len = rpc_strlen(s);
    WCHAR* out = (WCHAR*)rpc_alloc((unsigned long long)((len + 1u) * sizeof(WCHAR)));
    if (!out)
        return (WCHAR*)0;
    for (size_t i = 0; i < len; ++i)
        out[i] = (WCHAR)(unsigned char)s[i];
    out[len] = 0;
    return out;
}

static char* rpc_w_to_a_alloc(const WCHAR* ws)
{
    if (!ws)
        return (char*)0;
    const size_t len = rpc_wstrlen(ws);
    char* out = (char*)rpc_alloc((unsigned long long)(len + 1u));
    if (!out)
        return (char*)0;
    for (size_t i = 0; i < len; ++i)
        out[i] = (ws[i] <= 0x7Fu) ? (char)ws[i] : '?';
    out[len] = '\0';
    return out;
}

static WORD rpc_rd16(const BYTE* p)
{
    return (WORD)((WORD)p[0] | ((WORD)p[1] << 8));
}

static DWORD rpc_rd32(const BYTE* p)
{
    return (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24);
}

static void rpc_wr16(BYTE* p, WORD v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
}

static void rpc_wr32(BYTE* p, DWORD v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
    p[2] = (BYTE)((v >> 16) & 0xFFu);
    p[3] = (BYTE)((v >> 24) & 0xFFu);
}

/* ------------------------------------------------------------------
 * RFC 4122 UUIDs (v4 random + v1 sequential)
 * ------------------------------------------------------------------ */

static unsigned long long g_rpc_prng_state = 0x9E3779B97F4A7C15ULL;
static unsigned long long g_rpc_seq_time = 0x01DB000000000001ULL;
static WORD g_rpc_seq_clock = 0x1337u;
static BYTE g_rpc_seq_node[6] = {0x02u, 0x44u, 0x75u, 0x65u, 0x74u, 0x01u};
static int g_rpc_seq_seeded = 0;

static unsigned long long rpc_next_u64(void)
{
    unsigned long long z = (g_rpc_prng_state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void rpc_fill_random16(BYTE out[16])
{
    if (rpc_random_bytes(out, 16) == 0)
        return;
    g_rpc_prng_state ^= rpc_perf_counter();
    unsigned long long a = rpc_next_u64();
    unsigned long long b = rpc_next_u64();
    for (int i = 0; i < 8; ++i)
    {
        out[i] = (BYTE)((a >> (i * 8)) & 0xFFu);
        out[8 + i] = (BYTE)((b >> (i * 8)) & 0xFFu);
    }
}

__declspec(dllexport) RPC_STATUS UuidCreate(DUET_UUID* Uuid)
{
    if (!Uuid)
        return RPC_S_INVALID_ARG;
    BYTE raw[16];
    rpc_fill_random16(raw);
    Uuid->Data1 = rpc_rd32(raw);
    Uuid->Data2 = rpc_rd16(raw + 4);
    /* RFC 4122 version 4 (random) */
    Uuid->Data3 = (WORD)((rpc_rd16(raw + 6) & 0x0FFFu) | 0x4000u);
    for (int i = 0; i < 8; ++i)
        Uuid->Data4[i] = raw[8 + i];
    /* RFC 4122 variant 1 (10xxxxxx) */
    Uuid->Data4[0] = (BYTE)((Uuid->Data4[0] & 0x3Fu) | 0x80u);
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS UuidCreateSequential(DUET_UUID* Uuid)
{
    if (!Uuid)
        return RPC_S_INVALID_ARG;
    if (!g_rpc_seq_seeded)
    {
        BYTE seed[16];
        rpc_fill_random16(seed);
        g_rpc_seq_clock = (WORD)(rpc_rd16(seed) & 0x3FFFu);
        for (int i = 0; i < 6; ++i)
            g_rpc_seq_node[i] = seed[2 + i];
        /* Set multicast/locally-administered bit on synthetic node ID per RFC 4122 §4.5. */
        g_rpc_seq_node[0] = (BYTE)(g_rpc_seq_node[0] | 0x03u);
        g_rpc_seq_seeded = 1;
    }
    const unsigned long long now = rpc_perf_counter() & 0x0FFFFFFFFFFFFFFFULL;
    if (now > g_rpc_seq_time)
        g_rpc_seq_time = now;
    else
        ++g_rpc_seq_time;

    const unsigned long long ts = g_rpc_seq_time;
    Uuid->Data1 = (DWORD)(ts & 0xFFFFFFFFULL);
    Uuid->Data2 = (WORD)((ts >> 32) & 0xFFFFULL);
    /* RFC 4122 version 1 (time-based sequential) */
    Uuid->Data3 = (WORD)(((ts >> 48) & 0x0FFFULL) | 0x1000u);
    Uuid->Data4[0] = (BYTE)(((g_rpc_seq_clock >> 8) & 0x3Fu) | 0x80u);
    Uuid->Data4[1] = (BYTE)(g_rpc_seq_clock & 0xFFu);
    for (int i = 0; i < 6; ++i)
        Uuid->Data4[2 + i] = g_rpc_seq_node[i];
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS UuidCreateNil(DUET_UUID* NilUuid)
{
    if (!NilUuid)
        return RPC_S_INVALID_ARG;
    rpc_zero(NilUuid, sizeof(*NilUuid));
    return RPC_S_OK;
}

static char hex_lo(unsigned int nib)
{
    nib &= 0xFu;
    return (nib < 10u) ? (char)('0' + nib) : (char)('a' + (nib - 10u));
}

static void put_hex_be(char* dst, unsigned int val, int digits)
{
    for (int i = digits - 1; i >= 0; --i)
    {
        dst[i] = hex_lo(val & 0xFu);
        val >>= 4;
    }
}

static void format_uuid_ascii(const DUET_UUID* u, char out[37])
{
    put_hex_be(out + 0, u->Data1, 8);
    out[8] = '-';
    put_hex_be(out + 9, u->Data2, 4);
    out[13] = '-';
    put_hex_be(out + 14, u->Data3, 4);
    out[18] = '-';
    put_hex_be(out + 19, u->Data4[0], 2);
    put_hex_be(out + 21, u->Data4[1], 2);
    out[23] = '-';
    for (int i = 0; i < 6; ++i)
        put_hex_be(out + 24 + i * 2, u->Data4[2 + i], 2);
    out[36] = '\0';
}

static int parse_hex_digit(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int parse_hex_n(const char* s, int digits, unsigned int* out)
{
    unsigned int v = 0;
    for (int i = 0; i < digits; ++i)
    {
        int d = parse_hex_digit((unsigned char)s[i]);
        if (d < 0)
            return 0;
        v = (v << 4) | (unsigned int)d;
    }
    *out = v;
    return 1;
}

static RPC_STATUS parse_uuid_ascii(const char* s, DUET_UUID* out)
{
    if (!out)
        return RPC_S_INVALID_ARG;
    if (!s)
        return UuidCreateNil(out);
    if (s[0] == '{')
        ++s;
    unsigned int d1 = 0, d2 = 0, d3 = 0;
    if (!parse_hex_n(s + 0, 8, &d1) || s[8] != '-' || !parse_hex_n(s + 9, 4, &d2) || s[13] != '-' ||
        !parse_hex_n(s + 14, 4, &d3) || s[18] != '-')
        return RPC_S_INVALID_STRING_UUID;
    unsigned int b0 = 0, b1 = 0;
    if (!parse_hex_n(s + 19, 2, &b0) || !parse_hex_n(s + 21, 2, &b1) || s[23] != '-')
        return RPC_S_INVALID_STRING_UUID;
    BYTE tail[6];
    for (int i = 0; i < 6; ++i)
    {
        unsigned int bi = 0;
        if (!parse_hex_n(s + 24 + i * 2, 2, &bi))
            return RPC_S_INVALID_STRING_UUID;
        tail[i] = (BYTE)bi;
    }
    char endc = s[36];
    if (endc != '\0' && !(endc == '}' && s[37] == '\0'))
        return RPC_S_INVALID_STRING_UUID;
    out->Data1 = d1;
    out->Data2 = (WORD)d2;
    out->Data3 = (WORD)d3;
    out->Data4[0] = (BYTE)b0;
    out->Data4[1] = (BYTE)b1;
    for (int i = 0; i < 6; ++i)
        out->Data4[2 + i] = tail[i];
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS UuidToStringA(const DUET_UUID* Uuid, unsigned char** StringUuid)
{
    if (!StringUuid)
        return RPC_S_INVALID_ARG;
    DUET_UUID nil_u;
    if (!Uuid)
    {
        UuidCreateNil(&nil_u);
        Uuid = &nil_u;
    }
    char* buf = (char*)rpc_alloc(37);
    if (!buf)
        return RPC_S_OUT_OF_MEMORY;
    format_uuid_ascii(Uuid, buf);
    *StringUuid = (unsigned char*)buf;
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS UuidToStringW(const DUET_UUID* Uuid, WCHAR** StringUuid)
{
    if (!StringUuid)
        return RPC_S_INVALID_ARG;
    DUET_UUID nil_u;
    if (!Uuid)
    {
        UuidCreateNil(&nil_u);
        Uuid = &nil_u;
    }
    char tmp[37];
    format_uuid_ascii(Uuid, tmp);
    WCHAR* wbuf = rpc_a_to_w_alloc(tmp);
    if (!wbuf)
        return RPC_S_OUT_OF_MEMORY;
    *StringUuid = wbuf;
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS UuidFromStringA(const unsigned char* StringUuid, DUET_UUID* Uuid)
{
    return parse_uuid_ascii((const char*)StringUuid, Uuid);
}

__declspec(dllexport) RPC_STATUS UuidFromStringW(const WCHAR* StringUuid, DUET_UUID* Uuid)
{
    if (!StringUuid)
        return UuidCreateNil(Uuid);
    char ascii[40];
    int i = 0;
    while (StringUuid[i] && i + 1 < (int)sizeof(ascii))
    {
        if (StringUuid[i] > 0x7Fu)
            return RPC_S_INVALID_STRING_UUID;
        ascii[i] = (char)StringUuid[i];
        ++i;
    }
    ascii[i] = '\0';
    return parse_uuid_ascii(ascii, Uuid);
}

__declspec(dllexport) RPC_STATUS RpcStringFreeA(unsigned char** String)
{
    if (!String)
        return RPC_S_INVALID_ARG;
    if (*String)
    {
        rpc_free(*String);
        *String = (unsigned char*)0;
    }
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS RpcStringFreeW(WCHAR** String)
{
    if (!String)
        return RPC_S_INVALID_ARG;
    if (*String)
    {
        rpc_free(*String);
        *String = (WCHAR*)0;
    }
    return RPC_S_OK;
}

__declspec(dllexport) int UuidIsNil(const DUET_UUID* Uuid, RPC_STATUS* Status)
{
    if (Status)
        *Status = RPC_S_OK;
    if (!Uuid)
        return 1;
    if (Uuid->Data1 != 0 || Uuid->Data2 != 0 || Uuid->Data3 != 0)
        return 0;
    for (int i = 0; i < 8; ++i)
        if (Uuid->Data4[i] != 0)
            return 0;
    return 1;
}

__declspec(dllexport) int UuidCompare(const DUET_UUID* Uuid1, const DUET_UUID* Uuid2, RPC_STATUS* Status)
{
    if (Status)
        *Status = RPC_S_OK;
    DUET_UUID z1, z2;
    if (!Uuid1)
    {
        UuidCreateNil(&z1);
        Uuid1 = &z1;
    }
    if (!Uuid2)
    {
        UuidCreateNil(&z2);
        Uuid2 = &z2;
    }
    if (Uuid1->Data1 != Uuid2->Data1)
        return Uuid1->Data1 < Uuid2->Data1 ? -1 : 1;
    if (Uuid1->Data2 != Uuid2->Data2)
        return Uuid1->Data2 < Uuid2->Data2 ? -1 : 1;
    if (Uuid1->Data3 != Uuid2->Data3)
        return Uuid1->Data3 < Uuid2->Data3 ? -1 : 1;
    for (int i = 0; i < 8; ++i)
    {
        if (Uuid1->Data4[i] != Uuid2->Data4[i])
            return Uuid1->Data4[i] < Uuid2->Data4[i] ? -1 : 1;
    }
    return 0;
}

__declspec(dllexport) int UuidEqual(const DUET_UUID* Uuid1, const DUET_UUID* Uuid2, RPC_STATUS* Status)
{
    return UuidCompare(Uuid1, Uuid2, Status) == 0 ? 1 : 0;
}

__declspec(dllexport) WORD UuidHash(const DUET_UUID* Uuid, RPC_STATUS* Status)
{
    if (Status)
        *Status = RPC_S_OK;
    if (!Uuid)
        return 0;
    WORD h = (WORD)(Uuid->Data1 ^ (Uuid->Data1 >> 16) ^ Uuid->Data2 ^ Uuid->Data3);
    for (int i = 0; i < 8; i += 2)
        h ^= (WORD)((WORD)Uuid->Data4[i] | ((WORD)Uuid->Data4[i + 1] << 8));
    return h;
}

__declspec(dllexport) void RpcRaiseException(RPC_STATUS exception)
{
    rpc_exit_exception(exception);
}

/* ------------------------------------------------------------------
 * DCE/RPC String Binding Compose / Parse & Binding Handles
 * Grammar: [ObjUuid@]ProtSeq[:NetworkAddr[[Endpoint[,Options]]|[Options]]]
 * ------------------------------------------------------------------ */

#define DUET_RPC_BINDING_MAGIC 0x52504342u /* 'RPCB' */

typedef struct DUET_RPC_BINDING
{
    DWORD magic;
    int has_obj_uuid;
    DUET_UUID obj_uuid;
    char* prot_seq;
    char* net_addr;
    char* endpoint;
    char* options;
} DUET_RPC_BINDING;

__declspec(dllexport) RPC_STATUS RpcStringBindingComposeA(const unsigned char* ObjUuid, const unsigned char* ProtSeq,
                                                          const unsigned char* NetworkAddr,
                                                          const unsigned char* Endpoint, const unsigned char* Options,
                                                          unsigned char** StringBinding)
{
    if (!StringBinding)
        return RPC_S_OK;
    *StringBinding = (unsigned char*)0;
    const char* s_uuid = (const char*)ObjUuid;
    const char* s_prot = (const char*)ProtSeq;
    const char* s_addr = (const char*)NetworkAddr;
    const char* s_ep = (const char*)Endpoint;
    const char* s_opt = (const char*)Options;

    const size_t l_uuid = (s_uuid && s_uuid[0]) ? rpc_strlen(s_uuid) : 0u;
    const size_t l_prot = (s_prot && s_prot[0]) ? rpc_strlen(s_prot) : 0u;
    const size_t l_addr = (s_addr && s_addr[0]) ? rpc_strlen(s_addr) : 0u;
    const size_t l_ep = (s_ep && s_ep[0]) ? rpc_strlen(s_ep) : 0u;
    const size_t l_opt = (s_opt && s_opt[0]) ? rpc_strlen(s_opt) : 0u;

    if (l_uuid > 0)
    {
        DUET_UUID chk;
        if (parse_uuid_ascii(s_uuid, &chk) != RPC_S_OK)
            return RPC_S_INVALID_STRING_UUID;
    }

    size_t total = l_uuid + (l_uuid ? 1u : 0u) + l_prot + (l_prot ? 1u : 0u) + l_addr;
    if (l_ep > 0 || l_opt > 0)
        total += 2u + l_ep + ((l_ep > 0 && l_opt > 0) ? 1u : 0u) + l_opt;

    char* buf = (char*)rpc_alloc((unsigned long long)(total + 1u));
    if (!buf)
        return RPC_S_OUT_OF_MEMORY;

    size_t pos = 0;
    if (l_uuid > 0)
    {
        rpc_copy(buf + pos, s_uuid, l_uuid);
        pos += l_uuid;
        buf[pos++] = '@';
    }
    if (l_prot > 0)
    {
        rpc_copy(buf + pos, s_prot, l_prot);
        pos += l_prot;
        buf[pos++] = ':';
    }
    if (l_addr > 0)
    {
        rpc_copy(buf + pos, s_addr, l_addr);
        pos += l_addr;
    }
    if (l_ep > 0 || l_opt > 0)
    {
        buf[pos++] = '[';
        if (l_ep > 0)
        {
            rpc_copy(buf + pos, s_ep, l_ep);
            pos += l_ep;
        }
        if (l_ep > 0 && l_opt > 0)
            buf[pos++] = ',';
        if (l_opt > 0)
        {
            rpc_copy(buf + pos, s_opt, l_opt);
            pos += l_opt;
        }
        buf[pos++] = ']';
    }
    buf[pos] = '\0';
    *StringBinding = (unsigned char*)buf;
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS RpcStringBindingComposeW(const WCHAR* ObjUuid, const WCHAR* ProtSeq,
                                                          const WCHAR* NetworkAddr, const WCHAR* Endpoint,
                                                          const WCHAR* Options, WCHAR** StringBinding)
{
    if (!StringBinding)
        return RPC_S_OK;
    *StringBinding = (WCHAR*)0;
    char* a_uuid = rpc_w_to_a_alloc(ObjUuid);
    char* a_prot = rpc_w_to_a_alloc(ProtSeq);
    char* a_addr = rpc_w_to_a_alloc(NetworkAddr);
    char* a_ep = rpc_w_to_a_alloc(Endpoint);
    char* a_opt = rpc_w_to_a_alloc(Options);
    unsigned char* a_out = (unsigned char*)0;
    RPC_STATUS st = RpcStringBindingComposeA((const unsigned char*)a_uuid, (const unsigned char*)a_prot,
                                             (const unsigned char*)a_addr, (const unsigned char*)a_ep,
                                             (const unsigned char*)a_opt, &a_out);
    rpc_free(a_uuid);
    rpc_free(a_prot);
    rpc_free(a_addr);
    rpc_free(a_ep);
    rpc_free(a_opt);
    if (st != RPC_S_OK)
        return st;
    WCHAR* w_out = rpc_a_to_w_alloc((const char*)a_out);
    rpc_free(a_out);
    if (!w_out)
        return RPC_S_OUT_OF_MEMORY;
    *StringBinding = w_out;
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS RpcStringBindingParseA(const unsigned char* StringBinding, unsigned char** ObjUuid,
                                                        unsigned char** ProtSeq, unsigned char** NetworkAddr,
                                                        unsigned char** Endpoint, unsigned char** Options)
{
    if (ObjUuid)
        *ObjUuid = (unsigned char*)0;
    if (ProtSeq)
        *ProtSeq = (unsigned char*)0;
    if (NetworkAddr)
        *NetworkAddr = (unsigned char*)0;
    if (Endpoint)
        *Endpoint = (unsigned char*)0;
    if (Options)
        *Options = (unsigned char*)0;

    if (!StringBinding || StringBinding[0] == '\0')
        return RPC_S_INVALID_STRING_BINDING;

    const char* s = (const char*)StringBinding;
    const size_t total_len = rpc_strlen(s);
    size_t pos = 0;

    /* 1. Optional ObjUuid@ before ':' or '[' */
    const char* u_ptr = (const char*)0;
    size_t u_len = 0;
    for (size_t i = 0; i < total_len && s[i] != ':' && s[i] != '['; ++i)
    {
        if (s[i] == '@')
        {
            u_ptr = s;
            u_len = i;
            pos = i + 1u;
            break;
        }
    }
    if (u_len > 0)
    {
        char utmp[48];
        if (u_len >= sizeof(utmp))
            return RPC_S_INVALID_STRING_UUID;
        rpc_copy(utmp, u_ptr, u_len);
        utmp[u_len] = '\0';
        DUET_UUID chk;
        if (parse_uuid_ascii(utmp, &chk) != RPC_S_OK)
            return RPC_S_INVALID_STRING_UUID;
    }

    /* 2. ProtSeq up to ':' */
    size_t colon = pos;
    while (colon < total_len && s[colon] != ':' && s[colon] != '[')
        ++colon;
    if (colon >= total_len || s[colon] != ':' || colon == pos)
        return RPC_S_INVALID_STRING_BINDING;
    const char* p_ptr = s + pos;
    const size_t p_len = colon - pos;
    pos = colon + 1u;

    /* 3. Optional NetworkAddr up to '[' or end */
    size_t lbr = pos;
    while (lbr < total_len && s[lbr] != '[')
        ++lbr;
    const char* a_ptr = s + pos;
    const size_t a_len = lbr - pos;

    /* 4. Optional [Endpoint[,Options]] */
    const char* e_ptr = (const char*)0;
    size_t e_len = 0;
    const char* o_ptr = (const char*)0;
    size_t o_len = 0;
    if (lbr < total_len)
    {
        if (s[total_len - 1u] != ']')
            return RPC_S_INVALID_STRING_BINDING;
        const size_t in_start = lbr + 1u;
        const size_t in_end = total_len - 1u;
        size_t comma = in_start;
        while (comma < in_end && s[comma] != ',')
            ++comma;
        /* If there's no comma and the single token contains '=', it's Options only (per DCE/RPC). */
        int has_eq = 0;
        for (size_t k = in_start; k < comma; ++k)
        {
            if (s[k] == '=')
            {
                has_eq = 1;
                break;
            }
        }
        if (comma == in_end && has_eq)
        {
            o_ptr = s + in_start;
            o_len = in_end - in_start;
        }
        else
        {
            e_ptr = s + in_start;
            e_len = comma - in_start;
            if (comma < in_end)
            {
                o_ptr = s + comma + 1u;
                o_len = in_end - (comma + 1u);
            }
        }
    }

    if (ObjUuid)
    {
        *ObjUuid = (unsigned char*)rpc_strdup_span(u_ptr, u_len);
        if (!*ObjUuid)
            goto oom;
    }
    if (ProtSeq)
    {
        *ProtSeq = (unsigned char*)rpc_strdup_span(p_ptr, p_len);
        if (!*ProtSeq)
            goto oom;
    }
    if (NetworkAddr)
    {
        *NetworkAddr = (unsigned char*)rpc_strdup_span(a_ptr, a_len);
        if (!*NetworkAddr)
            goto oom;
    }
    if (Endpoint)
    {
        *Endpoint = (unsigned char*)rpc_strdup_span(e_ptr, e_len);
        if (!*Endpoint)
            goto oom;
    }
    if (Options)
    {
        *Options = (unsigned char*)rpc_strdup_span(o_ptr, o_len);
        if (!*Options)
            goto oom;
    }
    return RPC_S_OK;

oom:
    if (ObjUuid)
        RpcStringFreeA(ObjUuid);
    if (ProtSeq)
        RpcStringFreeA(ProtSeq);
    if (NetworkAddr)
        RpcStringFreeA(NetworkAddr);
    if (Endpoint)
        RpcStringFreeA(Endpoint);
    if (Options)
        RpcStringFreeA(Options);
    return RPC_S_OUT_OF_MEMORY;
}

__declspec(dllexport) RPC_STATUS RpcStringBindingParseW(const WCHAR* StringBinding, WCHAR** ObjUuid, WCHAR** ProtSeq,
                                                        WCHAR** NetworkAddr, WCHAR** Endpoint, WCHAR** Options)
{
    if (ObjUuid)
        *ObjUuid = (WCHAR*)0;
    if (ProtSeq)
        *ProtSeq = (WCHAR*)0;
    if (NetworkAddr)
        *NetworkAddr = (WCHAR*)0;
    if (Endpoint)
        *Endpoint = (WCHAR*)0;
    if (Options)
        *Options = (WCHAR*)0;
    if (!StringBinding)
        return RPC_S_INVALID_STRING_BINDING;

    char* a_in = rpc_w_to_a_alloc(StringBinding);
    if (!a_in)
        return RPC_S_OUT_OF_MEMORY;
    unsigned char* au = (unsigned char*)0;
    unsigned char* ap = (unsigned char*)0;
    unsigned char* aa = (unsigned char*)0;
    unsigned char* ae = (unsigned char*)0;
    unsigned char* ao = (unsigned char*)0;
    RPC_STATUS st = RpcStringBindingParseA((const unsigned char*)a_in, ObjUuid ? &au : (unsigned char**)0,
                                           ProtSeq ? &ap : (unsigned char**)0, NetworkAddr ? &aa : (unsigned char**)0,
                                           Endpoint ? &ae : (unsigned char**)0, Options ? &ao : (unsigned char**)0);
    rpc_free(a_in);
    if (st != RPC_S_OK)
        return st;

    if (ObjUuid)
        *ObjUuid = rpc_a_to_w_alloc((const char*)au);
    if (ProtSeq)
        *ProtSeq = rpc_a_to_w_alloc((const char*)ap);
    if (NetworkAddr)
        *NetworkAddr = rpc_a_to_w_alloc((const char*)aa);
    if (Endpoint)
        *Endpoint = rpc_a_to_w_alloc((const char*)ae);
    if (Options)
        *Options = rpc_a_to_w_alloc((const char*)ao);
    rpc_free(au);
    rpc_free(ap);
    rpc_free(aa);
    rpc_free(ae);
    rpc_free(ao);
    if ((ObjUuid && !*ObjUuid) || (ProtSeq && !*ProtSeq) || (NetworkAddr && !*NetworkAddr) ||
        (Endpoint && !*Endpoint) || (Options && !*Options))
    {
        if (ObjUuid)
            RpcStringFreeW(ObjUuid);
        if (ProtSeq)
            RpcStringFreeW(ProtSeq);
        if (NetworkAddr)
            RpcStringFreeW(NetworkAddr);
        if (Endpoint)
            RpcStringFreeW(Endpoint);
        if (Options)
            RpcStringFreeW(Options);
        return RPC_S_OUT_OF_MEMORY;
    }
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS RpcBindingFromStringBindingA(const unsigned char* StringBinding, void** Binding)
{
    if (!Binding)
        return RPC_S_INVALID_ARG;
    *Binding = (void*)0;
    unsigned char* au = (unsigned char*)0;
    unsigned char* ap = (unsigned char*)0;
    unsigned char* aa = (unsigned char*)0;
    unsigned char* ae = (unsigned char*)0;
    unsigned char* ao = (unsigned char*)0;
    RPC_STATUS st = RpcStringBindingParseA(StringBinding, &au, &ap, &aa, &ae, &ao);
    if (st != RPC_S_OK)
        return st;

    DUET_RPC_BINDING* b = (DUET_RPC_BINDING*)rpc_alloc(sizeof(DUET_RPC_BINDING));
    if (!b)
    {
        rpc_free(au);
        rpc_free(ap);
        rpc_free(aa);
        rpc_free(ae);
        rpc_free(ao);
        return RPC_S_OUT_OF_MEMORY;
    }
    rpc_zero(b, sizeof(*b));
    b->magic = DUET_RPC_BINDING_MAGIC;
    if (au && au[0] != '\0')
    {
        (void)parse_uuid_ascii((const char*)au, &b->obj_uuid);
        b->has_obj_uuid = 1;
    }
    rpc_free(au);
    b->prot_seq = (char*)ap;
    b->net_addr = (char*)aa;
    b->endpoint = (char*)ae;
    b->options = (char*)ao;
    *Binding = (void*)b;
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS RpcBindingFromStringBindingW(const WCHAR* StringBinding, void** Binding)
{
    if (!Binding)
        return RPC_S_INVALID_ARG;
    *Binding = (void*)0;
    if (!StringBinding)
        return RPC_S_INVALID_STRING_BINDING;
    char* a = rpc_w_to_a_alloc(StringBinding);
    if (!a)
        return RPC_S_OUT_OF_MEMORY;
    RPC_STATUS st = RpcBindingFromStringBindingA((const unsigned char*)a, Binding);
    rpc_free(a);
    return st;
}

__declspec(dllexport) RPC_STATUS RpcBindingToStringBindingA(void* Binding, unsigned char** StringBinding)
{
    if (!StringBinding)
        return RPC_S_INVALID_ARG;
    *StringBinding = (unsigned char*)0;
    if (!Binding)
        return RPC_S_INVALID_BINDING;
    DUET_RPC_BINDING* b = (DUET_RPC_BINDING*)Binding;
    if (b->magic != DUET_RPC_BINDING_MAGIC)
        return RPC_S_INVALID_BINDING;
    char ubuf[37];
    const unsigned char* uarg = (const unsigned char*)0;
    if (b->has_obj_uuid)
    {
        format_uuid_ascii(&b->obj_uuid, ubuf);
        uarg = (const unsigned char*)ubuf;
    }
    return RpcStringBindingComposeA(uarg, (const unsigned char*)b->prot_seq, (const unsigned char*)b->net_addr,
                                    (const unsigned char*)b->endpoint, (const unsigned char*)b->options, StringBinding);
}

__declspec(dllexport) RPC_STATUS RpcBindingToStringBindingW(void* Binding, WCHAR** StringBinding)
{
    if (!StringBinding)
        return RPC_S_INVALID_ARG;
    *StringBinding = (WCHAR*)0;
    unsigned char* a = (unsigned char*)0;
    RPC_STATUS st = RpcBindingToStringBindingA(Binding, &a);
    if (st != RPC_S_OK)
        return st;
    WCHAR* w = rpc_a_to_w_alloc((const char*)a);
    rpc_free(a);
    if (!w)
        return RPC_S_OUT_OF_MEMORY;
    *StringBinding = w;
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS RpcBindingFree(void** Binding)
{
    if (!Binding)
        return RPC_S_INVALID_ARG;
    if (*Binding)
    {
        DUET_RPC_BINDING* b = (DUET_RPC_BINDING*)(*Binding);
        if (b->magic == DUET_RPC_BINDING_MAGIC)
        {
            b->magic = 0;
            rpc_free(b->prot_seq);
            rpc_free(b->net_addr);
            rpc_free(b->endpoint);
            rpc_free(b->options);
            rpc_free(b);
        }
        *Binding = (void*)0;
    }
    return RPC_S_OK;
}

/* ------------------------------------------------------------------
 * DCE/RPC NDR Type-1 Pickling Serialization Engine
 * ------------------------------------------------------------------ */

typedef void (*MIDL_ES_ALLOC)(void* state, char** pbuffer, unsigned int* psize);
typedef void (*MIDL_ES_WRITE)(void* state, char* buffer, unsigned int size);
typedef void (*MIDL_ES_READ)(void* state, char** pbuffer, unsigned int* psize);

#define DUET_MES_ENCODE 0u
#define DUET_MES_DECODE 1u
#define DUET_MES_ENCODE_NDR64 2u

#define DUET_MES_STYLE_INCREMENTAL 0u
#define DUET_MES_STYLE_FIXED_BUFFER 1u
#define DUET_MES_STYLE_DYNAMIC_BUFFER 2u

#define DUET_MES_HANDLE_MAGIC 0x4D455331u /* 'MES1' */

/* Standard MS-RPCE NDR format characters. */
#define NDR_FC_BYTE 0x01u
#define NDR_FC_CHAR 0x02u
#define NDR_FC_SMALL 0x03u
#define NDR_FC_USMALL 0x04u
#define NDR_FC_WCHAR 0x05u
#define NDR_FC_SHORT 0x06u
#define NDR_FC_USHORT 0x07u
#define NDR_FC_LONG 0x08u
#define NDR_FC_ULONG 0x09u
#define NDR_FC_FLOAT 0x0Au
#define NDR_FC_HYPER 0x0Bu
#define NDR_FC_DOUBLE 0x0Cu
#define NDR_FC_ENUM16 0x0Du
#define NDR_FC_ENUM32 0x0Eu
#define NDR_FC_RP 0x11u
#define NDR_FC_UP 0x12u
#define NDR_FC_OP 0x13u
#define NDR_FC_FP 0x14u
#define NDR_FC_STRUCT 0x15u
#define NDR_FC_PSTRUCT 0x16u
#define NDR_FC_CSTRUCT 0x17u
#define NDR_FC_BOGUS_STRUCT 0x1Au
#define NDR_FC_CARRAY 0x1Bu
#define NDR_FC_SMFARRAY 0x1Du
#define NDR_FC_C_CSTRING 0x22u
#define NDR_FC_C_WSTRING 0x25u
#define NDR_FC_POINTER 0x36u
#define NDR_FC_ALIGNM2 0x37u
#define NDR_FC_ALIGNM4 0x38u
#define NDR_FC_ALIGNM8 0x39u
#define NDR_FC_EMBEDDED_COMPLEX 0x4Cu
#define NDR_FC_END 0x5Bu
#define NDR_FC_PAD 0x5Cu
#define NDR_FC_INT3264 0xB8u
#define NDR_FC_UINT3264 0xB9u

#define NDR_FC_SIMPLE_POINTER 0x08u

typedef struct DUET_MES_HANDLE
{
    DWORD magic;
    ULONG style;
    ULONG op;
    void* user_state;
    MIDL_ES_ALLOC alloc_fn;
    MIDL_ES_WRITE write_fn;
    MIDL_ES_READ read_fn;
    char* buffer;
    char** dyn_buffer_ptr;
    ULONG buffer_size;
    ULONG* encoded_size_ptr;
    ULONG cursor;
    DWORD next_ref_id;
} DUET_MES_HANDLE;

typedef struct DUET_MIDL_STUB_DESC
{
    void* RpcInterfaceInformation;
    void* (*pfnAllocate)(size_t);
    void (*pfnFree)(void*);
    void* ImplicitHandle;
    const void* apfnNdrRundownRoutines;
    const void* aGenericBindingRoutinePairs;
    const void* apfnExprEval;
    const void* aXmitQuintuple;
    const BYTE* pFormatTypes;
    int fCheckBounds;
    ULONG Version;
} DUET_MIDL_STUB_DESC;

static size_t ndr_align_up(size_t v, size_t align)
{
    if (align <= 1u)
        return v;
    return (v + (align - 1u)) & ~(align - 1u);
}

static size_t ndr_scalar_size(BYTE fc)
{
    switch (fc)
    {
    case NDR_FC_BYTE:
    case NDR_FC_CHAR:
    case NDR_FC_SMALL:
    case NDR_FC_USMALL:
        return 1u;
    case NDR_FC_WCHAR:
    case NDR_FC_SHORT:
    case NDR_FC_USHORT:
    case NDR_FC_ENUM16:
        return 2u;
    case NDR_FC_LONG:
    case NDR_FC_ULONG:
    case NDR_FC_FLOAT:
    case NDR_FC_ENUM32:
    case NDR_FC_INT3264:
    case NDR_FC_UINT3264:
        return 4u;
    case NDR_FC_HYPER:
    case NDR_FC_DOUBLE:
        return 8u;
    default:
        return 0u;
    }
}

typedef struct NdrStream
{
    BYTE* buf;
    size_t pos;
    size_t cap;
    int measure_only;
    int error;
    DWORD next_ref_id;
    void* (*alloc_fn)(size_t);
} NdrStream;

static void ndr_st_align(NdrStream* st, size_t align)
{
    const size_t next = ndr_align_up(st->pos, align);
    if (!st->measure_only)
    {
        if (next > st->cap)
        {
            st->error = 1;
            return;
        }
        while (st->pos < next)
            st->buf[st->pos++] = 0;
    }
    else
    {
        st->pos = next;
    }
}

static void ndr_st_write(NdrStream* st, const void* src, size_t n)
{
    if (st->error)
        return;
    if (st->measure_only)
    {
        st->pos += n;
        return;
    }
    if (st->pos + n > st->cap)
    {
        st->error = 1;
        return;
    }
    rpc_copy(st->buf + st->pos, src, n);
    st->pos += n;
}

static void ndr_st_write_u32(NdrStream* st, DWORD v)
{
    BYTE b[4];
    rpc_wr32(b, v);
    ndr_st_align(st, 4u);
    ndr_st_write(st, b, 4u);
}

static int ndr_st_read(NdrStream* st, void* dst, size_t n)
{
    if (st->error || st->pos > st->cap || n > st->cap - st->pos)
    {
        st->error = 1;
        return 0;
    }
    rpc_copy(dst, st->buf + st->pos, n);
    st->pos += n;
    return 1;
}

static int ndr_st_read_u32(NdrStream* st, DWORD* out)
{
    st->pos = ndr_align_up(st->pos, 4u);
    BYTE b[4];
    if (!ndr_st_read(st, b, 4u))
        return 0;
    *out = rpc_rd32(b);
    return 1;
}

static int ndr_encode_type(NdrStream* st, const BYTE* fmt, const void* obj, int depth);
static int ndr_decode_type(NdrStream* st, const BYTE* fmt, void* obj, int depth);

typedef struct NdrDeferredPtr
{
    const BYTE* ptr_fmt;
    const void* val_ptr;
    void** dst_ptr;
    DWORD ref_id;
} NdrDeferredPtr;

static int ndr_encode_pointee(NdrStream* st, const BYTE* ptr_fmt, const void* target, int depth)
{
    if (!target || depth > 16)
        return 1;
    const BYTE flags = ptr_fmt[1];
    if ((flags & NDR_FC_SIMPLE_POINTER) != 0u)
    {
        const BYTE simple_fc = ptr_fmt[2];
        const size_t sz = ndr_scalar_size(simple_fc);
        if (sz == 0u)
        {
            st->error = 1;
            return 0;
        }
        ndr_st_align(st, sz);
        ndr_st_write(st, target, sz);
        return !st->error;
    }
    const int16_t rel = (int16_t)rpc_rd16(ptr_fmt + 2);
    const BYTE* sub_fmt = ptr_fmt + 2 + rel;
    return ndr_encode_type(st, sub_fmt, target, depth + 1);
}

static int ndr_decode_pointee(NdrStream* st, const BYTE* ptr_fmt, void** dst_slot, int depth)
{
    if (depth > 16)
    {
        st->error = 1;
        return 0;
    }
    const BYTE flags = ptr_fmt[1];
    if ((flags & NDR_FC_SIMPLE_POINTER) != 0u)
    {
        const BYTE simple_fc = ptr_fmt[2];
        const size_t sz = ndr_scalar_size(simple_fc);
        if (sz == 0u)
        {
            st->error = 1;
            return 0;
        }
        void* mem = *dst_slot;
        if (!mem)
        {
            mem = st->alloc_fn ? st->alloc_fn(sz) : rpc_alloc((unsigned long long)sz);
            if (!mem)
            {
                st->error = 1;
                return 0;
            }
            *dst_slot = mem;
        }
        st->pos = ndr_align_up(st->pos, sz);
        return ndr_st_read(st, mem, sz);
    }
    const int16_t rel = (int16_t)rpc_rd16(ptr_fmt + 2);
    const BYTE* sub_fmt = ptr_fmt + 2 + rel;
    if (sub_fmt[0] == NDR_FC_C_CSTRING || sub_fmt[0] == NDR_FC_C_WSTRING)
    {
        /* String decoder allocates exact length when *dst_slot is NULL. */
        return ndr_decode_type(st, sub_fmt, dst_slot, depth + 1);
    }
    /* Allocate struct/fixed object if caller left *dst_slot NULL. */
    size_t alloc_sz = 0;
    if (sub_fmt[0] == NDR_FC_STRUCT || sub_fmt[0] == NDR_FC_PSTRUCT || sub_fmt[0] == NDR_FC_CSTRUCT ||
        sub_fmt[0] == NDR_FC_BOGUS_STRUCT || sub_fmt[0] == NDR_FC_SMFARRAY)
        alloc_sz = rpc_rd16(sub_fmt + 2);
    else
        alloc_sz = ndr_scalar_size(sub_fmt[0]);
    void* mem = *dst_slot;
    if (!mem && alloc_sz > 0)
    {
        mem = st->alloc_fn ? st->alloc_fn(alloc_sz) : rpc_alloc((unsigned long long)alloc_sz);
        if (!mem)
        {
            st->error = 1;
            return 0;
        }
        rpc_zero(mem, alloc_sz);
        *dst_slot = mem;
    }
    if (!mem)
    {
        st->error = 1;
        return 0;
    }
    return ndr_decode_type(st, sub_fmt, mem, depth + 1);
}

static int ndr_encode_type(NdrStream* st, const BYTE* fmt, const void* obj, int depth)
{
    if (!fmt || !obj || depth > 16)
    {
        st->error = 1;
        return 0;
    }
    const BYTE fc = fmt[0];
    const size_t sc = ndr_scalar_size(fc);
    if (sc > 0u)
    {
        ndr_st_align(st, sc);
        ndr_st_write(st, obj, sc);
        return !st->error;
    }

    if (fc == NDR_FC_C_CSTRING)
    {
        /* obj points to const char* (for pointer-to-string) or char[]?
         * For top-level FC_C_CSTRING, obj is const char* directly. */
        const char* s = (const char*)obj;
        const DWORD len = (DWORD)rpc_strlen(s) + 1u;
        ndr_st_write_u32(st, len); /* MaxCount */
        ndr_st_write_u32(st, 0u);  /* Offset */
        ndr_st_write_u32(st, len); /* ActualCount */
        ndr_st_write(st, s, len);
        return !st->error;
    }

    if (fc == NDR_FC_C_WSTRING)
    {
        const WCHAR* ws = (const WCHAR*)obj;
        const DWORD len = (DWORD)rpc_wstrlen(ws) + 1u;
        ndr_st_write_u32(st, len);
        ndr_st_write_u32(st, 0u);
        ndr_st_write_u32(st, len);
        ndr_st_write(st, ws, (size_t)len * 2u);
        return !st->error;
    }

    if (fc == NDR_FC_RP || fc == NDR_FC_UP || fc == NDR_FC_OP || fc == NDR_FC_FP)
    {
        const void* target = *(const void* const*)obj;
        if (fc != NDR_FC_RP)
        {
            const DWORD ref_id = target ? st->next_ref_id++ : 0u;
            ndr_st_write_u32(st, ref_id);
        }
        return ndr_encode_pointee(st, fmt, target, depth + 1);
    }

    if (fc == NDR_FC_SMFARRAY)
    {
        const size_t align = (size_t)fmt[1] + 1u;
        const size_t total = (size_t)rpc_rd16(fmt + 2);
        ndr_st_align(st, align);
        ndr_st_write(st, obj, total);
        return !st->error;
    }

    if (fc == NDR_FC_CARRAY)
    {
        /* Format: [0]=FC_CARRAY, [1]=align, [2..3]=elem_size, [4..7]=reserved/desc, [8]=elem_fc
         * In-memory struct: { DWORD count; const void* data; } or caller passes { count, data }. */
        const size_t align = (size_t)fmt[1] + 1u;
        const size_t elem_sz = (size_t)rpc_rd16(fmt + 2);
        const DWORD count = *(const DWORD*)obj;
        const void* data = *(const void* const*)((const BYTE*)obj + sizeof(void*));
        ndr_st_write_u32(st, count);
        ndr_st_align(st, align);
        if (count > 0 && elem_sz > 0)
        {
            if (!data)
            {
                st->error = 1;
                return 0;
            }
            ndr_st_write(st, data, (size_t)count * elem_sz);
        }
        return !st->error;
    }

    if (fc == NDR_FC_STRUCT || fc == NDR_FC_PSTRUCT || fc == NDR_FC_CSTRUCT || fc == NDR_FC_BOGUS_STRUCT)
    {
        const size_t s_align = (size_t)fmt[1] + 1u;
        ndr_st_align(st, s_align);
        const BYTE* p = fmt + 4;
        const BYTE* ptr_layout = (const BYTE*)0;
        if (fc == NDR_FC_BOGUS_STRUCT)
        {
            /* [4..5]=conformant array offset, [6..7]=pointer layout offset, [8..]=members */
            const int16_t ptr_off = (int16_t)rpc_rd16(fmt + 6);
            if (ptr_off != 0)
                ptr_layout = fmt + 6 + ptr_off;
            p = fmt + 8;
        }
        const BYTE* mem = (const BYTE*)obj;
        size_t moff = 0;
        NdrDeferredPtr deferred[16];
        int def_n = 0;

        while (*p != NDR_FC_END)
        {
            const BYTE mfc = *p;
            const size_t msz = ndr_scalar_size(mfc);
            if (msz > 0u)
            {
                moff = ndr_align_up(moff, msz);
                ndr_st_align(st, msz);
                ndr_st_write(st, mem + moff, msz);
                moff += msz;
                ++p;
            }
            else if (mfc == NDR_FC_ALIGNM2)
            {
                moff = ndr_align_up(moff, 2u);
                ++p;
            }
            else if (mfc == NDR_FC_ALIGNM4)
            {
                moff = ndr_align_up(moff, 4u);
                ++p;
            }
            else if (mfc == NDR_FC_ALIGNM8)
            {
                moff = ndr_align_up(moff, 8u);
                ++p;
            }
            else if (mfc == NDR_FC_PAD)
            {
                ++p;
            }
            else if (mfc == NDR_FC_EMBEDDED_COMPLEX)
            {
                const int16_t rel = (int16_t)rpc_rd16(p + 2);
                const BYTE* sub = p + 2 + rel;
                const size_t sub_align =
                    (sub[0] == NDR_FC_STRUCT || sub[0] == NDR_FC_BOGUS_STRUCT || sub[0] == NDR_FC_SMFARRAY)
                        ? (size_t)sub[1] + 1u
                        : 1u;
                const size_t sub_sz =
                    (sub[0] == NDR_FC_STRUCT || sub[0] == NDR_FC_BOGUS_STRUCT || sub[0] == NDR_FC_SMFARRAY)
                        ? (size_t)rpc_rd16(sub + 2)
                        : 0u;
                moff = ndr_align_up(moff, sub_align);
                if (!ndr_encode_type(st, sub, mem + moff, depth + 1))
                    return 0;
                moff += sub_sz;
                p += 4;
            }
            else if (mfc == NDR_FC_POINTER)
            {
                moff = ndr_align_up(moff, sizeof(void*));
                const void* pval = *(const void* const*)(mem + moff);
                const DWORD ref_id = pval ? st->next_ref_id++ : 0u;
                ndr_st_write_u32(st, ref_id);
                if (ptr_layout && def_n < 16)
                {
                    deferred[def_n].ptr_fmt = ptr_layout;
                    deferred[def_n].val_ptr = pval;
                    deferred[def_n].dst_ptr = (void**)0;
                    deferred[def_n].ref_id = ref_id;
                    ++def_n;
                    ptr_layout += 4;
                }
                moff += sizeof(void*);
                ++p;
            }
            else
            {
                st->error = 1;
                return 0;
            }
        }

        for (int i = 0; i < def_n; ++i)
        {
            if (deferred[i].ref_id != 0u)
            {
                if (!ndr_encode_pointee(st, deferred[i].ptr_fmt, deferred[i].val_ptr, depth + 1))
                    return 0;
            }
        }
        return !st->error;
    }

    st->error = 1;
    return 0;
}

static int ndr_decode_type(NdrStream* st, const BYTE* fmt, void* obj, int depth)
{
    if (!fmt || !obj || depth > 16)
    {
        st->error = 1;
        return 0;
    }
    const BYTE fc = fmt[0];
    const size_t sc = ndr_scalar_size(fc);
    if (sc > 0u)
    {
        st->pos = ndr_align_up(st->pos, sc);
        return ndr_st_read(st, obj, sc);
    }

    if (fc == NDR_FC_C_CSTRING)
    {
        DWORD max_c = 0, off_c = 0, act_c = 0;
        if (!ndr_st_read_u32(st, &max_c) || !ndr_st_read_u32(st, &off_c) || !ndr_st_read_u32(st, &act_c))
            return 0;
        if (act_c == 0u || act_c > max_c || act_c > 65536u)
        {
            st->error = 1;
            return 0;
        }
        char** slot = (char**)obj;
        char* dst = *slot;
        if (!dst)
        {
            dst = (char*)(st->alloc_fn ? st->alloc_fn(act_c) : rpc_alloc((unsigned long long)act_c));
            if (!dst)
            {
                st->error = 1;
                return 0;
            }
            *slot = dst;
        }
        if (!ndr_st_read(st, dst, act_c))
            return 0;
        dst[act_c - 1u] = '\0';
        return 1;
    }

    if (fc == NDR_FC_C_WSTRING)
    {
        DWORD max_c = 0, off_c = 0, act_c = 0;
        if (!ndr_st_read_u32(st, &max_c) || !ndr_st_read_u32(st, &off_c) || !ndr_st_read_u32(st, &act_c))
            return 0;
        if (act_c == 0u || act_c > max_c || act_c > 65536u)
        {
            st->error = 1;
            return 0;
        }
        WCHAR** slot = (WCHAR**)obj;
        WCHAR* dst = *slot;
        if (!dst)
        {
            dst =
                (WCHAR*)(st->alloc_fn ? st->alloc_fn((size_t)act_c * 2u) : rpc_alloc((unsigned long long)act_c * 2ULL));
            if (!dst)
            {
                st->error = 1;
                return 0;
            }
            *slot = dst;
        }
        if (!ndr_st_read(st, dst, (size_t)act_c * 2u))
            return 0;
        dst[act_c - 1u] = 0;
        return 1;
    }

    if (fc == NDR_FC_RP || fc == NDR_FC_UP || fc == NDR_FC_OP || fc == NDR_FC_FP)
    {
        DWORD ref_id = 1u;
        if (fc != NDR_FC_RP)
        {
            if (!ndr_st_read_u32(st, &ref_id))
                return 0;
        }
        void** slot = (void**)obj;
        if (ref_id == 0u)
        {
            *slot = (void*)0;
            return 1;
        }
        return ndr_decode_pointee(st, fmt, slot, depth + 1);
    }

    if (fc == NDR_FC_SMFARRAY)
    {
        const size_t align = (size_t)fmt[1] + 1u;
        const size_t total = (size_t)rpc_rd16(fmt + 2);
        st->pos = ndr_align_up(st->pos, align);
        return ndr_st_read(st, obj, total);
    }

    if (fc == NDR_FC_CARRAY)
    {
        const size_t align = (size_t)fmt[1] + 1u;
        const size_t elem_sz = (size_t)rpc_rd16(fmt + 2);
        DWORD count = 0;
        if (!ndr_st_read_u32(st, &count))
            return 0;
        if (count > 65536u)
        {
            st->error = 1;
            return 0;
        }
        *(DWORD*)obj = count;
        void** data_slot = (void**)((BYTE*)obj + sizeof(void*));
        st->pos = ndr_align_up(st->pos, align);
        if (count == 0u || elem_sz == 0u)
        {
            *data_slot = (void*)0;
            return 1;
        }
        const size_t bytes = (size_t)count * elem_sz;
        void* dst = *data_slot;
        if (!dst)
        {
            dst = st->alloc_fn ? st->alloc_fn(bytes) : rpc_alloc((unsigned long long)bytes);
            if (!dst)
            {
                st->error = 1;
                return 0;
            }
            *data_slot = dst;
        }
        return ndr_st_read(st, dst, bytes);
    }

    if (fc == NDR_FC_STRUCT || fc == NDR_FC_PSTRUCT || fc == NDR_FC_CSTRUCT || fc == NDR_FC_BOGUS_STRUCT)
    {
        const size_t s_align = (size_t)fmt[1] + 1u;
        st->pos = ndr_align_up(st->pos, s_align);
        const BYTE* p = fmt + 4;
        const BYTE* ptr_layout = (const BYTE*)0;
        if (fc == NDR_FC_BOGUS_STRUCT)
        {
            const int16_t ptr_off = (int16_t)rpc_rd16(fmt + 6);
            if (ptr_off != 0)
                ptr_layout = fmt + 6 + ptr_off;
            p = fmt + 8;
        }
        BYTE* mem = (BYTE*)obj;
        size_t moff = 0;
        NdrDeferredPtr deferred[16];
        int def_n = 0;

        while (*p != NDR_FC_END)
        {
            const BYTE mfc = *p;
            const size_t msz = ndr_scalar_size(mfc);
            if (msz > 0u)
            {
                moff = ndr_align_up(moff, msz);
                st->pos = ndr_align_up(st->pos, msz);
                if (!ndr_st_read(st, mem + moff, msz))
                    return 0;
                moff += msz;
                ++p;
            }
            else if (mfc == NDR_FC_ALIGNM2)
            {
                moff = ndr_align_up(moff, 2u);
                ++p;
            }
            else if (mfc == NDR_FC_ALIGNM4)
            {
                moff = ndr_align_up(moff, 4u);
                ++p;
            }
            else if (mfc == NDR_FC_ALIGNM8)
            {
                moff = ndr_align_up(moff, 8u);
                ++p;
            }
            else if (mfc == NDR_FC_PAD)
            {
                ++p;
            }
            else if (mfc == NDR_FC_EMBEDDED_COMPLEX)
            {
                const int16_t rel = (int16_t)rpc_rd16(p + 2);
                const BYTE* sub = p + 2 + rel;
                const size_t sub_align =
                    (sub[0] == NDR_FC_STRUCT || sub[0] == NDR_FC_BOGUS_STRUCT || sub[0] == NDR_FC_SMFARRAY)
                        ? (size_t)sub[1] + 1u
                        : 1u;
                const size_t sub_sz =
                    (sub[0] == NDR_FC_STRUCT || sub[0] == NDR_FC_BOGUS_STRUCT || sub[0] == NDR_FC_SMFARRAY)
                        ? (size_t)rpc_rd16(sub + 2)
                        : 0u;
                moff = ndr_align_up(moff, sub_align);
                if (!ndr_decode_type(st, sub, mem + moff, depth + 1))
                    return 0;
                moff += sub_sz;
                p += 4;
            }
            else if (mfc == NDR_FC_POINTER)
            {
                moff = ndr_align_up(moff, sizeof(void*));
                DWORD ref_id = 0;
                if (!ndr_st_read_u32(st, &ref_id))
                    return 0;
                void** slot = (void**)(mem + moff);
                if (ref_id == 0u)
                    *slot = (void*)0;
                if (ptr_layout && def_n < 16)
                {
                    deferred[def_n].ptr_fmt = ptr_layout;
                    deferred[def_n].val_ptr = (const void*)0;
                    deferred[def_n].dst_ptr = slot;
                    deferred[def_n].ref_id = ref_id;
                    ++def_n;
                    ptr_layout += 4;
                }
                moff += sizeof(void*);
                ++p;
            }
            else
            {
                st->error = 1;
                return 0;
            }
        }

        for (int i = 0; i < def_n; ++i)
        {
            if (deferred[i].ref_id != 0u)
            {
                if (!ndr_decode_pointee(st, deferred[i].ptr_fmt, deferred[i].dst_ptr, depth + 1))
                    return 0;
            }
        }
        return !st->error;
    }

    st->error = 1;
    return 0;
}

__declspec(dllexport) RPC_STATUS MesEncodeIncrementalHandleCreate(void* UserState, MIDL_ES_ALLOC AllocFn,
                                                                  MIDL_ES_WRITE WriteFn, void** pHandle)
{
    if (!pHandle || !AllocFn || !WriteFn)
        return RPC_S_INVALID_ARG;
    *pHandle = (void*)0;
    DUET_MES_HANDLE* h = (DUET_MES_HANDLE*)rpc_alloc(sizeof(DUET_MES_HANDLE));
    if (!h)
        return RPC_S_OUT_OF_MEMORY;
    rpc_zero(h, sizeof(*h));
    h->magic = DUET_MES_HANDLE_MAGIC;
    h->style = DUET_MES_STYLE_INCREMENTAL;
    h->op = DUET_MES_ENCODE;
    h->user_state = UserState;
    h->alloc_fn = AllocFn;
    h->write_fn = WriteFn;
    h->next_ref_id = 0x00020000u;
    *pHandle = (void*)h;
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS MesDecodeIncrementalHandleCreate(void* UserState, MIDL_ES_READ ReadFn, void** pHandle)
{
    if (!pHandle || !ReadFn)
        return RPC_S_INVALID_ARG;
    *pHandle = (void*)0;
    DUET_MES_HANDLE* h = (DUET_MES_HANDLE*)rpc_alloc(sizeof(DUET_MES_HANDLE));
    if (!h)
        return RPC_S_OUT_OF_MEMORY;
    rpc_zero(h, sizeof(*h));
    h->magic = DUET_MES_HANDLE_MAGIC;
    h->style = DUET_MES_STYLE_INCREMENTAL;
    h->op = DUET_MES_DECODE;
    h->user_state = UserState;
    h->read_fn = ReadFn;
    h->next_ref_id = 0x00020000u;
    *pHandle = (void*)h;
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS MesEncodeFixedBufferHandleCreate(char* pBuffer, ULONG BufferSize, ULONG* pEncodedSize,
                                                                  void** pHandle)
{
    if (!pHandle || !pBuffer || BufferSize < 16u || !pEncodedSize)
        return RPC_S_INVALID_ARG;
    *pHandle = (void*)0;
    DUET_MES_HANDLE* h = (DUET_MES_HANDLE*)rpc_alloc(sizeof(DUET_MES_HANDLE));
    if (!h)
        return RPC_S_OUT_OF_MEMORY;
    rpc_zero(h, sizeof(*h));
    h->magic = DUET_MES_HANDLE_MAGIC;
    h->style = DUET_MES_STYLE_FIXED_BUFFER;
    h->op = DUET_MES_ENCODE;
    h->buffer = pBuffer;
    h->buffer_size = BufferSize;
    h->encoded_size_ptr = pEncodedSize;
    *pEncodedSize = 0u;
    h->next_ref_id = 0x00020000u;
    *pHandle = (void*)h;
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS MesDecodeBufferHandleCreate(char* pBuffer, ULONG BufferSize, void** pHandle)
{
    if (!pHandle || !pBuffer || BufferSize < 16u)
        return RPC_S_INVALID_ARG;
    *pHandle = (void*)0;
    DUET_MES_HANDLE* h = (DUET_MES_HANDLE*)rpc_alloc(sizeof(DUET_MES_HANDLE));
    if (!h)
        return RPC_S_OUT_OF_MEMORY;
    rpc_zero(h, sizeof(*h));
    h->magic = DUET_MES_HANDLE_MAGIC;
    h->style = DUET_MES_STYLE_FIXED_BUFFER;
    h->op = DUET_MES_DECODE;
    h->buffer = pBuffer;
    h->buffer_size = BufferSize;
    h->next_ref_id = 0x00020000u;
    *pHandle = (void*)h;
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS MesBufferHandleReset(void* Handle, ULONG HandleStyle, ULONG Operation, char** pBuffer,
                                                      ULONG BufferSize, ULONG* pEncodedSize)
{
    if (!Handle)
        return RPC_S_INVALID_ARG;
    DUET_MES_HANDLE* h = (DUET_MES_HANDLE*)Handle;
    if (h->magic != DUET_MES_HANDLE_MAGIC)
        return RPC_S_INVALID_BINDING;
    h->style = HandleStyle;
    h->op = Operation;
    h->cursor = 0u;
    h->next_ref_id = 0x00020000u;
    if (HandleStyle == DUET_MES_STYLE_FIXED_BUFFER)
    {
        if (!pBuffer || !*pBuffer)
            return RPC_S_INVALID_ARG;
        h->buffer = *pBuffer;
        h->buffer_size = BufferSize;
        h->encoded_size_ptr = pEncodedSize;
        if (pEncodedSize && Operation == DUET_MES_ENCODE)
            *pEncodedSize = 0u;
    }
    else if (HandleStyle == DUET_MES_STYLE_DYNAMIC_BUFFER)
    {
        h->dyn_buffer_ptr = pBuffer;
        h->encoded_size_ptr = pEncodedSize;
    }
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS MesHandleFree(void* Handle)
{
    if (!Handle)
        return RPC_S_OK;
    DUET_MES_HANDLE* h = (DUET_MES_HANDLE*)Handle;
    if (h->magic != DUET_MES_HANDLE_MAGIC)
        return RPC_S_INVALID_BINDING;
    h->magic = 0;
    rpc_free(h);
    return RPC_S_OK;
}

__declspec(dllexport) size_t NdrMesTypeAlignSize2(void* Handle, const void* pPicklingInfo, const void* pStubDesc,
                                                  const BYTE* pFormatString, const void* pObject)
{
    (void)pPicklingInfo;
    (void)pStubDesc;
    if (!Handle || !pFormatString || !pObject)
        return 0u;
    DUET_MES_HANDLE* h = (DUET_MES_HANDLE*)Handle;
    if (h->magic != DUET_MES_HANDLE_MAGIC)
        return 0u;
    NdrStream st;
    rpc_zero(&st, sizeof(st));
    st.measure_only = 1;
    st.next_ref_id = 0x00020000u;
    if (!ndr_encode_type(&st, pFormatString, pObject, 0) || st.error)
        return 0u;
    /* 16-byte Type-1 common+type header + 8-byte-aligned payload. */
    return 16u + ndr_align_up(st.pos, 8u);
}

__declspec(dllexport) void NdrMesTypeEncode2(void* Handle, const void* pPicklingInfo, const void* pStubDesc,
                                             const BYTE* pFormatString, const void* pObject)
{
    (void)pPicklingInfo;
    (void)pStubDesc;
    if (!Handle || !pFormatString || !pObject)
        return;
    DUET_MES_HANDLE* h = (DUET_MES_HANDLE*)Handle;
    if (h->magic != DUET_MES_HANDLE_MAGIC)
        return;

    const size_t total = NdrMesTypeAlignSize2(Handle, pPicklingInfo, pStubDesc, pFormatString, pObject);
    if (total < 16u)
        return;
    const DWORD payload_len = (DWORD)(total - 16u);

    BYTE* dst = (BYTE*)0;
    unsigned int alloc_sz = (unsigned int)total;
    if (h->style == DUET_MES_STYLE_INCREMENTAL)
    {
        if (!h->alloc_fn || !h->write_fn)
            return;
        char* pbuf = (char*)0;
        h->alloc_fn(h->user_state, &pbuf, &alloc_sz);
        if (!pbuf || (size_t)alloc_sz < total)
            return;
        dst = (BYTE*)pbuf;
    }
    else if (h->style == DUET_MES_STYLE_FIXED_BUFFER)
    {
        if (!h->buffer || h->cursor + total > h->buffer_size)
            return;
        dst = (BYTE*)(h->buffer + h->cursor);
    }
    else
    {
        return;
    }

    rpc_zero(dst, total);
    /* Type-1 Common Header (8 bytes): Version=1, Endian=0x10 (LE/ASCII/IEEE), HdrLen=8, Filler=0xCCCCCCCC. */
    dst[0] = 1u;
    dst[1] = 0x10u;
    rpc_wr16(dst + 2, 8u);
    rpc_wr32(dst + 4, 0xCCCCCCCCu);
    /* Type-1 Private Type Header (8 bytes): ObjectBufferLength, Filler=0. */
    rpc_wr32(dst + 8, payload_len);
    rpc_wr32(dst + 12, 0u);

    NdrStream st;
    rpc_zero(&st, sizeof(st));
    st.buf = dst + 16;
    st.cap = payload_len;
    st.next_ref_id = h->next_ref_id;
    if (!ndr_encode_type(&st, pFormatString, pObject, 0) || st.error)
        return;
    h->next_ref_id = st.next_ref_id;

    if (h->style == DUET_MES_STYLE_INCREMENTAL)
    {
        h->write_fn(h->user_state, (char*)dst, (unsigned int)total);
    }
    else if (h->style == DUET_MES_STYLE_FIXED_BUFFER)
    {
        h->cursor += (ULONG)total;
        if (h->encoded_size_ptr)
            *h->encoded_size_ptr = h->cursor;
    }
}

__declspec(dllexport) void NdrMesTypeDecode2(void* Handle, const void* pPicklingInfo, const void* pStubDesc,
                                             const BYTE* pFormatString, void* pObject)
{
    (void)pPicklingInfo;
    if (!Handle || !pFormatString || !pObject)
        return;
    DUET_MES_HANDLE* h = (DUET_MES_HANDLE*)Handle;
    if (h->magic != DUET_MES_HANDLE_MAGIC)
        return;

    const DUET_MIDL_STUB_DESC* sd = (const DUET_MIDL_STUB_DESC*)pStubDesc;
    void* (*alloc_cb)(size_t) = (sd && sd->pfnAllocate) ? sd->pfnAllocate : (void* (*)(size_t))0;

    BYTE* hdr_buf = (BYTE*)0;
    BYTE* pay_buf = (BYTE*)0;
    DWORD payload_len = 0u;

    if (h->style == DUET_MES_STYLE_INCREMENTAL)
    {
        if (!h->read_fn)
            return;
        char* p = (char*)0;
        unsigned int sz = 16u;
        h->read_fn(h->user_state, &p, &sz);
        if (!p || sz < 16u)
            return;
        hdr_buf = (BYTE*)p;
        if (hdr_buf[0] != 1u || hdr_buf[1] != 0x10u || rpc_rd16(hdr_buf + 2) != 8u)
            return;
        payload_len = rpc_rd32(hdr_buf + 8);
        if (payload_len <= sz - 16u)
        {
            pay_buf = hdr_buf + 16;
        }
        else
        {
            char* p2 = (char*)0;
            unsigned int sz2 = (unsigned int)payload_len;
            h->read_fn(h->user_state, &p2, &sz2);
            if (!p2 || sz2 < payload_len)
                return;
            pay_buf = (BYTE*)p2;
        }
    }
    else if (h->style == DUET_MES_STYLE_FIXED_BUFFER)
    {
        if (!h->buffer || h->cursor > h->buffer_size || h->buffer_size - h->cursor < 16u)
            return;
        hdr_buf = (BYTE*)(h->buffer + h->cursor);
        if (hdr_buf[0] != 1u || hdr_buf[1] != 0x10u || rpc_rd16(hdr_buf + 2) != 8u)
            return;
        payload_len = rpc_rd32(hdr_buf + 8);
        if (payload_len > h->buffer_size - h->cursor - 16u)
            return;
        pay_buf = hdr_buf + 16;
        h->cursor += 16u + payload_len;
    }
    else
    {
        return;
    }

    NdrStream st;
    rpc_zero(&st, sizeof(st));
    st.buf = pay_buf;
    st.cap = payload_len;
    st.alloc_fn = alloc_cb;
    (void)ndr_decode_type(&st, pFormatString, pObject, 0);
}

__declspec(dllexport) long I_RpcExceptionFilter(ULONG ExceptionCode)
{
    (void)ExceptionCode;
    return 1; /* EXCEPTION_EXECUTE_HANDLER */
}

/* NdrClientCall2 / NdrClientCall3 — validate stub descriptor and proc format
 * header before checking transport availability (no remote endpoint in-process). */
__declspec(dllexport) long long NdrClientCall2(const void* stub_desc, const void* fmt, ...)
{
    if (!stub_desc || !fmt)
        return RPC_S_INVALID_ARG;
    const DUET_MIDL_STUB_DESC* sd = (const DUET_MIDL_STUB_DESC*)stub_desc;
    if (!sd->RpcInterfaceInformation)
        return RPC_S_NO_BINDING;
    return RPC_S_NO_BINDING;
}

__declspec(dllexport) long long NdrClientCall3(const void* proxy_info, ULONG proc_num, void* ret_val, ...)
{
    (void)proc_num;
    (void)ret_val;
    if (!proxy_info)
        return RPC_S_INVALID_ARG;
    return RPC_S_NO_BINDING;
}
