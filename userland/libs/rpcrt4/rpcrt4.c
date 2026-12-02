/*
 * userland/libs/rpcrt4/rpcrt4.c
 *
 * Freestanding DuetOS rpcrt4.dll — RPC runtime & UUID services.
 *
 * Provides RFC-4122 v4 UUID generation backed by SYS_RANDOM_BYTES (212)
 * with a deterministic SplitMix64 fallback seeded by SYS_PERF_COUNTER (13),
 * full UuidToStringA/W <-> UuidFromStringA/W round-trip formatting,
 * heap-backed RpcStringFreeA/W (SYS_HEAP_ALLOC = 11, SYS_HEAP_FREE = 12),
 * and standard UUID predicates / RPC binding stubs.
 *
 * Build: tools/build/build-stub-dll.sh at /base:0x104D0000.
 */

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned int DWORD;
typedef unsigned int ULONG;
typedef long RPC_STATUS;

#define RPC_S_OK 0L
#define RPC_S_INVALID_ARG 87L
#define RPC_S_OUT_OF_MEMORY 14L
#define RPC_S_INVALID_STRING_UUID 1705L
#define RPC_S_CANNOT_SUPPORT 1764L

typedef struct DUET_UUID
{
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
} DUET_UUID;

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

static unsigned long long g_rpc_prng_state = 0x9E3779B97F4A7C15ULL;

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
    Uuid->Data1 = ((DWORD)raw[0]) | ((DWORD)raw[1] << 8) | ((DWORD)raw[2] << 16) | ((DWORD)raw[3] << 24);
    Uuid->Data2 = (WORD)(((WORD)raw[4]) | ((WORD)raw[5] << 8));
    /* RFC 4122 version 4 (random) */
    Uuid->Data3 = (WORD)(((((WORD)raw[6]) | ((WORD)raw[7] << 8)) & 0x0FFFu) | 0x4000u);
    for (int i = 0; i < 8; ++i)
        Uuid->Data4[i] = raw[8 + i];
    /* RFC 4122 variant 1 (10xxxxxx) */
    Uuid->Data4[0] = (BYTE)((Uuid->Data4[0] & 0x3Fu) | 0x80u);
    return RPC_S_OK;
}

__declspec(dllexport) RPC_STATUS UuidCreateSequential(DUET_UUID* Uuid)
{
    return UuidCreate(Uuid);
}

__declspec(dllexport) RPC_STATUS UuidCreateNil(DUET_UUID* NilUuid)
{
    if (!NilUuid)
        return RPC_S_INVALID_ARG;
    NilUuid->Data1 = 0;
    NilUuid->Data2 = 0;
    NilUuid->Data3 = 0;
    for (int i = 0; i < 8; ++i)
        NilUuid->Data4[i] = 0;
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
    /* xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx */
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
    WCHAR* wbuf = (WCHAR*)rpc_alloc(37 * sizeof(WCHAR));
    if (!wbuf)
        return RPC_S_OUT_OF_MEMORY;
    for (int i = 0; i < 37; ++i)
        wbuf[i] = (WCHAR)(unsigned char)tmp[i];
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
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)0) /* SYS_EXIT */, "D"((long long)exception));
    (void)discard;
}

__declspec(dllexport) RPC_STATUS RpcStringBindingComposeA(const unsigned char* ObjUuid, const unsigned char* ProtSeq,
                                                          const unsigned char* NetworkAddr,
                                                          const unsigned char* Endpoint, const unsigned char* Options,
                                                          unsigned char** StringBinding)
{
    (void)ObjUuid;
    (void)ProtSeq;
    (void)NetworkAddr;
    (void)Endpoint;
    (void)Options;
    if (StringBinding)
        *StringBinding = (unsigned char*)0;
    return RPC_S_CANNOT_SUPPORT;
}

__declspec(dllexport) RPC_STATUS RpcStringBindingComposeW(const WCHAR* ObjUuid, const WCHAR* ProtSeq,
                                                          const WCHAR* NetworkAddr, const WCHAR* Endpoint,
                                                          const WCHAR* Options, WCHAR** StringBinding)
{
    (void)ObjUuid;
    (void)ProtSeq;
    (void)NetworkAddr;
    (void)Endpoint;
    (void)Options;
    if (StringBinding)
        *StringBinding = (WCHAR*)0;
    return RPC_S_CANNOT_SUPPORT;
}

__declspec(dllexport) RPC_STATUS RpcBindingFromStringBindingA(const unsigned char* StringBinding, void** Binding)
{
    (void)StringBinding;
    if (Binding)
        *Binding = (void*)0;
    return RPC_S_CANNOT_SUPPORT;
}

__declspec(dllexport) RPC_STATUS RpcBindingFromStringBindingW(const WCHAR* StringBinding, void** Binding)
{
    (void)StringBinding;
    if (Binding)
        *Binding = (void*)0;
    return RPC_S_CANNOT_SUPPORT;
}

__declspec(dllexport) RPC_STATUS RpcBindingFree(void** Binding)
{
    if (Binding)
        *Binding = (void*)0;
    return RPC_S_OK;
}

__declspec(dllexport) long I_RpcExceptionFilter(ULONG ExceptionCode)
{
    (void)ExceptionCode;
    return 1; /* EXCEPTION_EXECUTE_HANDLER */
}

// STUB: no RPC NDR marshaller/transport; return RPC_S_CANNOT_SUPPORT cleanly.
__declspec(dllexport) long long NdrClientCall2(const void* stub_desc, const void* fmt, ...)
{
    (void)stub_desc;
    (void)fmt;
    return RPC_S_CANNOT_SUPPORT;
}

__declspec(dllexport) long long NdrClientCall3(const void* proxy_info, ULONG proc_num, void* ret_val, ...)
{
    (void)proxy_info;
    (void)proc_num;
    (void)ret_val;
    return RPC_S_CANNOT_SUPPORT;
}
