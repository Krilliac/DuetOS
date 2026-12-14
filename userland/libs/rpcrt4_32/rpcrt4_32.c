/*
 * userland/libs/rpcrt4_32/rpcrt4_32.c
 *
 * Freestanding DuetOS rpcrt4.dll (i386 / PE32 companion): UUIDs,
 * string bindings, binding handles and endpoint resolution for the
 * connection-oriented ncacn_ip_tcp protocol sequence, on the MS-RPCE
 * client in rpcrt4_32_conn.h (the same transport ole32_32's DCOM
 * client links in). RpcEpResolveBinding asks the remote endpoint
 * mapper (port 135, ept_map) for an interface's dynamic port.
 *
 * Authentication: RPC_C_AUTHN_NONE only. RpcBindingSetAuthInfoA
 * accepts RPC_C_AUTHN_LEVEL_NONE / DEFAULT with RPC_C_AUTHN_NONE /
 * DEFAULT and refuses everything stronger (RPC_S_UNKNOWN_AUTHN_SERVICE
 * for a real security package, RPC_S_UNSUPPORTED_AUTHN_LEVEL for a
 * level it cannot honour) rather than downgrading silently.
 *
 * Binding handles are heap objects owned by the caller until
 * RpcBindingFree; a handle may be used by one thread at a time (as
 * with Windows binding handles that are being modified). Strings
 * returned by UuidToStringA / RpcStringBindingComposeA /
 * RpcBindingToStringBindingA are freed with RpcStringFreeA.
 */

#include "rpcrt4_32_sock.h"
#include "rpcrt4_32_strbind.h"

typedef unsigned RPC_STATUS;

#define RPC32_BINDING_MAGIC 0x42435052u /* "RPCB" */
#define RPC32_SYS_RANDOM_BYTES 212
#define RPC32_S_UUID_NO_ADDRESS 1739u

#ifndef DUETOS_RPCRT4_32_HOST_TEST
/* 16 bytes from the kernel CSPRNG (SYS_RANDOM_BYTES returns the count
 * written). Returns 1 only on a full fill. Host tests
 * (DUETOS_RPCRT4_32_HOST_TEST) supply their own definition. */
static int rpc32_random16(unsigned char b[16])
{
    return duet_syscall2(RPC32_SYS_RANDOM_BYTES, (unsigned)(unsigned long)b, 16u) == 16;
}
#endif

typedef struct Rpc32Binding
{
    unsigned magic;
    RpcUuid object;
    char protseq[RPC32_STRB_PROTSEQ_MAX];
    char addr[RPC32_STRB_ADDR_MAX];
    char endpoint[RPC32_STRB_EP_MAX]; /* "" until resolved */
    unsigned authn_level;
} Rpc32Binding;

static Rpc32Binding* rpc32_binding(void* h)
{
    Rpc32Binding* b = (Rpc32Binding*)h;
    return (b != 0 && b->magic == RPC32_BINDING_MAGIC) ? b : (Rpc32Binding*)0;
}

static unsigned rpc32_strlen(const char* s)
{
    unsigned n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

static char* rpc32_strdup_len(const char* s, unsigned n)
{
    char* p = (char*)Rpc32HeapAlloc(n + 1u);
    if (p == 0)
        return 0;
    RpcMemCopy(p, s, n);
    p[n] = '\0';
    return p;
}

/* ------------------------------------------------------------------
 * UUIDs
 * ------------------------------------------------------------------ */

__declspec(dllexport) RPC_STATUS __stdcall UuidCreate(RpcUuid* uuid)
{
    if (uuid == 0)
        return RPC32_S_INVALID_ARG;
    unsigned char b[16];
    /* No fallback generator: a v4 UUID must never be predictable. */
    if (!rpc32_random16(b))
        return RPC32_S_UUID_NO_ADDRESS;
    b[7] = (unsigned char)((b[7] & 0x0Fu) | 0x40u); /* version 4 (Data3 high nibble) */
    b[8] = (unsigned char)((b[8] & 0x3Fu) | 0x80u); /* RFC 4122 variant */
    RpcUuidFromBytes(uuid, b);
    return RPC32_S_OK;
}

__declspec(dllexport) RPC_STATUS __stdcall UuidCreateNil(RpcUuid* uuid)
{
    if (uuid == 0)
        return RPC32_S_INVALID_ARG;
    RpcMemZero(uuid, (unsigned)sizeof(*uuid));
    return RPC32_S_OK;
}

__declspec(dllexport) int __stdcall UuidIsNil(RpcUuid* uuid, RPC_STATUS* status)
{
    if (status != 0)
        *status = RPC32_S_OK;
    return uuid == 0 || RpcUuidIsNil(uuid);
}

__declspec(dllexport) int __stdcall UuidEqual(RpcUuid* a, RpcUuid* b, RPC_STATUS* status)
{
    if (status != 0)
        *status = RPC32_S_OK;
    RpcUuid nil;
    RpcMemZero(&nil, (unsigned)sizeof(nil));
    return RpcUuidEq(a != 0 ? a : &nil, b != 0 ? b : &nil);
}

__declspec(dllexport) RPC_STATUS __stdcall UuidToStringA(const RpcUuid* uuid, unsigned char** out)
{
    if (out == 0)
        return RPC32_S_INVALID_ARG;
    *out = 0;
    RpcUuid nil;
    RpcMemZero(&nil, (unsigned)sizeof(nil));
    char* s = (char*)Rpc32HeapAlloc(37u);
    if (s == 0)
        return RPC32_S_OUT_OF_MEMORY;
    RpcUuidFormatA(uuid != 0 ? uuid : &nil, s);
    *out = (unsigned char*)s;
    return RPC32_S_OK;
}

/* A NULL string yields the nil UUID, as on Windows. */
__declspec(dllexport) RPC_STATUS __stdcall UuidFromStringA(const unsigned char* str, RpcUuid* uuid)
{
    if (uuid == 0)
        return RPC32_S_INVALID_ARG;
    if (str == 0)
    {
        RpcMemZero(uuid, (unsigned)sizeof(*uuid));
        return RPC32_S_OK;
    }
    return RpcUuidParseA((const char*)str, uuid) ? RPC32_S_OK : RPC32_S_INVALID_STRING_UUID;
}

__declspec(dllexport) RPC_STATUS __stdcall RpcStringFreeA(unsigned char** str)
{
    if (str == 0)
        return RPC32_S_INVALID_ARG;
    Rpc32HeapFree(*str);
    *str = 0;
    return RPC32_S_OK;
}

/* ------------------------------------------------------------------
 * String bindings and binding handles
 * ------------------------------------------------------------------ */

__declspec(dllexport) RPC_STATUS __stdcall RpcStringBindingComposeA(
    const unsigned char* obj_uuid, const unsigned char* protseq, const unsigned char* net_addr,
    const unsigned char* endpoint, const unsigned char* options, unsigned char** string_binding)
{
    if (string_binding == 0)
        return RPC32_S_INVALID_ARG;
    *string_binding = 0;
    const unsigned n = RpcComposeStringBinding((const char*)obj_uuid, (const char*)protseq, (const char*)net_addr,
                                               (const char*)endpoint, (const char*)options, 0, 0);
    if (n > 4096u)
        return RPC32_S_INVALID_STRING_BINDING;
    char* s = (char*)Rpc32HeapAlloc(n + 1u);
    if (s == 0)
        return RPC32_S_OUT_OF_MEMORY;
    (void)RpcComposeStringBinding((const char*)obj_uuid, (const char*)protseq, (const char*)net_addr,
                                  (const char*)endpoint, (const char*)options, s, n + 1u);
    *string_binding = (unsigned char*)s;
    return RPC32_S_OK;
}

__declspec(dllexport) RPC_STATUS __stdcall RpcBindingFromStringBindingA(const unsigned char* string_binding,
                                                                        void** binding)
{
    if (binding == 0)
        return RPC32_S_INVALID_ARG;
    *binding = 0;
    RpcStrBinding sb;
    const RPC_STATUS st = RpcParseStringBinding((const char*)string_binding, &sb);
    if (st != RPC32_S_OK)
        return st;
    Rpc32Binding* b = (Rpc32Binding*)Rpc32HeapAlloc((unsigned)sizeof(Rpc32Binding));
    if (b == 0)
        return RPC32_S_OUT_OF_MEMORY;
    RpcMemZero(b, (unsigned)sizeof(*b));
    b->magic = RPC32_BINDING_MAGIC;
    if (sb.has_obj)
        RpcUuidCopy(&b->object, &sb.obj);
    RpcMemCopy(b->protseq, sb.protseq, RPC32_STRB_PROTSEQ_MAX);
    RpcMemCopy(b->addr, sb.addr, RPC32_STRB_ADDR_MAX);
    RpcMemCopy(b->endpoint, sb.endpoint, RPC32_STRB_EP_MAX);
    b->authn_level = RPC32_C_AUTHN_LEVEL_NONE;
    *binding = b;
    return RPC32_S_OK;
}

__declspec(dllexport) RPC_STATUS __stdcall RpcBindingToStringBindingA(void* binding, unsigned char** string_binding)
{
    if (string_binding == 0)
        return RPC32_S_INVALID_ARG;
    *string_binding = 0;
    Rpc32Binding* b = rpc32_binding(binding);
    if (b == 0)
        return RPC32_S_INVALID_BINDING;
    char obj[37];
    obj[0] = '\0';
    if (!RpcUuidIsNil(&b->object))
        RpcUuidFormatA(&b->object, obj);
    unsigned char* out = 0;
    const RPC_STATUS st =
        RpcStringBindingComposeA((const unsigned char*)obj, (const unsigned char*)b->protseq,
                                 (const unsigned char*)b->addr, (const unsigned char*)b->endpoint, 0, &out);
    *string_binding = out;
    return st;
}

__declspec(dllexport) RPC_STATUS __stdcall RpcBindingFree(void** binding)
{
    if (binding == 0)
        return RPC32_S_INVALID_ARG;
    Rpc32Binding* b = rpc32_binding(*binding);
    if (b == 0)
        return RPC32_S_INVALID_BINDING;
    b->magic = 0;
    Rpc32HeapFree(b);
    *binding = 0;
    return RPC32_S_OK;
}

__declspec(dllexport) RPC_STATUS __stdcall RpcBindingSetAuthInfoA(void* binding, const unsigned char* server_princ,
                                                                  unsigned authn_level, unsigned authn_svc,
                                                                  void* auth_identity, unsigned authz_svc)
{
    (void)server_princ;
    (void)authz_svc;
    Rpc32Binding* b = rpc32_binding(binding);
    if (b == 0)
        return RPC32_S_INVALID_BINDING;
    if (authn_svc != RPC32_C_AUTHN_NONE && authn_svc != RPC32_C_AUTHN_DEFAULT)
        return RPC32_S_UNKNOWN_AUTHN_SERVICE;
    if (auth_identity != 0)
        return RPC32_S_UNKNOWN_AUTHN_SERVICE;
    if (authn_level != RPC32_C_AUTHN_LEVEL_DEFAULT && authn_level != RPC32_C_AUTHN_LEVEL_NONE)
        return RPC32_S_UNSUPPORTED_AUTHN_LEVEL;
    b->authn_level = RPC32_C_AUTHN_LEVEL_NONE;
    return RPC32_S_OK;
}

/* RPC_CLIENT_INTERFACE (i386): {UINT Length; RPC_SYNTAX_IDENTIFIER
 * InterfaceId {GUID; u16 major; u16 minor}; ...}. A binding that
 * already names an endpoint is left untouched. */
__declspec(dllexport) RPC_STATUS __stdcall RpcEpResolveBinding(void* binding, const void* if_spec)
{
    Rpc32Binding* b = rpc32_binding(binding);
    if (b == 0)
        return RPC32_S_INVALID_BINDING;
    if (b->endpoint[0] != '\0')
        return RPC32_S_OK;
    if (if_spec == 0)
        return RPC32_S_INVALID_ARG;
    const unsigned char* ci = (const unsigned char*)if_spec;
    RpcSyntaxId iface;
    RpcUuidFromBytes(&iface.uuid, ci + 4);
    iface.ver_major = (unsigned short)RpcLe16(ci + 20);
    iface.ver_minor = (unsigned short)RpcLe16(ci + 22);

    unsigned char ip[4];
    RPC_STATUS st = RpcStrEq(b->addr, "") ? (Rpc32ParseIpv4("127.0.0.1", ip) ? RPC32_S_OK : RPC32_S_INVALID_NET_ADDR)
                                          : Rpc32ResolveHost(b->addr, ip);
    if (st != RPC32_S_OK)
        return st;
    Rpc32Sock s;
    st = Rpc32SockConnect(&s, ip, 135u);
    if (st != RPC32_S_OK)
        return st;
    RpcCoIo io;
    Rpc32SockIo(&s, &io);
    RpcCoConn* c = (RpcCoConn*)Rpc32HeapAlloc((unsigned)sizeof(RpcCoConn));
    unsigned port = 0;
    if (c == 0)
        st = RPC32_S_OUT_OF_MEMORY;
    else
    {
        st = RpcCoConnInit(c, &io, b->authn_level);
        if (st == RPC32_S_OK)
            st = RpcCoEptMapTcp(c, &iface, &port);
        RpcCoConnFini(c);
        Rpc32HeapFree(c);
    }
    Rpc32SockClose(&s);
    if (st != RPC32_S_OK)
        return st;
    /* Decimal port into the binding's endpoint. */
    char digits[8];
    unsigned nd = 0;
    while (port != 0 && nd < 7u)
    {
        digits[nd++] = (char)('0' + port % 10u);
        port /= 10u;
    }
    for (unsigned i = 0; i < nd; ++i)
        b->endpoint[i] = digits[nd - 1u - i];
    b->endpoint[nd] = '\0';
    return RPC32_S_OK;
}

/* Split a string binding into heap copies of its components (each
 * freed with RpcStringFreeA); NULL out-pointers are skipped. Parsing
 * is protocol-agnostic, so an unsupported protseq still splits. */
__declspec(dllexport) RPC_STATUS __stdcall RpcStringBindingParseA(const unsigned char* string_binding,
                                                                  unsigned char** obj_uuid, unsigned char** protseq,
                                                                  unsigned char** net_addr, unsigned char** endpoint,
                                                                  unsigned char** options)
{
    RpcStrBinding sb;
    const RPC_STATUS st = RpcParseStringBinding((const char*)string_binding, &sb);
    if (st != RPC32_S_OK && st != RPC32_S_PROTSEQ_NOT_SUPPORTED)
        return st;
    char obj[37];
    obj[0] = '\0';
    if (sb.has_obj)
        RpcUuidFormatA(&sb.obj, obj);
    const char* src[4] = {obj, sb.protseq, sb.addr, sb.endpoint};
    unsigned char** dst[4] = {obj_uuid, protseq, net_addr, endpoint};
    for (unsigned i = 0; i < 4; ++i)
    {
        if (dst[i] == 0)
            continue;
        *dst[i] = (unsigned char*)rpc32_strdup_len(src[i], rpc32_strlen(src[i]));
        if (*dst[i] == 0)
        {
            for (unsigned j = 0; j < i; ++j)
            {
                if (dst[j] != 0)
                    RpcStringFreeA(dst[j]);
            }
            return RPC32_S_OUT_OF_MEMORY;
        }
    }
    if (options != 0)
    {
        /* Options follow the first ',' inside the trailing brackets. */
        const char* s = (const char*)string_binding;
        unsigned len = rpc32_strlen(s);
        unsigned lb = 0;
        while (lb < len && s[lb] != '[')
            ++lb;
        unsigned comma = lb;
        while (comma < len && s[comma] != ',')
            ++comma;
        const unsigned from = (comma < len) ? comma + 1u : len;
        const unsigned to = (comma < len && len > 0) ? len - 1u : len;
        *options = (unsigned char*)rpc32_strdup_len(s + from, to > from ? to - from : 0u);
        if (*options == 0)
        {
            for (unsigned j = 0; j < 4; ++j)
            {
                if (dst[j] != 0)
                    RpcStringFreeA(dst[j]);
            }
            return RPC32_S_OUT_OF_MEMORY;
        }
    }
    return RPC32_S_OK;
}
