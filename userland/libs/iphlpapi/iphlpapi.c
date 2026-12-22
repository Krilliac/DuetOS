/*
 * userland/libs/iphlpapi/iphlpapi.c — Win32 IP Helper API (iphlpapi.dll).
 *
 * Structured, kernel-backed (via SYS_SOCKET_OP kSockOpGetLease = 13, with
 * clean loopback + interface fallback) network MIB and routing tables:
 *   - GetAdaptersAddresses, GetAdaptersInfo, GetNumberOfInterfaces
 *   - GetIfTable / GetIfTable2 / GetIfEntry / GetIfEntry2 / FreeMibTable
 *   - GetIpAddrTable / GetUnicastIpAddressTable
 *   - GetIpForwardTable / GetIpForwardTable2 / CreateIpForwardEntry /
 *     SetIpForwardEntry / DeleteIpForwardEntry
 *   - GetBestRoute (Longest-Prefix-Match + metric tie-break over forwarding table)
 *     and GetBestInterface / GetBestInterfaceEx
 *   - GetTcpTable / GetTcpTable2 / GetUdpTable (structured MIB tables)
 *   - GetNetworkParams (FIXED_INFO with HostName & DNS server list)
 *   - Interface LUID <-> Index <-> Name conversions
 *
 * Build: tools/build/build-stub-dll.sh at /base:0x10210000 (64 KiB VA window).
 */

#include <stddef.h>
#include <stdint.h>

typedef unsigned int DWORD;
typedef unsigned int ULONG;
typedef int BOOL;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

#ifdef __cplusplus /* the wave16 host test compiles this TU as C++ */
#define IPHLP_STATIC_ASSERT static_assert
#else
#define IPHLP_STATIC_ASSERT _Static_assert
#endif

#define NO_ERROR 0u
#define ERROR_NOT_SUPPORTED 50u
#define ERROR_INVALID_PARAMETER 87u
#define ERROR_BUFFER_OVERFLOW 111u
#define ERROR_INSUFFICIENT_BUFFER 122u
#define ERROR_NO_DATA 232u
#define ERROR_NOT_FOUND 1168u
#define ERROR_HOST_UNREACHABLE 1231u
#define ERROR_NOT_ENOUGH_MEMORY 8u

#define AF_UNSPEC 0u
#define AF_INET 2u
#define AF_INET6 23u

#define IF_TYPE_ETHERNET_CSMACD 6u
#define IF_TYPE_SOFTWARE_LOOPBACK 24u

#define IF_OPER_STATUS_UP 1u
#define IF_OPER_STATUS_DOWN 2u

#define MIB_IF_OPER_STATUS_OPERATIONAL 5u
#define MIB_IF_OPER_STATUS_NON_OPERATIONAL 0u

#define MIB_IPROUTE_TYPE_DIRECT 3u
#define MIB_IPROUTE_TYPE_INDIRECT 4u
#define MIB_IPPROTO_LOCAL 2u
#define MIB_IPPROTO_NETMGMT 3u

#if defined(__clang__)
#define IPHLP_FN static __attribute__((noinline, minsize))
#else
#define IPHLP_FN static
#endif

typedef struct IPHLP_LEASE
{
    uint32_t valid;
    uint32_t ip_be;
    uint32_t netmask_be;
    uint32_t gateway_be;
    uint32_t dns_be;
    uint32_t lease_seconds;
    uint8_t mac[6];
    uint8_t iface_index;
    uint8_t config_source;
    uint8_t reserved1[8];
} IPHLP_LEASE;

#ifndef DUETOS_IPHLPAPI_HOST_TEST

static void* iphlp_alloc(size_t bytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)bytes)
                     : "memory");
    return (void*)rv;
}

static void iphlp_free(void* p)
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

static long long iphlp_sock_op(long long op, long long a1, long long a2, long long a3)
{
    long long rv;
    __asm__ volatile("mov %[a3], %%r10\n\t"
                     "xor %%r8, %%r8\n\t"
                     "xor %%r9, %%r9\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long long)153) /* SYS_SOCKET_OP */, "D"(op), "S"(a1), "d"(a2), [a3] "r"(a3)
                     : "r10", "r8", "r9", "memory");
    return rv;
}

static int iphlp_get_lease(IPHLP_LEASE* out)
{
    long long rv = iphlp_sock_op(13 /* kSockOpGetLease */, (long long)out, (long long)sizeof(*out), 0);
    return rv == 0 ? 1 : 0;
}

#endif /* DUETOS_IPHLPAPI_HOST_TEST */

/* ------------------------------------------------------------------
 * Small freestanding helpers
 * ------------------------------------------------------------------ */

IPHLP_FN void iphlp_zero(void* dst, size_t n)
{
    uint8_t* b = (uint8_t*)dst;
    for (size_t i = 0; i < n; ++i)
        b[i] = 0;
}

IPHLP_FN void iphlp_copy(void* dst, const void* src, size_t n)
{
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
}

IPHLP_FN void iphlp_wr16(uint8_t* p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

IPHLP_FN void iphlp_wr32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

IPHLP_FN void iphlp_wr64(uint8_t* p, uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        p[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
}

IPHLP_FN uint32_t iphlp_rd32(const uint8_t* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

IPHLP_FN uint64_t iphlp_rd64(const uint8_t* p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i)
        v = (v << 8) | (uint64_t)p[i];
    return v;
}

IPHLP_FN uint32_t iphlp_ipv4_be(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    return (uint32_t)a | ((uint32_t)b << 8) | ((uint32_t)c << 16) | ((uint32_t)d << 24);
}

IPHLP_FN uint8_t iphlp_mask_prefix_len(uint32_t mask_be)
{
    /* Convert network-order IPv4 mask bytes into host-order u32 and count leading 1s / total 1s. */
    const uint32_t host = ((mask_be & 0xFFu) << 24) | (((mask_be >> 8) & 0xFFu) << 16) |
                          (((mask_be >> 16) & 0xFFu) << 8) | ((mask_be >> 24) & 0xFFu);
    uint8_t bits = 0;
    for (int i = 31; i >= 0; --i)
    {
        if ((host & (1u << i)) != 0u)
            ++bits;
        else
            break;
    }
    return bits;
}

IPHLP_FN void iphlp_format_ip(uint32_t be, char* out)
{
    int pos = 0;
    for (int i = 0; i < 4; ++i)
    {
        uint32_t oct = (be >> (i * 8)) & 0xFFu;
        if (oct >= 100u)
        {
            out[pos++] = (char)('0' + (oct / 100u));
            oct %= 100u;
            out[pos++] = (char)('0' + (oct / 10u));
            out[pos++] = (char)('0' + (oct % 10u));
        }
        else if (oct >= 10u)
        {
            out[pos++] = (char)('0' + (oct / 10u));
            out[pos++] = (char)('0' + (oct % 10u));
        }
        else
        {
            out[pos++] = (char)('0' + oct);
        }
        if (i != 3)
            out[pos++] = '.';
    }
    out[pos] = '\0';
}

IPHLP_FN void iphlp_copy_w_from_a(wchar_t16* dst, size_t dst_cap, const char* src)
{
    size_t i = 0;
    while (i + 1u < dst_cap && src[i] != '\0')
    {
        dst[i] = (wchar_t16)(unsigned char)src[i];
        ++i;
    }
    if (dst_cap > 0u)
        dst[i] = 0;
}

/* ------------------------------------------------------------------
 * Interface + Forwarding Table + Socket MIB Model
 * ------------------------------------------------------------------ */

#define IPHLP_IF_INDEX_LOOPBACK 1u
#define IPHLP_IF_INDEX_ETH0 2u

IPHLP_FN uint64_t iphlp_make_luid(uint32_t if_index)
{
    /* NET_LUID layout: [23:0]=Reserved, [47:24]=NetLuidIndex, [63:48]=IfType */
    if (if_index == IPHLP_IF_INDEX_LOOPBACK)
        return ((uint64_t)IF_TYPE_SOFTWARE_LOOPBACK << 48) | (1ULL << 24);
    if (if_index == IPHLP_IF_INDEX_ETH0)
        return ((uint64_t)IF_TYPE_ETHERNET_CSMACD << 48) | (2ULL << 24);
    return 0ULL;
}

typedef struct DUET_MIB_IPFORWARDROW
{
    DWORD dwForwardDest;
    DWORD dwForwardMask;
    DWORD dwForwardPolicy;
    DWORD dwForwardNextHop;
    DWORD dwForwardIfIndex;
    DWORD dwForwardType;
    DWORD dwForwardProto;
    DWORD dwForwardAge;
    DWORD dwForwardNextHopAS;
    DWORD dwForwardMetric1;
    DWORD dwForwardMetric2;
    DWORD dwForwardMetric3;
    DWORD dwForwardMetric4;
    DWORD dwForwardMetric5;
} DUET_MIB_IPFORWARDROW;

typedef struct DUET_MIB_TCPROW2
{
    DWORD dwState;
    DWORD dwLocalAddr;
    DWORD dwLocalPort;
    DWORD dwRemoteAddr;
    DWORD dwRemotePort;
    DWORD dwOwningPid;
    DWORD dwOffloadState;
} DUET_MIB_TCPROW2;

typedef struct DUET_MIB_UDPROW
{
    DWORD dwLocalAddr;
    DWORD dwLocalPort;
} DUET_MIB_UDPROW;

#define IPHLP_MAX_CUSTOM_ROUTES 16u
#define IPHLP_MAX_ROUTES 24u
#define IPHLP_MAX_SOCK_ROWS 16u

static DUET_MIB_IPFORWARDROW g_custom_routes[IPHLP_MAX_CUSTOM_ROUTES];
static uint8_t g_custom_route_used[IPHLP_MAX_CUSTOM_ROUTES];

static DUET_MIB_TCPROW2 g_tcp_rows[IPHLP_MAX_SOCK_ROWS];
static uint32_t g_tcp_row_count = 0u;

static DUET_MIB_UDPROW g_udp_rows[IPHLP_MAX_SOCK_ROWS];
static uint32_t g_udp_row_count = 0u;

IPHLP_FN void iphlp_read_lease(IPHLP_LEASE* out)
{
    iphlp_zero(out, sizeof(*out));
    (void)iphlp_get_lease(out);
}

IPHLP_FN void iphlp_add_route_to_list(DUET_MIB_IPFORWARDROW* list, uint32_t* count, uint32_t cap, DWORD dest,
                                      DWORD mask, DWORD nexthop, DWORD if_idx, DWORD type, DWORD proto, DWORD metric)
{
    if (*count >= cap)
        return;
    DUET_MIB_IPFORWARDROW* r = &list[(*count)++];
    iphlp_zero(r, sizeof(*r));
    r->dwForwardDest = dest;
    r->dwForwardMask = mask;
    r->dwForwardNextHop = nexthop;
    r->dwForwardIfIndex = if_idx;
    r->dwForwardType = type;
    r->dwForwardProto = proto;
    r->dwForwardMetric1 = metric;
    r->dwForwardMetric2 = 0xFFFFFFFFu;
    r->dwForwardMetric3 = 0xFFFFFFFFu;
    r->dwForwardMetric4 = 0xFFFFFFFFu;
    r->dwForwardMetric5 = 0xFFFFFFFFu;
}

IPHLP_FN uint32_t iphlp_build_routes(DUET_MIB_IPFORWARDROW out[IPHLP_MAX_ROUTES])
{
    uint32_t n = 0;
    IPHLP_LEASE lease;
    iphlp_read_lease(&lease);

    /* Loopback subnet (127.0.0.0/8) + host (127.0.0.1/32). */
    const DWORD lo_net = iphlp_ipv4_be(127, 0, 0, 0);
    const DWORD lo_host = iphlp_ipv4_be(127, 0, 0, 1);
    const DWORD mask8 = iphlp_ipv4_be(255, 0, 0, 0);
    const DWORD mask32 = iphlp_ipv4_be(255, 255, 255, 255);
    iphlp_add_route_to_list(out, &n, IPHLP_MAX_ROUTES, lo_net, mask8, lo_host, IPHLP_IF_INDEX_LOOPBACK,
                            MIB_IPROUTE_TYPE_DIRECT, MIB_IPPROTO_LOCAL, 256u);
    iphlp_add_route_to_list(out, &n, IPHLP_MAX_ROUTES, lo_host, mask32, lo_host, IPHLP_IF_INDEX_LOOPBACK,
                            MIB_IPROUTE_TYPE_DIRECT, MIB_IPPROTO_LOCAL, 256u);

    if (lease.valid && lease.ip_be != 0u)
    {
        const DWORD net = lease.ip_be & lease.netmask_be;
        iphlp_add_route_to_list(out, &n, IPHLP_MAX_ROUTES, net, lease.netmask_be, lease.ip_be, IPHLP_IF_INDEX_ETH0,
                                MIB_IPROUTE_TYPE_DIRECT, MIB_IPPROTO_LOCAL, 25u);
        iphlp_add_route_to_list(out, &n, IPHLP_MAX_ROUTES, lease.ip_be, mask32, lease.ip_be, IPHLP_IF_INDEX_ETH0,
                                MIB_IPROUTE_TYPE_DIRECT, MIB_IPPROTO_LOCAL, 25u);
        if (lease.gateway_be != 0u)
        {
            iphlp_add_route_to_list(out, &n, IPHLP_MAX_ROUTES, 0u, 0u, lease.gateway_be, IPHLP_IF_INDEX_ETH0,
                                    MIB_IPROUTE_TYPE_INDIRECT, MIB_IPPROTO_NETMGMT, 25u);
        }
        iphlp_add_route_to_list(out, &n, IPHLP_MAX_ROUTES, mask32, mask32, lease.ip_be, IPHLP_IF_INDEX_ETH0,
                                MIB_IPROUTE_TYPE_DIRECT, MIB_IPPROTO_LOCAL, 25u);
    }

    for (uint32_t i = 0; i < IPHLP_MAX_CUSTOM_ROUTES && n < IPHLP_MAX_ROUTES; ++i)
    {
        if (g_custom_route_used[i])
            out[n++] = g_custom_routes[i];
    }
    return n;
}

IPHLP_FN uint32_t iphlp_be_to_host(uint32_t be)
{
    return ((be & 0xFFu) << 24) | (((be >> 8) & 0xFFu) << 16) | (((be >> 16) & 0xFFu) << 8) | ((be >> 24) & 0xFFu);
}

IPHLP_FN void iphlp_sort_routes(DUET_MIB_IPFORWARDROW* rows, uint32_t n)
{
    for (uint32_t i = 1; i < n; ++i)
    {
        DUET_MIB_IPFORWARDROW key = rows[i];
        const uint32_t kd = iphlp_be_to_host(key.dwForwardDest);
        const uint32_t km = iphlp_be_to_host(key.dwForwardMask);
        uint32_t j = i;
        while (j > 0)
        {
            const uint32_t pd = iphlp_be_to_host(rows[j - 1u].dwForwardDest);
            const uint32_t pm = iphlp_be_to_host(rows[j - 1u].dwForwardMask);
            if (pd < kd || (pd == kd && pm <= km))
                break;
            rows[j] = rows[j - 1u];
            --j;
        }
        rows[j] = key;
    }
}

/* ------------------------------------------------------------------
 * GetAdaptersInfo (IP_ADAPTER_INFO linked list)
 * ------------------------------------------------------------------ */

/* iptypes.h IP_ADDR_STRING / IP_ADAPTER_INFO, x64. */
typedef struct IPHLP_IP_ADDR_STRING
{
    struct IPHLP_IP_ADDR_STRING* Next;
    char IpAddress[16];
    char IpMask[16];
    DWORD Context;
} IPHLP_IP_ADDR_STRING;

typedef struct IPHLP_ADAPTER_INFO
{
    struct IPHLP_ADAPTER_INFO* Next;
    DWORD ComboIndex;
    char AdapterName[260];
    char Description[132];
    DWORD AddressLength;
    uint8_t Address[8];
    DWORD Index;
    DWORD Type;
    DWORD DhcpEnabled;
    IPHLP_IP_ADDR_STRING* CurrentIpAddress;
    IPHLP_IP_ADDR_STRING IpAddressList;
    IPHLP_IP_ADDR_STRING GatewayList;
    IPHLP_IP_ADDR_STRING DhcpServer;
    BOOL HaveWins;
    IPHLP_IP_ADDR_STRING PrimaryWinsServer;
    IPHLP_IP_ADDR_STRING SecondaryWinsServer;
    int64_t LeaseObtained; /* time_t */
    int64_t LeaseExpires;
} IPHLP_ADAPTER_INFO;

IPHLP_STATIC_ASSERT(sizeof(IPHLP_IP_ADDR_STRING) == 48, "x64 IP_ADDR_STRING layout");
IPHLP_STATIC_ASSERT(offsetof(IPHLP_ADAPTER_INFO, Address) == 408 &&
                        offsetof(IPHLP_ADAPTER_INFO, IpAddressList) == 440 &&
                        offsetof(IPHLP_ADAPTER_INFO, GatewayList) == 488 && sizeof(IPHLP_ADAPTER_INFO) == 704,
                    "x64 IP_ADAPTER_INFO layout");

#define IPHLP_ADAPTER_INFO_SIZE ((ULONG)sizeof(IPHLP_ADAPTER_INFO))

IPHLP_FN void iphlp_fill_adapter_info(IPHLP_ADAPTER_INFO* info, const char* name, const char* desc,
                                      const uint8_t mac[6], uint32_t if_idx, uint32_t if_type, uint32_t dhcp_en,
                                      uint32_t ip_be, uint32_t mask_be, uint32_t gw_be)
{
    for (size_t i = 0; name[i] && i < sizeof(info->AdapterName) - 1u; ++i)
        info->AdapterName[i] = name[i];
    for (size_t i = 0; desc[i] && i < sizeof(info->Description) - 1u; ++i)
        info->Description[i] = desc[i];
    info->AddressLength = 6u;
    iphlp_copy(info->Address, mac, 6u);
    info->Index = if_idx;
    info->Type = if_type;
    info->DhcpEnabled = dhcp_en;
    iphlp_format_ip(ip_be, info->IpAddressList.IpAddress);
    iphlp_format_ip(mask_be, info->IpAddressList.IpMask);
    if (gw_be != 0u)
        iphlp_format_ip(gw_be, info->GatewayList.IpAddress);
}

__declspec(dllexport) DWORD GetAdaptersInfo(void* adapter_info, ULONG* out_buf_len)
{
    if (!out_buf_len)
        return ERROR_INVALID_PARAMETER;
    const ULONG needed = IPHLP_ADAPTER_INFO_SIZE * 2u;
    if (!adapter_info || *out_buf_len < needed)
    {
        *out_buf_len = needed;
        return ERROR_BUFFER_OVERFLOW;
    }
    IPHLP_ADAPTER_INFO* first = (IPHLP_ADAPTER_INFO*)adapter_info;
    IPHLP_ADAPTER_INFO* second = first + 1;
    iphlp_zero(first, needed);
    IPHLP_LEASE lease_buf;
    iphlp_read_lease(&lease_buf);
    const IPHLP_LEASE* lease = &lease_buf;

    iphlp_fill_adapter_info(first, "eth0", "DuetOS Ethernet", lease->mac, IPHLP_IF_INDEX_ETH0, IF_TYPE_ETHERNET_CSMACD,
                            lease->config_source == 2 ? 1u : 0u, lease->ip_be, lease->netmask_be, lease->gateway_be);
    first->Next = second;

    static const uint8_t kLoMac[6] = {0x02u, 0, 0, 0, 0, 0x01u};
    iphlp_fill_adapter_info(second, "Loopback", "DuetOS Loopback", kLoMac, IPHLP_IF_INDEX_LOOPBACK,
                            IF_TYPE_SOFTWARE_LOOPBACK, 0u, iphlp_ipv4_be(127, 0, 0, 1), iphlp_ipv4_be(255, 0, 0, 0),
                            0u);
    *out_buf_len = needed;
    return NO_ERROR;
}

/* ------------------------------------------------------------------
 * GetAdaptersAddresses (structured IP_ADAPTER_ADDRESSES_LH chain)
 *
 * Canonical x64 layout (relevant documented fields):
 *   +0   Length (ULONG = 448)
 *   +4   IfIndex (DWORD)
 *   +8   Next (ptr)
 *   +16  AdapterName (char*)
 *   +24  FirstUnicastAddress (ptr)
 *   +32  FirstAnycastAddress (ptr)
 *   +40  FirstMulticastAddress (ptr)
 *   +48  FirstDnsServerAddress (ptr)
 *   +56  DnsSuffix (WCHAR*)
 *   +64  Description (WCHAR*)
 *   +72  FriendlyName (WCHAR*)
 *   +80  PhysicalAddress[8]
 *   +88  PhysicalAddressLength (DWORD)
 *   +92  Flags (DWORD)
 *   +96  Mtu (DWORD)
 *   +100 IfType (DWORD)
 *   +104 OperStatus (DWORD)
 *   +108 Ipv6IfIndex (DWORD)
 *   +208 FirstGatewayAddress (ptr)
 *   +224 Luid (uint64_t)
 * ------------------------------------------------------------------ */

#define IPHLP_AA_NODE_SIZE 448u
#define IPHLP_AA_OFF_GATEWAY 208u /* after TransmitLinkSpeed, ReceiveLinkSpeed, FirstWinsServerAddress */
#define IPHLP_AA_OFF_LUID 224u    /* after Ipv4Metric, Ipv6Metric */
#define IPHLP_AA_UNICAST_SIZE 64u
#define IPHLP_AA_ADDR_NODE_SIZE 32u
#define IPHLP_SOCKADDR_IN_SIZE 16u
#define IPHLP_SOCKADDR_IN6_SIZE 28u

IPHLP_FN uint8_t* iphlp_emit_sockaddr_v4(uint8_t* p, uint32_t ip_be)
{
    iphlp_zero(p, IPHLP_SOCKADDR_IN_SIZE);
    iphlp_wr16(p + 0u, AF_INET);
    iphlp_wr32(p + 4u, ip_be);
    return p + IPHLP_SOCKADDR_IN_SIZE;
}

IPHLP_FN uint8_t* iphlp_emit_sockaddr_v6_lo(uint8_t* p)
{
    iphlp_zero(p, IPHLP_SOCKADDR_IN6_SIZE);
    iphlp_wr16(p + 0u, AF_INET6);
    p[23u] = 1u; /* ::1 */
    return p + IPHLP_SOCKADDR_IN6_SIZE;
}

typedef struct IphlpArena
{
    uint8_t* base;
    size_t pos;
    size_t cap;
} IphlpArena;

IPHLP_FN uint8_t* iphlp_arena_alloc(IphlpArena* a, size_t n)
{
    const size_t aligned = (a->pos + 7u) & ~(size_t)7u;
    uint8_t* ptr = (a->base && aligned + n <= a->cap) ? (a->base + aligned) : (uint8_t*)0;
    a->pos = aligned + n;
    return ptr;
}

IPHLP_FN void iphlp_build_adapter_addr_chain(IphlpArena* a, ULONG family, const IPHLP_LEASE* lease)
{
    const int want_v4 = (family == AF_UNSPEC || family == AF_INET);
    const int want_v6 = (family == AF_UNSPEC || family == AF_INET6);
    if (!want_v4 && !want_v6)
        return;

    uint8_t* prev_node = (uint8_t*)0;
    for (int idx = 0; idx < 2; ++idx)
    {
        const int is_eth = (idx == 0);
        if (is_eth && !want_v4)
            continue;
        uint8_t* node = iphlp_arena_alloc(a, IPHLP_AA_NODE_SIZE);
        uint8_t* aname = iphlp_arena_alloc(a, 16u);
        uint8_t* wdesc = iphlp_arena_alloc(a, 48u);
        uint8_t* wfriendly = iphlp_arena_alloc(a, 32u);
        uint8_t* wsuffix = iphlp_arena_alloc(a, 8u);

        uint8_t* u_v4 = (uint8_t*)0;
        uint8_t* sa_v4 = (uint8_t*)0;
        uint8_t* u_v6 = (uint8_t*)0;
        uint8_t* sa_v6 = (uint8_t*)0;
        uint8_t* dns_n = (uint8_t*)0;
        uint8_t* sa_dns = (uint8_t*)0;
        uint8_t* gw_n = (uint8_t*)0;
        uint8_t* sa_gw = (uint8_t*)0;

        if (is_eth)
        {
            if (lease->valid && lease->ip_be != 0u)
            {
                u_v4 = iphlp_arena_alloc(a, IPHLP_AA_UNICAST_SIZE);
                sa_v4 = iphlp_arena_alloc(a, IPHLP_SOCKADDR_IN_SIZE);
            }
            if (lease->valid && lease->dns_be != 0u)
            {
                dns_n = iphlp_arena_alloc(a, IPHLP_AA_ADDR_NODE_SIZE);
                sa_dns = iphlp_arena_alloc(a, IPHLP_SOCKADDR_IN_SIZE);
            }
            if (lease->valid && lease->gateway_be != 0u)
            {
                gw_n = iphlp_arena_alloc(a, IPHLP_AA_ADDR_NODE_SIZE);
                sa_gw = iphlp_arena_alloc(a, IPHLP_SOCKADDR_IN_SIZE);
            }
        }
        else
        {
            if (want_v4)
            {
                u_v4 = iphlp_arena_alloc(a, IPHLP_AA_UNICAST_SIZE);
                sa_v4 = iphlp_arena_alloc(a, IPHLP_SOCKADDR_IN_SIZE);
            }
            if (want_v6)
            {
                u_v6 = iphlp_arena_alloc(a, IPHLP_AA_UNICAST_SIZE);
                sa_v6 = iphlp_arena_alloc(a, IPHLP_SOCKADDR_IN6_SIZE);
            }
        }

        if (!node)
            continue;
        iphlp_zero(node, IPHLP_AA_NODE_SIZE);
        if (prev_node)
            *(void**)(prev_node + 8u) = (void*)node;
        prev_node = node;

        iphlp_wr32(node + 0u, IPHLP_AA_NODE_SIZE);
        iphlp_wr32(node + 4u, is_eth ? IPHLP_IF_INDEX_ETH0 : IPHLP_IF_INDEX_LOOPBACK);
        if (aname)
        {
            const char* s = is_eth ? "eth0" : "lo0";
            iphlp_zero(aname, 16u);
            iphlp_copy(aname, s, is_eth ? 5u : 4u);
            *(void**)(node + 16u) = (void*)aname;
        }
        if (wsuffix)
        {
            iphlp_zero(wsuffix, 8u);
            *(void**)(node + 56u) = (void*)wsuffix;
        }
        if (wdesc)
        {
            iphlp_copy_w_from_a((wchar_t16*)wdesc, 24u, is_eth ? "DuetOS Ethernet" : "DuetOS Loopback");
            *(void**)(node + 64u) = (void*)wdesc;
        }
        if (wfriendly)
        {
            iphlp_copy_w_from_a((wchar_t16*)wfriendly, 16u, is_eth ? "Ethernet" : "Loopback");
            *(void**)(node + 72u) = (void*)wfriendly;
        }
        if (is_eth)
        {
            iphlp_copy(node + 80u, lease->mac, 6u);
            iphlp_wr32(node + 88u, 6u);
            iphlp_wr32(node + 96u, 1500u);
            iphlp_wr32(node + 100u, IF_TYPE_ETHERNET_CSMACD);
            iphlp_wr32(node + 104u, lease->valid ? IF_OPER_STATUS_UP : IF_OPER_STATUS_DOWN);
            iphlp_wr32(node + 108u, 0u);
            iphlp_wr64(node + IPHLP_AA_OFF_LUID, iphlp_make_luid(IPHLP_IF_INDEX_ETH0));
        }
        else
        {
            iphlp_wr32(node + 88u, 0u);
            iphlp_wr32(node + 96u, 65536u);
            iphlp_wr32(node + 100u, IF_TYPE_SOFTWARE_LOOPBACK);
            iphlp_wr32(node + 104u, IF_OPER_STATUS_UP);
            iphlp_wr32(node + 108u, IPHLP_IF_INDEX_LOOPBACK);
            iphlp_wr64(node + IPHLP_AA_OFF_LUID, iphlp_make_luid(IPHLP_IF_INDEX_LOOPBACK));
        }

        /* Unicast list. */
        if (u_v4 && sa_v4)
        {
            iphlp_zero(u_v4, IPHLP_AA_UNICAST_SIZE);
            iphlp_wr32(u_v4 + 0u, IPHLP_AA_UNICAST_SIZE);
            iphlp_emit_sockaddr_v4(sa_v4, is_eth ? lease->ip_be : iphlp_ipv4_be(127, 0, 0, 1));
            *(void**)(u_v4 + 16u) = (void*)sa_v4;
            iphlp_wr32(u_v4 + 24u, IPHLP_SOCKADDR_IN_SIZE);
            u_v4[56u] = is_eth ? iphlp_mask_prefix_len(lease->netmask_be) : 8u; /* OnLinkPrefixLength */
            *(void**)(node + 24u) = (void*)u_v4;
        }
        if (u_v6 && sa_v6)
        {
            iphlp_zero(u_v6, IPHLP_AA_UNICAST_SIZE);
            iphlp_wr32(u_v6 + 0u, IPHLP_AA_UNICAST_SIZE);
            iphlp_emit_sockaddr_v6_lo(sa_v6);
            *(void**)(u_v6 + 16u) = (void*)sa_v6;
            iphlp_wr32(u_v6 + 24u, IPHLP_SOCKADDR_IN6_SIZE);
            u_v6[56u] = 128u;
            if (u_v4)
                *(void**)(u_v4 + 8u) = (void*)u_v6;
            else
                *(void**)(node + 24u) = (void*)u_v6;
        }
        if (dns_n && sa_dns)
        {
            iphlp_zero(dns_n, IPHLP_AA_ADDR_NODE_SIZE);
            iphlp_wr32(dns_n + 0u, IPHLP_AA_ADDR_NODE_SIZE);
            iphlp_emit_sockaddr_v4(sa_dns, lease->dns_be);
            *(void**)(dns_n + 16u) = (void*)sa_dns;
            iphlp_wr32(dns_n + 24u, IPHLP_SOCKADDR_IN_SIZE);
            *(void**)(node + 48u) = (void*)dns_n;
        }
        if (gw_n && sa_gw)
        {
            iphlp_zero(gw_n, IPHLP_AA_ADDR_NODE_SIZE);
            iphlp_wr32(gw_n + 0u, IPHLP_AA_ADDR_NODE_SIZE);
            iphlp_emit_sockaddr_v4(sa_gw, lease->gateway_be);
            *(void**)(gw_n + 16u) = (void*)sa_gw;
            iphlp_wr32(gw_n + 24u, IPHLP_SOCKADDR_IN_SIZE);
            *(void**)(node + IPHLP_AA_OFF_GATEWAY) = (void*)gw_n;
        }
    }
}

__declspec(dllexport) DWORD GetAdaptersAddresses(ULONG family, ULONG flags, void* rsv, void* adapter_addrs,
                                                 ULONG* out_buf_len)
{
    (void)flags;
    (void)rsv;
    if (!out_buf_len)
        return ERROR_INVALID_PARAMETER;
    if (family != AF_UNSPEC && family != AF_INET && family != AF_INET6)
        return ERROR_INVALID_PARAMETER;
    IPHLP_LEASE lease;
    iphlp_read_lease(&lease);

    IphlpArena measure = {(uint8_t*)0, 0, 0};
    iphlp_build_adapter_addr_chain(&measure, family, &lease);
    const ULONG need = (ULONG)measure.pos;
    if (need == 0u)
    {
        *out_buf_len = 0u;
        return ERROR_NO_DATA;
    }
    if (!adapter_addrs || *out_buf_len < need)
    {
        *out_buf_len = need;
        return ERROR_BUFFER_OVERFLOW;
    }
    IphlpArena write = {(uint8_t*)adapter_addrs, 0, (size_t)(*out_buf_len)};
    iphlp_build_adapter_addr_chain(&write, family, &lease);
    *out_buf_len = need;
    return NO_ERROR;
}

/* ------------------------------------------------------------------
 * GetIfTable / GetIfEntry / GetIfTable2 / GetIfEntry2 / FreeMibTable
 * ------------------------------------------------------------------ */

/* MIB_IFROW = 860 bytes (canonical Win32):
 *   +0   wszName[256] (512 bytes)
 *   +512 dwIndex (4)
 *   +516 dwType (4)
 *   +520 dwMtu (4)
 *   +524 dwSpeed (4)
 *   +528 dwPhysAddrLen (4)
 *   +532 bPhysAddr[8]
 *   +540 dwAdminStatus (4)
 *   +544 dwOperStatus (4)
 *   +600 dwDescrLen (4)
 *   +604 bDescr[256] */
#define IPHLP_MIB_IFROW_SIZE 860u

IPHLP_FN void iphlp_fill_ifrow(uint8_t* row, uint32_t if_idx, const IPHLP_LEASE* lease)
{
    iphlp_zero(row, IPHLP_MIB_IFROW_SIZE);
    const int is_lo = (if_idx == IPHLP_IF_INDEX_LOOPBACK);
    iphlp_copy_w_from_a((wchar_t16*)row, 256u, is_lo ? "loopback_0" : "ethernet_0");
    iphlp_wr32(row + 512u, if_idx);
    iphlp_wr32(row + 516u, is_lo ? IF_TYPE_SOFTWARE_LOOPBACK : IF_TYPE_ETHERNET_CSMACD);
    iphlp_wr32(row + 520u, is_lo ? 65536u : 1500u);
    iphlp_wr32(row + 524u, 1000000000u);
    if (!is_lo)
    {
        iphlp_wr32(row + 528u, 6u);
        iphlp_copy(row + 532u, lease->mac, 6u);
    }
    iphlp_wr32(row + 540u, 1u); /* admin up */
    iphlp_wr32(row + 544u,
               (is_lo || lease->valid) ? MIB_IF_OPER_STATUS_OPERATIONAL : MIB_IF_OPER_STATUS_NON_OPERATIONAL);
    const char* desc = is_lo ? "DuetOS Loopback" : "DuetOS Ethernet";
    size_t dlen = 0;
    while (desc[dlen])
        ++dlen;
    iphlp_wr32(row + 600u, (uint32_t)(dlen + 1u));
    iphlp_copy(row + 604u, desc, dlen + 1u);
}

__declspec(dllexport) DWORD GetIfTable(void* if_table, ULONG* size, BOOL order)
{
    (void)order;
    if (!size)
        return ERROR_INVALID_PARAMETER;
    const ULONG need = 4u + 2u * IPHLP_MIB_IFROW_SIZE;
    if (!if_table || *size < need)
    {
        *size = need;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    IPHLP_LEASE lease;
    iphlp_read_lease(&lease);
    uint8_t* b = (uint8_t*)if_table;
    iphlp_wr32(b, 2u);
    iphlp_fill_ifrow(b + 4u, IPHLP_IF_INDEX_LOOPBACK, &lease);
    iphlp_fill_ifrow(b + 4u + IPHLP_MIB_IFROW_SIZE, IPHLP_IF_INDEX_ETH0, &lease);
    *size = need;
    return NO_ERROR;
}

__declspec(dllexport) DWORD GetIfEntry(void* row)
{
    if (!row)
        return ERROR_INVALID_PARAMETER;
    uint8_t* b = (uint8_t*)row;
    const uint32_t idx = iphlp_rd32(b + 512u);
    if (idx != IPHLP_IF_INDEX_LOOPBACK && idx != IPHLP_IF_INDEX_ETH0)
        return ERROR_NOT_FOUND;
    IPHLP_LEASE lease;
    iphlp_read_lease(&lease);
    iphlp_fill_ifrow(b, idx, &lease);
    return NO_ERROR;
}

/* MIB_IF_ROW2 = 1352 bytes (canonical Vista+ layout):
 *   +0    InterfaceLuid (uint64_t)
 *   +8    InterfaceIndex (DWORD)
 *   +12   InterfaceGuid (16 bytes)
 *   +28   Alias[257] (WCHAR, 514 bytes)
 *   +542  Description[257] (WCHAR, 514 bytes)
 *   +1056 PhysicalAddressLength (DWORD)
 *   +1060 PhysicalAddress[32]
 *   +1092 PermanentPhysicalAddress[32]
 *   +1124 Mtu (DWORD)
 *   +1128 Type (DWORD)
 *   +1156 OperStatus (DWORD)
 *   +1160 AdminStatus (DWORD) */
#define IPHLP_MIB_IF_ROW2_SIZE 1352u

IPHLP_FN void iphlp_fill_ifrow2(uint8_t* row, uint32_t if_idx, const IPHLP_LEASE* lease)
{
    iphlp_zero(row, IPHLP_MIB_IF_ROW2_SIZE);
    const int is_lo = (if_idx == IPHLP_IF_INDEX_LOOPBACK);
    iphlp_wr64(row + 0u, iphlp_make_luid(if_idx));
    iphlp_wr32(row + 8u, if_idx);
    iphlp_copy_w_from_a((wchar_t16*)(row + 28u), 257u, is_lo ? "Loopback" : "Ethernet");
    iphlp_copy_w_from_a((wchar_t16*)(row + 542u), 257u, is_lo ? "DuetOS Loopback" : "DuetOS Ethernet");
    if (!is_lo)
    {
        iphlp_wr32(row + 1056u, 6u);
        iphlp_copy(row + 1060u, lease->mac, 6u);
        iphlp_copy(row + 1092u, lease->mac, 6u);
    }
    iphlp_wr32(row + 1124u, is_lo ? 65536u : 1500u);
    iphlp_wr32(row + 1128u, is_lo ? IF_TYPE_SOFTWARE_LOOPBACK : IF_TYPE_ETHERNET_CSMACD);
    iphlp_wr32(row + 1156u, (is_lo || lease->valid) ? IF_OPER_STATUS_UP : IF_OPER_STATUS_DOWN);
    iphlp_wr32(row + 1160u, 1u);
}

__declspec(dllexport) DWORD GetIfTable2(void** table)
{
    if (!table)
        return ERROR_INVALID_PARAMETER;
    *table = (void*)0;
    const size_t sz = 8u + 2u * IPHLP_MIB_IF_ROW2_SIZE;
    uint8_t* mem = (uint8_t*)iphlp_alloc(sz);
    if (!mem)
        return ERROR_NOT_ENOUGH_MEMORY;
    iphlp_zero(mem, sz);
    IPHLP_LEASE lease;
    iphlp_read_lease(&lease);
    iphlp_wr32(mem + 0u, 2u);
    iphlp_fill_ifrow2(mem + 8u, IPHLP_IF_INDEX_LOOPBACK, &lease);
    iphlp_fill_ifrow2(mem + 8u + IPHLP_MIB_IF_ROW2_SIZE, IPHLP_IF_INDEX_ETH0, &lease);
    *table = (void*)mem;
    return NO_ERROR;
}

__declspec(dllexport) DWORD GetIfEntry2(void* row)
{
    if (!row)
        return ERROR_INVALID_PARAMETER;
    uint8_t* b = (uint8_t*)row;
    uint32_t idx = iphlp_rd32(b + 8u);
    if (idx == 0u)
    {
        const uint64_t luid = iphlp_rd64(b);
        if (luid == iphlp_make_luid(IPHLP_IF_INDEX_LOOPBACK))
            idx = IPHLP_IF_INDEX_LOOPBACK;
        else if (luid == iphlp_make_luid(IPHLP_IF_INDEX_ETH0))
            idx = IPHLP_IF_INDEX_ETH0;
    }
    if (idx != IPHLP_IF_INDEX_LOOPBACK && idx != IPHLP_IF_INDEX_ETH0)
        return ERROR_NOT_FOUND;
    IPHLP_LEASE lease;
    iphlp_read_lease(&lease);
    iphlp_fill_ifrow2(b, idx, &lease);
    return NO_ERROR;
}

__declspec(dllexport) void FreeMibTable(void* tbl)
{
    iphlp_free(tbl);
}

__declspec(dllexport) DWORD GetNumberOfInterfaces(DWORD* num_if)
{
    if (!num_if)
        return ERROR_INVALID_PARAMETER;
    *num_if = 2u; /* loopback + eth0 */
    return NO_ERROR;
}

/* ------------------------------------------------------------------
 * GetIpAddrTable / GetIpForwardTable / GetIpForwardTable2 / GetBestRoute
 * ------------------------------------------------------------------ */

__declspec(dllexport) DWORD GetIpAddrTable(void* tbl, ULONG* size, BOOL order)
{
    (void)order;
    if (!size)
        return ERROR_INVALID_PARAMETER;
    IPHLP_LEASE lease;
    iphlp_read_lease(&lease);
    const uint32_t rows = (lease.valid && lease.ip_be != 0u) ? 2u : 1u;
    const ULONG needed = 4u + rows * 24u;
    if (!tbl || *size < needed)
    {
        *size = needed;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    uint8_t* b = (uint8_t*)tbl;
    iphlp_zero(b, needed);
    iphlp_wr32(b, rows);
    /* Row 0: 127.0.0.1 / 255.0.0.0 on ifIndex 1 */
    uint8_t* r0 = b + 4u;
    iphlp_wr32(r0 + 0u, iphlp_ipv4_be(127, 0, 0, 1));
    iphlp_wr32(r0 + 4u, IPHLP_IF_INDEX_LOOPBACK);
    iphlp_wr32(r0 + 8u, iphlp_ipv4_be(255, 0, 0, 0));
    iphlp_wr32(r0 + 12u, 1u);
    iphlp_wr32(r0 + 16u, 65535u);
    iphlp_wr16(r0 + 22u, 0x0001u /* MIB_IPADDR_PRIMARY */);
    if (rows == 2u)
    {
        uint8_t* r1 = b + 4u + 24u;
        iphlp_wr32(r1 + 0u, lease.ip_be);
        iphlp_wr32(r1 + 4u, IPHLP_IF_INDEX_ETH0);
        iphlp_wr32(r1 + 8u, lease.netmask_be);
        iphlp_wr32(r1 + 12u, 1u);
        iphlp_wr32(r1 + 16u, 65535u);
        iphlp_wr16(r1 + 22u, 0x0001u);
    }
    *size = needed;
    return NO_ERROR;
}

__declspec(dllexport) DWORD GetIpForwardTable(void* tbl, ULONG* size, BOOL order)
{
    if (!size)
        return ERROR_INVALID_PARAMETER;
    DUET_MIB_IPFORWARDROW routes[IPHLP_MAX_ROUTES];
    const uint32_t count = iphlp_build_routes(routes);
    if (order)
        iphlp_sort_routes(routes, count);
    const ULONG needed = 4u + count * (ULONG)sizeof(DUET_MIB_IPFORWARDROW);
    if (!tbl || *size < needed)
    {
        *size = needed;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    uint8_t* b = (uint8_t*)tbl;
    iphlp_wr32(b, count);
    iphlp_copy(b + 4u, routes, (size_t)count * sizeof(DUET_MIB_IPFORWARDROW));
    *size = needed;
    return NO_ERROR;
}

/* MIB_IPFORWARD_ROW2 = 104 bytes (canonical Vista+):
 *   +0   InterfaceLuid (8)
 *   +8   InterfaceIndex (4)
 *   +12  DestinationPrefix: SOCKADDR_INET (28) + PrefixLength (1) + pad (3) = 32 bytes
 *   +44  NextHop: SOCKADDR_INET (28)
 *   +72  SitePrefixLength (1), pad (3), ValidLifetime (4), PreferredLifetime (4),
 *        Metric (4), Protocol (4), Loopback (1), AutoconfigureAddress (1),
 *        Publish (1), Immortal (1), Age (4), Origin (4) */
#define IPHLP_MIB_IPFORWARD_ROW2_SIZE 104u

__declspec(dllexport) DWORD GetIpForwardTable2(unsigned short family, void** table)
{
    if (!table)
        return ERROR_INVALID_PARAMETER;
    *table = (void*)0;
    if (family != AF_UNSPEC && family != AF_INET && family != AF_INET6)
        return ERROR_INVALID_PARAMETER;
    DUET_MIB_IPFORWARDROW routes[IPHLP_MAX_ROUTES];
    const uint32_t v4_count = (family == AF_UNSPEC || family == AF_INET) ? iphlp_build_routes(routes) : 0u;
    const uint32_t v6_count = (family == AF_UNSPEC || family == AF_INET6) ? 1u : 0u; /* ::1/128 loopback */
    const uint32_t total = v4_count + v6_count;
    const size_t sz = 8u + (size_t)total * IPHLP_MIB_IPFORWARD_ROW2_SIZE;
    uint8_t* mem = (uint8_t*)iphlp_alloc(sz);
    if (!mem)
        return ERROR_NOT_ENOUGH_MEMORY;
    iphlp_zero(mem, sz);
    iphlp_wr32(mem, total);
    uint32_t idx = 0;
    for (uint32_t i = 0; i < v4_count; ++i)
    {
        uint8_t* r = mem + 8u + (size_t)idx++ * IPHLP_MIB_IPFORWARD_ROW2_SIZE;
        iphlp_wr64(r + 0u, iphlp_make_luid(routes[i].dwForwardIfIndex));
        iphlp_wr32(r + 8u, routes[i].dwForwardIfIndex);
        iphlp_emit_sockaddr_v4(r + 12u, routes[i].dwForwardDest);
        r[40u] = iphlp_mask_prefix_len(routes[i].dwForwardMask);
        iphlp_emit_sockaddr_v4(r + 44u, routes[i].dwForwardNextHop);
        iphlp_wr32(r + 84u, routes[i].dwForwardMetric1);
        iphlp_wr32(r + 88u, routes[i].dwForwardProto);
        r[92u] = (routes[i].dwForwardIfIndex == IPHLP_IF_INDEX_LOOPBACK) ? 1u : 0u;
    }
    if (v6_count)
    {
        uint8_t* r = mem + 8u + (size_t)idx++ * IPHLP_MIB_IPFORWARD_ROW2_SIZE;
        iphlp_wr64(r + 0u, iphlp_make_luid(IPHLP_IF_INDEX_LOOPBACK));
        iphlp_wr32(r + 8u, IPHLP_IF_INDEX_LOOPBACK);
        iphlp_emit_sockaddr_v6_lo(r + 12u);
        r[40u] = 128u;
        iphlp_emit_sockaddr_v6_lo(r + 44u);
        iphlp_wr32(r + 84u, 256u);
        iphlp_wr32(r + 88u, MIB_IPPROTO_LOCAL);
        r[92u] = 1u;
    }
    *table = (void*)mem;
    return NO_ERROR;
}

__declspec(dllexport) DWORD GetBestRoute(ULONG dest_addr, ULONG src_addr, void* best_route)
{
    (void)src_addr;
    if (!best_route)
        return ERROR_INVALID_PARAMETER;
    DUET_MIB_IPFORWARDROW routes[IPHLP_MAX_ROUTES];
    const uint32_t count = iphlp_build_routes(routes);
    int best_idx = -1;
    int best_prefix = -1;
    uint32_t best_metric = 0xFFFFFFFFu;

    for (uint32_t i = 0; i < count; ++i)
    {
        const uint32_t mask = routes[i].dwForwardMask;
        if ((dest_addr & mask) != (routes[i].dwForwardDest & mask))
            continue;
        const int plen = (int)iphlp_mask_prefix_len(mask);
        if (plen > best_prefix || (plen == best_prefix && routes[i].dwForwardMetric1 < best_metric))
        {
            best_idx = (int)i;
            best_prefix = plen;
            best_metric = routes[i].dwForwardMetric1;
        }
    }
    if (best_idx < 0)
        return ERROR_HOST_UNREACHABLE;
    iphlp_copy(best_route, &routes[best_idx], sizeof(DUET_MIB_IPFORWARDROW));
    return NO_ERROR;
}

__declspec(dllexport) DWORD CreateIpForwardEntry(void* row)
{
    if (!row)
        return ERROR_INVALID_PARAMETER;
    for (uint32_t i = 0; i < IPHLP_MAX_CUSTOM_ROUTES; ++i)
    {
        if (!g_custom_route_used[i])
        {
            iphlp_copy(&g_custom_routes[i], row, sizeof(DUET_MIB_IPFORWARDROW));
            g_custom_route_used[i] = 1u;
            return NO_ERROR;
        }
    }
    return ERROR_NOT_ENOUGH_MEMORY;
}

__declspec(dllexport) DWORD SetIpForwardEntry(void* row)
{
    if (!row)
        return ERROR_INVALID_PARAMETER;
    const DUET_MIB_IPFORWARDROW* in = (const DUET_MIB_IPFORWARDROW*)row;
    for (uint32_t i = 0; i < IPHLP_MAX_CUSTOM_ROUTES; ++i)
    {
        if (g_custom_route_used[i] && g_custom_routes[i].dwForwardDest == in->dwForwardDest &&
            g_custom_routes[i].dwForwardMask == in->dwForwardMask &&
            g_custom_routes[i].dwForwardNextHop == in->dwForwardNextHop)
        {
            g_custom_routes[i] = *in;
            return NO_ERROR;
        }
    }
    return ERROR_NOT_FOUND;
}

__declspec(dllexport) DWORD DeleteIpForwardEntry(void* row)
{
    if (!row)
        return ERROR_INVALID_PARAMETER;
    const DUET_MIB_IPFORWARDROW* in = (const DUET_MIB_IPFORWARDROW*)row;
    for (uint32_t i = 0; i < IPHLP_MAX_CUSTOM_ROUTES; ++i)
    {
        if (g_custom_route_used[i] && g_custom_routes[i].dwForwardDest == in->dwForwardDest &&
            g_custom_routes[i].dwForwardMask == in->dwForwardMask &&
            g_custom_routes[i].dwForwardNextHop == in->dwForwardNextHop)
        {
            g_custom_route_used[i] = 0u;
            return NO_ERROR;
        }
    }
    return ERROR_NOT_FOUND;
}

__declspec(dllexport) DWORD GetBestInterface(ULONG dest_addr, DWORD* best_if_index)
{
    if (!best_if_index)
        return ERROR_INVALID_PARAMETER;
    DUET_MIB_IPFORWARDROW best;
    if (GetBestRoute(dest_addr, 0u, &best) == NO_ERROR)
    {
        *best_if_index = best.dwForwardIfIndex;
        return NO_ERROR;
    }
    *best_if_index = IPHLP_IF_INDEX_LOOPBACK;
    return NO_ERROR;
}

__declspec(dllexport) DWORD GetBestInterfaceEx(void* dest_addr, DWORD* best_if_index)
{
    if (!best_if_index)
        return ERROR_INVALID_PARAMETER;
    if (dest_addr)
    {
        const uint8_t* sa = (const uint8_t*)dest_addr;
        const uint16_t fam = (uint16_t)((uint16_t)sa[0] | ((uint16_t)sa[1] << 8));
        if (fam == AF_INET)
            return GetBestInterface(iphlp_rd32(sa + 4u), best_if_index);
    }
    *best_if_index = IPHLP_IF_INDEX_LOOPBACK;
    return NO_ERROR;
}

/* ------------------------------------------------------------------
 * GetTcpTable / GetTcpTable2 / GetUdpTable / GetNetworkParams
 * ------------------------------------------------------------------ */

__declspec(dllexport) DWORD GetTcpTable(void* tbl, ULONG* size, BOOL order)
{
    (void)order;
    if (!size)
        return ERROR_INVALID_PARAMETER;
    const ULONG needed = 4u + g_tcp_row_count * 20u;
    if (!tbl || *size < needed)
    {
        *size = needed;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    uint8_t* b = (uint8_t*)tbl;
    iphlp_wr32(b, g_tcp_row_count);
    for (uint32_t i = 0; i < g_tcp_row_count; ++i)
    {
        uint8_t* r = b + 4u + (size_t)i * 20u;
        iphlp_wr32(r + 0u, g_tcp_rows[i].dwState);
        iphlp_wr32(r + 4u, g_tcp_rows[i].dwLocalAddr);
        iphlp_wr32(r + 8u, g_tcp_rows[i].dwLocalPort);
        iphlp_wr32(r + 12u, g_tcp_rows[i].dwRemoteAddr);
        iphlp_wr32(r + 16u, g_tcp_rows[i].dwRemotePort);
    }
    *size = needed;
    return NO_ERROR;
}

__declspec(dllexport) DWORD GetTcpTable2(void* tbl, ULONG* size, BOOL order)
{
    (void)order;
    if (!size)
        return ERROR_INVALID_PARAMETER;
    const ULONG needed = 4u + g_tcp_row_count * (ULONG)sizeof(DUET_MIB_TCPROW2);
    if (!tbl || *size < needed)
    {
        *size = needed;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    uint8_t* b = (uint8_t*)tbl;
    iphlp_wr32(b, g_tcp_row_count);
    if (g_tcp_row_count > 0u)
        iphlp_copy(b + 4u, g_tcp_rows, (size_t)g_tcp_row_count * sizeof(DUET_MIB_TCPROW2));
    *size = needed;
    return NO_ERROR;
}

__declspec(dllexport) DWORD GetUdpTable(void* tbl, ULONG* size, BOOL order)
{
    (void)order;
    if (!size)
        return ERROR_INVALID_PARAMETER;
    const ULONG needed = 4u + g_udp_row_count * (ULONG)sizeof(DUET_MIB_UDPROW);
    if (!tbl || *size < needed)
    {
        *size = needed;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    uint8_t* b = (uint8_t*)tbl;
    iphlp_wr32(b, g_udp_row_count);
    if (g_udp_row_count > 0u)
        iphlp_copy(b + 4u, g_udp_rows, (size_t)g_udp_row_count * sizeof(DUET_MIB_UDPROW));
    *size = needed;
    return NO_ERROR;
}

/* FIXED_INFO (x64):
 *   +0   HostName[132]
 *   +132 DomainName[132]
 *   +264 CurrentDnsServer (ptr, 8B)
 *   +272 DnsServerList (IP_ADDR_STRING: Next(8), IpAddress(16), IpMask(16), Context(4)+pad(4) = 48B)
 *   +320 NodeType (4)
 *   +324 ScopeId[260]
 *   +584 EnableRouting (4)
 *   +588 EnableProxy (4)
 *   +592 EnableDns (4) -> total 600 bytes (padded to 648) */
#define IPHLP_FIXED_INFO_SIZE 600u

__declspec(dllexport) DWORD GetNetworkParams(void* fixed, ULONG* size)
{
    if (!size)
        return ERROR_INVALID_PARAMETER;
    if (!fixed || *size < IPHLP_FIXED_INFO_SIZE)
    {
        *size = IPHLP_FIXED_INFO_SIZE;
        return ERROR_BUFFER_OVERFLOW;
    }
    uint8_t* b = (uint8_t*)fixed;
    iphlp_zero(b, IPHLP_FIXED_INFO_SIZE);
    static const char kHost[] = "duetos";
    static const char kDom[] = "local";
    iphlp_copy(b + 0u, kHost, sizeof(kHost));
    iphlp_copy(b + 132u, kDom, sizeof(kDom));
    IPHLP_LEASE lease;
    iphlp_read_lease(&lease);
    const uint32_t dns_ip = (lease.valid && lease.dns_be != 0u) ? lease.dns_be : iphlp_ipv4_be(127, 0, 0, 1);
    *(void**)(b + 264u) = (void*)(b + 272u); /* CurrentDnsServer = &DnsServerList */
    iphlp_format_ip(dns_ip, (char*)(b + 272u + 8u));
    iphlp_wr32(b + 320u, 8u /* HYBRID_NODETYPE */);
    iphlp_wr32(b + 592u, 1u /* EnableDns */);
    *size = IPHLP_FIXED_INFO_SIZE;
    return NO_ERROR;
}

/* ------------------------------------------------------------------
 * Remaining standard iphlpapi exports
 * ------------------------------------------------------------------ */

__declspec(dllexport) DWORD IcmpSendEcho(HANDLE icmp, ULONG dst, void* req, unsigned short req_size, void* opts,
                                         void* reply, DWORD reply_size, DWORD timeout)
{
    (void)icmp;
    (void)dst;
    (void)req;
    (void)req_size;
    (void)opts;
    (void)reply;
    (void)reply_size;
    (void)timeout;
    return 0;
}

__declspec(dllexport) HANDLE IcmpCreateFile(void)
{
    return (HANDLE)(intptr_t)-1;
}

__declspec(dllexport) BOOL IcmpCloseHandle(HANDLE h)
{
    (void)h;
    return 1;
}

__declspec(dllexport) DWORD IcmpSendEcho2(HANDLE icmp, HANDLE event, void* apc_routine, void* apc_ctx, ULONG dst,
                                          void* req, unsigned short req_size, void* opts, void* reply, DWORD reply_size,
                                          DWORD timeout)
{
    (void)icmp;
    (void)event;
    (void)apc_routine;
    (void)apc_ctx;
    (void)dst;
    (void)req;
    (void)req_size;
    (void)opts;
    (void)reply;
    (void)reply_size;
    (void)timeout;
    return 0;
}

__declspec(dllexport) HANDLE Icmp6CreateFile(void)
{
    return (HANDLE)(intptr_t)-1;
}

__declspec(dllexport) DWORD GetExtendedTcpTable(void* tbl, DWORD* size, BOOL order, ULONG fam, int klass, ULONG rsv)
{
    (void)rsv;
    (void)klass;
    if (fam == AF_INET)
        return GetTcpTable(tbl, size, order);
    if (size)
        *size = 0;
    return ERROR_NO_DATA;
}

__declspec(dllexport) DWORD GetExtendedUdpTable(void* tbl, DWORD* size, BOOL order, ULONG fam, int klass, ULONG rsv)
{
    (void)rsv;
    (void)klass;
    if (fam == AF_INET)
        return GetUdpTable(tbl, size, order);
    if (size)
        *size = 0;
    return ERROR_NO_DATA;
}

__declspec(dllexport) DWORD GetIfStackTable(void** table)
{
    if (table)
        *table = (void*)0;
    return ERROR_NO_DATA;
}

__declspec(dllexport) DWORD GetInterfaceInfo(void* iftable, ULONG* size)
{
    if (!size)
        return ERROR_INVALID_PARAMETER;
    /* IP_INTERFACE_INFO: NumAdapters(4) + 1 IP_ADAPTER_INDEX_MAP (Index(4)+Name[128](256)=260). */
    const ULONG need = 4u + 260u;
    if (!iftable || *size < need)
    {
        *size = need;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    uint8_t* b = (uint8_t*)iftable;
    iphlp_zero(b, need);
    iphlp_wr32(b, 1u);
    iphlp_wr32(b + 4u, IPHLP_IF_INDEX_ETH0);
    iphlp_copy_w_from_a((wchar_t16*)(b + 8u), 128u, "eth0");
    *size = need;
    return NO_ERROR;
}

__declspec(dllexport) DWORD NotifyAddrChange(HANDLE* handle, void* overlapped)
{
    if (handle)
        *handle = (HANDLE)0;
    if (overlapped)
        return 997u /* ERROR_IO_PENDING */;
    return NO_ERROR;
}

__declspec(dllexport) DWORD NotifyRouteChange(HANDLE* handle, void* overlapped)
{
    if (handle)
        *handle = (HANDLE)0;
    if (overlapped)
        return 997u;
    return NO_ERROR;
}

__declspec(dllexport) BOOL CancelIPChangeNotify(void* overlapped)
{
    (void)overlapped;
    return 1;
}

__declspec(dllexport) DWORD GetUnicastIpAddressTable(unsigned short family, void** table)
{
    (void)family;
    if (table)
        *table = (void*)0;
    return ERROR_NO_DATA;
}

__declspec(dllexport) DWORD GetUnicastIpAddressEntry(void* row)
{
    (void)row;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD GetIpInterfaceTable(unsigned short family, void** table)
{
    (void)family;
    if (table)
        *table = (void*)0;
    return ERROR_NO_DATA;
}

__declspec(dllexport) DWORD GetIpInterfaceEntry(void* row)
{
    (void)row;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD SetIpInterfaceEntry(void* row)
{
    (void)row;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD SetUnicastIpAddressEntry(void* row)
{
    (void)row;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD CreateUnicastIpAddressEntry(void* row)
{
    (void)row;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD DeleteUnicastIpAddressEntry(void* row)
{
    (void)row;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD GetTcp6Table(void* tbl, ULONG* size, BOOL order)
{
    (void)tbl;
    (void)order;
    if (size)
        *size = 0;
    return ERROR_NO_DATA;
}

__declspec(dllexport) DWORD GetTcp6Table2(void* tbl, ULONG* size, BOOL order)
{
    (void)tbl;
    (void)order;
    if (size)
        *size = 0;
    return ERROR_NO_DATA;
}

__declspec(dllexport) DWORD GetUdp6Table(void* tbl, ULONG* size, BOOL order)
{
    (void)tbl;
    (void)order;
    if (size)
        *size = 0;
    return ERROR_NO_DATA;
}

__declspec(dllexport) DWORD SetTcpEntry(void* row)
{
    (void)row;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD AddIPAddress(ULONG addr, ULONG mask, DWORD if_idx, DWORD* ntex_ctx, DWORD* ntex_inst)
{
    (void)addr;
    (void)mask;
    (void)if_idx;
    if (ntex_ctx)
        *ntex_ctx = 0;
    if (ntex_inst)
        *ntex_inst = 0;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD DeleteIPAddress(ULONG ntex_ctx)
{
    (void)ntex_ctx;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD SendARP(ULONG dst, ULONG src, void* mac, ULONG* mac_len)
{
    (void)dst;
    (void)src;
    if (mac && mac_len && *mac_len >= 6u)
        iphlp_zero(mac, 6u);
    if (mac_len)
        *mac_len = 0;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD GetIpStatistics(void* stats)
{
    if (stats)
        iphlp_zero(stats, 92u);
    return NO_ERROR;
}

__declspec(dllexport) DWORD GetIpStatisticsEx(void* stats, ULONG family)
{
    (void)family;
    return GetIpStatistics(stats);
}

__declspec(dllexport) DWORD GetTcpStatistics(void* stats)
{
    if (stats)
        iphlp_zero(stats, 56u);
    return NO_ERROR;
}

__declspec(dllexport) DWORD GetUdpStatistics(void* stats)
{
    if (stats)
        iphlp_zero(stats, 20u);
    return NO_ERROR;
}

__declspec(dllexport) DWORD GetIcmpStatistics(void* stats)
{
    if (stats)
        iphlp_zero(stats, 96u);
    return NO_ERROR;
}

__declspec(dllexport) DWORD ConvertInterfaceIndexToLuid(DWORD if_idx, void* luid)
{
    if (!luid)
        return ERROR_INVALID_PARAMETER;
    const uint64_t val = iphlp_make_luid(if_idx);
    if (val == 0ULL)
        return ERROR_INVALID_PARAMETER;
    iphlp_wr64((uint8_t*)luid, val);
    return NO_ERROR;
}

__declspec(dllexport) DWORD ConvertInterfaceLuidToIndex(const void* luid, DWORD* if_idx)
{
    if (!luid || !if_idx)
        return ERROR_INVALID_PARAMETER;
    const uint64_t val = iphlp_rd64((const uint8_t*)luid);
    if (val == iphlp_make_luid(IPHLP_IF_INDEX_LOOPBACK))
    {
        *if_idx = IPHLP_IF_INDEX_LOOPBACK;
        return NO_ERROR;
    }
    if (val == iphlp_make_luid(IPHLP_IF_INDEX_ETH0))
    {
        *if_idx = IPHLP_IF_INDEX_ETH0;
        return NO_ERROR;
    }
    return ERROR_INVALID_PARAMETER;
}

__declspec(dllexport) DWORD ConvertInterfaceLuidToNameW(const void* luid, wchar_t16* name, unsigned long long len)
{
    if (!luid || !name || len < 12u)
        return ERROR_INVALID_PARAMETER;
    DWORD idx = 0;
    if (ConvertInterfaceLuidToIndex(luid, &idx) != NO_ERROR)
        return ERROR_INVALID_PARAMETER;
    iphlp_copy_w_from_a(name, (size_t)len, (idx == IPHLP_IF_INDEX_LOOPBACK) ? "loopback_0" : "ethernet_0");
    return NO_ERROR;
}

__declspec(dllexport) DWORD ConvertInterfaceNameToLuidW(const wchar_t16* name, void* luid)
{
    if (!name || !luid)
        return ERROR_INVALID_PARAMETER;
    if (name[0] == 'l' || name[0] == 'L')
    {
        iphlp_wr64((uint8_t*)luid, iphlp_make_luid(IPHLP_IF_INDEX_LOOPBACK));
        return NO_ERROR;
    }
    if (name[0] == 'e' || name[0] == 'E')
    {
        iphlp_wr64((uint8_t*)luid, iphlp_make_luid(IPHLP_IF_INDEX_ETH0));
        return NO_ERROR;
    }
    return ERROR_INVALID_PARAMETER;
}
