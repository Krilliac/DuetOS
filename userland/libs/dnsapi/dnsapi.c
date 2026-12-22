/*
 * userland/libs/dnsapi/dnsapi.c — DuetOS Win32 DNS Client API (dnsapi.dll).
 *
 * Implements DnsQuery_A / DnsQuery_W / DnsQuery_UTF8, DnsRecordListFree,
 * DnsFree, DnsQueryConfig, DnsQueryConfigAllocEx (imported by Windows
 * nslookup.exe and network tools), DnsValidateName_A/W, DnsNameCompare_A/W.
 *
 * Backed by SYS_SOCKET_OP (153) kSockOpResolveA (12) and kSockOpGetLease (13).
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10500000).
 */

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned int DWORD;
typedef int BOOL;
typedef long DNS_STATUS;

#define ERROR_SUCCESS 0L
#define ERROR_INVALID_PARAMETER 87L
#define ERROR_NOT_ENOUGH_MEMORY 8L
#define ERROR_MORE_DATA 234L
#define ERROR_TIMEOUT 1460L
#define DNS_ERROR_RCODE_SERVER_FAILURE 9002L
#define DNS_ERROR_RCODE_NAME_ERROR 9003L
#define DNS_INFO_NO_RECORDS 9501L

#define DNS_TYPE_A 0x0001u
#define DNS_CONFIG_DNS_SERVER_LIST 6u
#define DNS_CONFIG_PRIMARY_DOMAIN_NAME_W 0u
#define DNS_CONFIG_PRIMARY_DOMAIN_NAME_A 1u

#ifndef DUETOS_DNSAPI_HOST_TEST
static long long dns_sock_op(long long op, long long a1, long long a2)
{
    long long rv;
    register long long r10_reg __asm__("r10") = 0;
    register long long r8_reg __asm__("r8") = 0;
    register long long r9_reg __asm__("r9") = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)153 /* SYS_SOCKET_OP */), "D"(op), "S"(a1), "d"(a2), "r"(r10_reg), "r"(r8_reg),
                       "r"(r9_reg)
                     : "memory");
    return rv;
}

static void* dns_alloc(unsigned long long bytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)194 /* SYS_HEAPEX_ALLOC */), "D"(0x50000000LL), "S"((long long)bytes)
                     : "memory");
    if (rv != 0)
    {
        BYTE* p = (BYTE*)rv;
        for (unsigned long long i = 0; i < bytes; ++i)
            p[i] = 0;
    }
    return (void*)rv;
}

static void dns_free(void* ptr)
{
    if (!ptr)
        return;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)195 /* SYS_HEAPEX_FREE */), "D"(0x50000000LL), "S"((long long)ptr)
                     : "memory");
    (void)rv;
}
#endif /* DUETOS_DNSAPI_HOST_TEST: tests supply dns_sock_op / dns_alloc / dns_free */

/* Windows x64 DNS_RECORD layout (head + A-record payload):
 *   +0   DNS_RECORD* pNext
 *   +8   PSTR/PWSTR  pName
 *   +16  WORD        wType
 *   +18  WORD        wDataLength
 *   +20  DWORD       Flags
 *   +24  DWORD       dwTtl
 *   +28  DWORD       dwReserved
 *   +32  DWORD       Data.A.IpAddress (network byte order)
 */
typedef struct _DNS_RECORD_A64
{
    struct _DNS_RECORD_A64* pNext;
    void* pName;
    WORD wType;
    WORD wDataLength;
    DWORD Flags;
    DWORD dwTtl;
    DWORD dwReserved;
    DWORD IpAddress;
    DWORD Pad;
} DNS_RECORD_A64;

static int dns_parse_ipv4(const char* s, DWORD* out_be)
{
    if (!s)
        return 0;
    BYTE oct[4];
    int idx = 0;
    const char* p = s;
    while (idx < 4)
    {
        if (*p < '0' || *p > '9')
            return 0;
        unsigned v = 0;
        while (*p >= '0' && *p <= '9')
        {
            v = v * 10u + (unsigned)(*p - '0');
            if (v > 255u)
                return 0;
            ++p;
        }
        oct[idx++] = (BYTE)v;
        if (idx < 4)
        {
            if (*p != '.')
                return 0;
            ++p;
        }
    }
    if (*p != '\0')
        return 0;
    *out_be = (DWORD)oct[0] | ((DWORD)oct[1] << 8) | ((DWORD)oct[2] << 16) | ((DWORD)oct[3] << 24);
    return 1;
}

static DNS_STATUS dns_resolve_common(const char* host_a, int wide_name, WORD wType, void** ppQueryResults)
{
    if (!host_a || host_a[0] == '\0' || !ppQueryResults)
        return ERROR_INVALID_PARAMETER;
    *ppQueryResults = (void*)0;

    DWORD ip_be = 0;
    int ok = dns_parse_ipv4(host_a, &ip_be);
    if (!ok)
    {
        /* Support "localhost" even when no NIC / resolver is active. */
        static const char kLocal[] = "localhost";
        int is_local = 1;
        for (int i = 0; kLocal[i] != '\0' || host_a[i] != '\0'; ++i)
        {
            char c = host_a[i];
            if (c >= 'A' && c <= 'Z')
                c = (char)(c - 'A' + 'a');
            if (c != kLocal[i])
            {
                is_local = 0;
                break;
            }
        }
        if (is_local)
        {
            ip_be = 0x0100007Fu; /* 127.0.0.1 in network byte order */
            ok = 1;
        }
        else
        {
            long long r = dns_sock_op(12 /* kSockOpResolveA */, (long long)host_a, (long long)&ip_be);
            if (r == 0 && ip_be != 0)
                ok = 1;
            else if (r == -11) /* -EAGAIN: resolver busy or failing */
                return DNS_ERROR_RCODE_SERVER_FAILURE;
            else if (r == -110) /* -ETIMEDOUT */
                return ERROR_TIMEOUT;
        }
    }
    if (!ok)
        return DNS_ERROR_RCODE_NAME_ERROR;

    // GAP: no AAAA/MX/TXT/CNAME records, the resolver backend yields A only - revisit when the resolver returns other record types
    /* The resolver backend yields A (IPv4) data only. Only an A query (or
     * ANY / unspecified) may be answered with that payload; a record stamped
     * AAAA/MX/TXT/... with a 4-byte A address is a lie to the caller. */
    if (wType != 0 && wType != 255u && wType != DNS_TYPE_A)
        return DNS_INFO_NO_RECORDS;

    unsigned long long nlen = 0;
    while (host_a[nlen] != '\0' && nlen < 255)
        ++nlen;
    unsigned long long name_bytes = wide_name ? (nlen + 1) * 2ULL : (nlen + 1);
    DNS_RECORD_A64* rec = (DNS_RECORD_A64*)dns_alloc(sizeof(DNS_RECORD_A64) + name_bytes);
    if (!rec)
        return ERROR_NOT_ENOUGH_MEMORY;
    rec->pNext = (DNS_RECORD_A64*)0;
    rec->pName = (void*)(rec + 1);
    rec->wType = DNS_TYPE_A;
    rec->wDataLength = 4u;
    rec->Flags = 0x00000009u; /* Section=Answer(1) | CharSet=Unicode/Ansi */
    rec->dwTtl = 300u;
    rec->IpAddress = ip_be;
    if (wide_name)
    {
        WCHAR* w = (WCHAR*)rec->pName;
        for (unsigned long long i = 0; i < nlen; ++i)
            w[i] = (WCHAR)(unsigned char)host_a[i];
        w[nlen] = 0;
    }
    else
    {
        char* a = (char*)rec->pName;
        for (unsigned long long i = 0; i < nlen; ++i)
            a[i] = host_a[i];
        a[nlen] = '\0';
    }
    *ppQueryResults = (void*)rec;
    return ERROR_SUCCESS;
}

__declspec(dllexport) DNS_STATUS DnsQuery_A(const char* pszName, WORD wType, DWORD Options, void* pExtra,
                                            void** ppQueryResults, void* pReserved)
{
    (void)Options;
    (void)pExtra;
    (void)pReserved;
    return dns_resolve_common(pszName, 0, wType, ppQueryResults);
}

__declspec(dllexport) DNS_STATUS DnsQuery_UTF8(const char* pszName, WORD wType, DWORD Options, void* pExtra,
                                               void** ppQueryResults, void* pReserved)
{
    return DnsQuery_A(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
}

__declspec(dllexport) DNS_STATUS DnsQuery_W(const WCHAR* pszName, WORD wType, DWORD Options, void* pExtra,
                                            void** ppQueryResults, void* pReserved)
{
    (void)Options;
    (void)pExtra;
    (void)pReserved;
    if (!pszName)
        return ERROR_INVALID_PARAMETER;
    char host[256];
    int i = 0;
    for (; i < 255 && pszName[i] != 0; ++i)
        host[i] = (char)(pszName[i] <= 0x7Fu ? pszName[i] : '?');
    host[i] = '\0';
    return dns_resolve_common(host, 1, wType, ppQueryResults);
}

__declspec(dllexport) void DnsRecordListFree(void* pRecordList, int FreeType)
{
    (void)FreeType;
    DNS_RECORD_A64* cur = (DNS_RECORD_A64*)pRecordList;
    while (cur)
    {
        DNS_RECORD_A64* next = cur->pNext;
        dns_free(cur);
        cur = next;
    }
}

__declspec(dllexport) void DnsFree(void* pData, int FreeType)
{
    if (!pData)
        return;
    if (FreeType == 1 /* DnsFreeRecordList */)
    {
        DnsRecordListFree(pData, FreeType);
        return;
    }
    dns_free(pData);
}

static DWORD dns_get_server_ip_be(void)
{
    BYTE lease[40];
    for (int i = 0; i < 40; ++i)
        lease[i] = 0;
    long long r = dns_sock_op(13 /* kSockOpGetLease */, (long long)lease, (long long)sizeof(lease));
    if (r == 0 && *(DWORD*)(lease + 0) != 0u)
    {
        DWORD dns_be = *(DWORD*)(lease + 16);
        if (dns_be != 0u)
            return dns_be;
    }
    return 0x0302000Au; /* 10.0.2.3 (QEMU SLIRP default DNS) */
}

__declspec(dllexport) DNS_STATUS DnsQueryConfig(DWORD Config, DWORD Flag, const WCHAR* pwsAdapterName, void* pReserved,
                                                void* pBuffer, DWORD* pBufLen)
{
    (void)Flag;
    (void)pwsAdapterName;
    (void)pReserved;
    if (!pBufLen)
        return ERROR_INVALID_PARAMETER;
    if (Config == DNS_CONFIG_DNS_SERVER_LIST)
    {
        const DWORD need = 8u; /* IP4_ARRAY: DWORD AddrCount + DWORD AddrArray[1] */
        if (!pBuffer || *pBufLen < need)
        {
            *pBufLen = need;
            return ERROR_MORE_DATA;
        }
        DWORD* out = (DWORD*)pBuffer;
        out[0] = 1u;
        out[1] = dns_get_server_ip_be();
        *pBufLen = need;
        return ERROR_SUCCESS;
    }
    if (Config == DNS_CONFIG_PRIMARY_DOMAIN_NAME_W)
    {
        static const WCHAR kDomW[] = {'l', 'o', 'c', 'a', 'l', 0};
        const DWORD need = (DWORD)sizeof(kDomW);
        if (!pBuffer || *pBufLen < need)
        {
            *pBufLen = need;
            return ERROR_MORE_DATA;
        }
        WCHAR* w = (WCHAR*)pBuffer;
        for (unsigned i = 0; i < sizeof(kDomW) / sizeof(WCHAR); ++i)
            w[i] = kDomW[i];
        *pBufLen = need;
        return ERROR_SUCCESS;
    }
    if (Config == DNS_CONFIG_PRIMARY_DOMAIN_NAME_A)
    {
        static const char kDomA[] = "local";
        const DWORD need = (DWORD)sizeof(kDomA);
        if (!pBuffer || *pBufLen < need)
        {
            *pBufLen = need;
            return ERROR_MORE_DATA;
        }
        char* a = (char*)pBuffer;
        for (unsigned i = 0; i < sizeof(kDomA); ++i)
            a[i] = kDomA[i];
        *pBufLen = need;
        return ERROR_SUCCESS;
    }
    *pBufLen = 0;
    return ERROR_SUCCESS;
}

__declspec(dllexport) void* DnsQueryConfigAllocEx(DWORD Config, const WCHAR* pwsAdapterName, DWORD fLocalAlloc)
{
    (void)fLocalAlloc;
    DWORD need = 0;
    DNS_STATUS st = DnsQueryConfig(Config, 0, pwsAdapterName, (void*)0, (void*)0, &need);
    if (st != ERROR_MORE_DATA && st != ERROR_SUCCESS)
        return (void*)0;
    if (need == 0)
        need = 16u;
    void* buf = dns_alloc(need);
    if (!buf)
        return (void*)0;
    if (DnsQueryConfig(Config, 0, pwsAdapterName, (void*)0, buf, &need) != ERROR_SUCCESS)
    {
        dns_free(buf);
        return (void*)0;
    }
    return buf;
}

__declspec(dllexport) DNS_STATUS DnsValidateName_A(const char* pszName, int Format)
{
    (void)Format;
    if (!pszName || pszName[0] == '\0')
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

__declspec(dllexport) DNS_STATUS DnsValidateName_W(const WCHAR* pszName, int Format)
{
    (void)Format;
    if (!pszName || pszName[0] == 0)
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

__declspec(dllexport) BOOL DnsNameCompare_A(const char* pName1, const char* pName2)
{
    if (!pName1 || !pName2)
        return 0;
    while (*pName1 && *pName2)
    {
        char a = *pName1++, b = *pName2++;
        if (a >= 'A' && a <= 'Z')
            a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z')
            b = (char)(b - 'A' + 'a');
        if (a != b)
            return 0;
    }
    return *pName1 == *pName2;
}

__declspec(dllexport) BOOL DnsNameCompare_W(const WCHAR* pName1, const WCHAR* pName2)
{
    if (!pName1 || !pName2)
        return 0;
    while (*pName1 && *pName2)
    {
        WCHAR a = *pName1++, b = *pName2++;
        if (a >= 'A' && a <= 'Z')
            a = (WCHAR)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z')
            b = (WCHAR)(b - 'A' + 'a');
        if (a != b)
            return 0;
    }
    return *pName1 == *pName2;
}
