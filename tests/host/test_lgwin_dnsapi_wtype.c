/* LG-win32-userland-libs (triage-E U30): DnsQuery must not stamp its A-record
 * payload with the caller's requested wType. A non-A query gets
 * DNS_INFO_NO_RECORDS; an A / ANY query gets a record typed A. Includes the
 * shipping dnsapi.c with the int-0x80 helpers replaced by host mocks
 * (DUETOS_DNSAPI_HOST_TEST). */
#include "w2a_c_check.h"
#include <stdlib.h>

#define DUETOS_DNSAPI_HOST_TEST 1
static int g_resolve_calls = 0;
static long long g_resolve_rv = -1;
static long long dns_sock_op(long long op, long long a1, long long a2)
{
    (void)a1;
    (void)a2;
    if (op == 12)
        ++g_resolve_calls;
    return g_resolve_rv;
}
static void* dns_alloc(unsigned long long bytes)
{
    return calloc(1, (size_t)bytes);
}
static void dns_free(void* p)
{
    free(p);
}
#define __declspec(x)
#include "../../userland/libs/dnsapi/dnsapi.c"
#undef __declspec

static void test_a_query_gets_a_record(void)
{
    void* res = (void*)0;
    W2A_EXPECT(DnsQuery_A("10.1.2.3", 1, 0, (void*)0, &res, (void*)0) == 0);
    W2A_EXPECT(res != (void*)0);
    if (res)
    {
        DNS_RECORD_A64* r = (DNS_RECORD_A64*)res;
        W2A_EXPECT(r->wType == 1u);
        W2A_EXPECT(r->wDataLength == 4u);
        W2A_EXPECT(r->IpAddress == (DWORD)(10u | (1u << 8) | (2u << 16) | (3u << 24)));
        DnsRecordListFree(res, 1);
    }
}

static void test_any_query_is_typed_a(void)
{
    void* res = (void*)0;
    W2A_EXPECT(DnsQuery_A("10.1.2.3", 255, 0, (void*)0, &res, (void*)0) == 0);
    W2A_EXPECT(res != (void*)0 && ((DNS_RECORD_A64*)res)->wType == 1u);
    DnsRecordListFree(res, 1);
}

static void test_non_a_query_has_no_records(void)
{
    static const WORD types[] = {28 /* AAAA */, 15 /* MX */, 16 /* TXT */, 5 /* CNAME */, 12 /* PTR */};
    for (unsigned i = 0; i < sizeof(types) / sizeof(types[0]); ++i)
    {
        void* res = (void*)1;
        long st = DnsQuery_A("10.1.2.3", types[i], 0, (void*)0, &res, (void*)0);
        W2A_EXPECT(st == 9501L); /* DNS_INFO_NO_RECORDS */
        W2A_EXPECT(res == (void*)0);
        void* resw = (void*)1;
        static const WCHAR wname[] = {'1', '0', '.', '1', '.', '2', '.', '3', 0};
        W2A_EXPECT(DnsQuery_W(wname, types[i], 0, (void*)0, &resw, (void*)0) == 9501L);
        W2A_EXPECT(resw == (void*)0);
    }
}

static void test_failures_are_told_apart(void)
{
    static const long long kCases[][2] = {
        {-2, 9003 /* NAME_ERROR */}, {-11, 9002 /* SERVER_FAILURE */}, {-110, 1460 /* ERROR_TIMEOUT */}};
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        void* res = (void*)1;
        g_resolve_rv = kCases[i][0];
        W2A_EXPECT(DnsQuery_A("busy.example", 1, 0, (void*)0, &res, (void*)0) == (long)kCases[i][1]);
        W2A_EXPECT(res == (void*)0);
    }
}

int main(void)
{
    test_failures_are_told_apart();
    test_a_query_gets_a_record();
    test_any_query_is_typed_a();
    test_non_a_query_has_no_records();
    return w2a_finish("lgwin_dnsapi_wtype");
}
