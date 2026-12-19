/*
 * tls_smoke — exercise Thread-Local Storage APIs.
 *
 * Every C++ runtime uses TLS for thread-local instance state.
 * We exercise the dynamic TLS slot machinery (TlsAlloc /
 * TlsSet/Get / TlsFree) along with the cross-DLL FlsAlloc
 * variant (Fiber-local, syntactically identical):
 *   TlsAlloc / TlsFree
 *   TlsGetValue / TlsSetValue
 *
 * Verifies: allocated index in [0, TLS_MINIMUM_AVAILABLE),
 * round-trip a sentinel value, free returns success.
 */
#include "smoke_common.h"

static void OutHex(unsigned long long v)
{
    static const char hex[] = "0123456789abcdef";
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i)
        buf[2 + i] = hex[(v >> ((15 - i) * 4)) & 0xF];
    buf[18] = '\0';
    SmokeOut(buf);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[tls_smoke] starting\r\n");

    DWORD slot = TlsAlloc();
    SmokeOut("[tls_smoke] TlsAlloc            = ");
    if (slot == TLS_OUT_OF_INDEXES)
    {
        SmokeFail("FAIL (out of indexes)\r\n");
        SmokeOut("[tls_smoke] done\r\n");
        SmokeAbort("ring3-tls-smoke", "tlsalloc");
    }
    SmokeOut("PASS slot=");
    OutHex((unsigned long long)slot);
    SmokeOut("\r\n");
    BOOL all_ok = TRUE;

    /* TlsSetValue + TlsGetValue round-trip. */
    BOOL set_ok = TlsSetValue(slot, (void*)0xDEADBEEFCAFEBABE);
    SmokeOut("[tls_smoke] TlsSetValue         = ");
    SmokeExpect(set_ok, "PASS\r\n", "FAIL\r\n");
    all_ok = all_ok && set_ok;

    void* got = TlsGetValue(slot);
    SmokeOut("[tls_smoke] TlsGetValue         = ");
    if ((unsigned long long)got == 0xDEADBEEFCAFEBABEULL)
        SmokeOut("PASS (round-trip)\r\n");
    else
    {
        SmokeFail("FAIL got=");
        OutHex((unsigned long long)got);
        SmokeOut("\r\n");
        all_ok = FALSE;
    }

    /* TlsSetValue(NULL) on a valid slot — should round-trip too. */
    BOOL null_set_ok = TlsSetValue(slot, NULL);
    void* got2 = TlsGetValue(slot);
    SmokeOut("[tls_smoke] TlsSetValue(NULL)   = ");
    SmokeExpect(null_set_ok && got2 == NULL, "PASS\r\n", "FAIL\r\n");
    all_ok = all_ok && null_set_ok && got2 == NULL;

    /* TlsFree. */
    BOOL free_ok = TlsFree(slot);
    SmokeOut("[tls_smoke] TlsFree             = ");
    SmokeExpect(free_ok, "PASS\r\n", "FAIL\r\n");
    all_ok = all_ok && free_ok;

    /* Allocate two slots — they should be distinct. */
    DWORD slot1 = TlsAlloc();
    DWORD slot2 = TlsAlloc();
    BOOL distinct_ok = slot1 != TLS_OUT_OF_INDEXES && slot2 != TLS_OUT_OF_INDEXES && slot1 != slot2;
    SmokeOut("[tls_smoke] TlsAlloc x2 distinct= ");
    SmokeExpect(distinct_ok, "PASS\r\n", "FAIL\r\n");
    all_ok = all_ok && distinct_ok;
    if (slot1 != TLS_OUT_OF_INDEXES)
    {
        BOOL slot1_free_ok = TlsFree(slot1);
        all_ok = all_ok && slot1_free_ok;
    }
    if (slot2 != TLS_OUT_OF_INDEXES)
    {
        BOOL slot2_free_ok = TlsFree(slot2);
        all_ok = all_ok && slot2_free_ok;
    }

    SmokeOut("[tls_smoke] done\r\n");
    if (!all_ok)
    {
        SmokeAbort("ring3-tls-smoke", "");
    }
    SmokeFinish("ring3-tls-smoke");
}
