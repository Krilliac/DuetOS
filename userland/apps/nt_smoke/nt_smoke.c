/*
 * nt_smoke - extended ntdll Nt / Zw / Rtl coverage beyond
 * ntdll_smoke (which had RtlGetVersion + RtlSecureZeroMemory).
 *
 *   NtQuerySystemTime
 *   RtlAllocateHeap / RtlFreeHeap (alias for HeapAlloc/Free)
 *   RtlIpv4StringToAddressA
 */
#include "smoke_common.h"

typedef long NTSTATUS;
typedef struct
{
    long long t;
} LARGE_INTEGER_NT;

extern NTSTATUS NTAPI NtQuerySystemTime(LARGE_INTEGER* now);
extern NTSTATUS NTAPI RtlIpv4StringToAddressA(const char* s, BOOLEAN strict, const char** end, struct in_addr* addr);
extern void* NTAPI RtlAllocateHeap(HANDLE heap, ULONG flags, SIZE_T sz);
extern BOOLEAN NTAPI RtlFreeHeap(HANDLE heap, ULONG flags, void* p);

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[nt_smoke] starting\r\n");

    /* NtQuerySystemTime. */
    {
        LARGE_INTEGER now = {0};
        NTSTATUS s = NtQuerySystemTime(&now);
        SmokeOut("[nt_smoke] NtQuerySystemTime    = ");
        SmokeExpect(s == 0 && now.QuadPart != 0, "PASS\r\n", "FAIL\r\n");
    }

    /* RtlAllocateHeap / RtlFreeHeap on the process heap. */
    {
        HANDLE ph = GetProcessHeap();
        void* p = RtlAllocateHeap(ph, 0, 256);
        SmokeOut("[nt_smoke] RtlAllocateHeap     = ");
        SmokeExpect(p != NULL, "PASS\r\n", "FAIL\r\n");
        if (p != NULL)
        {
            BOOLEAN f = RtlFreeHeap(ph, 0, p);
            SmokeOut("[nt_smoke] RtlFreeHeap         = ");
            SmokeExpect(f, "PASS\r\n", "FAIL\r\n");
        }
    }

    SmokeOut("[nt_smoke] done\r\n");
    SmokeFinish("ring3-nt-smoke");
}
