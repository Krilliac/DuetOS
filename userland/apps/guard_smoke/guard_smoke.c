/*
 * guard_smoke -- prove STATUS_GUARD_PAGE_VIOLATION delivery to userland.
 *
 * VirtualAlloc a page with PAGE_READWRITE | PAGE_GUARD, then write to
 * it. The kernel must deliver STATUS_GUARD_PAGE_VIOLATION (0x80000001)
 * to our Vectored Exception Handler BEFORE the write retries. The
 * handler verifies the exception code and the ExceptionInformation
 * vector (access type + faulting VA), then returns
 * EXCEPTION_CONTINUE_EXECUTION -- the write retries, succeeds (the
 * guard was one-shot), and control returns to normal flow.
 *
 * A second write to the same page must NOT trigger another exception
 * (the guard was already consumed).
 *
 * L09 C5: a READ of an armed guard page must fault too (access type 0),
 * and a read of a PAGE_NOACCESS page must raise STATUS_ACCESS_VIOLATION
 * (0xC0000005). Before C5 both pages were mapped user-readable, so the
 * reads succeeded silently and these cases reported 0 hits.
 *
 * Exit 0 and the ring3-guard-smoke PASS verdict on success.
 */
#include "smoke_common.h"

extern void* RtlAddVectoredExceptionHandler(unsigned long First, void* Handler);
extern unsigned long RtlRemoveVectoredExceptionHandler(void* Handle);
/* ntdll -> SYS_PROCESS_VM_QUERY. kernel32!VirtualQuery is a v0 stub that
 * always reports PAGE_READWRITE, so the kernel's answer is read here. */
extern long NtQueryVirtualMemory(void* ProcessHandle, void* BaseAddress, int MemoryInformationClass,
                                 void* MemoryInformation, unsigned long long MemoryInformationLength,
                                 unsigned long long* ReturnLength);

#define EXC_GUARD_PAGE 0x80000001UL
#define EXC_ACCESS_VIOLATION 0xC0000005UL
#define VEH_CONTINUE_EXECUTION (-1)
#define VEH_CONTINUE_SEARCH (0)

static void OutHex(unsigned long long v)
{
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i)
        buf[2 + i] = "0123456789abcdef"[(v >> ((15 - i) * 4)) & 0xF];
    buf[18] = 0;
    SmokeOut(buf);
}

/* State shared between the main thread and the VEH handler. */
static volatile int g_guard_hits;
static volatile unsigned long g_guard_code;
static volatile unsigned long long g_guard_access_type;
static volatile unsigned long long g_guard_fault_va;

/* PAGE_NOACCESS case: the handler re-protects this page PAGE_READONLY so
 * the faulting read can retry. */
static volatile unsigned long long g_noaccess_page;
static volatile int g_av_hits;
static volatile unsigned long long g_av_access_type;
static volatile unsigned long long g_av_fault_va;

/*
 * VEH handler: handles STATUS_GUARD_PAGE_VIOLATION (recording exception info
 * and retrying after the kernel clears the one-shot guard) and
 * STATUS_ACCESS_VIOLATION on g_noaccess_page (re-protecting it PAGE_READONLY
 * so the faulting read can retry).
 */
static long __attribute__((ms_abi)) veh_guard_handler(void* ExceptionInfo)
{
    void** ep = (void**)ExceptionInfo;
    unsigned char* rec = (unsigned char*)ep[0];
    unsigned long code = *(unsigned int*)(rec + 0x00); /* ExceptionCode */

    if (code == EXC_GUARD_PAGE)
    {
        unsigned int nparams = *(unsigned int*)(rec + 0x18); /* NumberParameters */
        g_guard_code = code;
        if (nparams >= 2)
        {
            /* EXCEPTION_RECORD64 layout (matching seh_dispatch.cpp):
             *   ExceptionCode       0x00  u32
             *   ExceptionFlags      0x04  u32
             *   ExceptionRecordPtr  0x08  u64
             *   ExceptionAddress    0x10  u64
             *   NumberParameters    0x18  u32
             *   _alignment          0x1C  u32
             *   ExceptionInformation 0x20 u64[15]
             */
            g_guard_access_type = *(unsigned long long*)(rec + 0x20);
            g_guard_fault_va = *(unsigned long long*)(rec + 0x28);
        }
        ++g_guard_hits;
        return VEH_CONTINUE_EXECUTION;
    }
    if (code == EXC_ACCESS_VIOLATION && g_noaccess_page != 0)
    {
        unsigned int nparams = *(unsigned int*)(rec + 0x18);
        unsigned long long va = (nparams >= 2) ? *(unsigned long long*)(rec + 0x28) : 0;
        if (va >= g_noaccess_page && va < g_noaccess_page + 4096)
        {
            DWORD old = 0;
            g_av_access_type = *(unsigned long long*)(rec + 0x20);
            g_av_fault_va = va;
            ++g_av_hits;
            /* Make the retry succeed; a failure here would loop on the
             * fault, so stop handling the page after the first hit. */
            if (!VirtualProtect((void*)g_noaccess_page, 4096, PAGE_READONLY, &old))
                g_noaccess_page = 0;
            return VEH_CONTINUE_EXECUTION;
        }
    }
    return VEH_CONTINUE_SEARCH;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[guard_smoke] starting\r\n");
    int fail = 0;

    /* Register our Vectored Exception Handler first-in-line. */
    void* veh = RtlAddVectoredExceptionHandler(1u, (void*)&veh_guard_handler);
    if (veh == 0)
    {
        SmokeOut("[guard_smoke] VEH register failed\r\n");
        SmokeAbort("ring3-guard-smoke", "");
    }

    /* Allocate a single page with PAGE_GUARD. */
    volatile int* ptr =
        (volatile int*)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | 0x100 /* PAGE_GUARD */);
    if (ptr == NULL)
    {
        SmokeOut("[guard_smoke] VirtualAlloc failed\r\n");
        SmokeAbort("ring3-guard-smoke", "");
    }
    SmokeOut("[guard_smoke] guard page at ");
    OutHex((unsigned long long)ptr);
    SmokeOut("\r\n");

    /* ---- Test 1: write triggers STATUS_GUARD_PAGE_VIOLATION ---- */
    g_guard_hits = 0;
    g_guard_code = 0;
    g_guard_access_type = 0xFFFFFFFF; /* sentinel */
    g_guard_fault_va = 0;

    *ptr = 0x42; /* triggers the guard */

    if (g_guard_hits == 1 && g_guard_code == EXC_GUARD_PAGE)
    {
        SmokeOut("[guard_smoke] guard-exception-delivered: PASS\r\n");
    }
    else
    {
        SmokeFail("[guard_smoke] guard-exception-delivered: FAIL (hits=");
        OutHex((unsigned long long)g_guard_hits);
        SmokeOut(" code=");
        OutHex((unsigned long long)g_guard_code);
        SmokeOut(")\r\n");
        fail = 1;
    }

    /* Verify the access type (1 = write). */
    if (g_guard_access_type == 1)
    {
        SmokeOut("[guard_smoke] access-type-write: PASS\r\n");
    }
    else
    {
        SmokeFail("[guard_smoke] access-type-write: FAIL (got ");
        OutHex(g_guard_access_type);
        SmokeOut(")\r\n");
        fail = 1;
    }

    /* Verify the faulting VA is inside our guard page. */
    {
        unsigned long long va = g_guard_fault_va;
        unsigned long long base = (unsigned long long)ptr;
        if (va >= base && va < base + 4096)
        {
            SmokeOut("[guard_smoke] fault-va: PASS\r\n");
        }
        else
        {
            SmokeFail("[guard_smoke] fault-va: FAIL (va=");
            OutHex(va);
            SmokeOut(" base=");
            OutHex(base);
            SmokeOut(")\r\n");
            fail = 1;
        }
    }

    /* Verify the value was actually written. */
    if (*ptr == 0x42)
    {
        SmokeOut("[guard_smoke] value-written: PASS\r\n");
    }
    else
    {
        SmokeFail("[guard_smoke] value-written: FAIL\r\n");
        fail = 1;
    }

    /* ---- Test 2: second write must NOT trigger another guard ---- */
    int before = g_guard_hits;
    *ptr = 0x43;
    if (g_guard_hits == before)
    {
        SmokeOut("[guard_smoke] guard-one-shot: PASS\r\n");
    }
    else
    {
        SmokeFail("[guard_smoke] guard-one-shot: FAIL (guard fired twice)\r\n");
        fail = 1;
    }

    /* ---- Test 3 (L09 C5): a READ of an armed guard page faults ---- */
    {
        volatile int* rptr =
            (volatile int*)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | 0x100 /* PAGE_GUARD */);
        if (rptr == NULL)
        {
            SmokeFail("[guard_smoke] read-guard-delivered: FAIL (VirtualAlloc)\r\n");
            fail = 1;
        }
        else
        {
            g_guard_hits = 0;
            g_guard_code = 0;
            g_guard_access_type = 0xFFFFFFFF;
            g_guard_fault_va = 0;
            int v = *rptr; /* must trigger the guard */
            unsigned long long base = (unsigned long long)rptr;
            if (g_guard_hits == 1 && g_guard_code == EXC_GUARD_PAGE && g_guard_access_type == 0 &&
                g_guard_fault_va >= base && g_guard_fault_va < base + 4096 && v == 0)
            {
                SmokeOut("[guard_smoke] read-guard-delivered: PASS\r\n");
            }
            else
            {
                SmokeFail("[guard_smoke] read-guard-delivered: FAIL (hits=");
                OutHex((unsigned long long)g_guard_hits);
                SmokeOut(" access=");
                OutHex(g_guard_access_type);
                SmokeOut(")\r\n");
                fail = 1;
            }
            before = g_guard_hits;
            v = *rptr; /* guard consumed: no second exception */
            if (g_guard_hits == before && v == 0)
            {
                SmokeOut("[guard_smoke] read-guard-one-shot: PASS\r\n");
            }
            else
            {
                SmokeFail("[guard_smoke] read-guard-one-shot: FAIL\r\n");
                fail = 1;
            }
            VirtualFree((void*)rptr, 0, MEM_RELEASE);
        }
    }

    /* ---- Test 4 (L09 C5): a READ of a PAGE_NOACCESS page raises AV ---- */
    {
        volatile int* nptr = (volatile int*)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        if (nptr == NULL)
        {
            SmokeFail("[guard_smoke] noaccess-read-av: FAIL (VirtualAlloc)\r\n");
            fail = 1;
        }
        else
        {
            g_av_hits = 0;
            g_av_access_type = 0xFFFFFFFF;
            g_av_fault_va = 0;
            g_noaccess_page = (unsigned long long)nptr;
            int v = *nptr; /* must raise STATUS_ACCESS_VIOLATION */
            g_noaccess_page = 0;
            unsigned long long base = (unsigned long long)nptr;
            if (g_av_hits == 1 && g_av_access_type == 0 && g_av_fault_va >= base && g_av_fault_va < base + 4096 &&
                v == 0)
            {
                SmokeOut("[guard_smoke] noaccess-read-av: PASS\r\n");
            }
            else
            {
                SmokeFail("[guard_smoke] noaccess-read-av: FAIL (hits=");
                OutHex((unsigned long long)g_av_hits);
                SmokeOut(" access=");
                OutHex(g_av_access_type);
                SmokeOut(")\r\n");
                fail = 1;
            }
            {
                MEMORY_BASIC_INFORMATION mbi;
                DWORD old_protect = 0;
                mbi.State = 0;
                mbi.Protect = 0;
                if (VirtualProtect((void*)nptr, 4096, PAGE_NOACCESS, &old_protect) &&
                    NtQueryVirtualMemory((void*)(long long)-1, (void*)nptr, 0 /* MemoryBasicInformation */, &mbi,
                                         sizeof(mbi), 0) == 0 &&
                    mbi.State == MEM_COMMIT && mbi.Protect == PAGE_NOACCESS)
                {
                    SmokeOut("[guard_smoke] noaccess-query-committed: PASS\r\n");
                }
                else
                {
                    SmokeFail("[guard_smoke] noaccess-query-committed: FAIL (state=");
                    OutHex((unsigned long long)mbi.State);
                    SmokeOut(" protect=");
                    OutHex((unsigned long long)mbi.Protect);
                    SmokeOut(")\r\n");
                    fail = 1;
                }
            }
            VirtualFree((void*)nptr, 0, MEM_RELEASE);
        }
    }

    /* ---- Test 5 (L09 C5 r2): re-committing an already-committed small-region
     * page updates hardware PTE flags (PAGE_NOACCESS and PAGE_GUARD). ---- */
    {
        volatile int* cptr = (volatile int*)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (cptr == NULL)
        {
            SmokeFail("[guard_smoke] recommit-noaccess-av: FAIL (VirtualAlloc)\r\n");
            fail = 1;
        }
        else
        {
            *cptr = 0x5A;
            if (VirtualAlloc((void*)cptr, 4096, MEM_COMMIT, PAGE_NOACCESS) != (void*)cptr)
            {
                SmokeFail("[guard_smoke] recommit-noaccess-av: FAIL (recommit NOACCESS)\r\n");
                fail = 1;
            }
            else
            {
                g_av_hits = 0;
                g_av_access_type = 0xFFFFFFFF;
                g_av_fault_va = 0;
                g_noaccess_page = (unsigned long long)cptr;
                int v = *cptr; /* must raise STATUS_ACCESS_VIOLATION */
                g_noaccess_page = 0;
                unsigned long long base = (unsigned long long)cptr;
                if (g_av_hits == 1 && g_av_access_type == 0 && g_av_fault_va >= base && g_av_fault_va < base + 4096 &&
                    v == 0x5A)
                {
                    SmokeOut("[guard_smoke] recommit-noaccess-av: PASS\r\n");
                }
                else
                {
                    SmokeFail("[guard_smoke] recommit-noaccess-av: FAIL (hits=");
                    OutHex((unsigned long long)g_av_hits);
                    SmokeOut(" access=");
                    OutHex(g_av_access_type);
                    SmokeOut(")\r\n");
                    fail = 1;
                }
            }

            if (VirtualAlloc((void*)cptr, 4096, MEM_COMMIT, PAGE_READWRITE | 0x100 /* PAGE_GUARD */) != (void*)cptr)
            {
                SmokeFail("[guard_smoke] recommit-guard-read: FAIL (recommit GUARD)\r\n");
                fail = 1;
            }
            else
            {
                g_guard_hits = 0;
                g_guard_code = 0;
                g_guard_access_type = 0xFFFFFFFF;
                g_guard_fault_va = 0;
                int v = *cptr; /* must raise STATUS_GUARD_PAGE_VIOLATION */
                unsigned long long base = (unsigned long long)cptr;
                if (g_guard_hits == 1 && g_guard_code == EXC_GUARD_PAGE && g_guard_access_type == 0 &&
                    g_guard_fault_va >= base && g_guard_fault_va < base + 4096 && v == 0x5A)
                {
                    SmokeOut("[guard_smoke] recommit-guard-read: PASS\r\n");
                }
                else
                {
                    SmokeFail("[guard_smoke] recommit-guard-read: FAIL (hits=");
                    OutHex((unsigned long long)g_guard_hits);
                    SmokeOut(" access=");
                    OutHex(g_guard_access_type);
                    SmokeOut(")\r\n");
                    fail = 1;
                }
                before = g_guard_hits;
                *cptr = 0x5B; /* guard consumed: write succeeds without re-firing */
                if (g_guard_hits == before && *cptr == 0x5B)
                {
                    SmokeOut("[guard_smoke] recommit-guard-one-shot: PASS\r\n");
                }
                else
                {
                    SmokeFail("[guard_smoke] recommit-guard-one-shot: FAIL\r\n");
                    fail = 1;
                }
            }
            VirtualFree((void*)cptr, 0, MEM_RELEASE);
        }
    }

    RtlRemoveVectoredExceptionHandler(veh);
    VirtualFree((void*)ptr, 0, MEM_RELEASE);

    SmokeExpect(!(fail), "[guard_smoke] RESULT PASS\r\n", "[guard_smoke] RESULT FAIL\r\n");
    SmokeFinish("ring3-guard-smoke");
}
