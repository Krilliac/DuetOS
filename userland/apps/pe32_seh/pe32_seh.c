/*
 * pe32_seh — freestanding i386 (PE32) end-to-end SEH3 + SEH4 + HW-fault test.
 *
 * Linked with:
 *   i686-w64-mingw32-gcc -nostdlib -ffreestanding -fno-stack-protector
 *     -mno-stack-arg-probe -e _mainCRTStartup
 *     -Wl,--subsystem,console -Wl,--entry,_mainCRTStartup
 *     -o pe32_seh.exe pe32_seh.c -lntdll -lkernel32
 *
 * Exercises:
 *   1. Direct ntdll/kernel32 imports + GetProcAddress verification for
 *      vcruntime140.dll (_except_handler3, _except_handler4_common),
 *      msvcrt.dll (_except_handler4_common), and ntdll.dll (ZwContinue
 *      forwarder -> NtContinue, KiUserExceptionDispatcher, RtlCaptureContext,
 *      RtlRaiseException, NtRaiseException, RtlUnwind).
 *   2. Raw fs:[0] SEH chain + kernel32!RaiseException + ntdll!RtlRaiseException
 *      + ContinueExecution context fixup + SetUnhandledExceptionFilter fallback.
 *   3. Real ntdll!RtlUnwind and kernel32!RtlUnwind with TargetIp + ReturnValue.
 *   4. SEH3 (vcruntime140!_except_handler3) nested try/except + try/finally
 *      unwind ordering + EXCEPTION_CONTINUE_SEARCH fallthrough.
 *   5. SEH4 (vcruntime140 & msvcrt!_except_handler4_common) with XOR-encoded
 *      scope table + GS/EH cookie validation callback + __finally + __except.
 *   6. Real hardware exceptions routed through kernel Win32DeliverException ->
 *      ntdll_32!KiUserExceptionDispatcher:
 *        - #PF read fixed up via EXCEPTION_CONTINUE_EXECUTION
 *        - #PF null write caught by SEH3 __try/__except + nested __finally
 *        - #DE integer divide-by-zero caught by SEH4 __try/__except
 */

typedef void* HANDLE;
typedef unsigned long DWORD;
typedef unsigned short WORD;
typedef unsigned char BYTE;
typedef unsigned char BOOLEAN;
typedef long LONG;
typedef int BOOL;

#define STD_OUTPUT_HANDLE ((DWORD) - 11)

#define CONTEXT_I386 0x00010000u
#define CONTEXT_I386_DEFAULT (CONTEXT_I386 | 0x00000007u)

#define EXCEPTION_EXECUTE_HANDLER 1
#define EXCEPTION_CONTINUE_SEARCH 0
#define EXCEPTION_CONTINUE_EXECUTION (-1)

#define EXCEPTION_UNWINDING 0x00000002u
#define EXCEPTION_ACCESS_VIOLATION 0xC0000005u
#define EXCEPTION_INT_DIVIDE_BY_ZERO 0xC0000094u

#define SEH3_TRYLEVEL_NONE (-1)
#define SEH4_TRYLEVEL_NONE (-2)
#define SEH4_NO_COOKIE (-2)

typedef struct _PE32_EXCEPTION_RECORD
{
    DWORD ExceptionCode;
    DWORD ExceptionFlags;
    struct _PE32_EXCEPTION_RECORD* ExceptionRecord;
    void* ExceptionAddress;
    DWORD NumberParameters;
    DWORD ExceptionInformation[15];
} PE32_EXCEPTION_RECORD;

typedef struct _PE32_FLOATING_SAVE_AREA
{
    DWORD ControlWord;
    DWORD StatusWord;
    DWORD TagWord;
    DWORD ErrorOffset;
    DWORD ErrorSelector;
    DWORD DataOffset;
    DWORD DataSelector;
    BYTE RegisterArea[80];
    DWORD Spare0;
} PE32_FLOATING_SAVE_AREA;

typedef struct _PE32_CONTEXT
{
    DWORD ContextFlags;
    DWORD Dr0;
    DWORD Dr1;
    DWORD Dr2;
    DWORD Dr3;
    DWORD Dr6;
    DWORD Dr7;
    PE32_FLOATING_SAVE_AREA FloatSave;
    DWORD SegGs;
    DWORD SegFs;
    DWORD SegEs;
    DWORD SegDs;
    DWORD Edi;
    DWORD Esi;
    DWORD Ebx;
    DWORD Edx;
    DWORD Ecx;
    DWORD Eax;
    DWORD Ebp;
    DWORD Eip;
    DWORD SegCs;
    DWORD EFlags;
    DWORD Esp;
    DWORD SegSs;
    BYTE ExtendedRegisters[512];
} PE32_CONTEXT;

typedef struct _PE32_EXCEPTION_POINTERS
{
    PE32_EXCEPTION_RECORD* ExceptionRecord;
    PE32_CONTEXT* ContextRecord;
} PE32_EXCEPTION_POINTERS;

typedef int(__cdecl* pfn_seh_handler_t)(PE32_EXCEPTION_RECORD*, void*, PE32_CONTEXT*, void*);
typedef int(__cdecl* pfn_except_handler3_t)(PE32_EXCEPTION_RECORD*, void*, PE32_CONTEXT*, void*);
typedef int(__cdecl* pfn_except_handler4_common_t)(DWORD*, void*, PE32_EXCEPTION_RECORD*, void*, PE32_CONTEXT*, void*);
typedef void(__stdcall* pfn_rtl_unwind_t)(void*, void*, PE32_EXCEPTION_RECORD*, void*);
typedef LONG(__stdcall* pfn_uef_t)(PE32_EXCEPTION_POINTERS*);

typedef struct _PE32_SEH_REG
{
    struct _PE32_SEH_REG* Next;
    pfn_seh_handler_t Handler;
} PE32_SEH_REG;

typedef struct _PE32_EH3_SCOPE_RECORD
{
    LONG EnclosingLevel;
    DWORD FilterFunc;
    DWORD HandlerFunc;
} PE32_EH3_SCOPE_RECORD;

typedef struct _PE32_EH3_REG
{
    struct _PE32_EH3_REG* Next;
    pfn_except_handler3_t Handler;
    const PE32_EH3_SCOPE_RECORD* ScopeTable;
    LONG TryLevel;
    DWORD Ebp;
} PE32_EH3_REG;

typedef struct _PE32_EH3_FRAME
{
    DWORD SavedEsp;
    PE32_EXCEPTION_POINTERS* ExceptionPointers;
    PE32_EH3_REG Reg;
    volatile DWORD Caught;
    volatile DWORD LastCode;
    PE32_CONTEXT ResumeCtx;
} PE32_EH3_FRAME;

typedef struct _PE32_EH4_SCOPE_HEADER
{
    LONG GSCookieOffset;
    LONG GSCookieXOROffset;
    LONG EHCookieOffset;
    LONG EHCookieXOROffset;
} PE32_EH4_SCOPE_HEADER;

typedef struct _PE32_EH4_SCOPE_RECORD
{
    LONG EnclosingLevel;
    DWORD FilterFunc;
    DWORD HandlerFunc;
} PE32_EH4_SCOPE_RECORD;

typedef struct _PE32_EH4_TABLE_SINGLE
{
    PE32_EH4_SCOPE_HEADER Header;
    PE32_EH4_SCOPE_RECORD Records[2];
} PE32_EH4_TABLE_SINGLE;

typedef struct _PE32_EH4_REG
{
    struct _PE32_EH4_REG* Next;
    pfn_seh_handler_t Handler;
    DWORD EncodedScopeTable;
    LONG TryLevel;
    DWORD Ebp;
} PE32_EH4_REG;

typedef struct _PE32_EH4_FRAME
{
    DWORD GsCookie;
    DWORD EhCookie;
    DWORD SavedEsp;
    PE32_EXCEPTION_POINTERS* ExceptionPointers;
    PE32_EH4_REG Reg;
    volatile DWORD Caught;
    volatile DWORD LastCode;
    PE32_CONTEXT ResumeCtx;
} PE32_EH4_FRAME;

/* kernel32.dll imports */
__declspec(dllimport) void __stdcall ExitProcess(unsigned int code);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall WriteConsoleA(HANDLE h, const void* buf, DWORD len, DWORD* written, void* resv);
__declspec(dllimport) HANDLE __stdcall GetModuleHandleA(const char* name);
__declspec(dllimport) void* __stdcall GetProcAddress(HANDLE mod, const char* name);
__declspec(dllimport) void __stdcall RaiseException(DWORD code, DWORD flags, DWORD argc, const DWORD* argv);
__declspec(dllimport) pfn_uef_t __stdcall SetUnhandledExceptionFilter(pfn_uef_t filter);

/* ntdll.dll imports (linked via -lntdll BEFORE -lkernel32) */
__declspec(dllimport) void __stdcall RtlCaptureContext(PE32_CONTEXT* ctx);
__declspec(dllimport) void __stdcall RtlUnwind(void* targetFrame, void* targetIp, PE32_EXCEPTION_RECORD* rec,
                                               void* returnValue);
__declspec(dllimport) void __stdcall RtlRaiseException(PE32_EXCEPTION_RECORD* rec);
__declspec(dllimport) LONG __stdcall NtContinue(PE32_CONTEXT* ctx, BOOLEAN testAlert);
__declspec(dllimport) LONG __stdcall ZwContinue(PE32_CONTEXT* ctx, BOOLEAN testAlert);
__declspec(dllimport) LONG __stdcall NtRaiseException(PE32_EXCEPTION_RECORD* rec, PE32_CONTEXT* ctx,
                                                      BOOLEAN firstChance);

static pfn_except_handler3_t g_vcr_eh3 = (pfn_except_handler3_t)0;
static pfn_except_handler4_common_t g_vcr_eh4 = (pfn_except_handler4_common_t)0;
static pfn_except_handler4_common_t g_msvcrt_eh4 = (pfn_except_handler4_common_t)0;
static pfn_rtl_unwind_t g_k32_unwind = (pfn_rtl_unwind_t)0;

static void say(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    (void)WriteConsoleA(h, s, len, &n, (void*)0);
}

static void say_hex32(DWORD v)
{
    char buf[11];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 8; ++i)
        buf[2 + i] = "0123456789ABCDEF"[(v >> ((7 - i) * 4)) & 0xFu];
    buf[10] = '\0';
    say(buf);
}

static int fail_msg(const char* tag, const char* detail, DWORD code)
{
    say("[pe32_seh] ");
    say(tag);
    say(" FAIL ");
    say(detail);
    say(" code=");
    say_hex32(code);
    say("\r\n");
    return 1;
}

static void* get_fs0(void)
{
    void* p = (void*)0;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(p));
    return p;
}

static void set_fs0(void* p)
{
    __asm__ volatile("movl %0, %%fs:0" : : "r"(p) : "memory");
}

static PE32_EH3_FRAME* eh3_from_ebp(DWORD establisher_ebp)
{
    const DWORD reg_addr = establisher_ebp - 16u;
    return (PE32_EH3_FRAME*)(reg_addr - __builtin_offsetof(PE32_EH3_FRAME, Reg));
}

static PE32_EH4_FRAME* eh4_from_ebp(DWORD establisher_ebp)
{
    const DWORD reg_addr = establisher_ebp - 16u;
    return (PE32_EH4_FRAME*)(reg_addr - __builtin_offsetof(PE32_EH4_FRAME, Reg));
}

static PE32_EXCEPTION_POINTERS* exc_ptrs_from_ebp(DWORD establisher_ebp)
{
    PE32_EXCEPTION_POINTERS** slot = (PE32_EXCEPTION_POINTERS**)(establisher_ebp - 0x14u);
    return *slot;
}

/* Shared naked thunk builder: forwards entry EBP (set by SEH3/SEH4 engine)
 * as argument 1 to a non-static __cdecl C helper. */
#define DEFINE_EBP_INT_THUNK(thunk_name, c_helper)                                                                     \
    int __cdecl c_helper(DWORD establisher_ebp);                                                                       \
    __attribute__((naked)) static int __cdecl thunk_name(void)                                                         \
    {                                                                                                                  \
        __asm__ volatile("pushl %ebp\n\t"                                                                              \
                         "call _" #c_helper "\n\t"                                                                     \
                         "addl $4, %esp\n\t"                                                                           \
                         "ret");                                                                                       \
    }

#define DEFINE_EBP_VOID_THUNK(thunk_name, c_helper)                                                                    \
    void __cdecl c_helper(DWORD establisher_ebp);                                                                      \
    __attribute__((naked)) static void __cdecl thunk_name(void)                                                        \
    {                                                                                                                  \
        __asm__ volatile("pushl %ebp\n\t"                                                                              \
                         "call _" #c_helper "\n\t"                                                                     \
                         "addl $4, %esp\n\t"                                                                           \
                         "ret");                                                                                       \
    }

/* ------------------------------------------------------------------
 * Test 1: DLL exports + RtlCaptureContext + ZwContinue forwarder
 * ------------------------------------------------------------------ */

static int test_imports_and_capture(void)
{
    HANDLE hNt = GetModuleHandleA("ntdll.dll");
    HANDLE hK32 = GetModuleHandleA("kernel32.dll");
    HANDLE hVcr = GetModuleHandleA("vcruntime140.dll");
    HANDLE hCrt = GetModuleHandleA("msvcrt.dll");
    if (!hNt || !hK32 || !hVcr || !hCrt)
        return fail_msg("imports-capture", "GetModuleHandleA", 0u);

    void* pKiUser = GetProcAddress(hNt, "KiUserExceptionDispatcher");
    void* pRtlRaise = GetProcAddress(hNt, "RtlRaiseException");
    void* pNtRaise = GetProcAddress(hNt, "NtRaiseException");
    void* pNtCont = GetProcAddress(hNt, "NtContinue");
    void* pZwCont = GetProcAddress(hNt, "ZwContinue");
    void* pRtlCap = GetProcAddress(hNt, "RtlCaptureContext");
    void* pNtUnw = GetProcAddress(hNt, "RtlUnwind");
    g_k32_unwind = (pfn_rtl_unwind_t)GetProcAddress(hK32, "RtlUnwind");
    g_vcr_eh3 = (pfn_except_handler3_t)GetProcAddress(hVcr, "_except_handler3");
    g_vcr_eh4 = (pfn_except_handler4_common_t)GetProcAddress(hVcr, "_except_handler4_common");
    g_msvcrt_eh4 = (pfn_except_handler4_common_t)GetProcAddress(hCrt, "_except_handler4_common");

    if (!pKiUser || !pRtlRaise || !pNtRaise || !pNtCont || !pZwCont || !pRtlCap || !pNtUnw)
        return fail_msg("imports-capture", "ntdll-exports", 0u);
    if (pZwCont != pNtCont)
        return fail_msg("imports-capture", "zwcontinue-forward", (DWORD)pZwCont);
    if (!g_k32_unwind || !g_vcr_eh3 || !g_vcr_eh4 || !g_msvcrt_eh4)
        return fail_msg("imports-capture", "crt-k32-exports", 0u);

    PE32_CONTEXT ctx;
    for (unsigned i = 0; i < sizeof(ctx); ++i)
        ((BYTE*)&ctx)[i] = 0xAAu;
    RtlCaptureContext(&ctx);
    if ((ctx.ContextFlags & CONTEXT_I386_DEFAULT) != CONTEXT_I386_DEFAULT)
        return fail_msg("imports-capture", "context-flags", ctx.ContextFlags);
    if ((ctx.FloatSave.ControlWord & 0xFFFFu) != 0x037Fu)
        return fail_msg("imports-capture", "fcw", ctx.FloatSave.ControlWord);
    if (ctx.ExtendedRegisters[24] != 0x80u || ctx.ExtendedRegisters[25] != 0x1Fu)
        return fail_msg("imports-capture", "mxcsr", ctx.ExtendedRegisters[24]);
    if (ctx.Eip == 0u || ctx.Esp == 0u || (ctx.SegCs & 0xFFu) == 0u)
        return fail_msg("imports-capture", "eip-esp-cs", ctx.Eip);

    say("[pe32_seh] imports-capture PASS\r\n");
    return 0;
}

/* ------------------------------------------------------------------
 * Test 2: Raw fs:[0] chain + RaiseException / RtlRaiseException + UEF
 * ------------------------------------------------------------------ */

static volatile DWORD g_raw_hits = 0u;
static volatile DWORD g_raw_code = 0u;
static volatile DWORD g_raw_arg0 = 0u;
static volatile DWORD g_raw_arg1 = 0u;
static volatile DWORD g_raw_addr = 0u;

static int __cdecl raw_continue_handler(PE32_EXCEPTION_RECORD* rec, void* frame, PE32_CONTEXT* ctx, void* disp)
{
    (void)frame;
    (void)disp;
    if (!rec || !ctx)
        return 1;
    g_raw_hits += 1u;
    g_raw_code = rec->ExceptionCode;
    g_raw_addr = (DWORD)rec->ExceptionAddress;
    if (rec->NumberParameters >= 2u)
    {
        g_raw_arg0 = rec->ExceptionInformation[0];
        g_raw_arg1 = rec->ExceptionInformation[1];
    }
    ctx->Eax = 0x5E320000u + g_raw_hits;
    return 0; /* ExceptionContinueExecution */
}

static int __cdecl raw_skip_handler(PE32_EXCEPTION_RECORD* rec, void* frame, PE32_CONTEXT* ctx, void* disp)
{
    (void)rec;
    (void)frame;
    (void)ctx;
    (void)disp;
    return 1; /* ExceptionContinueSearch */
}

static volatile DWORD g_uef_hits = 0u;

static LONG __stdcall raw_uef_filter(PE32_EXCEPTION_POINTERS* info)
{
    if (!info || !info->ExceptionRecord || !info->ContextRecord)
        return 1L;
    g_uef_hits += 1u;
    if (info->ExceptionRecord->ExceptionCode == 0xE0110003u)
    {
        info->ContextRecord->Eax = 0x5E320009u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return 1L;
}

__attribute__((noinline)) static DWORD call_raise_read_eax(DWORD code, DWORD argc, const DWORD* argv)
{
    DWORD out_eax = 0u;
    __asm__ volatile("pushl %[argv]\n\t"
                     "pushl %[argc]\n\t"
                     "pushl $0\n\t"
                     "pushl %[code]\n\t"
                     "call *%[fn]\n\t"
                     : "=a"(out_eax)
                     : [code] "r"(code), [argc] "r"(argc), [argv] "r"(argv), [fn] "r"(&RaiseException)
                     : "ecx", "edx", "cc", "memory");
    return out_eax;
}

__attribute__((noinline)) static DWORD call_rtl_raise_read_eax(PE32_EXCEPTION_RECORD* rec)
{
    DWORD out_eax = 0u;
    __asm__ volatile("pushl %[rec]\n\t"
                     "call *%[fn]\n\t"
                     : "=a"(out_eax)
                     : [rec] "r"(rec), [fn] "r"(&RtlRaiseException)
                     : "ecx", "edx", "cc", "memory");
    return out_eax;
}

static int test_raw_fs0_and_software_raise(void)
{
    g_raw_hits = 0u;
    g_uef_hits = 0u;

    PE32_SEH_REG reg;
    reg.Next = (PE32_SEH_REG*)get_fs0();
    reg.Handler = &raw_continue_handler;
    set_fs0(&reg);

    DWORD args[2] = {0x11223344u, 0x55667788u};
    DWORD rv1 = call_raise_read_eax(0xE0110001u, 2u, args);
    if (g_raw_hits != 1u || g_raw_code != 0xE0110001u || g_raw_arg0 != 0x11223344u || g_raw_arg1 != 0x55667788u ||
        g_raw_addr == 0u || rv1 != 0x5E320001u)
    {
        set_fs0(reg.Next);
        return fail_msg("raw-raise-continue", "kernel32-RaiseException", rv1);
    }

    PE32_EXCEPTION_RECORD rtl_rec;
    for (unsigned i = 0; i < sizeof(rtl_rec); ++i)
        ((BYTE*)&rtl_rec)[i] = 0u;
    rtl_rec.ExceptionCode = 0xE0110002u;
    rtl_rec.NumberParameters = 1u;
    rtl_rec.ExceptionInformation[0] = 0xCAFEBABEu;
    DWORD rv2 = call_rtl_raise_read_eax(&rtl_rec);
    set_fs0(reg.Next);
    if (g_raw_hits != 2u || g_raw_code != 0xE0110002u || rtl_rec.ExceptionAddress == (void*)0 || rv2 != 0x5E320002u)
        return fail_msg("raw-raise-continue", "ntdll-RtlRaiseException", rv2);

    /* Next test SetUnhandledExceptionFilter fallback when fs:[0] searches past */
    PE32_SEH_REG skip_reg;
    skip_reg.Next = (PE32_SEH_REG*)get_fs0();
    skip_reg.Handler = &raw_skip_handler;
    pfn_uef_t prev_uef = SetUnhandledExceptionFilter(&raw_uef_filter);
    set_fs0(&skip_reg);
    DWORD rv3 = call_raise_read_eax(0xE0110003u, 0u, (const DWORD*)0);
    set_fs0(skip_reg.Next);
    (void)SetUnhandledExceptionFilter(prev_uef);

    if (g_uef_hits != 1u || rv3 != 0x5E320009u)
        return fail_msg("raw-raise-continue", "uef-fallback", rv3);

    say("[pe32_seh] raw-raise-continue PASS\r\n");
    return 0;
}

/* ------------------------------------------------------------------
 * Test 3: RtlUnwind (ntdll & kernel32) with TargetIp + ReturnValue
 * ------------------------------------------------------------------ */

static volatile DWORD g_unw_inner_calls = 0u;
static volatile DWORD g_unw_outer_calls = 0u;
static volatile DWORD g_unw_flags = 0u;

static int __cdecl unwind_inner_probe(PE32_EXCEPTION_RECORD* rec, void* frame, PE32_CONTEXT* ctx, void* disp)
{
    (void)frame;
    (void)ctx;
    (void)disp;
    g_unw_inner_calls += 1u;
    if (rec)
        g_unw_flags = rec->ExceptionFlags;
    return 1;
}

static int __cdecl unwind_outer_probe(PE32_EXCEPTION_RECORD* rec, void* frame, PE32_CONTEXT* ctx, void* disp)
{
    (void)rec;
    (void)frame;
    (void)ctx;
    (void)disp;
    g_unw_outer_calls += 1u;
    return 1;
}

static int test_one_rtl_unwind(pfn_rtl_unwind_t fn_unwind, DWORD sentinel)
{
    g_unw_inner_calls = 0u;
    g_unw_outer_calls = 0u;
    g_unw_flags = 0u;

    PE32_SEH_REG outer, inner;
    outer.Next = (PE32_SEH_REG*)get_fs0();
    outer.Handler = &unwind_outer_probe;
    inner.Next = &outer;
    inner.Handler = &unwind_inner_probe;
    set_fs0(&inner);

    DWORD returned_eax = 0u;
    __asm__ volatile("call 1f\n\t"
                     "1: popl %%eax\n\t"
                     "addl $(2f - 1b), %%eax\n\t"
                     "pushl %[retv]\n\t"
                     "pushl $0\n\t"
                     "pushl %%eax\n\t"
                     "pushl %[target]\n\t"
                     "call *%[fn]\n\t"
                     "movl $0xBAD0DEAD, %%eax\n\t"
                     "2:\n\t"
                     "movl %%eax, %[rv]\n\t"
                     : [rv] "=r"(returned_eax)
                     : [target] "D"(&outer), [fn] "S"(fn_unwind), [retv] "b"(sentinel)
                     : "eax", "ecx", "edx", "cc", "memory");

    void* after_fs0 = get_fs0();
    set_fs0(outer.Next);

    if (returned_eax != sentinel || g_unw_inner_calls != 1u || g_unw_outer_calls != 0u ||
        (g_unw_flags & EXCEPTION_UNWINDING) == 0u || after_fs0 != (void*)&outer)
    {
        return fail_msg("rtl-unwind", "mismatch", returned_eax);
    }
    return 0;
}

static int test_rtl_unwind_target_ip(void)
{
    if (test_one_rtl_unwind(&RtlUnwind, 0x5151CAFEu) != 0)
        return 1;
    if (test_one_rtl_unwind(g_k32_unwind, 0x3232BEEFu) != 0)
        return 1;
    say("[pe32_seh] rtl-unwind PASS\r\n");
    return 0;
}

/* ------------------------------------------------------------------
 * Test 4: SEH3 (_except_handler3) nested try/except + __finally order
 * ------------------------------------------------------------------ */

static volatile DWORD g_order_idx = 0u;
static volatile DWORD g_order[8];

static void record_step(DWORD step)
{
    if (g_order_idx < 8u)
        g_order[g_order_idx++] = step;
}

int __cdecl seh3_inner_filter_impl(DWORD establisher_ebp)
{
    PE32_EXCEPTION_POINTERS* ep = exc_ptrs_from_ebp(establisher_ebp);
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord)
        return EXCEPTION_CONTINUE_EXECUTION;
    if (ep->ExceptionRecord->ExceptionCode == 0xE0330001u)
    {
        record_step(1u);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int __cdecl seh3_outer_filter_impl(DWORD establisher_ebp)
{
    PE32_EXCEPTION_POINTERS* ep = exc_ptrs_from_ebp(establisher_ebp);
    PE32_EH3_FRAME* frame = eh3_from_ebp(establisher_ebp);
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord)
        return EXCEPTION_CONTINUE_SEARCH;
    frame->LastCode = ep->ExceptionRecord->ExceptionCode;
    record_step(2u);
    return EXCEPTION_EXECUTE_HANDLER;
}

void __cdecl seh3_inner_finally_impl(DWORD establisher_ebp)
{
    (void)establisher_ebp;
    record_step(3u);
}

void __cdecl seh3_outer_handler_impl(DWORD establisher_ebp)
{
    PE32_EH3_FRAME* frame = eh3_from_ebp(establisher_ebp);
    record_step(4u);
    frame->Caught = 1u;
    (void)NtContinue(&frame->ResumeCtx, 0u);
}

DEFINE_EBP_INT_THUNK(seh3_inner_filter_thunk, seh3_inner_filter_impl)
DEFINE_EBP_INT_THUNK(seh3_outer_filter_thunk, seh3_outer_filter_impl)
DEFINE_EBP_VOID_THUNK(seh3_inner_finally_thunk, seh3_inner_finally_impl)
DEFINE_EBP_VOID_THUNK(seh3_outer_handler_thunk, seh3_outer_handler_impl)

static int test_seh3_scope_and_unwind(void)
{
    g_order_idx = 0u;
    for (unsigned i = 0; i < 8u; ++i)
        g_order[i] = 0u;

    PE32_EH3_SCOPE_RECORD outer_scope[1];
    outer_scope[0].EnclosingLevel = SEH3_TRYLEVEL_NONE;
    outer_scope[0].FilterFunc = (DWORD)&seh3_outer_filter_thunk;
    outer_scope[0].HandlerFunc = (DWORD)&seh3_outer_handler_thunk;

    PE32_EH3_SCOPE_RECORD inner_scope[2];
    inner_scope[0].EnclosingLevel = SEH3_TRYLEVEL_NONE;
    inner_scope[0].FilterFunc = 0u; /* __finally */
    inner_scope[0].HandlerFunc = (DWORD)&seh3_inner_finally_thunk;
    inner_scope[1].EnclosingLevel = 0;
    inner_scope[1].FilterFunc = (DWORD)&seh3_inner_filter_thunk;
    inner_scope[1].HandlerFunc = (DWORD)&seh3_outer_handler_thunk;

    PE32_EH3_FRAME outer_frame, inner_frame;
    outer_frame.SavedEsp = 0u;
    outer_frame.ExceptionPointers = (PE32_EXCEPTION_POINTERS*)0;
    outer_frame.Reg.Next = (PE32_EH3_REG*)get_fs0();
    outer_frame.Reg.Handler = g_vcr_eh3;
    outer_frame.Reg.ScopeTable = outer_scope;
    outer_frame.Reg.TryLevel = 0;
    outer_frame.Reg.Ebp = 0u;
    outer_frame.Caught = 0u;
    outer_frame.LastCode = 0u;

    set_fs0(&outer_frame.Reg);
    __asm__ volatile("" ::: "memory");
    RtlCaptureContext(&outer_frame.ResumeCtx);
    __asm__ volatile("" ::: "memory");

    if (outer_frame.Caught == 0u)
    {
        inner_frame.SavedEsp = 0u;
        inner_frame.ExceptionPointers = (PE32_EXCEPTION_POINTERS*)0;
        inner_frame.Reg.Next = &outer_frame.Reg;
        inner_frame.Reg.Handler = g_vcr_eh3;
        inner_frame.Reg.ScopeTable = inner_scope;
        inner_frame.Reg.TryLevel = 1;
        inner_frame.Reg.Ebp = 0u;
        inner_frame.Caught = 0u;
        inner_frame.LastCode = 0u;
        set_fs0(&inner_frame.Reg);
        RaiseException(0xE0330001u, 0u, 0u, (const DWORD*)0);
        set_fs0(outer_frame.Reg.Next);
        return fail_msg("seh3-scope-unwind", "no-catch", 0u);
    }

    set_fs0(outer_frame.Reg.Next);
    if (outer_frame.LastCode != 0xE0330001u || outer_frame.Reg.TryLevel != SEH3_TRYLEVEL_NONE || g_order_idx != 4u ||
        g_order[0] != 1u || g_order[1] != 2u || g_order[2] != 3u || g_order[3] != 4u)
    {
        return fail_msg("seh3-scope-unwind", "order-or-code", outer_frame.LastCode);
    }

    say("[pe32_seh] seh3-scope-unwind PASS\r\n");
    return 0;
}

/* ------------------------------------------------------------------
 * Test 5: SEH4 (_except_handler4_common) with GS/EH XOR cookies
 * ------------------------------------------------------------------ */

static volatile DWORD g_seh4_cookie_val = 0xB007C0DEu;
static volatile DWORD g_cookie_check_calls = 0u;
static volatile DWORD g_cookie_check_last = 0u;
static volatile DWORD g_seh4_finally_hits = 0u;

__attribute__((fastcall)) static void seh4_cookie_check(DWORD recovered_cookie)
{
    g_cookie_check_calls += 1u;
    g_cookie_check_last = recovered_cookie;
}

int __cdecl seh4_filter_impl(DWORD establisher_ebp)
{
    PE32_EXCEPTION_POINTERS* ep = exc_ptrs_from_ebp(establisher_ebp);
    PE32_EH4_FRAME* frame = eh4_from_ebp(establisher_ebp);
    if (!ep || !ep->ExceptionRecord)
        return EXCEPTION_CONTINUE_SEARCH;
    frame->LastCode = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_EXECUTE_HANDLER;
}

void __cdecl seh4_finally_impl(DWORD establisher_ebp)
{
    (void)establisher_ebp;
    g_seh4_finally_hits += 1u;
}

void __cdecl seh4_handler_impl(DWORD establisher_ebp)
{
    PE32_EH4_FRAME* frame = eh4_from_ebp(establisher_ebp);
    frame->Caught = 1u;
    (void)ZwContinue(&frame->ResumeCtx, 0u);
}

DEFINE_EBP_INT_THUNK(seh4_filter_thunk, seh4_filter_impl)
DEFINE_EBP_VOID_THUNK(seh4_finally_thunk, seh4_finally_impl)
DEFINE_EBP_VOID_THUNK(seh4_handler_thunk, seh4_handler_impl)

typedef struct _PE32_SEH4_TRAMP_DATA
{
    DWORD* CookiePtr;
    void* CheckFn;
    pfn_except_handler4_common_t HandlerCommon;
} PE32_SEH4_TRAMP_DATA;

static PE32_SEH4_TRAMP_DATA g_seh4_tramp_data;

static int __cdecl seh4_dispatch_shim(PE32_EXCEPTION_RECORD* rec, void* frame, PE32_CONTEXT* ctx, void* disp)
{
    return g_seh4_tramp_data.HandlerCommon(g_seh4_tramp_data.CookiePtr, g_seh4_tramp_data.CheckFn, rec, frame, ctx,
                                           disp);
}

static int run_seh4_variant(pfn_except_handler4_common_t common_fn, DWORD exc_code)
{
    DWORD local_cookie = g_seh4_cookie_val;
    g_cookie_check_calls = 0u;
    g_cookie_check_last = 0u;
    g_seh4_finally_hits = 0u;

    g_seh4_tramp_data.CookiePtr = &local_cookie;
    g_seh4_tramp_data.CheckFn = (void*)&seh4_cookie_check;
    g_seh4_tramp_data.HandlerCommon = common_fn;

    PE32_EH4_TABLE_SINGLE tbl;
    tbl.Header.GSCookieOffset = -32;
    tbl.Header.GSCookieXOROffset = 0;
    tbl.Header.EHCookieOffset = -28;
    tbl.Header.EHCookieXOROffset = -4;
    tbl.Records[0].EnclosingLevel = SEH4_TRYLEVEL_NONE;
    tbl.Records[0].FilterFunc = (DWORD)&seh4_filter_thunk;
    tbl.Records[0].HandlerFunc = (DWORD)&seh4_handler_thunk;
    tbl.Records[1].EnclosingLevel = 0;
    tbl.Records[1].FilterFunc = 0u; /* nested __finally inside outer __try/__except */
    tbl.Records[1].HandlerFunc = (DWORD)&seh4_finally_thunk;

    PE32_EH4_FRAME frame;
    const DWORD ebp_val = (DWORD)&frame.Reg.Ebp;
    frame.GsCookie = local_cookie ^ ebp_val;
    frame.EhCookie = local_cookie ^ (ebp_val - 4u);
    frame.SavedEsp = 0u;
    frame.ExceptionPointers = (PE32_EXCEPTION_POINTERS*)0;
    frame.Reg.Next = (PE32_EH4_REG*)get_fs0();
    frame.Reg.Handler = &seh4_dispatch_shim;
    frame.Reg.EncodedScopeTable = ((DWORD)&tbl) ^ local_cookie;
    frame.Reg.TryLevel = 1;
    frame.Reg.Ebp = 0u;
    frame.Caught = 0u;
    frame.LastCode = 0u;

    set_fs0(&frame.Reg);
    __asm__ volatile("" ::: "memory");
    RtlCaptureContext(&frame.ResumeCtx);
    __asm__ volatile("" ::: "memory");

    if (frame.Caught == 0u)
    {
        RaiseException(exc_code, 0u, 0u, (const DWORD*)0);
        set_fs0(frame.Reg.Next);
        return fail_msg("seh4-cookies", "no-catch", exc_code);
    }

    set_fs0(frame.Reg.Next);
    if (frame.LastCode != exc_code || g_seh4_finally_hits != 1u || g_cookie_check_calls == 0u ||
        g_cookie_check_last != local_cookie || frame.Reg.TryLevel != SEH4_TRYLEVEL_NONE)
    {
        return fail_msg("seh4-cookies", "cookie-or-finally", frame.LastCode);
    }
    return 0;
}

static int test_seh4_cookies_and_unwind(void)
{
    if (run_seh4_variant(g_vcr_eh4, 0xE0440001u) != 0)
        return 1;
    if (run_seh4_variant(g_msvcrt_eh4, 0xE0440002u) != 0)
        return 1;
    say("[pe32_seh] seh4-cookies PASS\r\n");
    return 0;
}

/* ------------------------------------------------------------------
 * Test 6: Real Hardware #PF and #DE through KiUserExceptionDispatcher
 * ------------------------------------------------------------------ */

static volatile DWORD g_pf_resume_eip = 0u;
static volatile DWORD g_pf_caught_code = 0u;
static volatile DWORD g_pf_fault_eip = 0u;
static volatile int* volatile g_null_ptr = (volatile int*)0;
static volatile int g_zero_div = 0;
static volatile int g_sink = 0;

static int __cdecl hw_pf_continue_handler(PE32_EXCEPTION_RECORD* rec, void* frame, PE32_CONTEXT* ctx, void* disp)
{
    (void)frame;
    (void)disp;
    if (!rec || !ctx)
        return 1;
    g_pf_caught_code = rec->ExceptionCode;
    g_pf_fault_eip = (DWORD)rec->ExceptionAddress;
    if (rec->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && ctx->Eax == 0u && g_pf_resume_eip != 0u)
    {
        ctx->Eip = g_pf_resume_eip;
        ctx->Eax = 0xCAFE5E32u;
        return 0; /* ExceptionContinueExecution -> NtContinue! */
    }
    return 1;
}

static int test_hw_faults(void)
{
    /* (a) #PF read fixed up via EXCEPTION_CONTINUE_EXECUTION */
    g_pf_resume_eip = 0u;
    g_pf_caught_code = 0u;
    g_pf_fault_eip = 0u;

    PE32_SEH_REG pf_reg;
    pf_reg.Next = (PE32_SEH_REG*)get_fs0();
    pf_reg.Handler = &hw_pf_continue_handler;
    set_fs0(&pf_reg);

    DWORD got_eax = 0u;
    __asm__ volatile("call 1f\n\t"
                     "1: popl %%ecx\n\t"
                     "addl $(2f - 1b), %%ecx\n\t"
                     "movl %%ecx, %[resume]\n\t"
                     "xorl %%eax, %%eax\n\t"
                     "movl (%%eax), %%eax\n\t"
                     "movl $0xBAD0F00D, %%eax\n\t"
                     "2:\n\t"
                     "movl %%eax, %[got]\n\t"
                     : [resume] "=m"(g_pf_resume_eip), [got] "=r"(got_eax)
                     :
                     : "eax", "ecx", "cc", "memory");
    set_fs0(pf_reg.Next);

    if (g_pf_caught_code != EXCEPTION_ACCESS_VIOLATION || g_pf_fault_eip == 0u || g_pf_fault_eip >= g_pf_resume_eip ||
        got_eax != 0xCAFE5E32u)
    {
        return fail_msg("hw-pf-de", "pf-continue", got_eax);
    }

    /* (b) Real null write (*g_null_ptr = 1) caught by SEH3 + __finally */
    g_order_idx = 0u;
    for (unsigned i = 0; i < 8u; ++i)
        g_order[i] = 0u;

    PE32_EH3_SCOPE_RECORD pf_scope[2];
    pf_scope[0].EnclosingLevel = SEH3_TRYLEVEL_NONE;
    pf_scope[0].FilterFunc = (DWORD)&seh3_outer_filter_thunk;
    pf_scope[0].HandlerFunc = (DWORD)&seh3_outer_handler_thunk;
    pf_scope[1].EnclosingLevel = 0;
    pf_scope[1].FilterFunc = 0u;
    pf_scope[1].HandlerFunc = (DWORD)&seh3_inner_finally_thunk;

    PE32_EH3_FRAME pf_frame;
    pf_frame.SavedEsp = 0u;
    pf_frame.ExceptionPointers = (PE32_EXCEPTION_POINTERS*)0;
    pf_frame.Reg.Next = (PE32_EH3_REG*)get_fs0();
    pf_frame.Reg.Handler = g_vcr_eh3;
    pf_frame.Reg.ScopeTable = pf_scope;
    pf_frame.Reg.TryLevel = 1;
    pf_frame.Reg.Ebp = 0u;
    pf_frame.Caught = 0u;
    pf_frame.LastCode = 0u;

    set_fs0(&pf_frame.Reg);
    __asm__ volatile("" ::: "memory");
    RtlCaptureContext(&pf_frame.ResumeCtx);
    __asm__ volatile("" ::: "memory");

    if (pf_frame.Caught == 0u)
    {
        *g_null_ptr = 1;
        set_fs0(pf_frame.Reg.Next);
        return fail_msg("hw-pf-de", "null-write-no-fault", 0u);
    }
    set_fs0(pf_frame.Reg.Next);

    if (pf_frame.LastCode != EXCEPTION_ACCESS_VIOLATION || g_order_idx != 3u || g_order[0] != 2u || g_order[1] != 3u ||
        g_order[2] != 4u)
    {
        return fail_msg("hw-pf-de", "seh3-null-write", pf_frame.LastCode);
    }

    /* (c) Real #DE divide-by-zero caught by SEH4 (msvcrt!_except_handler4_common) */
    DWORD local_cookie = g_seh4_cookie_val;
    g_cookie_check_calls = 0u;
    g_cookie_check_last = 0u;
    g_seh4_finally_hits = 0u;
    g_seh4_tramp_data.CookiePtr = &local_cookie;
    g_seh4_tramp_data.CheckFn = (void*)&seh4_cookie_check;
    g_seh4_tramp_data.HandlerCommon = g_msvcrt_eh4;

    PE32_EH4_TABLE_SINGLE de_tbl;
    de_tbl.Header.GSCookieOffset = -32;
    de_tbl.Header.GSCookieXOROffset = 0;
    de_tbl.Header.EHCookieOffset = -28;
    de_tbl.Header.EHCookieXOROffset = -4;
    de_tbl.Records[0].EnclosingLevel = SEH4_TRYLEVEL_NONE;
    de_tbl.Records[0].FilterFunc = (DWORD)&seh4_filter_thunk;
    de_tbl.Records[0].HandlerFunc = (DWORD)&seh4_handler_thunk;
    de_tbl.Records[1].EnclosingLevel = 0;
    de_tbl.Records[1].FilterFunc = 0u;
    de_tbl.Records[1].HandlerFunc = (DWORD)&seh4_finally_thunk;

    PE32_EH4_FRAME de_frame;
    const DWORD ebp_val = (DWORD)&de_frame.Reg.Ebp;
    de_frame.GsCookie = local_cookie ^ ebp_val;
    de_frame.EhCookie = local_cookie ^ (ebp_val - 4u);
    de_frame.SavedEsp = 0u;
    de_frame.ExceptionPointers = (PE32_EXCEPTION_POINTERS*)0;
    de_frame.Reg.Next = (PE32_EH4_REG*)get_fs0();
    de_frame.Reg.Handler = &seh4_dispatch_shim;
    de_frame.Reg.EncodedScopeTable = ((DWORD)&de_tbl) ^ local_cookie;
    de_frame.Reg.TryLevel = 1;
    de_frame.Reg.Ebp = 0u;
    de_frame.Caught = 0u;
    de_frame.LastCode = 0u;

    set_fs0(&de_frame.Reg);
    __asm__ volatile("" ::: "memory");
    RtlCaptureContext(&de_frame.ResumeCtx);
    __asm__ volatile("" ::: "memory");

    if (de_frame.Caught == 0u)
    {
        int d = g_zero_div;
        g_sink = 100 / d;
        set_fs0(de_frame.Reg.Next);
        return fail_msg("hw-pf-de", "divzero-no-fault", 0u);
    }
    set_fs0(de_frame.Reg.Next);

    if (de_frame.LastCode != EXCEPTION_INT_DIVIDE_BY_ZERO || g_seh4_finally_hits != 1u ||
        g_cookie_check_last != local_cookie)
    {
        return fail_msg("hw-pf-de", "seh4-divzero", de_frame.LastCode);
    }

    say("[pe32_seh] hw-pf-de PASS\r\n");
    return 0;
}

int mainCRTStartup(void)
{
    if (test_imports_and_capture() != 0)
        ExitProcess(1u);
    if (test_raw_fs0_and_software_raise() != 0)
        ExitProcess(1u);
    if (test_rtl_unwind_target_ip() != 0)
        ExitProcess(1u);
    if (test_seh3_scope_and_unwind() != 0)
        ExitProcess(1u);
    if (test_seh4_cookies_and_unwind() != 0)
        ExitProcess(1u);
    if (test_hw_faults() != 0)
        ExitProcess(1u);

    say("[pe32_seh] RESULT PASS\r\n");
    say("[ring3-pe32-seh] PASS\r\n");
    ExitProcess(0u);
    return 0;
}
