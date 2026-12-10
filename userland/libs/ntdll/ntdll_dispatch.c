#include "ntdll_internal.h"

#include "../common/pe_unwind_bounds.h"

/* ------------------------------------------------------------------
 * T6-02 slice 3 — kernel fault → user SEH dispatch (user half).
 *
 * The kernel, on a ring-3 #DE/#UD/#GP/#PF in a Win32 PE, builds a
 * Microsoft EXCEPTION_RECORD + CONTEXT on the faulting thread's
 * stack and resumes the thread HERE, at KiUserExceptionDispatcher,
 * with rcx = EXCEPTION_RECORD, rdx = CONTEXT. This file is the
 * user-mode structured-exception engine that walks the .pdata /
 * .xdata frame chain, runs language handlers (__C_specific_handler
 * for MSVC-style __try/__except/__finally), unwinds to the chosen
 * handler frame (RtlUnwindEx), and resumes there (RtlRestoreContext)
 * — or terminates the process if nothing handles the exception.
 *
 * RtlCaptureContext / RtlLookupFunctionEntry / RtlVirtualUnwind
 * (the slice 1-2 unwinder) live in ntdll_seh.c and are reused
 * here unchanged.
 * ------------------------------------------------------------------ */

#define CTX_RSP 0x98
#define CTX_RIP 0xF8
#define CTX_RAX 0x78

static unsigned long long* ctx_rsp(void* c)
{
    return (unsigned long long*)((unsigned char*)c + CTX_RSP);
}
static unsigned long long* ctx_rip(void* c)
{
    return (unsigned long long*)((unsigned char*)c + CTX_RIP);
}

/* EXCEPTION_RECORD byte offsets (Microsoft x64). */
#define ER_CODE 0x00
#define ER_FLAGS 0x04
#define ER_ADDRESS 0x10
static unsigned int* er_code(void* r)
{
    return (unsigned int*)((unsigned char*)r + ER_CODE);
}
static unsigned int* er_flags(void* r)
{
    return (unsigned int*)((unsigned char*)r + ER_FLAGS);
}

#define EXCEPTION_UNWINDING 0x02
#define EXCEPTION_TARGET_UNWIND 0x20

#define UNW_FLAG_EHANDLER 0x01
#define UNW_FLAG_UHANDLER 0x02

/* x64 IMAGE_RUNTIME_FUNCTION_ENTRY — three RVAs. */
typedef struct
{
    unsigned int BeginAddress;
    unsigned int EndAddress;
    unsigned int UnwindInfoAddress;
} RUNTIME_FUNCTION;

/* Our DISPATCHER_CONTEXT — laid out in the canonical Windows x64
 * order. Only our __C_specific_handler reads it; the field set is
 * the subset that handler needs. */
typedef struct
{
    unsigned long long ControlPc;
    unsigned long long ImageBase;
    RUNTIME_FUNCTION* FunctionEntry;
    unsigned long long EstablisherFrame;
    unsigned long long TargetIp;
    void* ContextRecord;
    void* LanguageHandler;
    void* HandlerData;
    void* HistoryTable;
    unsigned int ScopeIndex;
    unsigned int Fill0;
} DISPATCHER_CONTEXT;

typedef long(__attribute__((ms_abi)) * PEXCEPTION_ROUTINE)(void* /*rec*/, void* /*frame*/, void* /*ctx*/,
                                                           void* /*dispatch*/);

/* slice 1-2 unwinder, reused. */
extern void* RtlLookupFunctionEntry(unsigned long long ControlPc, unsigned long long* ImageBase, void* HistoryTable);
extern void* RtlVirtualUnwind(unsigned long HandlerType, unsigned long long ImageBase, unsigned long long ControlPc,
                              void* FunctionEntry, void* ContextRecord, void** HandlerData,
                              unsigned long long* EstablisherFrame, void* ContextPointers);
extern unsigned char RtlpReadUnwindHandler(unsigned long long ImageBase, unsigned long long ControlPc,
                                           void* FunctionEntry, void* ContextRecord, void** Handler, void** HandlerData,
                                           unsigned long long* EstablisherFrame);

/* RtlRestoreContext lives in seh_trampolines.S — see the comment
 * over RtlCaptureContext in ntdll_seh.c for the rationale on
 * pulling the SEH trampolines out of C. */
__declspec(dllexport) __attribute__((noreturn)) void RtlRestoreContext(void* ContextRecord, void* ExceptionRecord);

/* Forward decls. */
__declspec(dllexport) void RtlUnwindEx(void* TargetFrame, void* TargetIp, void* ExceptionRecord, void* ReturnValue,
                                       void* ContextRecord, void* HistoryTable);

/* Advance `c` one frame toward the caller. Handles the leaf case
 * (no .pdata: pop the return address) so the walk doesn't dead-end
 * on a CRT/loader frame. Returns 0 when the chain is exhausted. */
static int unwind_one(void* c)
{
    unsigned long long pc = *ctx_rip(c);
    if (pc == 0)
        return 0;
    unsigned long long ib = 0;
    RUNTIME_FUNCTION* fe = (RUNTIME_FUNCTION*)RtlLookupFunctionEntry(pc, &ib, (void*)0);
    if (fe == (RUNTIME_FUNCTION*)0)
    {
        /* Leaf: RIP = [RSP], RSP += 8. */
        unsigned long long* rsp = ctx_rsp(c);
        unsigned long long ra = *(unsigned long long*)(*rsp);
        *ctx_rip(c) = ra;
        *rsp += 8;
        return ra != 0;
    }
    unsigned long long est = 0;
    RtlVirtualUnwind(0, ib, pc, fe, c, (void**)0, &est, (void*)0);
    return *ctx_rip(c) != 0;
}

/* ---- Vectored Exception Handlers (VEH).
 *
 * Windows keeps the VEH chain in ntdll (RtlAddVectoredException-
 * Handler); kernel32!AddVectoredExceptionHandler is a thin
 * forwarder. The chain is consulted by the dispatcher BEFORE the
 * frame-based __try/__except search — a vectored handler can fix
 * up the CONTEXT and resume (EXCEPTION_CONTINUE_EXECUTION) or
 * decline (EXCEPTION_CONTINUE_SEARCH). Chrome / V8 / Crashpad rely
 * on VEH heavily.
 *
 * The registry is a fixed 32-entry array guarded by a spinlock: Add and
 * Remove mutate it under the lock, and dispatch snapshots it under the
 * lock and calls the handlers with the lock released, so a handler may
 * itself Add/Remove (or fault) without deadlocking. A 33rd Add returns
 * NULL. ---- */
typedef long(__attribute__((ms_abi)) * PVECTORED_HANDLER)(void* /*ExceptionPointers*/);

#define VEH_MAX 32
static PVECTORED_HANDLER g_veh[VEH_MAX];
static unsigned g_veh_count;
static volatile int g_veh_lock;

static void veh_lock(void)
{
    while (__atomic_exchange_n(&g_veh_lock, 1, __ATOMIC_ACQUIRE) != 0)
    {
        while (__atomic_load_n(&g_veh_lock, __ATOMIC_RELAXED) != 0)
            __builtin_ia32_pause();
    }
}

static void veh_unlock(void)
{
    __atomic_store_n(&g_veh_lock, 0, __ATOMIC_RELEASE);
}

__declspec(dllexport) void* RtlAddVectoredExceptionHandler(unsigned long First, void* Handler)
{
    if (Handler == (void*)0)
        return (void*)0;
    veh_lock();
    if (g_veh_count >= VEH_MAX)
    {
        veh_unlock();
        return (void*)0;
    }
    if (First)
    {
        for (unsigned i = g_veh_count; i > 0; --i)
            g_veh[i] = g_veh[i - 1];
        g_veh[0] = (PVECTORED_HANDLER)Handler;
    }
    else
    {
        g_veh[g_veh_count] = (PVECTORED_HANDLER)Handler;
    }
    ++g_veh_count;
    veh_unlock();
    return Handler; /* handle == the handler pointer */
}

__declspec(dllexport) unsigned long RtlRemoveVectoredExceptionHandler(void* Handle)
{
    veh_lock();
    for (unsigned i = 0; i < g_veh_count; ++i)
    {
        if ((void*)g_veh[i] == Handle)
        {
            for (unsigned j = i + 1; j < g_veh_count; ++j)
                g_veh[j - 1] = g_veh[j];
            --g_veh_count;
            veh_unlock();
            return 1;
        }
    }
    veh_unlock();
    return 0;
}

/* Run the VEH chain. Returns 1 if a handler asked to continue
 * execution (caller must RtlRestoreContext), 0 to fall through to
 * the frame-based search. EXCEPTION_POINTERS { rec, ctx }. */
static int call_vectored(void* ExceptionRecord, void* ContextRecord)
{
    void* ep[2];
    ep[0] = ExceptionRecord;
    ep[1] = ContextRecord;
    PVECTORED_HANDLER snap[VEH_MAX];
    veh_lock();
    const unsigned count = g_veh_count;
    for (unsigned i = 0; i < count; ++i)
        snap[i] = g_veh[i];
    veh_unlock();
    for (unsigned i = 0; i < count; ++i)
    {
        long d = snap[i](ep);
        if (d == -1) /* EXCEPTION_CONTINUE_EXECUTION */
            return 1;
        /* 0 = EXCEPTION_CONTINUE_SEARCH → next handler. */
    }
    return 0;
}

/* ---- The exception-dispatch core. First the VEH chain, then the
 * frame-based __try/__except walk. A handler that handles the
 * exception calls RtlUnwindEx and never returns;
 * ExceptionContinueExecution resumes the (possibly handler-edited)
 * context; ExceptionContinueSearch keeps walking. Unhandled →
 * terminate the process. Non-static + stable name so the naked
 * KiUserExceptionDispatcher trampoline can `call` it. ---- */
__attribute__((noreturn)) void KiUserExceptionDispatcherImpl(void* ExceptionRecord, void* ContextRecord)
{
    if (call_vectored(ExceptionRecord, ContextRecord))
        RtlRestoreContext(ContextRecord, ExceptionRecord); /* noreturn */

    unsigned char work[1232] __attribute__((aligned(16)));
    for (unsigned i = 0; i < 1232; ++i)
        work[i] = ((unsigned char*)ContextRecord)[i];

    for (int depth = 0; depth < 256; ++depth)
    {
        unsigned long long pc = *ctx_rip(work);
        if (pc == 0)
            break;
        unsigned long long ib = 0;
        RUNTIME_FUNCTION* fe = (RUNTIME_FUNCTION*)RtlLookupFunctionEntry(pc, &ib, (void*)0);
        if (fe == (RUNTIME_FUNCTION*)0)
        {
            /* No unwind data — leaf frame; step over and continue
             * the search (its caller may have a __try). */
            if (!unwind_one(work))
                break;
            continue;
        }

        void* handler = (void*)0;
        void* hdata = (void*)0;
        unsigned long long establisher = 0;
        unsigned char flags = RtlpReadUnwindHandler(ib, pc, fe, work, &handler, &hdata, &establisher);

        if ((flags & UNW_FLAG_EHANDLER) && handler != (void*)0)
        {
            DISPATCHER_CONTEXT dc;
            dc.ControlPc = pc;
            dc.ImageBase = ib;
            dc.FunctionEntry = fe;
            dc.EstablisherFrame = establisher;
            dc.TargetIp = 0;
            dc.ContextRecord = ContextRecord; /* original fault ctx */
            dc.LanguageHandler = handler;
            dc.HandlerData = hdata;
            dc.HistoryTable = (void*)0;
            dc.ScopeIndex = 0;
            dc.Fill0 = 0;
            PEXCEPTION_ROUTINE lang = (PEXCEPTION_ROUTINE)handler;
            long disp = lang(ExceptionRecord, (void*)establisher, ContextRecord, &dc);
            /* 0 = ExceptionContinueExecution, 1 = ContinueSearch.
             * A handler that executes its __except has already
             * called RtlUnwindEx and never returns here. */
            if (disp == 0)
                RtlRestoreContext(ContextRecord, ExceptionRecord); /* noreturn */
            /* else keep searching outward. */
        }

        if (!unwind_one(work))
            break;
    }

    /* Unhandled exception: terminate the process. SYS_EXIT(code).
     * Use the exception code's low byte as the exit status so a
     * crashing PE still reports failure. */
    {
        long long code = (long long)(*er_code(ExceptionRecord));
        __asm__ volatile("int $0x80" : : "a"((long long)0), "D"(code) : "memory");
    }
    DUET_USER_TRAP_UNREACHABLE();
}

/* KiUserExceptionDispatcher lives in seh_trampolines.S. The
 * trampoline tails into KiUserExceptionDispatcherImpl (this TU,
 * above) which never returns. */

/* RtlUnwindEx: unwind from the current context to TargetFrame,
 * running each frame's termination handler (__finally / SEH
 * unwind handler) along the way, then resume at TargetIp with
 * Rax = ReturnValue. Does not return. */
__declspec(dllexport) void RtlUnwindEx(void* TargetFrame, void* TargetIp, void* ExceptionRecord, void* ReturnValue,
                                       void* ContextRecord, void* HistoryTable)
{
    (void)HistoryTable;
    unsigned char c[1232] __attribute__((aligned(16)));
    for (unsigned i = 0; i < 1232; ++i)
        c[i] = ((unsigned char*)ContextRecord)[i];

    *er_flags(ExceptionRecord) |= EXCEPTION_UNWINDING;

    for (int depth = 0; depth < 256; ++depth)
    {
        unsigned long long pc = *ctx_rip(c);
        if (pc == 0)
            break;
        unsigned long long ib = 0;
        RUNTIME_FUNCTION* fe = (RUNTIME_FUNCTION*)RtlLookupFunctionEntry(pc, &ib, (void*)0);
        if (fe == (RUNTIME_FUNCTION*)0)
        {
            if (!unwind_one(c))
                break;
            continue;
        }

        void* handler = (void*)0;
        void* hdata = (void*)0;
        unsigned long long establisher = 0;
        unsigned char flags = RtlpReadUnwindHandler(ib, pc, fe, c, &handler, &hdata, &establisher);

        const int is_target = (establisher == (unsigned long long)TargetFrame);

        if ((flags & UNW_FLAG_UHANDLER) && handler != (void*)0)
        {
            unsigned int saved = *er_flags(ExceptionRecord);
            if (is_target)
                *er_flags(ExceptionRecord) = saved | EXCEPTION_TARGET_UNWIND;
            DISPATCHER_CONTEXT dc;
            dc.ControlPc = pc;
            dc.ImageBase = ib;
            dc.FunctionEntry = fe;
            dc.EstablisherFrame = establisher;
            dc.TargetIp = (unsigned long long)TargetIp;
            dc.ContextRecord = c;
            dc.LanguageHandler = handler;
            dc.HandlerData = hdata;
            dc.HistoryTable = (void*)0;
            dc.ScopeIndex = 0;
            dc.Fill0 = 0;
            PEXCEPTION_ROUTINE lang = (PEXCEPTION_ROUTINE)handler;
            lang(ExceptionRecord, (void*)establisher, c, &dc);
            if (is_target)
                TargetIp = (void*)dc.TargetIp;
            *er_flags(ExceptionRecord) = saved;
        }

        if (is_target)
            break;

        if (!unwind_one(c))
            break;
    }

    /* A target personality may determine its continuation during
     * TARGET_UNWIND (C++ catch funclets do this after crossed-frame
     * destructors run). A null continuation fails closed. */
    if (TargetIp == (void*)0)
    {
        long long code = (long long)(*er_code(ExceptionRecord));
        __asm__ volatile("int $0x80" : : "a"((long long)0), "D"(code) : "memory");
        DUET_USER_TRAP_UNREACHABLE();
    }

    /* Resume in the target frame at TargetIp. `c` is the fully
     * unwound register state and is authoritative for every GPR,
     * FP/XMM register, flags field, and the target stack. Copy it
     * wholesale, then apply only the two values RtlUnwindEx is
     * specified to synthesize for the transfer. */
    {
        unsigned char r[1232] __attribute__((aligned(16)));
        for (unsigned i = 0; i < 1232; ++i)
            r[i] = c[i];
        *(unsigned long long*)((unsigned char*)r + CTX_RIP) = (unsigned long long)TargetIp;
        *(unsigned long long*)((unsigned char*)r + CTX_RAX) = (unsigned long long)ReturnValue;
        RtlRestoreContext(r, ExceptionRecord);
    }
    DUET_USER_TRAP_UNREACHABLE();
}

/* RtlUnwind — legacy 4-arg form; forward to RtlUnwindEx with a
 * captured context. */
__declspec(dllexport) void RtlUnwind(void* TargetFrame, void* TargetIp, void* ExceptionRecord, void* ReturnValue)
{
    unsigned char ctx[1232] __attribute__((aligned(16)));
    for (unsigned i = 0; i < 1232; ++i)
        ctx[i] = 0;
    extern void RtlCaptureContext(void* ContextRecord);
    RtlCaptureContext(ctx);
    RtlUnwindEx(TargetFrame, TargetIp, ExceptionRecord, ReturnValue, ctx, (void*)0);
}

/* __C_specific_handler — the MSVC/mingw language handler for
 * __try/__except/__finally. Reads the SCOPE_TABLE the compiler
 * emitted as the handler data, finds the scope covering the fault
 * PC, evaluates the __except filter, and on
 * EXCEPTION_EXECUTE_HANDLER unwinds to the handler block. In the
 * unwind pass it runs __finally termination handlers. */
typedef long(__attribute__((ms_abi)) * PEXCEPT_FILTER)(void* /*ExceptionPointers*/, void* /*EstablisherFrame*/);
typedef void(__attribute__((ms_abi)) * PTERM_HANDLER)(unsigned char /*abnormal*/, void* /*EstablisherFrame*/);

__declspec(dllexport) long __C_specific_handler(void* ExceptionRecord, void* EstablisherFrame, void* ContextRecord,
                                                void* DispatcherContext)
{
    DISPATCHER_CONTEXT* dc = (DISPATCHER_CONTEXT*)DispatcherContext;
    const unsigned int* st = (const unsigned int*)dc->HandlerData; /* SCOPE_TABLE */
    const unsigned int* recs = st + 1;                             /* 4 u32 per record */
    const unsigned long long IB = dc->ImageBase;
    /* Clamp the record count to what is actually mapped.
     *
     * st[0] comes straight out of the image's .xdata. RtlpReadUnwindHandler
     * only proves the 8 bytes at the handler-data slot are in-bounds, so
     * nothing downstream bounded this: a hostile PE setting Count=0xFFFFFFFF
     * walked 16 bytes per iteration off the end of the last mapped section
     * and then called `IB + haddr` with whatever garbage it read. Clamping
     * here bounds both the reads and, transitively, the filter/handler
     * targets to records that really exist. */
    unsigned int count = st[0];
    {
        DUET_PE_VIEW view;
        const unsigned long long table_off = (unsigned long long)(const unsigned char*)st - IB;
        if (IB == 0ull || table_off > 0xFFFFFFFFull || !duet_pe_parse((const void*)IB, &view))
        {
            count = 0u;
        }
        else
        {
            const unsigned int cap = duet_pe_scope_records_capacity(&view, (unsigned int)table_off);
            if (count > cap)
                count = cap;
        }
    }
    const unsigned long long pc = dc->ControlPc;
    const int unwinding = (*er_flags(ExceptionRecord) & EXCEPTION_UNWINDING) != 0;

    for (unsigned i = dc->ScopeIndex; i < count; ++i)
    {
        const unsigned int begin = recs[i * 4 + 0];
        const unsigned int end = recs[i * 4 + 1];
        const unsigned int haddr = recs[i * 4 + 2];
        const unsigned int target = recs[i * 4 + 3];
        if (pc < IB + begin || pc >= IB + end)
            continue;

        if (!unwinding)
        {
            if (target == 0)
                continue; /* __finally — not in the search pass */
            long filt;
            if (haddr == 1)
            {
                filt = 1; /* EXCEPTION_EXECUTE_HANDLER, no filter */
            }
            else
            {
                /* EXCEPTION_POINTERS { rec, ctx } on the stack. */
                void* ep[2];
                ep[0] = ExceptionRecord;
                ep[1] = ContextRecord;
                PEXCEPT_FILTER filter = (PEXCEPT_FILTER)(IB + haddr);
                filt = filter(ep, EstablisherFrame);
            }
            if (filt < 0)
                return 0; /* EXCEPTION_CONTINUE_EXECUTION → ContinueExecution */
            if (filt > 0)
            {
                /* EXCEPTION_EXECUTE_HANDLER: unwind to this frame
                 * and resume at the __except block. Noreturn. */
                RtlUnwindEx(EstablisherFrame, (void*)(IB + target), ExceptionRecord,
                            (void*)(unsigned long long)(*er_code(ExceptionRecord)), dc->ContextRecord,
                            dc->HistoryTable);
            }
            /* filt == 0: EXCEPTION_CONTINUE_SEARCH — keep scanning. */
        }
        else
        {
            /* Unwind pass: run __finally termination handlers for
             * scopes being exited (JumpTarget == 0). */
            if (target == 0 && haddr != 0 && haddr != 1)
            {
                PTERM_HANDLER term = (PTERM_HANDLER)(IB + haddr);
                term(1 /*abnormal*/, EstablisherFrame);
            }
        }
    }
    return 1; /* ExceptionContinueSearch */
}

/* NtRaiseException — software-raised structured exception. With
 * HandleException (FirstChance) TRUE this funnels through the same
 * frame-walking dispatcher as a hardware fault: a covering handler
 * catches it (control transfers, never returns); otherwise the
 * process terminates. FirstChance FALSE means "second chance, no
 * more handlers" — terminate directly. The NTSTATUS return type is
 * kept for ABI shape; this never actually returns to the caller. */
__declspec(dllexport) NTSTATUS NtRaiseException(void* ExceptionRecord, void* ContextRecord, BOOL HandleException)
{
    if (HandleException && ExceptionRecord != (void*)0 && ContextRecord != (void*)0)
        KiUserExceptionDispatcherImpl(ExceptionRecord, ContextRecord); /* noreturn */
    {
        long long code = ExceptionRecord ? (long long)(*er_code(ExceptionRecord)) : 0;
        __asm__ volatile("int $0x80" : : "a"((long long)0), "D"(code) : "memory");
    }
    DUET_USER_TRAP_UNREACHABLE();
}
