/*
 * userland/libs/msvcrt_32/msvcrt_32_crt.c
 *
 * The MSVC CRT-startup cluster for the i386 msvcrt.dll companion —
 * the symbols an MSVC-built PE32 touches between its entry point and
 * main(). Nothing 32-bit reaches main() without these: on a survey of
 * the 32-bit binaries under SysWOW64, _except_handler4_common,
 * _cexit, _XcptFilter, _controlfp and ?terminate@@YAXXZ are each
 * imported by ~228 distinct executables.
 *
 * Where the x86_64 side keeps these
 * ---------------------------------
 * There is no 64-bit msvcrt.c implementation to mirror: the PE32+
 * path resolves them through the in-kernel flat thunk table
 * (kernel/subsystems/win32/thunks_table.inc), which is NOT mapped for
 * PE32 images. The intended semantics are read off that table and
 * reproduced here in real code:
 *
 *   _cexit / _c_exit  -> the apiset rows route to kOffCexit, "the
 *                        proc-env atexit walker ... runs every handler
 *                        registered ... in LIFO order". Implemented
 *                        below against a DLL-local table, which is the
 *                        same object for a single-image PE32.
 *   _onexit /
 *   __dllonexit       -> registration for that table (the msvcrt rows
 *                        pin return-0, i.e. "registration failed";
 *                        a real table is strictly better and is what
 *                        _cexit needs to have anything to walk).
 *   _XcptFilter       -> kOffPinReturn0 = EXCEPTION_EXECUTE_HANDLER.
 *   terminate         -> kOffTerminate = abort.
 *   _purecall         -> kOffTerminate = abort.
 *   _callnewh         -> kOffCallnewhNoop = 0, "no new-handler
 *                        installed".
 *   __wgetmainargs    -> kOffGetMainArgs, the wide twin of the
 *                        __getmainargs already in msvcrt_32.c.
 *   _controlfp        -> kOffPinReturn0; bookkeeping is implemented
 *                        here so the CRT's read-back is coherent.
 *
 * __cdecl throughout — msvcrt's historical convention; the caller
 * cleans the stack.
 */

#include "../common/duet_seh32.h"

typedef unsigned int size_t;

/* Defined in msvcrt_32.c. */
void abort(void);
void* malloc(size_t n);
void* realloc(void* ptr, size_t n);

#define MSVCRT32_PROCENV_VA 0x65000000u
#define MSVCRT32_UEF_SLOT_OFF 0x600u

/* ------------------------------------------------------------------
 * CRT internal locks — _lock(locknum) / _unlock(locknum)
 *
 * The MSVC CRT serialises its own globals (the stdio FILE table, the
 * heap, the locale) through a fixed array of numbered locks. The
 * numbering is a CRT-internal enum whose largest member across the
 * MSVC versions that shipped msvcrt.dll sits well below 64, so a
 * 64-entry array covers every caller; an out-of-range index is
 * ignored rather than allowed to index off the end.
 *
 * Each lock is a recursive spin lock keyed on the caller's TID, which
 * matches the CRT's expectation that _lock is re-entrant on the same
 * thread (its stdio paths nest _lock(_STREAM_LOCKS + n) inside
 * _lock(_IOB_SCAN_LOCK)).
 * ------------------------------------------------------------------ */

#define MSVCRT32_LOCK_SLOTS 64

static int volatile g_lock_owner[MSVCRT32_LOCK_SLOTS];
static int volatile g_lock_depth[MSVCRT32_LOCK_SLOTS];

static int msvcrt32_tid(void)
{
    int rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(1 /* SYS_GETPID */) : "memory");
    return rv;
}

static void msvcrt32_yield(void)
{
    int rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(3 /* SYS_YIELD */) : "memory");
    (void)rv;
}

__declspec(dllexport) void _lock(int locknum)
{
    if (locknum < 0 || locknum >= MSVCRT32_LOCK_SLOTS)
        return;
    const int tid = msvcrt32_tid();
    int volatile* owner = &g_lock_owner[locknum];
    for (;;)
    {
        int expected = 0;
        if (__atomic_compare_exchange_n(owner, &expected, tid, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            g_lock_depth[locknum] = 1;
            return;
        }
        if (expected == tid)
        {
            g_lock_depth[locknum] = g_lock_depth[locknum] + 1;
            return;
        }
        msvcrt32_yield();
    }
}

__declspec(dllexport) void _unlock(int locknum)
{
    if (locknum < 0 || locknum >= MSVCRT32_LOCK_SLOTS)
        return;
    const int next = g_lock_depth[locknum] - 1;
    g_lock_depth[locknum] = next;
    if (next <= 0)
        __atomic_store_n(&g_lock_owner[locknum], 0, __ATOMIC_RELEASE);
}

/* ------------------------------------------------------------------
 * atexit / onexit table
 * ------------------------------------------------------------------ */

#define MSVCRT32_ATEXIT_SLOTS 32

typedef void(__cdecl* Msvcrt32AtexitFn)(void);

static Msvcrt32AtexitFn g_atexit[MSVCRT32_ATEXIT_SLOTS];
static int g_atexit_count;

/* The table needs its own lock rather than one of the numbered CRT
 * locks: those indices belong to the guest's CRT and reusing one
 * would let our bookkeeping deadlock against its stdio nesting. */
static int volatile g_atexit_lock;

static void msvcrt32_atexit_lock(void)
{
    int expected = 0;
    while (!__atomic_compare_exchange_n(&g_atexit_lock, &expected, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
    {
        expected = 0;
        msvcrt32_yield();
    }
}

static void msvcrt32_atexit_unlock(void)
{
    __atomic_store_n(&g_atexit_lock, 0, __ATOMIC_RELEASE);
}

/* _onexit(fn) returns fn on success, NULL if the table is full —
 * exactly the Win32 contract. `atexit` is the same registration with
 * a void return. */
__declspec(dllexport) Msvcrt32AtexitFn _onexit(Msvcrt32AtexitFn fn)
{
    if (fn == (Msvcrt32AtexitFn)0)
        return (Msvcrt32AtexitFn)0;
    msvcrt32_atexit_lock();
    if (g_atexit_count >= MSVCRT32_ATEXIT_SLOTS)
    {
        msvcrt32_atexit_unlock();
        return (Msvcrt32AtexitFn)0;
    }
    g_atexit[g_atexit_count++] = fn;
    msvcrt32_atexit_unlock();
    return fn;
}

__declspec(dllexport) int atexit(Msvcrt32AtexitFn fn)
{
    return _onexit(fn) != (Msvcrt32AtexitFn)0 ? 0 : -1;
}

/* __dllonexit(fn, pbegin, pend) — per-DLL atexit/onexit table registrar.
 * Threads the caller DLL's own heap-backed [pbegin, pend) pointer array so
 * each DLL owns its LIFO teardown list independently (walked by the DLL's
 * CRT on DLL_PROCESS_DETACH). Falls back to the process-wide table when
 * pbegin/pend are NULL. */
__declspec(dllexport) Msvcrt32AtexitFn __dllonexit(Msvcrt32AtexitFn fn, Msvcrt32AtexitFn** pbegin,
                                                   Msvcrt32AtexitFn** pend)
{
    if (fn == (Msvcrt32AtexitFn)0)
        return (Msvcrt32AtexitFn)0;
    if (pbegin == (Msvcrt32AtexitFn**)0 || pend == (Msvcrt32AtexitFn**)0)
        return _onexit(fn);

    msvcrt32_atexit_lock();
    Msvcrt32AtexitFn* begin = *pbegin;
    Msvcrt32AtexitFn* end = *pend;
    if (begin == (Msvcrt32AtexitFn*)0 || end == (Msvcrt32AtexitFn*)0 || end < begin)
    {
        const size_t init_cap = 32u;
        Msvcrt32AtexitFn* table = (Msvcrt32AtexitFn*)malloc(init_cap * sizeof(Msvcrt32AtexitFn));
        if (table == (Msvcrt32AtexitFn*)0)
        {
            msvcrt32_atexit_unlock();
            return (Msvcrt32AtexitFn)0;
        }
        table[0] = fn;
        *pbegin = table;
        *pend = table + 1;
        msvcrt32_atexit_unlock();
        return fn;
    }

    const size_t count = (size_t)(end - begin);
    /* Grow whenever count reaches a 32-entry chunk boundary (keeping at least
     * one extra slot for the appended entry without requiring _msize). */
    if (count == 0u || (count & 31u) == 0u)
    {
        const size_t next_cap = count + 32u;
        Msvcrt32AtexitFn* grown = (Msvcrt32AtexitFn*)realloc(begin, next_cap * sizeof(Msvcrt32AtexitFn));
        if (grown == (Msvcrt32AtexitFn*)0)
        {
            msvcrt32_atexit_unlock();
            return (Msvcrt32AtexitFn)0;
        }
        begin = grown;
        *pbegin = begin;
    }
    begin[count] = fn;
    *pend = begin + count + 1u;
    msvcrt32_atexit_unlock();
    return fn;
}

/* _cexit runs every registered handler in LIFO order and returns
 * WITHOUT exiting the process — that separation is the whole point of
 * _cexit versus exit. The table is drained as it is walked so a
 * handler that itself calls exit() cannot re-enter the same
 * callback. */
__declspec(dllexport) void _cexit(void)
{
    for (;;)
    {
        msvcrt32_atexit_lock();
        if (g_atexit_count <= 0)
        {
            msvcrt32_atexit_unlock();
            return;
        }
        Msvcrt32AtexitFn fn = g_atexit[--g_atexit_count];
        msvcrt32_atexit_unlock();
        if (fn != (Msvcrt32AtexitFn)0)
            fn();
    }
}

/* _c_exit is _cexit minus the stdio flush. We have no buffered stdio
 * to flush, so the two are the same walk. */
__declspec(dllexport) void _c_exit(void)
{
    _cexit();
}

/* ------------------------------------------------------------------
 * Termination
 * ------------------------------------------------------------------ */

/* ?terminate@@YAXXZ is the C++ std::terminate export. No C identifier
 * can spell its MSVC mangling, so the export is renamed in the .def
 * (`?terminate@@YAXXZ = msvcrt32_cxx_terminate`) and the C function
 * carries an ordinary name. Deliberately NOT dllexport: the .def line
 * is what publishes it, and a dllexport directive here would also
 * publish the internal spelling as a second, junk export. */
void msvcrt32_cxx_terminate(void)
{
    /* std::terminate calls the terminate handler and then abort().
     * set_terminate is not exported, so there is never a handler. */
    abort();
}

/* _purecall — a virtual call reached through a partially-constructed
 * object. Unrecoverable by definition; the x86_64 thunk row maps it
 * to the same abort. */
__declspec(dllexport) void _purecall(void)
{
    abort();
}

/* _callnewh(size) asks the C++ new-handler to free memory and report
 * whether it succeeded. set_new_handler is not exported, so there is
 * never a handler and 0 ("no handler ran, give up") is the accurate
 * answer rather than a placeholder. */
__declspec(dllexport) int _callnewh(size_t size)
{
    (void)size;
    return 0;
}

/* ------------------------------------------------------------------
 * Structured-exception entry points
 * ------------------------------------------------------------------ */

/* _XcptFilter(code, ptrs) is the __except filter MSVC wraps main() in.
 * Consults the process-wide SetUnhandledExceptionFilter callback stored in
 * the shared proc-env slot (DUET32_PROCENV_VA + 0x600) so CRT unhandled
 * exceptions invoke user/app crash filters and propagate their disposition
 * (EXCEPTION_CONTINUE_EXECUTION = -1, EXCEPTION_CONTINUE_SEARCH = 0,
 * EXCEPTION_EXECUTE_HANDLER = 1). When no filter is installed, returns
 * EXCEPTION_CONTINUE_SEARCH (0) / fallback disposition cleanly. */
typedef long(__stdcall* Msvcrt32TopLevelFilterFn)(void*);

__declspec(dllexport) int _XcptFilter(unsigned long xcptnum, void* pxcptinfoptrs)
{
    (void)xcptnum;
    const unsigned* slot = (const unsigned*)(MSVCRT32_PROCENV_VA + MSVCRT32_UEF_SLOT_OFF);
    const unsigned filter_va = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (filter_va != 0u && pxcptinfoptrs != (void*)0)
    {
        Msvcrt32TopLevelFilterFn fn = (Msvcrt32TopLevelFilterFn)(unsigned long)filter_va;
        return (int)fn(pxcptinfoptrs);
    }
    return 0;
}

/* _except_handler4_common is the SEH4 (/GS-hardened) frame handler
 * that every MSVC 32-bit function with a try/finally registers. A
 * real implementation walks the caller's scope table, validates the
 * security cookie, and runs filters and finally-blocks in order —
 * none of which exists on the i386 path, and none of which this DLL
 * could add without a kernel-side SEH dispatcher.
 *
 * ExceptionContinueSearch (1) is the honest disposition: "this frame
 * does not handle the exception". It is also the only safe one — the
 * alternatives require unwinding state we do not have.
 *
 * This export exists because an import the loader cannot bind is
 * wired to a stub that ends the program on first call, and MSVC emits the
 * IAT slot for _except_handler4_common in the image's static data
 * whether or not an exception is ever raised. Resolving it to a
 * defined no-handler is the difference between "runs" and "dies at
 * load-adjacent first touch". */
/* SEH4 common frame handler backed by shared i386 SEH4 engine. */
__declspec(dllexport) int _except_handler4_common(unsigned long* cookie, void* check_fn, void* exception_record,
                                                  void* registration, void* context, void* dispatcher)
{
    _Static_assert(sizeof(*cookie) == sizeof(duet32_u32), "i386 cookie must be 32-bit");
    return duet_seh32_except_handler4_common((duet32_u32*)cookie, check_fn, (DUET32_EXCEPTION_RECORD*)exception_record,
                                             registration, (DUET32_CONTEXT*)context, dispatcher);
}

/* ------------------------------------------------------------------
 * Floating-point control word
 * ------------------------------------------------------------------ */

/* _controlfp(new, mask) reads-modifies-writes the FP control word and
 * returns the resulting value in MSVC's encoding. The change is applied
 * to the real x87 control word (fldcw) and the SSE MXCSR (ldmxcsr), so
 * rounding-mode and exception-mask changes take effect; the kernel
 * saves and restores both per task across context switches.
 *
 * MSVC encoding (x86): _MCW_EM 0x0008001F (INEXACT 0x01, UNDERFLOW
 * 0x02, OVERFLOW 0x04, ZERODIVIDE 0x08, INVALID 0x10, DENORMAL
 * 0x80000), _MCW_RC 0x300 (rounding control, bits 8-9; the hardware
 * field sits at bits 10-11), _MCW_PC 0x30000 (24-bit 0x20000, 53-bit
 * 0x10000, 64-bit 0), _MCW_DN 0x03000000 (0x01000000 = flush to zero).
 * The seed is read back from the live registers on first use, so a
 * fresh process reports 0x0008001F (all masked, nearest, 64-bit).
 *
 * Bits that have no hardware mapping here (_MCW_IC and the DAZ half
 * of _MCW_DN, which is not valid on every CPU) are stored and read
 * back but not applied. Thread affinity: the registers are per-thread
 * hardware state while g_fp_control is process-wide bookkeeping, as
 * in the single-thread-oriented 32-bit images this DLL serves. */
#define DUET_FP_EM 0x0008001Fu
#define DUET_FP_RC 0x00000300u
#define DUET_FP_PC 0x00030000u
#define DUET_FP_DN 0x03000000u
#define DUET_FP_IC 0x00040000u
#define DUET_FP_KNOWN (DUET_FP_EM | DUET_FP_RC | DUET_FP_PC | DUET_FP_DN | DUET_FP_IC)

/* MSVC exception-mask bit for hardware mask index 0..5 (IM, DM, ZM,
 * OM, UM, PM - the same index order in both the x87 CW bits 0-5 and
 * MXCSR bits 7-12). */
static const unsigned g_fp_em_bit[6] = {0x10u, 0x80000u, 0x08u, 0x04u, 0x02u, 0x01u};

static unsigned g_fp_control = 0;
static int g_fp_control_seeded = 0;

static unsigned fp_msvc_from_hw(unsigned short cw, unsigned mxcsr)
{
    unsigned v = 0;
    for (int i = 0; i < 6; ++i)
        if (cw & (1u << i))
            v |= g_fp_em_bit[i];
    v |= (unsigned)(cw & 0xC00u) >> 2; /* RC bits 10-11 -> 8-9 */
    switch ((cw >> 8) & 3u)            /* PC */
    {
    case 0:
        v |= 0x20000u; /* 24-bit */
        break;
    case 2:
        v |= 0x10000u; /* 53-bit */
        break;
    default:
        break; /* 64-bit */
    }
    if (mxcsr & 0x8000u)
        v |= 0x01000000u; /* FZ -> _DN_FLUSH */
    return v;
}

static void fp_apply_hw(unsigned v)
{
    unsigned short cw;
    unsigned mxcsr;
    __asm__ volatile("fnstcw %0" : "=m"(cw));
    __asm__ volatile("stmxcsr %0" : "=m"(mxcsr));

    cw = (unsigned short)(cw & ~(0x3Fu | 0x300u | 0xC00u));
    mxcsr &= ~((0x3Fu << 7) | (3u << 13) | 0x8000u);
    for (int i = 0; i < 6; ++i)
    {
        if (v & g_fp_em_bit[i])
        {
            cw = (unsigned short)(cw | (1u << i));
            mxcsr |= 1u << (7 + i);
        }
    }
    cw = (unsigned short)(cw | ((v & DUET_FP_RC) << 2));
    mxcsr |= ((v & DUET_FP_RC) >> 8) << 13;
    switch (v & DUET_FP_PC)
    {
    case 0x20000u:
        break; /* 24-bit: PC field 00 */
    case 0x10000u:
        cw = (unsigned short)(cw | (2u << 8));
        break;
    default:
        cw = (unsigned short)(cw | (3u << 8));
        break;
    }
    if (v & 0x01000000u)
        mxcsr |= 0x8000u;
    __asm__ volatile("fldcw %0" : : "m"(cw));
    __asm__ volatile("ldmxcsr %0" : : "m"(mxcsr));
}

__declspec(dllexport) unsigned _controlfp(unsigned newcw, unsigned mask)
{
    if (!g_fp_control_seeded)
    {
        unsigned short cw;
        unsigned mxcsr;
        __asm__ volatile("fnstcw %0" : "=m"(cw));
        __asm__ volatile("stmxcsr %0" : "=m"(mxcsr));
        g_fp_control = fp_msvc_from_hw(cw, mxcsr);
        g_fp_control_seeded = 1;
    }
    mask &= DUET_FP_KNOWN;
    if (mask != 0)
    {
        g_fp_control = (g_fp_control & ~mask) | (newcw & mask);
        fp_apply_hw(g_fp_control);
    }
    return g_fp_control;
}

/* ------------------------------------------------------------------
 * Wide entry-point setup
 * ------------------------------------------------------------------ */

/* __wgetmainargs is the wide twin of __getmainargs in msvcrt_32.c and
 * carries the same v0 answer: one argument, the sentinel program
 * name, and an empty environment block. The sentinel is spelled
 * "a.exe" everywhere in this DLL set (msvcrt_32.c's __getmainargs and
 * __p__acmdln, kernel32_32.c's GetCommandLineA/W) — keep it that way;
 * a second spelling is how the sentinel-divergence bug class starts.
 *
 * The out-pointers are written unconditionally when non-NULL because
 * the CRT dereferences *argv immediately after the call. */
int msvcrt32_get_wmainargs(int* argc, unsigned short*** argv, unsigned short*** envp);

__declspec(dllexport) int __wgetmainargs(int* argc, unsigned short*** argv, unsigned short*** envp, int do_wildcard,
                                         void* new_mode)
{
    (void)do_wildcard;
    (void)new_mode;
    return msvcrt32_get_wmainargs(argc, argv, envp);
}

/* _wcmdln is the wide command-line pointer, exported as DATA. */
static unsigned short g_wcmdln_text[] = {'a', '.', 'e', 'x', 'e', 0};
__declspec(dllexport) unsigned short* _wcmdln = g_wcmdln_text;
static char g_acmdln_text[] = "a.exe";
__declspec(dllexport) char* _acmdln = g_acmdln_text;
