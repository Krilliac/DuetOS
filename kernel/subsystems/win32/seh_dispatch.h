#pragma once

#include "util/types.h"

/*
 * DuetOS — Win32 x64 & i386 (PE32) kernel fault → user SEH dispatch (T6-02 / Wave 7).
 *
 * When a ring-3 Win32 PE takes a CPU exception (#DE / #UD / #GP /
 * #PF), the kernel does NOT immediately kill the task. Instead it
 * builds a Microsoft `EXCEPTION_RECORD` + `CONTEXT` on the faulting
 * thread's own user stack and resumes the thread at
 * ntdll!KiUserExceptionDispatcher:
 *   - PE32+ (x64): rcx = EXCEPTION_RECORD*, rdx = CONTEXT*, `.pdata`/`.xdata`
 *   - PE32 (i386 compat, CS=0x3B): [esp+0] = EXCEPTION_RECORD32*,
 *     [esp+4] = CONTEXT32* (no return address), `fs:[0]` SEH3/SEH4 chain
 *
 * Only if delivery itself is impossible (process has no ntdll, the user
 * stack can't be written, or the same instruction keeps re-faulting into
 * the dispatcher) does the caller fall back to the legacy task-kill path.
 *
 * Context: called from the trap dispatcher (arch::TrapDispatch),
 * IRQ-off, on the faulting task's kernel stack, with the faulting
 * process's address space still active in CR3.
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::subsystems::win32
{

/// Attempt to deliver a ring-3 CPU fault to the faulting Win32 PE
/// as a structured exception. Returns true if the trap frame was
/// rewritten to resume at ntdll!KiUserExceptionDispatcher (the
/// caller must then just return so iretq lands in the dispatcher);
/// false if the fault is not deliverable and the caller should
/// proceed with the existing task-kill policy.
///
///   `frame`     — the live trap frame (rewritten in place on a
///                 successful delivery).
///   `ntstatus`  — the Windows exception code (e.g. 0xC0000005
///                 STATUS_ACCESS_VIOLATION, 0xC0000094
///                 STATUS_INTEGER_DIVIDE_BY_ZERO, 0xC000001D
///                 STATUS_ILLEGAL_INSTRUCTION).
///   `is_pf`     — true for a #PF: emits the standard 2-element
///                 ExceptionInformation (access type, fault VA).
///   `pf_write`  — for a #PF, true if the access was a write
///                 (ExceptionInformation[0] = 1), else a read (0).
///   `fault_va`  — for a #PF, the faulting linear address (cr2).
bool Win32DeliverException(arch::TrapFrame* frame, u32 ntstatus, bool is_pf, bool pf_write, u64 fault_va);

/// STATUS_STACK_BUFFER_OVERRUN — the code Windows raises for
/// `__fastfail`. The name is a historical misnomer: since Windows 8
/// every fail-fast reason (not just /GS) is reported under it, with
/// the actual reason in ExceptionInformation[0].
constexpr u32 kStatusStackBufferOverrun = 0xC0000409;

/// STATUS_GUARD_PAGE_VIOLATION — delivered when a ring-3 access
/// hits a PAGE_GUARD page. The guard bit is cleared (one-shot),
/// and the exception is dispatched as a first-chance continuable
/// exception so the PE's SEH chain can observe it. If the handler
/// returns EXCEPTION_CONTINUE_EXECUTION, the faulting instruction
/// retries and succeeds (the guard was already cleared). If no
/// handler is installed and delivery fails, the instruction also
/// retries — guard-page violations are warning-severity (0x8*),
/// not error-severity (0xC*).
///
/// ExceptionRecord shape: same as STATUS_ACCESS_VIOLATION —
/// NumberParameters=2, ExceptionInformation[0] = access type
/// (0=read, 1=write), ExceptionInformation[1] = faulting VA.
constexpr u32 kStatusGuardPageViolation = 0x80000001u;

/// STATUS_STACK_OVERFLOW — raised when a thread's access lands in
/// the guard page below its stack reservation, i.e. the stack ran
/// out rather than a pointer went wild. Delivering the right code
/// matters: a CRT's __except filter distinguishes this from a
/// generic access violation to run _resetstkoflw.
constexpr u32 kStatusStackOverflow = 0xC00000FDu;

/// Decode a ring-3 #GP that was really an `int 0x29` — the x64
/// `__fastfail` intrinsic MSVC's CRT uses to abort unrecoverably.
///
/// There is no IDT gate for vector 0x29, so the instruction faults as
/// #GP(0x29*8+2) and, without this decode, is delivered as a generic
/// STATUS_ACCESS_VIOLATION at a RIP inside the CRT — which reads like
/// a loader bug when it is actually the CRT reporting, deliberately
/// and by contract, that one of its own invariants failed. The reason
/// code lives in ECX (`__fastfail`'s single argument); recovering it
/// is the difference between "the app crashed somewhere" and "the app
/// said FAST_FAIL_<reason>".
///
/// Returns true only when `frame` is a ring-3 #GP whose faulting
/// instruction bytes are literally `CD 29`, in which case `out_code`
/// receives the fail-fast reason from ECX. The instruction bytes are
/// read through CopyFromUser, so an unmapped or hostile RIP simply
/// yields false rather than faulting the kernel.
bool Win32DecodeFastFail(const arch::TrapFrame* frame, u32* out_code);

/// Human-readable name for a `__fastfail` reason code, or nullptr if
/// the code is not one of the documented set. Used for logging only.
const char* Win32FastFailName(u32 code);

/// CONTEXT_i386 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS.
constexpr u32 kContextFlagsI386Default = 0x00010007u;

/// Microsoft i386 EXCEPTION_RECORD (32-bit / PE32, 0x50 = 80 bytes).
struct ExceptionRecord32
{
    u32 ExceptionCode;
    u32 ExceptionFlags;
    u32 ExceptionRecord;
    u32 ExceptionAddress;
    u32 NumberParameters;
    u32 ExceptionInformation[15];
};
static_assert(sizeof(ExceptionRecord32) == 0x50, "EXCEPTION_RECORD32 must match Microsoft i386 layout");

/// Microsoft i386 FLOATING_SAVE_AREA (0x70 = 112 bytes).
struct FloatingSaveArea32
{
    u32 ControlWord;
    u32 StatusWord;
    u32 TagWord;
    u32 ErrorOffset;
    u32 ErrorSelector;
    u32 DataOffset;
    u32 DataSelector;
    u8 RegisterArea[80];
    u32 Spare0;
};
static_assert(sizeof(FloatingSaveArea32) == 0x70, "FLOATING_SAVE_AREA32 must be 112 bytes");

/// Microsoft i386 CONTEXT (32-bit / PE32, 0x2CC = 716 bytes).
struct Context32
{
    u32 ContextFlags;
    u32 Dr0;
    u32 Dr1;
    u32 Dr2;
    u32 Dr3;
    u32 Dr6;
    u32 Dr7;
    FloatingSaveArea32 FloatSave;
    u32 SegGs;
    u32 SegFs;
    u32 SegEs;
    u32 SegDs;
    u32 Edi;
    u32 Esi;
    u32 Ebx;
    u32 Edx;
    u32 Ecx;
    u32 Eax;
    u32 Ebp;
    u32 Eip;
    u32 SegCs;
    u32 EFlags;
    u32 Esp;
    u32 SegSs;
    u8 ExtendedRegisters[512];
};
static_assert(sizeof(Context32) == 0x2CC, "CONTEXT32 must match Microsoft i386 layout");
static_assert(__builtin_offsetof(Context32, FloatSave) == 0x1C, "CONTEXT32::FloatSave offset");
static_assert(__builtin_offsetof(Context32, SegGs) == 0x8C, "CONTEXT32::SegGs offset");
static_assert(__builtin_offsetof(Context32, SegFs) == 0x90, "CONTEXT32::SegFs offset");
static_assert(__builtin_offsetof(Context32, SegEs) == 0x94, "CONTEXT32::SegEs offset");
static_assert(__builtin_offsetof(Context32, SegDs) == 0x98, "CONTEXT32::SegDs offset");
static_assert(__builtin_offsetof(Context32, Edi) == 0x9C, "CONTEXT32::Edi offset");
static_assert(__builtin_offsetof(Context32, Esi) == 0xA0, "CONTEXT32::Esi offset");
static_assert(__builtin_offsetof(Context32, Ebx) == 0xA4, "CONTEXT32::Ebx offset");
static_assert(__builtin_offsetof(Context32, Edx) == 0xA8, "CONTEXT32::Edx offset");
static_assert(__builtin_offsetof(Context32, Ecx) == 0xAC, "CONTEXT32::Ecx offset");
static_assert(__builtin_offsetof(Context32, Eax) == 0xB0, "CONTEXT32::Eax offset");
static_assert(__builtin_offsetof(Context32, Ebp) == 0xB4, "CONTEXT32::Ebp offset");
static_assert(__builtin_offsetof(Context32, Eip) == 0xB8, "CONTEXT32::Eip offset");
static_assert(__builtin_offsetof(Context32, SegCs) == 0xBC, "CONTEXT32::SegCs offset");
static_assert(__builtin_offsetof(Context32, EFlags) == 0xC0, "CONTEXT32::EFlags offset");
static_assert(__builtin_offsetof(Context32, Esp) == 0xC4, "CONTEXT32::Esp offset");
static_assert(__builtin_offsetof(Context32, SegSs) == 0xC8, "CONTEXT32::SegSs offset");
static_assert(__builtin_offsetof(Context32, ExtendedRegisters) == 0xCC, "CONTEXT32::ExtendedRegisters offset");

} // namespace duetos::subsystems::win32
