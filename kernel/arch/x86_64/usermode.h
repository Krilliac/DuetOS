#pragma once

#include "util/types.h"

/*
 * DuetOS ring-3 transition — v0.
 *
 * One-way iretq-based user-mode entry. The caller has already:
 *   1) mapped a user-accessible code page at `user_rip` (kPageUser + exec),
 *   2) mapped a user-accessible stack page and picked `user_rsp` inside it,
 *   3) set the TSS's RSP0 to the TOP of a valid kernel stack for this task
 *      (via arch::TssSetRsp0) — that stack is where the CPU will deliver
 *      the next interrupt/trap taken from ring 3.
 *
 * `EnterUserMode` builds an iretq frame (ss / rsp / rflags / cs / rip) and
 * transfers control to ring 3. The RFLAGS value enables IF (0x202), so the
 * next timer tick can preempt the user code.
 *
 * The function is marked `[[noreturn]]`: a ring-3 task returns to the
 * kernel only via a trap or an interrupt, never via this path. When
 * syscalls land this file will grow a `ReturnToUserMode` counterpart that
 * consumes a trap frame instead of a pair of scalars.
 *
 * Context: kernel. Safe to call from task context ONLY; IRQ context has no
 * meaningful "enter user mode" semantics.
 */

namespace duetos::arch
{

// Implemented in usermode.S; the unmangled name is what the .S file
// exports. Wrapping it behind a C++-visible namespaced identifier
// would require a trampoline shim, and this is the only symbol from
// usermode.S that anyone calls.
extern "C" [[noreturn]] void EnterUserMode(u64 user_rip, u64 user_rsp);

// PE variant: same contract as EnterUserMode, but also sets the
// user's GS base to `user_gs_base` before iretq. Used for Win32
// PE tasks so that `mov rax, gs:[0x30]` (TEB self-pointer) and
// other TEB reads resolve into a valid TEB page instead of
// faulting against linear address 0x30. `user_gs_base` of 0 is
// legal (makes this equivalent to the 2-arg form).
extern "C" [[noreturn]] void EnterUserModeWithGs(u64 user_rip, u64 user_rsp, u64 user_gs_base);

// Thread-entry variant: identical to EnterUserModeWithGs but loads
// `user_rcx` into RCX before iretq instead of zero-scrubbing it.
// Used by SYS_THREAD_CREATE: Win32 x64 calling convention passes
// the thread's "param" argument in RCX, so the entry point of a
// thread started via CreateThread sees it there on first
// instruction. Everything else (segment selector hygiene, GSBASE
// setup via MSR, RFLAGS.IF=1) is identical to the 3-arg form.
extern "C" [[noreturn]] void EnterUserModeThread(u64 user_rip, u64 user_rsp, u64 user_gs_base, u64 user_rcx);

// 32-bit compatibility-mode entry. Builds an iretq frame with the
// 32-bit user code (0x3B) + data (0x43) selectors from the GDT so
// the ring-3 transition lands in compat mode and instructions are
// decoded as 32-bit. Used by the PE32 (i386) spawn path once the
// loader has mapped the image's code/stack in the low 4 GiB of the
// process address space.
//
//   user_rip     = 32-bit entry point (high bits ignored by CPU on pop)
//   user_rsp     = 32-bit stack top (high bits ignored)
//   user_fs_base = TEB VA (32-bit). Set via wrmsr MSR_FS_BASE so
//                  fs:[0x18] / fs:[0x30] reads in compat mode hit
//                  the TEB page the PE loader mapped. Pass 0 to
//                  leave FSBASE at the descriptor's base field (0).
extern "C" [[noreturn]] void EnterUserMode32(u64 user_rip, u64 user_rsp, u64 user_fs_base);

// Full ring-3 register snapshot for Linux fork() and clone() child entry.
// Offsets are pinned by static_assert and consumed directly by
// `EnterUserModeForkFrame` in `usermode.S`.
struct ForkUserFrame
{
    u64 rax;     // 0x00 (0 for fork/clone child)
    u64 rbx;     // 0x08
    u64 rcx;     // 0x10
    u64 rdx;     // 0x18
    u64 rsi;     // 0x20
    u64 rdi;     // 0x28
    u64 rbp;     // 0x30
    u64 r8;      // 0x38
    u64 r9;      // 0x40
    u64 r10;     // 0x48
    u64 r11;     // 0x50
    u64 r12;     // 0x58
    u64 r13;     // 0x60
    u64 r14;     // 0x68
    u64 r15;     // 0x70
    u64 rip;     // 0x78
    u64 rsp;     // 0x80
    u64 rflags;  // 0x88 (sanitised to (rflags & 0x0CD5) | 0x0202 in asm)
    u64 fs_base; // 0x90 (MSR_FS_BASE = 0xC0000100 — Linux TLS)
    u64 gs_base; // 0x98 (MSR_GS_BASE = 0xC0000101)
};

static_assert(sizeof(ForkUserFrame) == 0xA0, "ForkUserFrame size mismatch with usermode.S");
static_assert(__builtin_offsetof(ForkUserFrame, rax) == 0x00, "ForkUserFrame::rax offset mismatch");
static_assert(__builtin_offsetof(ForkUserFrame, rbp) == 0x30, "ForkUserFrame::rbp offset mismatch");
static_assert(__builtin_offsetof(ForkUserFrame, r15) == 0x70, "ForkUserFrame::r15 offset mismatch");
static_assert(__builtin_offsetof(ForkUserFrame, rip) == 0x78, "ForkUserFrame::rip offset mismatch");
static_assert(__builtin_offsetof(ForkUserFrame, rsp) == 0x80, "ForkUserFrame::rsp offset mismatch");
static_assert(__builtin_offsetof(ForkUserFrame, rflags) == 0x88, "ForkUserFrame::rflags offset mismatch");
static_assert(__builtin_offsetof(ForkUserFrame, fs_base) == 0x90, "ForkUserFrame::fs_base offset mismatch");
static_assert(__builtin_offsetof(ForkUserFrame, gs_base) == 0x98, "ForkUserFrame::gs_base offset mismatch");

// Enter ring 3 restoring the full ForkUserFrame (all 15 GPRs, sanitized
// RFLAGS, MSR_FS_BASE, MSR_GS_BASE, RIP, RSP). Caller must keep `frame`
// valid on its kernel stack until iretq completes.
extern "C" [[noreturn]] void EnterUserModeForkFrame(const ForkUserFrame* frame);

} // namespace duetos::arch
