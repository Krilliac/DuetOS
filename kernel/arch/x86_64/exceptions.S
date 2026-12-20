/*
 * DuetOS — CPU exception stubs for vectors 0..31.
 *
 * Each stub normalizes the interrupt frame so the C++ dispatcher sees a
 * uniform TrapFrame regardless of whether the CPU pushed an error code.
 * Vectors that don't push their own error code push a zero in its place.
 *
 * TrapFrame layout (matches traps.h):
 *
 *   [low addr]  r15, r14, r13, r12, r11, r10, r9, r8,
 *               rbp, rdi, rsi, rdx, rcx, rbx, rax,
 *               vector, error_code,
 *               rip, cs, rflags, rsp, ss   [high addr]
 */

.intel_syntax noprefix

/* -------------------------------------------------------------------------
 * Stub macros.
 * ------------------------------------------------------------------------- */

.macro ISR_NOERR vec
    .align 16
    .global isr_\vec
isr_\vec:
    /* endbr64 for IBT — every IDT entry points at one of these
     * labels and the CPU treats IDT dispatch as an indirect branch.
     * Without an endbr landing pad, each interrupt would raise #CP
     * instead of running the handler. Emits as a 4-byte NOP on
     * pre-CET CPUs. */
    endbr64
    push    0                   /* fake error code      */
    push    \vec                /* vector number        */
    jmp     isr_common
.endm

.macro ISR_ERR vec
    .align 16
    .global isr_\vec
isr_\vec:
    endbr64
    /* CPU already pushed the error code. */
    push    \vec                /* vector number        */
    jmp     isr_common
.endm

/* -------------------------------------------------------------------------
 * The 32 architecturally-defined exception vectors. The set that pushes an
 * error code (8, 10, 11, 12, 13, 14, 17, 21, 29, 30) matches the Intel SDM.
 * ------------------------------------------------------------------------- */
/* .entry.text: mapped in the KPTI user root (see kpti.h). */
.section .entry.text, "ax", @progbits

ISR_NOERR 0                     /* #DE Divide-by-zero       */
ISR_NOERR 1                     /* #DB Debug                */
ISR_NOERR 2                     /* NMI                      */
ISR_NOERR 3                     /* #BP Breakpoint (int3)    */
ISR_NOERR 4                     /* #OF Overflow             */
ISR_NOERR 5                     /* #BR BOUND range exceeded */
ISR_NOERR 6                     /* #UD Invalid opcode       */
ISR_NOERR 7                     /* #NM Device not available */
ISR_ERR   8                     /* #DF Double fault         */
ISR_NOERR 9                     /* Coprocessor overrun (legacy) */
ISR_ERR   10                    /* #TS Invalid TSS          */
ISR_ERR   11                    /* #NP Segment not present  */
ISR_ERR   12                    /* #SS Stack-segment fault  */
ISR_ERR   13                    /* #GP General protection   */
ISR_ERR   14                    /* #PF Page fault           */
ISR_NOERR 15                    /* Reserved                 */
ISR_NOERR 16                    /* #MF x87 FP exception     */
ISR_ERR   17                    /* #AC Alignment check      */
ISR_NOERR 18                    /* #MC Machine check        */
ISR_NOERR 19                    /* #XM SIMD FP exception    */
ISR_NOERR 20                    /* #VE Virtualization       */
ISR_ERR   21                    /* #CP Control protection   */
ISR_NOERR 22                    /* Reserved                 */
ISR_NOERR 23                    /* Reserved                 */
ISR_NOERR 24                    /* Reserved                 */
ISR_NOERR 25                    /* Reserved                 */
ISR_NOERR 26                    /* Reserved                 */
ISR_NOERR 27                    /* Reserved                 */
ISR_NOERR 28                    /* #HV Hypervisor injection */
ISR_ERR   29                    /* #VC VMM communication    */
ISR_ERR   30                    /* #SX Security exception   */
ISR_NOERR 31                    /* Reserved                 */


/* -------------------------------------------------------------------------
 * Hardware IRQ vectors. The 8259 PIC and LAPIC are remapped so that IRQs
 * 0..15 land at vectors 32..47. None of these push an error code (only the
 * exception subset architecturally does), so they all use the NOERR macro.
 * The dispatcher distinguishes IRQ from exception by frame->vector >= 32.
 *
 * In a DuetOS system the legacy 8259 PIC is masked (see pic.cpp); these
 * vectors are driven by the LAPIC and, when enabled, the IOAPIC.
 * ------------------------------------------------------------------------- */
ISR_NOERR 32                    /* IRQ0  — LAPIC timer (periodic tick) */
ISR_NOERR 33                    /* IRQ1                                */
ISR_NOERR 34                    /* IRQ2                                */
ISR_NOERR 35                    /* IRQ3                                */
ISR_NOERR 36                    /* IRQ4                                */
ISR_NOERR 37                    /* IRQ5                                */
ISR_NOERR 38                    /* IRQ6                                */
ISR_NOERR 39                    /* IRQ7  — also the 8259 spurious slot */
ISR_NOERR 40                    /* IRQ8                                */
ISR_NOERR 41                    /* IRQ9                                */
ISR_NOERR 42                    /* IRQ10                               */
ISR_NOERR 43                    /* IRQ11                               */
ISR_NOERR 44                    /* IRQ12                               */
ISR_NOERR 45                    /* IRQ13                               */
ISR_NOERR 46                    /* IRQ14                               */
ISR_NOERR 47                    /* IRQ15 — also the 8259 spurious slot */

/* -------------------------------------------------------------------------
 * User-mode syscall gate (vector 0x80). Installed by core::SyscallInit via
 * IdtSetUserGate so the descriptor has DPL=3 — which is what makes the
 * int instruction legal from ring 3 in the first place. No error code is
 * pushed by the CPU for `int N`, so this uses the NOERR shape.
 *
 * The stub reaches isr_common just like any other ISR; the dispatcher
 * branches on frame->vector == 0x80 and routes into core::SyscallDispatch.
 * That handler may write frame->rax with a return value before returning,
 * and isr_common's pop-all + iretq delivers it to ring 3. A syscall that
 * never returns (SYS_exit) simply calls sched::SchedExit from the
 * dispatcher — the half-consumed trap frame is abandoned with its task.
 * ------------------------------------------------------------------------- */
ISR_NOERR 128                   /* int 0x80 — user-mode syscall gate */

/* -------------------------------------------------------------------------
 * Spurious-vector stubs. Cover every IDT slot from 48..127 and
 * 129..254 (skipping 128 = syscall and 255 = LAPIC spurious below).
 *
 * Without these, vectors above 47 are a zero IDT gate (Present=0)
 * which makes the CPU cascade into #NP — losing the original
 * vector number in favour of #NP's "selector that #NP'd" error
 * code. Filling the IDT means a stray INT n / IPI / spurious
 * device interrupt logs the actual vector and resumes, instead of
 * #NP-cascading into a panic.
 *
 * Uses .altmacro + .rept to emit the 206 stubs without 206 lines
 * of macro invocation. Each expansion is identical to ISR_NOERR
 * for the corresponding vector number.
 * ------------------------------------------------------------------------- */
.altmacro
.macro mkstub n
    .align 16
    .global isr_\n
isr_\n:
    endbr64
    push    0
    push    \n
    jmp     isr_common
.endm

.set i, 48
.rept 80                        /* 48..127 */
    mkstub %i
    .set i, i+1
.endr

.set i, 129
.rept 126                       /* 129..254 */
    mkstub %i
    .set i, i+1
.endr

/* -------------------------------------------------------------------------
 * LAPIC spurious-interrupt vector. Per Intel SDM, the SVR's vector field
 * has the low 4 bits hard-wired to 1, so the spurious vector is conven-
 * tionally 0xFF. Exported under both names — `isr_spurious` for the
 * historical lapic.cpp reference, `isr_255` for the IDT-fill loop's
 * `.quad isr_N` symmetry.
 * ------------------------------------------------------------------------- */
.align 16
.global isr_spurious
.global isr_255
isr_spurious:
isr_255:
    endbr64
    push    0                   /* fake error code      */
    push    0xFF                /* vector number        */
    jmp     isr_common


/* -------------------------------------------------------------------------
 * Common tail. On entry the stack already has:
 *   [top] vector, error_code, rip, cs, rflags, rsp, ss
 *
 * We push the 15 general-purpose registers in a fixed order, hand the
 * dispatcher a pointer to the frame, then iretq. Today the dispatcher
 * halts unconditionally, so the return path is fossil — but it's written
 * so that a future handler which actually recovers doesn't have to touch
 * this file.
 * ------------------------------------------------------------------------- */
.extern g_smap_enabled

.align 16
.global isr_common
isr_common:
    /* KPTI: switch CR3 (and, from ring 3, the stack) before any kernel
     * data access. g_kpti_active lives in .kpti_entry_data, mapped in the
     * user root. With KPTI off the cmp leaves CF = 0 (0 - 0). */
    cmp     byte ptr [rip + g_kpti_active], 0
    je      5f
    call    kpti_idt_entry
5:
    push    rax
    push    rbx
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    push    rbp
    push    r8
    push    r9
    push    r10
    push    r11
    push    r12
    push    r13
    push    r14
    push    r15
    /* r14 := 1 iff kpti_idt_entry switched a CPL0 entry off a live user
     * root (CF). Callee-saved across TrapDispatch; consulted only on a
     * ring-0 return with KPTI active (the compat remap below clobbers it
     * for CS 0x3B, which is always ring 3). push/setc/movzx keep CF. */
    setc    r14b
    movzx   r14d, r14b

    /* SysV AMD64 ABI requires DF = 0 before entering any C++ call (or
     * SafeReadKernelBytes's rep movsb), and SMAP requires AC = 0 on kernel
     * trap/interrupt entry so user-mode AC=1 cannot disable SMAP. */
    cld
    cmp     byte ptr [rip + g_smap_enabled], 0
    je      10f
    clac
10:

    /* --- DIAG (boot-tail wild-frame chase, 2026-06-04): record this trap's
     * entry shape into the fixed BSS ring (traps.cpp g_trap_ring) so a later
     * wild-frame panic can show the trap sequence that produced it. rax..rdx
     * are saved on the stack above and restored by the IRQ-return pop-all, so
     * they are free scratch here; the 32-bit remap below and the C dispatcher
     * read only stack slots, never live rax..rdx. Full iretq-frame context is
     * captured so a wild-frame dump is self-discriminating (sane cs/rflags =>
     * our context-restore corrupted rsp; garbage cs => hypervisor delivered a
     * malformed frame). Offsets from rsp after the 15 pushes:
     *   [rsp+120]=vector  [rsp+128]=error  [rsp+136]=rip  [rsp+144]=cs
     *   [rsp+152]=rflags  [rsp+160]=pre-trap rsp  [rsp+168]=ss
     * Slot is 64 bytes (TrapEntryRingSlot, 8 u64) so the index math is shl-6.
     * Single-CPU diagnostic (the bug is single-CPU hardware-virt); the
     * non-atomic idx bump is acceptable. */
    movabs  rcx, offset g_trap_ring_idx
    mov     rax, [rcx]              /* idx */
    mov     rbx, rax
    and     rbx, 0xF               /* idx & 15 */
    shl     rbx, 6                 /* * 64 bytes/slot */
    movabs  rdx, offset g_trap_ring
    add     rdx, rbx               /* &g_trap_ring[idx & 15] */
    mov     rbx, [rsp + 120]       /* vector */
    mov     [rdx + 0], rbx
    mov     rbx, [rsp + 128]       /* error code */
    mov     [rdx + 8], rbx
    mov     rbx, [rsp + 136]       /* saved rip */
    mov     [rdx + 16], rbx
    mov     rbx, [rsp + 144]       /* saved cs */
    mov     [rdx + 24], rbx
    mov     rbx, [rsp + 152]       /* saved rflags */
    mov     [rdx + 32], rbx
    mov     rbx, [rsp + 160]       /* pre-trap rsp (CPU iretq frame) */
    mov     [rdx + 40], rbx
    mov     rbx, [rsp + 168]       /* saved ss */
    mov     [rdx + 48], rbx
    mov     [rdx + 56], rsp        /* frame ptr handed to TrapDispatch */
    inc     rax
    mov     [rcx], rax             /* idx++ */
    /* --- end DIAG --- */

    /* swapgs gate — restore the kernel's pcpu pointer into GSBASE. On
     * ring-3 entry ([rsp+144] & 3 != 0) always swapgs. On ring-0 entry
     * ([rsp+144] & 3 == 0), also verify GSBASE is already higher-half:
     * a fault (#GP/#SS/#NP) or NMI firing between a return stub's swapgs
     * and iretq arrives at CPL 0 with user GSBASE still live. If GSBASE
     * lacks bit 63 while IA32_KERNEL_GS_BASE holds bit 63 (PerCpu*),
     * swapgs back and record 1 in callee-saved r15d across TrapDispatch. */
    xor     r15d, r15d
    test    qword ptr [rsp + 144], 3
    jz      11f
    swapgs
    jmp     12f
11:
    mov     ecx, 0xC0000101         /* IA32_GS_BASE */
    rdmsr
    test    edx, edx
    js      12f
    mov     ecx, 0xC0000102         /* IA32_KERNEL_GS_BASE */
    rdmsr
    test    edx, edx
    jns     12f
    swapgs
    mov     r15d, 1
12:
    /* Spectre-v1 swapgs (CVE-2019-1125): every leg of the conditional
     * swapgs above merges here, so one fence stops a mispredicted leg from
     * running the GS-relative loads below with the wrong GS base. Kept as a
     * single merge-point fence rather than one per leg (Linux's
     * FENCE_SWAPGS_USER_ENTRY / _KERNEL_ENTRY): every leg, including the
     * no-swapgs ones, can mispredict into a GS-relative load, so each would
     * need its own fence anyway, and no GS-relative access precedes 12:. */
    lfence

    /* 32-bit syscall ABI remap. Trap frame layout after the 15 pushes:
     *   [rsp+0]    r15
     *   [rsp+8]    r14
     *   [rsp+16]   r13
     *   [rsp+24]   r12
     *   [rsp+32]   r11
     *   [rsp+40]   r10
     *   [rsp+48]   r9
     *   [rsp+56]   r8
     *   [rsp+64]   rbp
     *   [rsp+72]   rdi   (target arg1)
     *   [rsp+80]   rsi   (target arg2)
     *   [rsp+88]   rdx   (target arg3 / source arg3 — same slot)
     *   [rsp+96]   rcx   (source arg2)
     *   [rsp+104]  rbx   (source arg1)
     *   [rsp+112]  rax   (syscall number, kept)
     *   [rsp+120]  vector
     *   [rsp+128]  error
     *   [rsp+136]  rip
     *   [rsp+144]  cs
     *   ...
     *
     * 32-bit ABI (Linux i386, the convention we use): eax=nr,
     * ebx=a1, ecx=a2, edx=a3, esi=a4, edi=a5, ebp=a6.
     * 64-bit ABI (what the C++ dispatcher expects): rax=nr,
     * rdi=a1, rsi=a2, rdx=a3, r10=a4, r8=a5, r9=a6.
     *
     * If CS == 0x3B (kUserCode32Selector) the caller is a 32-bit
     * compat-mode PE and the arg slots need to be moved into the
     * 64-bit slots before TrapDispatch reads them. Source-stable
     * order: snapshot every source via a kernel scratch register
     * BEFORE writing any target slot. */
    /* Remap Linux int 0x80 compat syscalls (CS == 0x3B AND vector == 0x80) */
    cmp     word ptr [rsp + 144], 0x3B
    jne     90f
    cmp     qword ptr [rsp + 120], 0x80
    jne     90f
    /* Zero-extend every 32-bit compat GPR slot so dirty upper 32 bits never
     * cross into TrapDispatch or look like >4 GiB pointers/syscall numbers. */
    mov     r11d, dword ptr [rsp + 104] /* source: ebx (arg1) */
    mov     r12d, dword ptr [rsp + 96]  /* source: ecx (arg2) */
    mov     r13d, dword ptr [rsp + 80]  /* source: esi (arg4) */
    mov     r14d, dword ptr [rsp + 72]  /* source: edi (arg5) */
    mov     r15d, dword ptr [rsp + 64]  /* source: ebp (arg6) */
    mov     [rsp + 104], r11            /* scrub rbx upper bits */
    mov     [rsp + 96],  r12            /* scrub rcx upper bits */
    mov     [rsp + 64],  r15            /* scrub rbp upper bits */
    mov     [rsp + 72],  r11            /* target rdi := arg1 */
    mov     [rsp + 80],  r12            /* target rsi := arg2 */
    mov     [rsp + 40],  r13            /* target r10 := arg4 */
    mov     [rsp + 56],  r14            /* target r8  := arg5 */
    mov     [rsp + 48],  r15            /* target r9  := arg6 */
    mov     r11d, dword ptr [rsp + 88]  /* source: edx (arg3) */
    mov     [rsp + 88],  r11            /* scrub rdx upper bits */
    mov     r11d, dword ptr [rsp + 112] /* source: eax (syscall_no) */
    mov     [rsp + 112], r11            /* scrub rax upper bits */
90:

    /* SysV AMD64: first argument in rdi. Point it at the trap frame. */
    mov     rdi, rsp

    /* Preserve 16-byte stack alignment across the call. rsp currently has
     * 15 GPRs + vector + error = 17 * 8 = 136 bytes pushed on top of the
     * CPU's 40-byte iretq frame — total 176, which is already 16-aligned.
     * No extra sub/add rsp needed. */
    call    TrapDispatch

    /* 32-bit syscall ABI un-remap. The remap above clobbered the
     * trap frame's rdi (slot 72) and rsi (slot 80) slots with the
     * remapped arg1 / arg2 values. iretq pops those slots back to
     * the user's rdi/rsi — but in compat mode the user expects
     * their pre-syscall edi/esi values to be preserved (32-bit
     * syscalls don't return in those regs). The remap also wrote
     * source rsi/rdi into target r10 (slot 40) and target r8
     * (slot 56); the C++ syscall handlers never write back to arg
     * slots, so those still hold the user's original rsi/rdi
     * values. Copy them back to the rsi/rdi slots before the
     * pop-all. Kernel32_32!WriteFile's `*lpWritten = bytes_written`
     * needs esi intact to find the caller's DWORD; without this
     * restore, esi was clobbered with the rcx_user value during
     * the remap and the store at 0x10021111 page-faulted. */
    cmp     word ptr [rsp + 144], 0x3B
    jne     91f
    cmp     qword ptr [rsp + 120], 0x80
    jne     91f
    mov     r11, [rsp + 40]     /* target r10 still = user's orig rsi */
    mov     r12, [rsp + 56]     /* target r8  still = user's orig rdi */
    mov     [rsp + 80], r11     /* restore rsi slot */
    mov     [rsp + 72], r12     /* restore rdi slot */
91:

    /* Ring-3 return gate. A 64-bit iretq to a non-canonical RIP raises
     * #GP at CPL0 after the swapgs below: a kernel crash any user could
     * trigger (an `int 0x80`, `int3` or single-step trap ending at 2^47
     * saves RIP = 0x800000000000). The user VA ceiling
     * (mm/uaccess_bounds.h) keeps the saved RIP canonical; re-check it
     * anyway (bits 63..47 must be clear) so no frame writer in
     * TrapDispatch can reopen the hole. Ring-3 returns only; a compat
     * (CS 0x3B) RIP is below 4 GiB and always passes. rax is free scratch
     * (pop-all reloads it); r15d (swapgs-recovery flag) is callee-saved
     * across the slow-path call; the stack is aligned exactly as for the
     * TrapDispatch call. The slow path delivers SIGSEGV or cancels the
     * task and returns only with a canonical RIP. */
.Lisr_user_return_gate:
    /* Global alias for va_ceiling_probe.S, the opt-in boot probe that
     * enters here with a synthetic ring-3 TrapFrame (CS=0x2B, rip=2^47).
     * Placing the alias before the CS.RPL test exercises both the ring-3
     * branch selection and the 94: canonical-RIP check. Direct near jump
     * only (not an indirect branch target). */
.global isr_user_return_gate
isr_user_return_gate:
    test    qword ptr [rsp + 144], 3
    jz      95f
94:
    mov     rax, [rsp + 136]    /* frame->rip */
    shr     rax, 47
    jz      95f
    mov     rdi, rsp
    call    UserReturnNonCanonicalRip
    jmp     94b
95:

    /* Mirror of the entry swapgs gate. Do this before pop-all while
     * callee-saved r15d still records whether Ring-0 entry performed a
     * defensive swapgs recovery. Keep IF=0 across swapgs..iretq (iretq
     * restores saved RFLAGS.IF). Check CS.RPL == 3 first because compat
     * int 0x80 remap overwrites r15d (and CS == 0x3B always has RPL == 3). */
    cli
    test    qword ptr [rsp + 144], 3
    jz      20f
    /* Ring-3 return under KPTI: kpti_return_to_user needs the kernel GS
     * live and performs the swapgs itself, after the CR3 switch. */
    cmp     byte ptr [rip + g_kpti_active], 0
    jne     22f
    jmp     21f
20:
    test    r15d, r15d
    jz      22f
21:
    swapgs
22:

    /* KPTI paranoid restore: this CPL0 entry found a user root live (r14
     * from kpti_idt_entry), so put it back before returning into the
     * entry/exit window. Without NOFLUSH: a stale user-PCID entry must not
     * survive this rare path. The stack here is an IST or trampoline stack
     * and this code is .entry.text, both mapped in the user root. rax is
     * reloaded by the pop-all below. */
    test    qword ptr [rsp + 144], 3
    jnz     23f
    test    r14d, r14d
    jz      23f
    cmp     byte ptr [rip + g_kpti_active], 0
    je      23f
    mov     rax, cr3
    or      rax, 0x1000
    cmp     byte ptr [rip + g_kpti_pcid], 0
    je      24f
    or      rax, 0x800
24:
    mov     cr3, rax
23:

    /* Unreachable today (TrapDispatch halts). Kept so the return path is
     * present when some future vector actually returns. */
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rbp
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    pop     rbx
    pop     rax
    add     rsp, 16             /* discard vector + error_code */

    /* Iretq-frame RIP validator (kernel-mode return only). For a
     * ring-0 → ring-0 return, the popped RIP must be inside kernel
     * `.text` or the CPU will execute random .bss / .data bytes —
     * what we caught as `#PF NX_VIOLATION at rip=0xffffffff8132axxx`
     * in the lockdep g_per_cpu region during boot-tail SMP=8 sweeps.
     * The per-call validators (sched/trampoline, sync/rcu DrainQueue,
     * arch/traps IrqHandler, __llvm_retpoline_r11) all stay silent
     * because the wild value never went through them — the trap-
     * frame's saved RIP was scribbled while the C handler was
     * running and the unconditional iretq below loaded it. Catching
     * here names the offender (current trap-frame snapshot, rip)
     * and halts before the silent control transfer.
     *
     * Ring-3 returns are skipped: a user-mode RIP is anywhere in
     * the process VA range. The kernel doesn't bound those.
     *
     * rax + rcx are clobbered by the cmp, but iretq pops a fresh
     * register file from [rsp..rsp+24] (or +40 cross-ring); the
     * GPRs we touch here aren't part of that frame.
     */
    test    qword ptr [rsp + 8], 3
    jnz     .Lisr_user_iret     /* user-mode return - skip the gate */
    push    rax
    push    rcx
    movabs  rax, offset _text_start
    movabs  rcx, offset _text_end
    cmp     qword ptr [rsp + 16], rax  /* [rsp+0]/+8 are our pushes; iretq RIP at +16 now */
    jb      .Liretq_wild
    cmp     qword ptr [rsp + 16], rcx
    jae     .Liretq_wild
    pop     rcx
    pop     rax
3:
    iretq

.Lisr_user_iret:
    /* KPTI: the user root and swapgs are applied by kpti_return_to_user
     * (GS is still the kernel's here, see the swapgs gate above). */
    cmp     byte ptr [rip + g_kpti_active], 0
    jne     kpti_return_to_user
    iretq

.Liretq_wild:
    /* Pass the wild RIP (the iretq target) to a C helper for the
     * panic banner. The helper does NOT return. Restore the pushed
     * rax/rcx so the helper sees a clean stack — but rdi/rsi (the
     * SysV arg regs) need the wild RIP; load before restoring. */
    mov     rdi, qword ptr [rsp + 16]
    pop     rcx
    pop     rax
    call    IretqFrameWildCallback
    cli
    hlt


/* -------------------------------------------------------------------------
 * Address table consumed by idt.cpp. One u64 per IDT vector — full
 * 256 slots so IdtInit can install every entry in a single loop.
 * Slot 128 (syscall) gets re-installed with DPL=3 by SyscallInit;
 * slot 255 (LAPIC spurious) gets re-installed by LapicInit. Both
 * overrides are full SetGate writes, so the initial DPL=0 install
 * is overwritten cleanly.
 *
 * Built via .altmacro + .rept for symmetry with the stub block
 * above. Kept in .rodata because nothing writes to it after link.
 * ------------------------------------------------------------------------- */
.section .rodata
.align 8
.altmacro
.macro stubref n
    .quad isr_\n
.endm

.global isr_stub_table
isr_stub_table:
.set i, 0
.rept 256
    stubref %i
    .set i, i+1
.endr

/* Stack is NX — silence lld's PT_GNU_STACK warning. */
.section .note.GNU-stack, "", @progbits
