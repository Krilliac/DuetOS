/*
 * DuetOS — ring-0 → ring-3 transition.
 *
 *   [[noreturn]] void EnterUserMode(u64 user_rip, u64 user_rsp);
 *
 * SysV AMD64 calling convention: rdi = user_rip, rsi = user_rsp.
 *
 * Contract (see usermode.h):
 *   - Caller already mapped `user_rip`'s code page with kPageUser + exec,
 *     and `user_rsp`'s stack page with kPageUser + write + NX.
 *   - Caller already called arch::TssSetRsp0(kernel_stack_top) so the next
 *     user→kernel transition lands on a valid kernel stack.
 *
 * The iretq frame pushed here is the canonical Intel SDM Vol. 3A §6.14.1
 * layout (SS / RSP / RFLAGS / CS / RIP, bottom to top in memory, highest
 * slot popped first). The RFLAGS value (0x202) sets IF=1 + the always-
 * set reserved bit 1, so the user task is immediately interruptible —
 * without that, the next timer tick could only land after the user code
 * itself sti'd, and ring-3 code has no privilege to sti.
 *
 * Segment-register hygiene: DS/ES/FS/GS are loaded with kUserDataSelector
 * BEFORE the iretq. iretq itself loads SS/CS from the frame; the other
 * four need to match the new privilege level or we'd enter ring 3 with
 * stale kernel-DS (which still works for data access but leaks kernel
 * selector state into ring 3 — considered a #GP accelerant on some
 * CPUs and generally bad posture).
 */

.intel_syntax noprefix

/* .entry.text: mapped in the KPTI user root (see kpti.h). */
.section .entry.text, "ax", @progbits
.align 16
.extern SchedUserBootstrapComplete
.global EnterUserMode
.type EnterUserMode, @function
EnterUserMode:
    /* Direct-call target from Ring3UserEntry, but emit endbr for
     * hygiene — cheap NOP on pre-CET CPUs. */
    endbr64
    /* Tail into the 3-arg form with user_gs_base=0; zero GSBASE is
     * what non-Win32 ring-3 tasks already ran with before the PE
     * TEB slice landed. */
    xor     edx, edx
    jmp     EnterUserModeWithGs
.size EnterUserMode, . - EnterUserMode

.global EnterUserModeWithGs
.type EnterUserModeWithGs, @function
EnterUserModeWithGs:
    /*   rdi = user_rip
     *   rsi = user_rsp
     *   rdx = user_gs_base (0 for non-PE tasks)
     */
    endbr64
    /* Consume the Task's initial cancellation deferral only after its C++
     * bootstrap entry copied/freed any heap descriptor. Preserve all three
     * user-entry arguments across the SysV call; 3 pushes transform the
     * entry rsp%16==8 into the required call-site rsp%16==0. A pending kill
     * exits inside the hook and never reaches the segment transition. */
    push    rdi
    push    rsi
    push    rdx
    call    SchedUserBootstrapComplete
    pop     rdx
    pop     rsi
    pop     rdi
    /* User GS-base ceiling (arch/x86_64/user_gs_base.h): a kernel-half
     * value comes back as 0, with a WARN + kUserGsBaseRefused probe. Kernel
     * GS is still live here. Two pushes + 8 keep rsp%16==0 at the call. */
    push    rdi
    push    rsi
    sub     rsp, 8
    mov     rdi, rdx
    call    SchedSanitizeEntryGsBase
    mov     rdx, rax
    add     rsp, 8
    pop     rsi
    pop     rdi
    /* Disable interrupts from the moment we start setting up segments.
     * A timer tick between "mov ds, ax" and "iretq" would deliver onto
     * the current kernel stack with the data segments half-swapped;
     * iretq on the way back then restores them cleanly. The iretq
     * frame's RFLAGS has IF=1, so interrupts re-enable atomically on
     * the ring-3 transition. */
    cli

    /* swapgs NOW, before we touch the GS selector. Rationale: in long
     * mode, `mov gs, <non-null sel>` reloads the hidden GSBASE from
     * the selected descriptor's base field. The user-data descriptor's
     * base is 0, so the mov below would ZERO GSBASE — and on the next
     * kernel entry (timer / syscall), any gs-relative read of per-CPU
     * state would fault against address 0. Instead, stash the kernel's
     * GSBASE into the KERNEL_GS_BASE MSR now; the isr_common entry
     * path's matching swapgs restores it on every trap from user. The
     * `mov gs, ax` that follows is free to zero GSBASE — that's the
     * value user mode sees, and KERNEL_GS_BASE preserves the kernel's
     * pcpu pointer across the round trip. */
    swapgs

    /* Load user data selector into DS/ES/FS/GS. The selector includes
     * RPL=3 (0x33); the CPU checks DPL == RPL for data segments loaded
     * outside of an iretq, which is why we don't just push zero here. */
    mov     ax, 0x33                /* kUserDataSelector */
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    /* SS is loaded by iretq from the frame — do NOT mov it here. */

    /* Load the requested user GSBASE. `mov gs, ax` above zeroed
     * GSBASE via the Intel-variant descriptor load; MSR_GS_BASE
     * (0xC0000101) is the only way to set it to a non-descriptor
     * value in long mode without requiring CR4.FSGSBASE. Skip the
     * wrmsr if caller passed 0 — the `mov gs, ax` already set it
     * to zero and wrmsr would just repeat that. Clobbers rax, rcx,
     * rdx (all caller-saved; rdi, rsi preserved so we can push
     * them below).
     *
     * User GS-base ceiling: the CPL0 swapgs-recovery gate in isr_common
     * (exceptions.S) classifies a GS base with bit 63 set as the kernel's,
     * so a user GS base must never reach the kernel half. The value was
     * already sanitized (and any refusal logged) by SchedSanitizeEntryGsBase
     * above; this inline clamp is the backstop that holds even if that
     * call is ever bypassed (GS base stays 0 from the `mov gs, ax` load).
     * CR4.FSGSBASE is never enabled, so ring 3 cannot write it. */
    mov     rax, rdx
    shr     rax, 47
    jnz     1f
    test    rdx, rdx
    jz      1f
    mov     rax, rdx                /* low 32 */
    shr     rdx, 32                 /* high 32 */
    mov     ecx, 0xC0000101         /* MSR_GS_BASE */
    wrmsr
1:

    /* Build the iretq frame. In memory, lowest to highest:
     *   [rsp+0]  : RIP    <- user entry point
     *   [rsp+8]  : CS     <- kUserCodeSelector (0x2B)
     *   [rsp+16] : RFLAGS <- 0x202 (IF=1 + reserved bit 1)
     *   [rsp+24] : RSP    <- user stack pointer
     *   [rsp+32] : SS     <- kUserDataSelector (0x33)
     *
     * push order is reverse (SS first = highest, RIP last = lowest). */
    push    0x33                    /* SS = kUserDataSelector */
    push    rsi                     /* user RSP */
    push    0x202                   /* RFLAGS: IF=1, reserved=1 */
    push    0x2B                    /* CS = kUserCodeSelector */
    push    rdi                     /* user RIP */

    /* Zero every GPR we can — hygiene. A freshly-started Windows
     * PE entry point expects `void(void)` calling convention:
     * the CRT doesn't meaningfully read any arg register, but real
     * Win32 CRT code (and Linux _start) both contain code paths
     * that dereference a GPR assuming it's 0 or a valid handle.
     * Leaking kernel register state into ring 3 is both a spec
     * violation and a predictable faults vector. Scrub rax, rbx,
     * rcx, rdx, rbp, rsi, rdi, r8..r15 before iretq. rsp is set
     * by the iretq frame itself. */
    xor     eax, eax
    xor     ebx, ebx
    xor     ecx, ecx
    xor     edx, edx
    xor     ebp, ebp
    xor     esi, esi
    xor     edi, edi
    xor     r8d,  r8d
    xor     r9d,  r9d
    xor     r10d, r10d
    xor     r11d, r11d
    xor     r12d, r12d
    xor     r13d, r13d
    xor     r14d, r14d
    xor     r15d, r15d

    /* KPTI: kpti_return_to_user wants the kernel GS live (it swaps back
     * after loading the user root); flags are free, iretq reloads them. */
    cmp     byte ptr [rip + g_kpti_active], 0
    je      7f
    swapgs
    jmp     kpti_return_to_user
7:
    iretq

    /* Unreachable — iretq either enters user mode or #GPs. The ud2
     * is a belt-and-braces halt so an impossible fallthrough doesn't
     * silently execute whatever follows in the .text section. */
    ud2
.size EnterUserModeWithGs, . - EnterUserModeWithGs


/* EnterUserModeThread: 4-arg sibling of EnterUserModeWithGs. Used
 * by SYS_THREAD_CREATE to start a ring-3 Task with RCX = thread
 * param (Win32 x64 calling convention's first arg). All other
 * segment + GSBASE + RFLAGS setup is identical. The only
 * difference vs the 3-arg form is the final register-scrub step:
 * we load RCX from the 4th arg instead of zeroing it.
 *
 *   rdi = user_rip
 *   rsi = user_rsp
 *   rdx = user_gs_base
 *   rcx = user_rcx (stashed into r15 immediately; restored to
 *         rcx just before iretq)
 */
.global EnterUserModeThread
.type EnterUserModeThread, @function
EnterUserModeThread:
    endbr64
    /* Four live arguments require one extra alignment slot before the call:
     * entry rsp%16==8, four pushes retain 8, then sub 8 reaches 0. */
    push    rdi
    push    rsi
    push    rdx
    push    rcx
    sub     rsp, 8
    call    SchedUserBootstrapComplete
    add     rsp, 8
    pop     rcx
    pop     rdx
    pop     rsi
    pop     rdi
    /* User GS-base ceiling, as in EnterUserModeWithGs. Three pushes keep
     * rsp%16==0 at the call. */
    push    rdi
    push    rsi
    push    rcx
    mov     rdi, rdx
    call    SchedSanitizeEntryGsBase
    mov     rdx, rax
    pop     rcx
    pop     rsi
    pop     rdi
    mov     r15, rcx                /* stash user_rcx; r15 is scrubbed below anyway */

    cli
    swapgs

    mov     ax, 0x33
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax

    mov     rax, rdx                /* user GS-base ceiling, see above */
    shr     rax, 47
    jnz     2f
    test    rdx, rdx
    jz      2f
    mov     rax, rdx
    shr     rdx, 32
    mov     ecx, 0xC0000101         /* MSR_GS_BASE */
    wrmsr
2:

    push    0x33
    push    rsi
    push    0x202
    push    0x2B
    push    rdi

    /* Zero every GPR except rcx — load rcx from the stashed r15.
     * This is the one difference from EnterUserModeWithGs. */
    xor     eax, eax
    xor     ebx, ebx
    mov     rcx, r15
    xor     edx, edx
    xor     ebp, ebp
    xor     esi, esi
    xor     edi, edi
    xor     r8d,  r8d
    xor     r9d,  r9d
    xor     r10d, r10d
    xor     r11d, r11d
    xor     r12d, r12d
    xor     r13d, r13d
    xor     r14d, r14d
    xor     r15d, r15d

    /* KPTI: kpti_return_to_user wants the kernel GS live (it swaps back
     * after loading the user root); flags are free, iretq reloads them. */
    cmp     byte ptr [rip + g_kpti_active], 0
    je      7f
    swapgs
    jmp     kpti_return_to_user
7:
    iretq

    ud2
.size EnterUserModeThread, . - EnterUserModeThread

/* EnterUserMode32: enter ring 3 in 32-bit compatibility mode for
 * PE32 (i386) workloads. Builds an iretq frame with the 32-bit
 * user code (0x3B) + data (0x43) selectors from gdt.h. The slots
 * pushed are still 8 bytes each — that's the iretq layout
 * regardless of the destination bitness; the CPU sign/zero-extends
 * as needed when it pops them into 32-bit registers.
 *
 *   rdi = user_eip   (32-bit entry point; high bits ignored)
 *   rsi = user_esp   (32-bit stack pointer; high bits ignored)
 *   rdx = user_fs_base (TEB VA, 32-bit; high bits ignored. Set
 *                        via wrmsr MSR_FS_BASE so fs:[0x18] /
 *                        fs:[0x30] reads in compat-mode hit the
 *                        TEB page the PE loader mapped at this
 *                        VA. Zero leaves FSBASE at whatever the
 *                        `mov fs, ax` descriptor load set, which
 *                        is the descriptor's base field = 0.)
 *
 * Contract is otherwise identical to EnterUserMode:
 *   - caller mapped the code/stack pages with kPageUser
 *   - caller mapped the TEB page (if user_fs_base != 0) with
 *     kPageUser + kPageWritable
 *   - caller called TssSetRsp0 with the kernel-side stack top
 */
.global EnterUserMode32
.type EnterUserMode32, @function
EnterUserMode32:
    endbr64

    /* Same bootstrap/cancellation transaction as the 64-bit three-argument
     * path. The hook runs before cli, swapgs, segment loads, or FSBASE writes. */
    push    rdi
    push    rsi
    push    rdx
    call    SchedUserBootstrapComplete
    pop     rdx
    pop     rsi
    pop     rdi

    cli

    /* swapgs BEFORE we reload gs so the kernel's per-CPU pointer
     * lands in KERNEL_GS_BASE. The `mov gs, ax` below loads the
     * hidden GSBASE from the user data descriptor (base=0); without
     * the stash, the next int 0x80 from ring 3 would swapgs to a
     * stale or zero KERNEL_GS_BASE and any per-CPU read (cpu::Curre
     * ntCpu(), TssSetRsp0's per-CPU TSS lookup, the syscall arg
     * remap's scratch state) would deref 0 — recursive #PF.
     *
     * Mirror of the 64-bit EnterUserModeWithGs's swapgs gate. The
     * isr_common entry path's matching swapgs on user→kernel
     * transition restores the kernel pcpu pointer on every trap. */
    swapgs

    /* Load user data selector. Use the 32-bit user data segment
     * (0x43) for DS/ES/FS/GS so the segment-descriptor base + limit
     * cached by the load matches the 32-bit segment shape. SS is
     * set by iretq from the frame.
     *
     * Compat-mode code uses FS-relative TEB reads, not GS-relative
     * (which is the 64-bit Windows convention). The 32-bit DLL
     * preload slice (Layer 4) will wrmsr FSBASE for those reads; for
     * now the kernel-side GSBASE swap above is all the pe32_smoke
     * fixture needs to round-trip through int 0x80 cleanly. */
    mov     ax, 0x43                /* kUserData32Selector */
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax

    /* Set FSBASE via wrmsr if the caller asked for a non-zero TEB
     * VA. The `mov fs, ax` above reloaded the hidden FSBASE from
     * the user data descriptor (base=0); MSR_FS_BASE (0xC0000100)
     * is the only way to override that to a non-zero value in
     * long mode. Compat-mode code does `mov eax, fs:[0x18]` and
     * the CPU computes the linear address as (FSBASE + 0x18) — so
     * with FSBASE = TEB VA, the read lands at the TEB's
     * NT_TIB.Self slot. Clobbers rax/rcx/rdx; rdi/rsi preserved
     * for the iretq frame below. Skip the wrmsr if rdx == 0 (no
     * TEB) so legacy callers don't pay the MSR write. */
    test    rdx, rdx
    jz      1f
    mov     rax, rdx                /* low 32 */
    shr     rdx, 32                 /* high 32 (will be 0 for a 32-bit VA) */
    mov     ecx, 0xC0000100         /* MSR_FS_BASE */
    wrmsr
1:

    /* Build the iretq frame:
     *   [rsp+0]  : EIP    <- user entry point (low 32)
     *   [rsp+8]  : CS     <- kUserCode32Selector (0x3B)
     *   [rsp+16] : RFLAGS <- 0x202 (IF=1 + reserved)
     *   [rsp+24] : ESP    <- user stack (low 32)
     *   [rsp+32] : SS     <- kUserData32Selector (0x43)
     *
     * The push order is reverse — SS first (highest addr), RIP
     * last (lowest). */
    push    0x43                    /* SS = kUserData32Selector */
    push    rsi                     /* user ESP (low 32 used) */
    push    0x202                   /* RFLAGS */
    push    0x3B                    /* CS = kUserCode32Selector */
    push    rdi                     /* user EIP (low 32 used) */

    /* Zero all GPRs for clean ring-3 entry. */
    xor     eax, eax
    xor     ebx, ebx
    xor     ecx, ecx
    xor     edx, edx
    xor     ebp, ebp
    xor     esi, esi
    xor     edi, edi
    xor     r8d,  r8d
    xor     r9d,  r9d
    xor     r10d, r10d
    xor     r11d, r11d
    xor     r12d, r12d
    xor     r13d, r13d
    xor     r14d, r14d
    xor     r15d, r15d

    /* KPTI: kpti_return_to_user wants the kernel GS live (it swaps back
     * after loading the user root); flags are free, iretq reloads them. */
    cmp     byte ptr [rip + g_kpti_active], 0
    je      7f
    swapgs
    jmp     kpti_return_to_user
7:
    iretq

    ud2
.size EnterUserMode32, . - EnterUserMode32

/* EnterUserModeForkFrame: enter ring 3 restoring a full ForkUserFrame
 * (all 15 GPRs, sanitized RFLAGS, MSR_FS_BASE, MSR_GS_BASE, RIP, RSP).
 * Used by Linux fork() and clone() so child processes/threads preserve
 * callee-saved GPRs (rbx, rbp, r12-r15) and TLS (MSR_FS_BASE) across
 * the syscall return while observing rax = 0.
 *
 *   rdi = const ForkUserFrame* frame (on caller's kernel stack)
 *
 * Offsets match `struct ForkUserFrame` static_asserts in usermode.h:
 *   0x00..0x70: rax, rbx, rcx, rdx, rsi, rdi, rbp, r8..r15
 *   0x78: rip, 0x80: rsp, 0x88: rflags, 0x90: fs_base, 0x98: gs_base
 */
.global EnterUserModeForkFrame
.type EnterUserModeForkFrame, @function
EnterUserModeForkFrame:
    endbr64
    /* Entry rsp%16==8; one push brings rsp%16==0 for the SysV call. */
    push    rdi
    call    SchedUserBootstrapComplete
    pop     rdi
    /* User GS-base ceiling, as in EnterUserModeWithGs: sanitize the frame's
     * gs_base in place. One push keeps rsp%16==0 at the call. */
    push    rdi
    mov     rdi, [rdi + 0x98]
    call    SchedSanitizeEntryGsBase
    pop     rdi
    mov     [rdi + 0x98], rax

    cli
    swapgs

    mov     ax, 0x33                /* kUserDataSelector */
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax

    /* Restore user FS_BASE (Linux TLS) when non-zero. */
    mov     rdx, [rdi + 0x90]
    test    rdx, rdx
    jz      1f
    mov     rax, rdx
    shr     rdx, 32
    mov     ecx, 0xC0000100         /* MSR_FS_BASE */
    wrmsr
1:
    /* Restore user GS_BASE when non-zero. */
    mov     rdx, [rdi + 0x98]
    mov     rax, rdx                /* user GS-base ceiling, see EnterUserModeWithGs */
    shr     rax, 47
    jnz     2f
    test    rdx, rdx
    jz      2f
    mov     rax, rdx
    shr     rdx, 32
    mov     ecx, 0xC0000101         /* MSR_GS_BASE */
    wrmsr
2:
    /* Build iretq frame with sanitized user RFLAGS (arithmetic + DF only,
     * IF=1 + reserved bit 1 forced on; IOPL/TF/NT/AC/RF/VM stripped). */
    push    0x33                    /* SS = kUserDataSelector */
    push    qword ptr [rdi + 0x80]  /* user RSP */
    mov     rax, [rdi + 0x88]       /* RFLAGS */
    and     rax, 0x0CD5
    or      rax, 0x0202
    push    rax
    push    0x2B                    /* CS = kUserCodeSelector */
    push    qword ptr [rdi + 0x78]  /* user RIP */

    /* Restore all 15 GPRs from the frame; load rdi last. */
    mov     rax, [rdi + 0x00]
    mov     rbx, [rdi + 0x08]
    mov     rcx, [rdi + 0x10]
    mov     rdx, [rdi + 0x18]
    mov     rsi, [rdi + 0x20]
    mov     rbp, [rdi + 0x30]
    mov     r8,  [rdi + 0x38]
    mov     r9,  [rdi + 0x40]
    mov     r10, [rdi + 0x48]
    mov     r11, [rdi + 0x50]
    mov     r12, [rdi + 0x58]
    mov     r13, [rdi + 0x60]
    mov     r14, [rdi + 0x68]
    mov     r15, [rdi + 0x70]
    mov     rdi, [rdi + 0x28]

    /* KPTI: kpti_return_to_user wants the kernel GS live (it swaps back
     * after loading the user root); flags are free, iretq reloads them. */
    cmp     byte ptr [rip + g_kpti_active], 0
    je      7f
    swapgs
    jmp     kpti_return_to_user
7:
    iretq

    ud2
.size EnterUserModeForkFrame, . - EnterUserModeForkFrame

/* NX stack — silence lld's PT_GNU_STACK warning. */
.section .note.GNU-stack, "", @progbits
