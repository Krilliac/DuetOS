/*
 * DuetOS - ring-3 payload for cstar_compat_probe.cpp (cmdline
 * `cstar_probe=compat`). Copied into a single user code page at 0x00400000
 * and never executed in ring 0.
 *
 * Expectations from cstar_compat_probe.cpp:
 *   - Entered at offset 0 via EnterUserModeWithGs in 64-bit mode (CS=0x2B,
 *     SS=0x33), with a writable 4-page stack region at 0x00800000..0x00804000.
 *   - GS_BASE = 0x00800100 holding sentinel 0xCAFEBABE12345678.
 *   - Scratch slots at 0x00800200 (far ptr to compat) and 0x00800210 (far ptr
 *     to 64-bit return).
 *   - Process abi_flavor == kAbiLinux with kCapSerialConsole so the final
 *     report line prints via 64-bit write(1, ...) and exits via exit_group.
 */

.intel_syntax noprefix

.set PROBE_FAR_COMPAT_VA, 0x00800200
.set PROBE_FAR_BACK64_VA, 0x00800210
.set USER_CS64,           0x2B
.set USER_DS64,           0x33
.set USER_CS32,           0x3B
.set USER_DS32,           0x43
.set EXPECTED_ENOSYS,     -38

.section .rodata
.balign 16
.global cstar_probe_user_code_start
cstar_probe_user_code_start:
.code64
    /* Build far pointers for Test 1 (valid user stack). */
    mov     r14, PROBE_FAR_COMPAT_VA
    lea     rax, [rip + .Lcstar_compat1]
    mov     dword ptr [r14 + 0], eax
    mov     word ptr  [r14 + 4], USER_CS32

    mov     r15, PROBE_FAR_BACK64_VA
    lea     rax, [rip + .Lcstar_back64_1]
    mov     dword ptr [r15 + 0], eax
    mov     word ptr  [r15 + 4], USER_CS64

    mov     r13, rsp
    mov     ax, USER_DS32
    mov     ss, ax

    movabs  rax, 0x1234567800000055     /* low 32 = Linux creat (0x55) */
    mov     rbx, 0x11223344
    mov     rdx, r15                    /* EDX = far ptr back to 64-bit */
    mov     rsi, 0x33445566
    mov     rdi, 0x55667788
    mov     rbp, 0x778899AA
    movabs  r8,  0x1111222233334444
    movabs  r9,  0x5555666677778888
    movabs  r10, 0x9999AAAABBBBCCCC
    movabs  r12, 0x0FEDCBA987654321

    /* jmp fword ptr [r14] (m16:32, no REX.W) */
    .byte   0x41, 0xFF, 0x2E

.code32
.Lcstar_compat1:
    std                                 /* verify DF=1 restored from R11 */
    .byte   0x0F, 0x05                  /* syscall */
    .byte   0xFF, 0x2A                  /* jmp fword ptr [edx] */

.code64
.Lcstar_back64_1:
    pushfq
    pop     r15
    cld

    mov     r14, EXPECTED_ENOSYS
    cmp     rax, r14
    jne     .Lfail_t1_rax
    xor     r14d, r14d
    mov     r14w, ss
    cmp     r14d, USER_DS32
    jne     .Lfail_t1_ss
    cmp     rsp, r13
    jne     .Lfail_t1_rsp
    test    r15, (1 << 10)              /* DF */
    jz      .Lfail_t1_flags
    test    r15, (1 << 9)               /* IF */
    jz      .Lfail_t1_flags
    movabs  r14, 0xCAFEBABE12345678
    cmp     qword ptr gs:[0], r14
    jne     .Lfail_t1_gs

    mov     r14, 0x11223344
    cmp     rbx, r14
    jne     .Lfail_t1_gpr
    mov     r14, PROBE_FAR_BACK64_VA
    cmp     rdx, r14
    jne     .Lfail_t1_gpr
    mov     r14, 0x33445566
    cmp     rsi, r14
    jne     .Lfail_t1_gpr
    mov     r14, 0x55667788
    cmp     rdi, r14
    jne     .Lfail_t1_gpr
    mov     r14, 0x778899AA
    cmp     rbp, r14
    jne     .Lfail_t1_gpr
    movabs  r14, 0x1111222233334444
    cmp     r8, r14
    jne     .Lfail_t1_gpr
    movabs  r14, 0x5555666677778888
    cmp     r9, r14
    jne     .Lfail_t1_gpr
    movabs  r14, 0x9999AAAABBBBCCCC
    cmp     r10, r14
    jne     .Lfail_t1_gpr
    movabs  r14, 0x0FEDCBA987654321
    cmp     r12, r14
    jne     .Lfail_t1_gpr

    /* Test 2: unmapped RSP = 0 (proves stub never dereferences caller RSP). */
    mov     r14, PROBE_FAR_COMPAT_VA
    lea     rax, [rip + .Lcstar_compat2]
    mov     dword ptr [r14 + 0], eax
    mov     word ptr  [r14 + 4], USER_CS32

    mov     r15, PROBE_FAR_BACK64_VA
    lea     rax, [rip + .Lcstar_back64_2]
    mov     dword ptr [r15 + 0], eax
    mov     word ptr  [r15 + 4], USER_CS64

    mov     r13, rsp
    mov     rdx, r15
    mov     rax, 39                     /* Linux getpid */
    xor     esp, esp                    /* RSP = 0 (unmapped page 0) */
    .byte   0x41, 0xFF, 0x2E            /* jmp fword ptr [r14] */

.code32
.Lcstar_compat2:
    std
    .byte   0x0F, 0x05                  /* syscall */
    .byte   0xFF, 0x2A                  /* jmp fword ptr [edx] */

.code64
.Lcstar_back64_2:
    mov     r15, rsp                    /* must still be 0 */
    mov     rsp, r13                    /* restore valid stack */
    pushfq
    pop     r14
    cld
    mov     cx, USER_DS64
    mov     ss, cx

    test    r15, r15
    jnz     .Lfail_t2_rsp
    mov     r15, EXPECTED_ENOSYS
    cmp     rax, r15
    jne     .Lfail_t2_rax
    test    r14, (1 << 10)              /* DF */
    jz      .Lfail_t2_flags
    test    r14, (1 << 9)               /* IF */
    jz      .Lfail_t2_flags
    movabs  r14, 0xCAFEBABE12345678
    cmp     qword ptr gs:[0], r14
    jne     .Lfail_t2_gs

    mov     r14, 0x11223344
    cmp     rbx, r14
    jne     .Lfail_t2_gpr
    mov     r14, PROBE_FAR_BACK64_VA
    cmp     rdx, r14
    jne     .Lfail_t2_gpr
    mov     r14, 0x33445566
    cmp     rsi, r14
    jne     .Lfail_t2_gpr
    mov     r14, 0x55667788
    cmp     rdi, r14
    jne     .Lfail_t2_gpr
    mov     r14, 0x778899AA
    cmp     rbp, r14
    jne     .Lfail_t2_gpr
    movabs  r14, 0x1111222233334444
    cmp     r8, r14
    jne     .Lfail_t2_gpr
    movabs  r14, 0x5555666677778888
    cmp     r9, r14
    jne     .Lfail_t2_gpr
    movabs  r14, 0x9999AAAABBBBCCCC
    cmp     r10, r14
    jne     .Lfail_t2_gpr
    movabs  r14, 0x0FEDCBA987654321
    cmp     r12, r14
    jne     .Lfail_t2_gpr

    /* Test 3: non-canonical 64-bit RSP = 0x0001000000000000. */
    mov     r14, PROBE_FAR_COMPAT_VA
    lea     rax, [rip + .Lcstar_compat3]
    mov     dword ptr [r14 + 0], eax
    mov     word ptr  [r14 + 4], USER_CS32

    mov     r15, PROBE_FAR_BACK64_VA
    lea     rax, [rip + .Lcstar_back64_3]
    mov     dword ptr [r15 + 0], eax
    mov     word ptr  [r15 + 4], USER_CS64

    mov     r13, rsp
    mov     ax, USER_DS32
    mov     ss, ax
    mov     rdx, r15
    movabs  rax, 0x0001000000000000
    mov     rsp, rax
    mov     rax, 39                     /* Linux getpid */
    .byte   0x41, 0xFF, 0x2E            /* jmp fword ptr [r14] */

.code32
.Lcstar_compat3:
    std
    .byte   0x0F, 0x05                  /* syscall */
    .byte   0xFF, 0x2A                  /* jmp fword ptr [edx] */

.code64
.Lcstar_back64_3:
    mov     r15, rsp
    mov     rsp, r13
    pushfq
    pop     r14
    cld
    mov     cx, USER_DS64
    mov     ss, cx

    mov     rcx, EXPECTED_ENOSYS
    cmp     rax, rcx
    jne     .Lfail_t3_rax
    test    r14, (1 << 10)              /* DF */
    jz      .Lfail_t3_flags
    test    r14, (1 << 9)               /* IF */
    jz      .Lfail_t3_flags
    movabs  r14, 0xCAFEBABE12345678
    cmp     qword ptr gs:[0], r14
    jne     .Lfail_t3_gs
    mov     r14, PROBE_FAR_BACK64_VA
    cmp     rdx, r14
    jne     .Lfail_t3_gpr

    movabs  r14, 0x0001000000000000
    cmp     r15, r14
    je      .Lt3_preserved
    test    r15, r15
    jnz     .Lfail_t3_rsp
    lea     rsi, [rip + .Lmsg_t3_zext]
    lea     rdx, [rip + .Lmsg_t3_zext_end]
    jmp     .Lt3_print
.Lt3_preserved:
    lea     rsi, [rip + .Lmsg_t3_pres]
    lea     rdx, [rip + .Lmsg_t3_pres_end]
.Lt3_print:
    sub     rdx, rsi
    mov     edi, 1
    mov     eax, 1                      /* Linux write */
    syscall

    /* Test 4: RFLAGS.NT=1 (bit 14, 0x4000) across compat SYSCALL. */
    mov     r14, PROBE_FAR_COMPAT_VA
    lea     rax, [rip + .Lcstar_compat4]
    mov     dword ptr [r14 + 0], eax
    mov     word ptr  [r14 + 4], USER_CS32

    mov     r15, PROBE_FAR_BACK64_VA
    lea     rax, [rip + .Lcstar_back64_4]
    mov     dword ptr [r15 + 0], eax
    mov     word ptr  [r15 + 4], USER_CS64

    mov     r13, rsp
    mov     ax, USER_DS32
    mov     ss, ax
    mov     rbx, 0x11223344
    mov     rdx, r15
    mov     rax, 39                     /* Linux getpid */
    pushfq
    or      qword ptr [rsp], 0x4000     /* set RFLAGS.NT = 1 */
    popfq
    .byte   0x41, 0xFF, 0x2E            /* jmp fword ptr [r14] */

.code32
.Lcstar_compat4:
    std
    .byte   0x0F, 0x05                  /* syscall */
    .byte   0xFF, 0x2A                  /* jmp fword ptr [edx] */

.code64
.Lcstar_back64_4:
    pushfq
    pop     r14
    cld
    /* Clear NT before any subsequent syscall/IRQ logging. */
    mov     r15, r14
    and     r15, -16385
    push    r15
    popfq

    mov     r15, EXPECTED_ENOSYS
    cmp     rax, r15
    jne     .Lfail_t4_rax
    xor     r15d, r15d
    mov     r15w, ss
    cmp     r15d, USER_DS32
    jne     .Lfail_t4_ss
    cmp     rsp, r13
    jne     .Lfail_t4_rsp
    test    r14, (1 << 10)              /* DF */
    jz      .Lfail_t4_flags
    test    r14, (1 << 9)               /* IF */
    jz      .Lfail_t4_flags
    test    r14, (1 << 14)              /* NT must be cleared */
    jnz     .Lfail_t4_nt
    movabs  r14, 0xCAFEBABE12345678
    cmp     qword ptr gs:[0], r14
    jne     .Lfail_t4_gs
    mov     r14, 0x11223344
    cmp     rbx, r14
    jne     .Lfail_t4_gpr
    mov     r14, PROBE_FAR_BACK64_VA
    cmp     rdx, r14
    jne     .Lfail_t4_gpr

    mov     ax, USER_DS64
    mov     ss, ax
    lea     rsi, [rip + .Lmsg_ok]
    lea     rdx, [rip + .Lmsg_ok_end]
    xor     r15d, r15d
    jmp     .Lreport

.Lfail_t1_rax:
    lea     rsi, [rip + .Lmsg_f_t1_rax]
    lea     rdx, [rip + .Lmsg_f_t1_rax_end]
    jmp     .Lreport_fail
.Lfail_t1_ss:
    lea     rsi, [rip + .Lmsg_f_t1_ss]
    lea     rdx, [rip + .Lmsg_f_t1_ss_end]
    jmp     .Lreport_fail
.Lfail_t1_rsp:
    lea     rsi, [rip + .Lmsg_f_t1_rsp]
    lea     rdx, [rip + .Lmsg_f_t1_rsp_end]
    jmp     .Lreport_fail
.Lfail_t1_flags:
    lea     rsi, [rip + .Lmsg_f_t1_flags]
    lea     rdx, [rip + .Lmsg_f_t1_flags_end]
    jmp     .Lreport_fail
.Lfail_t1_gs:
    lea     rsi, [rip + .Lmsg_f_t1_gs]
    lea     rdx, [rip + .Lmsg_f_t1_gs_end]
    jmp     .Lreport_fail
.Lfail_t1_gpr:
    lea     rsi, [rip + .Lmsg_f_t1_gpr]
    lea     rdx, [rip + .Lmsg_f_t1_gpr_end]
    jmp     .Lreport_fail
.Lfail_t2_rsp:
    lea     rsi, [rip + .Lmsg_f_t2_rsp]
    lea     rdx, [rip + .Lmsg_f_t2_rsp_end]
    jmp     .Lreport_fail
.Lfail_t2_rax:
    lea     rsi, [rip + .Lmsg_f_t2_rax]
    lea     rdx, [rip + .Lmsg_f_t2_rax_end]
    jmp     .Lreport_fail
.Lfail_t2_flags:
    lea     rsi, [rip + .Lmsg_f_t2_flags]
    lea     rdx, [rip + .Lmsg_f_t2_flags_end]
    jmp     .Lreport_fail
.Lfail_t2_gs:
    lea     rsi, [rip + .Lmsg_f_t2_gs]
    lea     rdx, [rip + .Lmsg_f_t2_gs_end]
    jmp     .Lreport_fail
.Lfail_t2_gpr:
    lea     rsi, [rip + .Lmsg_f_t2_gpr]
    lea     rdx, [rip + .Lmsg_f_t2_gpr_end]
    jmp     .Lreport_fail
.Lfail_t3_rax:
    lea     rsi, [rip + .Lmsg_f_t3_rax]
    lea     rdx, [rip + .Lmsg_f_t3_rax_end]
    jmp     .Lreport_fail
.Lfail_t3_rsp:
    lea     rsi, [rip + .Lmsg_f_t3_rsp]
    lea     rdx, [rip + .Lmsg_f_t3_rsp_end]
    jmp     .Lreport_fail
.Lfail_t3_flags:
    lea     rsi, [rip + .Lmsg_f_t3_flags]
    lea     rdx, [rip + .Lmsg_f_t3_flags_end]
    jmp     .Lreport_fail
.Lfail_t3_gs:
    lea     rsi, [rip + .Lmsg_f_t3_gs]
    lea     rdx, [rip + .Lmsg_f_t3_gs_end]
    jmp     .Lreport_fail
.Lfail_t3_gpr:
    lea     rsi, [rip + .Lmsg_f_t3_gpr]
    lea     rdx, [rip + .Lmsg_f_t3_gpr_end]
    jmp     .Lreport_fail
.Lfail_t4_rax:
    lea     rsi, [rip + .Lmsg_f_t4_rax]
    lea     rdx, [rip + .Lmsg_f_t4_rax_end]
    jmp     .Lreport_fail
.Lfail_t4_ss:
    lea     rsi, [rip + .Lmsg_f_t4_ss]
    lea     rdx, [rip + .Lmsg_f_t4_ss_end]
    jmp     .Lreport_fail
.Lfail_t4_rsp:
    lea     rsi, [rip + .Lmsg_f_t4_rsp]
    lea     rdx, [rip + .Lmsg_f_t4_rsp_end]
    jmp     .Lreport_fail
.Lfail_t4_flags:
    lea     rsi, [rip + .Lmsg_f_t4_flags]
    lea     rdx, [rip + .Lmsg_f_t4_flags_end]
    jmp     .Lreport_fail
.Lfail_t4_nt:
    lea     rsi, [rip + .Lmsg_f_t4_nt]
    lea     rdx, [rip + .Lmsg_f_t4_nt_end]
    jmp     .Lreport_fail
.Lfail_t4_gs:
    lea     rsi, [rip + .Lmsg_f_t4_gs]
    lea     rdx, [rip + .Lmsg_f_t4_gs_end]
    jmp     .Lreport_fail
.Lfail_t4_gpr:
    lea     rsi, [rip + .Lmsg_f_t4_gpr]
    lea     rdx, [rip + .Lmsg_f_t4_gpr_end]
    jmp     .Lreport_fail

.Lreport_fail:
    mov     rsp, r13
    mov     ax, USER_DS64
    mov     ss, ax
    mov     r15d, 1
.Lreport:
    sub     rdx, rsi
    mov     edi, 1                      /* fd 1 */
    mov     eax, 1                      /* Linux write */
    syscall
    mov     eax, 231                    /* Linux exit_group */
    mov     edi, r15d
    syscall
    ud2

.Lmsg_ok:
    .ascii  "[cstar-probe] PASS compat-syscall returned -ENOSYS (normal+rsp0+noncanon+nt1+gs+regs+ss32+flags)\n"
.Lmsg_ok_end:
.Lmsg_t3_pres:
    .ascii  "[cstar-probe] t3 noncanon-rsp ok (preserved)\n"
.Lmsg_t3_pres_end:
.Lmsg_t3_zext:
    .ascii  "[cstar-probe] t3 noncanon-rsp ok (zext32)\n"
.Lmsg_t3_zext_end:
.Lmsg_f_t1_rax:
    .ascii  "[cstar-probe] FAIL t1 rax != -ENOSYS\n"
.Lmsg_f_t1_rax_end:
.Lmsg_f_t1_ss:
    .ascii  "[cstar-probe] FAIL t1 ss != 0x43\n"
.Lmsg_f_t1_ss_end:
.Lmsg_f_t1_rsp:
    .ascii  "[cstar-probe] FAIL t1 rsp clobbered\n"
.Lmsg_f_t1_rsp_end:
.Lmsg_f_t1_flags:
    .ascii  "[cstar-probe] FAIL t1 flags (DF/IF) clobbered\n"
.Lmsg_f_t1_flags_end:
.Lmsg_f_t1_gs:
    .ascii  "[cstar-probe] FAIL t1 user gs_base clobbered\n"
.Lmsg_f_t1_gs_end:
.Lmsg_f_t1_gpr:
    .ascii  "[cstar-probe] FAIL t1 gpr clobbered\n"
.Lmsg_f_t1_gpr_end:
.Lmsg_f_t2_rsp:
    .ascii  "[cstar-probe] FAIL t2 rsp != 0\n"
.Lmsg_f_t2_rsp_end:
.Lmsg_f_t2_rax:
    .ascii  "[cstar-probe] FAIL t2 rax != -ENOSYS\n"
.Lmsg_f_t2_rax_end:
.Lmsg_f_t2_flags:
    .ascii  "[cstar-probe] FAIL t2 flags (DF/IF) clobbered\n"
.Lmsg_f_t2_flags_end:
.Lmsg_f_t2_gs:
    .ascii  "[cstar-probe] FAIL t2 user gs_base clobbered\n"
.Lmsg_f_t2_gs_end:
.Lmsg_f_t2_gpr:
    .ascii  "[cstar-probe] FAIL t2 gpr clobbered\n"
.Lmsg_f_t2_gpr_end:
.Lmsg_f_t3_rax:
    .ascii  "[cstar-probe] FAIL t3 rax != -ENOSYS\n"
.Lmsg_f_t3_rax_end:
.Lmsg_f_t3_rsp:
    .ascii  "[cstar-probe] FAIL t3 noncanon rsp unexpected\n"
.Lmsg_f_t3_rsp_end:
.Lmsg_f_t3_flags:
    .ascii  "[cstar-probe] FAIL t3 flags (DF/IF) clobbered\n"
.Lmsg_f_t3_flags_end:
.Lmsg_f_t3_gs:
    .ascii  "[cstar-probe] FAIL t3 user gs_base clobbered\n"
.Lmsg_f_t3_gs_end:
.Lmsg_f_t3_gpr:
    .ascii  "[cstar-probe] FAIL t3 gpr clobbered\n"
.Lmsg_f_t3_gpr_end:
.Lmsg_f_t4_rax:
    .ascii  "[cstar-probe] FAIL t4 rax != -ENOSYS\n"
.Lmsg_f_t4_rax_end:
.Lmsg_f_t4_ss:
    .ascii  "[cstar-probe] FAIL t4 ss != 0x43\n"
.Lmsg_f_t4_ss_end:
.Lmsg_f_t4_rsp:
    .ascii  "[cstar-probe] FAIL t4 rsp clobbered\n"
.Lmsg_f_t4_rsp_end:
.Lmsg_f_t4_flags:
    .ascii  "[cstar-probe] FAIL t4 flags (DF/IF) clobbered\n"
.Lmsg_f_t4_flags_end:
.Lmsg_f_t4_nt:
    .ascii  "[cstar-probe] FAIL t4 NT flag remained set\n"
.Lmsg_f_t4_nt_end:
.Lmsg_f_t4_gs:
    .ascii  "[cstar-probe] FAIL t4 user gs_base clobbered\n"
.Lmsg_f_t4_gs_end:
.Lmsg_f_t4_gpr:
    .ascii  "[cstar-probe] FAIL t4 gpr clobbered\n"
.Lmsg_f_t4_gpr_end:

.global cstar_probe_user_code_end
cstar_probe_user_code_end:

.section .note.GNU-stack, "", @progbits
