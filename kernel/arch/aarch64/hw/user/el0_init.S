/*
 * kernel/arch/aarch64/hw/user/el0_init.S
 *
 * Embedded EL0 test program. Assembled into the kernel's .rodata as a
 * position-independent blob [__el0_image_start, __el0_image_end); user.cpp
 * copies it to a fresh user page mapped EL0 read+execute at
 * kUserTextVa and enters it at offset 0 with:
 *   x0 = mode: 0 = well-behaved, 1 = touch kernel memory after printing,
 *        2 = quiet (stack check, exit 0; the ASID-rollover filler),
 *        3 = long-lived (sleep 10 ms per round, re-checking a pid word on
 *            its stack, until the kernel pokes a non-zero stop word at
 *            SP-24 or 1000 rounds pass)
 *   x1 = the pid the kernel expects getpid to return
 *   sp = top of the EL0 RW stack
 *
 * Syscall ABI (hw/user.h): x8 = number, x0..x5 = args, `svc #0`, result in
 * x0. 0 = write(fd, buf, len), 1 = yield(), 2 = exit(code), 3 = getpid().
 *
 * Exit codes: 0 success, 2 getpid mismatch, 4 the stack word changed
 * under the process (an ASID / TLB mix-up), 5 never told to stop. Mode 1
 * never exits on its own: its load from the kernel image VA must be
 * killed by the kernel.
 * Only PC-relative addressing (ADR, literal pool) is used.
 */

#define SYS_WRITE  0
#define SYS_YIELD  1
#define SYS_EXIT   2
#define SYS_GETPID 3
#define SYS_NANOSLEEP 9
#define LONG_ROUNDS 1000

    .section .rodata.el0_image, "a", %progbits
    .balign 16
    .globl  __el0_image_start
    .globl  __el0_image_end
__el0_image_start:
    mov     x19, x0                        /* mode */
    mov     x20, x1                        /* expected pid */

    mov     x8, #SYS_GETPID
    svc     #0
    cmp     x0, x20
    b.ne    .Lbad_pid
    cmp     x19, #2
    b.eq    .Lquiet
    cmp     x19, #3
    b.eq    .Llong

    mov     x0, #1                         /* fd 1 */
    adr     x1, .Lmsg
    mov     x2, #(.Lmsg_end - .Lmsg)
    mov     x8, #SYS_WRITE
    svc     #0

    mov     x21, #3
.Lyield:
    mov     x8, #SYS_YIELD
    svc     #0
    subs    x21, x21, #1
    b.ne    .Lyield

    cbnz    x19, .Lfault

    mov     x0, #0
    mov     x8, #SYS_EXIT
    svc     #0
.Lspin:
    b       .Lspin                         /* exit never returns */

.Lbad_pid:
    mov     x0, #2
    mov     x8, #SYS_EXIT
    svc     #0
    b       .Lspin

.Lfault:
    mov     x0, #1
    adr     x1, .Lmsg2
    mov     x2, #(.Lmsg2_end - .Lmsg2)
    mov     x8, #SYS_WRITE
    svc     #0
    ldr     x9, =0xFFFFFF8000000000        /* kernel image base: EL1-only */
    ldr     x10, [x9]
    mov     x0, #3                         /* only if the load did not fault */
    mov     x8, #SYS_EXIT
    svc     #0
    b       .Lspin

.Lquiet:
    str     x20, [sp, #-16]
    ldr     x9, [sp, #-16]
    cmp     x9, x20
    b.ne    .Lbad_stack
    mov     x0, #0
    mov     x8, #SYS_EXIT
    svc     #0
    b       .Lspin

.Llong:
    str     x20, [sp, #-16]                /* pid word */
    mov     x21, #LONG_ROUNDS
.Llong_round:
    sub     x0, sp, #48                    /* struct timespec {0, 10 ms} */
    str     xzr, [x0]
    movz    x9, #0x9680
    movk    x9, #0x98, lsl #16             /* 10,000,000 ns */
    str     x9, [x0, #8]
    mov     x8, #SYS_NANOSLEEP
    svc     #0
    ldr     x9, [sp, #-16]
    cmp     x9, x20
    b.ne    .Lbad_stack
    ldr     x9, [sp, #-24]                 /* stop word, poked by the kernel */
    cbnz    x9, .Llong_done
    subs    x21, x21, #1
    b.ne    .Llong_round
    mov     x0, #5
    mov     x8, #SYS_EXIT
    svc     #0
    b       .Lspin
.Llong_done:
    mov     x0, #0
    mov     x8, #SYS_EXIT
    svc     #0
    b       .Lspin

.Lbad_stack:
    mov     x0, #4
    mov     x8, #SYS_EXIT
    svc     #0
    b       .Lspin

    .ltorg
.Lmsg:
    .ascii  "hello from EL0 via SVC write"
.Lmsg_end:
.Lmsg2:
    .ascii  "EL0 reading kernel memory next"
.Lmsg2_end:
    .balign 4
__el0_image_end:
