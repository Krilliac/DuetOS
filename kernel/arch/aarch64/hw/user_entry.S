/*
 * kernel/arch/aarch64/hw/user_entry.S
 *
 * [[noreturn]] void Aarch64EnterUser(Arm64TrapFrame* frame);
 *
 * First entry of a user thread into EL0. `frame` is a fully built
 * Arm64TrapFrame (exc_dispatch.h / exceptions.S layout, 288 bytes) placed
 * at the very top of the thread's kernel stack, so after the restore SP_EL1
 * equals the stack top and every later EL0 exception (SAVE_TRAP_FRAME 1)
 * builds its frame in the same slot. The restore sequence is exactly
 * exceptions.S RESTORE_TRAP_FRAME 1: ELR/SPSR, SP_EL0, x0-x30, ERET.
 *
 * Caller: user.cpp UserThreadEntry, IRQs masked (the frame's SPSR decides
 * the EL0 DAIF state).
 */

    .section .text, "ax", %progbits
    .globl  Aarch64EnterUser
    .type   Aarch64EnterUser, %function
Aarch64EnterUser:
    mov     sp, x0
    ldp     x9,  x10, [sp, #0x100]
    msr     elr_el1,  x9
    msr     spsr_el1, x10
    ldp     x30, x9, [sp, #0xF0]
    msr     sp_el0, x9
    ldp     x28, x29, [sp, #0xE0]
    ldp     x26, x27, [sp, #0xD0]
    ldp     x24, x25, [sp, #0xC0]
    ldp     x22, x23, [sp, #0xB0]
    ldp     x20, x21, [sp, #0xA0]
    ldp     x18, x19, [sp, #0x90]
    ldp     x16, x17, [sp, #0x80]
    ldp     x14, x15, [sp, #0x70]
    ldp     x12, x13, [sp, #0x60]
    ldp     x10, x11, [sp, #0x50]
    ldp     x8,  x9,  [sp, #0x40]
    ldp     x6,  x7,  [sp, #0x30]
    ldp     x4,  x5,  [sp, #0x20]
    ldp     x2,  x3,  [sp, #0x10]
    ldp     x0,  x1,  [sp, #0x00]
    add     sp, sp, #288
    eret
    .size   Aarch64EnterUser, . - Aarch64EnterUser
