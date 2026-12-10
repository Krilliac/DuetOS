/*
 * kernel/arch/aarch64/hw/sched_entry.S
 *
 * First instructions of every new kernel thread. ThreadCreate (sched.cpp)
 * seeds the thread's ThreadContext so that the first AArch64ContextSwitch
 * into it "returns" here with:
 *   x19 = entry function, x20 = its argument, SP = top of the new stack,
 *   IRQs masked, the CPU's rq_lock still held by the switch path.
 *
 * 1. SchedFinishSwitchC releases the rq_lock (and retires an exiting
 *    predecessor) exactly as the tail of SwitchFromLocked would.
 * 2. IRQs on (SchedThreadIrqsOnC: PSTATE.I and, with the GICv3
 *    pseudo-NMI, the PMR): a new thread always starts preemptible.
 * 3. entry(arg); if it returns, SchedThreadReturnedC exits the thread.
 *
 * x19/x20 are callee-saved, so they survive the C call in step 1.
 */

    .section .text, "ax", %progbits
    .globl  Aarch64ThreadTrampoline
    .type   Aarch64ThreadTrampoline, %function
Aarch64ThreadTrampoline:
    bl      SchedFinishSwitchC
    bl      SchedThreadIrqsOnC
    mov     x0, x20
    blr     x19
    bl      SchedThreadReturnedC
1:
    wfe
    b       1b
    .size   Aarch64ThreadTrampoline, . - Aarch64ThreadTrampoline
