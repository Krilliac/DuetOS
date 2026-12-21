#include "arch/x86_64/idt.h"

#include "arch/x86_64/cet.h"
#include "arch/x86_64/gdt.h"
#include "arch/x86_64/kpti.h"

#include "core/panic.h"
#include "log/klog.h"
#include "util/compiler.h"

/*
 * The exception + IRQ stubs in exceptions.S publish their addresses
 * through this 256-entry array. Slots 0..31 are CPU exceptions;
 * slots 32..47 are the remapped IRQs (8259 layout, also used by
 * the LAPIC); slots 48..127 + 129..254 are spurious-vector stubs
 * that log the offending vector and iretq; slot 128 is the syscall
 * gate (re-installed DPL=3 by SyscallInit); slot 255 is the LAPIC
 * spurious vector (re-installed by LapicInit). Every IDT entry has
 * a real handler — a stray vector never cascades through #NP.
 * Only 0x80 may carry DPL=3 (IdtVectorIsUserAbiGate in idt.h); slot
 * 0x2E (IRQ14, also the legacy NT `int 0x2E` number) stays DPL=0.
 */
extern "C" duetos::u64 isr_stub_table[256];

namespace duetos::arch
{

namespace
{

struct [[gnu::packed]] IdtGate
{
    u16 offset_low;
    u16 selector;
    u8 ist;       // low 3 bits = IST index, upper 5 bits = 0
    u8 type_attr; // P | DPL | 0 | type. 0x8E = P + DPL0 + interrupt gate
    u16 offset_mid;
    u32 offset_high;
    u32 reserved;
};

static_assert(sizeof(IdtGate) == 16, "IDT gate must be 16 bytes in long mode");

struct [[gnu::packed]] IdtPointer
{
    u16 limit;
    u64 base;
};

// DUETOS_KPTI_ENTRY_DATA: the CPU reads the IDT on every ring-3 interrupt,
// while the KPTI user root is live.
alignas(16) DUETOS_KPTI_ENTRY_DATA constinit IdtGate g_idt[256] = {};

// Not constinit — see comment in gdt.cpp. Populated by IdtInit().
IdtPointer g_idt_pointer;

constexpr u8 kGateInterruptDpl0 = 0x8E; // P=1, DPL=0, type=0xE (interrupt)
constexpr u8 kGateInterruptDpl3 = 0xEE; // P=1, DPL=3, type=0xE (interrupt) — user-reachable

void SetGate(u8 vector, u64 handler, u8 type_attr)
{
    IdtGate& gate = g_idt[vector];
    gate.offset_low = static_cast<u16>(handler & 0xFFFF);
    gate.selector = kKernelCodeSelector;
    gate.ist = 0;
    gate.type_attr = type_attr;
    gate.offset_mid = static_cast<u16>((handler >> 16) & 0xFFFF);
    gate.offset_high = static_cast<u32>((handler >> 32) & 0xFFFFFFFF);
    gate.reserved = 0;
}

} // namespace

void IdtInit()
{
    KLOG_TRACE_SCOPE("arch/idt", "IdtInit");
    KLOG_INFO("arch/idt", "installing 256 IDT gates from isr_stub_table");

    // Install every IDT vector. Slots 0..31 are CPU exceptions
    // (real handlers in TrapDispatch); 32..47 are the remapped
    // IRQs (registered handler or "[irq] unhandled vector N" log);
    // 48..127 + 129..254 are spurious-vector stubs that log the
    // offending number + iretq (no panic, no #NP cascade); slot
    // 128 is the syscall gate, re-installed DPL=3 by SyscallInit
    // shortly after this returns; slot 255 is the LAPIC spurious
    // vector, re-installed by LapicInit later.
    //
    // Loop bound is 256, terminated by `vector` wrapping back to 0
    // after 255 — written as a u32 + cast to keep `vector < 256`
    // expressible without a u8 wraparound bug.
    for (u32 vector = 0; vector < 256; ++vector)
    {
        SetGate(static_cast<u8>(vector), isr_stub_table[vector], kGateInterruptDpl0);
    }

    g_idt_pointer.limit = sizeof(g_idt) - 1;
    g_idt_pointer.base = reinterpret_cast<u64>(&g_idt[0]);

    asm volatile("lidt %0" : : "m"(g_idt_pointer) : "memory");
    KLOG_INFO("arch/idt", "lidt loaded");
}

void IdtLoadForCurrent()
{
    // IDTR is a per-CPU register; the IDT *contents* (g_idt) are
    // global and were populated once by the BSP's IdtInit (which
    // runs in early boot, long before SMP bring-up). Each AP must
    // still execute its own `lidt` so its IDTR points at the shared
    // table — without this an AP runs with whatever IDTR the SMP
    // trampoline left (effectively none), and the first interrupt
    // it takes (the LAPIC timer tick after the idle loop's `sti`)
    // #GPs reading a bogus gate -> #DF -> triple fault. That was the
    // silent AP-bring-up triple fault (qemu.log: v=0d e=0102 ->
    // v=08 -> Triple fault at SchedEnterOnAp's MWAIT idle loop) the
    // double-run crash + GSBASE mis-attribution previously masked.
    // Must be called AFTER LoadGdtForCurrent so the gate selectors
    // (CS = kKernelCodeSelector) resolve in the AP's active GDT, and
    // BEFORE the AP enables its LAPIC / unmasks interrupts.
    KASSERT(g_idt_pointer.base != 0, "arch/idt", "IdtLoadForCurrent before IdtInit");
    asm volatile("lidt %0" : : "m"(g_idt_pointer) : "memory");
}

void IdtSetGate(u8 vector, u64 handler)
{
    // Reject a null handler — silently installing one would turn every
    // delivery on this vector into a #PF/triple-fault at boot with no
    // diagnostic. Require callers to pass a real ISR stub.
    KASSERT_WITH_VALUE(handler != 0, "arch/idt", "IdtSetGate null handler", static_cast<u64>(vector));
    // Every IDT target is an IBT landing site (IA32_S_CET.ENDBR_EN makes the
    // CPU demand ENDBR64 after event delivery). The stubs in exceptions.S
    // all open with it; a late-bound handler must too.
    KASSERT_WITH_VALUE(CetIsEndbr64(reinterpret_cast<const u8*>(handler)), "arch/idt",
                       "IdtSetGate handler lacks ENDBR64 landing pad", static_cast<u64>(vector));

    KLOG_TRACE_V("arch/idt", "set kernel gate vector", static_cast<u64>(vector));
    SetGate(vector, handler, kGateInterruptDpl0);
}

void IdtSetUserGate(u8 vector, u64 handler)
{
    KASSERT_WITH_VALUE(handler != 0, "arch/idt", "IdtSetUserGate null handler", static_cast<u64>(vector));
    // DPL=3 only on the user-ABI allowlist. 0x2E (legacy NT int gate) is
    // refused by design: its dispatcher translates the number but not the NT
    // argument registers, and x64 ntdll uses SYSCALL, which is Linux-only.
    KASSERT_WITH_VALUE(IdtVectorIsUserAbiGate(vector), "arch/idt",
                       "IdtSetUserGate vector not on the user-ABI allowlist", static_cast<u64>(vector));
    KASSERT_WITH_VALUE(CetIsEndbr64(reinterpret_cast<const u8*>(handler)), "arch/idt",
                       "IdtSetUserGate handler lacks ENDBR64 landing pad", static_cast<u64>(vector));

    KLOG_INFO_V("arch/idt", "set user-reachable gate vector", static_cast<u64>(vector));
    SetGate(vector, handler, kGateInterruptDpl3);
}

void IdtSetIst(u8 vector, u8 ist)
{
    // IST index lives in the low 3 bits of the ist field; upper 5
    // bits must be zero. 0 would disable IST redirection; we
    // assert against that because IdtSetIst is always called with
    // a non-zero value — disabling would mean the caller meant to
    // SetGate instead.
    KASSERT_WITH_VALUE(ist >= 1 && ist <= 7, "arch/idt", "IdtSetIst index out of range", static_cast<u64>(ist));
    KLOG_TRACE_V("arch/idt", "set IST index for vector", static_cast<u64>(vector));
    g_idt[vector].ist = static_cast<u8>(ist & 0x7);
}

u8* IdtRawBase()
{
    return reinterpret_cast<u8*>(g_idt);
}

DUETOS_NO_SANITIZE_WRAP u64 IdtHash()
{
    // FNV-1a over the raw IDT bytes. 4096 bytes -> ~1 µs per
    // call on modern CPUs. Not cryptographic (an attacker who
    // wants to preserve the hash could pad collisions), but
    // catches every accidental modification and every
    // non-adversarial rootkit that doesn't bother re-hashing.
    constexpr u64 kFnvOffset = 0xcbf29ce484222325ULL;
    constexpr u64 kFnvPrime = 0x100000001b3ULL;
    const auto* p = reinterpret_cast<const u8*>(g_idt);
    u64 h = kFnvOffset;
    for (u64 i = 0; i < sizeof(g_idt); ++i)
    {
        h ^= p[i];
        h *= kFnvPrime;
    }
    return h;
}

} // namespace duetos::arch
