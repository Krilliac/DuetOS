#pragma once

#include "util/types.h"

/*
 * DuetOS - Kernel Page Table Isolation (KPTI), x86_64.
 *
 * On a Meltdown-affected CPU (arch::CpuMeltdownAffected) every address space
 * runs ring-3 code on a user PML4 that maps the user half plus only the entry
 * set (see mm/kpti_roots.h). Every kernel entry switches CR3 to the kernel
 * root before touching kernel data; every return to ring 3 switches back.
 *
 * Per-CPU entry area (design decision DP-21, option C): kKptiEntryAreaBytes
 * directly BELOW each CPU's PerCpu, reached with negative GS offsets while
 * the kernel GS base is live. It is the only per-CPU memory the user root
 * maps besides the GDT/TSS and IST stacks:
 *
 *   [area base ........................ tramp_top) trampoline stack (TSS.rsp0)
 *   gs-64  tramp_top+0   real RSP0 (task kernel stack top; TssSetRsp0 writes it)
 *   gs-56  tramp_top+8   user-PCID flush pending (u64, 0/1)
 *   gs-48  tramp_top+16  SYSCALL user-RSP scratch
 *   gs-40  tramp_top+24  tramp_top itself (exit path)
 *   gs-32  tramp_top+32  counter: ring-3 IDT entries via the trampoline
 *   gs-24  tramp_top+40  counter: ring-3 SYSCALL entries
 *   gs-16  tramp_top+48  counter: returns through kpti_return_to_user
 *   gs-8   tramp_top+56  counter: ring-3 exceptions (vector < 32) via the trampoline
 *
 * CPL0 entries that find a user root live (the paranoid path) are counted in
 * the global g_kpti_paranoid_entries instead: the GS base may be the user's.
 *
 * The offsets are duplicated as `.set` constants in the entry .S files;
 * kpti.cpp static_asserts them.
 *
 * Context: KptiInitBsp runs once on the BSP from PerCpuInitBsp (before any
 * AddressSpace and before SmpStartAps). AP hooks run single-threaded during
 * AP bring-up. KptiNoteUserTlbFlush is safe from any kernel context with the
 * kernel GS base live, including IRQ/IPI handlers.
 */

namespace duetos::cpu
{
struct PerCpu;
}

namespace duetos::arch
{

struct Tss;

inline constexpr u64 kKptiEntryAreaBytes = 8192;
inline constexpr i64 kKptiGsRsp0 = -64;
inline constexpr i64 kKptiGsFlush = -56;
inline constexpr i64 kKptiGsScratch = -48;
inline constexpr i64 kKptiGsTrampTop = -40;
inline constexpr i64 kKptiGsCntIdt = -32;
inline constexpr i64 kKptiGsCntSyscall = -24;
inline constexpr i64 kKptiGsCntExit = -16;
inline constexpr i64 kKptiGsCntExc = -8;
inline constexpr u64 kKptiSlotBytes = 64; // tramp_top = gs_base - kKptiSlotBytes

/// Place an object in the page-aligned `.kpti_entry_data` output range that
/// the user root maps (RW, NX, supervisor). Only entry-critical data belongs
/// there: whatever shares those pages is readable by a Meltdown attacker.
#define DUETOS_KPTI_ENTRY_DATA __attribute__((section(".kpti_entry_data")))

enum class KptiMode : u8
{
    kAuto,
    kOn,
    kOff,
};

/// `kpti=` boot-parameter value -> mode. nullptr / unknown -> kAuto.
constexpr KptiMode KptiParseMode(const char* value)
{
    if (value == nullptr)
    {
        return KptiMode::kAuto;
    }
    if (value[0] == 'o' && value[1] == 'n' && value[2] == '\0')
    {
        return KptiMode::kOn;
    }
    if (value[0] == 'o' && value[1] == 'f' && value[2] == 'f' && value[3] == '\0')
    {
        return KptiMode::kOff;
    }
    return KptiMode::kAuto;
}

/// The KPTI decision. `supervisor_shstk` = CET supervisor shadow stacks are
/// live: their PL0 SSP pages are not in the entry set, so KPTI stays off
/// (and the caller logs why) even when forced on.
constexpr bool KptiShouldEnable(KptiMode mode, bool meltdown_affected, bool supervisor_shstk)
{
    if (mode == KptiMode::kOff || supervisor_shstk)
    {
        return false;
    }
    return mode == KptiMode::kOn || meltdown_affected;
}

/// Decide, build the trampoline tree, convert the BSP, log the decision.
/// Called once at the end of cpu::PerCpuInitBsp.
void KptiInitBsp();

/// True once KPTI is live (never flips back).
bool KptiActive();

/// PerCpu allocation for an AP. KPTI on: page-aligned frames with the entry
/// area in front (zeroed). KPTI off: KMalloc exactly as before. Returns
/// nullptr on OOM. Release with KptiFreeApPercpu (KPTI on: quarantined, not
/// freed, since other CPUs' user PCIDs may still translate the area).
cpu::PerCpu* KptiAllocApPercpu();
void KptiFreeApPercpu(cpu::PerCpu* pcpu);

/// KPTI on: allocate `bytes` (page-rounded) of zeroed frames and map them
/// into the trampoline tree (RW, NX). KPTI off: nullptr (callers keep their
/// KMalloc path). Used for AP GDT/TSS pages and IST stacks.
void* KptiAllocEntryPages(u64 bytes);

/// Make `tss` deliver ring-3 interrupts onto `pcpu`'s trampoline stack and
/// map `pcpu`'s entry area. Initial real RSP0 = 0 (set by the scheduler).
/// False (tss untouched) when the entry area cannot be mapped.
bool KptiPrepareCpu(Tss* tss, cpu::PerCpu* pcpu);

/// Per-AP CR4.PCIDE enable (CPUHP StartingCr4). No-op without PCID/KPTI.
void KptiApCr4();

/// TssSetRsp0 / TssCurrentRsp0 routing under KPTI: the real RSP0 lives in
/// the entry area; TSS.rsp0 stays the trampoline top.
void KptiSetRsp0(Tss* tss, u64 rsp0);
u64 KptiGetRsp0(const Tss* tss);

/// Value of every user root's PML4[511] (the shared trampoline PDPT).
u64 KptiTrampPml4e();

/// Boot self-test on a KPTI boot: walk the user root of `kernel_pml4`
/// (invariants + probe that kernel .text is absent and .entry.text present)
/// and check the per-CPU round-trip counters. Runs once (first call).
void KptiSelfTestOnRoot(const u64* kernel_pml4);

/// Opt-in bad-iret fault injection (cmdline `kpti_probe=bad-iret`, see
/// kpti_bad_iret_probe.cpp): spawns a no-cap native process whose return to
/// ring 3 iretqs with a null SS. Started once, from the self-test PASS.
void KptiBadIretProbeMaybeStart();

/// Teardown hook: true when `kernel_pml4` is the probe's root, after
/// printing the probe's PASS (exactly one bad-iret conversion) or FAIL.
bool KptiBadIretProbeOnTeardown(const u64* kernel_pml4);

} // namespace duetos::arch

extern "C"
{
    /// 1 once KPTI is live. In `.kpti_entry_data` (read by the entry stubs
    /// under the user root).
    extern duetos::u8 g_kpti_active;
    /// 1 when KPTI runs with CR4.PCIDE (user PCID 0x800).
    extern duetos::u8 g_kpti_pcid;
}

namespace duetos::arch
{

/// The user PCID may hold translations this CPU just invalidated in the
/// kernel PCID (invlpg / CR3 reload only reach the current PCID): mark the
/// next return to ring 3 to reload the user root without NOFLUSH.
inline void KptiNoteUserTlbFlush()
{
    if (__atomic_load_n(&g_kpti_pcid, __ATOMIC_RELAXED) != 0)
    {
        asm volatile("movq $1, %%gs:%c0" : : "i"(kKptiGsFlush) : "memory");
    }
}

} // namespace duetos::arch
