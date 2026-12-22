#include "debug/probes.h"

#include "log/klog.h"
#include "time/tick.h"
#include "util/string.h"

namespace duetos::debug
{

namespace
{

struct ProbeRow
{
    ProbeId id;
    const char* name;
    ProbeArm default_arm;
};

// Static probe table. Order matches the ProbeId enum so we can
// index directly. Default arm state is curated — rare events
// that tell the operator something interesting are ArmedLog
// on first boot; high-volume events default Disarmed.
constexpr ProbeRow kProbeTable[] = {
    {ProbeId::kPanicEnter, "panic.enter", ProbeArm::ArmedLog},
    {ProbeId::kSandboxDenialCap, "sandbox.denial", ProbeArm::ArmedLog},
    {ProbeId::kWin32StubMiss, "win32.stub_miss", ProbeArm::ArmedLog},
    {ProbeId::kKernelPageFault, "mm.kernel_pagefault", ProbeArm::ArmedLog},
    {ProbeId::kKernelGpf, "trap.kernel_gpf", ProbeArm::ArmedLog},
    {ProbeId::kKernelUd, "trap.kernel_ud", ProbeArm::ArmedLog},
    {ProbeId::kMachineCheck, "trap.machine_check", ProbeArm::ArmedLog},
    {ProbeId::kChipsetNmi, "trap.chipset_nmi", ProbeArm::ArmedLog},
    {ProbeId::kHeapAllocFail, "mm.heap_alloc_fail", ProbeArm::ArmedLog},
    {ProbeId::kPhysAllocFail, "mm.phys_alloc_fail", ProbeArm::ArmedLog},
    {ProbeId::kSmpApOnline, "smp.ap_online", ProbeArm::ArmedLog},
    {ProbeId::kBootSelftestFail, "boot.selftest_fail", ProbeArm::ArmedLog},
    {ProbeId::kAcpiMcfgTruncated, "acpi.mcfg_truncated", ProbeArm::ArmedLog},
    {ProbeId::kPeLoaderOom, "loader.pe_oom", ProbeArm::ArmedLog},
    {ProbeId::kElfLoaderOom, "loader.elf_oom", ProbeArm::ArmedLog},
    {ProbeId::kProbeFail, "drivers.probe_fail", ProbeArm::ArmedLog},
    {ProbeId::kTopologyParseFailed, "topo.parse_failed", ProbeArm::ArmedLog},
    {ProbeId::kBootInitWedge, "boot.init_wedge", ProbeArm::ArmedLog},
    {ProbeId::kFaultInjectFired, "diag.fault_inject_fired", ProbeArm::ArmedLog},
    {ProbeId::kGpuRingBringupFail, "gpu.ring_bringup_fail", ProbeArm::ArmedLog},
    {ProbeId::kCurrentCpuGsbaseFallback, "cpu.gsbase_fallback", ProbeArm::ArmedLog},
    {ProbeId::kStorageDeviceGone, "storage.device_gone", ProbeArm::ArmedLog},
    {ProbeId::kRing3Spawn, "ring3.spawn", ProbeArm::Disarmed},
    {ProbeId::kProcessCreate, "proc.create", ProbeArm::Disarmed},
    {ProbeId::kProcessDestroy, "proc.destroy", ProbeArm::Disarmed},
    {ProbeId::kPeLoadOk, "loader.pe_load", ProbeArm::Disarmed},
    {ProbeId::kElfLoadOk, "loader.elf_load", ProbeArm::Disarmed},
    {ProbeId::kThreadExit, "sched.thread_exit", ProbeArm::Disarmed},
    {ProbeId::kSchedContextSwitch, "sched.context_switch", ProbeArm::Disarmed},
    {ProbeId::kModuleStateChange, "module.state_change", ProbeArm::ArmedLog},
    {ProbeId::kLeakAttributable, "diag.leak_attributable", ProbeArm::ArmedLog},
    {ProbeId::kFixJournaled, "diag.fix_journaled", ProbeArm::ArmedLog},
    {ProbeId::kEnvPolicyChange, "env.policy_change", ProbeArm::ArmedLog},
    {ProbeId::kAutonomicAction, "env.autonomic_action", ProbeArm::ArmedLog},
    {ProbeId::kRcuWildCallback, "rcu.wild_callback", ProbeArm::ArmedLog},
    {ProbeId::kSchedTrampolineWildEntry, "sched.trampoline_wild_entry", ProbeArm::ArmedLog},
    {ProbeId::kIrqHandlerWild, "arch.irq_handler_wild", ProbeArm::ArmedLog},
    {ProbeId::kRetpolineWild, "arch.retpoline_wild", ProbeArm::ArmedLog},
    {ProbeId::kIretqFrameWild, "arch.iretq_frame_wild", ProbeArm::ArmedLog},
    {ProbeId::kTrapDispatchRipScribble, "arch.trap_rip_scribble", ProbeArm::ArmedLog},
    {ProbeId::kSchedContextSwitchWildRet, "sched.ctxsw_wild_ret", ProbeArm::ArmedLog},
    {ProbeId::kAutonomicOutcomeMissed, "env.outcome_missed", ProbeArm::ArmedLog},
    {ProbeId::kBlendRangeOob, "video.blend_range_oob", ProbeArm::ArmedLog},
    {ProbeId::kShadowAtlasInvalid, "video.shadow_atlas_invalid", ProbeArm::ArmedLog},
    {ProbeId::kTactilityThemeMismatch, "video.tactility_theme_mismatch", ProbeArm::ArmedLog},
    {ProbeId::kResultExpectFail, "result.expect_fail", ProbeArm::ArmedLog},
    {ProbeId::kLockdepAssertHeldFailed, "sync.lockdep_assert_held_failed", ProbeArm::ArmedLog},
    {ProbeId::kHungTaskDetected, "diag.hung_task_detected", ProbeArm::ArmedLog},
    {ProbeId::kKernelStackDeepUsage, "mm.kernel_stack_deep_usage", ProbeArm::ArmedLog},
    {ProbeId::kUserStackGuardHit, "mm.user_stack_guard_hit", ProbeArm::ArmedLog},
    {ProbeId::kElfUnwindSmpNoise, "loader.elf_unwind_smp_noise", ProbeArm::ArmedLog},
    {ProbeId::kTscCalibrationFailed, "time.tsc_calibration_failed", ProbeArm::ArmedLog},
    {ProbeId::kIrqDrainTimeout, "arch.irq_drain_timeout", ProbeArm::ArmedLog},
    {ProbeId::kUserGsBaseRefused, "sched.user_gs_base_refused", ProbeArm::ArmedLog},
    {ProbeId::kSmpApRefused, "arch.smp_ap_refused", ProbeArm::ArmedLog},
    {ProbeId::kBootSlotEspUnselected, "fs.boot_slot_esp_unselected", ProbeArm::ArmedLog},
    {ProbeId::kIommuDmaFault, "iommu.dma_fault", ProbeArm::ArmedLog},
    {ProbeId::kAsReleaseStalled, "mm.as_release_stalled", ProbeArm::ArmedLog},
};
static_assert(sizeof(kProbeTable) / sizeof(kProbeTable[0]) == static_cast<u64>(ProbeId::kCount),
              "kProbeTable size must match ProbeId::kCount — add a row for every enum entry");

// ArmedSuspend is refused by ProbeSetArm (see probes.h); no default may use it.
constexpr bool NoDefaultArmedSuspend()
{
    for (const ProbeRow& row : kProbeTable)
    {
        if (row.default_arm == ProbeArm::ArmedSuspend)
            return false;
    }
    return true;
}
static_assert(NoDefaultArmedSuspend(), "kProbeTable: ArmedSuspend is not supported for static probes");

// Live state, indexed by ProbeId. Explicit atomic operations keep qRcmd NMI
// control changes linearizable with the interrupted path and preserve every
// per-probe fire count on SMP. The arm byte stays the disarmed fast path.
u8 g_probe_arm[static_cast<u64>(ProbeId::kCount)] = {};
u64 g_probe_fires[static_cast<u64>(ProbeId::kCount)] = {};
constinit u64 g_boot_selftest_fail_count = 0;

// Per-fire timeline ring. Tracks the LAST kProbeRingSlots fires
// across all probes (not just per-probe-counter). Each panic dump
// reads this back out so an investigator can see which probes
// fired in the seconds before the crash. Newest-first walk.
//
// Slot layout: (tick, caller_rip, value, probe_id, cpu_id, valid).
// Slot is filled lock-free via an atomic counter — collisions are
// impossible because the counter is monotonic and the slot index
// is unique per writer.
inline constexpr u32 kProbeRingSlots = 32;
struct ProbeRingEntry
{
    u64 tick;
    u64 caller_rip;
    u64 value;
    u16 probe_id;
    u16 cpu_id;
    u32 valid;
};
alignas(64) constinit ProbeRingEntry g_probe_ring[kProbeRingSlots] = {};
constinit u64 g_probe_ring_counter = 0;

} // namespace

void ProbeInit()
{
    for (const ProbeRow& row : kProbeTable)
    {
        __atomic_store_n(&g_probe_arm[static_cast<u64>(row.id)], static_cast<u8>(row.default_arm), __ATOMIC_RELEASE);
        __atomic_store_n(&g_probe_fires[static_cast<u64>(row.id)], 0u, __ATOMIC_RELAXED);
    }
    KLOG_INFO("debug/probes", "probe subsystem online");
}

void ProbeFire(ProbeId id, u64 caller_rip, u64 value)
{
    const u64 idx = static_cast<u64>(id);
    if (idx >= static_cast<u64>(ProbeId::kCount))
        return;
    if (id == ProbeId::kBootSelftestFail)
    {
        __atomic_fetch_add(&g_boot_selftest_fail_count, 1u, __ATOMIC_RELAXED);
    }
    // Fast path: disarmed probe is a 1-byte load + compare + ret.
    // Before ProbeInit the zero-filled arm byte is Disarmed, so the same
    // atomic comparison remains the complete early-boot fast path.
    const ProbeArm arm = static_cast<ProbeArm>(__atomic_load_n(&g_probe_arm[idx], __ATOMIC_ACQUIRE));
    if (arm == ProbeArm::Disarmed)
        return;
    // Armed — count + log. The table is in ProbeId order (enforced
    // by the static_assert above) so the name is a direct index.
    __atomic_fetch_add(&g_probe_fires[idx], 1u, __ATOMIC_RELAXED);
    // Timeline ring entry. Cheap (one xadd + 4 stores) — adds
    // ~20 cycles on the armed-fire path; the disarmed fast path
    // is unaffected. Tick lookup uses TickCount() which is a
    // single u64 load.
    {
        const u64 ridx = __atomic_fetch_add(&g_probe_ring_counter, 1, __ATOMIC_RELAXED) % kProbeRingSlots;
        ProbeRingEntry* re = &g_probe_ring[ridx];
        __atomic_store_n(&re->valid, 0u, __ATOMIC_RELEASE);
        re->tick = ::duetos::time::TickCount();
        re->caller_rip = caller_rip;
        re->value = value;
        re->probe_id = static_cast<u16>(idx);
        re->cpu_id = 0; // SMP slice fills via CurrentCpu()->cpu_id once probes can call into cpu/percpu.h
        __atomic_store_n(&re->valid, 1u, __ATOMIC_RELEASE);
    }
    const char* name = kProbeTable[idx].name;
    if (value != 0)
    {
        KLOG_INFO_2V("debug/probes", name, "rip", caller_rip, "val", value);
    }
    else
    {
        KLOG_INFO_V("debug/probes", name, caller_rip);
    }
}

bool ProbeSetArm(ProbeId id, ProbeArm arm)
{
    const u64 idx = static_cast<u64>(id);
    if (idx >= static_cast<u64>(ProbeId::kCount))
        return false;
    // GAP: suspend-on-hit for static probes — a probe is a plain call site
    // with no TrapFrame*, so it cannot park the task the way a breakpoint
    // does. Refuse the state instead of accepting it and only logging.
    // Revisit once a plain kernel call can park on a WaitQueue; until then
    // `b duetos::debug::ProbeFire` in GDB is the stop-on-hit path.
    if (arm != ProbeArm::Disarmed && arm != ProbeArm::ArmedLog)
        return false;
    __atomic_store_n(&g_probe_arm[idx], static_cast<u8>(arm), __ATOMIC_RELEASE);
    return true;
}

ProbeId ProbeByName(const char* name)
{
    if (name == nullptr)
        return ProbeId::kCount;
    for (const ProbeRow& row : kProbeTable)
    {
        if (duetos::core::StrEqual(row.name, name))
            return row.id;
    }
    return ProbeId::kCount;
}

u64 ProbeRingTotalFires()
{
    return __atomic_load_n(&g_probe_ring_counter, __ATOMIC_RELAXED);
}

u32 ProbeRingWalk(bool (*cb)(const ProbeRingFrame& f, void* ctx), void* ctx)
{
    if (cb == nullptr)
        return 0;
    const u64 total = ProbeRingTotalFires();
    if (total == 0)
        return 0;
    const u64 newest = (total - 1) % kProbeRingSlots;
    u32 visited = 0;
    for (u32 i = 0; i < kProbeRingSlots; ++i)
    {
        const u64 idx = (newest + kProbeRingSlots - i) % kProbeRingSlots;
        const ProbeRingEntry* e = &g_probe_ring[idx];
        if (__atomic_load_n(&e->valid, __ATOMIC_ACQUIRE) == 0)
            continue;
        ProbeRingFrame f;
        f.tick = e->tick;
        f.caller_rip = e->caller_rip;
        f.value = e->value;
        f.probe_id = e->probe_id;
        f.cpu_id = e->cpu_id;
        ++visited;
        if (!cb(f, ctx))
            break;
    }
    return visited;
}

u64 ProbeList(ProbeInfo* out, u64 cap)
{
    if (out == nullptr)
        return 0;
    const u64 n = static_cast<u64>(ProbeId::kCount);
    const u64 lim = (cap < n) ? cap : n;
    for (u64 i = 0; i < lim; ++i)
    {
        out[i].id = kProbeTable[i].id;
        out[i].name = kProbeTable[i].name;
        out[i].arm = static_cast<ProbeArm>(__atomic_load_n(&g_probe_arm[i], __ATOMIC_ACQUIRE));
        out[i].fire_count = __atomic_load_n(&g_probe_fires[i], __ATOMIC_RELAXED);
    }
    return lim;
}

u64 BootSelftestFailCount()
{
    return __atomic_load_n(&g_boot_selftest_fail_count, __ATOMIC_ACQUIRE);
}

} // namespace duetos::debug
