#include "power/suspend.h"

#include "acpi/acpi.h"
#include "acpi/acpi_sci.h"
#if defined(DUETOS_HOST_TEST) && defined(_MSC_VER) && !defined(__clang__)
namespace duetos::arch
{
struct AcpiWakeContext
{
    u64 tss_rsp0;
    u32 resume_count;
};
AcpiWakeContext& AcpiWakeContextGet();
bool AcpiWakeArm();
extern "C" u32 AcpiSuspendEnter(AcpiWakeContext* ctx, void (*enter_sleep)());
u64 TssCurrentRsp0();
} // namespace duetos::arch
#else
#include "arch/x86_64/acpi_wakeup.h"
#include "arch/x86_64/gdt.h"
#endif
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/fpu.h"
#include "arch/x86_64/pat.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/timer.h"
#include "cpu/percpu.h"
#include "mm/vdso_vvar.h"
#include "sched/sched.h"
#include "time/timekeeper.h"
#endif
#include "core/panic.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "log/klog.h"
#include "arch/x86_64/smp.h"

namespace duetos::power
{

#if defined(DUETOS_HOST_TEST)
namespace
{
void HostTestInitOrStartTimer() {}

using HostSmpPrepareFn = bool (*)();
using HostSmpResumeFn = u32 (*)();
using HostSmpParkedCountFn = u32 (*)();

constinit HostSmpPrepareFn g_host_smp_prepare = nullptr;
constinit HostSmpResumeFn g_host_smp_resume = nullptr;
constinit HostSmpParkedCountFn g_host_smp_parked_count = nullptr;
constinit bool g_host_fadt_present = false;
constinit u32 g_host_fadt_flags = 0u;
} // namespace
#endif

namespace
{

// Participant tables. Small fixed arrays rather than a linked list:
// registration happens once at boot from a handful of call sites, and
// a kernel allocation in this path would be one more thing that can
// fail at the worst moment. Those call sites are on several tasks (boot,
// i2c-hid, heartbeat, env-monitor), so PowerSuspendRegister is lock-free:
// `name` claims a slot, `resume` marks it filled, and g_participant_count
// covers only filled slots. The suspend path reads [0, count).
constexpr u32 kMaxParticipants = 16;
constexpr u32 kMaxVetoes = 16;

struct Participant
{
    const char* name;
    SuspendVerdict (*prepare)();
    void (*resume)();
};

struct Veto
{
    const char* name;
    const char* reason;
    VetoScope scope;
};

constinit Participant g_participants[kMaxParticipants]{};
constinit u32 g_participant_count = 0;
constinit Veto g_vetoes[kMaxVetoes]{};
constinit u32 g_veto_count = 0;

// Sticky overflow latches (fail closed): a veto PowerSuspendVeto could not
// store still refuses every mode it covered. `g_veto_overflow` refuses S3
// (any dropped veto); `g_veto_overflow_all_modes` also refuses S0ix (a
// dropped AllModes veto). Boot-time registration only, like g_veto_count.
constinit bool g_veto_overflow = false;
constinit bool g_veto_overflow_all_modes = false;
constexpr const char* kVetoOverflowName = "veto-table-overflow";
constinit S0ixStateMachine g_s0ix_machine{};

// Pre-prepare storage flush (PowerSuspendSetStorageFlush) and the name of
// whatever refused the last attempt (PowerSuspendLastRefuser). Both point
// at boot-installed functions / static strings; accessed atomically so a
// UI reader on another CPU never sees a torn pointer.
constinit SuspendStorageFlushFn g_storage_flush = nullptr;
constinit const char* g_last_refuser = nullptr;

void SetLastRefuser(const char* name)
{
    __atomic_store_n(&g_last_refuser, name, __ATOMIC_RELEASE);
}

// Commit in-RAM filesystem state and device write caches BEFORE any
// participant prepare runs: the storage prepares take their devices
// offline, so a flush issued after them would fail. A suspend that never
// wakes (battery dies in S3) then loses nothing that reached RAM first.
void FlushStorageBeforePrepare()
{
    const SuspendStorageFlushFn flush = __atomic_load_n(&g_storage_flush, __ATOMIC_ACQUIRE);
    if (flush != nullptr)
        (void)flush();
}

#if defined(DUETOS_HOST_TEST)
bool HostDefaultS0ixDsm(const Lps0DsmCall& call, void*)
{
    return call.valid;
}

S0ixIdleWakeResult HostDefaultS0ixIdle(const MwaitPlan& plan, u32 armed_wake_mask, u32 /*retry_idx*/, void*)
{
    S0ixIdleWakeResult res{};
    res.elapsed_ns = 1000000ULL;
    res.pc10_delta_ns = plan.pc10_capable ? 900000ULL : 0ULL;
    res.wake_sources = S0ixSanitizeWakeMask(armed_wake_mask);
    res.hardware_error = false;
    return res;
}

const S0ixPlatformHooks g_host_default_s0ix_hooks{
    &HostDefaultS0ixDsm,
    &HostDefaultS0ixIdle,
    nullptr,
    nullptr,
};
#endif

// The S3 SLP_TYP values, resolved once per attempt. Never cached
// across attempts as a "0 means absent" pair — absence is carried by
// the bool return of AcpiSleepTypeFor, because SLP_TYP 0 is legal.
constinit u8 g_s3_typa = 0;
constinit u8 g_s3_typb = 0;

// Written by the trampoline-side context; read after resume to prove
// we came back the way we think we did.
u32 ResumeCount()
{
    return arch::AcpiWakeContextGet().resume_count;
}

// --- Platform participants -----------------------------------------
// These are the pieces the orchestrator itself owns rather than a
// driver: without a working UART there is no resume proof to read, and
// without the PS/2 controller the machine comes back deaf.

void ResumeSerial()
{
    arch::SerialInit();
}

// One participant for both PS/2 devices: S0ix and a rolled-back suspend resume
// in reverse order, and the keyboard's start-up switches the mouse port off.
SuspendVerdict PreparePs2()
{
    drivers::input::Ps2InputSuspend();
    return SuspendVerdict::Ready;
}

void ResumePs2()
{
    drivers::input::Ps2InputResume();
}

// Re-establish the interrupt controllers and time sources the CPU lost
// with its power. Runs before any device resume callback: those may
// log, and klog timestamps come from the tick.
//
// Each Resume variant re-PROGRAMS the controller registers (which
// the platform reset wiped) WITHOUT calling mm::MapMmio: the MMIO
// pointers cached at first boot survive S3 in RAM. This was the
// arena-leak bug: the Init functions both mapped AND programmed,
// so every S3 cycle leaked bump-allocator space and stranded the
// old VA.
void ResumePlatform()
{
#if !defined(DUETOS_HOST_TEST)
    // S3 resets XCR0 to x87-only while AcpiWakeResume64 restores CR4.OSXSAVE;
    // re-enable XCR0 before any preemptive timer switch invokes XRSTOR.
    arch::FpuInitAp();
    // S3 resets IA32_PAT. The APs get theirs back from their bring-up steps.
    arch::PatApplyToThisCpu();
#endif
    arch::LapicResume();
    arch::IoApicResume();
    arch::HpetResume();
#if !defined(DUETOS_HOST_TEST)
    // HpetResume ran TimekeeperResume (clocks rebased, sleep credited). The
    // Linux vDSO TSC page still holds the pre-sleep tsc_base, which the
    // restarted TSC never reaches: re-anchor it so vDSO CLOCK_MONOTONIC
    // continues and CLOCK_REALTIME advances by the time asleep.
    mm::VvarResumeRebase(time::MonotonicNs(), time::BoottimeLastSleepNs());
    arch::TimerInit();
    arch::LapicTimerStartOnCurrent();
#else
    HostTestInitOrStartTimer();
#endif
}

// Collect verdicts in registration order. If participant `i` refuses, roll
// back every already-prepared participant `0..i-1` in reverse order so no
// driver is left stranded offline after a refused suspend attempt. Returns
// the first refusing participant's name, or nullptr when all are ready.
const char* CollectVerdicts()
{
    for (u32 i = 0; i < g_participant_count; ++i)
    {
        if (g_participants[i].prepare == nullptr)
            continue;
        if (g_participants[i].prepare() != SuspendVerdict::Ready)
        {
            for (u32 k = i; k > 0; --k)
                g_participants[k - 1].resume();
            return g_participants[i].name;
        }
    }
    return nullptr;
}

void RollbackPreparedParticipants()
{
    for (u32 k = g_participant_count; k > 0; --k)
        g_participants[k - 1].resume();
}

bool PrepareApsForSuspend()
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_smp_prepare != nullptr)
        return g_host_smp_prepare();
    return arch::SmpCpusOnline() <= 1;
#else
    return arch::SmpPrepareApsForSuspend();
#endif
}

u32 ResumeApsAfterS3()
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_smp_resume != nullptr)
        return g_host_smp_resume();
    return 0;
#else
    return arch::SmpResumeApsAfterS3();
#endif
}

u32 ParkedApCount()
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_smp_parked_count != nullptr)
        return g_host_smp_parked_count();
    return 0;
#else
    return arch::SmpS3ParkedApCount();
#endif
}

void RecordSmpWakeCycle(u32 parked, u32 resumed)
{
#if !defined(DUETOS_HOST_TEST)
    arch::AcpiWakeRecordSmpCycle(parked, resumed);
#else
    (void)parked;
    (void)resumed;
#endif
}

#if !defined(DUETOS_HOST_TEST)
// Pin the calling task onto BSP (CPU 0) for the full duration of an S3
// suspend/resume attempt and restore its original affinity mask on every
// return path. Without this, an unpinned caller executing on an AP would
// target its own CPU inside SmpPrepareApsForSuspend() and self-deadlock.
class ScopedBspAffinityPin
{
  public:
    ScopedBspAffinityPin()
    {
        task_ = sched::CurrentTask();
        if (task_ == nullptr)
        {
            cpu::PerCpu* self = cpu::CurrentCpu();
            pinned_to_bsp_ = (self == nullptr || arch::SmpS3CallerIsBsp(self->cpu_id));
            return;
        }
        saved_mask_ = sched::SchedGetAffinityMask(task_);
        has_saved_mask_ = (saved_mask_ != 0u);
        if (!sched::SchedSetAffinityMask(task_, 1u))
        {
            pinned_to_bsp_ = false;
            return;
        }
        constexpr u32 kMaxMigrateYields = 256u;
        for (u32 iter = 0; iter < kMaxMigrateYields; ++iter)
        {
            cpu::PerCpu* self = cpu::CurrentCpu();
            if (self != nullptr && arch::SmpS3CallerIsBsp(self->cpu_id))
            {
                pinned_to_bsp_ = true;
                return;
            }
            sched::SchedYield();
        }
        cpu::PerCpu* self = cpu::CurrentCpu();
        pinned_to_bsp_ = (self != nullptr && arch::SmpS3CallerIsBsp(self->cpu_id));
    }

    ~ScopedBspAffinityPin()
    {
        if (task_ != nullptr && has_saved_mask_)
        {
            (void)sched::SchedSetAffinityMask(task_, saved_mask_);
        }
    }

    ScopedBspAffinityPin(const ScopedBspAffinityPin&) = delete;
    ScopedBspAffinityPin& operator=(const ScopedBspAffinityPin&) = delete;

    bool IsOnBsp() const { return pinned_to_bsp_; }

  private:
    sched::Task* task_ = nullptr;
    u32 saved_mask_ = 0u;
    bool has_saved_mask_ = false;
    bool pinned_to_bsp_ = false;
};
#endif

// The C callback AcpiSuspendEnter invokes once the CPU context is
// safely stored. Everything past this point is unrecoverable if it
// throws a fault, so it does exactly two things.
void EnterSleepWrite()
{
    acpi::AcpiSleepWriteControl(g_s3_typa, g_s3_typb);
}

} // namespace

const char* SuspendOutcomeName(SuspendOutcome o)
{
    switch (o)
    {
    case SuspendOutcome::Cycled:
        return "cycled";
    case SuspendOutcome::NoAcpiSleepState:
        return "no-acpi-s3-package";
    case SuspendOutcome::NoWakingVector:
        return "no-waking-vector";
    case SuspendOutcome::DeviceRefused:
        return "device-refused";
    case SuspendOutcome::MultipleCpusOnline:
        return "multiple-cpus-online";
    case SuspendOutcome::PlatformDeclined:
        return "platform-declined";
    }
    return "unknown";
}

bool PowerSuspendRegister(const char* name, SuspendVerdict (*prepare)(), void (*resume)())
{
    if (name == nullptr || resume == nullptr)
        return false;
    u32 slot = 0;
    for (; slot < kMaxParticipants; ++slot)
    {
        const char* unclaimed = nullptr;
        if (__atomic_compare_exchange_n(&g_participants[slot].name, &unclaimed, name, false, __ATOMIC_SEQ_CST,
                                        __ATOMIC_SEQ_CST))
            break;
    }
    if (slot == kMaxParticipants)
    {
        KLOG_WARN_S("power/suspend", "participant table full — driver not registered", "name", name);
        return false;
    }
    g_participants[slot].prepare = prepare;
    __atomic_store_n(&g_participants[slot].resume, resume, __ATOMIC_SEQ_CST);
    // Publish filled slots in order, and return only when this one is
    // published: the caller relies on its hooks from here on (the watchdog
    // starts its timer next). A lower slot that another task is still filling
    // holds this up for the few instructions that task needs.
    for (;;)
    {
        u32 count = __atomic_load_n(&g_participant_count, __ATOMIC_SEQ_CST);
        if (count > slot)
            return true;
        if (__atomic_load_n(&g_participants[count].resume, __ATOMIC_SEQ_CST) == nullptr)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
            continue;
        }
        (void)__atomic_compare_exchange_n(&g_participant_count, &count, count + 1u, false, __ATOMIC_SEQ_CST,
                                          __ATOMIC_SEQ_CST);
    }
}

bool PowerSuspendVeto(const char* name, const char* reason, VetoScope scope)
{
    if (name == nullptr || reason == nullptr)
        return false;
    if (g_veto_count >= kMaxVetoes)
    {
        // A dropped veto must not silently ALLOW a suspend that should
        // have been refused: latch the overflow so the gate still refuses.
        KLOG_ERROR_S("power/suspend", "veto table full -- overflow latched, suspend refused", "name", name);
        g_veto_overflow = true;
        if (scope == VetoScope::AllModes)
            g_veto_overflow_all_modes = true;
        return false;
    }
    g_vetoes[g_veto_count++] = Veto{name, reason, scope};
    return true;
}

void PowerSuspendSetStorageFlush(SuspendStorageFlushFn fn)
{
    __atomic_store_n(&g_storage_flush, fn, __ATOMIC_RELEASE);
}

const char* PowerSuspendLastRefuser()
{
    return __atomic_load_n(&g_last_refuser, __ATOMIC_ACQUIRE);
}

FadtS0ixCapabilities PowerProbeFadtS0ix()
{
#if defined(DUETOS_HOST_TEST)
    FadtS0ixCapabilities caps{};
    if (!g_host_fadt_present)
        return caps;
    caps.valid = true;
    caps.raw_flags = g_host_fadt_flags;
    caps.hw_reduced_acpi = (g_host_fadt_flags & kFadtFlagHwReducedAcpi) != 0u;
    caps.low_power_s0_idle_capable = (g_host_fadt_flags & kFadtFlagLowPowerS0IdleCapable) != 0u;
    return caps;
#else
    u64 fadt_phys = 0ULL;
    u32 fadt_len = 0u;
    if (!acpi::AcpiFindTablePhys("FACP", &fadt_phys, &fadt_len) || fadt_phys == 0ULL || fadt_len < kFadtMinFlagsLength)
    {
        return FadtS0ixCapabilities{};
    }
    const auto* fadt_bytes = static_cast<const u8*>(acpi::AcpiMapTable(fadt_phys, kFadtMinFlagsLength));
    return DecodeFadtS0ixCapabilities(fadt_bytes, kFadtMinFlagsLength);
#endif
}

SuspendMode PowerSuspendModeProbe()
{
    u8 typa = 0;
    u8 typb = 0;
    const bool has_s3 = acpi::AcpiSleepTypeFor(3, &typa, &typb);
    const bool has_facs = (acpi::FacsAddress() != 0ULL);
    const FadtS0ixCapabilities s0ix = PowerProbeFadtS0ix();
    return ClassifySuspendMode(has_s3, has_facs, s0ix.low_power_s0_idle_capable);
}

SuspendOutcome PowerSuspendCheck(SuspendMode* out_mode)
{
    const bool vetoed = g_veto_count != 0 || g_veto_overflow;
    if (vetoed && out_mode == nullptr)
        return SuspendOutcome::DeviceRefused;

    u8 typa = 0;
    u8 typb = 0;
    const bool has_s3 = acpi::AcpiSleepTypeFor(3, &typa, &typb);
    const bool has_facs = (acpi::FacsAddress() != 0ULL);
    if (out_mode != nullptr)
    {
        const FadtS0ixCapabilities s0ix = PowerProbeFadtS0ix();
        *out_mode = ClassifySuspendMode(has_s3, has_facs, s0ix.low_power_s0_idle_capable);
    }

    if (vetoed)
        return SuspendOutcome::DeviceRefused;
    if (!has_s3)
        return SuspendOutcome::NoAcpiSleepState;
    if (!has_facs)
        return SuspendOutcome::NoWakingVector;
    return SuspendOutcome::Cycled;
}

SuspendOutcome PowerSuspendToRam()
{
    SetLastRefuser(nullptr);
    const SuspendOutcome gate = PowerSuspendCheck();
    if (gate != SuspendOutcome::Cycled)
    {
        KLOG_WARN_S("power/suspend", "suspend refused", "reason", SuspendOutcomeName(gate));
        if (gate == SuspendOutcome::DeviceRefused)
        {
            // S3 refuses on a veto of any scope; name the first one.
            SetLastRefuser(g_veto_count != 0 ? g_vetoes[0].name : kVetoOverflowName);
            PowerSuspendReport();
        }
        return gate;
    }

    if (!acpi::AcpiSleepTypeFor(3, &g_s3_typa, &g_s3_typb))
        return SuspendOutcome::NoAcpiSleepState;

    FlushStorageBeforePrepare();

#if !defined(DUETOS_HOST_TEST)
    // Migrate and pin the caller onto BSP (CPU 0) before quiescing drivers or
    // parking APs; restores the caller's original affinity on every exit path.
    ScopedBspAffinityPin bsp_pin;
    if (!bsp_pin.IsOnBsp())
    {
        KLOG_WARN("power/suspend", "suspend refused: caller failed to migrate onto BSP");
        return SuspendOutcome::MultipleCpusOnline;
    }
#endif

    const char* refuser = CollectVerdicts();
    if (refuser != nullptr)
    {
        SetLastRefuser(refuser);
        KLOG_WARN_S("power/suspend", "suspend refused by driver", "name", refuser);
        return SuspendOutcome::DeviceRefused;
    }

    // Arm last, so a refusal above never leaves a live waking vector
    // pointing at a trampoline we then never enter. If arming fails,
    // resume all prepared participants before returning.
    if (!arch::AcpiWakeArm())
    {
        RollbackPreparedParticipants();
        return SuspendOutcome::NoWakingVector;
    }

    // Park and quiesce all online APs before entering S3. On timeout,
    // SmpPrepareApsForSuspend fails closed (recovering any AP that already
    // parked) and we roll back every prepared driver participant.
    if (!PrepareApsForSuspend())
    {
        RollbackPreparedParticipants();
        KLOG_WARN("power/suspend", "suspend refused: failed to park online APs");
        return SuspendOutcome::MultipleCpusOnline;
    }
    const u32 parked_aps = ParkedApCount();

    // Give firmware its §7 sleep-prep methods before the SLP_TYP
    // write. On QEMU these are absent; on a real laptop the EC will
    // not honour S3 without them.
    acpi::AcpiRunSleepPrep(3);

#if !defined(DUETOS_HOST_TEST)
    // CLOCK_BOOTTIME: sample the RTC now (APs parked); the TimekeeperResume
    // inside ResumePlatform credits the difference.
    time::TimekeeperSuspend();
    // A power-button press that wakes S3 stays latched in PM1 STS until the
    // SCI is serviced after popfq. Capture it as the wake cause so env-monitor
    // does not turn it into a shutdown (End below acks it on both paths).
    acpi::AcpiSciBeginWakeCapture(/*capture_pwrbtn=*/true, /*arm_rtc=*/false);
#endif
    const u32 resumes_before = ResumeCount();

    // Structural sentinel: the harness greps for this to know when to
    // deliver the wake event, so it is raw serial, not klog — it has
    // to survive whatever log level the operator picked, and the tick
    // that timestamps klog is about to stop.
    arch::SerialWrite("[suspend] entering S3\n");

    u64 flags = 0;
#if !defined(DUETOS_HOST_TEST)
    asm volatile("pushfq; pop %0; cli" : "=r"(flags)::"memory");
    // Last vDSO MONOTONIC value user space can have seen (IRQs off, APs
    // parked): ResumePlatform's VvarResumeRebase never re-anchors below it.
    mm::VvarSuspendSample();
#else
    (void)flags;
#endif

    arch::AcpiWakeContextGet().tss_rsp0 = arch::TssCurrentRsp0();
    const u32 slept = arch::AcpiSuspendEnter(&arch::AcpiWakeContextGet(), &EnterSleepWrite);

    if (slept == 0)
    {
        // The SLP_TYP write returned. Resume every participant that
        // quiesced in CollectVerdicts, restore interrupts so INIT-SIPI
        // delays advance ticks, then bring parked APs back online.
        RollbackPreparedParticipants();
#if !defined(DUETOS_HOST_TEST)
        asm volatile("push %0; popfq" ::"r"(flags) : "memory", "cc");
        (void)acpi::AcpiSciEndWakeCapture();
#endif
        const u32 resumed_aps = ResumeApsAfterS3();
        RecordSmpWakeCycle(parked_aps, resumed_aps);
        arch::SerialWrite("[suspend] S3 declined by platform\n");
        return SuspendOutcome::PlatformDeclined;
    }

    // --- We are on the far side of the power transition. -----------
    // Interrupts are off (the restored RFLAGS carries the pre-cli
    // state, but the trampoline path never re-enabled them). The
    // platform must come back before anything else can log.
    ResumePlatform();

    for (u32 i = 0; i < g_participant_count; ++i)
        g_participants[i].resume();

#if !defined(DUETOS_HOST_TEST)
    asm volatile("push %0; popfq" ::"r"(flags) : "memory", "cc");
    (void)acpi::AcpiSciEndWakeCapture();
#endif

    // Bring every AP that was parked before S3 back online via INIT-SIPI-SIPI
    // now that BSP LAPIC/timer/serial and interrupts are live again.
    const u32 resumed_aps = ResumeApsAfterS3();
    RecordSmpWakeCycle(parked_aps, resumed_aps);

    const u32 resumes_after = ResumeCount();
    {
#if !defined(DUETOS_HOST_TEST)
        arch::SerialLineGuard guard;
#endif
        arch::SerialWrite("[suspend] resumed from S3 resume_count=");
        arch::SerialWriteHex(resumes_after);
        arch::SerialWrite("\n");
    }
#if !defined(DUETOS_HOST_TEST)
    KLOG_DEBUG_V("power/suspend", "S3 sleep credited to CLOCK_BOOTTIME, ns", time::BoottimeLastSleepNs());
#endif

    // The resume counter is incremented by the wake trampoline itself.
    // If it did not move we did not come back the way we think we did,
    // and every conclusion drawn from "slept == 1" is unsafe.
    if (resumes_after == resumes_before)
    {
        core::Panic("power/suspend", "resumed without the wake trampoline incrementing resume_count");
    }
    return SuspendOutcome::Cycled;
}

S0ixState PowerS0ixState()
{
    return g_s0ix_machine.State();
}

S0ixResidencyStats PowerS0ixStats()
{
    return g_s0ix_machine.Stats();
}

void PowerS0ixConfigure(const S0ixConfig& cfg)
{
    g_s0ix_machine.Configure(cfg);
}

bool PowerS0ixSetWakeMask(u32 wake_mask)
{
    return g_s0ix_machine.SetWakeMask(wake_mask);
}

bool PowerS0ixRegisterDevice(const char* name, S0ixDeviceVerdict (*quiesce)(void* ctx), void (*resume)(void* ctx),
                             void* ctx)
{
    return g_s0ix_machine.RegisterDevice(name, quiesce, resume, ctx);
}

bool PowerS0ixVeto(const char* name, const char* reason)
{
    return g_s0ix_machine.RegisterVeto(name, reason);
}

S0ixOutcome PowerEnterS0ix(u32 wake_mask, const S0ixPlatformHooks* hooks, u32 idle_budget_ms)
{
    SetLastRefuser(nullptr);
    if (g_s0ix_machine.State() != S0ixState::Active)
    {
        KLOG_WARN_S("power/s0ix", "S0ix transition did not complete", "outcome",
                    S0ixOutcomeName(S0ixOutcome::InvalidState));
        return S0ixOutcome::InvalidState;
    }

    const SuspendMode mode = PowerSuspendModeProbe();
    const FadtS0ixCapabilities caps = PowerProbeFadtS0ix();
    const bool s0ix_capable = (mode != SuspendMode::Unsupported) && caps.valid && caps.low_power_s0_idle_capable;
    if (!s0ix_capable)
    {
        KLOG_WARN_S("power/s0ix", "S0ix transition did not complete", "outcome",
                    S0ixOutcomeName(S0ixOutcome::Unsupported));
        return S0ixOutcome::Unsupported;
    }

    const u32 effective_mask = (wake_mask == kS0ixUseConfiguredWakeMask) ? g_s0ix_machine.WakeMask() : wake_mask;
    if (S0ixSanitizeWakeMask(effective_mask) == kS0ixWakeNone)
    {
        KLOG_WARN_S("power/s0ix", "S0ix transition did not complete", "outcome",
                    S0ixOutcomeName(S0ixOutcome::NoWakeSources));
        return S0ixOutcome::NoWakeSources;
    }

#if !defined(DUETOS_HOST_TEST)
    const S0ixPlatformHooks& active_hooks = (hooks != nullptr) ? *hooks : S0ixDefaultKernelHooks();
#else
    const S0ixPlatformHooks& active_hooks = (hooks != nullptr) ? *hooks : g_host_default_s0ix_hooks;
#endif

    // Honor permanent all-mode PowerSuspendVeto entries before preparing
    // any driver. S3-only vetoes describe state lost with device power;
    // S0ix keeps every device in D0, so they do not apply here. An
    // all-mode veto the full table dropped still refuses.
    if (g_veto_overflow_all_modes)
    {
        SetLastRefuser(kVetoOverflowName);
        g_s0ix_machine.RecordExternalVeto(kVetoOverflowName, 0u);
        KLOG_WARN_S("power/s0ix", "S0ix refused by suspend veto", "name", kVetoOverflowName);
        return S0ixOutcome::DeviceVetoed;
    }
    for (u32 v = 0u; v < g_veto_count; ++v)
    {
        if (g_vetoes[v].scope != VetoScope::AllModes)
            continue;
        SetLastRefuser(g_vetoes[v].name);
        g_s0ix_machine.RecordExternalVeto(g_vetoes[v].name, 0u);
        KLOG_WARN_S("power/s0ix", "S0ix refused by suspend veto", "name", g_vetoes[v].name);
        return S0ixOutcome::DeviceVetoed;
    }

    // Honor S0ix-specific permanent vetoes before running driver prepare callbacks.
    if (g_s0ix_machine.VetoCount() != 0u)
    {
        const S0ixOutcome vetoed = g_s0ix_machine.RunCycle(true, effective_mask, active_hooks, idle_budget_ms);
        KLOG_WARN_S("power/s0ix", "S0ix transition did not complete", "outcome", S0ixOutcomeName(vetoed));
        return vetoed;
    }

    FlushStorageBeforePrepare();

    // Run registered PowerSuspendRegister prepare callbacks in registration order.
    // On any Refuse verdict, roll back already-prepared participants in strict
    // reverse order and abort cleanly before touching LPS0 firmware hooks.
    u32 prepared_count = 0u;
    for (u32 i = 0u; i < g_participant_count; ++i)
    {
        if (g_participants[i].prepare != nullptr)
        {
            if (g_participants[i].prepare() != SuspendVerdict::Ready)
            {
                for (u32 k = prepared_count; k > 0u; --k)
                {
                    g_participants[k - 1u].resume();
                }
                SetLastRefuser(g_participants[i].name);
                g_s0ix_machine.RecordExternalVeto(g_participants[i].name, prepared_count);
                KLOG_WARN_S("power/s0ix", "S0ix refused by driver prepare", "name", g_participants[i].name);
                return S0ixOutcome::DeviceVetoed;
            }
        }
        ++prepared_count;
    }

#if !defined(DUETOS_HOST_TEST)
    // The idle budget becomes a real wake deadline: when RTC wake is armed,
    // program the CMOS alarm to fire when the budget ends (the alarm is
    // whole-second and under 24 h; a shorter or longer budget runs without).
    const u32 budget_ms = (idle_budget_ms != 0u) ? idle_budget_ms : g_s0ix_machine.Config().idle_budget_ms;
    S0ixSetDeepIdleBudgetMs(budget_ms);
    const bool rtc_alarm = (effective_mask & kS0ixWakeRtc) != 0u && budget_ms >= 1000u &&
                           arch::RtcAlarmArmAfterSeconds((budget_ms + 999u) / 1000u);
    S0ixSetDeepIdleRtcAlarmArmed(rtc_alarm);
#endif
    const S0ixOutcome out = g_s0ix_machine.RunCycle(true, effective_mask, active_hooks, idle_budget_ms);
#if !defined(DUETOS_HOST_TEST)
    if (rtc_alarm)
    {
        arch::RtcAlarmDisarm();
    }
    S0ixSetDeepIdleRtcAlarmArmed(false);
#endif

    // Resume all prepared PowerSuspendRegister participants in strict reverse order
    // on every exit path (normal wake, spurious exhaustion, S0ix device veto, or DSM error).
    for (u32 k = prepared_count; k > 0u; --k)
    {
        g_participants[k - 1u].resume();
    }

    if (out != S0ixOutcome::Resumed)
    {
        KLOG_WARN_S("power/s0ix", "S0ix transition did not complete", "outcome", S0ixOutcomeName(out));
    }
    return out;
}

S0ixOutcome PowerEnterS0ixBudgeted(u32 idle_budget_ms, u32 wake_mask, const S0ixPlatformHooks* hooks)
{
    return PowerEnterS0ix(wake_mask, hooks, idle_budget_ms);
}

S0ixOutcome PowerEnterS0ix(const S0ixEnterRequest& req)
{
    return PowerEnterS0ix(req.wake_mask, req.hooks, req.idle_budget_ms);
}

PowerSuspendDispatchResult PowerSuspendSystem(u32 s0ix_idle_budget_ms, u32 s0ix_wake_mask,
                                              const S0ixPlatformHooks* s0ix_hooks)
{
    PowerSuspendDispatchResult res{};
    res.mode = PowerSuspendModeProbe();
    if (res.mode == SuspendMode::S3)
    {
        res.used_s0ix = false;
        res.s3_outcome = PowerSuspendToRam();
        res.succeeded = (res.s3_outcome == SuspendOutcome::Cycled);
        return res;
    }
    if (res.mode == SuspendMode::S0ixReady)
    {
        res.used_s0ix = true;
        res.s0ix_outcome = PowerEnterS0ixBudgeted(s0ix_idle_budget_ms, s0ix_wake_mask, s0ix_hooks);
        res.succeeded = (res.s0ix_outcome == S0ixOutcome::Resumed);
        return res;
    }
    // Neither mode is available. Run the S3 path anyway: its gate is the
    // one source of the precise refusal (a veto, no \_S3 package, or no
    // FACS waking vector), logs it, and prints the veto report. It cannot
    // proceed past the gate, because mode S3 is exactly "\_S3 and FACS".
    res.used_s0ix = false;
    res.s3_outcome = PowerSuspendToRam();
    res.s0ix_outcome = S0ixOutcome::Unsupported;
    res.succeeded = false;
    return res;
}

u32 PowerSuspendParticipantCount()
{
    return g_participant_count;
}

u32 PowerSuspendVetoCount()
{
    return g_veto_count;
}

const char* PowerSuspendVetoNameAt(u32 idx)
{
    return (idx < g_veto_count) ? g_vetoes[idx].name : nullptr;
}

const char* PowerSuspendVetoReasonAt(u32 idx)
{
    return (idx < g_veto_count) ? g_vetoes[idx].reason : nullptr;
}

u32 PowerS0ixWakeMask()
{
    return g_s0ix_machine.WakeMask();
}

u32 PowerS0ixDeviceCount()
{
    return g_s0ix_machine.DeviceCount();
}

u32 PowerS0ixVetoCount()
{
    return g_s0ix_machine.VetoCount();
}

void PowerSuspendReport()
{
    KLOG_INFO_V("power/suspend", "S3 participants", g_participant_count);
    for (u32 i = 0; i < g_participant_count; ++i)
        KLOG_INFO_S("power/suspend", "participant", "name", g_participants[i].name);
    for (u32 i = 0; i < g_veto_count; ++i)
    {
        KLOG_INFO_S("power/suspend", g_vetoes[i].scope == VetoScope::S3Only ? "veto (S3 only)" : "veto (S3 + S0ix)",
                    "name", g_vetoes[i].name);
        KLOG_INFO_S("power/suspend", "veto reason", "reason", g_vetoes[i].reason);
    }
}

void PowerSuspendInit()
{
    // Serial first: it is the only participant whose failure would
    // hide every other participant's failure.
    PowerSuspendRegister("serial", nullptr, &ResumeSerial);
    PowerSuspendRegister("ps2", &PreparePs2, &ResumePs2);
}

void PowerSuspendSelfTest(bool run_live_cycle)
{
    using core::PanicWithValue;

    // Outcome names must all be distinct and non-empty — the shell and
    // the boot log are the only channel a refusal reaches an operator
    // through, and two reasons sharing a name would hide one of them.
    const SuspendOutcome all[] = {
        SuspendOutcome::Cycled,        SuspendOutcome::NoAcpiSleepState,   SuspendOutcome::NoWakingVector,
        SuspendOutcome::DeviceRefused, SuspendOutcome::MultipleCpusOnline, SuspendOutcome::PlatformDeclined,
    };
    for (u32 i = 0; i < sizeof(all) / sizeof(all[0]); ++i)
    {
        const char* a = SuspendOutcomeName(all[i]);
        if (a == nullptr || a[0] == '\0')
            PanicWithValue("power/suspend", "outcome name empty", i);
        for (u32 j = i + 1; j < sizeof(all) / sizeof(all[0]); ++j)
        {
            const char* b = SuspendOutcomeName(all[j]);
            const char* p = a;
            const char* q = b;
            while (*p != '\0' && *p == *q)
            {
                ++p;
                ++q;
            }
            if (*p == '\0' && *q == '\0')
                PanicWithValue("power/suspend", "two outcomes share a name", i);
        }
    }

    // A veto must be BINDING. Register a probe veto, confirm the gate
    // refuses because of it, then withdraw it. If this ever fails, the
    // refusal contract has silently stopped applying and every driver
    // that declared itself unsaveable is being ignored.
    const u32 vetoes_before = g_veto_count;
    if (!PowerSuspendVeto("selftest-probe", "transient veto proving the gate binds"))
        PanicWithValue("power/suspend", "could not register the probe veto", g_veto_count);
    if (PowerSuspendCheck() != SuspendOutcome::DeviceRefused)
        PanicWithValue("power/suspend", "registered veto did not block the gate", g_veto_count);
    g_veto_count = vetoes_before;
    // An S3-only veto must bind the S3 gate exactly like an all-mode one.
    if (!PowerSuspendVeto("selftest-s3only", "transient S3-only veto proving the gate binds", VetoScope::S3Only))
        PanicWithValue("power/suspend", "could not register the S3-only probe veto", g_veto_count);
    if (PowerSuspendCheck() != SuspendOutcome::DeviceRefused)
        PanicWithValue("power/suspend", "S3-only veto did not block the S3 gate", g_veto_count);
    g_veto_count = vetoes_before;
    if (g_veto_count != 0 && PowerSuspendCheck() != SuspendOutcome::DeviceRefused)
        PanicWithValue("power/suspend", "pre-existing veto stopped binding", g_veto_count);

    // Validate SuspendMode names and S0ix FADT bit-21 decoder alongside the
    // outcome table.
    const SuspendMode modes[] = {SuspendMode::Unsupported, SuspendMode::S3, SuspendMode::S0ixReady};
    for (u32 i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i)
    {
        const char* m = SuspendModeName(modes[i]);
        if (m == nullptr || m[0] == '\0')
            PanicWithValue("power/suspend", "suspend mode name empty", i);
    }
    if (ClassifySuspendMode(false, false, true) != SuspendMode::S0ixReady ||
        ClassifySuspendMode(true, true, true) != SuspendMode::S3 ||
        ClassifySuspendMode(false, false, false) != SuspendMode::Unsupported)
    {
        PanicWithValue("power/suspend", "suspend mode classification wrong", 0);
    }

    arch::SerialWrite("[suspend-selftest] PASS (outcome names distinct, veto binding)\n");

#if !defined(DUETOS_HOST_TEST)
    // The S0ix state machine, LPS0 codecs and deep-idle wake attribution
    // are pure (no MWAIT, no AML), so they run here on every boot. Host
    // tests call S0ixSelfTest directly; not every host target links
    // s0ix_state.cpp.
    S0ixSelfTest();
#endif

    if (!run_live_cycle)
        return;

    // Live cycle. This runs from the boot bring-up BEFORE the storage
    // and NIC drivers attach, so no driver that would veto exists yet
    // and no bypass is needed — the gate is consulted for real.
    const SuspendOutcome o = PowerSuspendToRam();

    arch::SerialWrite("[suspend-selftest] live-cycle outcome=");
    arch::SerialWrite(SuspendOutcomeName(o));
    arch::SerialWrite("\n");
}

#if defined(DUETOS_HOST_TEST)
void PowerSuspendResetForHostTest()
{
    for (u32 i = 0; i < kMaxParticipants; ++i)
        g_participants[i] = {};
    for (u32 i = 0; i < kMaxVetoes; ++i)
        g_vetoes[i] = {};
    g_participant_count = 0;
    g_veto_count = 0;
    g_veto_overflow = false;
    g_veto_overflow_all_modes = false;
    g_s3_typa = 0;
    g_s3_typb = 0;
    g_host_smp_prepare = nullptr;
    g_host_smp_resume = nullptr;
    g_host_smp_parked_count = nullptr;
    g_host_fadt_present = false;
    g_host_fadt_flags = 0u;
    g_storage_flush = nullptr;
    g_last_refuser = nullptr;
    g_s0ix_machine.Reset();
}

void PowerSuspendSetFadtFlagsForHostTest(u32 flags, bool present)
{
    g_host_fadt_flags = flags;
    g_host_fadt_present = present;
}

void PowerSuspendSetSmpHooksForHostTest(bool (*prepare)(), u32 (*resume)(), u32 (*parked_count)())
{
    g_host_smp_prepare = prepare;
    g_host_smp_resume = resume;
    g_host_smp_parked_count = parked_count;
}

void PowerResumePlatformForHostTest()
{
    ResumePlatform();
}
#endif

} // namespace duetos::power
