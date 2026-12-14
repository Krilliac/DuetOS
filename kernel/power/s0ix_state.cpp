#include "power/s0ix_state.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"

#if !defined(DUETOS_HOST_TEST)
#include "acpi/acpi_power.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "log/klog.h"
#include "time/timekeeper.h"
#endif

namespace duetos::power
{

namespace
{

#if !defined(DUETOS_HOST_TEST)

alignas(64) u64 g_mwait_monitor_line = 0ULL;

u32 StrLen(const char* s)
{
    u32 n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

bool StrEndsWith(const char* s, const char* suffix)
{
    const u32 ls = StrLen(s);
    const u32 lf = StrLen(suffix);
    if (lf > ls)
    {
        return false;
    }
    for (u32 i = 0u; i < lf; ++i)
    {
        if (s[ls - lf + i] != suffix[i])
        {
            return false;
        }
    }
    return true;
}

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

bool AppendLeaf(char* out, u32 cap, const char* dev, const char* leaf)
{
    u32 w = 0u;
    while (dev[w] != '\0')
    {
        if (w + 1u >= cap)
        {
            return false;
        }
        out[w] = dev[w];
        ++w;
    }
    if (w + 1u >= cap)
    {
        return false;
    }
    out[w++] = '.';
    for (u32 i = 0u; leaf[i] != '\0'; ++i)
    {
        if (w + 1u >= cap)
        {
            return false;
        }
        out[w++] = leaf[i];
    }
    out[w] = '\0';
    return true;
}

// Locate an ACPI Low-Power S0 Idle (`PNP0D80`) device's `_DSM` path if present.
bool FindLps0DsmPath(char* out_path, u32 cap)
{
    const u32 n = acpi::AmlNamespaceCount();
    for (u32 i = 0u; i < n; ++i)
    {
        const acpi::AmlNamespaceEntry* e = acpi::AmlNamespaceEntryAt(i);
        if (e == nullptr || e->kind != acpi::AmlObjectKind::Device)
        {
            continue;
        }
        char hid_path[72];
        if (!AppendLeaf(hid_path, sizeof(hid_path), e->path, "_HID"))
        {
            continue;
        }
        acpi::AmlValue hid{};
        if (!acpi::AmlEvaluate(hid_path, nullptr, 0u, &hid).has_value())
        {
            continue;
        }
        // EISAID("PNP0D80") = 0x800DD041
        constexpr u64 kPnp0d80EisaId = 0x800DD041ULL;
        const bool match =
            (hid.type == acpi::AmlType::Integer && hid.integer == kPnp0d80EisaId) ||
            (hid.type == acpi::AmlType::String && StrEq(reinterpret_cast<const char*>(hid.bytes), "PNP0D80"));
        if (!match)
        {
            continue;
        }
        char dsm_path[72];
        if (AppendLeaf(dsm_path, sizeof(dsm_path), e->path, "_DSM") && acpi::AmlNamespaceFind(dsm_path) != nullptr)
        {
            const u32 len = StrLen(dsm_path);
            if (len + 1u > cap)
            {
                return false;
            }
            for (u32 k = 0u; k <= len; ++k)
            {
                out_path[k] = dsm_path[k];
            }
            return true;
        }
    }
    // Secondary fallback: locate a `_DSM` under a device whose path ends with `.PEPD`.
    for (u32 i = 0u; i < n; ++i)
    {
        const acpi::AmlNamespaceEntry* e = acpi::AmlNamespaceEntryAt(i);
        if (e != nullptr && e->kind == acpi::AmlObjectKind::Method && StrEndsWith(e->path, ".PEPD._DSM"))
        {
            const u32 len = StrLen(e->path);
            if (len + 1u <= cap)
            {
                for (u32 k = 0u; k <= len; ++k)
                {
                    out_path[k] = e->path[k];
                }
                return true;
            }
        }
    }
    return false;
}

bool KernelLps0DsmHook(const Lps0DsmCall& call, void*)
{
    if (!call.valid)
    {
        return false;
    }
    char dsm_path[72];
    if (!FindLps0DsmPath(dsm_path, sizeof(dsm_path)))
    {
        // Firmware advertised FADT LOW_POWER_S0_IDLE_CAPABLE without a PNP0D80
        // _DSM method; treat optional notification as non-fatal no-op.
        return true;
    }

    acpi::AmlValue args[4]{};
    args[0].type = acpi::AmlType::Buffer;
    args[0].len = 16u;
    for (u32 i = 0u; i < 16u; ++i)
    {
        args[0].bytes[i] = call.uuid_bytes[i];
    }
    args[1] = acpi::AmlValue::Int(call.revision_id);
    args[2] = acpi::AmlValue::Int(call.function_index);
    args[3] = acpi::AmlValue::Int(0ULL);

    acpi::AmlValue result{};
    if (!acpi::AmlEvaluate(dsm_path, args, 4u, &result).has_value())
    {
        KLOG_WARN_V("power/s0ix", "LPS0 _DSM evaluation failed for function", call.function_index);
        return false;
    }
    return true;
}

S0ixIdleWakeResult KernelDeepIdleHook(const MwaitPlan& plan, u32 armed_wake_mask, u32 /*retry_idx*/, void*)
{
    const u64 t0 = time::MonotonicNs();
    if (plan.supported)
    {
        asm volatile("monitor" : : "a"(&g_mwait_monitor_line), "c"(0u), "d"(0u) : "memory");
        asm volatile("sti; mwait" : : "a"(plan.eax_hint), "c"(plan.ecx_extensions) : "memory");
    }
    else
    {
        asm volatile("sti; hlt" : : : "memory");
    }
    const u64 t1 = time::MonotonicNs();
    // The only wake cause this hook can decode is an EC `_Qxx` event
    // (lid, hotkey, AC, battery, thermal). Anything else that ended
    // MWAIT/HLT is reported as no cause, i.e. a spurious wake.
    // GAP: no PM1 fixed-event attribution. PWRBTN_STS is consumed by the
    // SCI handler and env-monitor treats it as a shutdown request, and
    // the kernel programs no RTC alarm, so kS0ixWakeRtc / PowerButton are
    // never reported here; the LAPIC tick still ends each idle period, so
    // an S0ix cycle with only those armed ends SpuriousWakeExhausted.
    // Revisit with a tickless S0ix idle and an RTC alarm driver.
    u8 ec_code = 0u;
    const u32 ec_wake = acpi::AcpiPowerDrainEcWakeSources(16u, &ec_code);
    return S0ixCompleteIdleWake(plan, armed_wake_mask, (t1 >= t0) ? (t1 - t0) : 0ULL, ec_wake, ec_code);
}

u32 KernelPollWakeCauseHook(u8* out_ec_query_code, void*)
{
    return acpi::AcpiPowerDrainEcWakeSources(16u, out_ec_query_code);
}

#else

bool KernelLps0DsmHook(const Lps0DsmCall& call, void*)
{
    return call.valid;
}

S0ixIdleWakeResult KernelDeepIdleHook(const MwaitPlan& plan, u32 armed_wake_mask, u32 /*retry_idx*/, void*)
{
    S0ixIdleWakeResult out{};
    out.elapsed_ns = 1000000ULL;
    out.pc10_delta_ns = (plan.supported && plan.target_cstate >= kMwaitCstateC10) ? 900000ULL : 0ULL;
    out.wake_sources = S0ixSanitizeWakeMask(armed_wake_mask);
    out.hardware_error = false;
    return out;
}

u32 KernelPollWakeCauseHook(u8* out_ec_query_code, void*)
{
    if (out_ec_query_code != nullptr)
    {
        *out_ec_query_code = 0u;
    }
    return kS0ixWakeNone;
}

#endif

const S0ixPlatformHooks g_default_kernel_hooks{
    &KernelLps0DsmHook,
    &KernelDeepIdleHook,
    nullptr,
    &KernelPollWakeCauseHook,
};

struct SelfTestHarness
{
    u32 dsm_calls = 0u;
    u32 last_dsm_fns[8]{};
    u32 quiesce_order[4]{};
    u32 quiesce_count = 0u;
    u32 resume_order[4]{};
    u32 resume_count = 0u;
    bool veto_dev1 = false;
};

bool SelfTestDsm(const Lps0DsmCall& call, void* ctx)
{
    auto* h = static_cast<SelfTestHarness*>(ctx);
    if (!call.valid)
    {
        return false;
    }
    if (h->dsm_calls < 8u)
    {
        h->last_dsm_fns[h->dsm_calls] = call.function_index;
    }
    ++h->dsm_calls;
    return true;
}

S0ixIdleWakeResult SelfTestIdle(const MwaitPlan& plan, u32 armed_wake_mask, u32 retry_idx, void*)
{
    S0ixIdleWakeResult r{};
    r.elapsed_ns = 500000ULL;
    r.pc10_delta_ns = plan.pc10_capable ? 400000ULL : 0ULL;
    if (retry_idx < 2u)
    {
        // Two spurious wakes (unmasked source 0) before a qualifying Lid wake.
        r.wake_sources = kS0ixWakeNone;
    }
    else
    {
        r.wake_sources = (armed_wake_mask & kS0ixWakeLid) != 0u ? kS0ixWakeLid : armed_wake_mask;
    }
    return r;
}

S0ixDeviceVerdict SelfTestQuiesceDev0(void* ctx)
{
    auto* h = static_cast<SelfTestHarness*>(ctx);
    h->quiesce_order[h->quiesce_count++] = 0u;
    return S0ixDeviceVerdict::Ready;
}

void SelfTestResumeDev0(void* ctx)
{
    auto* h = static_cast<SelfTestHarness*>(ctx);
    h->resume_order[h->resume_count++] = 0u;
}

S0ixDeviceVerdict SelfTestQuiesceDev1(void* ctx)
{
    auto* h = static_cast<SelfTestHarness*>(ctx);
    h->quiesce_order[h->quiesce_count++] = 1u;
    return h->veto_dev1 ? S0ixDeviceVerdict::Veto : S0ixDeviceVerdict::Ready;
}

void SelfTestResumeDev1(void* ctx)
{
    auto* h = static_cast<SelfTestHarness*>(ctx);
    h->resume_order[h->resume_count++] = 1u;
}

} // namespace

bool S0ixProbeCpuMwait(MwaitPlan* out_plan, bool prefer_pc10)
{
    if (out_plan == nullptr)
    {
        return false;
    }
    *out_plan = MwaitPlan{};
#if !defined(DUETOS_HOST_TEST)
    u32 eax = 0u;
    u32 ebx = 0u;
    u32 ecx = 0u;
    u32 edx = 0u;
    asm volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0u), "c"(0u));
    if (eax < 5u)
    {
        return false;
    }
    asm volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1u), "c"(0u));
    if ((ecx & (1u << 3u)) == 0u)
    {
        return false;
    }
    asm volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(5u), "c"(0u));
    *out_plan = PlanDeepestMwaitHint(ecx, edx, prefer_pc10);
    return out_plan->supported;
#else
    // Deterministic Intel PC10-capable CPUID.05H baseline for host builds:
    // ECX=0x3 (extensions + break-on-int), EDX=0x11142120 (C1..C10 present).
    *out_plan = PlanDeepestMwaitHint(0x3u, 0x11142120u, prefer_pc10);
    return out_plan->supported;
#endif
}

S0ixIdleWakeResult S0ixCompleteIdleWake(const MwaitPlan& plan, u32 armed_wake_mask, u64 elapsed_ns, u32 ec_wake_sources,
                                        u8 ec_query_code)
{
    S0ixIdleWakeResult out{};
    out.elapsed_ns = elapsed_ns;
    out.pc10_delta_ns = (plan.supported && plan.target_cstate >= kMwaitCstateC10) ? elapsed_ns : 0ULL;
    out.wake_sources = S0ixSanitizeWakeMask(ec_wake_sources) & S0ixSanitizeWakeMask(armed_wake_mask);
    out.ec_query_code = ec_query_code;
    out.hardware_error = false;
    return out;
}

const S0ixPlatformHooks& S0ixDefaultKernelHooks()
{
    return g_default_kernel_hooks;
}

void S0ixSelfTest()
{
    using core::PanicWithValue;

    // 1. Verify Intel/Microsoft & AMD LPS0 _DSM UUID wire encoding + function indices.
    const Lps0DsmCall intel_entry = EncodeLps0DsmCall(Lps0DsmVendor::IntelMicrosoft, Lps0DsmFunction::Entry);
    const Lps0DsmCall amd_exit = EncodeLps0DsmCall(Lps0DsmVendor::Amd, Lps0DsmFunction::Exit);
    if (!intel_entry.valid || !intel_entry.supported_by_mask || intel_entry.function_index != 5u ||
        !Lps0UuidMatches(intel_entry.uuid_bytes, Lps0DsmVendor::IntelMicrosoft))
    {
        PanicWithValue("power/s0ix", "selftest: Intel LPS0 _DSM encode failed", intel_entry.function_index);
    }
    if (!amd_exit.valid || !amd_exit.supported_by_mask || amd_exit.function_index != 6u ||
        !Lps0UuidMatches(amd_exit.uuid_bytes, Lps0DsmVendor::Amd))
    {
        PanicWithValue("power/s0ix", "selftest: AMD LPS0 _DSM encode failed", amd_exit.function_index);
    }

    // 2. Verify MWAIT hint encoder & PC10 deepest-hint selection.
    if (EncodeMwaitHint(kMwaitCstateC10, 0u) != 0x60u)
    {
        PanicWithValue("power/s0ix", "selftest: MWAIT C10 hint wrong", EncodeMwaitHint(kMwaitCstateC10, 0u));
    }
    const MwaitPlan mwait = PlanDeepestMwaitHint(0x3u, 0x11142120u, true);
    if (!mwait.supported || !mwait.pc10_capable || mwait.eax_hint != 0x60u ||
        mwait.ecx_extensions != kMwaitEcxBreakOnInterrupt)
    {
        PanicWithValue("power/s0ix", "selftest: PlanDeepestMwaitHint PC10 failed", mwait.eax_hint);
    }

    // 3. Full transition cycle with 2 spurious wakes + qualifying Lid wake.
    S0ixStateMachine sm{};
    SelfTestHarness h{};
    if (!sm.RegisterDevice("dev0", &SelfTestQuiesceDev0, &SelfTestResumeDev0, &h) ||
        !sm.RegisterDevice("dev1", &SelfTestQuiesceDev1, &SelfTestResumeDev1, &h))
    {
        PanicWithValue("power/s0ix", "selftest: device registration failed", sm.DeviceCount());
    }
    const S0ixPlatformHooks hooks{&SelfTestDsm, &SelfTestIdle, &h};
    const S0ixOutcome o1 = sm.RunCycle(/*platform_s0ix_capable=*/true, kS0ixWakeLid | kS0ixWakePowerButton, hooks);
    if (o1 != S0ixOutcome::Resumed || sm.State() != S0ixState::Active || sm.Stats().total_spurious_wakes != 2ULL ||
        sm.Stats().last_wake_sources != kS0ixWakeLid || sm.Stats().pc10_residency_ns != 1200000ULL ||
        h.dsm_calls != 4u || h.last_dsm_fns[0] != 3u || h.last_dsm_fns[1] != 5u || h.last_dsm_fns[2] != 6u ||
        h.last_dsm_fns[3] != 4u || h.resume_count != 2u || h.resume_order[0] != 1u || h.resume_order[1] != 0u)
    {
        PanicWithValue("power/s0ix", "selftest: full S0ix cycle failed", static_cast<u64>(o1));
    }

    // 4. Device veto rollback: dev1 vetoes -> dev0 must be rolled back & ScreenOn sent.
    h.dsm_calls = 0u;
    h.quiesce_count = 0u;
    h.resume_count = 0u;
    h.veto_dev1 = true;
    const S0ixOutcome o2 = sm.RunCycle(/*platform_s0ix_capable=*/true, kS0ixWakeLid, hooks);
    if (o2 != S0ixOutcome::DeviceVetoed || sm.State() != S0ixState::Active || h.resume_count != 1u ||
        h.resume_order[0] != 0u || sm.Stats().total_rollbacks != 1ULL)
    {
        PanicWithValue("power/s0ix", "selftest: veto rollback failed", static_cast<u64>(o2));
    }

    // 5. Deep-idle wake attribution: an interrupt with no decoded cause is
    //    spurious even when RTC is armed; an EC cause counts only if armed.
    const u32 armed_lid_rtc = kS0ixWakeLid | kS0ixWakeRtc;
    const u32 no_cause = S0ixCompleteIdleWake(mwait, armed_lid_rtc, 1000ULL, kS0ixWakeNone, 0u).wake_sources;
    if (no_cause != kS0ixWakeNone ||
        S0ixCompleteIdleWake(mwait, armed_lid_rtc, 1000ULL, kS0ixWakeLid, 0x40u).wake_sources != kS0ixWakeLid ||
        S0ixCompleteIdleWake(mwait, kS0ixWakeRtc, 1000ULL, kS0ixWakeLid, 0x40u).wake_sources != kS0ixWakeNone)
    {
        PanicWithValue("power/s0ix", "selftest: deep-idle wake attribution reported an unobserved cause", no_cause);
    }

    arch::SerialWrite("[s0ix-selftest] PASS (lps0-dsm, mwait-pc10, state-machine, veto-rollback, wake-attribution)\n");
}

} // namespace duetos::power
