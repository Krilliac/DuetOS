/*
 * DuetOS — kernel shell: power / backlight & suspend/S0ix diagnostics
 * (`brightness [get|set <0..100>|up|down|levels|status|devices|policy|acpi]`).
 *
 * Non-privileged user-session display comfort surface matching audio master
 * volume (`settings_sound.cpp`) and desktop theme (`CmdTheme`), plus strictly
 * read-only status/diagnostic reporting for ACPI S3 FACS waking-vector
 * readiness, S0ix Modern Standby state/residency, and EC `_Qxx` storm/routing
 * counters. All brightness percentages are validated (`0..100`), snapped
 * strictly to firmware-advertised ACPI `_BCL` levels, and honestly report
 * unavailability when `_BCL` is absent.
 */

#include "acpi/acpi_power.h"
#include "acpi/ec.h"
#include "arch/x86_64/acpi_wakeup.h"
#include "drivers/power/backlight.h"
#include "drivers/video/console.h"
#include "power/s0ix_state.h"
#include "power/suspend.h"
#include "shell/shell_internal.h"

namespace duetos::core::shell::internal
{

namespace
{

namespace vbl = duetos::drivers::video::backlight;
using duetos::drivers::power::BacklightDeviceAt;
using duetos::drivers::power::BacklightDeviceCount;
using duetos::drivers::power::BacklightDeviceInfo;
using duetos::drivers::power::BacklightFormatActionMessage;
using duetos::drivers::power::BacklightGetPercent;
using duetos::drivers::power::BacklightOpResult;
using duetos::drivers::power::BacklightPolicyInfo;
using duetos::drivers::power::BacklightPolicyRead;
using duetos::drivers::power::BacklightSetPercent;
using duetos::drivers::power::BacklightSetPolicyOverride;
using duetos::drivers::power::BacklightSnapshot;
using duetos::drivers::power::BacklightSnapshotRead;
using duetos::drivers::power::BacklightStatus;
using duetos::drivers::power::BacklightStatusName;
using duetos::drivers::power::BacklightStepDown;
using duetos::drivers::power::BacklightStepUp;
using duetos::drivers::power::kBacklightLevelUnknown;
using duetos::drivers::power::kBacklightMaxPercent;
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

bool ParsePercentStrict(const char* s, u32* out)
{
    if (s == nullptr || s[0] == '\0' || out == nullptr)
        return false;
    u32 val = 0u;
    for (u32 i = 0u; s[i] != '\0'; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
            return false;
        val = val * 10u + static_cast<u32>(s[i] - '0');
        if (val > static_cast<u32>(kBacklightMaxPercent))
            return false;
    }
    *out = val;
    return true;
}

void PrintUsage()
{
    ConsoleWriteln("USAGE: brightness [get|set <0..100>|up|down|levels|status|devices|policy "
                   "[auto|none|video|native|apple_gmux]|acpi [set <raw> [--force]]]");
}

bool ParseU32Strict(const char* s, u32* out)
{
    if (s == nullptr || s[0] == '\0' || out == nullptr)
        return false;
    u64 val = 0u;
    for (u32 i = 0u; s[i] != '\0'; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
            return false;
        val = val * 10u + static_cast<u64>(s[i] - '0');
        if (val > 0xFFFFFFFFull)
            return false;
    }
    *out = static_cast<u32>(val);
    return true;
}

// `brightness acpi [set <raw>]`: the firmware's own view, straight from the
// first namespace device that implements the ACPI video methods (_BCL levels,
// _BQC current) with no percent conversion. `set` writes _BCM through
// BacklightAcpiRawSet: under the backlight I/O mutex (so it cannot race a
// provider's _BCM/_BQC), only a value _BCL advertises, and never below the
// never-blank policy floor unless `--force` is given. The backlight framework
// then sees it as a firmware-side change on its next read (the hw_changes
// counter in `brightness devices`). Diagnostic for comparing the registered
// acpi_video provider against raw AML.
void CmdBrightnessAcpi(u32 argc, char** argv)
{
    if (argc >= 3 && (StrEq(argv[2], "set") || StrEq(argv[2], "SET")))
    {
        u32 raw = 0u;
        bool force = false;
        if (argc == 5 && StrEq(argv[4], "--force"))
            force = true;
        if (argc < 4 || argc > 5 || (argc == 5 && !force) || !ParseU32Strict(argv[3], &raw))
        {
            PrintUsage();
            ShellSetExit(2);
            return;
        }
        using duetos::drivers::power::BacklightAcpiRawSetResult;
        const BacklightAcpiRawSetResult res = duetos::drivers::power::BacklightAcpiRawSet(raw, force);
        if (res != BacklightAcpiRawSetResult::Ok)
        {
            ConsoleWrite("brightness acpi: ");
            ConsoleWriteln(duetos::drivers::power::BacklightAcpiRawSetResultName(res));
            ShellSetExit(res == BacklightAcpiRawSetResult::AmlFailed ? 1 : 2);
            return;
        }
    }
    else if (argc >= 3)
    {
        PrintUsage();
        ShellSetExit(2);
        return;
    }
    // _BCL / _BQC are evaluated under the backlight I/O mutex
    // (BacklightAcpiRawRead), never as bare AML from the shell task.
    duetos::drivers::power::BacklightAcpiRawView view{};
    duetos::drivers::power::BacklightAcpiRawRead(&view);
    if (!view.have_levels)
    {
        ConsoleWriteln("ACPI _BCL: none (no ACPI video backlight device)");
    }
    else
    {
        ConsoleWrite("ACPI _BCL (");
        WriteU64Dec(view.count);
        ConsoleWrite("):");
        for (u32 i = 0u; i < view.count; ++i)
        {
            ConsoleWriteChar(' ');
            WriteU64Dec(view.levels[i]);
        }
        ConsoleWriteChar('\n');
    }
    ConsoleWrite("ACPI _BQC: ");
    if (view.have_current)
    {
        WriteU64Dec(view.current);
        ConsoleWriteChar('\n');
    }
    else
    {
        ConsoleWriteln("unavailable");
    }
}

void PrintPowerResumeDiagnostics()
{
    using duetos::acpi::AcpiEcCmdPort;
    using duetos::acpi::AcpiEcDataPort;
    using duetos::acpi::AcpiEcEventStats;
    using duetos::acpi::AcpiEcGpeBit;
    using duetos::acpi::AcpiEcPresent;
    using duetos::acpi::AcpiPowerEventRoutingStats;
    using duetos::acpi::AcpiPowerGetRoutingStats;
    using duetos::acpi::EcQueryRouterStats;
    using duetos::arch::AcpiWakeQueryReadiness;
    using duetos::arch::AcpiWakeReadinessSnapshot;
    using duetos::arch::AcpiWakeVectorKindName;
    using duetos::arch::FacsWakePolicyStatusName;
    using duetos::power::FadtS0ixCapabilities;
    using duetos::power::PowerProbeFadtS0ix;
    using duetos::power::PowerS0ixDeviceCount;
    using duetos::power::PowerS0ixState;
    using duetos::power::PowerS0ixStats;
    using duetos::power::PowerS0ixVetoCount;
    using duetos::power::PowerS0ixWakeMask;
    using duetos::power::PowerSuspendCheck;
    using duetos::power::PowerSuspendModeProbe;
    using duetos::power::PowerSuspendParticipantCount;
    using duetos::power::PowerSuspendVetoCount;
    using duetos::power::PowerSuspendVetoNameAt;
    using duetos::power::PowerSuspendVetoReasonAt;
    using duetos::power::S0ixResidencyStats;
    using duetos::power::S0ixStateName;
    using duetos::power::SuspendMode;
    using duetos::power::SuspendModeName;
    using duetos::power::SuspendOutcome;
    using duetos::power::SuspendOutcomeName;

    // 1. Platform suspend mode & S3 refusal gate (read-only).
    const SuspendMode mode = PowerSuspendModeProbe();
    const SuspendOutcome s3_gate = PowerSuspendCheck();
    const FadtS0ixCapabilities fadt_s0ix = PowerProbeFadtS0ix();
    const u32 s3_vetoes = PowerSuspendVetoCount();

    ConsoleWrite("SUSPEND MODE: ");
    ConsoleWriteln(SuspendModeName(mode));
    ConsoleWrite("S3 GATE:      ");
    ConsoleWrite(SuspendOutcomeName(s3_gate));
    ConsoleWrite(" (participants=");
    WriteU64Dec(PowerSuspendParticipantCount());
    ConsoleWrite(", vetoes=");
    WriteU64Dec(s3_vetoes);
    ConsoleWriteln(")");
    ConsoleWrite("FADT S0IX:    valid=");
    ConsoleWrite(fadt_s0ix.valid ? "yes" : "no");
    ConsoleWrite(" s0ix=");
    ConsoleWrite(fadt_s0ix.low_power_s0_idle_capable ? "yes" : "no");
    ConsoleWrite(" hw_reduced=");
    ConsoleWriteln(fadt_s0ix.hw_reduced_acpi ? "yes" : "no");
    for (u32 i = 0u; i < s3_vetoes; ++i)
    {
        const char* vname = PowerSuspendVetoNameAt(i);
        const char* vreason = PowerSuspendVetoReasonAt(i);
        ConsoleWrite("  S3 VETO:    ");
        ConsoleWrite(vname != nullptr ? vname : "(unknown)");
        ConsoleWrite(" — ");
        ConsoleWriteln(vreason != nullptr ? vreason : "");
    }

    // 2. ACPI FACS & waking-vector readiness (strictly read-only).
    AcpiWakeReadinessSnapshot wake{};
    AcpiWakeQueryReadiness(&wake);
    ConsoleWrite("FACS READY:   present=");
    ConsoleWrite(wake.facs_present ? "yes" : "no");
    ConsoleWrite(" valid=");
    ConsoleWrite(wake.facs_valid ? "yes" : "no");
    ConsoleWrite(" addr=0x");
    WriteU64Hex(wake.facs_phys, 16u);
    ConsoleWrite(" ver=");
    WriteU64Dec(wake.facs_version);
    ConsoleWrite(" len=");
    WriteU64Dec(wake.facs_length);
    ConsoleWrite(" wake64=");
    ConsoleWriteln(wake.supports_64bit_wake ? "yes" : "no");

    ConsoleWrite("WAKE VECTOR:  page=0x");
    WriteU64Hex(wake.wake_page_phys, 8u);
    ConsoleWrite(" valid=");
    ConsoleWrite(wake.wake_page_valid ? "yes" : "no");
    ConsoleWrite(" plan=");
    ConsoleWrite(AcpiWakeVectorKindName(wake.planned_kind));
    ConsoleWrite(" hw_sig=0x");
    WriteU64Hex(wake.boot_hw_sig_valid ? wake.boot_hw_sig : wake.facs_hw_sig, 8u);
    ConsoleWriteChar('\n');

    ConsoleWrite("S3 COUNTERS:  resumes=");
    WriteU64Dec(wake.resume_count);
    ConsoleWrite(" arm=");
    WriteU64Dec(wake.arm_successes);
    ConsoleWriteChar('/');
    WriteU64Dec(wake.arm_attempts);
    ConsoleWrite(" rollbacks=");
    WriteU64Dec(wake.arm_rollbacks);
    ConsoleWrite(" last=");
    ConsoleWrite(FacsWakePolicyStatusName(wake.last_arm_status));
    ConsoleWrite(" smp_aps=");
    WriteU64Dec(wake.last_resumed_aps);
    ConsoleWriteChar('/');
    WriteU64Dec(wake.last_parked_aps);
    ConsoleWriteChar('\n');

    // 3. S0ix Modern Standby state & residency statistics (read-only).
    const S0ixResidencyStats s0ix = PowerS0ixStats();
    ConsoleWrite("S0IX STATE:   ");
    ConsoleWrite(S0ixStateName(PowerS0ixState()));
    ConsoleWrite(" (wake_mask=0x");
    WriteU64Hex(PowerS0ixWakeMask(), 4u);
    ConsoleWrite(" devices=");
    WriteU64Dec(PowerS0ixDeviceCount());
    ConsoleWrite(" vetoes=");
    WriteU64Dec(PowerS0ixVetoCount());
    ConsoleWriteln(")");

    ConsoleWrite("S0IX CYCLES:  entered=");
    WriteU64Dec(s0ix.total_cycles_entered);
    ConsoleWrite(" resumed=");
    WriteU64Dec(s0ix.total_cycles_resumed);
    ConsoleWrite(" vetoes=");
    WriteU64Dec(s0ix.total_vetoes);
    ConsoleWrite(" rollbacks=");
    WriteU64Dec(s0ix.total_rollbacks);
    ConsoleWrite(" spurious=");
    WriteU64Dec(s0ix.total_spurious_wakes);
    ConsoleWrite(" budget_exp=");
    WriteU64Dec(s0ix.total_budget_expirations);
    ConsoleWriteChar('\n');

    ConsoleWrite("S0IX IDLE:    deep_ns=");
    WriteU64Dec(s0ix.deep_idle_ns);
    ConsoleWrite(" pc10_ns=");
    WriteU64Dec(s0ix.pc10_residency_ns);
    ConsoleWrite(" last_wake=0x");
    WriteU64Hex(s0ix.last_wake_sources, 4u);
    ConsoleWrite(" ec_wakes=");
    WriteU64Dec(s0ix.total_ec_wakes);
    ConsoleWrite(" last_ec_q=0x");
    WriteU64Hex(s0ix.last_ec_wake_query, 2u);
    ConsoleWriteChar('\n');
    if (s0ix.last_veto_name != nullptr)
    {
        ConsoleWrite("S0IX VETO:    ");
        ConsoleWriteln(s0ix.last_veto_name);
    }

    // 4. ACPI EC `_Qxx` storm protection & power-routing counters (read-only).
    const EcQueryRouterStats ec = AcpiEcEventStats();
    const AcpiPowerEventRoutingStats rt = AcpiPowerGetRoutingStats();
    u8 ec_gpe = 0u;
    const bool has_gpe = AcpiEcGpeBit(&ec_gpe);

    ConsoleWrite("EC STATUS:    present=");
    ConsoleWrite(AcpiEcPresent() ? "yes" : "no");
    ConsoleWrite(" cmd=0x");
    WriteU64Hex(AcpiEcCmdPort(), 4u);
    ConsoleWrite(" data=0x");
    WriteU64Hex(AcpiEcDataPort(), 4u);
    ConsoleWrite(" gpe=");
    if (has_gpe)
    {
        ConsoleWrite("0x");
        WriteU64Hex(ec_gpe, 2u);
        ConsoleWriteChar('\n');
    }
    else
    {
        ConsoleWriteln("none");
    }

    ConsoleWrite("EC _Qxx:      enqueued=");
    WriteU64Dec(ec.enqueued);
    ConsoleWrite(" dispatched=");
    WriteU64Dec(ec.dispatched);
    ConsoleWrite(" pending=");
    WriteU64Dec(ec.pending_depth);
    ConsoleWrite(" wakes=");
    WriteU64Dec(ec.wake_events_routed);
    ConsoleWrite(" last_q=0x");
    WriteU64Hex(ec.last_dispatched_code, 2u);
    ConsoleWriteChar('\n');

    ConsoleWrite("EC STORM:     active=");
    ConsoleWrite(ec.storm_active ? "yes" : "no");
    ConsoleWrite(" activations=");
    WriteU64Dec(ec.storm_activations);
    ConsoleWrite(" dropped=");
    WriteU64Dec(ec.storm_dropped);
    ConsoleWrite(" overflow=");
    WriteU64Dec(ec.queue_overflow_dropped);
    ConsoleWrite(" reentrant=");
    WriteU64Dec(ec.reentrant_blocked);
    ConsoleWriteChar('\n');

    ConsoleWrite("POWER ROUTE:  routed=");
    WriteU64Dec(rt.total_routed);
    ConsoleWrite(" bat=");
    WriteU64Dec(rt.battery_refreshes);
    ConsoleWrite(" ac=");
    WriteU64Dec(rt.ac_refreshes);
    ConsoleWrite(" lid=");
    WriteU64Dec(rt.lid_refreshes);
    ConsoleWrite(" tz=");
    WriteU64Dec(rt.thermal_trips);
    ConsoleWrite(" bri=+");
    WriteU64Dec(rt.brightness_up);
    ConsoleWrite("/-");
    WriteU64Dec(rt.brightness_down);
    ConsoleWrite(" hk=");
    WriteU64Dec(rt.hotkeys);
    ConsoleWrite(" wake_sig=");
    WriteU64Dec(rt.wake_causes_signaled);
    ConsoleWriteChar('\n');
}

void PrintActionOutcome(BacklightOpResult res, u8 applied)
{
    char msg[64];
    BacklightFormatActionMessage(res, applied, msg, sizeof(msg));
    ConsoleWriteln(msg);
    if (res != BacklightOpResult::Ok)
        ShellSetExit(1);
}

} // namespace

void CmdBrightness(u32 argc, char** argv)
{
    if (argc < 2 || StrEq(argv[1], "get") || StrEq(argv[1], "GET"))
    {
        u8 live_pct = kBacklightLevelUnknown;
        const BacklightOpResult res = BacklightGetPercent(&live_pct);
        const BacklightSnapshot snap = BacklightSnapshotRead();
        if (snap.status == BacklightStatus::Unavailable)
        {
            ConsoleWriteln("backlight: unavailable (no backlight device)");
            return;
        }
        ConsoleWrite("BACKLIGHT: ");
        if (res == BacklightOpResult::Ok && live_pct <= kBacklightMaxPercent)
        {
            WriteU64Dec(live_pct);
            ConsoleWrite("%");
        }
        else if (snap.level_valid && snap.level_pct <= kBacklightMaxPercent)
        {
            WriteU64Dec(snap.level_pct);
            ConsoleWrite("%");
        }
        else
        {
            ConsoleWrite("unknown");
        }
        ConsoleWrite(" (source=");
        ConsoleWrite(BacklightStatusName(snap.status));
        ConsoleWrite(", levels=");
        WriteU64Dec(snap.table.count);
        ConsoleWriteln(")");
        return;
    }

    if (StrEq(argv[1], "status") || StrEq(argv[1], "STATUS") || StrEq(argv[1], "diag") || StrEq(argv[1], "DIAG") ||
        StrEq(argv[1], "power") || StrEq(argv[1], "POWER"))
    {
        PrintPowerResumeDiagnostics();
        return;
    }

    if (StrEq(argv[1], "levels") || StrEq(argv[1], "LEVELS"))
    {
        u8 dummy = kBacklightLevelUnknown;
        (void)BacklightGetPercent(&dummy);
        const BacklightSnapshot snap = BacklightSnapshotRead();
        if (snap.status == BacklightStatus::Unavailable || snap.table.count == 0u)
        {
            ConsoleWriteln("backlight: unavailable (no backlight device)");
            return;
        }
        ConsoleWrite("BACKLIGHT LEVELS (");
        ConsoleWrite(BacklightStatusName(snap.status));
        ConsoleWrite(", ");
        WriteU64Dec(snap.table.count);
        ConsoleWrite("):");
        for (u32 i = 0u; i < snap.table.count; ++i)
        {
            ConsoleWriteChar(' ');
            WriteU64Dec(snap.table.levels[i]);
        }
        ConsoleWriteChar('\n');
        return;
    }

    if (StrEq(argv[1], "acpi") || StrEq(argv[1], "ACPI"))
    {
        CmdBrightnessAcpi(argc, argv);
        return;
    }

    if (StrEq(argv[1], "devices") || StrEq(argv[1], "DEVICES"))
    {
        const u32 n = BacklightDeviceCount();
        if (n == 0u)
        {
            ConsoleWriteln("backlight: no devices registered");
            return;
        }
        for (u32 i = 0u; i < n; ++i)
        {
            BacklightDeviceInfo d{};
            if (!BacklightDeviceAt(i, &d))
                continue;
            ConsoleWrite(d.active ? "* " : "  ");
            ConsoleWrite(d.name);
            ConsoleWrite(" type=");
            ConsoleWrite(vbl::BacklightTypeName(d.type));
            ConsoleWrite(" provider=");
            ConsoleWrite(vbl::BacklightProviderName(d.provider));
            ConsoleWrite(" max=");
            WriteU64Dec(d.max_brightness);
            ConsoleWrite(" raw=");
            if (d.last_valid)
                WriteU64Dec(d.last_raw);
            else
                ConsoleWrite("?");
            ConsoleWrite(" hw_changes=");
            WriteU64Dec(d.hw_changes);
            ConsoleWriteChar('\n');
        }
        return;
    }

    if (StrEq(argv[1], "policy") || StrEq(argv[1], "POLICY"))
    {
        if (argc >= 3)
        {
            vbl::BacklightSelection sel = vbl::BacklightSelection::Auto;
            if (!vbl::BacklightParseSelection(argv[2], &sel))
            {
                PrintUsage();
                ShellSetExit(2);
                return;
            }
            if (BacklightSetPolicyOverride(sel) != BacklightOpResult::Ok)
                ShellSetExit(1);
        }
        const BacklightPolicyInfo p = BacklightPolicyRead();
        ConsoleWrite("backlight policy: ");
        ConsoleWrite(vbl::BacklightSelectionName(p.selection));
        ConsoleWrite(" (override=");
        ConsoleWrite(vbl::BacklightSelectionName(p.override_sel));
        ConsoleWrite(" gmux=");
        ConsoleWrite(p.inputs.apple_gmux_present ? "1" : "0");
        ConsoleWrite(" acpi_video=");
        ConsoleWrite(p.inputs.acpi_video_backlight ? "1" : "0");
        ConsoleWrite(" native=");
        ConsoleWrite(p.inputs.native_probed ? "1" : "0");
        ConsoleWrite(" internal_panel=");
        ConsoleWrite(p.inputs.internal_panel ? "1" : "0");
        ConsoleWrite(" win8=");
        ConsoleWrite(p.inputs.prefer_native ? "1" : "0");
        ConsoleWriteln(")");
        return;
    }

    if (StrEq(argv[1], "up") || StrEq(argv[1], "UP"))
    {
        u8 applied = kBacklightLevelUnknown;
        const BacklightOpResult res = BacklightStepUp(&applied);
        PrintActionOutcome(res, applied);
        return;
    }

    if (StrEq(argv[1], "down") || StrEq(argv[1], "DOWN"))
    {
        u8 applied = kBacklightLevelUnknown;
        const BacklightOpResult res = BacklightStepDown(&applied);
        PrintActionOutcome(res, applied);
        return;
    }

    if (StrEq(argv[1], "set") || StrEq(argv[1], "SET"))
    {
        if (argc < 3)
        {
            PrintUsage();
            ShellSetExit(2);
            return;
        }
        u32 want = 0u;
        if (!ParsePercentStrict(argv[2], &want))
        {
            ConsoleWriteln("brightness: level must be an integer in 0..100");
            ShellSetExit(2);
            return;
        }
        u8 applied = kBacklightLevelUnknown;
        const BacklightOpResult res = BacklightSetPercent(static_cast<i32>(want), &applied);
        if (res != BacklightOpResult::Ok)
        {
            PrintActionOutcome(res, applied);
            return;
        }
        ConsoleWrite("brightness: ");
        WriteU64Dec(applied);
        ConsoleWrite("%");
        if (applied != want)
        {
            ConsoleWrite(" (snapped from ");
            WriteU64Dec(want);
            ConsoleWrite("%)");
        }
        ConsoleWriteChar('\n');
        return;
    }

    PrintUsage();
    ShellSetExit(2);
}

} // namespace duetos::core::shell::internal
