#pragma once

#include "power/s0ix_state.h"
#include "util/types.h"

/*
 * DuetOS — ACPI S3 suspend-to-RAM orchestration.
 *
 * Owns the sequence around the raw power transition that
 * `kernel/arch/x86_64/acpi_wakeup.{S,cpp}` implements:
 *
 *   arm trampoline -> collect device verdicts -> quiesce -> disable
 *   interrupts -> save CPU state + write SLP_TYP  ==  S3  ==
 *   firmware -> trampoline -> restore CPU state -> re-init the
 *   platform (LAPIC / IOAPIC / HPET / tick) -> device resume
 *   callbacks -> return
 *
 * THE REFUSAL CONTRACT
 *
 * S3 powers devices off. QEMU resets every device on wake; real
 * hardware is no kinder. A driver that cannot restore its controller
 * must say so, and the system must then REFUSE to suspend — a machine
 * that comes back with a wedged NVMe queue or a NIC that silently
 * drops frames is strictly worse than one that never slept.
 *
 * So every participating driver registers exactly one of:
 *
 *   PowerSuspendRegister(...) — I can quiesce and restore. `prepare`
 *       is consulted at each attempt (it may still refuse if it has
 *       in-flight state right now); `resume` runs after the CPU is
 *       back and the platform timers are live.
 *
 *   PowerSuspendVeto(name, reason, scope) -- I cannot restore my
 *       controller at all. Every attempt in `scope` refuses and names
 *       me. A veto the full table cannot hold is not dropped silently:
 *       it latches an overflow that refuses every mode it covered.
 *
 * Controllers whose driver registers neither are vetoed by PCI class
 * (PowerSuspendVetoUnmanagedDevices, ClassifyUnmanagedSuspendDevice)
 * plus the IOMMU and a started TPM. That scan is a DENYLIST of the
 * drivers known to keep state without a restore path; it is not a proof
 * that every enumerated function consented. A new driver that binds a
 * PCI class missing from the classifier and registers nothing is still
 * read as consent, which is why `PowerSuspendReport` exists: it prints
 * the participant and veto lists so an operator (and the boot log) can
 * see who was actually considered.
 *
 * "Cannot suspend" is never encoded as a value. PowerSuspendToRam
 * returns a SuspendOutcome enumerating exactly why, and the caller
 * must not report a cycle unless it sees `Cycled`.
 *
 * Context: kernel, BSP, process context. Must not be called from an
 * interrupt handler — it disables interrupts and blocks for the whole
 * power transition.
 */

// GAP: the unmanaged-device scan is a denylist, not default-deny over every enumerated PCI function -- revisit
// before the display veto is lifted (Roadmap "S3 resume participants"); see Power-Management.md.

namespace duetos::power
{

enum class SuspendVerdict : u8
{
    Ready = 0, // quiesced; safe to power down
    Refuse,    // has state it cannot restore right now
};

/// Result of a suspend attempt. Every non-`Cycled` value is a reason
/// the machine did NOT sleep; none of them is a degraded success.
enum class SuspendOutcome : u8
{
    Cycled = 0,         // suspended and resumed — the only success
    NoAcpiSleepState,   // firmware declares no `\_S3` package
    NoWakingVector,     // no usable FACS / vector write did not stick
    DeviceRefused,      // at least one driver vetoed or was not ready
    MultipleCpusOnline, // APs could not be parked, or the caller could not move onto the BSP
    PlatformDeclined,   // SLP_TYP written, execution continued anyway
};

/// Platform suspend capability mode discovered from ACPI `\_S3` + FACS
/// and FADT `LOW_POWER_S0_IDLE_CAPABLE` (ACPI 6.5 §5.2.9 bit 21).
enum class SuspendMode : u8
{
    Unsupported = 0, // Neither ACPI S3 nor S0ix Modern Standby available
    S3 = 1,          // Classic ACPI S3 (\_S3 package + usable FACS)
    S0ixReady = 2,   // Modern Standby (FADT LOW_POWER_S0_IDLE_CAPABLE bit 21)
};

// ACPI 6.5 §5.2.9 (Table 5.9/5.10) FADT fixed feature flags layout.
inline constexpr u32 kFadtOffsetFlags = 112u;
inline constexpr u32 kFadtMinFlagsLength = 116u;
inline constexpr u32 kFadtFlagHwReducedAcpi = 1u << 20;
inline constexpr u32 kFadtFlagLowPowerS0IdleCapable = 1u << 21;

struct FadtS0ixCapabilities
{
    bool valid = false;
    bool low_power_s0_idle_capable = false;
    bool hw_reduced_acpi = false;
    u32 raw_flags = 0u;
};

constexpr const char* SuspendModeName(SuspendMode m)
{
    switch (m)
    {
    case SuspendMode::S3:
        return "s3";
    case SuspendMode::S0ixReady:
        return "s0ix-ready";
    case SuspendMode::Unsupported:
        break;
    }
    return "unsupported";
}

/// Pure, freestanding decoder for FADT `LOW_POWER_S0_IDLE_CAPABLE` (bit 21)
/// and `HW_REDUCED_ACPI` (bit 20) from raw FADT table bytes. Strictly
/// validates signature `"FACP"` and minimum length 116 bytes.
constexpr FadtS0ixCapabilities DecodeFadtS0ixCapabilities(const u8* fadt_bytes, u32 fadt_len)
{
    FadtS0ixCapabilities out{};
    if (fadt_bytes == nullptr || fadt_len < kFadtMinFlagsLength)
        return out;
    if (fadt_bytes[0] != static_cast<u8>('F') || fadt_bytes[1] != static_cast<u8>('A') ||
        fadt_bytes[2] != static_cast<u8>('C') || fadt_bytes[3] != static_cast<u8>('P'))
    {
        return out;
    }
    const u32 flags = static_cast<u32>(fadt_bytes[kFadtOffsetFlags]) |
                      (static_cast<u32>(fadt_bytes[kFadtOffsetFlags + 1u]) << 8u) |
                      (static_cast<u32>(fadt_bytes[kFadtOffsetFlags + 2u]) << 16u) |
                      (static_cast<u32>(fadt_bytes[kFadtOffsetFlags + 3u]) << 24u);
    out.valid = true;
    out.raw_flags = flags;
    out.hw_reduced_acpi = (flags & kFadtFlagHwReducedAcpi) != 0u;
    out.low_power_s0_idle_capable = (flags & kFadtFlagLowPowerS0IdleCapable) != 0u;
    return out;
}

/// Classify platform suspend mode from ACPI S3 + FACS availability and
/// FADT `LOW_POWER_S0_IDLE_CAPABLE`. Classic S3 takes priority when both
/// `\_S3` and a usable FACS exist; otherwise `S0ixReady` is reported when
/// FADT advertises Low Power S0 Idle.
constexpr SuspendMode ClassifySuspendMode(bool has_s3_package, bool has_facs, bool s0ix_capable)
{
    if (has_s3_package && has_facs)
        return SuspendMode::S3;
    if (s0ix_capable)
        return SuspendMode::S0ixReady;
    return SuspendMode::Unsupported;
}

/// Which sleep modes a veto blocks. S3 removes device power, so a
/// controller with no restore path must block it. S0ix keeps every device
/// in D0, so the same controller survives Modern Standby and must not
/// block it.
enum class VetoScope : u8
{
    AllModes = 0, // blocks S3 and S0ix (state lost in either)
    S3Only = 1,   // blocks S3 only (state survives S0 idle)
};

/// A PCI function whose DuetOS driver has no S3 prepare + resume path.
/// `name == nullptr` means "managed by a participant, or not ours".
struct UnmanagedSuspendDevice
{
    const char* name = nullptr;
    const char* reason = nullptr;
    u8 id = 0; // dedup bit: one veto per kind, not per controller
};

/// Pure classifier for PowerSuspendVetoUnmanagedDevices (host-testable).
/// Storage (NVMe, AHCI) and NICs register real participants and are not
/// classified here. Controllers DuetOS has no driver for (EHCI, UHCI,
/// OHCI) hold no kernel state and are not classified either.
// GAP: xHCI / HDA / display / virtio-blk / SDHCI / USB4 have no S3 prepare+resume, so they veto S3 -- revisit when
// each driver grows a resume path (Roadmap "S3 resume participants"); drop its row here then.
constexpr UnmanagedSuspendDevice ClassifyUnmanagedSuspendDevice(u16 vendor_id, u16 device_id, u8 class_code,
                                                                u8 subclass, u8 prog_if)
{
    if (class_code == 0x0Cu && subclass == 0x03u && prog_if == 0x30u)
        return {"xhci", "no S3 restore: command/event rings and device slots lost; USB dead after wake", 0u};
    if (class_code == 0x04u && subclass == 0x03u)
        return {"hda", "no S3 restore: CORB/RIRB, codec state and stream descriptors lost", 1u};
    if (class_code == 0x03u)
        return {"display", "no S3 restore: firmware does not re-POST the GPU; scanout mode lost", 2u};
    if (vendor_id == 0x1AF4u && (device_id == 0x1001u || device_id == 0x1042u))
        return {"virtio-blk", "no S3 restore: virtqueues and negotiated features lost", 3u};
    if (class_code == 0x08u && subclass == 0x05u)
        return {"sdhci", "no S3 restore: host controller, card RCA and bus mode lost; SD block device dead after wake",
                4u};
    if (class_code == 0x0Cu && subclass == 0x03u && prog_if == 0x40u)
        return {"usb4", "no S3 restore: NHI rings and router state lost", 5u};
    return {};
}

const char* SuspendOutcomeName(SuspendOutcome o);

/// Probe FADT `LOW_POWER_S0_IDLE_CAPABLE` (bit 21) on the live platform.
FadtS0ixCapabilities PowerProbeFadtS0ix();

/// Report the platform's available suspend mode (`S3`, `S0ixReady`, or
/// `Unsupported`) without triggering a sleep transition.
SuspendMode PowerSuspendModeProbe();

/// Register a driver that can survive S3. `prepare` may be nullptr
/// (always Ready). `resume` must not be nullptr — a participant with
/// nothing to restore should not be registering. Returns false if the
/// participant table is full, which is a build-time sizing bug.
/// Any task, also several at once; back only when the hooks are in the
/// table. Not from interrupt context: it waits for a task that is in the
/// middle of registering.
bool PowerSuspendRegister(const char* name, SuspendVerdict (*prepare)(), void (*resume)());

/// Register a driver that CANNOT survive a sleep mode. Every attempt in
/// `scope` from now on refuses and names `name` / `reason` (S3 refuses on
/// any veto; S0ix only on AllModes vetoes). Deliberately has no
/// un-register: a driver that gains a restore path should convert to
/// PowerSuspendRegister, not toggle this at runtime.
bool PowerSuspendVeto(const char* name, const char* reason, VetoScope scope = VetoScope::AllModes);

/// Kernel only: scan PCI and register one S3-only veto per unmanaged
/// device kind (ClassifyUnmanagedSuspendDevice), plus an `iommu` S3-only
/// veto when VT-d / AMD-Vi is present (its translation and interrupt
/// remapping registers are reset by S3 and nothing restores them) and a
/// `tpm` S3-only veto when a TPM started (no TPM2_Shutdown(STATE) is
/// sent, so firmware would run Startup(CLEAR) on wake and reset the PCRs
/// that sealed secrets are bound to). Prints a raw
/// `[suspend] S3 veto: <name>` line per veto. Call once from boot, after
/// the boot-time live S3 self-tests. Returns the vetoes added.
u32 PowerSuspendVetoUnmanagedDevices();

/// Kernel only, cmdline `s3test=veto`: one S3 attempt AFTER
/// PowerSuspendVetoUnmanagedDevices, proving the vetoes bind. Prints
/// `[suspend-selftest] post-veto outcome=<outcome> refuser=<name>` on one
/// line. Never suspends on a machine with any veto registered; on one
/// without, it would really enter S3 (the smoke treats that as FAIL).
void PowerSuspendVetoSelfTest();

/// Storage flush run before any participant `prepare` on S3 and S0ix
/// entry (prepare takes storage offline; a flush after it would fail).
/// Installed by PowerShutdownInit (power/shutdown.h, PowerFlushStorage).
/// nullptr (the default) runs no flush. Returns the hooks run.
using SuspendStorageFlushFn = u32 (*)();
void PowerSuspendSetStorageFlush(SuspendStorageFlushFn fn);

/// Name of the veto or driver that refused the most recent S3 / S0ix
/// attempt, or nullptr when the last attempt was not refused by a device.
/// For the UI ("Refused by: xhci").
const char* PowerSuspendLastRefuser();

/// Whether an S3 attempt could succeed right now, without attempting
/// it. Returns the same outcome PowerSuspendToRam would (`Cycled` means
/// "would be allowed to try"). When `out_mode != nullptr`, also populates
/// the platform's `SuspendMode` (`S3`, `S0ixReady`, or `Unsupported`).
SuspendOutcome PowerSuspendCheck(SuspendMode* out_mode = nullptr);

/// Enter S3. Returns `Cycled` only when the machine actually slept
/// and came back through the wake trampoline.
SuspendOutcome PowerSuspendToRam();

/// Current S0ix Modern Standby state machine phase.
S0ixState PowerS0ixState();

/// Snapshot of cumulative S0ix residency, veto, rollback, and wake telemetry.
S0ixResidencyStats PowerS0ixStats();

/// Configure the platform S0ix state machine (LPS0 _DSM vendor/mask, MWAIT
/// hint plan, and spurious-wake retry budget).
void PowerS0ixConfigure(const S0ixConfig& cfg);

/// Update the default S0ix wake-source mask (RTC, PowerButton, Lid,
/// Keyboard/HID, Network WoL, EC `_Qxx`). Returns false on empty mask.
bool PowerS0ixSetWakeMask(u32 wake_mask);

/// Register a device for S0ix Modern Standby quiesce/resume tracking.
bool PowerS0ixRegisterDevice(const char* name, S0ixDeviceVerdict (*quiesce)(void* ctx), void (*resume)(void* ctx),
                             void* ctx = nullptr);

/// Register a permanent S0ix veto naming the blocking driver and reason.
bool PowerS0ixVeto(const char* name, const char* reason);

/// Request descriptor for structured S0ix Modern Standby entry.
struct S0ixEnterRequest
{
    u32 idle_budget_ms = 0u;
    u32 wake_mask = kS0ixUseConfiguredWakeMask;
    const S0ixPlatformHooks* hooks = nullptr;
};

/// Result of mode-aware system suspend dispatch (`PowerSuspendSystem`).
struct PowerSuspendDispatchResult
{
    SuspendMode mode = SuspendMode::Unsupported;
    bool used_s0ix = false;
    SuspendOutcome s3_outcome = SuspendOutcome::NoAcpiSleepState;
    S0ixOutcome s0ix_outcome = S0ixOutcome::Unsupported;
    bool succeeded = false;
};

/// Enter S0ix Modern Standby (`Active -> ScreenOff -> Lps0Entry -> DeepIdle ->
/// Lps0Exit -> Active`) when FADT advertises `LOW_POWER_S0_IDLE_CAPABLE`.
/// Checks `PowerSuspendModeProbe()`, honors `PowerSuspendVeto` and
/// `PowerSuspendRegister` `prepare` refusals (rolling back in reverse order),
/// and runs `resume` callbacks in reverse order on exit. Leaves existing S3
/// `PowerSuspendToRam()` semantics completely untouched.
S0ixOutcome PowerEnterS0ix(u32 wake_mask = kS0ixUseConfiguredWakeMask, const S0ixPlatformHooks* hooks = nullptr,
                           u32 idle_budget_ms = 0u);

/// Budgeted S0ix Modern Standby entry/exit flow taking an explicit idle budget
/// in milliseconds as its leading argument.
S0ixOutcome PowerEnterS0ixBudgeted(u32 idle_budget_ms, u32 wake_mask = kS0ixUseConfiguredWakeMask,
                                   const S0ixPlatformHooks* hooks = nullptr);

/// Structured overload of `PowerEnterS0ix` accepting `S0ixEnterRequest`.
S0ixOutcome PowerEnterS0ix(const S0ixEnterRequest& req);

/// Mode-aware system suspend dispatcher: queries `PowerSuspendModeProbe()` and
/// routes `SuspendMode::S3` -> `PowerSuspendToRam()` or `SuspendMode::S0ixReady`
/// -> `PowerEnterS0ixBudgeted()`. Never weakens the S3 refusal contract by
/// silently falling back across a refusal.
PowerSuspendDispatchResult PowerSuspendSystem(u32 s0ix_idle_budget_ms = 0u,
                                              u32 s0ix_wake_mask = kS0ixUseConfiguredWakeMask,
                                              const S0ixPlatformHooks* s0ix_hooks = nullptr);

/// Read-only inspection helpers for diagnostics and shell reporting.
u32 PowerSuspendParticipantCount();
u32 PowerSuspendVetoCount();
const char* PowerSuspendVetoNameAt(u32 idx);
const char* PowerSuspendVetoReasonAt(u32 idx);
u32 PowerS0ixWakeMask();
u32 PowerS0ixDeviceCount();
u32 PowerS0ixVetoCount();

/// Log the participant + veto lists (one line each, Info level).
void PowerSuspendReport();

/// Register the platform's own S3 participants (serial, PS/2). Called
/// once from the boot bring-up, after those drivers are initialised.
void PowerSuspendInit();

/// Boot self-test. With `run_live_cycle` false this only validates the
/// refusal bookkeeping and emits `[suspend-selftest] PASS`. With it
/// true (kernel cmdline `s3test=1`) it performs a REAL S3 cycle: the
/// machine suspends and stays down until the platform delivers a wake
/// event, then logs the resume proof. Only the harness sets that —
/// a normal boot must never suspend itself.
void PowerSuspendSelfTest(bool run_live_cycle);

#if defined(DUETOS_HOST_TEST)
void PowerSuspendResetForHostTest();
void PowerResumePlatformForHostTest();
void PowerSuspendSetFadtFlagsForHostTest(u32 flags, bool present);
#endif

} // namespace duetos::power
