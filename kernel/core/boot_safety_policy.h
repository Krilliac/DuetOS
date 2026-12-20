#pragma once

/*
 * DuetOS — Boot safety, hardware-probe, and no-disk-write cmdline policy.
 *
 * Pure freestanding C++23 header with zero standard-library or runtime
 * dependencies so the exact same parser compiles into:
 *   - early kernel boot (`boot_bringup.cpp`),
 *   - GPU / storage / IOMMU / framebuffer drivers,
 *   - hosted C++23 unit tests (`tests/host/test_gop_cmdline_wave23.cpp`).
 *
 * Supported whitespace-delimited kernel command-line tokens:
 *   - `hw-safe=1`          : conservative bare-metal safe mode — enables
 *                            `safe_mode`, `nomodeset`, `no_disk_write`,
 *                            and defaults `iommu_mode` to `Off` unless an
 *                            explicit `iommu=off|passthrough|strict` token
 *                            is also supplied.
 *   - `nomodeset`          : skip native GPU modesetting; keep UEFI GOP /
 *     `nomodeset=1`          firmware linear framebuffer untouched.
 *   - `no-disk-write`      : force storage / filesystem layers into
 *     `no-disk-write=1`      read-only posture (protects host OS disks).
 *   - `duetos-hw-probe=1`  : enter bounded bare-metal hardware probe mode.
 *   - `iommu=off`          : disable IOMMU translation at boot.
 *   - `iommu=passthrough`  : enable IOMMU in identity-passthrough mode.
 *   - `iommu=strict`       : enable IOMMU in strict DMA isolation mode.
 *   - `iommu=intremap`     : opt into live hardware Interrupt Remapping
 *                            activation (VT-d IRTA/SIRTP/IRE or AMD-Vi
 *                            per-device IRT/DTE) when IOMMU translation is
 *                            active; orthogonal to `iommu=off|passthrough|strict`.
 *   - `iommu-fault-probe=1`: DMA isolation proof for the QEMU IOMMU smoke. The
 *                            AHCI driver issues one IDENTIFY into an
 *                            unregistered frame and reports whether the IOMMU
 *                            blocked it (`[dma-fault-probe] PASS|FAIL|NOFAULT|SKIP`).
 *                            Never set on a production command line.
 *
 * Precedence:
 *   - Exact whitespace-delimited, case-sensitive token matching (no
 *     substring false positives).
 *   - Among multiple explicit `iommu=` tokens, the last valid token wins.
 *   - `hw-safe=1` always forces `nomodeset = true` and `no_disk_write = true`,
 *     and sets `iommu_mode = Off` when no explicit `iommu=` token is present.
 */

#include "util/types.h"

namespace duetos::core
{

enum class BootIommuMode : u8
{
    Default = 0,
    Off = 1,
    Passthrough = 2,
    Strict = 3,
};

struct BootSafetyPolicy
{
    bool safe_mode = false;
    bool nomodeset = false;
    bool no_disk_write = false;
    bool hw_probe = false;
    BootIommuMode iommu_mode = BootIommuMode::Default;
    bool iommu_explicit = false;
    bool iommu_intremap = false;
    bool iommu_fault_probe = false;
};

namespace detail
{

constexpr bool SafetyIsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

constexpr bool SafetySpanEquals(const char* start, const char* end, const char* lit)
{
    const char* a = start;
    const char* b = lit;
    while (a < end && *b != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return a == end && *b == '\0';
}

inline constinit BootSafetyPolicy g_boot_safety_policy{};
inline constinit bool g_boot_safety_policy_initialized = false;

} // namespace detail

/// Human-readable label for a `BootIommuMode` value (for boot logs).
constexpr const char* BootIommuModeName(BootIommuMode mode)
{
    switch (mode)
    {
    case BootIommuMode::Default:
        return "default";
    case BootIommuMode::Off:
        return "off";
    case BootIommuMode::Passthrough:
        return "passthrough";
    case BootIommuMode::Strict:
        return "strict";
    }
    return "default";
}

/// Pure, constexpr parser turning a NUL-terminated kernel command line into
/// a resolved `BootSafetyPolicy`. Safe on nullptr or empty strings.
constexpr BootSafetyPolicy BootSafetyPolicyParse(const char* cmdline)
{
    BootSafetyPolicy policy{};
    if (cmdline == nullptr)
    {
        return policy;
    }

    const char* p = cmdline;
    while (*p != '\0')
    {
        while (detail::SafetyIsSpace(*p))
        {
            ++p;
        }
        if (*p == '\0')
        {
            break;
        }
        const char* tok_start = p;
        while (*p != '\0' && !detail::SafetyIsSpace(*p))
        {
            ++p;
        }
        const char* tok_end = p;

        if (detail::SafetySpanEquals(tok_start, tok_end, "hw-safe=1"))
        {
            policy.safe_mode = true;
            policy.nomodeset = true;
            policy.no_disk_write = true;
        }
        else if (detail::SafetySpanEquals(tok_start, tok_end, "nomodeset") ||
                 detail::SafetySpanEquals(tok_start, tok_end, "nomodeset=1"))
        {
            policy.nomodeset = true;
        }
        else if (detail::SafetySpanEquals(tok_start, tok_end, "no-disk-write") ||
                 detail::SafetySpanEquals(tok_start, tok_end, "no-disk-write=1"))
        {
            policy.no_disk_write = true;
        }
        else if (detail::SafetySpanEquals(tok_start, tok_end, "duetos-hw-probe=1"))
        {
            policy.hw_probe = true;
        }
        else if (detail::SafetySpanEquals(tok_start, tok_end, "iommu=off"))
        {
            policy.iommu_mode = BootIommuMode::Off;
            policy.iommu_explicit = true;
        }
        else if (detail::SafetySpanEquals(tok_start, tok_end, "iommu=passthrough"))
        {
            policy.iommu_mode = BootIommuMode::Passthrough;
            policy.iommu_explicit = true;
        }
        else if (detail::SafetySpanEquals(tok_start, tok_end, "iommu=strict"))
        {
            policy.iommu_mode = BootIommuMode::Strict;
            policy.iommu_explicit = true;
        }
        else if (detail::SafetySpanEquals(tok_start, tok_end, "iommu=intremap"))
        {
            policy.iommu_intremap = true;
        }
        else if (detail::SafetySpanEquals(tok_start, tok_end, "iommu-fault-probe=1"))
        {
            policy.iommu_fault_probe = true;
        }
    }

    // Apply hw-safe=1 conservative IOMMU default only if the operator did not
    // supply an explicit `iommu=off|passthrough|strict` override.
    if (policy.safe_mode && !policy.iommu_explicit)
    {
        policy.iommu_mode = BootIommuMode::Off;
    }

    return policy;
}

/// Parse and cache the boot safety policy early in boot (immediately after
/// `FindBootCmdline` primes its cache while Multiboot2 info is mapped).
inline void BootSafetyPolicyInit(const char* cmdline)
{
    detail::g_boot_safety_policy = BootSafetyPolicyParse(cmdline);
    detail::g_boot_safety_policy_initialized = true;
}

/// True once `BootSafetyPolicyInit` has run.
inline bool BootSafetyPolicyInitialized()
{
    return detail::g_boot_safety_policy_initialized;
}

/// Snapshot of the cached boot safety policy.
inline BootSafetyPolicy BootSafetyPolicyGet()
{
    return detail::g_boot_safety_policy;
}

/// True iff `hw-safe=1` was active on the boot command line.
inline bool BootIsSafeMode()
{
    return detail::g_boot_safety_policy.safe_mode;
}

/// True iff native GPU modesetting must be skipped (`nomodeset`, `nomodeset=1`,
/// or `hw-safe=1`).
inline bool BootNoModeset()
{
    return detail::g_boot_safety_policy.nomodeset;
}

/// True iff storage / filesystem writes must be suppressed (`no-disk-write`,
/// `no-disk-write=1`, or `hw-safe=1`).
inline bool BootNoDiskWrite()
{
    return detail::g_boot_safety_policy.no_disk_write;
}

/// True iff `duetos-hw-probe=1` was requested on the boot command line.
inline bool BootIsHwProbe()
{
    return detail::g_boot_safety_policy.hw_probe;
}

/// Effective IOMMU boot policy (`Default`, `Off`, `Passthrough`, or `Strict`).
inline BootIommuMode BootIommuPolicy()
{
    return detail::g_boot_safety_policy.iommu_mode;
}

/// True iff IOMMU enable must be skipped for `cmdline`: the resolved policy
/// (last `iommu=` token wins, `hw-safe=1` default) is Off.
inline bool BootIommuEnableSkipped(const char* cmdline)
{
    return BootSafetyPolicyParse(cmdline).iommu_mode == BootIommuMode::Off;
}

/// True iff `iommu=intremap` was explicitly requested on the boot command line.
inline bool BootIommuIntremapRequested()
{
    return detail::g_boot_safety_policy.iommu_intremap;
}

/// True iff `iommu-fault-probe=1` was on the boot command line (QEMU smoke
/// only: the AHCI driver then runs the out-of-domain DMA probe).
inline bool BootIommuFaultProbeRequested()
{
    return detail::g_boot_safety_policy.iommu_fault_probe;
}

} // namespace duetos::core
