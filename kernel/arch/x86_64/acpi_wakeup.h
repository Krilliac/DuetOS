#pragma once

#include "util/types.h"

/*
 * DuetOS — ACPI S3 wake trampoline + CPU context save/restore.
 *
 * S3 (suspend-to-RAM) powers the CPU off. Everything architectural —
 * GDTR, IDTR, TR, CR0/CR3/CR4, EFER, the SYSCALL MSRs, FS/GS bases —
 * is lost, and the platform re-enters the OS in 16-bit REAL MODE at
 * the physical address the OS published in the FACS firmware waking
 * vector. This file owns the round trip:
 *
 *   suspend: AcpiWakeArm()      — copy the trampoline blob to low
 *                                 memory, publish the waking vector
 *            AcpiSuspendEnter() — save CPU context, call the sleep
 *                                 writer, and (on wake) return 1
 *   resume:  firmware -> 0x9000 real mode
 *            -> trampoline: real -> protected -> long mode, kernel CR3
 *            -> AcpiWakeResume64: restore raw architectural state
 *            -> returns into AcpiSuspendEnter's caller with 1
 *
 * The trampoline is a byte-for-byte copy of the linked blob into
 * physical 0x9000 (the AP trampoline owns 0x8000; the frame allocator
 * keeps the whole low 1 MiB reserved, so neither page is allocatable).
 *
 * Restoration is by SAVED RAW VALUE, not by replaying the boot init
 * functions. Replaying GdtInit/IdtInit/SyscallInit would re-derive
 * state that is *supposed* to be identical but silently is not — TSS
 * RSP0, for instance, is owned by the scheduler and would be zeroed.
 * The one exception is the TSS descriptor's BUSY bit: it survives in
 * the in-memory GDT across S3, and `ltr` on a busy TSS raises #GP, so
 * the resume path clears it before reloading TR.
 *
 * "Cannot suspend" is a first-class answer, never a zero. AcpiWakeArm
 * returns false when there is no FACS, no `\_S3` package, or the
 * waking-vector write did not read back — and the caller must refuse
 * the suspend rather than proceed with an unset vector, which would
 * resume the machine into whatever the previous OS left at that
 * address.
 *
 * Context: kernel, BSP only, interrupts disabled across the whole
 * save/enter/restore window. APs must be parked before entry — see
 * kernel/power/suspend.cpp.
 */

namespace duetos::arch
{

/// Architectural CPU state saved across S3. Layout is shared with
/// acpi_wakeup.S by byte offset; the static_asserts in acpi_wakeup.cpp
/// are the contract. Do not reorder without updating both.
#if defined(DUETOS_HOST_TEST) && defined(_MSC_VER) && !defined(__clang__)
struct AcpiWakeContext
{
    u64 tss_rsp0;
    u32 resume_count;
};
#else
struct [[gnu::packed]] AcpiWakeContext
{
    u64 rsp;            // 0   kernel stack at the save point
    u64 cr0;            // 8
    u64 cr3;            // 16  kernel PML4 physical — also fed to the trampoline
    u64 cr4;            // 24
    u64 efer;           // 32
    u64 star;           // 40  SYSCALL selectors
    u64 lstar;          // 48  SYSCALL entry RIP
    u64 sfmask;         // 56  SYSCALL RFLAGS mask
    u64 fs_base;        // 64
    u64 gs_base;        // 72
    u64 kernel_gs_base; // 80  swapgs shadow
    u64 tss_rsp0;       // 88  scheduler-owned; restored so ring 3 keeps working
    u8 gdtr[10];        // 96  sgdt image (limit + base)
    u8 idtr[10];        // 106 sidt image
    u16 tr;             // 116 task register selector
    u16 cs;             // 118
    u16 ss;             // 120
    u16 ds;             // 122
    u32 resume_count;   // 124 incremented by the resume path — wake proof
};
#endif

/// Physical address the trampoline blob is copied to and that the
/// FACS waking vector points at. Below 1 MiB and 16-byte aligned, as
/// firmware builds a real-mode CS:IP from it.
inline constexpr u64 kAcpiWakePhys = 0x9000;
inline constexpr u64 kAcpiWakeLowMemLimit = 0x100000ULL;        // 1 MiB real-mode ceiling
inline constexpr u64 kAcpiWakeConventionalCeiling = 0xA0000ULL; // 640 KiB UEFI safe ceiling (below VGA/EBDA/ROM)
inline constexpr u64 kAcpiWakeApTrampolineEnd = 0x9000ULL;      // AP trampoline owns 0x8000..0x8FFF
inline constexpr u64 kAcpiWakeMaxPhys64 = 1ULL << 52;           // x86_64 52-bit physical address ceiling

// ACPI 6.5 §5.2.10 (Table 5.10) FACS field offsets and flags.
inline constexpr u32 kFacsOffSignature = 0u;
inline constexpr u32 kFacsOffLength = 4u;
inline constexpr u32 kFacsOffHardwareSignature = 8u;
inline constexpr u32 kFacsOffFirmwareWakingVector = 12u;
inline constexpr u32 kFacsOffGlobalLock = 16u;
inline constexpr u32 kFacsOffFlags = 20u;
inline constexpr u32 kFacsOffXFirmwareWakingVector = 24u;
inline constexpr u32 kFacsOffVersion = 32u;
inline constexpr u32 kFacsOffOspmFlags = 36u;
inline constexpr u32 kFacsMinLength = 64u;
inline constexpr u32 kFacsFlag64BitWakeSupported = 1u << 1;
inline constexpr u32 kFacsOspmFlag64BitWake = 1u << 0;

/// Pure validation of a real-mode wake trampoline physical page: must lie
/// inside the reserved low-1-MiB window `[0x9000, 0xFF000]`, be 4 KiB
/// page-aligned (guaranteeing 16-byte real-mode paragraph alignment), and
/// fit within one 4 KiB page without overlapping IVT/BDA or AP trampoline.
constexpr bool AcpiWakePhysPageValid(u64 wake_phys, u64 blob_bytes = 0x1000ULL)
{
    return blob_bytes > 0ULL && blob_bytes <= 0x1000ULL && wake_phys >= kAcpiWakeApTrampolineEnd &&
           (wake_phys & 0xFFFULL) == 0ULL && wake_phys <= (kAcpiWakeLowMemLimit - 0x1000ULL);
}

enum class FacsWakePolicyStatus : u8
{
    Ok = 0,
    NullTable,
    BadSignature,
    TruncatedLength,
    InvalidVector,
    Unsupported64BitWake,
    WriteDidNotStick,
};

struct FacsWakeArmResult
{
    FacsWakePolicyStatus status = FacsWakePolicyStatus::NullTable;
    u8 version = 0u;
    u32 facs_flags = 0u;
    u32 written_vector32 = 0u;
    u64 written_x_vector64 = 0ULL;
    bool cleared_x_vector = false;
    bool cleared_64bit_ospm_flag = false;
};

namespace detail
{

inline u32 FacsReadVolatileLe32(const volatile u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline void FacsWriteVolatileLe32(volatile u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

inline u64 FacsReadVolatileLe64(const volatile u8* p)
{
    return static_cast<u64>(FacsReadVolatileLe32(p)) | (static_cast<u64>(FacsReadVolatileLe32(p + 4)) << 32u);
}

inline void FacsWriteVolatileLe64(volatile u8* p, u64 v)
{
    FacsWriteVolatileLe32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
    FacsWriteVolatileLe32(p + 4, static_cast<u32>((v >> 32u) & 0xFFFFFFFFULL));
}

} // namespace detail

/// Program a 32-bit real-mode S3 waking vector into an ACPI FACS table per
/// ACPI 6.5 §5.2.10, hardened for UEFI / OVMF real-silicon firmware:
///   - Validates signature `"FACS"`, table length `>= 64`, and real-mode
///     vector bounds (`0 < vec < 1 MiB`, 16-byte aligned).
///   - Unconditionally zeroes 64-bit `X_FIRMWARE_WAKING_VECTOR` (offset 24)
///     whenever the FACS spans offset 32 (even if `version == 0`), so UEFI
///     firmware never jumps to a stale 64-bit waking vector instead of the
///     real-mode trampoline.
///   - Clears `OspmFlags` bit 0 (`64BIT_WAKE_F`, offset 36) if present.
///   - Writes 32-bit `FIRMWARE_WAKING_VECTOR` (offset 12) and verifies every
///     field via volatile read-back.
inline FacsWakeArmResult FacsApplyRealModeWakingVector(u8* facs_bytes, u32 facs_buf_len, u32 real_mode_vector)
{
    FacsWakeArmResult res{};
    if (facs_bytes == nullptr)
    {
        res.status = FacsWakePolicyStatus::NullTable;
        return res;
    }
    if (facs_buf_len < kFacsMinLength)
    {
        res.status = FacsWakePolicyStatus::TruncatedLength;
        return res;
    }
    if (real_mode_vector == 0u || real_mode_vector >= static_cast<u32>(kAcpiWakeLowMemLimit) ||
        (real_mode_vector & 0xFu) != 0u)
    {
        res.status = FacsWakePolicyStatus::InvalidVector;
        return res;
    }

    volatile u8* facs = facs_bytes;
    if (facs[0] != static_cast<u8>('F') || facs[1] != static_cast<u8>('A') || facs[2] != static_cast<u8>('C') ||
        facs[3] != static_cast<u8>('S'))
    {
        res.status = FacsWakePolicyStatus::BadSignature;
        return res;
    }

    const u32 facs_len = detail::FacsReadVolatileLe32(facs + kFacsOffLength);
    if (facs_len < kFacsMinLength || facs_len > facs_buf_len)
    {
        res.status = FacsWakePolicyStatus::TruncatedLength;
        return res;
    }

    res.version = facs[kFacsOffVersion];
    res.facs_flags = detail::FacsReadVolatileLe32(facs + kFacsOffFlags);

    // Zero 64-bit X_FIRMWARE_WAKING_VECTOR on every >= 64-byte FACS so
    // UEFI/OVMF firmware never prefers a stale 64-bit vector over 0x9000.
    detail::FacsWriteVolatileLe64(facs + kFacsOffXFirmwareWakingVector, 0ULL);
    res.cleared_x_vector = true;

    // Clear OSPM 64BIT_WAKE_F (offset 36, bit 0) when the FACS covers it.
    const u32 ospm_before = detail::FacsReadVolatileLe32(facs + kFacsOffOspmFlags);
    const u32 ospm_after = ospm_before & ~kFacsOspmFlag64BitWake;
    detail::FacsWriteVolatileLe32(facs + kFacsOffOspmFlags, ospm_after);
    res.cleared_64bit_ospm_flag = (ospm_before & kFacsOspmFlag64BitWake) != 0u;

    // Publish the 32-bit real-mode waking vector last.
    detail::FacsWriteVolatileLe32(facs + kFacsOffFirmwareWakingVector, real_mode_vector);

    // Read back all programmed fields to verify the FACS mapping is writable.
    const u32 rb_vec32 = detail::FacsReadVolatileLe32(facs + kFacsOffFirmwareWakingVector);
    const u64 rb_xvec64 = detail::FacsReadVolatileLe64(facs + kFacsOffXFirmwareWakingVector);
    const u32 rb_ospm = detail::FacsReadVolatileLe32(facs + kFacsOffOspmFlags);
    if (rb_vec32 != real_mode_vector || rb_xvec64 != 0ULL || (rb_ospm & kFacsOspmFlag64BitWake) != 0u)
    {
        res.status = FacsWakePolicyStatus::WriteDidNotStick;
        return res;
    }

    res.status = FacsWakePolicyStatus::Ok;
    res.written_vector32 = rb_vec32;
    res.written_x_vector64 = rb_xvec64;
    return res;
}

/// Companion ACPI §5.2.10 policy helper for 64-bit protected/long-mode FACS
/// waking vectors: requires FACS version >= 1 and `64BIT_WAKE_SUPPORTED_F`,
/// zeroes 32-bit `FIRMWARE_WAKING_VECTOR`, writes `X_FIRMWARE_WAKING_VECTOR`,
/// and sets `OspmFlags` bit 0 (`64BIT_WAKE_F`).
inline FacsWakeArmResult FacsApply64BitWakingVector(u8* facs_bytes, u32 facs_buf_len, u64 wake64_vector)
{
    FacsWakeArmResult res{};
    if (facs_bytes == nullptr)
    {
        res.status = FacsWakePolicyStatus::NullTable;
        return res;
    }
    if (facs_buf_len < kFacsMinLength)
    {
        res.status = FacsWakePolicyStatus::TruncatedLength;
        return res;
    }
    if (wake64_vector == 0ULL)
    {
        res.status = FacsWakePolicyStatus::InvalidVector;
        return res;
    }

    volatile u8* facs = facs_bytes;
    if (facs[0] != static_cast<u8>('F') || facs[1] != static_cast<u8>('A') || facs[2] != static_cast<u8>('C') ||
        facs[3] != static_cast<u8>('S'))
    {
        res.status = FacsWakePolicyStatus::BadSignature;
        return res;
    }

    const u32 facs_len = detail::FacsReadVolatileLe32(facs + kFacsOffLength);
    if (facs_len < kFacsMinLength || facs_len > facs_buf_len)
    {
        res.status = FacsWakePolicyStatus::TruncatedLength;
        return res;
    }

    res.version = facs[kFacsOffVersion];
    res.facs_flags = detail::FacsReadVolatileLe32(facs + kFacsOffFlags);
    if (res.version < 1u || (res.facs_flags & kFacsFlag64BitWakeSupported) == 0u)
    {
        res.status = FacsWakePolicyStatus::Unsupported64BitWake;
        return res;
    }

    detail::FacsWriteVolatileLe32(facs + kFacsOffFirmwareWakingVector, 0u);
    detail::FacsWriteVolatileLe64(facs + kFacsOffXFirmwareWakingVector, wake64_vector);
    const u32 ospm_after = detail::FacsReadVolatileLe32(facs + kFacsOffOspmFlags) | kFacsOspmFlag64BitWake;
    detail::FacsWriteVolatileLe32(facs + kFacsOffOspmFlags, ospm_after);

    const u32 rb_vec32 = detail::FacsReadVolatileLe32(facs + kFacsOffFirmwareWakingVector);
    const u64 rb_xvec64 = detail::FacsReadVolatileLe64(facs + kFacsOffXFirmwareWakingVector);
    const u32 rb_ospm = detail::FacsReadVolatileLe32(facs + kFacsOffOspmFlags);
    if (rb_vec32 != 0u || rb_xvec64 != wake64_vector || (rb_ospm & kFacsOspmFlag64BitWake) == 0u)
    {
        res.status = FacsWakePolicyStatus::WriteDidNotStick;
        return res;
    }

    res.status = FacsWakePolicyStatus::Ok;
    res.written_vector32 = rb_vec32;
    res.written_x_vector64 = rb_xvec64;
    return res;
}

// ---------------------------------------------------------------------------
// Pure UEFI vs legacy BIOS waking-vector planner & FACS HardwareSignature
// verification (ACPI 6.5 §5.2.10). Freestanding and host-testable.
// ---------------------------------------------------------------------------

enum class AcpiWakeFirmwareMode : u8
{
    LegacyBios = 0,
    Uefi = 1,
};

enum class AcpiWakeVectorKind : u8
{
    None = 0,
    RealMode32 = 1,
    LongMode64 = 2,
};

enum class AcpiWakePlanStatus : u8
{
    Ok = 0,
    InvalidFacs,
    InvalidWakePage,
    Unsupported64BitWake,
    HardwareSignatureMismatch,
    MissingVector,
};

enum class LowMemPageRegionKind : u8
{
    Unusable = 0,
    Available = 1,
    AcpiNvs = 2,
    Reserved = 3,
};

struct LowMemWakePageCandidate
{
    u64 phys_base = 0ULL;
    u64 length_bytes = 0ULL;
    LowMemPageRegionKind kind = LowMemPageRegionKind::Unusable;
};

struct FacsHardwareSignatureCheck
{
    bool valid = false;
    bool matched = false;
    u32 expected = 0u;
    u32 actual = 0u;
};

struct AcpiWakePlanRequest
{
    AcpiWakeFirmwareMode firmware_mode = AcpiWakeFirmwareMode::LegacyBios;
    bool prefer_64bit_wake = false;
    bool verify_hardware_signature = false;
    u32 expected_hardware_signature = 0u;
    u8 facs_version = 0u;
    u32 facs_flags = 0u;
    u32 facs_length = 0u;
    u32 facs_hardware_signature = 0u;
    bool facs_signature_valid = false;
    u64 real_mode_wake_phys = kAcpiWakePhys;
    u64 wake64_entry_phys = 0ULL;
    u64 trampoline_blob_bytes = 0x1000ULL;
};

struct AcpiWakeVectorPlan
{
    AcpiWakePlanStatus status = AcpiWakePlanStatus::InvalidFacs;
    AcpiWakeVectorKind kind = AcpiWakeVectorKind::None;
    u32 firmware_waking_vector = 0u;
    u64 x_firmware_waking_vector = 0ULL;
    bool clear_firmware_waking_vector = false;
    bool clear_x_firmware_waking_vector = false;
    bool set_ospm_64bit_wake_flag = false;
    bool clear_ospm_64bit_wake_flag = false;
    u32 verified_hardware_signature = 0u;
};

/// Validate a custom low-memory wake page. In UEFI strict-640K mode, pages must
/// lie within `[0x9000, 0x9F000]` (below the 0xA0000 VGA/EBDA/ROM hole); in
/// legacy BIOS mode, `[0x9000, 0xFF000]` is accepted.
constexpr bool AcpiWakeCustomLowPageValid(u64 wake_phys, u64 blob_bytes = 0x1000ULL, bool uefi_strict_640k = true)
{
    if (!AcpiWakePhysPageValid(wake_phys, blob_bytes))
    {
        return false;
    }
    if (uefi_strict_640k && wake_phys > (kAcpiWakeConventionalCeiling - 0x1000ULL))
    {
        return false;
    }
    return true;
}

/// Select a safe 4 KiB-aligned low-memory wake page `< 0xA0000` from a memory
/// region list. Prefers `preferred_phys` (`0x9000`) when covered by an eligible
/// region (Available preferred over AcpiNvs/Reserved), otherwise selects the
/// lowest valid 4 KiB-aligned page `< 0xA0000`. Returns 0 if none is usable.
constexpr u64 AcpiSelectLowMemWakePage(const LowMemWakePageCandidate* regions, u32 count,
                                       u64 preferred_phys = kAcpiWakePhys, bool allow_reserved_or_nvs = true)
{
    if (regions == nullptr || count == 0u)
    {
        return 0ULL;
    }

    const bool pref_valid = AcpiWakeCustomLowPageValid(preferred_phys, 0x1000ULL, true);
    bool pref_hit = false;
    u32 pref_prio = 0u;

    bool avail_hit = false;
    u64 best_avail = 0ULL;
    bool nvs_hit = false;
    u64 best_nvs = 0ULL;

    for (u32 i = 0u; i < count; ++i)
    {
        const LowMemWakePageCandidate& r = regions[i];
        if (r.length_bytes == 0ULL || r.length_bytes > (~0ULL - r.phys_base))
        {
            continue;
        }
        u32 prio = 0u;
        if (r.kind == LowMemPageRegionKind::Available)
        {
            prio = 2u;
        }
        else if (allow_reserved_or_nvs &&
                 (r.kind == LowMemPageRegionKind::AcpiNvs || r.kind == LowMemPageRegionKind::Reserved))
        {
            prio = 1u;
        }
        else
        {
            continue;
        }

        const u64 r_end = r.phys_base + r.length_bytes;
        u64 lo = (r.phys_base < kAcpiWakeApTrampolineEnd) ? kAcpiWakeApTrampolineEnd : r.phys_base;
        lo = (lo + 0xFFFULL) & ~0xFFFULL;
        u64 hi = (r_end > kAcpiWakeConventionalCeiling) ? kAcpiWakeConventionalCeiling : r_end;
        hi = hi & ~0xFFFULL;
        if (lo >= hi)
        {
            continue;
        }

        if (pref_valid && lo <= preferred_phys && (preferred_phys + 0x1000ULL) <= hi && prio > pref_prio)
        {
            pref_hit = true;
            pref_prio = prio;
        }
        if (prio == 2u)
        {
            if (!avail_hit || lo < best_avail)
            {
                avail_hit = true;
                best_avail = lo;
            }
        }
        else
        {
            if (!nvs_hit || lo < best_nvs)
            {
                nvs_hit = true;
                best_nvs = lo;
            }
        }
    }

    if (pref_hit)
    {
        return preferred_phys;
    }
    if (avail_hit)
    {
        return best_avail;
    }
    if (nvs_hit)
    {
        return best_nvs;
    }
    return 0ULL;
}

/// Strictly read-only verification of FACS `HardwareSignature` (offset 8)
/// against a previously captured boot-time signature.
inline FacsHardwareSignatureCheck FacsVerifyHardwareSignature(const u8* facs_bytes, u32 facs_buf_len,
                                                              u32 expected_signature)
{
    FacsHardwareSignatureCheck res{};
    res.expected = expected_signature;
    if (facs_bytes == nullptr || facs_buf_len < kFacsMinLength)
    {
        return res;
    }
    const volatile u8* facs = facs_bytes;
    if (facs[0] != static_cast<u8>('F') || facs[1] != static_cast<u8>('A') || facs[2] != static_cast<u8>('C') ||
        facs[3] != static_cast<u8>('S'))
    {
        return res;
    }
    const u32 facs_len = detail::FacsReadVolatileLe32(facs + kFacsOffLength);
    if (facs_len < kFacsMinLength || facs_len > facs_buf_len)
    {
        return res;
    }
    res.valid = true;
    res.actual = detail::FacsReadVolatileLe32(facs + kFacsOffHardwareSignature);
    res.matched = (res.actual == expected_signature);
    return res;
}

/// Parse read-only FACS header fields into an `AcpiWakePlanRequest`.
inline bool FacsParseHeaderMetadata(const u8* facs_bytes, u32 facs_buf_len, AcpiWakePlanRequest* out_req)
{
    if (facs_bytes == nullptr || out_req == nullptr || facs_buf_len < kFacsMinLength)
    {
        return false;
    }
    const volatile u8* facs = facs_bytes;
    if (facs[0] != static_cast<u8>('F') || facs[1] != static_cast<u8>('A') || facs[2] != static_cast<u8>('C') ||
        facs[3] != static_cast<u8>('S'))
    {
        out_req->facs_signature_valid = false;
        return false;
    }
    const u32 facs_len = detail::FacsReadVolatileLe32(facs + kFacsOffLength);
    if (facs_len < kFacsMinLength || facs_len > facs_buf_len)
    {
        out_req->facs_signature_valid = false;
        out_req->facs_length = facs_len;
        return false;
    }
    out_req->facs_signature_valid = true;
    out_req->facs_length = facs_len;
    out_req->facs_hardware_signature = detail::FacsReadVolatileLe32(facs + kFacsOffHardwareSignature);
    out_req->facs_flags = detail::FacsReadVolatileLe32(facs + kFacsOffFlags);
    out_req->facs_version = facs[kFacsOffVersion];
    return true;
}

/// Pure UEFI vs legacy BIOS waking-vector planner per ACPI 6.5 §5.2.10:
///   - Enforces FACS validity and optional `HardwareSignature` match.
///   - Selects 64-bit `X_FIRMWARE_WAKING_VECTOR` only when UEFI mode, caller
///     prefers 64-bit wake, FACS version >= 1, and `64BIT_WAKE_SUPPORTED_F` is
///     set; clears 32-bit `FIRMWARE_WAKING_VECTOR` and sets `64BIT_WAKE_F`.
///   - Selects 32-bit real-mode `FIRMWARE_WAKING_VECTOR` otherwise (or falls
///     back to it when a valid low-memory wake page is provided); rejects
///     unaligned / >= 1 MiB (and >= 0xA0000 in UEFI mode) vectors, clears
///     `X_FIRMWARE_WAKING_VECTOR`, and clears `64BIT_WAKE_F`.
constexpr AcpiWakeVectorPlan AcpiWakePlanVector(const AcpiWakePlanRequest& req)
{
    AcpiWakeVectorPlan plan{};
    if (!req.facs_signature_valid || req.facs_length < kFacsMinLength)
    {
        plan.status = AcpiWakePlanStatus::InvalidFacs;
        return plan;
    }
    if (req.verify_hardware_signature && req.facs_hardware_signature != req.expected_hardware_signature)
    {
        plan.status = AcpiWakePlanStatus::HardwareSignatureMismatch;
        plan.verified_hardware_signature = req.facs_hardware_signature;
        return plan;
    }

    const bool facs_64bit_capable = (req.firmware_mode == AcpiWakeFirmwareMode::Uefi) && (req.facs_version >= 1u) &&
                                    ((req.facs_flags & kFacsFlag64BitWakeSupported) != 0u);

    if (req.prefer_64bit_wake)
    {
        if (facs_64bit_capable)
        {
            if (req.wake64_entry_phys == 0ULL)
            {
                plan.status = AcpiWakePlanStatus::MissingVector;
                return plan;
            }
            if ((req.wake64_entry_phys & 0xFULL) != 0ULL || req.wake64_entry_phys >= kAcpiWakeMaxPhys64)
            {
                plan.status = AcpiWakePlanStatus::InvalidWakePage;
                return plan;
            }
            plan.status = AcpiWakePlanStatus::Ok;
            plan.kind = AcpiWakeVectorKind::LongMode64;
            plan.firmware_waking_vector = 0u;
            plan.x_firmware_waking_vector = req.wake64_entry_phys;
            plan.clear_firmware_waking_vector = true;
            plan.clear_x_firmware_waking_vector = false;
            plan.set_ospm_64bit_wake_flag = true;
            plan.clear_ospm_64bit_wake_flag = false;
            plan.verified_hardware_signature = req.facs_hardware_signature;
            return plan;
        }
        if (req.real_mode_wake_phys == 0ULL)
        {
            plan.status = AcpiWakePlanStatus::Unsupported64BitWake;
            return plan;
        }
    }

    if (req.real_mode_wake_phys == 0ULL)
    {
        plan.status = AcpiWakePlanStatus::MissingVector;
        return plan;
    }
    const bool uefi_strict = (req.firmware_mode == AcpiWakeFirmwareMode::Uefi);
    if (!AcpiWakeCustomLowPageValid(req.real_mode_wake_phys, req.trampoline_blob_bytes, uefi_strict))
    {
        plan.status = AcpiWakePlanStatus::InvalidWakePage;
        return plan;
    }

    plan.status = AcpiWakePlanStatus::Ok;
    plan.kind = AcpiWakeVectorKind::RealMode32;
    plan.firmware_waking_vector = static_cast<u32>(req.real_mode_wake_phys);
    plan.x_firmware_waking_vector = 0ULL;
    plan.clear_firmware_waking_vector = false;
    plan.clear_x_firmware_waking_vector = true;
    plan.set_ospm_64bit_wake_flag = false;
    plan.clear_ospm_64bit_wake_flag = true;
    plan.verified_hardware_signature = req.facs_hardware_signature;
    return plan;
}

/// Apply a validated `AcpiWakeVectorPlan` directly to a writable FACS buffer.
inline FacsWakeArmResult FacsApplyWakePlan(u8* facs_bytes, u32 facs_buf_len, const AcpiWakeVectorPlan& plan)
{
    FacsWakeArmResult res{};
    if (plan.status != AcpiWakePlanStatus::Ok)
    {
        res.status = (plan.status == AcpiWakePlanStatus::Unsupported64BitWake)
                         ? FacsWakePolicyStatus::Unsupported64BitWake
                         : FacsWakePolicyStatus::InvalidVector;
        return res;
    }
    if (plan.kind == AcpiWakeVectorKind::LongMode64)
    {
        return FacsApply64BitWakingVector(facs_bytes, facs_buf_len, plan.x_firmware_waking_vector);
    }
    if (plan.kind == AcpiWakeVectorKind::RealMode32)
    {
        return FacsApplyRealModeWakingVector(facs_bytes, facs_buf_len, plan.firmware_waking_vector);
    }
    res.status = FacsWakePolicyStatus::InvalidVector;
    return res;
}

/// Copy the trampoline to `kAcpiWakePhys`, seed its parameter block
/// (kernel CR3 + the 64-bit resume entry), and publish the address in
/// the FACS firmware waking vector.
///
/// Returns false when the blob does not fit its page, there is no
/// usable FACS, or the waking-vector write did not read back. On
/// false the caller MUST NOT enter S3.
bool AcpiWakeArm();

/// Save architectural CPU state into `ctx`, then call `enter_sleep`
/// (which writes PM1 SLP_TYP/SLP_EN). Returns 0 if `enter_sleep`
/// returned — i.e. the platform declined the transition and we never
/// slept — and 1 when the machine actually suspended and resumed
/// through the trampoline. Distinguishing those two is the whole
/// point: a "0" caller must not report a successful suspend cycle.
///
/// Caller must have interrupts disabled. `ctx` must be the same
/// object AcpiWakeArm was told about (it is the module-global one).
extern "C" u32 AcpiSuspendEnter(AcpiWakeContext* ctx, void (*enter_sleep)());

/// The module-global context. Shared with the resume path, which runs
/// before any C++ argument passing is possible.
AcpiWakeContext& AcpiWakeContextGet();

/// Pure-logic boot self-test of the context layout + the trampoline
/// blob's size/alignment invariants. Panics on mismatch; emits one
/// `[acpi-wake-selftest] PASS` line. Touches no hardware.
void AcpiWakeSelfTest();

/// Record SMP AP park/resume telemetry for the most recent S3 cycle.
void AcpiWakeRecordSmpCycle(u32 parked_aps, u32 resumed_aps);
u32 AcpiWakeLastParkedAps();
u32 AcpiWakeLastResumedAps();

/// Retrieve the boot-time FACS `HardwareSignature` latched on the first
/// successful FACS inspection. Returns false if no FACS was observed yet.
bool AcpiWakeBootFacsHardwareSignature(u32* out_sig);

} // namespace duetos::arch
