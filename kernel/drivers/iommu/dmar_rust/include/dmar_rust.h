// DuetOS Intel VT-d DMAR (DMA Remapping Reporting) ACPI-table
// parser C FFI — hand-written.
// Mirrors kernel/drivers/iommu/dmar_rust/src/lib.rs.

#pragma once

#include "util/types.h"

namespace duetos::drivers::iommu::dmar
{

inline constexpr u16 kDmarTypeDrhd = 0;
inline constexpr u16 kDmarTypeRmrr = 1;
inline constexpr u16 kDmarTypeAtsr = 2;
inline constexpr u16 kDmarTypeRhsa = 3;
inline constexpr u16 kDmarTypeAndd = 4;
inline constexpr u16 kDmarTypeSatc = 5;

inline constexpr u8 kDmarDrhdFlagIncludePciAll = 1u << 0;
inline constexpr u8 kDmarDrhdFlagAtsRequired = 1u << 1;

inline constexpr u8 kDmarHeaderFlagIntrRemap = 1u << 0;
inline constexpr u8 kDmarHeaderFlagX2ApicOptOut = 1u << 1;
inline constexpr u8 kDmarHeaderFlagDmaCtrlPlatformOptIn = 1u << 2;

inline constexpr u32 kDmarMaxDrhds = 16;
inline constexpr u32 kDmarMaxRmrrs = 16;
inline constexpr u32 kDmarMaxScopes = 8;
inline constexpr u32 kDmarMaxScopePath = 4;

// Device Scope types (VT-d spec 8.3.1).
inline constexpr u8 kDmarScopePciEndpoint = 1;
inline constexpr u8 kDmarScopePciSubHierarchy = 2;
inline constexpr u8 kDmarScopeIoapic = 3;
inline constexpr u8 kDmarScopeHpet = 4;
inline constexpr u8 kDmarScopeAcpiNamespace = 5;

/// One decoded device scope: `path_len` (device, function) hops from
/// `start_bus`, stored as path[2*i], path[2*i + 1].
struct DuetosDmarScope
{
    u8 scope_type;
    u8 enumeration_id;
    u8 start_bus;
    u8 path_len;
    u8 path[2 * kDmarMaxScopePath];
};

/// `scope_incomplete` != 0: a scope was malformed or did not fit the fixed
/// arrays, so `scopes[0..n_scopes)` is NOT the whole list and must not be
/// used to narrow the entry (an RMRR then applies segment-wide).
struct DuetosDmarDrhd
{
    u8 flags;
    u8 _pad0;
    u16 segment;
    u32 _pad1;
    u64 register_base;
    u8 n_scopes;
    u8 scope_incomplete;
    u8 _pad2[6];
    DuetosDmarScope scopes[kDmarMaxScopes];
};

struct DuetosDmarRmrr
{
    u16 segment;
    u8 _pad[6];
    u64 base_address;
    u64 limit_address;
    u8 n_scopes;
    u8 scope_incomplete;
    u8 _pad2[6];
    DuetosDmarScope scopes[kDmarMaxScopes];
};

static_assert(sizeof(DuetosDmarScope) == 12, "must match lib.rs DuetosDmarScope");
static_assert(sizeof(DuetosDmarDrhd) == 120, "must match lib.rs DuetosDmarDrhd");
static_assert(sizeof(DuetosDmarRmrr) == 128, "must match lib.rs DuetosDmarRmrr");

struct DuetosDmar
{
    u8 host_address_width;
    u8 flags;
    u8 _pad0[2];
    u32 n_drhds;
    u32 n_rmrrs;
    DuetosDmarDrhd drhds[kDmarMaxDrhds];
    DuetosDmarRmrr rmrrs[kDmarMaxRmrrs];
    u8 ok;
    u8 _pad1[7];
};

extern "C"
{
    /// Decode the DMAR ACPI table. `buf` points at the start of the
    /// 36-byte SDT header (signature "DMAR"); `len` is the full
    /// buffer length the caller provides. Returns true on success;
    /// `out->ok` is also set to 1. `out` is fully overwritten on
    /// every call.
    bool duetos_dmar_parse(const u8* buf, usize len, DuetosDmar* out);

    /// Reset `out` to a default-constructed DuetosDmar (every field
    /// zero, `ok=0`). Idempotent; safe on a partially populated
    /// struct.
    void duetos_dmar_zero(DuetosDmar* out);
}

} // namespace duetos::drivers::iommu::dmar
