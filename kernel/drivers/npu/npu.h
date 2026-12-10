#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Neural Processing Unit (NPU / AI accelerator), v1 PCI ID breadth.
 *
 * Recent commodity x86_64 SoCs ship a fixed-function inference
 * accelerator on-die, alongside the iGPU:
 *
 *   - Intel "AI Boost" NPU (the ex-Movidius VPU lineage), vendor 0x8086:
 *       * 0x7D1D — NPU 3720 (Meteor Lake)
 *       * 0xAD1D — NPU 3720 (Arrow Lake)
 *       * 0x643E — NPU 4000 (Lunar Lake)
 *       * 0xB03E — NPU 5000 (Panther Lake)
 *   - AMD XDNA ("Ryzen AI"), vendor 0x1022:
 *       * 0x1502 — AIE-ML / XDNA1 (Phoenix / Hawk Point / Ryzen 7 255)
 *       * 0x17F0 — AIE-ML v2 / XDNA2 (Strix Point / Strix Halo / Krackan Point)
 *
 * HARDWARE-SAFETY & EXECUTION GATE CONTRACT:
 *   - Probe is strictly non-destructive: reads PCI config / BAR0 geometry and
 *     maps at most 64 KiB of BAR0 without writing to NPU mailboxes, rings, or
 *     firmware fuses.
 *   - Workload execution and doorbell submission are strictly gated behind
 *     BOTH `fw_verified == true` AND `ring_ready == true` (`NpuCheckWorkloadGate`
 *     / `NpuWorkloadSubmitAllowed`). Discovery always leaves both gates closed.
 *
 * Threading: kernel context only. Probe runs once at boot.
 *
 * Subsystem isolation: freestanding kernel driver. No subsystem
 * (Win32 / Linux ABI) reaches it directly — and none will until
 * the kernel-owned cap-gated submit surface exists.
 */

namespace duetos::drivers::npu
{

inline constexpr u16 kVendorIntel = 0x8086u;
inline constexpr u16 kVendorAmd = 0x1022u;

// Official Intel AI Boost NPU PCI device IDs (Linux intel_vpu / ivpu).
inline constexpr u16 kIntelNpuMeteorLake = 0x7D1Du;
inline constexpr u16 kIntelNpuArrowLake = 0xAD1Du;
inline constexpr u16 kIntelNpuLunarLake = 0x643Eu;
inline constexpr u16 kIntelNpuPantherLake = 0xB03Eu;

// Official AMD XDNA ("Ryzen AI") PCI device IDs (Linux amdxdna).
inline constexpr u16 kAmdXdnaPhoenixHawk = 0x1502u;
inline constexpr u16 kAmdXdnaStrixKrackan = 0x17F0u;

// The PCI-SIG base-class for dedicated inference/compute silicon.
// AMD XDNA reports (0x12, 0x00); Intel's NPU may report Multimedia
// (0x04) or Processing Accelerators (0x12), covered by the secondary gate.
inline constexpr u8 kPciClassProcessingAccel = 0x12u;

inline constexpr u32 kMaxNpuDevices = 4u;

enum class NpuKind : u8
{
    Unknown = 0u,
    IntelNpu37 = 1u, // NPU 3720 — Meteor Lake / Arrow Lake
    IntelNpu40 = 2u, // NPU 4000 — Lunar Lake
    IntelNpu50 = 3u, // NPU 5000 — Panther Lake
    AmdXdna1 = 4u,   // AIE-ML / XDNA1 — Phoenix / Hawk Point / Ryzen 7 255
    AmdXdna2 = 5u,   // AIE-ML v2 / XDNA2 — Strix Point / Krackan Point
};

struct NpuDeviceInfo
{
    bool live;
    u16 vendor_id;
    u16 device_id;
    u8 bus;
    u8 device;
    u8 function;
    NpuKind kind;
    const char* kind_tag; // "intel-npu37" / "intel-npu50" / "amd-xdna2" / "?"
    u64 mmio_phys;
    u64 mmio_size;
    void* mmio_virt;
    const char* codename; // "Meteor Lake" / "Panther Lake" / "Phoenix/Hawk Point" / "unknown"
    bool fw_verified;     // Gate 1: signed NPU firmware loaded & verified
    bool ring_ready;      // Gate 2: command/completion rings initialized
};

/// Walk the PCI cache, register every NPU/AI-accelerator device,
/// map each one's primary BAR (strictly read-only preparation; never writes
/// MMIO registers or fuses). Idempotent — early-returns once populated.
void NpuInit();

/// Number of NPU devices found.
u32 NpuDeviceCount();

/// Accessor for an NPU record. Panics on out-of-range index.
const NpuDeviceInfo& NpuDevice(u32 index);

/// Map a (vendor, device-ID) pair to an accelerator generation.
/// Returns `NpuKind::Unknown` honestly for unrecognised IDs.
NpuKind NpuClassifyDevice(u16 vendor_id, u16 device_id);

/// Short string for an `NpuKind`.
const char* NpuKindTag(NpuKind k);

/// Human-readable platform codename for a known (vendor, device-ID) pair,
/// or `"unknown"` for unrecognised devices.
const char* NpuDeviceCodename(u16 vendor_id, u16 device_id);

/// True if `device_id` is a known Intel NPU endpoint (MTL / ARL / LNL / PTL).
bool NpuIsIntelNpuDeviceId(u16 device_id);

/// True if `device_id` is a known AMD XDNA endpoint (Phoenix / Hawk Point /
/// Ryzen 7 255 / Strix Point / Krackan Point).
bool NpuIsAmdXdnaDeviceId(u16 device_id);

/// True if a PCI endpoint should be claimed by the NPU inventory probe
/// (class 0x12 Processing Accelerators, or a known Intel/AMD NPU PCI ID).
bool NpuShouldProbePciDevice(u16 vendor_id, u16 device_id, u8 class_code);

/// True iff MMIO/workload execution is permitted on `info`: requires live
/// device, recognised generation, mapped BAR, verified signed firmware, and
/// initialized command rings.
bool NpuWorkloadSubmitAllowed(const NpuDeviceInfo& info);

/// Structured safety gate for NPU MMIO/workload submission:
///   - `!info.live` -> `NoDevice`
///   - `info.kind == Unknown` -> `Unsupported`
///   - `info.mmio_virt == nullptr || !info.fw_verified || !info.ring_ready` -> `NotReady`
///   - All gates satisfied -> `Ok`
::duetos::core::Result<void> NpuCheckWorkloadGate(const NpuDeviceInfo& info);

/// Boot self-test. Drives the classifier, codename table, PCI probe gates,
/// and workload execution safety gate against all 2024-2026 Intel/AMD IDs.
/// Logs `[npu] selftest pass` and panics on failure.
void NpuSelfTest();

} // namespace duetos::drivers::npu
