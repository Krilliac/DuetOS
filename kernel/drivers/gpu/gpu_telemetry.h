#pragma once

#include "util/types.h"

/*
 * DuetOS — Multi-vendor read-only GPU telemetry reader.
 *
 * STRICTLY READ-ONLY. Reports GPU identity (vendor/device/family),
 * Intel GT frequency (`GEN6_RPSTAT1` at BAR0+0xA01C on Gen9..Gen11,
 * `GEN12_RPSTAT1` / `GT_PERF_STATUS` at BAR0+0x1381B4 on Gen12 Xe-LP,
 * Arc Alchemist, and Xe2 Battlemage), and NVIDIA die temperature
 * (`NV_THERM_TEMP` at BAR0+0x00020400) plus cached BAR1 / physical
 * VRAM aperture sizes.
 *
 * HARDWARE-SAFETY CONTRACT:
 *   Writes ZERO registers on any vendor — clock, voltage, and fan
 *   programming are physical-damage surfaces
 *   (wiki/security/Hardware-Safety.md), so this TU is read-only
 *   telemetry only.
 *
 * Under QEMU the default display is bochs-vga (1234:1111) or
 * virtio-gpu (1AF4:1050) with no vendor P-state or thermal sensor
 * register, so `rpstat_valid` and `temp_valid` remain honestly false.
 *
 * Context: kernel.
 */

namespace duetos::drivers::gpu
{

/// Intel GT P-state register / CAGF multiplier generation class.
enum class IntelGtFreqGen : u8
{
    Gen9To11 = 0,      // GEN6_RPSTAT1 (0xA01C), bits [31:23], 50/3 MHz (~16.67 MHz)
    Gen12XeLp = 1,     // GEN12_RPSTAT1 (0x1381B4), bits [19:11], 50/3 MHz (~16.67 MHz)
    Xe2Battlemage = 2, // GT_PERF_STATUS (0x1381B4), bits [19:11], 25 MHz (Xe-LPG / Xe2)
};

// Read-only telemetry MMIO register offsets.
inline constexpr u64 kIntelRegGen6Rpstat1 = 0x0000A01Cull;   // Gen9..Gen11 RPSTAT1
inline constexpr u64 kIntelRegGen12Rpstat1 = 0x001381B4ull;  // Gen12+ GT_PERF_STATUS / RPSTAT1
inline constexpr u64 kNvidiaRegThermTempOff = 0x00020400ull; // NVIDIA NV_THERM_TEMP

struct GpuTelemetryReading
{
    bool valid;         // a GPU exists at the queried index
    u16 vendor_id;      // 0x8086 Intel, 0x1002 AMD, 0x10DE NVIDIA, 0x1234 QEMU
    u16 device_id;      //
    const char* vendor; // short vendor string
    const char* family; // vendor probe result or nullptr
    bool mmio_live;     // BAR0 MMIO returned a non-0xFFFFFFFF liveness read
    bool is_intel;      //
    bool rpstat_valid;  // Intel + live + RPSTAT != 0xFFFFFFFF
    u32 rpstat_raw;     // raw RPSTAT1 / GT_PERF_STATUS dword (Intel)
    u32 freq_mhz_est;   // decoded Intel GT frequency in MHz, 0 if !rpstat_valid
    bool temp_valid;    // true only when a live vendor thermal sensor decoded cleanly
    u32 temp_c;         // integer Celsius when temp_valid, else 0

    // Wave 23 multi-vendor telemetry depth fields.
    bool is_nvidia;
    bool is_amd;
    IntelGtFreqGen intel_freq_gen; // generation used to decode Intel RPSTAT
    u32 therm_raw;                 // raw NV_THERM_TEMP (0x00020400) on NVIDIA
    u64 bar1_size_bytes;           // NVIDIA BAR1 64-bit VRAM aperture size (0 if N/A)
    u64 vram_size_bytes;           // decoded physical VRAM size (0 if N/A)
};

/// Classify an Intel GPU's GT frequency decode generation from its
/// PCI device ID (primary) and family string (fallback).
IntelGtFreqGen GpuIntelClassifyFreqGen(u16 device_id, const char* family);

/// Return the read-only BAR0 MMIO offset for the Intel GT P-state
/// register matching `gen`.
u64 GpuIntelRpstatRegOffset(IntelGtFreqGen gen);

/// Gen-aware Intel GT CAGF → MHz decoder:
///   - Gen9To11:      bits [31:23] * 50 / 3 MHz (~16.67 MHz step)
///   - Gen12XeLp:     bits [19:11] * 50 / 3 MHz (~16.67 MHz step)
///   - Xe2Battlemage: bits [19:11] * 25 MHz
u32 GpuIntelDecodeFreqMhz(IntelGtFreqGen gen, u32 rpstat_raw);

/// Legacy Gen9..Gen11 CAGF→MHz helper (bits [31:23] * 50 / 3).
/// Kept intact for backwards compatibility.
u32 GpuIntelCagfToMhz(u32 rpstat1);

/// Safe masked decode of NVIDIA `NV_THERM_TEMP` (BAR0+0x00020400).
/// Bits [16:3] carry a signed 9.5 fixed-point Celsius reading (sign at
/// bit 16, integer °C at bits [15:8], 1/32 °C fraction at bits [7:3]);
/// bit 30 indicates an invalid/unready reading. Rejects 0, 0xFFFFFFFF,
/// invalid-flag, negative, and out-of-range (>130 °C) values by
/// returning false and writing 0 to `*out_temp_c`.
bool GpuNvidiaDecodeThermTempC(u32 therm_raw, u32* out_temp_c);

/// Read GPU telemetry at registry index `index`. Zeroed (valid=false)
/// when index is out of range. Strictly read-only.
GpuTelemetryReading GpuTelemetryRead(u64 index);

/// Log a one-line summary per discovered GPU at boot.
void GpuTelemetryProbe();

/// Pure-math self-test of Intel Gen9/Gen12/Xe2 CAGF→MHz and NVIDIA
/// `NV_THERM_TEMP` decoding. Panics on mismatch; emits one
/// "[gpu-telemetry-selftest] PASS" line.
void GpuTelemetrySelfTest();

} // namespace duetos::drivers::gpu
