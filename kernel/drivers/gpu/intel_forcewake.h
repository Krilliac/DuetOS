#pragma once

#include "drivers/gpu/gpu.h"
#include "util/types.h"

/*
 * DuetOS — Intel iGPU forcewake + GT-init preconditions (Gen9–Xe2/Battlemage).
 *
 * On real Intel silicon the GT register block (the ring registers at
 * MMIO 0x2000, the engines, etc.) is power-gated: reads return garbage
 * and writes are dropped unless software holds a *forcewake* on the
 * domain that owns the register. QEMU has no Intel-iGPU model, so the
 * existing RCS scaffold's register pokes were never exercised against
 * a part that enforces this — `intel::Bringup` programming the ring
 * without forcewake would silently no-op on metal.
 *
 * The RCS 0x2000 register block straddles two domains
 * (`__gen9_fw_ranges`): 0x2000–0x26FF is RENDER, 0x2700–0x2FFF is GT.
 * So the ring bring-up must hold BOTH before touching RING_CTL/HEAD/
 * TAIL/START. v0 acquires them at bring-up and holds them for the boot
 * (no release) — the simplest posture that also defeats RC6 sleeping
 * the GT mid-submission.
 *
 * Generation differences (Wave 23):
 *   - Gen9 (SKL/KBL/CFL/CML): RENDER 0xA278/0x0D84, GT 0xA188/0x130044,
 *     MEDIA 0xA270/0x0D88, fallback ACK workaround enabled.
 *   - Gen11 (ICL/EHL/JSL): adds per-instance MEDIA_VDBOX0 0xA540/0x0D50,
 *     fallback ACK workaround enabled.
 *   - Gen12 / Xe-LP (TGL/RKL/ADL/RPL/DG1) & Arc Alchemist (DG2 / Xe-HPG):
 *     RENDER 0xA278/0x0D84, GT 0xA188/0x130044, MEDIA_VDBOX0 0xA540/0x0D50;
 *     Gen12+ hardware resolved the Gen9-11 fallback delay erratum.
 *   - Meteor Lake (Xe-LPG) & Xe2 / Lunar Lake / Battlemage (BMG):
 *     GT ACK register relocated to FORCEWAKE_ACK_GT_MTL (0x0DF0) while
 *     FORCEWAKE_GT request remains 0xA188.
 *
 * Verification ceiling: the masked-bit encoders and generation profile
 * selector below are proven at compile time + pinned by boot self-test
 * and host unit tests. The MMIO handshake itself is real-hardware-only
 * and strictly gated on live Intel BAR0 + verified generation.
 *
 * Context: kernel. Called from `intel::Bringup` (gated on a live Intel
 * BAR0) and from the boot self-test.
 */

namespace duetos::drivers::gpu::intel
{

enum class IntelGpuGen : u8
{
    Unknown = 0,
    Gen9,            // Skylake / Kaby Lake / Coffee Lake / Comet Lake / Apollo / Gemini Lake
    Gen11,           // Ice Lake / Elkhart Lake / Jasper Lake
    Gen12XeLp,       // Tiger Lake / Rocket Lake / Alder Lake / Raptor Lake / DG1
    XeHpgAlchemist,  // Arc Alchemist (DG2)
    XeLpgMeteorLake, // Meteor Lake / Arrow Lake (Xe-LPG)
    Xe2Battlemage,   // Lunar Lake (Xe2-LPG) / Battlemage (Xe2-HPG)
};

// A forcewake domain is a (request, ack) MMIO register pair. Writing
// the request with FORCEWAKE_KERNEL set wakes the domain; the matching
// ack bit reflecting back confirms the GT is awake.
struct ForcewakeDomain
{
    u64 set; // request register offset (BAR0)
    u64 ack; // ack register offset (BAR0)
    const char* name;
};

// Request bits. KERNEL is the normal wake bit; FALLBACK is the
// recovery bit the Gen9–11 erratum (WaRsForcewakeAddDelayForAck) uses
// when the primary ack is missed.
inline constexpr u32 kFwKernelBit = 1u << 0;
inline constexpr u32 kFwFallbackBit = 1u << 15;

// Canonical ForceWake register pairs (Intel PRM / i915 / Xe):
//   FORCEWAKE_RENDER_GEN9       0xA278 / ACK 0x0D84 (Gen9..Xe2)
//   FORCEWAKE_GT_GEN9           0xA188 / ACK 0x130044 (Gen9..DG2)
//   FORCEWAKE_GT (MTL/Xe2/BMG)  0xA188 / ACK 0x0DF0 (MTL..Xe2)
//   FORCEWAKE_MEDIA_GEN9        0xA270 / ACK 0x0D88 (Gen9)
//   FORCEWAKE_MEDIA_VDBOX_GEN11 0xA540 / ACK 0x0D50 (Gen11..Xe2, VDbox0)
inline constexpr ForcewakeDomain kFwRender = {0xA278, 0x0D84, "render"};
inline constexpr ForcewakeDomain kFwGt = {0xA188, 0x130044, "gt"};
inline constexpr ForcewakeDomain kFwGtMtl = {0xA188, 0x0DF0, "gt-mtl"};
inline constexpr ForcewakeDomain kFwMedia = {0xA270, 0x0D88, "media"};
inline constexpr ForcewakeDomain kFwMediaVdbox0 = {0xA540, 0x0D50, "media-vdbox0"};

struct ForcewakeProfile
{
    IntelGpuGen gen;
    const char* gen_name;
    ForcewakeDomain render;
    ForcewakeDomain gt;
    ForcewakeDomain media;
    bool has_media_vdbox;   // true on Gen11+ (0xA540/0x0D50)
    bool use_mtl_gt_ack;    // true on MTL / Xe2 / Battlemage (0x0DF0)
    bool needs_fallback_wa; // true on Gen9–Gen11 (WaRsForcewakeAddDelayForAck)
    bool is_discrete;       // true on DG1 / Arc Alchemist / Battlemage
    bool verified_gen;      // true iff device_id matched a verified Gen9..Xe2 range
};

// Pure PCI device_id classifier covering Gen9..Xe2/Battlemage.
constexpr IntelGpuGen IntelClassifyGen(u16 device_id)
{
    // Gen9: Skylake, Kaby Lake, Amber/Whiskey Lake, Coffee/Comet Lake, Apollo/Gemini Lake.
    if ((device_id >= 0x1900u && device_id <= 0x193Bu) || (device_id >= 0x5900u && device_id <= 0x593Bu) ||
        (device_id >= 0x87C0u && device_id <= 0x87CAu) || (device_id >= 0x3E90u && device_id <= 0x3EA9u) ||
        (device_id >= 0x9B21u && device_id <= 0x9BFAu) || (device_id >= 0x5A84u && device_id <= 0x5A85u) ||
        (device_id >= 0x3184u && device_id <= 0x3185u))
    {
        return IntelGpuGen::Gen9;
    }
    // Gen11: Ice Lake, Elkhart Lake, Jasper Lake.
    if ((device_id >= 0x8A50u && device_id <= 0x8A7Fu) || (device_id >= 0x4500u && device_id <= 0x45FFu) ||
        (device_id >= 0x4E50u && device_id <= 0x4E7Fu))
    {
        return IntelGpuGen::Gen11;
    }
    // Gen12 / Xe-LP: Tiger Lake, Rocket Lake, Alder Lake, Raptor Lake, DG1.
    if ((device_id >= 0x9A40u && device_id <= 0x9A7Fu) || (device_id >= 0x4C80u && device_id <= 0x4C9Fu) ||
        (device_id >= 0x4680u && device_id <= 0x46DFu) || (device_id >= 0xA780u && device_id <= 0xA7BFu) ||
        (device_id >= 0x4905u && device_id <= 0x4909u))
    {
        return IntelGpuGen::Gen12XeLp;
    }
    // Xe-HPG: Arc Alchemist (DG2).
    if (device_id >= 0x5690u && device_id <= 0x56CFu)
    {
        return IntelGpuGen::XeHpgAlchemist;
    }
    // Xe-LPG: Meteor Lake / Arrow Lake.
    if (device_id >= 0x7D40u && device_id <= 0x7DFFu)
    {
        return IntelGpuGen::XeLpgMeteorLake;
    }
    // Xe2: Lunar Lake (Xe2-LPG) & Battlemage (BMG / Xe2-HPG).
    if ((device_id >= 0x6420u && device_id <= 0x64BFu) || (device_id >= 0xE200u && device_id <= 0xE22Fu))
    {
        return IntelGpuGen::Xe2Battlemage;
    }
    return IntelGpuGen::Unknown;
}

constexpr bool IntelIsDiscreteDevice(u16 device_id)
{
    return (device_id >= 0x4905u && device_id <= 0x4909u) || // DG1
           (device_id >= 0x5690u && device_id <= 0x56CFu) || // DG2 / Arc Alchemist
           (device_id >= 0xE200u && device_id <= 0xE22Fu);   // Battlemage (BMG)
}

// Select the ForceWake domain table and erratum policy for `device_id`.
// Pure — compile-verified and host-tested.
constexpr ForcewakeProfile IntelForcewakeProfile(u16 device_id)
{
    const IntelGpuGen gen = IntelClassifyGen(device_id);
    const bool discrete = IntelIsDiscreteDevice(device_id);
    switch (gen)
    {
    case IntelGpuGen::Gen9:
        return ForcewakeProfile{gen, "gen9", kFwRender, kFwGt, kFwMedia, false, false, true, false, true};
    case IntelGpuGen::Gen11:
        return ForcewakeProfile{gen, "gen11", kFwRender, kFwGt, kFwMediaVdbox0, true, false, true, false, true};
    case IntelGpuGen::Gen12XeLp:
        return ForcewakeProfile{gen,  "gen12-xe-lp", kFwRender, kFwGt,    kFwMediaVdbox0,
                                true, false,         false,     discrete, true};
    case IntelGpuGen::XeHpgAlchemist:
        return ForcewakeProfile{gen, "xe-hpg-alchemist", kFwRender, kFwGt, kFwMediaVdbox0, true, false, false, true,
                                true};
    case IntelGpuGen::XeLpgMeteorLake:
        return ForcewakeProfile{gen, "xe-lpg-mtl", kFwRender, kFwGtMtl, kFwMediaVdbox0, true, true, false, false, true};
    case IntelGpuGen::Xe2Battlemage:
        return ForcewakeProfile{gen,   "xe2-battlemage", kFwRender, kFwGtMtl, kFwMediaVdbox0, true, true,
                                false, discrete,         true};
    case IntelGpuGen::Unknown:
        break;
    }
    return ForcewakeProfile{
        IntelGpuGen::Unknown, "unknown", kFwRender, kFwGt, kFwMedia, false, false, true, false, false};
}

// Masked-bit MMIO value helpers. Intel forcewake / ring-mode registers
// reserve the upper 16 bits as a write-enable mask: a low bit is only
// modified if its mask bit (low bit << 16) is also set. ENABLE sets
// the target bit; DISABLE clears it. Pure — self-tested.
constexpr u32 MaskedBitEnable(u32 bit)
{
    return (bit << 16) | bit;
}
constexpr u32 MaskedBitDisable(u32 bit)
{
    return bit << 16;
}

// Acquire one forcewake domain on `g` with explicit Gen9-11 fallback policy.
// Strictly gated on live Intel BAR0 MMIO.
bool ForcewakeGetWithPolicy(const GpuInfo& g, const ForcewakeDomain& d, bool use_fallback_wa);

// Acquire one forcewake domain on `g`. Polls the ack clear, requests
// KERNEL, polls the ack set; on a missed ack runs the Gen9–11 FALLBACK
// recovery. Returns true iff the domain acked awake. MMIO — only
// meaningful on a live Intel device.
bool ForcewakeGet(const GpuInfo& g, const ForcewakeDomain& d);

// Release a forcewake domain (clears KERNEL).
void ForcewakePut(const GpuInfo& g, const ForcewakeDomain& d);

// Acquire RENDER + GT (the two domains the RCS 0x2000 block spans) using
// `IntelForcewakeProfile(g.device_id)`. Refuses unverified generations or
// non-Intel/unmapped BAR0. Returns true iff both acked. Logs the outcome.
bool ForcewakeGetForRing(const GpuInfo& g);

// Release what ForcewakeGetForRing requested, acked or not. A working ring
// holds both domains for the boot; whoever gives the ring up calls this after
// its last ring register access, otherwise the GT never enters RC6.
void ForcewakePutForRing(const GpuInfo& g);

// Un-stop the RCS via RING_MI_MODE (masked-clear STOP_RING), then
// bounded-poll until MODE_IDLE de-asserts. MMIO. Required before the
// ring will execute on real silicon.
void IntelRingUnstop(const GpuInfo& g);

// Pure boot self-test: asserts the masked-bit encoders, domain table, and
// Gen9..Xe2 forcewake profiles. Device-independent — runs and PASSes under
// QEMU. Emits `[gpu/intel/fw] selftest PASS (...)`; fires kBootSelftestFail
// on a mismatch.
void IntelForcewakeSelfTest();

} // namespace duetos::drivers::gpu::intel
