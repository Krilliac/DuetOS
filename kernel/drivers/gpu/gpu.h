#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — GPU discovery layer, v0.
 *
 * Walks the PCI device cache after `PciEnumerate()` has run, picks
 * out display-class controllers (class_code == 0x03), classifies
 * them by vendor, reads + maps their primary MMIO BAR, and logs
 * each finding. This is the single-slice entry point for the three
 * tier-1 GPU families (Intel iGPU, AMD Radeon, NVIDIA GeForce) and
 * the dev-tier emulated devices (QEMU Bochs, virtio-gpu).
 *
 * Scope (v0):
 *   - Discovery + classification only. No command-ring setup, no
 *     modeset, no surface allocation, no IRQ routing.
 *   - BAR 0 is mapped as MMIO into the kernel MMIO arena so a
 *     future driver can reach vendor-specific registers without
 *     re-running the size probe.
 *   - Up to kMaxGpus devices are tracked (typical: 1; multi-GPU
 *     workstations: 2-4).
 *
 * Out of scope — deferred to vendor-specific follow-on slices:
 *   - GFX/display engine init, ring setup, power management.
 *   - Kernel-side command submission (DRM-style submit interface).
 *   - User-mode API (Vulkan ICD, D3D translation).
 *   - Interrupt handling (MSI/MSI-X table programming).
 *
 * The tier mapping matches the Hardware Target Matrix in
 * wiki/drivers/Driver-Overview.md. Any device that doesn't match a
 * known vendor lands in the "unknown" tier — it's still logged so
 * the boot log documents the gap.
 *
 * Context: kernel. `GpuInit` runs once at boot after `PciEnumerate`.
 * Accessors are read-only after.
 */

namespace duetos::drivers::gpu
{

// Vendor IDs. Covers the tier-1 real GPUs + tier-3 emulation.
// Reference: pci-ids.ucw.cz / PCI SIG.
inline constexpr u16 kVendorIntel = 0x8086;
inline constexpr u16 kVendorAmd = 0x1002;
inline constexpr u16 kVendorNvidia = 0x10DE;
inline constexpr u16 kVendorVmware = 0x15AD;     // svga ii
inline constexpr u16 kVendorQemuBochs = 0x1234;  // QEMU -vga std
inline constexpr u16 kVendorRedHatVirt = 0x1AF4; // virtio-gpu

// PCI class code for display controllers; every GPU uses this.
// Subclass values: 0x00=VGA, 0x01=XGA, 0x02=3D, 0x80=other.
inline constexpr u8 kPciClassDisplay = 0x03;

inline constexpr u64 kMaxGpus = 4;

struct GpuInfo
{
    u16 vendor_id;
    u16 device_id;
    u8 bus;
    u8 device;
    u8 function;
    u8 subclass;        // 0x00 VGA, 0x02 3D, ...
    const char* vendor; // short string ("Intel", "AMD", "QEMU-Bochs", ...)
    const char* tier;   // "tier1", "tier3-dev", "unknown"
    const char* family; // vendor probe result ("gen9-skylake", ...) or nullptr
    u64 mmio_phys;      // BAR 0 physical base
    u64 mmio_size;      // BAR 0 size in bytes
    void* mmio_virt;    // kernel-mapped aperture, nullptr if not mapped

    // Register-level probe result. Populated by `RunVendorProbe`
    // after the BAR is mapped. What goes in `probe_reg` depends on
    // vendor: NVIDIA = PMC_BOOT_0 (BAR0+0); Intel = BAR0 dword 0
    // (architecture-specific; currently just a liveness read); AMD
    // GFX9+ = 0 (registers live at BAR5, not mapped in v0). All
    // other vendors leave it 0.
    u32 probe_reg;
    bool mmio_live;   // true iff BAR0 MMIO read returned != 0xFFFFFFFF
    const char* arch; // decoded architecture name (NVIDIA only today), or nullptr
};

/// Discover every display-class PCI device, map each one's primary
/// MMIO BAR (bounded against giant >4 GiB VRAM BARs), and log the
/// result. Idempotent — early-returns until `GpuShutdown` clears the
/// live flag.
void GpuInit();

/// Drop every GPU record + clear the live flag so the next
/// `GpuInit` re-walks PCI. First resets virtio-gpu and drops its
/// controlq / scanout state (`VirtioGpuShutdown`); fails with
/// `Timeout`, keeping every record, when that device does not
/// complete its reset, and with `Busy` when a flush or modeset held the
/// drivers/gpu domain lock past the restart budget. Intel / AMD / NVIDIA ring state stays as
/// it is (their Bringup is once per boot): a verified Intel ring stays
/// live, one that was given up stays stopped. MMIO mappings are
/// retained (same v0 trade-off as drivers/net).
::duetos::core::Result<void> GpuShutdown();

/// Count of GPUs found by the most recent `GpuInit` call.
u64 GpuCount();

/// Accessor for a discovered GPU record. Panics if `index >= GpuCount()`.
/// Only for code that holds the drivers/gpu domain lock (GpuInit and the
/// vendor probes it runs): a driver-domain restart can drop the table
/// between a GpuCount() check and this call. Everyone else uses GpuSnapshot.
const GpuInfo& Gpu(u64 index);

/// Copy GPU record `index` under the drivers/gpu domain lock. False when
/// `index` is past the table or a restart held the domain past the wait
/// budget; never panics. `count_out` (optional) receives the record count
/// read under the same lock hold (0 on a busy domain). Iterate with
/// `for (u64 i = 0; GpuSnapshot(i, &g); ++i)`. Task context; may yield.
bool GpuSnapshot(u64 index, GpuInfo* out, u64* count_out = nullptr);

/// Toggle hardware safe mode (`nomodeset` / `hw-safe=1` boot cmdline).
/// When enabled, `GpuInit` still performs PCI discovery and family
/// classification while disabling ALL vendor GPU Bringup calls
/// (`intel::Bringup`, `amd::Bringup`, `VbeSelfTest`, and
/// `VirtioGpuBringUp`), leaving UEFI GOP / framebuffer discovery intact.
void SetSafeMode(bool enabled);

/// True iff GPU hardware safe mode is active.
bool IsSafeMode();

// -------------------------------------------------------------------
// BAR0 mapping safety bounds. Modern discrete GPUs (especially AMD
// GFX9+ with Resizable BAR) expose 4 GiB–24 GiB VRAM on BAR0, not a
// small register file. Eagerly mapping a multi-GiB BAR0 would exhaust
// the 512 MiB kernel MMIO arena.
// -------------------------------------------------------------------
inline constexpr u64 kBar0GiantThreshold = 4ULL * 1024ULL * 1024ULL * 1024ULL;
inline constexpr u64 kAmdBar0ProbeCap = 256ULL * 1024ULL;
inline constexpr u64 kDefaultBar0MmioCap = 16ULL * 1024ULL * 1024ULL;

/// Compute the bounded BAR0 MMIO map window for `GpuInit`.
/// Returns 0 to skip eager BAR0 mapping (zero size, or giant >4 GiB
/// BAR0, or >=4 GiB AMD VRAM BAR0). For AMD BAR0 < 4 GiB, caps at
/// 256 KiB because registers live at BAR5. Other vendors cap at 16 MiB.
constexpr u64 BoundedBar0MapSize(u16 vendor_id, u64 bar0_size)
{
    if (bar0_size == 0u)
        return 0u;
    if (vendor_id == kVendorAmd)
    {
        if (bar0_size >= kBar0GiantThreshold)
            return 0u;
        return (bar0_size > kAmdBar0ProbeCap) ? kAmdBar0ProbeCap : bar0_size;
    }
    if (bar0_size > kBar0GiantThreshold)
        return 0u;
    return (bar0_size > kDefaultBar0MmioCap) ? kDefaultBar0MmioCap : bar0_size;
}

// -------------------------------------------------------------------
// AMD fail-closed ASIC generation classification.
//
// ONLY verified `Gfx9`, `Gfx10`, and `Gfx10_3` silicon may ever touch
// legacy SOC15 `mmCP_RB0_*` MMIO registers in `amd::Bringup`. RDNA 3
// (`Gfx11`), RDNA 4 (`Gfx12`, e.g. Radeon RX 9060 XT / RX 9070),
// `PreGfx9`, and `Unknown` MUST fail closed with zero CP_RB0 writes.
// -------------------------------------------------------------------
enum class AmdAsicGen : u8
{
    PreGfx9 = 0,
    Gfx9,
    Gfx10,
    Gfx10_3,
    Gfx11,
    Gfx12,
    Unknown,
};

/// Pure PCI device-ID classifier for AMD GPUs (vendor 0x1002, 2016-2026).
/// Fail-closed: any unrecognised device ID returns `AmdAsicGen::Unknown`.
constexpr AmdAsicGen AmdClassifyAsic(u16 device_id)
{
    // GCN 4 / Polaris (RX 400 / 500, Polaris 10/11/12/20/22).
    if ((device_id >= 0x67C0u && device_id <= 0x67FFu) || (device_id >= 0x6980u && device_id <= 0x699Fu) ||
        (device_id >= 0x694Cu && device_id <= 0x694Fu))
    {
        return AmdAsicGen::PreGfx9;
    }

    // GFX9 / Vega (Vega 10/12/20, Raven, Picasso, Renoir, Cezanne, Barcelo).
    if ((device_id >= 0x6860u && device_id <= 0x687Fu) || (device_id >= 0x69A0u && device_id <= 0x69AFu) ||
        (device_id >= 0x66A0u && device_id <= 0x66AFu) || (device_id >= 0x15DDu && device_id <= 0x15DEu) ||
        device_id == 0x15D8u || device_id == 0x15E7u || device_id == 0x1636u || device_id == 0x1638u ||
        device_id == 0x164Cu)
    {
        return AmdAsicGen::Gfx9;
    }

    // RDNA 1 / GFX10 (Navi 10/12/14).
    if ((device_id >= 0x7310u && device_id <= 0x7347u) || (device_id >= 0x7360u && device_id <= 0x7362u))
    {
        return AmdAsicGen::Gfx10;
    }

    // RDNA 2 / GFX10.3 (Navi 21/22/23/24, Raphael, Rembrandt, Mendocino, Van Gogh).
    if ((device_id >= 0x73A0u && device_id <= 0x73FFu) || (device_id >= 0x7420u && device_id <= 0x743Fu) ||
        device_id == 0x164Eu || device_id == 0x1681u || device_id == 0x1506u || device_id == 0x163Fu)
    {
        return AmdAsicGen::Gfx10_3;
    }

    // RDNA 3 / GFX11 / GFX11.5 (Navi 31/32/33, Phoenix, Hawk Point, Strix).
    if ((device_id >= 0x7440u && device_id <= 0x748Fu) || device_id == 0x15BFu || device_id == 0x15C8u ||
        device_id == 0x1900u || device_id == 0x150Eu || device_id == 0x1586u)
    {
        return AmdAsicGen::Gfx11;
    }

    // RDNA 4 / GFX12 (Navi 48 RX 9070/XT, Navi 44 RX 9060/XT).
    if ((device_id >= 0x7550u && device_id <= 0x755Fu) || (device_id >= 0x7590u && device_id <= 0x759Fu))
    {
        return AmdAsicGen::Gfx12;
    }

    return AmdAsicGen::Unknown;
}

/// Stable diagnostic name for `AmdAsicGen`.
constexpr const char* AmdAsicGenName(AmdAsicGen gen)
{
    switch (gen)
    {
    case AmdAsicGen::PreGfx9:
        return "pre-gfx9";
    case AmdAsicGen::Gfx9:
        return "gfx9";
    case AmdAsicGen::Gfx10:
        return "gfx10";
    case AmdAsicGen::Gfx10_3:
        return "gfx10.3";
    case AmdAsicGen::Gfx11:
        return "gfx11";
    case AmdAsicGen::Gfx12:
        return "gfx12";
    case AmdAsicGen::Unknown:
    default:
        return "unknown";
    }
}

/// Fail-closed predicate: true ONLY for generations verified to use the
/// legacy SOC15 `mmCP_RB0_*` BAR5 register layout.
constexpr bool AmdAsicSupportsLegacyCpRb0(AmdAsicGen gen)
{
    return gen == AmdAsicGen::Gfx9 || gen == AmdAsicGen::Gfx10 || gen == AmdAsicGen::Gfx10_3;
}

// -------------------------------------------------------------------
// Vendor-specific probe stubs. Each `*Probe(info)` is called by
// `GpuInit` for every discovered device whose vendor matches — the
// stub inspects the device_id, names the GPU family, and logs
// "probe OK" with the generation tag. No driver logic yet; a real
// vendor driver slice will replace the probe with actual init
// (ring setup, power management, modeset, interrupt wiring).
//
// Grouping by function rather than per-file keeps the v0 surface
// minimal — one file per driver namespace lives under
// `kernel/drivers/gpu/<vendor>/` when that vendor's driver grows
// past a page of code.
// -------------------------------------------------------------------

/// Classify an Intel GPU by device_id (Gen9 Skylake through Xe2 Battlemage).
/// Returns a family tag or "intel-unknown". Pure lookup; no register pokes.
const char* IntelGenTag(u16 device_id);

/// Classify an AMD Radeon by device_id (GCN4/Polaris through RDNA4/GFX12).
const char* AmdGenTag(u16 device_id);

/// Classify an NVIDIA GPU by device_id (Pascal through Blackwell RTX 5000).
const char* NvidiaGenTag(u16 device_id);

/// Decode an NVIDIA PMC_BOOT_0 / PMC_BOOT_42 architecture byte into a short
/// codename (e.g. 0x1B/0x18 -> "GB20x-blackwell"), or nullptr if unrecognised.
const char* NvidiaArchName(u8 arch);

/// Probe the firmware loader for `basename` under the `vendor`
/// namespace (e.g. "intel-gpu" / "amd-gpu" / "nvidia-gpu"). On
/// a hit, emits one line via `arch::SerialWrite`:
///
///     <log_prefix> firmware probe <basename> present, size=0x...
///
/// `log_prefix` is the bracketed driver-namespace tag the rest of
/// the driver's diagnostics use (e.g. "[gpu/intel]"). Misses are
/// silent — the firmware loader's own trace ring records every
/// attempt, so `fwtrace show` is the right tool when an operator
/// wants to know what failed. Caller pays for the load only on
/// a hit; `FwRelease` runs before return.
///
/// Used by `intel::Probe` / `amd::Probe` / `nvidia::Probe` to
/// surface which firmware blobs an operator has dropped under
/// `/lib/firmware/duetos/open/<vendor>/` ahead of the real
/// firmware-push slices that follow each driver's bring-up.
void ProbeFirmwareBlob(const char* vendor, const char* log_prefix, const char* basename);

} // namespace duetos::drivers::gpu
