/*
 * DuetOS — GPU discovery + driver dispatch: implementation.
 *
 * Companion to gpu.h — see there for the device record, BAR
 * layout, and the unified compositor surface API.
 *
 * WHAT
 *   Walks the PCI device list for class 0x03 (display) and
 *   matches each device against the per-vendor probe chain
 *   (Intel iGPU, AMD Radeon, NVIDIA GeForce, virtio-gpu, VMware
 *   SVGA II, Bochs VBE). The first matching vendor probe takes ownership;
 *   non-matching devices stay unattached.
 *
 * HOW
 *   Common BAR-map / framebuffer-discovery helpers live here;
 *   per-vendor command-stream + DMA fences live in their own
 *   TUs (virtio_gpu.cpp, bochs_vbe.cpp, etc.).
 */

#include "drivers/gpu/gpu.h"

#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/serial.h"
#if !defined(DUETOS_HOST_TEST)
#include "core/init.h"
#endif
#include "core/panic.h"
#include "drivers/gpu/amd_gpu.h"
#include "drivers/gpu/bochs_vbe.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/gpu_domain.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/gpu/nvidia_gpu.h"
#include "drivers/gpu/svga2.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/pci/pci.h"
#include "drivers/video/framebuffer.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/paging.h"
#if !defined(DUETOS_HOST_TEST)
#include "drivers/gpu/virtio_gpu_heads.h"
#include "security/driver_domain.h"
#endif

namespace duetos::drivers::gpu
{

namespace
{

// Cache of discovered GPUs. A modest cap; anything beyond that is
// extremely rare in hardware we'd boot and would need the PCI layer
// to grow too.
GpuInfo g_gpus[kMaxGpus] = {};
u64 g_gpu_count = 0;

// Module-scope so `GpuShutdown` can clear it and the next
// `GpuInit` re-walks PCI.
constinit bool g_init_done = false;

// Hardware safe mode (`nomodeset` / `hw-safe=1`). Disables all vendor
// GPU Bringup and VirtioGpuBringUp while leaving PCI/GOP discovery intact.
constinit bool g_safe_mode = false;

struct VendorEntry
{
    u16 vendor_id;
    const char* short_name;
    const char* tier;
};

// Tier mapping — matches the Hardware Target Matrix in
// wiki/drivers/Driver-Overview.md. Unknown vendors fall through to
// the default-case "unknown" tier and are still recorded + logged
// so the gap is visible.
constexpr VendorEntry kVendors[] = {
    {kVendorIntel, "Intel", "tier1-intel-igpu"},   {kVendorAmd, "AMD", "tier1-amd-radeon"},
    {kVendorNvidia, "NVIDIA", "tier1-nvidia"},     {kVendorVmware, "VMware-SVGA", "tier3-vm"},
    {kVendorQemuBochs, "QEMU-Bochs", "tier3-dev"}, {kVendorRedHatVirt, "virtio-gpu", "tier3-dev"},
};

const VendorEntry* FindVendor(u16 vid)
{
    for (const VendorEntry& v : kVendors)
    {
        if (v.vendor_id == vid)
            return &v;
    }
    return nullptr;
}

// Classify a virtio device by modern device_id. Modern virtio-over-
// PCI uses 0x1040 + device_type. virtio-gpu is type 0x10, so
// modern device_id = 0x1050. QEMU's -vga virtio exposes exactly
// that. Pre-modern ("transitional") virtio-gpu did not exist.
const char* VirtioGpuTag(u16 device_id)
{
    if (device_id == 0x1050)
        return "virtio-gpu";
    return "virtio-other-display";
}

// Geometry for a fresh virtio-gpu scanout. A live CPU framebuffer keeps
// its width and height: the compositor's shadow and snapshot
// (framebuffer.cpp) are sized at the first compose and dropped only by
// DisplaySetMode under CompositorLock, while every primitive clips to the
// framebuffer's width/height and writes at the shadow's pitch, so a rebind
// to a larger size would write past the shadow. The boot desktop composes
// before GpuInit runs, and a driver-domain restart runs GpuInit with no
// CompositorLock. With no live framebuffer there is no shadow: use the
// device's preferred size, capped so the contiguous backing allocation
// stays small (1024x768x4 = 3 MiB = 768 frames). False when the device
// reports no active scanout.
bool PickVirtioScanoutGeometry(u32* out_w, u32* out_h)
{
    const auto& info = VirtioGpuGetDisplayInfo();
    if (!info.valid || info.active_scanouts == 0)
        return false;
    const auto fb = ::duetos::drivers::video::FramebufferGet();
    if (::duetos::drivers::video::FramebufferAvailable() && fb.width != 0 && fb.height != 0)
    {
        *out_w = fb.width;
        *out_h = fb.height;
        return true;
    }
    u32 w = info.rects[0].width;
    u32 h = info.rects[0].height;
    if (w == 0 || h == 0)
    {
        w = 640;
        h = 480;
    }
    constexpr u32 kScanoutMaxW = 1024;
    constexpr u32 kScanoutMaxH = 768;
    *out_w = (w > kScanoutMaxW) ? kScanoutMaxW : w;
    *out_h = (h > kScanoutMaxH) ? kScanoutMaxH : h;
    return true;
}

// Point the CPU framebuffer at the scanout backing. Never changes the
// geometry of a live framebuffer (see PickVirtioScanoutGeometry); a
// framebuffer already on the backing at that geometry is left alone, so
// a restored scanout needs no rebind at all. True when the framebuffer
// draws into the backing afterwards.
bool BindFramebufferToScanout(const VirtioScanoutInfo& sc)
{
    const auto fb = ::duetos::drivers::video::FramebufferGet();
    const bool live = ::duetos::drivers::video::FramebufferAvailable();
    if (live && fb.virt == sc.backing_va && fb.width == sc.width && fb.height == sc.height && fb.pitch == sc.pitch)
        return true;
    if (live && (fb.width != sc.width || fb.height != sc.height))
    {
        KLOG_WARN("drivers/gpu", "virtio-gpu: scanout geometry differs from the live framebuffer; not rebound");
        return false;
    }
    // BGRA8888 is the video driver's 32-bpp layout (little-endian B,G,R,A
    // in memory, which the host interprets correctly).
    return ::duetos::drivers::video::FramebufferRebindExternal(sc.backing_va, sc.backing_phys, sc.width, sc.height,
                                                               sc.pitch, 32);
}

// Boot-proof test pattern (diagonal gradient + corner swatches) painted
// straight into a fresh backing so the host shows something before the
// first DesktopCompose runs.
void PaintVirtioTestPattern(const VirtioScanoutInfo& sc)
{
    auto* px = static_cast<u32*>(sc.backing_va);
    for (u32 yy = 0; yy < sc.height; ++yy)
    {
        for (u32 xx = 0; xx < sc.width; ++xx)
        {
            const u8 r = static_cast<u8>((xx * 255) / sc.width);
            const u8 g_ = static_cast<u8>((yy * 255) / sc.height);
            const u8 b = static_cast<u8>(((xx + yy) * 255) / (sc.width + sc.height));
            px[yy * sc.width + xx] = (u32(0xFF) << 24) | (u32(r) << 16) | (u32(g_) << 8) | u32(b);
        }
    }
    constexpr u32 kSw = 16;
    auto fill_box = [&](u32 x0, u32 y0, u32 rgb)
    {
        for (u32 yy = y0; yy < y0 + kSw && yy < sc.height; ++yy)
            for (u32 xx = x0; xx < x0 + kSw && xx < sc.width; ++xx)
                px[yy * sc.width + xx] = rgb;
    };
    fill_box(0, 0, 0xFFFF0000);                            // top-left red
    fill_box(sc.width - kSw, 0, 0xFF00FF00);               // top-right green
    fill_box(0, sc.height - kSw, 0xFF0000FF);              // bottom-left blue
    fill_box(sc.width - kSw, sc.height - kSw, 0xFFFFFFFF); // bottom-right white
}

// virtio-gpu v2 after a successful BringUp: make scanout 0 the primary
// display. A driver-domain restart first re-creates the scanout on the
// backing the framebuffer already draws into (VirtioGpuRestoreScanout);
// otherwise a fresh 2D resource is set up at PickVirtioScanoutGeometry's
// size. The framebuffer is then (re)bound to the backing and a present
// hook pushes each compose's damage to the host (TRANSFER_TO_HOST_2D +
// RESOURCE_FLUSH; a clean frame skips the round-trip and the host replays
// its cached scanout). Process context, under GpuInit's drivers/gpu domain
// lock and without CompositorLock (lock order: gpu_domain_lock.h).
void BindVirtioGpuDisplay()
{
    // GET_DISPLAY_INFO also refreshes VirtioGpuLastDisplayInfo for the
    // display-info consumers after a restart's reset cleared it.
    u32 w = 0;
    u32 h = 0;
    const bool have_geometry = PickVirtioScanoutGeometry(&w, &h);

    // Respect the recorded DPMS state when restoring or creating the scanout:
    // if the display is currently blanked (Standby/Suspend/Off), restore the
    // backing without attaching or flushing visible pixels to the host display
    // before DpmsReapply() runs.
    const bool want_enabled = (DpmsGet() == DpmsState::On);
    const VirtioGpuRestoreResult restore = VirtioGpuRestoreScanout(want_enabled);
    if (restore == VirtioGpuRestoreResult::kFailed)
    {
        // A scanout at any other geometry would move the framebuffer off
        // the preserved backing under a live compose; keep drawing into
        // it (the host shows nothing new until the next restart).
        KLOG_WARN("drivers/gpu", "virtio-gpu: scanout restore failed; CPU framebuffer stays on its backing");
        return;
    }
    // A scanout that is already live shows the desktop: setup is then a no-op
    // that reports success, and only a created one is painted.
    const bool already_live = VirtioGpuScanoutInfo().ready;
    const bool fresh = (restore == VirtioGpuRestoreResult::kNothingPreserved) && !already_live;
    if (fresh && (!have_geometry || !VirtioGpuSetupScanout(w, h, want_enabled)))
        return;

    const auto& sc = VirtioGpuScanoutInfo();
    if (!BindFramebufferToScanout(sc))
        return;
    ::duetos::drivers::video::FramebufferSetPresentHook(
        [](const ::duetos::drivers::video::DamageRect& damage)
        {
            if (!damage.valid)
                return;
            (void)VirtioGpuFlushScanout(damage.x, damage.y, damage.w, damage.h);
        });
    // A restored backing already holds the live desktop; only upload pixels
    // when the display is actually powered On (otherwise the screen stays
    // dark until DPMS returns On).
    if (fresh)
        PaintVirtioTestPattern(sc);
    if (want_enabled)
        (void)VirtioGpuFlushScanout(0, 0, sc.width, sc.height);
}

// Run the vendor probe for a device. No-op for unknown vendors.
// Each probe is a pure classifier today — it writes `family` into
// the GpuInfo and emits a `[gpu-probe]` log line with the family
// tag. A future vendor-driver slice replaces the body of each
// probe with real engine init.
void RunVendorProbe(GpuInfo& g)
{
    const char* family = nullptr;
    switch (g.vendor_id)
    {
    case kVendorIntel:
        family = IntelGenTag(g.device_id);
        break;
    case kVendorAmd:
        family = AmdGenTag(g.device_id);
        break;
    case kVendorNvidia:
        family = NvidiaGenTag(g.device_id);
        break;
    case kVendorQemuBochs:
        family = "qemu-bochs-vga";
        break;
    case kVendorRedHatVirt:
        family = VirtioGpuTag(g.device_id);
        break;
    case kVendorVmware:
        family = "vmware-svga-ii";
        break;
    default:
        return; // no probe for unknown vendors
    }
    g.family = family;
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[gpu-probe] vid=");
        arch::SerialWriteHex(g.vendor_id);
        arch::SerialWrite(" did=");
        arch::SerialWriteHex(g.device_id);
        arch::SerialWrite(" family=");
        arch::SerialWrite(family);
        arch::SerialWrite("\n");
    }

    // Vendor-specific register reads from the mapped BAR0. Each
    // probe is non-destructive (reads only) and populates
    // `probe_reg`, `mmio_live`, and optionally `arch` on the
    // GpuInfo. These are the first reads that actually talk to
    // the hardware past PCI config-space — a failing read here
    // means the BAR map is broken or the controller is dead.
    //
    // The probes themselves live in per-vendor TUs (intel_gpu,
    // amd_gpu, nvidia_gpu) so each vendor's register layout is
    // localised. Discovery here just dispatches.
    switch (g.vendor_id)
    {
    case kVendorNvidia:
        nvidia::Probe(g);
        if (g.mmio_live && g.arch == nullptr)
        {
            // Fallback decode only if `nvidia::Probe(g)` did not already
            // populate `g.arch`. Both PMC_BOOT_0 and PMC_BOOT_42 store the
            // 5-bit architecture ID in bits [28:24] (`(reg >> 24) & 0x1F`),
            // matching `nvidia::NvidiaDecodeBootId`.
            const u8 arch_id = static_cast<u8>((g.probe_reg >> 24u) & 0x1Fu);
            g.arch = NvidiaArchName(arch_id);
            if (g.arch == nullptr && g.mmio_virt != nullptr && g.mmio_size >= (nvidia::kNvidiaRegPmcBoot42 + 4u) &&
                BoundedBar0MapSize(g.vendor_id, g.mmio_size) >= (nvidia::kNvidiaRegPmcBoot42 + 4u))
            {
                const u32 boot42 = *reinterpret_cast<const volatile u32*>(static_cast<const u8*>(g.mmio_virt) +
                                                                          nvidia::kNvidiaRegPmcBoot42);
                if (boot42 != 0xFFFFFFFFu)
                {
                    const u8 boot42_arch = static_cast<u8>((boot42 >> 24u) & 0x1Fu);
                    g.arch = NvidiaArchName(boot42_arch);
                }
            }
        }
        if (g_safe_mode)
        {
            arch::SerialWrite("[gpu] safe-mode active (nomodeset/hw-safe): skipping NVIDIA GSP staging\n");
            break;
        }
        // Bringup is the GSP staging scaffold: it validates the staged
        // GSP firmware, lays the WPR out against the probed VRAM/BAR1,
        // allocates + frees the RPC rings, and stops before the first
        // GPU register write (it always returns Unsupported today).
        // Same live-decode gate as Intel/AMD so a dead BAR0 never
        // reaches it.
        if (g.mmio_live)
        {
            auto br = nvidia::Bringup(g);
            (void)br; // Unsupported (or NotFound without staged firmware) is the expected outcome today
        }
        break;
    case kVendorIntel:
    {
        intel::Probe(g);
        if (g_safe_mode)
        {
            arch::SerialWrite("[gpu] safe-mode active (nomodeset/hw-safe): skipping Intel bringup (GOP fallback)\n");
            break;
        }
        // Probe is pure observation; Bringup actually programs the
        // RCS ring. We only attempt bring-up when the probe came
        // back live — otherwise a wedged or absent decode would
        // cause us to write to a phantom MMIO window.
        if (g.mmio_live)
        {
            auto br = intel::Bringup(g);
            if (!br.has_value() && br.error() != ::duetos::core::ErrorCode::AlreadyExists)
            {
                (void)br;
            }
        }
        break;
    }
    case kVendorAmd:
    {
        amd::Probe(g);
        if (g_safe_mode)
        {
            arch::SerialWrite("[gpu] safe-mode active (nomodeset/hw-safe): skipping AMD bringup (GOP fallback)\n");
            break;
        }
        // Probe is pure observation; Bringup enforces the P0 fail-closed
        // GFX11/GFX12/PreGfx9/Unknown/SafeMode safety gate before any
        // legacy CP_RB0 MMIO access.
        if (g.mmio_live)
        {
            auto br = amd::Bringup(g);
            if (!br.has_value() && br.error() != ::duetos::core::ErrorCode::AlreadyExists)
            {
                (void)br;
            }
        }
        break;
    }
    default:
        break;
    }

    if (g_safe_mode)
    {
        // Safe mode (`nomodeset` / `hw-safe=1`): skip Bochs VBE and
        // virtio-gpu bringup/rebind so UEFI GOP stays completely intact.
        if (g.vendor_id == kVendorQemuBochs || (g.vendor_id == kVendorRedHatVirt && g.device_id == 0x1050) ||
            (g.vendor_id == kVendorVmware && g.device_id == kSvga2DeviceId))
        {
            arch::SerialWrite("[gpu] safe-mode active (nomodeset/hw-safe): skipping display bringup (GOP fallback)\n");
        }
        return;
    }

    // Bochs VBE aperture is a QEMU-only detail — probing it on bare
    // metal would be addressing a device that doesn't exist. The
    // vendor-id 0x1234 gate already covers the QEMU-std-VGA path,
    // but the HV check makes the emulator-specific nature of this
    // register peek explicit and paves the way for real-hardware
    // vendor probes (Intel/AMD/NVIDIA) to land alongside it.
    if (g.vendor_id == kVendorQemuBochs && ::duetos::arch::IsEmulator())
    {
        // Driver-level query via the legacy VBE DISPI port pair
        // (0x01CE/0x01CF) — BAR-independent and correct on QEMU stdvga,
        // bochs-display, and real Bochs-compatible hardware. (A prior
        // MMIO decode read BAR0 + 0x500 as the VBE register bank, but
        // BAR0 is the framebuffer; on bochs-display the register bank
        // is BAR2. VbeSelfTest is the canonical, correct entry point.)
        VbeSelfTest();
    }
    if (g.vendor_id == kVendorVmware && g.device_id == kSvga2DeviceId)
    {
        // Logs its own outcome; on failure the firmware framebuffer stays.
        pci::DeviceAddress addr = {};
        addr.bus = g.bus;
        addr.device = g.device;
        addr.function = g.function;
        (void)Svga2BringUp(addr);
    }
    if (g.vendor_id == kVendorRedHatVirt && g.device_id == 0x1050)
    {
        const VirtioGpuLayout layout = VirtioGpuProbe(g.bus, g.device, g.function);
        // v1: complete the ACK→DRIVER→FEATURES_OK→DRIVER_OK
        // handshake and set up controlq; v2: bind the CPU framebuffer
        // to a scanout (BindVirtioGpuDisplay). A failure in bring-up
        // leaves us with the probe data still visible. A second function
        // the driver leaves unused gets neither: both calls would act on
        // the first one, whose scanout already shows the live desktop.
        if (!layout.left_unused && VirtioGpuBringUp())
            BindVirtioGpuDisplay();
#if !defined(DUETOS_HOST_TEST)
        // Heads (connectors, EDID, mirrors) are reconciled by the ui-ticker,
        // which owns the display topology; a restart only asks for it.
        VirtioGpuHeadsRequestResync();
#endif
    }
}

// Read and log every populated BAR on a GPU. Useful diagnostic
// for real-hardware bring-up: Intel BAR0 = regs (~2 MiB),
// BAR2 = GMADR / GTT aperture (128 MiB–1 GiB); AMD BAR0 = VRAM
// framebuffer (up to many GiB), BAR2 = doorbell, BAR5 = regs;
// NVIDIA BAR0 = regs (16 MiB), BAR1 = framebuffer (256 MiB–16 GiB).
// Size-probing is non-destructive. We only map BAR 0 in GpuInit;
// this scan reads and logs the rest without mapping them, so the
// MMIO arena stays intact.
void LogBarLayout(const GpuInfo& g)
{
    pci::DeviceAddress addr = {};
    addr.bus = g.bus;
    addr.device = g.device;
    addr.function = g.function;
    for (u8 i = 0; i < 6; ++i)
    {
        const pci::Bar b = pci::PciReadBar(addr, i);
        if (b.size == 0)
            continue;
        arch::SerialWrite("[gpu]   bar");
        arch::SerialWriteHex(i);
        arch::SerialWrite(b.is_io ? " io=" : " mmio=");
        arch::SerialWriteHex(b.address);
        arch::SerialWrite("/");
        arch::SerialWriteHex(b.size);
        if (b.is_64bit)
            arch::SerialWrite(" 64b");
        if (b.is_prefetchable)
            arch::SerialWrite(" pf");
        arch::SerialWrite("\n");
        // 64-bit BAR consumes the next slot; skip it.
        if (b.is_64bit)
            ++i;
    }
}

// Pretty subclass name. Purely for logs.
const char* SubclassName(u8 subclass)
{
    switch (subclass)
    {
    case 0x00:
        return "VGA";
    case 0x01:
        return "XGA";
    case 0x02:
        return "3D";
    case 0x80:
        return "other";
    default:
        return "?";
    }
}

void LogGpu(const GpuInfo& g)
{
    arch::SerialWrite("  gpu ");
    arch::SerialWriteHex(g.bus);
    arch::SerialWrite(":");
    arch::SerialWriteHex(g.device);
    arch::SerialWrite(".");
    arch::SerialWriteHex(g.function);
    arch::SerialWrite("  vid=");
    arch::SerialWriteHex(g.vendor_id);
    arch::SerialWrite(" did=");
    arch::SerialWriteHex(g.device_id);
    arch::SerialWrite(" vendor=\"");
    arch::SerialWrite(g.vendor);
    arch::SerialWrite("\" tier=");
    arch::SerialWrite(g.tier);
    arch::SerialWrite(" sub=");
    arch::SerialWrite(SubclassName(g.subclass));
    if (g.mmio_size != 0)
    {
        arch::SerialWrite(" bar0=");
        arch::SerialWriteHex(g.mmio_phys);
        arch::SerialWrite("/");
        arch::SerialWriteHex(g.mmio_size);
        if (g.mmio_virt != nullptr)
        {
            arch::SerialWrite(" -> ");
            arch::SerialWriteHex(reinterpret_cast<u64>(g.mmio_virt));
        }
        else if (BoundedBar0MapSize(g.vendor_id, g.mmio_size) == 0u)
        {
            arch::SerialWrite(" (vram-bar0 deferred)");
        }
        else
        {
            arch::SerialWrite(" (map failed)");
        }
    }
    else
    {
        arch::SerialWrite(" bar0=<none>");
    }
    arch::SerialWrite("\n");
}

} // namespace

void GpuInit()
{
    KLOG_TRACE_SCOPE("drivers/gpu", "GpuInit");
    // Held for the whole (re)init: the virtio probe resets the device and
    // rebuilds the controlq / scanout state that flush, DPMS and modeset
    // drive, and readers must not see `g_init_done` over a half-filled
    // table. Uncontended at boot; a restart waits out an in-flight flush
    // or modeset and gives up past its budget instead of hanging.
    GpuDomainScope domain(kGpuDomainRestartBudgetNs);
    if (!domain.Held())
    {
        KLOG_WARN("drivers/gpu", "init: GPU domain busy past budget; init skipped");
        return;
    }
    if (g_init_done)
        return;
    g_init_done = true;

    const u64 n = pci::PciDeviceCount();
    for (u64 i = 0; i < n && __atomic_load_n(&g_gpu_count, __ATOMIC_RELAXED) < kMaxGpus; ++i)
    {
        const pci::Device& d = pci::PciDevice(i);
        if (d.class_code != kPciClassDisplay)
            continue;

        GpuInfo g = {};
        g.vendor_id = d.vendor_id;
        g.device_id = d.device_id;
        g.bus = d.addr.bus;
        g.device = d.addr.device;
        g.function = d.addr.function;
        g.subclass = d.subclass;

        const VendorEntry* v = FindVendor(d.vendor_id);
        g.vendor = (v != nullptr) ? v->short_name : "unknown";
        g.tier = (v != nullptr) ? v->tier : "unknown";

        // BAR 0 is the primary aperture on display controllers:
        //   - Intel / NVIDIA: register file (2 MiB – 16 MiB)
        //   - QEMU Bochs: framebuffer (16 MiB)
        //   - AMD GFX9+: VRAM framebuffer (256 MiB – 24 GiB); regs live at BAR5.
        // Guard against >4 GiB VRAM BARs so 8/16/24 GiB ReBAR GPUs never
        // exhaust the 512 MiB kernel MMIO arena.
        const pci::Bar bar0 = pci::PciReadBar(d.addr, 0);
        if (bar0.size != 0 && !bar0.is_io)
        {
            g.mmio_phys = bar0.address;
            g.mmio_size = bar0.size;
            const u64 map_bytes = BoundedBar0MapSize(d.vendor_id, bar0.size);
            if (map_bytes != 0u)
            {
                // Shared arena window: GpuInit re-runs on every drivers/gpu
                // restart and the mapping is never unmapped.
                g.mmio_virt = mm::MapMmioShared(bar0.address, map_bytes);
            }
        }

        RunVendorProbe(g);
        const u64 idx = __atomic_load_n(&g_gpu_count, __ATOMIC_RELAXED);
        g_gpus[idx] = g;
        __atomic_store_n(&g_gpu_count, idx + 1u, __ATOMIC_RELEASE);
    }

    const u64 found = __atomic_load_n(&g_gpu_count, __ATOMIC_ACQUIRE);
    core::LogWithValue(core::LogLevel::Info, "drivers/gpu", "discovered GPUs", found);
    for (u64 i = 0; i < found; ++i)
    {
        LogGpu(g_gpus[i]);
        LogBarLayout(g_gpus[i]);
    }
    if (found == 0)
    {
        core::Log(core::LogLevel::Warn, "drivers/gpu",
                  "no PCI display controllers found (headless or unsupported board)");
    }
}

::duetos::core::Result<void> GpuShutdown()
{
    KLOG_TRACE_SCOPE("drivers/gpu", "GpuShutdown");
    // No flush, DPMS toggle, modeset or record reader may be mid-flight
    // while the device is reset and the GPU records are dropped.
    GpuDomainScope domain(kGpuDomainRestartBudgetNs);
    if (!domain.Held())
    {
        KLOG_WARN("drivers/gpu", "shutdown: GPU domain busy past budget; restart refused");
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
    }
    // Quiesce the backends that keep live device state before the records
    // go. virtio-gpu: the restart's re-probe resets the device, so its
    // controlq and scanout state must be dropped with a completed reset;
    // a device that will not reset fails the teardown and the domain stays
    // Stopped instead of re-running GpuInit over state the device owns.
    if (!VirtioGpuShutdown())
    {
        KLOG_WARN("drivers/gpu", "shutdown: virtio-gpu did not complete its reset; GPU records kept");
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }
    // SVGA II keeps showing its mode; the next GpuInit takes it over again.
    Svga2Shutdown();
#if !defined(DUETOS_HOST_TEST)
    // If the device does not come back, the next head sync drops its
    // connectors from the topology instead of advertising dead outputs.
    VirtioGpuHeadsRequestResync();
#endif
    // GAP: a verified Intel RCS ring with its GGTT window and forcewake, and
    // the AMD / NVIDIA backends, stay live across a restart; their Bringup
    // is once per boot (AlreadyExists / BDF guard) and the next GpuInit
    // reuses that state, so nothing dangles. An Intel ring that was given up
    // stays given up (Unsupported). BAR0 stays mapped: the next
    // GpuInit gets the same window back from mm::MapMmioShared, so a
    // restart costs no MMIO arena. Revisit when a backend gains a
    // teardown path.
    const u64 dropped = __atomic_load_n(&g_gpu_count, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_gpu_count, 0u, __ATOMIC_RELEASE);
    g_init_done = false;
    arch::SerialWrite("[drivers/gpu] shutdown: dropped ");
    arch::SerialWriteHex(dropped);
    arch::SerialWrite(" GPU records (MMIO mappings retained)\n");
    return {};
}

u64 GpuCount()
{
    return __atomic_load_n(&g_gpu_count, __ATOMIC_ACQUIRE);
}

const GpuInfo& Gpu(u64 index)
{
#if !defined(DUETOS_HOST_TEST)
    // A driver-domain restart can zero g_gpu_count between a GpuCount()
    // check and this call. Callers outside the domain lock use GpuSnapshot;
    // one that does not fails here on its first call, not intermittently.
    KASSERT(GpuDomainLockHeld(), "drivers/gpu", "Gpu() read without the GPU domain lock; use GpuSnapshot");
#endif
    const u64 count = __atomic_load_n(&g_gpu_count, __ATOMIC_ACQUIRE);
    KASSERT_WITH_VALUE(index < count, "drivers/gpu", "Gpu index out of range", index);
    return g_gpus[index];
}

bool GpuSnapshot(u64 index, GpuInfo* out, u64* count_out)
{
    if (count_out != nullptr)
        *count_out = 0;
    if (out == nullptr)
        return false;
    GpuDomainScope domain;
    if (!domain.Held())
        return false;
    const u64 count = __atomic_load_n(&g_gpu_count, __ATOMIC_ACQUIRE);
    if (count_out != nullptr)
        *count_out = count;
    if (index >= count)
        return false;
    *out = g_gpus[index];
    return true;
}

void SetSafeMode(bool enabled)
{
    __atomic_store_n(&g_safe_mode, enabled, __ATOMIC_RELEASE);
}

bool IsSafeMode()
{
    return __atomic_load_n(&g_safe_mode, __ATOMIC_ACQUIRE);
}

// -------------------------------------------------------------------
// Vendor device-id classifiers (2016-2026 coverage). Each walks a
// compact, non-overlapping table and returns a family tag. Ranges
// come from upstream Linux kernel PCI ID tables (i915/xe, amdgpu,
// nouveau/nvidia-open) through 2026.
// -------------------------------------------------------------------

const char* IntelGenTag(u16 device_id)
{
    // Gen9 Skylake / Kaby Lake.
    if ((device_id >= 0x1900u && device_id <= 0x193Bu) || (device_id >= 0x5900u && device_id <= 0x593Bu))
        return "gen9-skylake/kabylake";
    // Gen9.5 Coffee Lake / Whiskey Lake / Comet Lake.
    if (device_id >= 0x3E90u && device_id <= 0x3EA9u)
        return "gen9.5-coffeelake";
    if (device_id >= 0x9B21u && device_id <= 0x9BCAu)
        return "gen9.5-cometlake";
    // Gen11 Ice Lake.
    if (device_id >= 0x8A50u && device_id <= 0x8A7Cu)
        return "gen11-icelake";
    // Gen12 / Xe-LP: Tiger Lake, Rocket Lake, Alder Lake, Raptor Lake.
    if ((device_id >= 0x9A40u && device_id <= 0x9A7Fu) || (device_id >= 0x4C80u && device_id <= 0x4C9Au))
        return "gen12-xe-lp-tigerlake/rocketlake";
    if (device_id >= 0x4680u && device_id <= 0x46D2u)
        return "gen12-xe-lp-alderlake";
    if (device_id >= 0xA780u && device_id <= 0xA7ABu)
        return "gen12-xe-lp-raptorlake";
    // Arc Alchemist DG2 (Xe-HPG).
    if (device_id >= 0x5690u && device_id <= 0x56C1u)
        return "gen12.7-dg2-arc";
    // Meteor Lake / Arrow Lake (Xe-LPG / Xe-LPG+).
    if ((device_id >= 0x7D40u && device_id <= 0x7D67u) || device_id == 0x7DD5u)
        return "xe-lpg-meteorlake/arrowlake";
    // Lunar Lake (Xe2-LPG).
    if (device_id >= 0x6420u && device_id <= 0x64B0u)
        return "xe2-lunarlake";
    // Arc Battlemage BMG (Xe2-HPG: Arc B580 0xE20B, Arc B570 0xE20C, ...).
    if (device_id >= 0xE200u && device_id <= 0xE22Fu)
        return "xe2-hpg-battlemage";
    return "intel-unknown";
}

const char* AmdGenTag(u16 device_id)
{
    // GCN 4 / Polaris (RX 400 / 500).
    if ((device_id >= 0x67C0u && device_id <= 0x67FFu) || (device_id >= 0x6980u && device_id <= 0x699Fu) ||
        (device_id >= 0x694Cu && device_id <= 0x694Fu))
    {
        return "gcn4-polaris";
    }
    // GFX9 / Vega (Raven, Picasso, Renoir, Cezanne, Barcelo, Vega 10/12/20).
    if ((device_id >= 0x15DDu && device_id <= 0x15DEu) || device_id == 0x15D8u)
        return "gfx9-raven";
    if (device_id == 0x15E7u || device_id == 0x1636u || device_id == 0x1638u || device_id == 0x164Cu)
        return "gfx9-renoir/cezanne";
    if ((device_id >= 0x6860u && device_id <= 0x687Fu) || (device_id >= 0x69A0u && device_id <= 0x69AFu) ||
        (device_id >= 0x66A0u && device_id <= 0x66AFu))
    {
        return "gfx9-vega";
    }
    // RDNA 1 / GFX10 (Navi 10/12/14).
    if ((device_id >= 0x7310u && device_id <= 0x7347u) || (device_id >= 0x7360u && device_id <= 0x7362u))
        return "gfx10-navi1x";
    // RDNA 2 / GFX10.3 (Navi 21/22/23/24, Raphael, Rembrandt, Mendocino, Van Gogh).
    if ((device_id >= 0x73A0u && device_id <= 0x73FFu) || (device_id >= 0x7420u && device_id <= 0x743Fu))
        return "gfx10.3-navi2x";
    if (device_id == 0x164Eu)
        return "gfx10.3-raphael";
    if (device_id == 0x1681u)
        return "gfx10.3-rembrandt";
    if (device_id == 0x1506u || device_id == 0x163Fu)
        return "gfx10.3-apu";
    // RDNA 3 / GFX11 / GFX11.5 (Navi 31/32/33, Phoenix, Hawk Point, Strix).
    if (device_id >= 0x7440u && device_id <= 0x748Fu)
        return "gfx11-navi3x";
    if (device_id == 0x15BFu)
        return "gfx11-phoenix";
    if (device_id == 0x15C8u || device_id == 0x1900u)
        return "gfx11-hawkpoint";
    if (device_id == 0x150Eu || device_id == 0x1586u)
        return "gfx11.5-strix";
    // RDNA 4 / GFX12 (Navi 48 RX 9070/XT 0x7550..0x755F, Navi 44 RX 9060/XT 0x7590..0x759F).
    if ((device_id >= 0x7550u && device_id <= 0x755Fu) || (device_id >= 0x7590u && device_id <= 0x759Fu))
        return "gfx12-navi4x";
    return "amd-pre-gfx9-or-unknown";
}

const char* NvidiaGenTag(u16 device_id)
{
    // Pascal (GP10x: GTX 1000 series).
    if (device_id >= 0x1B00u && device_id <= 0x1D8Fu)
        return "pascal-gtx-1000";
    // Turing (TU10x/TU117 RTX 2000 / GTX 1650, TU116 GTX 1660/1660S/1660Ti).
    if (device_id >= 0x1E00u && device_id <= 0x1F99u)
        return "turing-rtx-2000";
    if (device_id >= 0x2180u && device_id <= 0x21DFu)
        return "turing-gtx-1600";
    // Ampere (GA102 RTX 3090/3080, GA103/104/106/107 RTX 3070..3050).
    if (device_id >= 0x2200u && device_id <= 0x22FFu)
        return "ampere-rtx-3000";
    if (device_id >= 0x2300u && device_id <= 0x25AFu)
        return "ampere-ga10x";
    // Ada Lovelace (AD10x RTX 4000 series).
    if (device_id >= 0x2680u && device_id <= 0x28E1u)
        return "ada-rtx-4000";
    // Blackwell (GB20x RTX 5000 series: 5090 0x2B85, 5080 0x2C02,
    // 5070 Ti 0x2C05, 5070 0x2F04, 5060 Ti 0x2D04, 5060 0x2D05).
    if (device_id >= 0x2B00u && device_id <= 0x2F9Fu)
        return "blackwell-rtx-5000";
    return "nvidia-pre-pascal-or-unknown";
}

const char* NvidiaArchName(u8 arch)
{
    // Reconciled with `nvidia::NvidiaDecodeBootId` (`(reg >> 24) & 0x1F`) in
    // `kernel/drivers/gpu/nvidia_gpu.cpp`.
    switch (arch)
    {
    case 0x04u:
        return "NV40-curie";
    case 0x05u:
        return "NV50-tesla";
    case 0x0Cu:
        return "GF100-fermi";
    case 0x0Eu:
        return "GK-kepler";
    case 0x11u:
        return "GM10x-maxwell";
    case 0x12u:
        return "GM20x-maxwell";
    case 0x13u:
        return "GP10x-pascal";
    case 0x14u:
        return "GV10x-volta";
    case 0x16u:
        return "TU10x-turing";
    case 0x17u:
        return "GA10x-ampere";
    case 0x18u:
    case 0x1Au:
        return "GB10x-blackwell";
    case 0x19u:
        return "AD10x-ada";
    case 0x1Bu:
        return "GB20x-blackwell";
    default:
        return nullptr;
    }
}

void ProbeFirmwareBlob(const char* vendor, const char* log_prefix, const char* basename)
{
    ::duetos::core::FwLoadRequest req{};
    req.vendor = vendor;
    req.basename = basename;
    req.min_bytes = 64;
    req.max_bytes = 0; // accept up to u32 max
    auto fw = ::duetos::core::FwLoad(req);
    if (!fw.has_value())
        return;
    arch::SerialWrite(log_prefix);
    arch::SerialWrite(" firmware probe ");
    arch::SerialWrite(basename);
    arch::SerialWrite(" present, size=");
    arch::SerialWriteHex(fw.value().size);
    arch::SerialWrite("\n");
    ::duetos::core::FwRelease(fw.value());
}

#if !defined(DUETOS_HOST_TEST)
namespace
{

::duetos::core::Result<void> RegisterGpuModule()
{
    ::duetos::security::RegisterDriverDomain(
        "drivers/gpu",
        []() -> ::duetos::core::Result<void>
        {
            // GpuInit takes the domain lock itself and only logs when it
            // is busy; the restart needs that failure as a Result, so hold
            // the lock here and let GpuInit re-enter.
            ::duetos::drivers::gpu::GpuDomainScope domain(::duetos::drivers::gpu::kGpuDomainRestartBudgetNs);
            if (!domain.Held())
                return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
            ::duetos::drivers::gpu::GpuInit();
            // A restart re-creates the virtio-gpu scanout enabled
            // (HandleDeviceReset, then restore/setup inside GpuInit). Put
            // the screen back in the DPMS state the bookkeeper reports, so
            // a restart while the display is Off neither lights it nor
            // turns the next Off request into an idempotent no-op. No-op
            // when On (first boot included).
            if (!::duetos::drivers::gpu::DpmsReapply())
                KLOG_WARN("drivers/gpu", "DPMS low-power state refused after GPU init; bookkeeper reset to On");
            return {};
        },
        []() -> ::duetos::core::Result<void> { return ::duetos::drivers::gpu::GpuShutdown(); });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "drivers/gpu.module", RegisterGpuModule)
#endif

} // namespace duetos::drivers::gpu
