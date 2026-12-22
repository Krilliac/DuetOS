/*
 * DuetOS — display info aggregator: implementation.
 *
 * Companion to `display_info.h`. Stitches the framebuffer, GPU
 * discovery, and virtio-gpu scanout-state into one struct so a
 * caller (shell, ICD enumeration) doesn't have to know which
 * upstream module to ask first.
 */

#include "drivers/video/display_info.h"

#include "drivers/gpu/gpu.h"
#include "drivers/gpu/svga2.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/video/framebuffer.h"

namespace duetos::drivers::video
{

DisplayInfo Query()
{
    DisplayInfo info{};

    if (FramebufferAvailable())
    {
        const FramebufferInfo fb = FramebufferGet();
        info.available = true;
        info.width = fb.width;
        info.height = fb.height;
        info.pitch = fb.pitch;
        info.bpp = fb.bpp;
        info.fb_phys = fb.phys;
        info.fb_virt = reinterpret_cast<u64>(fb.virt);
    }

    // Count and record under one hold of the drivers/gpu domain lock: a
    // driver-domain restart can drop the table between a GpuCount() check
    // and Gpu(0), whose KASSERT would then panic. A domain busy past the
    // wait budget reads as "no GPU" for this query.
    ::duetos::drivers::gpu::GpuInfo g{};
    if (::duetos::drivers::gpu::GpuSnapshot(0, &g, &info.gpu_count))
    {
        // First display-class device: the implicit primary GPU. Which
        // heads exist and which is primary is the display-connector
        // topology's job (drivers/gpu/modeset.h), not this record's.
        info.gpu_present = true;
        info.gpu_vendor = g.vendor;
        info.gpu_family = g.family;
        info.gpu_tier = g.tier;
        info.gpu_arch = g.arch;
        info.gpu_mmio_phys = g.mmio_phys;
        info.gpu_mmio_size = g.mmio_size;
    }

    // Present-backend classification. A live virtio-gpu scanout
    // wins — it owns the framebuffer backing in that case
    // (`FramebufferRebindExternal` was called from `gpu.cpp`'s
    // bring-up). Otherwise an available framebuffer means the
    // backend is firmware passthrough or Bochs VBE — both of
    // which appear "direct" to the compositor (writes to the
    // framebuffer VA show on screen with no flush).
    ::duetos::drivers::gpu::VirtioScanoutInfo sc{};
    const bool snap_ok = ::duetos::drivers::gpu::VirtioGpuScanoutSnapshot(&sc);
    if (!snap_ok)
    {
        info.backend = PresentBackend::Unknown;
    }
    else if (sc.ready)
    {
        info.backend = PresentBackend::VirtioGpu;
    }
    else if (::duetos::drivers::gpu::Svga2Ready())
    {
        info.backend = PresentBackend::Svga2;
    }
    else if (info.available)
    {
        info.backend = PresentBackend::Direct;
    }
    else
    {
        info.backend = PresentBackend::None;
    }

    info.compose_active = FramebufferComposeActive();
    return info;
}

const char* PresentBackendName(PresentBackend b)
{
    switch (b)
    {
    case PresentBackend::None:
        return "none";
    case PresentBackend::Direct:
        return "direct";
    case PresentBackend::VirtioGpu:
        return "virtio-gpu";
    case PresentBackend::Svga2:
        return "svga2";
    case PresentBackend::Unknown:
        return "unknown";
    }
    return "unknown";
}

} // namespace duetos::drivers::video
