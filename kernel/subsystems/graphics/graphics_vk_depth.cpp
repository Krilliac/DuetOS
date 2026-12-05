#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_internal.h"

#include "drivers/video/display_info.h"

/*
 * DuetOS — Vulkan ICD software depth surface (scanout entry points).
 *
 * The keyed per-render-target depth table lives in `graphics_vk.cpp`
 * (`DepthSurfaceGetOrAllocForTarget` / `DepthSurfaceClearForTarget` /
 * `DepthSurfaceFreeForTarget` / `DepthSurfaceFreeAll`), keyed by
 * `kScanoutDepthKey` (0) for scanout targets or the off-screen
 * `VkImage` handle for image-backed targets.
 *
 * This TU keeps the legacy parameterless scanout entry points wired
 * to `kScanoutDepthKey` so existing scanout callers and tests work
 * without modification.
 */

namespace duetos::subsystems::graphics::internal
{

DepthSurface* DepthSurfaceGetOrAlloc()
{
    const auto di = drivers::video::Query();
    if (!di.available || di.width == 0 || di.height == 0)
        return nullptr;
    const DepthSurfaceLease lease =
        DepthSurfaceAcquireForTarget(kScanoutDepthKey, /*owner_pid=*/0u, di.width, di.height);
    return lease.Get();
}

void DepthSurfaceClear(u16 value)
{
    DepthSurfaceClearForTarget(kScanoutDepthKey, /*owner_pid=*/0u, value);
}

void DepthSurfaceFree()
{
    DepthSurfaceFreeAll();
}

} // namespace duetos::subsystems::graphics::internal
