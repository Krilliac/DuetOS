#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_internal.h"

#include "drivers/video/display_info.h"

/*
 * DuetOS — Vulkan ICD software depth & stencil surface entry points.
 *
 * The keyed per-render-target depth table lives in `graphics_vk.cpp`
 * (`DepthSurfaceAcquireForTarget` / `DepthSurfaceClearForTarget` /
 * `DepthSurfaceFreeForTarget` / `DepthSurfaceFreeAll`), and the matching
 * keyed 8-bit stencil surface table lives in `graphics_vk_shaderraster.cpp`
 * (`StencilSurfaceAcquireForTarget` / `StencilSurfaceClearForTarget` /
 * `StencilSurfaceFreeForTarget` / `StencilSurfaceFreeAll`), both keyed by
 * `kScanoutDepthKey` (0) for scanout targets or the off-screen `VkImage`
 * handle for image-backed targets.
 *
 * This TU keeps the legacy parameterless scanout entry points wired to
 * `kScanoutDepthKey` and exposes combined per-target depth/stencil clear and
 * test-and-write entry points covering all 8 `VkCompareOp` modes,
 * `depthWriteEnable`, and all 8 `VkStencilOp` modes with compare/write masks
 * and reference.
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
    StencilSurfaceFreeAll();
}

StencilSurface* StencilSurfaceGetOrAlloc()
{
    const auto di = drivers::video::Query();
    if (!di.available || di.width == 0 || di.height == 0)
        return nullptr;
    const StencilSurfaceLease lease =
        StencilSurfaceAcquireForTarget(kScanoutDepthKey, /*owner_pid=*/0u, di.width, di.height);
    return lease.Get();
}

void StencilSurfaceClear(u8 value)
{
    StencilSurfaceClearForTarget(kScanoutDepthKey, /*owner_pid=*/0u, value);
}

void StencilSurfaceFree()
{
    StencilSurfaceFreeAll();
}

void DepthStencilClearForTarget(VkImage key, u64 owner_pid, u16 depth_value, u8 stencil_value)
{
    DepthSurfaceClearForTarget(key, owner_pid, depth_value);
    StencilSurfaceClearForTarget(key, owner_pid, stencil_value);
}

bool DepthStencilTestAndWriteForTarget(VkImage key, u64 owner_pid, u32 w, u32 h, u32 x, u32 y, u16 incoming_z,
                                       bool depth_test, u32 depth_compare_op, bool depth_write, bool stencil_test,
                                       const vk_depth::StencilOpState& stencil_state)
{
    if (w == 0u || h == 0u || x >= w || y >= h)
        return false;
    if (depth_test && depth_compare_op > 7u)
        return false;
    if (stencil_test && (static_cast<u32>(stencil_state.compare_op) > 7u ||
                         !vk_depth::IsValidStencilOp(static_cast<u32>(stencil_state.fail_op)) ||
                         !vk_depth::IsValidStencilOp(static_cast<u32>(stencil_state.pass_op)) ||
                         !vk_depth::IsValidStencilOp(static_cast<u32>(stencil_state.depth_fail_op))))
        return false;

    const StencilSurfaceLease s_lease =
        stencil_test ? StencilSurfaceAcquireForTarget(key, owner_pid, w, h) : StencilSurfaceLease{};
    StencilSurface* ssurf = s_lease.Get();
    if (stencil_test && (ssurf == nullptr || ssurf->data == nullptr || x >= ssurf->w || y >= ssurf->h))
        return false;

    const DepthSurfaceLease d_lease =
        depth_test ? DepthSurfaceAcquireForTarget(key, owner_pid, w, h) : DepthSurfaceLease{};
    DepthSurface* dsurf = d_lease.Get();
    if (depth_test && (dsurf == nullptr || dsurf->data == nullptr || x >= dsurf->w || y >= dsurf->h))
        return false;

    u8 stored_s = 0u;
    u64 sidx = 0u;
    if (stencil_test)
    {
        sidx = static_cast<u64>(y) * ssurf->w + x;
        stored_s = ssurf->data[sidx];
        if (!vk_depth::EvaluateStencilCompare(stored_s, stencil_state))
        {
            ssurf->data[sidx] = vk_depth::UpdateStencilByte(stored_s, stencil_state.fail_op, stencil_state.reference,
                                                            stencil_state.write_mask);
            return false;
        }
    }

    if (depth_test)
    {
        const u64 didx = static_cast<u64>(y) * dsurf->w + x;
        const u32 stored_z = dsurf->data[didx];
        if (!DepthCompareOp(incoming_z, stored_z, depth_compare_op))
        {
            if (stencil_test)
            {
                ssurf->data[sidx] = vk_depth::UpdateStencilByte(stored_s, stencil_state.depth_fail_op,
                                                                stencil_state.reference, stencil_state.write_mask);
            }
            return false;
        }
        if (depth_write)
            dsurf->data[didx] = incoming_z;
    }

    if (stencil_test)
    {
        ssurf->data[sidx] = vk_depth::UpdateStencilByte(stored_s, stencil_state.pass_op, stencil_state.reference,
                                                        stencil_state.write_mask);
    }
    return true;
}

} // namespace duetos::subsystems::graphics::internal
