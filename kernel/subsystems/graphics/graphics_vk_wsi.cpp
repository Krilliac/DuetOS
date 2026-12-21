#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_internal.h"

#include "drivers/video/display_info.h"
#include "drivers/video/framebuffer.h"
#include "mm/kheap.h"

/*
 * DuetOS — Vulkan WSI (surface + swapchain) implementation.
 *
 * Lives in its own TU so the surface / swapchain bring-up
 * stays separable from the rest of the ICD.  All cross-TU
 * symbols (per-kind handle pools, per-record storage, the
 * Pool primitive, kBase constants) come through
 * `graphics_vk_internal.h` and the file-scope
 * `using namespace internal;`; the actual entry-point
 * functions are defined in the public Vulkan namespace so
 * graphics.h's declarations bind to these definitions.
 */

namespace duetos::subsystems::graphics
{

using namespace internal;
// -------------------------------------------------------------------
// Surface + swapchain (WSI).
// -------------------------------------------------------------------

VkResult VkCreateDuetSurfaceKHR(VkInstance inst, VkSurfaceKHR* out)
{
    const auto di = drivers::video::Query();
    if (!di.available)
        return VkResult::ErrorInitializationFailed; // no framebuffer to attach to
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!HandleInRange(inst, kInstanceBase) ||
        !PoolIsLiveForCaller(g_instance_pool, SlotOf(inst, kInstanceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_surface_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    const VkSurfaceKHR handle = HandleFor(kSurfaceBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroySurfaceKHR(VkInstance inst, VkSurfaceKHR surface)
{
    (void)inst;
    if (surface == 0 || !HandleInRange(surface, kSurfaceBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(surface, kSurfaceBase);
    if (PoolIsLiveForCaller(g_surface_pool, slot, caller))
        (void)PoolFree(g_surface_pool, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkGetPhysicalDeviceSurfaceCapabilitiesKHR(VkPhysicalDevice phys, VkSurfaceKHR surface,
                                                   VkSurfaceCapabilitiesKHR* out)
{
    if (out == nullptr)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = HandleInRange(phys, kPhysDevBase) &&
                    PoolIsLiveForCaller(g_phys_pool, SlotOf(phys, kPhysDevBase), caller) &&
                    HandleInRange(surface, kSurfaceBase) &&
                    PoolIsLiveForCaller(g_surface_pool, SlotOf(surface, kSurfaceBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    const auto di = drivers::video::Query();
    *out = VkSurfaceCapabilitiesKHR{};
    out->minImageCount = 2;
    out->maxImageCount = kMaxSwapchainImages;
    out->currentExtent = VkExtent2D{di.available ? di.width : 0u, di.available ? di.height : 0u};
    out->minImageExtent = out->currentExtent;
    out->maxImageExtent = out->currentExtent;
    out->maxImageArrayLayers = 1;
    out->supportedTransforms = 1;     // identity only
    out->currentTransform = 1;        // identity
    out->supportedCompositeAlpha = 1; // opaque only
    out->supportedUsageFlags = 0x10;  // VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT
    return VkResult::Success;
}

VkResult VkGetPhysicalDeviceSurfaceFormatsKHR(VkPhysicalDevice phys, VkSurfaceKHR surface, u32* count,
                                              VkSurfaceFormatKHR* formats)
{
    if (count == nullptr)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = HandleInRange(phys, kPhysDevBase) &&
                    PoolIsLiveForCaller(g_phys_pool, SlotOf(phys, kPhysDevBase), caller) &&
                    HandleInRange(surface, kSurfaceBase) &&
                    PoolIsLiveForCaller(g_surface_pool, SlotOf(surface, kSurfaceBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    if (formats == nullptr)
    {
        *count = 1;
        return VkResult::Success;
    }
    if (*count == 0)
        return VkResult::Incomplete;
    formats[0].format = 0; // B8G8R8A8_UNORM
    formats[0].colorSpace = VkColorSpaceKHR::SrgbNonlinear;
    *count = 1;
    return VkResult::Success;
}

VkResult VkGetPhysicalDeviceSurfacePresentModesKHR(VkPhysicalDevice phys, VkSurfaceKHR surface, u32* count,
                                                   VkPresentModeKHR* modes)
{
    if (count == nullptr)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = HandleInRange(phys, kPhysDevBase) &&
                    PoolIsLiveForCaller(g_phys_pool, SlotOf(phys, kPhysDevBase), caller) &&
                    HandleInRange(surface, kSurfaceBase) &&
                    PoolIsLiveForCaller(g_surface_pool, SlotOf(surface, kSurfaceBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    if (modes == nullptr)
    {
        *count = 1;
        return VkResult::Success;
    }
    if (*count == 0)
        return VkResult::Incomplete;
    modes[0] = VkPresentModeKHR::Fifo;
    *count = 1;
    return VkResult::Success;
}

VkResult VkCreateSwapchainKHR(VkDevice dev, VkSurfaceKHR surface, u32 min_image_count, VkExtent2D extent,
                              VkSwapchainKHR* out)
{
    if (min_image_count < 2)
        min_image_count = 2;
    if (min_image_count > kMaxSwapchainImages)
        return VkResult::ErrorOutOfHostMemory;
    const u64 caller = CurrentOwnerPid();
    if (caller != 0)
        return VkResult::ErrorInitializationFailed; // scanout swapchains are kernel-only
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 dev_slot = 0u;
    if (!DeviceSlotLiveForCallerLocked(dev, caller, &dev_slot))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    if (!HandleInRange(surface, kSurfaceBase) ||
        !PoolIsLiveForCaller(g_surface_pool, SlotOf(surface, kSurfaceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }

    u32 sc_slot = 0;
    if (!PoolAlloc(g_swapchain_pool, &sc_slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    auto& rec = g_swapchain_data[sc_slot];
    rec = SwapchainRecord{};
    rec.surface = surface;
    rec.extent = extent;
    rec.image_count = min_image_count;
    rec.next_image = 0;
    rec.owning_device_slot = dev_slot;

    for (u32 i = 0; i < min_image_count; ++i)
    {
        u32 img_slot = 0;
        if (!PoolAlloc(g_image_pool, &img_slot, caller))
        {
            for (u32 j = 0; j < i; ++j)
            {
                const u32 rslot = SlotOf(rec.images[j], kImageBase);
                g_image_data[rslot] = ImageRecord{};
                (void)PoolFree(g_image_pool, rslot);
            }
            rec = SwapchainRecord{};
            (void)PoolFree(g_swapchain_pool, sc_slot);
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorOutOfHostMemory;
        }
        g_image_data[img_slot] = ImageRecord{};
        g_image_data[img_slot].extent = VkExtent3D{extent.width, extent.height, 1};
        g_image_data[img_slot].flags = kImageScanoutBacked;
        g_image_data[img_slot].memory_bound = true; // implicit-bound for swapchain images
        rec.images[i] = HandleFor(kImageBase, img_slot);
    }
    const VkSwapchainKHR handle = HandleFor(kSwapchainBase, sc_slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroySwapchainKHR(VkDevice dev, VkSwapchainKHR sc)
{
    if (sc == 0 || !HandleInRange(sc, kSwapchainBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 dev_slot = 0u;
    const u32 slot = SlotOf(sc, kSwapchainBase);
    if (!DeviceSlotLiveForCallerLocked(dev, caller, &dev_slot) ||
        !PoolIsLiveForCaller(g_swapchain_pool, slot, caller) || g_swapchain_data[slot].owning_device_slot != dev_slot)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return;
    }
    auto& rec = g_swapchain_data[slot];
    u16* detached_depths[kMaxSwapchainImages]{};
    u32 detached_count = 0;
    u8* detached_stencils[kMaxSwapchainImages]{};
    u32 detached_stencil_count = 0;
    for (u32 i = 0; i < rec.image_count; ++i)
    {
        if (HandleInRange(rec.images[i], kImageBase))
        {
            const u32 islot = SlotOf(rec.images[i], kImageBase);
            u16* d = DepthSurfaceDetachLocked(rec.images[i]);
            if (d != nullptr && detached_count < kMaxSwapchainImages)
                detached_depths[detached_count++] = d;
            u8* st = StencilSurfaceDetachLocked(rec.images[i]);
            if (st != nullptr && detached_stencil_count < kMaxSwapchainImages)
                detached_stencils[detached_stencil_count++] = st;
            g_image_data[islot] = ImageRecord{};
            (void)PoolFree(g_image_pool, islot);
        }
    }
    rec = SwapchainRecord{};
    (void)PoolFree(g_swapchain_pool, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    for (u32 i = 0; i < detached_count; ++i)
        mm::KFree(detached_depths[i]);
    for (u32 i = 0; i < detached_stencil_count; ++i)
        mm::KFree(detached_stencils[i]);
}

VkResult VkGetSwapchainImagesKHR(VkDevice dev, VkSwapchainKHR sc, u32* count, VkImage* images)
{
    if (count == nullptr || !HandleInRange(sc, kSwapchainBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 dev_slot = 0u;
    const u32 slot = SlotOf(sc, kSwapchainBase);
    if (!DeviceSlotLiveForCallerLocked(dev, caller, &dev_slot) ||
        !PoolIsLiveForCaller(g_swapchain_pool, slot, caller) || g_swapchain_data[slot].owning_device_slot != dev_slot)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const auto& rec = g_swapchain_data[slot];
    if (images == nullptr)
    {
        *count = rec.image_count;
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::Success;
    }
    const u32 give = (*count < rec.image_count) ? *count : rec.image_count;
    for (u32 i = 0; i < give; ++i)
        images[i] = rec.images[i];
    const u32 total = rec.image_count;
    sync::SpinLockRelease(g_vk_lock, flags);
    *count = give;
    return (give < total) ? VkResult::Incomplete : VkResult::Success;
}

VkResult VkAcquireNextImageKHR(VkDevice dev, VkSwapchainKHR sc, u64 timeout_ns, VkSemaphore signal_semaphore,
                               VkFence signal_fence, u32* image_index_out)
{
    if (image_index_out == nullptr || !HandleInRange(sc, kSwapchainBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 dev_slot = 0u;
    if (!DeviceSlotLiveForCallerLocked(dev, caller, &dev_slot))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const u32 slot = SlotOf(sc, kSwapchainBase);
    if (!PoolIsLiveForCaller(g_swapchain_pool, slot, caller) || g_swapchain_data[slot].owning_device_slot != dev_slot)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    auto& rec = g_swapchain_data[slot];
    if (rec.image_count == 0)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorDeviceLost;
    }
    // Validate optional sync handles BEFORE checking swapchain exhaustion or
    // committing acquired_mask / counters so an invalid, cross-device, or
    // already-signalled fence (or invalid semaphore) always returns
    // ErrorInitializationFailed rather than being masked as NotReady/Timeout.
    u32 fslot = 0u;
    if (signal_fence != 0)
    {
        if (!FenceSlotLiveForDeviceLocked(signal_fence, caller, dev_slot, &fslot) || g_fence_data[fslot].signalled)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
    }
    u32 sslot = 0u;
    if (signal_semaphore != 0)
    {
        if (!HandleInRange(signal_semaphore, kSemaphoreBase) ||
            !PoolIsLiveForCaller(g_semaphore_pool, SlotOf(signal_semaphore, kSemaphoreBase), caller))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        sslot = SlotOf(signal_semaphore, kSemaphoreBase);
    }
    // Hand out the first image, scanning from next_image, that the app does
    // not already hold. With every image held there is nothing to give: we
    // have no blocking wait, so a zero timeout reports NotReady and any other
    // timeout reports Timeout (GAP: no real wait for a present to free one).
    u32 acquired = rec.image_count;
    for (u32 i = 0; i < rec.image_count; ++i)
    {
        const u32 cand = (rec.next_image + i) % rec.image_count;
        if ((rec.acquired_mask & (1u << cand)) == 0u)
        {
            acquired = cand;
            break;
        }
    }
    if (acquired >= rec.image_count)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return (timeout_ns == 0u) ? VkResult::NotReady : VkResult::Timeout;
    }
    rec.acquired_mask |= (1u << acquired);
    rec.next_image = (acquired + 1) % rec.image_count;
    ++g_swapchain_acquires;
    if (signal_fence != 0)
        g_fence_data[fslot].signalled = true;
    if (signal_semaphore != 0)
        g_semaphore_data[sslot].signalled = true;
    sync::SpinLockRelease(g_vk_lock, flags);
    *image_index_out = acquired;
    return VkResult::Success;
}

VkResult VkQueuePresentKHR(VkQueue q, VkSwapchainKHR sc, u32 image_index)
{
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!HandleInRange(q, kQueueBase) || !PoolIsLiveForCaller(g_queue_pool, SlotOf(q, kQueueBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const u32 qslot = SlotOf(q, kQueueBase);
    if (!HandleInRange(sc, kSwapchainBase))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const u32 slot = SlotOf(sc, kSwapchainBase);
    if (!PoolIsLiveForCaller(g_swapchain_pool, slot, caller) ||
        g_queue_data[qslot].owning_device_slot != g_swapchain_data[slot].owning_device_slot)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    auto& rec = g_swapchain_data[slot];
    if (image_index >= rec.image_count || (rec.acquired_mask & (1u << image_index)) == 0u)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    rec.acquired_mask &= ~(1u << image_index);
    ++g_swapchain_presents;
    sync::SpinLockRelease(g_vk_lock, flags);
    drivers::video::FramebufferPresent();
    return VkResult::Success;
}

} // namespace duetos::subsystems::graphics
