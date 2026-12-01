#include "syscall/syscall_vk.h"

#include "drivers/video/display_info.h"
#include "drivers/video/framebuffer.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_internal.h"
#include "syscall/syscall.h"

/*
 * DuetOS — SYS_VK_CALL dispatch implementation.
 *
 * Maps `VkOp` enum values from userland into the kernel ICD's
 * native API. Argument marshalling: scalar u64 values pass in
 * registers; user pointers are read/written ONLY through the
 * fault-recoverable mm::CopyToUser / CopyFromUser helpers (see
 * UserStore / UserLoad), so a bad or read-only guest pointer yields a
 * clean failure rather than a kernel #PF panic.
 *
 * Current surface (ops 0..52):
 *   - Instance / device / queue lifecycle (Create / Destroy /
 *     Wait), vkEnumeratePhysicalDevices, vkEnumerateInstanceVersion.
 *   - Memory / buffer / image create + bind + map (host-visible
 *     coherent memory type; the mapped pointer is directly
 *     dereferenceable by userland — v0 has no per-process VM
 *     separation on this surface).
 *   - Command pool / buffer alloc + free, Begin / End, the
 *     recording subset (clear, draw, dispatch, binds), QueueSubmit.
 *   - Pipeline / render-pass / descriptor create paths.
 *   - WSI: Duet surface + framebuffer-flush present.
 *   - A diagnostic getter that reads one of the
 *     `GraphicsStats` counters by id — used by the userland
 *     smoke tests and by `gfx` / `vk` shell commands that want
 *     the live counter values without re-walking the Stats blob.
 *
 * The D3D11 DLL's Vulkan back end (userland/libs/dx_vk.h) drives
 * the AllocateMemory → CreateImage → BindImageMemory → MapMemory →
 * record clear/draw → QueueSubmit ladder through these ops; the
 * scanout-backed image flag is masked from the userland path in
 * OpCreateImage (see the SECURITY note there).
 *
 * Unrecognised ops return kVkBadOp; per-op failures return 0 (the
 * userland stubs propagate VK_ERROR_INITIALIZATION_FAILED).
 * Userland sees a clean rejection rather than UB.
 */

namespace duetos::syscall
{

namespace
{

namespace vk = ::duetos::subsystems::graphics;

constexpr u64 kVkBadOp = 0xFFFFFFFFFFFFFFFFull;

bool HasScanoutPrivilege(core::Process* proc)
{
    if (proc == nullptr)
        return false;
    return core::ProcessHasCap(proc, core::kCapDebug) || core::ProcessHasCap(proc, core::kCapServiceControl);
}

// Copy a T to / from a user-supplied pointer through the kernel's
// fault-recoverable user-copy helpers (mm::CopyToUser / CopyFromUser):
// they validate the canonical user-half range, gate SMAP with stac/clac,
// and trap-fixup a fault inside the copy window, so a bad or read-only
// user pointer yields a clean failure instead of a kernel #PF panic.
//
// A raw dereference here is a GUEST-TRIGGERABLE kernel panic: a userland
// PE may pass any pointer to SYS_VK_CALL — e.g. one into a read-only DLL
// page — and the kernel must not crash on it. (Surfaced by the autonomic
// stress campaign 2026-06-11: a D3D11 demo's device-handle store into a
// read-only DLL page at 0x1020a090 paniced the old raw `*p = value`.)
template <typename T> bool UserStore(u64 user_va, T value)
{
    if (user_va == 0)
        return false;
    return mm::CopyToUser(reinterpret_cast<void*>(user_va), &value, sizeof(T));
}

template <typename T> T UserLoad(u64 user_va, T fallback)
{
    T out{};
    if (user_va == 0 || !mm::CopyFromUser(&out, reinterpret_cast<const void*>(user_va), sizeof(T)))
        return fallback;
    return out;
}

u64 OpCreateInstance(arch::TrapFrame* frame)
{
    vk::VkInstance inst = 0;
    const vk::VkResult r = vk::VkCreateInstance(&inst);
    if (r != vk::VkResult::Success)
        return 0;
    if (!UserStore<u64>(frame->rdx, inst))
    {
        vk::VkDestroyInstance(inst);
        return 0;
    }
    return 1;
}

u64 OpDestroyInstance(arch::TrapFrame* frame)
{
    vk::VkDestroyInstance(frame->rdx);
    return 1;
}

u64 OpEnumeratePhysicalDevices(arch::TrapFrame* frame)
{
    const u64 inst = frame->rdx;
    const u64 count_ptr = frame->r10;
    const u64 array_ptr = frame->r8;
    u32 count = (array_ptr != 0) ? UserLoad<u32>(count_ptr, 0u) : 0u;
    vk::VkPhysicalDevice devs[4]{};
    if (count > 4)
        count = 4;
    const vk::VkResult r = vk::VkEnumeratePhysicalDevices(inst, &count, (array_ptr != 0) ? devs : nullptr);
    if (!UserStore<u32>(count_ptr, count))
        return 0;
    if (array_ptr != 0 && count > 0)
    {
        // Fault-safe bulk write — array_ptr is a user pointer (count is
        // clamped to 4 above, so the copy length is bounded by devs[]).
        if (!mm::CopyToUser(reinterpret_cast<void*>(array_ptr), devs, count * sizeof(vk::VkPhysicalDevice)))
            return 0;
    }
    return (r == vk::VkResult::Success) ? 1 : 0;
}

u64 OpCreateDevice(arch::TrapFrame* frame)
{
    const u64 phys = frame->rdx;
    const u64 out_ptr = frame->r10;
    vk::VkDevice dev = 0;
    const vk::VkResult r = vk::VkCreateDevice(phys, &dev);
    if (r != vk::VkResult::Success)
        return 0;
    if (!UserStore<u64>(out_ptr, dev))
    {
        vk::VkDestroyDevice(dev);
        return 0;
    }
    return 1;
}

u64 OpDestroyDevice(arch::TrapFrame* frame)
{
    vk::VkDestroyDevice(frame->rdx);
    return 1;
}

u64 OpGetDeviceQueue(arch::TrapFrame* frame)
{
    const u64 dev = frame->rdx;
    const u64 out_ptr = frame->r10;
    vk::VkQueue q = 0;
    const vk::VkResult r = vk::VkGetDeviceQueue(dev, &q);
    if (r != vk::VkResult::Success)
        return 0;
    return UserStore<u64>(out_ptr, q) ? 1 : 0;
}

u64 OpDeviceWaitIdle(arch::TrapFrame* frame)
{
    return (vk::VkDeviceWaitIdle(frame->rdx) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpQueueWaitIdle(arch::TrapFrame* frame)
{
    return (vk::VkQueueWaitIdle(frame->rdx) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpGetInstanceVersion(arch::TrapFrame* frame)
{
    const u64 out_ptr = frame->rdx;
    u32 v = 0;
    const vk::VkResult r = vk::VkEnumerateInstanceVersion(&v);
    if (r != vk::VkResult::Success)
        return 0;
    return UserStore<u32>(out_ptr, v) ? 1 : 0;
}

u64 OpCreateSurfaceDuet(arch::TrapFrame* frame)
{
    const u64 inst = frame->rdx;
    const u64 out_ptr = frame->r10;
    vk::VkSurfaceKHR surf = 0;
    const vk::VkResult r = vk::VkCreateDuetSurfaceKHR(inst, &surf);
    if (r != vk::VkResult::Success)
        return 0;
    if (!UserStore<u64>(out_ptr, surf))
    {
        vk::VkDestroySurfaceKHR(inst, surf);
        return 0;
    }
    return 1;
}

u64 OpDestroySurface(arch::TrapFrame* frame)
{
    vk::VkDestroySurfaceKHR(frame->rdx, frame->r10);
    return 1;
}

u64 OpPresent(arch::TrapFrame* frame)
{
    (void)frame;
    core::Process* caller = core::CurrentProcess();
    if (!HasScanoutPrivilege(caller))
    {
        core::RecordSandboxDenial(core::kCapDebug);
        return 0;
    }
    // Flush whatever the userland has drawn into the framebuffer.
    // The Vulkan vkQueuePresentKHR path normally does this via
    // FramebufferPresent on the swapchain image; the simplified v0
    // syscall just fires the present hook directly so a userland
    // PE that wrote pixels via DuetOS_Vk_ClearFramebufferRgba can
    // hand them off to the compositor for display.
    ::duetos::drivers::video::FramebufferPresent();
    return 1;
}

u64 OpCreateShaderModule(arch::TrapFrame* frame)
{
    const u64 dev = frame->rdx;
    const u64 user_code = frame->r10;
    const u64 code_size_bytes = frame->r8;
    // SPIR-V is a stream of 32-bit words, so a valid module is a non-zero
    // multiple of 4 bytes. Cap the length to 1 MiB so a guest can't force
    // a kernel-heap exhaustion DoS.
    constexpr u64 kMaxSpirvBytes = 1024ull * 1024; // 1 MiB
    if (user_code == 0 || code_size_bytes == 0 || (code_size_bytes & 3u) != 0 || code_size_bytes > kMaxSpirvBytes)
        return 0;
    // The ICD walks `code` directly (ParseSpirv reads code[0..n]), so it must
    // never see a raw user pointer: a bad / unmapped / read-only guest pointe
    // would #PF the kernel — a halt a native process can't cause. Bounce the
    // SPIR-V into a kernel buffer through the fault-recoverable mm::CopyFromUse
    // and hand the ICD only the kernel copy (VkCreateShaderModule takes its own
    // owning copy, so the bounce buffer is freed immediately after). Mirrors the
    // UserStore/UserLoad discipline above; closes the user-pointer hole the
    // resource-creation ops were left with when commit 2267544b hardened the
    // store/load path.
    u32* kcode = static_cast<u32*>(mm::KMalloc(code_size_bytes));
    if (kcode == nullptr)
        return 0;
    if (!mm::CopyFromUser(kcode, reinterpret_cast<const void*>(user_code), code_size_bytes))
    {
        mm::KFree(kcode);
        return 0;
    }
    vk::VkShaderModule out = 0;
    const vk::VkResult r = vk::VkCreateShaderModule(dev, kcode, code_size_bytes, &out);
    mm::KFree(kcode);
    return (r == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyShaderModule(arch::TrapFrame* frame)
{
    vk::VkDestroyShaderModule(frame->rdx, frame->r10);
    return 1;
}

u64 OpAllocateMemory(arch::TrapFrame* frame)
{
    const u64 dev = frame->rdx;
    const u64 size = frame->r10;
    if (size == 0)
        return 0;
    vk::VkDeviceMemory out = 0;
    // Memory type 1 = host-visible coherent in the v0 ICD.
    const vk::VkResult r = vk::VkAllocateMemory(dev, size, 1, &out);
    return (r == vk::VkResult::Success) ? out : 0;
}

u64 OpFreeMemory(arch::TrapFrame* frame)
{
    vk::VkFreeMemory(frame->rdx, frame->r10);
    return 1;
}

u64 OpCreateBuffer(arch::TrapFrame* frame)
{
    const u64 dev = frame->rdx;
    const u64 size = frame->r10;
    if (size == 0)
        return 0;
    vk::VkBuffer out = 0;
    const vk::VkResult r = vk::VkCreateBuffer(dev, size, &out);
    return (r == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyBuffer(arch::TrapFrame* frame)
{
    vk::VkDestroyBuffer(frame->rdx, frame->r10);
    return 1;
}

u64 OpBindBufferMemory(arch::TrapFrame* frame)
{
    return (vk::VkBindBufferMemory(frame->rdx, frame->r10, frame->r8, frame->r9) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpMapMemory(arch::TrapFrame* frame)
{
    u64 user_va = 0;
    const vk::VkResult r = vk::VkMapMemoryUser(frame->rdx, frame->r10, &user_va);
    return (r == vk::VkResult::Success) ? user_va : 0;
}

u64 OpUnmapMemory(arch::TrapFrame* frame)
{
    vk::VkUnmapMemory(frame->rdx, frame->r10);
    return 1;
}

u64 OpCreateImage(arch::TrapFrame* frame)
{
    vk::VkExtent3D extent{static_cast<u32>(frame->r10), static_cast<u32>(frame->r8), 1};
    // SECURITY: never let userland mint a scanout-backed image.
    // The scanout flag makes every subsequent clear / draw against
    // the handle paint the live framebuffer — whole-screen takeove
    // for any PE with syscall access. Kernel-internal callers
    // (the WSI swapchain) set the flag through the in-kernel API,
    // not through this syscall.
    const u32 flags = static_cast<u32>(frame->r9) & ~vk::kImageScanoutBacked;
    vk::VkImage out = 0;
    const vk::VkResult r = vk::VkCreateImage(frame->rdx, extent, flags, &out);
    return (r == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyImage(arch::TrapFrame* frame)
{
    vk::VkDestroyImage(frame->rdx, frame->r10);
    return 1;
}

u64 OpBindImageMemory(arch::TrapFrame* frame)
{
    return (vk::VkBindImageMemory(frame->rdx, frame->r10, frame->r8, frame->r9) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpCreateCommandPool(arch::TrapFrame* frame)
{
    vk::VkCommandPool out = 0;
    return (vk::VkCreateCommandPool(frame->rdx, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyCommandPool(arch::TrapFrame* frame)
{
    vk::VkDestroyCommandPool(frame->rdx, frame->r10);
    return 1;
}

u64 OpAllocateCommandBuffer(arch::TrapFrame* frame)
{
    vk::VkCommandBuffer out = 0;
    return (vk::VkAllocateCommandBuffers(frame->rdx, frame->r10, 1, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpFreeCommandBuffer(arch::TrapFrame* frame)
{
    vk::VkCommandBuffer cb = frame->r8;
    return (vk::VkFreeCommandBuffers(frame->rdx, frame->r10, 1, &cb) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpBeginCommandBuffer(arch::TrapFrame* frame)
{
    return (vk::VkBeginCommandBuffer(frame->rdx) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpEndCommandBuffer(arch::TrapFrame* frame)
{
    return (vk::VkEndCommandBuffer(frame->rdx) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpCmdClearColorImage(arch::TrapFrame* frame)
{
    // Repack the packed ARGB into a VkClearColorValue. The ICD
    // uses the union form so the bits go in as uint32 to avoid
    // pulling in soft-float on the kernel side.
    vk::VkClearColorValue cv{};
    const u32 argb = static_cast<u32>(frame->r8 & 0xFFFFFFFFull);
    cv.uint32[0] = (argb >> 16) & 0xFFu; // R
    cv.uint32[1] = (argb >> 8) & 0xFFu;  // G
    cv.uint32[2] = argb & 0xFFu;         // B
    cv.uint32[3] = (argb >> 24) & 0xFFu; // A
    return (vk::VkCmdClearColorImage(frame->rdx, frame->r10, cv) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpCreatePipelineLayout(arch::TrapFrame* frame)
{
    vk::VkPipelineLayout out = 0;
    return (vk::VkCreatePipelineLayout(frame->rdx, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyPipelineLayout(arch::TrapFrame* frame)
{
    vk::VkDestroyPipelineLayout(frame->rdx, frame->r10);
    return 1;
}

u64 OpCreateRenderPass(arch::TrapFrame* frame)
{
    vk::VkRenderPass out = 0;
    return (vk::VkCreateRenderPass(frame->rdx, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyRenderPass(arch::TrapFrame* frame)
{
    vk::VkDestroyRenderPass(frame->rdx, frame->r10);
    return 1;
}

u64 OpCreateGraphicsPipeline(arch::TrapFrame* frame)
{
    vk::VkPipeline out = 0;
    const vk::VkResult r = vk::VkCreateGraphicsPipeline(frame->rdx, frame->r10, frame->r8, frame->r9, &out);
    return (r == vk::VkResult::Success) ? out : 0;
}

u64 OpCreateComputePipeline(arch::TrapFrame* frame)
{
    vk::VkPipeline out = 0;
    const vk::VkResult r = vk::VkCreateComputePipeline(frame->rdx, frame->r10, frame->r8, &out);
    return (r == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyPipeline(arch::TrapFrame* frame)
{
    vk::VkDestroyPipeline(frame->rdx, frame->r10);
    return 1;
}

u64 OpCmdBindPipeline(arch::TrapFrame* frame)
{
    return (vk::VkCmdBindPipeline(frame->rdx, vk::VkPipelineBindPoint::Graphics, frame->r10) == vk::VkResult::Success)
               ? 1
               : 0;
}

u64 OpCmdDraw(arch::TrapFrame* frame)
{
    // r10 packs (vertex_count << 32) | first_vertex; instance_count=1.
    const u32 vertex_count = static_cast<u32>(frame->r10 >> 32);
    const u32 first_vertex = static_cast<u32>(frame->r10 & 0xFFFFFFFFull);
    return (vk::VkCmdDraw(frame->rdx, vertex_count, 1, first_vertex, 0) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpCmdDispatch(arch::TrapFrame* frame)
{
    return (vk::VkCmdDispatch(frame->rdx, static_cast<u32>(frame->r10), static_cast<u32>(frame->r8),
                              static_cast<u32>(frame->r9)) == vk::VkResult::Success)
               ? 1
               : 0;
}

u64 OpCmdBindVertexBuffer(arch::TrapFrame* frame)
{
    const u32 binding = static_cast<u32>(frame->r10);
    vk::VkBuffer buffer = frame->r8;
    const u64 offset = frame->r9;
    return (vk::VkCmdBindVertexBuffers(frame->rdx, binding, 1, &buffer, &offset) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpCmdBindIndexBuffer(arch::TrapFrame* frame)
{
    return (vk::VkCmdBindIndexBuffer(frame->rdx, frame->r10, frame->r8, static_cast<vk::VkIndexType>(frame->r9)) ==
            vk::VkResult::Success)
               ? 1
               : 0;
}

u64 OpUpdateDescriptorSet(arch::TrapFrame* frame)
{
    return (vk::VkUpdateDescriptorSet(frame->rdx, static_cast<u32>(frame->r10),
                                      static_cast<vk::VkDescriptorType>(frame->r8), frame->r9) == vk::VkResult::Success)
               ? 1
               : 0;
}

u64 OpCreateDescriptorSetLayout(arch::TrapFrame* frame)
{
    vk::VkDescriptorSetLayout out = 0;
    // v0 single-binding-zero descriptor layout (CombinedImageSampler).
    // A future syscall expansion can take a full bindings array.
    vk::VkDescriptorSetLayoutBinding binding{};
    binding.binding = 0;
    binding.type = vk::VkDescriptorType::CombinedImageSampler;
    binding.count = 1;
    binding.stage_flags = 0x1F; // all stages
    return (vk::VkCreateDescriptorSetLayout(frame->rdx, 1, &binding, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyDescriptorSetLayout(arch::TrapFrame* frame)
{
    vk::VkDestroyDescriptorSetLayout(frame->rdx, frame->r10);
    return 1;
}

u64 OpCreateDescriptorPool(arch::TrapFrame* frame)
{
    vk::VkDescriptorPool out = 0;
    vk::VkDescriptorPoolSize size{};
    size.type = vk::VkDescriptorType::CombinedImageSampler;
    size.count = static_cast<u32>(frame->r10) * 4u; // 4 bindings per set is plenty for v0
    return (vk::VkCreateDescriptorPool(frame->rdx, static_cast<u32>(frame->r10), 1, &size, &out) ==
            vk::VkResult::Success)
               ? out
               : 0;
}

u64 OpDestroyDescriptorPool(arch::TrapFrame* frame)
{
    vk::VkDestroyDescriptorPool(frame->rdx, frame->r10);
    return 1;
}

u64 OpAllocateDescriptorSet(arch::TrapFrame* frame)
{
    vk::VkDescriptorSet out = 0;
    vk::VkDescriptorSetLayout layout = frame->r8;
    return (vk::VkAllocateDescriptorSets(frame->rdx, frame->r10, 1, &layout, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpCmdBindDescriptorSet(arch::TrapFrame* frame)
{
    vk::VkDescriptorSet set = frame->r9;
    return (vk::VkCmdBindDescriptorSets(frame->rdx, vk::VkPipelineBindPoint::Graphics, frame->r10,
                                        static_cast<u32>(frame->r8), 1, &set) == vk::VkResult::Success)
               ? 1
               : 0;
}

u64 OpQueueSubmit(arch::TrapFrame* frame)
{
    vk::VkCommandBuffer cb = frame->r10;
    // No fence for the v0 syscall path (the kernel ICD's submits
    // are synchronous; the userland sees an immediately-signalled
    // result regardless).
    return (vk::VkQueueSubmit(frame->rdx, 1, &cb, 0) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpClearFramebufferRgba(arch::TrapFrame* frame)
{
    // rdx = packed 0xAARRGGBB. Gate whole-screen scanout mutations on
    // debug / service-control privilege so unprivileged launches cannot
    // take over the compositor framebuffer.
    const u32 argb = static_cast<u32>(frame->rdx & 0xFFFFFFFFull);
    core::Process* caller = core::CurrentProcess();
    if (!HasScanoutPrivilege(caller))
    {
        core::RecordSandboxDenial(core::kCapDebug);
        return 0;
    }
    const auto di = ::duetos::drivers::video::Query();
    if (!di.available || di.width == 0 || di.height == 0)
        return 0;
    ::duetos::drivers::video::FramebufferFillRect(0, 0, di.width, di.height, argb);
    ::duetos::drivers::video::FramebufferAddDamage(0, 0, di.width, di.height);
    return 1;
}

u64 OpGetStatsCounter(arch::TrapFrame* frame)
{
    const u64 cid = frame->rdx;
    const auto s = vk::GraphicsStatsRead();
    using ::duetos::core::kVkStatsClearPixelsPainted;
    using ::duetos::core::kVkStatsCommandBufferLive;
    using ::duetos::core::kVkStatsDeviceLive;
    using ::duetos::core::kVkStatsImageClearPixels;
    using ::duetos::core::kVkStatsInstanceLive;
    using ::duetos::core::kVkStatsQueueSubmits;
    using ::duetos::core::kVkStatsShaderRasterDrawsPainted;
    using ::duetos::core::kVkStatsShaderRasterDrawsSkipped;
    using ::duetos::core::kVkStatsSpirvEntryPointExecutions;
    using ::duetos::core::kVkStatsSpirvProgramsBuilt;
    using ::duetos::core::kVkStatsTrianglesDrawn;
    switch (static_cast<::duetos::core::VkStatsCounter>(cid))
    {
    case kVkStatsInstanceLive:
        return s.vk_instances_live;
    case kVkStatsDeviceLive:
        return s.vk_devices_live;
    case kVkStatsCommandBufferLive:
        return s.vk_command_buffers_live;
    case kVkStatsSpirvProgramsBuilt:
        return s.vk_spirv_programs_built;
    case kVkStatsSpirvEntryPointExecutions:
        return s.vk_spirv_entry_point_executions;
    case kVkStatsShaderRasterDrawsPainted:
        return s.vk_shader_raster_draws_painted;
    case kVkStatsShaderRasterDrawsSkipped:
        return s.vk_shader_raster_draws_skipped;
    case kVkStatsClearPixelsPainted:
        return s.vk_clear_pixels_painted;
    case kVkStatsTrianglesDrawn:
        return s.vk_triangles_drawn;
    case kVkStatsQueueSubmits:
        return s.vk_queue_submits;
    case kVkStatsImageClearPixels:
        // Not part of the GraphicsStats blob (the struct is shared
        // with the D3D counter overlay); read the ICD-internal
        // aggregate through its accessor instead.
        return vk::internal::ImageClearPixelsCount();
    }
    return kVkBadOp;
}

} // namespace

void DoVkCall(arch::TrapFrame* frame)
{
    if (frame == nullptr)
        return;
    using ::duetos::core::kVkOpAllocateCommandBuffer;
    using ::duetos::core::kVkOpAllocateDescriptorSet;
    using ::duetos::core::kVkOpAllocateMemory;
    using ::duetos::core::kVkOpBeginCommandBuffer;
    using ::duetos::core::kVkOpBindBufferMemory;
    using ::duetos::core::kVkOpBindImageMemory;
    using ::duetos::core::kVkOpClearFramebufferRgba;
    using ::duetos::core::kVkOpCmdBindDescriptorSet;
    using ::duetos::core::kVkOpCmdBindIndexBuffer;
    using ::duetos::core::kVkOpCmdBindPipeline;
    using ::duetos::core::kVkOpCmdBindVertexBuffer;
    using ::duetos::core::kVkOpCmdClearColorImage;
    using ::duetos::core::kVkOpCmdDispatch;
    using ::duetos::core::kVkOpCmdDraw;
    using ::duetos::core::kVkOpCreateBuffer;
    using ::duetos::core::kVkOpCreateCommandPool;
    using ::duetos::core::kVkOpCreateComputePipeline;
    using ::duetos::core::kVkOpCreateDescriptorPool;
    using ::duetos::core::kVkOpCreateDescriptorSetLayout;
    using ::duetos::core::kVkOpCreateDevice;
    using ::duetos::core::kVkOpCreateGraphicsPipeline;
    using ::duetos::core::kVkOpCreateImage;
    using ::duetos::core::kVkOpCreateInstance;
    using ::duetos::core::kVkOpCreatePipelineLayout;
    using ::duetos::core::kVkOpCreateRenderPass;
    using ::duetos::core::kVkOpCreateShaderModule;
    using ::duetos::core::kVkOpCreateSurfaceDuet;
    using ::duetos::core::kVkOpDestroyBuffer;
    using ::duetos::core::kVkOpDestroyCommandPool;
    using ::duetos::core::kVkOpDestroyDescriptorPool;
    using ::duetos::core::kVkOpDestroyDescriptorSetLayout;
    using ::duetos::core::kVkOpDestroyDevice;
    using ::duetos::core::kVkOpDestroyImage;
    using ::duetos::core::kVkOpDestroyInstance;
    using ::duetos::core::kVkOpDestroyPipeline;
    using ::duetos::core::kVkOpDestroyPipelineLayout;
    using ::duetos::core::kVkOpDestroyRenderPass;
    using ::duetos::core::kVkOpDestroyShaderModule;
    using ::duetos::core::kVkOpDestroySurface;
    using ::duetos::core::kVkOpDeviceWaitIdle;
    using ::duetos::core::kVkOpEndCommandBuffer;
    using ::duetos::core::kVkOpEnumeratePhysicalDevices;
    using ::duetos::core::kVkOpFreeCommandBuffer;
    using ::duetos::core::kVkOpFreeMemory;
    using ::duetos::core::kVkOpGetDeviceQueue;
    using ::duetos::core::kVkOpGetInstanceVersion;
    using ::duetos::core::kVkOpGetStatsCounter;
    using ::duetos::core::kVkOpMapMemory;
    using ::duetos::core::kVkOpPresent;
    using ::duetos::core::kVkOpQueueSubmit;
    using ::duetos::core::kVkOpQueueWaitIdle;
    using ::duetos::core::kVkOpUnmapMemory;
    using ::duetos::core::kVkOpUpdateDescriptorSet;
    core::Process* caller = core::CurrentProcess();
    if (caller == nullptr ||
        (!core::ProcessHasCap(caller, core::kCapSerialConsole) && !core::ProcessHasCap(caller, core::kCapDebug)))
    {
        if (caller != nullptr)
            core::RecordSandboxDenial(core::kCapSerialConsole);
        frame->rax = kVkBadOp;
        return;
    }
    const u64 op = frame->rdi;
    switch (static_cast<::duetos::core::VkOp>(op))
    {
    case kVkOpCreateInstance:
        frame->rax = OpCreateInstance(frame);
        return;
    case kVkOpDestroyInstance:
        frame->rax = OpDestroyInstance(frame);
        return;
    case kVkOpEnumeratePhysicalDevices:
        frame->rax = OpEnumeratePhysicalDevices(frame);
        return;
    case kVkOpCreateDevice:
        frame->rax = OpCreateDevice(frame);
        return;
    case kVkOpDestroyDevice:
        frame->rax = OpDestroyDevice(frame);
        return;
    case kVkOpGetDeviceQueue:
        frame->rax = OpGetDeviceQueue(frame);
        return;
    case kVkOpDeviceWaitIdle:
        frame->rax = OpDeviceWaitIdle(frame);
        return;
    case kVkOpQueueWaitIdle:
        frame->rax = OpQueueWaitIdle(frame);
        return;
    case kVkOpGetInstanceVersion:
        frame->rax = OpGetInstanceVersion(frame);
        return;
    case kVkOpGetStatsCounter:
        frame->rax = OpGetStatsCounter(frame);
        return;
    case kVkOpClearFramebufferRgba:
        frame->rax = OpClearFramebufferRgba(frame);
        return;
    case kVkOpCreateSurfaceDuet:
        frame->rax = OpCreateSurfaceDuet(frame);
        return;
    case kVkOpDestroySurface:
        frame->rax = OpDestroySurface(frame);
        return;
    case kVkOpPresent:
        frame->rax = OpPresent(frame);
        return;
    case kVkOpCreateShaderModule:
        frame->rax = OpCreateShaderModule(frame);
        return;
    case kVkOpAllocateMemory:
        frame->rax = OpAllocateMemory(frame);
        return;
    case kVkOpFreeMemory:
        frame->rax = OpFreeMemory(frame);
        return;
    case kVkOpCreateBuffer:
        frame->rax = OpCreateBuffer(frame);
        return;
    case kVkOpDestroyShaderModule:
        frame->rax = OpDestroyShaderModule(frame);
        return;
    case kVkOpDestroyBuffer:
        frame->rax = OpDestroyBuffer(frame);
        return;
    case kVkOpBindBufferMemory:
        frame->rax = OpBindBufferMemory(frame);
        return;
    case kVkOpMapMemory:
        frame->rax = OpMapMemory(frame);
        return;
    case kVkOpUnmapMemory:
        frame->rax = OpUnmapMemory(frame);
        return;
    case kVkOpCreateImage:
        frame->rax = OpCreateImage(frame);
        return;
    case kVkOpDestroyImage:
        frame->rax = OpDestroyImage(frame);
        return;
    case kVkOpBindImageMemory:
        frame->rax = OpBindImageMemory(frame);
        return;
    case kVkOpCreateCommandPool:
        frame->rax = OpCreateCommandPool(frame);
        return;
    case kVkOpDestroyCommandPool:
        frame->rax = OpDestroyCommandPool(frame);
        return;
    case kVkOpAllocateCommandBuffer:
        frame->rax = OpAllocateCommandBuffer(frame);
        return;
    case kVkOpFreeCommandBuffer:
        frame->rax = OpFreeCommandBuffer(frame);
        return;
    case kVkOpBeginCommandBuffer:
        frame->rax = OpBeginCommandBuffer(frame);
        return;
    case kVkOpEndCommandBuffer:
        frame->rax = OpEndCommandBuffer(frame);
        return;
    case kVkOpCmdClearColorImage:
        frame->rax = OpCmdClearColorImage(frame);
        return;
    case kVkOpQueueSubmit:
        frame->rax = OpQueueSubmit(frame);
        return;
    case kVkOpCreatePipelineLayout:
        frame->rax = OpCreatePipelineLayout(frame);
        return;
    case kVkOpDestroyPipelineLayout:
        frame->rax = OpDestroyPipelineLayout(frame);
        return;
    case kVkOpCreateRenderPass:
        frame->rax = OpCreateRenderPass(frame);
        return;
    case kVkOpDestroyRenderPass:
        frame->rax = OpDestroyRenderPass(frame);
        return;
    case kVkOpCreateGraphicsPipeline:
        frame->rax = OpCreateGraphicsPipeline(frame);
        return;
    case kVkOpCreateComputePipeline:
        frame->rax = OpCreateComputePipeline(frame);
        return;
    case kVkOpDestroyPipeline:
        frame->rax = OpDestroyPipeline(frame);
        return;
    case kVkOpCmdBindPipeline:
        frame->rax = OpCmdBindPipeline(frame);
        return;
    case kVkOpCmdDraw:
        frame->rax = OpCmdDraw(frame);
        return;
    case kVkOpCmdDispatch:
        frame->rax = OpCmdDispatch(frame);
        return;
    case kVkOpCmdBindVertexBuffer:
        frame->rax = OpCmdBindVertexBuffer(frame);
        return;
    case kVkOpCmdBindIndexBuffer:
        frame->rax = OpCmdBindIndexBuffer(frame);
        return;
    case kVkOpUpdateDescriptorSet:
        frame->rax = OpUpdateDescriptorSet(frame);
        return;
    case kVkOpCreateDescriptorSetLayout:
        frame->rax = OpCreateDescriptorSetLayout(frame);
        return;
    case kVkOpDestroyDescriptorSetLayout:
        frame->rax = OpDestroyDescriptorSetLayout(frame);
        return;
    case kVkOpCreateDescriptorPool:
        frame->rax = OpCreateDescriptorPool(frame);
        return;
    case kVkOpDestroyDescriptorPool:
        frame->rax = OpDestroyDescriptorPool(frame);
        return;
    case kVkOpAllocateDescriptorSet:
        frame->rax = OpAllocateDescriptorSet(frame);
        return;
    case kVkOpCmdBindDescriptorSet:
        frame->rax = OpCmdBindDescriptorSet(frame);
        return;
    }
    frame->rax = kVkBadOp;
}

} // namespace duetos::syscall
