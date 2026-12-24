#include "syscall/syscall_vk.h"

#include "drivers/video/display_info.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_internal.h"
#include "subsystems/graphics/vk_fence_wait.h"
#include "subsystems/win32/window_syscall.h"
#include "sync/spinlock.h"
#include "syscall/syscall.h"
#include "time/timekeeper.h"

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
    // hand them off to the compositor for display. Present takes the damage
    // of the frame, so it must not run beside a compose.
    ::duetos::drivers::video::CompositorLock();
    ::duetos::drivers::video::FramebufferPresent();
    ::duetos::drivers::video::CompositorUnlock();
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
    // vkCmd* reports nothing, so this is where the program learns that a command
    // was refused for lack of memory. kVkBadOp takes the value of the real
    // VkResult (-1), hence the separate code; mirrored in vulkan_1.c.
    constexpr u64 kEndOutOfHostMemory = 2;
    switch (vk::VkEndCommandBuffer(frame->rdx))
    {
    case vk::VkResult::Success:
        return 1;
    case vk::VkResult::ErrorOutOfHostMemory:
        return kEndOutOfHostMemory;
    default:
        return 0;
    }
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

u64 OpCmdDrawInstanced(arch::TrapFrame* frame)
{
    const u32 vertex_count = static_cast<u32>(frame->r10 >> 32);
    const u32 first_vertex = static_cast<u32>(frame->r10 & 0xFFFFFFFFull);
    const u32 instance_count = static_cast<u32>(frame->r8 >> 32);
    const u32 first_instance = static_cast<u32>(frame->r8 & 0xFFFFFFFFull);
    return (vk::VkCmdDraw(frame->rdx, vertex_count, instance_count, first_vertex, first_instance) ==
            vk::VkResult::Success)
               ? 1
               : 0;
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

u64 OpUpdateDescriptorSetSampled(arch::TrapFrame* frame)
{
    const u64 packed = frame->r10;
    const u32 binding = static_cast<u32>(packed & 0xFFFFFFFFull);
    const auto type = static_cast<vk::VkDescriptorType>(packed >> 32);
    return (vk::VkUpdateDescriptorSetSampled(frame->rdx, binding, type, frame->r8, frame->r9) == vk::VkResult::Success)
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

struct BeginRenderPassArgsDuet
{
    u64 rp;
    u64 fb;
    i32 x;
    i32 y;
    u32 w;
    u32 h;
    u32 argb;
    u32 pad;
};

struct CopyBufferArgsDuet
{
    u64 src;
    u64 dst;
    u64 src_offset;
    u64 dst_offset;
    u64 size;
};

// One VkBufferImageCopy, reduced to what an image with one level and one layer
// has. Every member is the program's number; the replay checks them.
struct CopyBufferToImageArgsDuet
{
    u64 src_buffer;
    u64 dst_image;
    u64 src_offset;
    u32 width;
    u32 height;
    u32 buffer_row_length; // texels per row in the buffer; 0 = width
    i32 x;
    i32 y;
    u32 pad;
};
static_assert(sizeof(CopyBufferToImageArgsDuet) == 48, "argument block of kVkOpCmdCopyBufferToImage");

vk::VkClearColorValue UnpackArgbClear(u32 argb)
{
    vk::VkClearColorValue cv{};
    cv.uint32[0] = (argb >> 16) & 0xFFu;
    cv.uint32[1] = (argb >> 8) & 0xFFu;
    cv.uint32[2] = argb & 0xFFu;
    cv.uint32[3] = (argb >> 24) & 0xFFu;
    return cv;
}

u64 OpGetPhysicalDeviceProperties(arch::TrapFrame* frame)
{
    if (frame->r10 == 0)
        return 0;
    vk::VkPhysicalDeviceProperties props{};
    if (vk::VkGetPhysicalDeviceProperties(frame->rdx, &props) != vk::VkResult::Success)
        return 0;
    return mm::CopyToUser(reinterpret_cast<void*>(frame->r10), &props, sizeof(props)) ? 1 : 0;
}

u64 OpGetPhysicalDeviceMemoryProperties(arch::TrapFrame* frame)
{
    if (frame->r10 == 0)
        return 0;
    vk::VkPhysicalDeviceMemoryProperties mp{};
    if (vk::VkGetPhysicalDeviceMemoryProperties(frame->rdx, &mp) != vk::VkResult::Success)
        return 0;
    return mm::CopyToUser(reinterpret_cast<void*>(frame->r10), &mp, sizeof(mp)) ? 1 : 0;
}

u64 OpGetPhysicalDeviceQueueFamilyProperties(arch::TrapFrame* frame)
{
    const u64 count_ptr = frame->r10;
    const u64 array_ptr = frame->r8;
    if (count_ptr == 0)
        return 0;
    u32 count = (array_ptr != 0) ? UserLoad<u32>(count_ptr, 0u) : 0u;
    vk::VkQueueFamilyProperties qprops[4]{};
    if (count > 4)
        count = 4;
    const vk::VkResult r =
        vk::VkGetPhysicalDeviceQueueFamilyProperties(frame->rdx, &count, (array_ptr != 0) ? qprops : nullptr);
    if (!UserStore<u32>(count_ptr, count))
        return 0;
    if (array_ptr != 0 && count > 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(array_ptr), qprops, count * sizeof(vk::VkQueueFamilyProperties)))
            return 0;
    }
    return (r == vk::VkResult::Success) ? 1 : (r == vk::VkResult::Incomplete ? 6 : 0);
}

u64 OpCreateImageView(arch::TrapFrame* frame)
{
    vk::VkImageView out = 0;
    return (vk::VkCreateImageView(frame->rdx, frame->r10, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyImageView(arch::TrapFrame* frame)
{
    vk::VkDestroyImageView(frame->rdx, frame->r10);
    return 1;
}

u64 OpCreateFramebuffer(arch::TrapFrame* frame)
{
    const vk::VkExtent2D ext{static_cast<u32>(frame->r9 >> 32), static_cast<u32>(frame->r9 & 0xFFFFFFFFull)};
    vk::VkFramebuffer out = 0;
    return (vk::VkCreateFramebuffer(frame->rdx, frame->r10, frame->r8, ext, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyFramebuffer(arch::TrapFrame* frame)
{
    vk::VkDestroyFramebuffer(frame->rdx, frame->r10);
    return 1;
}

u64 OpCreateFence(arch::TrapFrame* frame)
{
    vk::VkFence out = 0;
    return (vk::VkCreateFence(frame->rdx, frame->r10 != 0, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroyFence(arch::TrapFrame* frame)
{
    vk::VkDestroyFence(frame->rdx, frame->r10);
    return 1;
}

u64 OpWaitForFences(arch::TrapFrame* frame)
{
    // ABI: see subsystems/graphics/vk_fence_wait.h.
    // GAP: at most kVkWaitMaxFences fences per call -- raise when a client needs more.
    const vk::VkWaitArgs a = vk::VkDecodeWaitArgs(frame->r10, vk::kVkWaitMaxFences);
    if (!a.valid || frame->r8 == 0)
        return vk::kVkWaitRetError;
    vk::VkFence fences[vk::kVkWaitMaxFences]{};
    if (!mm::CopyFromUser(fences, reinterpret_cast<const void*>(frame->r8), a.count * sizeof(vk::VkFence)))
        return vk::kVkWaitRetError;
    // Never block longer than one slice inside a syscall: an infinite wait
    // returns to ring 3 every slice, so kill and signal delivery stay live.
    const u64 timeout_ns = frame->r9;
    const u64 budget_ns = vk::VkFenceWaitSliceBudget(timeout_ns);
    const u64 t0 = ::duetos::time::MonotonicNs();
    u64 loop_elapsed = 0;
    const vk::VkResult r =
        vk::VkWaitForFencesMeasured(frame->rdx, a.count, fences, budget_ns, a.wait_all, &loop_elapsed);
    const u64 t1 = ::duetos::time::MonotonicNs();
    const u64 outer_elapsed = (t0 != 0 && t1 >= t0) ? (t1 - t0) : 0u;
    const u64 elapsed = (outer_elapsed > loop_elapsed) ? outer_elapsed : loop_elapsed;
    const vk::FenceWaitOutcome o = (r == vk::VkResult::Success)   ? vk::FenceWaitOutcome::Satisfied
                                   : (r == vk::VkResult::Timeout) ? vk::FenceWaitOutcome::TimedOut
                                                                  : vk::FenceWaitOutcome::Invalid;
    return vk::VkWaitSyscallCode(o, timeout_ns, budget_ns, elapsed);
}

u64 OpResetFences(arch::TrapFrame* frame)
{
    const vk::VkFence f = frame->r10;
    return (vk::VkResetFences(frame->rdx, 1, &f) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpGetFenceStatus(arch::TrapFrame* frame)
{
    const vk::VkResult r = vk::VkGetFenceStatus(frame->rdx, frame->r10);
    return static_cast<u64>(static_cast<i64>(static_cast<i32>(r)));
}

u64 OpCreateSemaphore(arch::TrapFrame* frame)
{
    vk::VkSemaphore out = 0;
    return (vk::VkCreateSemaphore(frame->rdx, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroySemaphore(arch::TrapFrame* frame)
{
    vk::VkDestroySemaphore(frame->rdx, frame->r10);
    return 1;
}

u64 OpCreateSampler(arch::TrapFrame* frame)
{
    const u32 packed = static_cast<u32>(frame->r10);
    vk::VkSamplerCreateInfo info{};
    info.magFilter = static_cast<vk::VkFilter>((packed >> 16) & 0x1u);
    info.minFilter = info.magFilter;
    info.addressModeU = static_cast<vk::VkSamplerAddressMode>(packed & 0x3u);
    info.addressModeV = static_cast<vk::VkSamplerAddressMode>((packed >> 8) & 0x3u);
    info.addressModeW = info.addressModeU;
    vk::VkSampler out = 0;
    return (vk::VkCreateSampler(frame->rdx, &info, &out) == vk::VkResult::Success) ? out : 0;
}

u64 OpDestroySampler(arch::TrapFrame* frame)
{
    vk::VkDestroySampler(frame->rdx, frame->r10);
    return 1;
}

u64 OpCmdBeginRenderPass(arch::TrapFrame* frame)
{
    BeginRenderPassArgsDuet args{};
    if (frame->r10 == 0 || !mm::CopyFromUser(&args, reinterpret_cast<const void*>(frame->r10), sizeof(args)))
        return 0;
    const vk::VkRect2D area{{args.x, args.y}, {args.w, args.h}};
    const vk::VkClearColorValue cv = UnpackArgbClear(args.argb);
    return (vk::VkCmdBeginRenderPass(frame->rdx, args.rp, args.fb, area, cv) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpCmdEndRenderPass(arch::TrapFrame* frame)
{
    return (vk::VkCmdEndRenderPass(frame->rdx) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpCmdNextSubpass(arch::TrapFrame* frame)
{
    return (vk::VkCmdNextSubpass(frame->rdx, static_cast<u32>(frame->r10)) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpCmdDrawIndexed(arch::TrapFrame* frame)
{
    const u32 index_count = static_cast<u32>(frame->r10 >> 32);
    const u32 first_index = static_cast<u32>(frame->r10 & 0xFFFFFFFFull);
    const i32 vertex_offset = static_cast<i32>(static_cast<u32>(frame->r8 >> 32));
    const u32 instance_count = static_cast<u32>(frame->r8 & 0xFFFFFFFFull);
    const u32 first_instance = static_cast<u32>(frame->r9 & 0xFFFFFFFFull);
    return (vk::VkCmdDrawIndexed(frame->rdx, index_count, instance_count, first_index, vertex_offset, first_instance) ==
            vk::VkResult::Success)
               ? 1
               : 0;
}

u64 OpCmdCopyBuffer(arch::TrapFrame* frame)
{
    CopyBufferArgsDuet args{};
    if (frame->r10 == 0 || !mm::CopyFromUser(&args, reinterpret_cast<const void*>(frame->r10), sizeof(args)))
        return 0;
    return (vk::VkCmdCopyBuffer(frame->rdx, args.src, args.dst, args.src_offset, args.dst_offset, args.size) ==
            vk::VkResult::Success)
               ? 1
               : 0;
}

u64 OpCmdCopyBufferToImage(arch::TrapFrame* frame)
{
    CopyBufferToImageArgsDuet args{};
    if (frame->r10 == 0 || !mm::CopyFromUser(&args, reinterpret_cast<const void*>(frame->r10), sizeof(args)))
        return 0;
    const vk::VkBufferImageRegionDuet region{args.src_offset, args.buffer_row_length, args.x, args.y, args.width,
                                             args.height};
    return (vk::VkCmdCopyBufferToImageRegion(frame->rdx, args.src_buffer, args.dst_image, region) ==
            vk::VkResult::Success)
               ? 1
               : 0;
}

u64 OpCmdPipelineBarrier(arch::TrapFrame* frame)
{
    return (vk::VkCmdPipelineBarrier(frame->rdx, static_cast<u32>(frame->r10), static_cast<u32>(frame->r8),
                                     static_cast<u32>(frame->r9)) == vk::VkResult::Success)
               ? 1
               : 0;
}

u64 OpCmdSetViewportScissor(arch::TrapFrame* frame)
{
    if (frame->r10 != 0)
    {
        const i32 x = static_cast<i32>(static_cast<u32>(frame->r8 >> 32));
        const i32 y = static_cast<i32>(static_cast<u32>(frame->r8 & 0xFFFFFFFFull));
        const u32 w = static_cast<u32>(frame->r9 >> 32);
        const u32 h = static_cast<u32>(frame->r9 & 0xFFFFFFFFull);
        const vk::VkRect2D sc{{x, y}, {w, h}};
        return (vk::VkCmdSetScissor(frame->rdx, 0, 1, &sc) == vk::VkResult::Success) ? 1 : 0;
    }
    // Six floats as their bits: any pattern is legal here, and the replay decides
    // whether the viewport can be drawn into.
    vk::VkViewportBitsDuet viewport{};
    if (frame->r8 == 0 || !mm::CopyFromUser(&viewport, reinterpret_cast<const void*>(frame->r8), sizeof(viewport)))
        return 0;
    return (vk::VkCmdSetViewportBits(frame->rdx, viewport) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpResetCommandBuffer(arch::TrapFrame* frame)
{
    return (vk::VkResetCommandBuffer(frame->rdx) == vk::VkResult::Success) ? 1 : 0;
}

u64 OpResetCommandPool(arch::TrapFrame* frame)
{
    return (vk::VkResetCommandPool(frame->rdx, frame->r10, static_cast<u32>(frame->r8)) == vk::VkResult::Success) ? 1
                                                                                                                  : 0;
}

u64 OpQueueSubmitWithFence(arch::TrapFrame* frame)
{
    const u32 cb_count = static_cast<u32>(frame->r10);
    if (cb_count > 16 || (cb_count > 0 && frame->r8 == 0))
        return 0;
    vk::VkCommandBuffer cbs[16]{};
    if (cb_count > 0 &&
        !mm::CopyFromUser(cbs, reinterpret_cast<const void*>(frame->r8), cb_count * sizeof(vk::VkCommandBuffer)))
        return 0;
    const vk::VkResult r = vk::VkQueueSubmit(frame->rdx, cb_count, cb_count ? cbs : nullptr, frame->r9);
    // 2: the commands were cut short (work budget of the submit, or the task is
    // being killed). The fence is signalled all the same.
    return (r == vk::VkResult::Success) ? 1 : (r == vk::VkResult::ErrorDeviceLost) ? 2 : 0;
}

u64 OpCmdPushConstants(arch::TrapFrame* frame)
{
    const u32 offset = static_cast<u32>(frame->r8 >> 32);
    const u32 size = static_cast<u32>(frame->r8 & 0xFFFFFFFFull);
    if (size > vk::kMaxPushConstantBytes)
        return 0;
    u8 buf[vk::kMaxPushConstantBytes]{};
    if (size > 0 && (frame->r9 == 0 || !mm::CopyFromUser(buf, reinterpret_cast<const void*>(frame->r9), size)))
        return 0;
    return (vk::VkCmdPushConstants(frame->rdx, frame->r10, 0x1Fu, offset, size, size ? buf : nullptr) ==
            vk::VkResult::Success)
               ? 1
               : 0;
}

u64 OpSetPipelineState(arch::TrapFrame* frame)
{
    // Fixed state of a graphics pipeline: topology, culling, depth, stencil,
    // blending, viewport, scissor and vertex input. The block names its own size
    // first and only grows at the end; only the current size exists. (Until
    // 2026-12 this op took one vertex binding: that block fails the size check.)
    const u32 size = UserLoad<u32>(frame->r10, 0u);
    if (size != sizeof(vk::VkPipelineStateDuet))
        return 0;
    vk::VkPipelineStateDuet state{};
    if (!mm::CopyFromUser(&state, reinterpret_cast<const void*>(frame->r10), sizeof(state)))
        return 0;
    // The program may have changed the block between the two reads:
    // VkSetPipelineStateDuet checks the size member of this copy again.
    return (vk::VkSetPipelineStateDuet(frame->rdx, state) == vk::VkResult::Success) ? 1 : 0;
}

struct PresentRecycleSlot
{
    u32* ptr;
    u64 bytes;
};

constexpr u32 kPresentRecycleSlots = 4;
constexpr u64 kPresentRecycleMaxTotalBytes = 16ULL * 1024ULL * 1024ULL;
constinit sync::SpinLock g_present_recycle_lock{};
PresentRecycleSlot g_present_recycle[kPresentRecycleSlots]{};
u64 g_present_recycle_total_bytes = 0;

u32* AcquirePresentStagingBuffer(u64 bytes)
{
    if (bytes == 0 || bytes > drivers::video::kWinMaxPresentBytes)
        return nullptr;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_present_recycle_lock);
        for (u32 i = 0; i < kPresentRecycleSlots; ++i)
        {
            if (g_present_recycle[i].ptr != nullptr && g_present_recycle[i].bytes == bytes)
            {
                u32* reused = g_present_recycle[i].ptr;
                g_present_recycle_total_bytes -= g_present_recycle[i].bytes;
                g_present_recycle[i] = PresentRecycleSlot{};
                sync::SpinLockRelease(g_present_recycle_lock, flags);
                return reused;
            }
        }
        sync::SpinLockRelease(g_present_recycle_lock, flags);
    }
    return static_cast<u32*>(mm::KMalloc(bytes));
}

void RecycleOrFreePresentBuffer(u32* ptr, u64 bytes)
{
    if (ptr == nullptr)
        return;
    if (bytes == 0 || bytes > kPresentRecycleMaxTotalBytes || bytes > drivers::video::kWinMaxPresentBytes)
    {
        mm::KFree(ptr);
        return;
    }
    u32* evicted[kPresentRecycleSlots]{};
    u32 evicted_count = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_present_recycle_lock);
        // Compact live slots toward index 0 so FIFO eviction always pops slot 0.
        u32 live = 0;
        for (u32 i = 0; i < kPresentRecycleSlots; ++i)
        {
            if (g_present_recycle[i].ptr != nullptr)
            {
                if (live != i)
                {
                    g_present_recycle[live] = g_present_recycle[i];
                    g_present_recycle[i] = PresentRecycleSlot{};
                }
                ++live;
            }
        }
        while (live > 0 &&
               (live >= kPresentRecycleSlots || g_present_recycle_total_bytes + bytes > kPresentRecycleMaxTotalBytes))
        {
            evicted[evicted_count++] = g_present_recycle[0].ptr;
            g_present_recycle_total_bytes -= g_present_recycle[0].bytes;
            for (u32 i = 0; i + 1 < live; ++i)
                g_present_recycle[i] = g_present_recycle[i + 1];
            g_present_recycle[live - 1] = PresentRecycleSlot{};
            --live;
        }
        g_present_recycle[live] = PresentRecycleSlot{ptr, bytes};
        g_present_recycle_total_bytes += bytes;
        sync::SpinLockRelease(g_present_recycle_lock, flags);
    }
    for (u32 i = 0; i < evicted_count; ++i)
        mm::KFree(evicted[i]);
}

u64 OpPresentClient(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return 0;
    const u64 hwnd = frame->rdx;
    const u32 w = static_cast<u32>(frame->r10);
    const u32 h = static_cast<u32>(frame->r8);
    const u64 user_pixels = frame->r9;
    if (hwnd == 0 || user_pixels == 0)
        return 0;
    u64 bytes64 = 0ULL;
    if (!drivers::video::CheckedPixelSurfaceBytes(w, h, drivers::video::kWinMaxPresentBytes, &bytes64))
        return 0;
    u32* staging = AcquirePresentStagingBuffer(bytes64);
    if (staging == nullptr)
        return 0;
    if (!mm::CopyFromUser(staging, reinterpret_cast<const void*>(user_pixels), bytes64))
    {
        RecycleOrFreePresentBuffer(staging, bytes64);
        return 0;
    }
    drivers::video::CompositorLock();
    const u32 h_comp = subsystems::win32::HwndToCompositorHandleForCaller(hwnd, proc->pid);
    bool ok = false;
    u32* to_free = staging;
    u64 to_free_bytes = bytes64;
    if (h_comp != drivers::video::kWindowInvalid)
    {
        u32 old_w = 0;
        u32 old_h = 0;
        to_free = drivers::video::WindowSwapPresentBuffer(h_comp, staging, w, h, &old_w, &old_h);
        if (to_free != staging)
        {
            u64 old_bytes = 0ULL;
            to_free_bytes = (to_free != nullptr && drivers::video::CheckedPixelSurfaceBytes(
                                                       old_w, old_h, drivers::video::kWinMaxPresentBytes, &old_bytes))
                                ? old_bytes
                                : 0ULL;
            const drivers::video::Theme& theme = drivers::video::ThemeCurrent();
            drivers::video::DesktopCompose(theme.desktop_bg, nullptr);
            ok = true;
        }
    }
    drivers::video::CompositorUnlock();
    if (to_free != nullptr)
    {
        if (to_free_bytes == bytes64)
            RecycleOrFreePresentBuffer(to_free, to_free_bytes);
        else
            mm::KFree(to_free);
    }
    // DesktopCompose has presented the frame. A second present here, without
    // the lock, would take the damage of a compose on another CPU.
    return ok ? 1 : 0;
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
    // Straight to the live surface: under the compositor's lock, and the next
    // desktop frame has to repaint every pixel. Not over the login gate, a
    // security prompt, the secure screen or the text console.
    ::duetos::drivers::video::CompositorLock();
    if (!::duetos::drivers::video::DesktopOwnsScreen())
    {
        ::duetos::drivers::video::CompositorUnlock();
        return 0;
    }
    ::duetos::drivers::video::FramebufferFillRect(0, 0, di.width, di.height, argb);
    ::duetos::drivers::video::FramebufferAddDamage(0, 0, di.width, di.height);
    ::duetos::drivers::video::FramebufferDropSnapshot();
    ::duetos::drivers::video::CompositorUnlock();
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
    using ::duetos::core::kVkOpCmdBeginRenderPass;
    using ::duetos::core::kVkOpCmdBindDescriptorSet;
    using ::duetos::core::kVkOpCmdBindIndexBuffer;
    using ::duetos::core::kVkOpCmdBindPipeline;
    using ::duetos::core::kVkOpCmdBindVertexBuffer;
    using ::duetos::core::kVkOpCmdClearColorImage;
    using ::duetos::core::kVkOpCmdCopyBuffer;
    using ::duetos::core::kVkOpCmdCopyBufferToImage;
    using ::duetos::core::kVkOpCmdDispatch;
    using ::duetos::core::kVkOpCmdDraw;
    using ::duetos::core::kVkOpCmdDrawIndexed;
    using ::duetos::core::kVkOpCmdDrawInstanced;
    using ::duetos::core::kVkOpCmdEndRenderPass;
    using ::duetos::core::kVkOpCmdNextSubpass;
    using ::duetos::core::kVkOpCmdPipelineBarrier;
    using ::duetos::core::kVkOpCmdPushConstants;
    using ::duetos::core::kVkOpCmdSetViewportScissor;
    using ::duetos::core::kVkOpCreateBuffer;
    using ::duetos::core::kVkOpCreateCommandPool;
    using ::duetos::core::kVkOpCreateComputePipeline;
    using ::duetos::core::kVkOpCreateDescriptorPool;
    using ::duetos::core::kVkOpCreateDescriptorSetLayout;
    using ::duetos::core::kVkOpCreateDevice;
    using ::duetos::core::kVkOpCreateFence;
    using ::duetos::core::kVkOpCreateFramebuffer;
    using ::duetos::core::kVkOpCreateGraphicsPipeline;
    using ::duetos::core::kVkOpCreateImage;
    using ::duetos::core::kVkOpCreateImageView;
    using ::duetos::core::kVkOpCreateInstance;
    using ::duetos::core::kVkOpCreatePipelineLayout;
    using ::duetos::core::kVkOpCreateRenderPass;
    using ::duetos::core::kVkOpCreateSampler;
    using ::duetos::core::kVkOpCreateSemaphore;
    using ::duetos::core::kVkOpCreateShaderModule;
    using ::duetos::core::kVkOpCreateSurfaceDuet;
    using ::duetos::core::kVkOpDestroyBuffer;
    using ::duetos::core::kVkOpDestroyCommandPool;
    using ::duetos::core::kVkOpDestroyDescriptorPool;
    using ::duetos::core::kVkOpDestroyDescriptorSetLayout;
    using ::duetos::core::kVkOpDestroyDevice;
    using ::duetos::core::kVkOpDestroyFence;
    using ::duetos::core::kVkOpDestroyFramebuffer;
    using ::duetos::core::kVkOpDestroyImage;
    using ::duetos::core::kVkOpDestroyImageView;
    using ::duetos::core::kVkOpDestroyInstance;
    using ::duetos::core::kVkOpDestroyPipeline;
    using ::duetos::core::kVkOpDestroyPipelineLayout;
    using ::duetos::core::kVkOpDestroyRenderPass;
    using ::duetos::core::kVkOpDestroySampler;
    using ::duetos::core::kVkOpDestroySemaphore;
    using ::duetos::core::kVkOpDestroyShaderModule;
    using ::duetos::core::kVkOpDestroySurface;
    using ::duetos::core::kVkOpDeviceWaitIdle;
    using ::duetos::core::kVkOpEndCommandBuffer;
    using ::duetos::core::kVkOpEnumeratePhysicalDevices;
    using ::duetos::core::kVkOpFreeCommandBuffer;
    using ::duetos::core::kVkOpFreeMemory;
    using ::duetos::core::kVkOpGetDeviceQueue;
    using ::duetos::core::kVkOpGetFenceStatus;
    using ::duetos::core::kVkOpGetInstanceVersion;
    using ::duetos::core::kVkOpGetPhysicalDeviceMemoryProperties;
    using ::duetos::core::kVkOpGetPhysicalDeviceProperties;
    using ::duetos::core::kVkOpGetPhysicalDeviceQueueFamilyProperties;
    using ::duetos::core::kVkOpGetStatsCounter;
    using ::duetos::core::kVkOpMapMemory;
    using ::duetos::core::kVkOpPresent;
    using ::duetos::core::kVkOpPresentClient;
    using ::duetos::core::kVkOpQueueSubmit;
    using ::duetos::core::kVkOpQueueSubmitWithFence;
    using ::duetos::core::kVkOpQueueWaitIdle;
    using ::duetos::core::kVkOpResetCommandBuffer;
    using ::duetos::core::kVkOpResetCommandPool;
    using ::duetos::core::kVkOpResetFences;
    using ::duetos::core::kVkOpSetPipelineState;
    using ::duetos::core::kVkOpUnmapMemory;
    using ::duetos::core::kVkOpUpdateDescriptorSet;
    using ::duetos::core::kVkOpUpdateDescriptorSetSampled;
    using ::duetos::core::kVkOpWaitForFences;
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
    case kVkOpGetPhysicalDeviceProperties:
        frame->rax = OpGetPhysicalDeviceProperties(frame);
        return;
    case kVkOpGetPhysicalDeviceMemoryProperties:
        frame->rax = OpGetPhysicalDeviceMemoryProperties(frame);
        return;
    case kVkOpGetPhysicalDeviceQueueFamilyProperties:
        frame->rax = OpGetPhysicalDeviceQueueFamilyProperties(frame);
        return;
    case kVkOpCreateImageView:
        frame->rax = OpCreateImageView(frame);
        return;
    case kVkOpDestroyImageView:
        frame->rax = OpDestroyImageView(frame);
        return;
    case kVkOpCreateFramebuffer:
        frame->rax = OpCreateFramebuffer(frame);
        return;
    case kVkOpDestroyFramebuffer:
        frame->rax = OpDestroyFramebuffer(frame);
        return;
    case kVkOpCreateFence:
        frame->rax = OpCreateFence(frame);
        return;
    case kVkOpDestroyFence:
        frame->rax = OpDestroyFence(frame);
        return;
    case kVkOpWaitForFences:
        frame->rax = OpWaitForFences(frame);
        return;
    case kVkOpResetFences:
        frame->rax = OpResetFences(frame);
        return;
    case kVkOpGetFenceStatus:
        frame->rax = OpGetFenceStatus(frame);
        return;
    case kVkOpCreateSemaphore:
        frame->rax = OpCreateSemaphore(frame);
        return;
    case kVkOpDestroySemaphore:
        frame->rax = OpDestroySemaphore(frame);
        return;
    case kVkOpCreateSampler:
        frame->rax = OpCreateSampler(frame);
        return;
    case kVkOpDestroySampler:
        frame->rax = OpDestroySampler(frame);
        return;
    case kVkOpCmdBeginRenderPass:
        frame->rax = OpCmdBeginRenderPass(frame);
        return;
    case kVkOpCmdEndRenderPass:
        frame->rax = OpCmdEndRenderPass(frame);
        return;
    case kVkOpCmdNextSubpass:
        frame->rax = OpCmdNextSubpass(frame);
        return;
    case kVkOpCmdDrawIndexed:
        frame->rax = OpCmdDrawIndexed(frame);
        return;
    case kVkOpCmdCopyBuffer:
        frame->rax = OpCmdCopyBuffer(frame);
        return;
    case kVkOpCmdCopyBufferToImage:
        frame->rax = OpCmdCopyBufferToImage(frame);
        return;
    case kVkOpCmdPipelineBarrier:
        frame->rax = OpCmdPipelineBarrier(frame);
        return;
    case kVkOpCmdSetViewportScissor:
        frame->rax = OpCmdSetViewportScissor(frame);
        return;
    case kVkOpResetCommandBuffer:
        frame->rax = OpResetCommandBuffer(frame);
        return;
    case kVkOpResetCommandPool:
        frame->rax = OpResetCommandPool(frame);
        return;
    case kVkOpQueueSubmitWithFence:
        frame->rax = OpQueueSubmitWithFence(frame);
        return;
    case kVkOpCmdPushConstants:
        frame->rax = OpCmdPushConstants(frame);
        return;
    case kVkOpSetPipelineState:
        frame->rax = OpSetPipelineState(frame);
        return;
    case kVkOpPresentClient:
        frame->rax = OpPresentClient(frame);
        return;
    case kVkOpUpdateDescriptorSetSampled:
        frame->rax = OpUpdateDescriptorSetSampled(frame);
        return;
    case kVkOpCmdDrawInstanced:
        frame->rax = OpCmdDrawInstanced(frame);
        return;
    }
    frame->rax = kVkBadOp;
}

} // namespace duetos::syscall
