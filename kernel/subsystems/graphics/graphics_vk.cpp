#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_internal.h"

#include "arch/x86_64/serial.h"
#include "drivers/gpu/gpu.h"
#include "drivers/video/display_info.h"
#include "drivers/video/framebuffer.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/graphics/vk_fence_wait.h"
#include "time/timekeeper.h"
#include "util/soft_float.h"
#include "util/string.h"

#if defined(DUETOS_HOST_TEST)
#include <mutex>
#endif

#if defined(_MSC_VER)
#include <intrin.h>
#endif

/*
 * DuetOS — Vulkan ICD implementation, v0.
 *
 * Owns every Vulkan-flavour handle the graphics subsystem hands
 * out.  Splits cleanly from `graphics.cpp` (which keeps init,
 * D3D translation stubs, and the merged stats reader) so the
 * Vulkan-vs-D3D boundary is one TU each.
 *
 * Handle layout: each Vk* type lives in its own fixed-size slot
 * pool whose handle is `kBase + slot`.  The base ranges are
 * disjoint so a Destroy can validate the input by range; the
 * slot index is the low 8 bits.
 *
 * Locking: `g_vk_lock` (IRQ-save spinlock) guards pool alloc/free,
 * ownership checks and fence/semaphore bits.  VkQueueSubmit pins the
 * caller's memory and shader slots under the lock, replays the tape
 * without it, then unpins and drains deferred teardowns one slot at a
 * time.  Replay itself is not serialised against another submit
 * touching the same records (see the GAP in graphics.h).
 * VkWaitForFences polls under the lock and yields with it released,
 * so a fence signalled by VkQueueSubmit on another thread of the same
 * process wakes the waiter; callers must not hold g_vk_lock and must
 * be in a context that may yield.
 */

namespace duetos::subsystems::graphics
{

// All file-scope helpers + per-kind handle storage live in
// `internal::` so a sibling TU (graphics_vk_selftest.cpp today,
// future graphics_vk_commands.cpp / _wsi.cpp / _misc.cpp) can
// reach them through the bridge declared in
// `graphics_vk_internal.h`.  The using-directive below means
// every entry point in the rest of this file finds those names
// unqualified, so the existing references compile unchanged.
namespace internal
{
}
using namespace internal;

namespace internal
{

// -------------------------------------------------------------------
// Per-kind storage.  Types + extern decls live in
// graphics_vk_internal.h; this TU is the single point of
// definition.  A multi-TU split (graphics_vk_commands.cpp,
// _wsi.cpp, _misc.cpp) reaches the same storage through the
// header without duplicating any of it.
// -------------------------------------------------------------------

constinit sync::SpinLock g_vk_lock{};
u64 g_user_vk_bytes_used = 0;
u64 g_memory_next_gen = 1;

constexpr u64 kMaxUserDeviceMemoryBytes = mm::kMaxBorrowedRangePages * mm::kPageSize; // 16 MiB
constexpr u64 kMaxUserVkBytesPerProcess = 64ull * 1024 * 1024;                        // 64 MiB
constexpr u64 kMaxUserVkBytesGlobal = 128ull * 1024 * 1024;                           // 128 MiB
constexpr u64 kMaxKernelDeviceMemoryBytes = mm::kKernelHeapMinLimitBytes;             // 128 MiB

// Shader-module kheap quotas. Each module keeps a code copy (up to 1 MiB)
// plus a spirv::Program in the kernel heap, and g_shader_pool is global:
// without an owner bound one process could hold 256 x (1 MiB + Program),
// far past the 128 MiB kheap. Charged per owner pid (user callers only,
// like VkAllocateMemory; kernel-internal pid 0 modules are uncharged) by
// summing ShaderRecord::charged_bytes over live slots under g_vk_lock.
constexpr u32 kMaxShaderModulesPerProcess = 64;
constexpr u64 kMaxShaderBytesPerProcess = 16ull * 1024 * 1024; // 16 MiB
constexpr u64 kMaxShaderBytesGlobal = 48ull * 1024 * 1024;     // 48 MiB, all user owners

struct MemoryTeardownPayload
{
    bool active;
    bool needs_unmap; // still mapped into a process: the slot stays live until the unmap succeeded
    bool contiguous_frames_backed;
    u32 slot;
    void* host_ptr;
    mm::PhysAddr base_phys;
    u64 page_count;
    mm::PhysAddr* frame_list;
    mm::AddressSpace* mapped_as;
    u64 user_mapped_va;
};

struct ShaderTeardownPayload
{
    spirv::Program* prog;
    u32* code_copy;
};

u64 CurrentOwnerPid()
{
    const core::Process* proc = core::CurrentProcess();
    return (proc == nullptr) ? 0u : proc->pid;
}

bool SnapshotBufferRecord(VkBuffer buffer, u64 expected_owner_pid, BufferRecord* out)
{
    if (out == nullptr || buffer == 0 || !HandleInRange(buffer, kBufferBase))
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(buffer, kBufferBase);
    const bool ok = PoolIsLiveForCaller(g_buffer_pool, slot, expected_owner_pid);
    if (ok)
        *out = g_buffer_data[slot];
    sync::SpinLockRelease(g_vk_lock, flags);
    return ok;
}

bool SnapshotImageRecord(VkImage image, u64 expected_owner_pid, ImageRecord* out)
{
    if (out == nullptr || image == 0 || !HandleInRange(image, kImageBase))
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(image, kImageBase);
    const bool ok = PoolIsLiveForCaller(g_image_pool, slot, expected_owner_pid);
    if (ok)
        *out = g_image_data[slot];
    sync::SpinLockRelease(g_vk_lock, flags);
    return ok;
}

void ZeroBytes(u8* dst, u64 len)
{
    for (u64 i = 0; i < len; ++i)
        dst[i] = 0;
}

void UnbindMemoryDependenciesLocked(VkDeviceMemory mem)
{
    // Clear backing pointers when backing memory is freed, while leaving
    // `memory_bound = true` so a buffer/image cannot be rebound to fresh
    // memory (per Vulkan VUID-vkBindBufferMemory-buffer-07459 /
    // VUID-vkBindImageMemory-image-07465).
    for (u32 s = 0; s < kPoolCapacity; ++s)
    {
        if (PoolIsLive(g_buffer_pool, s) && g_buffer_data[s].bound_memory == mem)
        {
            g_buffer_data[s].bound_memory = 0;
            g_buffer_data[s].backing = nullptr;
            g_buffer_data[s].backing_offset = 0;
        }
        if (PoolIsLive(g_image_pool, s) && g_image_data[s].bound_memory == mem)
        {
            g_image_data[s].bound_memory = 0;
            g_image_data[s].backing = nullptr;
            g_image_data[s].backing_offset = 0;
        }
    }
}

struct ActiveSubmitOwner
{
    bool used;
    u64 owner_pid;
    u32 active_count;
};

constexpr u32 kMaxActiveSubmitOwners = kPoolCapacity;
ActiveSubmitOwner g_active_submit_owners[kMaxActiveSubmitOwners] = {};
u32 g_active_submit_overflow = 0u;

void ActiveSubmitEnterLocked(u64 owner_pid)
{
    for (u32 i = 0u; i < kMaxActiveSubmitOwners; ++i)
    {
        if (g_active_submit_owners[i].used && g_active_submit_owners[i].owner_pid == owner_pid)
        {
            ++g_active_submit_owners[i].active_count;
            return;
        }
    }
    for (u32 i = 0u; i < kMaxActiveSubmitOwners; ++i)
    {
        if (!g_active_submit_owners[i].used)
        {
            g_active_submit_owners[i].used = true;
            g_active_submit_owners[i].owner_pid = owner_pid;
            g_active_submit_owners[i].active_count = 1u;
            return;
        }
    }
    ++g_active_submit_overflow;
}

bool ActiveSubmitLeaveLocked(u64 owner_pid)
{
    for (u32 i = 0u; i < kMaxActiveSubmitOwners; ++i)
    {
        if (g_active_submit_owners[i].used && g_active_submit_owners[i].owner_pid == owner_pid)
        {
            if (g_active_submit_owners[i].active_count > 1u)
            {
                --g_active_submit_owners[i].active_count;
            }
            else
            {
                g_active_submit_owners[i].used = false;
                g_active_submit_owners[i].owner_pid = 0u;
                g_active_submit_owners[i].active_count = 0u;
            }
            return false;
        }
    }
    if (g_active_submit_overflow > 0u)
    {
        --g_active_submit_overflow;
        return g_active_submit_overflow == 0u;
    }
    return false;
}

bool HasActiveSubmitForOwnerLocked(u64 owner_pid)
{
    if (g_active_submit_overflow > 0u)
        return true;
    for (u32 i = 0u; i < kMaxActiveSubmitOwners; ++i)
    {
        if (g_active_submit_owners[i].used && g_active_submit_owners[i].owner_pid == owner_pid &&
            g_active_submit_owners[i].active_count > 0u)
        {
            return true;
        }
    }
    return false;
}

bool MemoryCanFinalizeLocked(const DeviceMemoryRecord& rec)
{
    return rec.replay_pins == 0u && !rec.map_in_flight && !rec.unmap_in_flight &&
           !HasActiveSubmitForOwnerLocked(rec.owner_pid);
}

bool ShaderCanFinalizeLocked(const ShaderRecord& rec)
{
    return rec.replay_pins == 0u && rec.pipeline_pins == 0u && !HasActiveSubmitForOwnerLocked(rec.owner_pid);
}

#if defined(DUETOS_HOST_TEST)
std::mutex g_shader_exec_locks[kPoolCapacity];
#else
sched::Mutex g_shader_exec_locks[kPoolCapacity]{};
#endif

bool ShaderExecLockSlot(u32 slot)
{
    if (slot >= kPoolCapacity)
        return false;
#if defined(DUETOS_HOST_TEST)
    g_shader_exec_locks[slot].lock();
    return true;
#else
    if (sched::CurrentTask() == nullptr)
        return false;
    sched::MutexLock(&g_shader_exec_locks[slot]);
    return true;
#endif
}

void ShaderExecUnlockSlot(u32 slot, bool locked)
{
    if (!locked || slot >= kPoolCapacity)
        return;
#if defined(DUETOS_HOST_TEST)
    g_shader_exec_locks[slot].unlock();
#else
    sched::MutexUnlock(&g_shader_exec_locks[slot]);
#endif
}

void ShaderPinRelease(u32 slot)
{
    if (slot >= kPoolCapacity)
        return;
    ShaderTeardownPayload td{};
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (PoolIsLive(g_shader_pool, slot))
        {
            auto& rec = g_shader_data[slot];
            if (rec.replay_pins > 0u)
                --rec.replay_pins;
            if (rec.pending_destroy && ShaderCanFinalizeLocked(rec))
            {
                td = ShaderTeardownPayload{rec.spirv_program, rec.code_copy};
                rec = ShaderRecord{};
                (void)PoolFree(g_shader_pool, slot);
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (td.prog != nullptr)
        mm::KFree(td.prog);
    if (td.code_copy != nullptr)
        mm::KFree(td.code_copy);
}

MemoryTeardownPayload ExtractMemoryTeardownLocked(u32 slot)
{
    auto& rec = g_memory_data[slot];
    MemoryTeardownPayload td{};
    td.active = true;
    td.contiguous_frames_backed = rec.contiguous_frames_backed;
    td.slot = slot;
    td.host_ptr = rec.host_ptr;
    td.base_phys = rec.base_phys;
    td.page_count = rec.page_count;
    td.frame_list = rec.frame_list;
    if (rec.owner_pid != 0 && rec.charged_bytes > 0)
    {
        if (g_user_vk_bytes_used >= rec.charged_bytes)
            g_user_vk_bytes_used -= rec.charged_bytes;
        else
            g_user_vk_bytes_used = 0;
    }
    rec = DeviceMemoryRecord{};
    (void)PoolFree(g_memory_pool, slot);
    return td;
}

// Start releasing a record that passed MemoryCanFinalizeLocked. The handle dies
// at once. A record without a mapping leaves the pool here; a mapped one keeps
// its slot, its charge and its frame list until FinishMemoryTeardown has
// removed the mapping, because the kernel refuses the unmap while a write lease
// (a GUI send packet inside the mapping, say) covers it.
MemoryTeardownPayload BeginMemoryTeardownLocked(u32 slot)
{
    auto& rec = g_memory_data[slot];
    rec.retiring = true;
    g_memory_pool.owner_pid[slot] = 0;
    if (rec.mapped_as == nullptr || rec.user_mapped_va == 0 || rec.frame_list == nullptr || rec.page_count == 0)
        return ExtractMemoryTeardownLocked(slot);
    rec.unmap_in_flight = true; // keeps every other path away from the slot and the frame list
    MemoryTeardownPayload td{};
    td.active = true;
    td.needs_unmap = true;
    td.slot = slot;
    td.page_count = rec.page_count;
    td.frame_list = rec.frame_list;
    td.mapped_as = rec.mapped_as;
    td.user_mapped_va = rec.user_mapped_va;
    return td;
}

// Second half, outside g_vk_lock. Returns false when the unmap was refused: the
// record is then still retiring and charged, and the owner's next allocation or
// submit, or VkReapByOwner, tries again.
bool FinishMemoryTeardown(MemoryTeardownPayload td)
{
    if (!td.active)
        return true;
    if (td.needs_unmap)
    {
        bool unmapped = false;
        core::Process* cur = core::CurrentProcess();
        if (cur != nullptr && cur->as == td.mapped_as)
        {
            core::ScopedProcessVmTransaction vm_tx(cur);
            unmapped = mm::AddressSpaceUnmapBorrowedRangeExpected(td.mapped_as, td.user_mapped_va, td.frame_list,
                                                                  td.page_count);
        }
        else
        {
            unmapped = mm::AddressSpaceUnmapBorrowedRangeExpected(td.mapped_as, td.user_mapped_va, td.frame_list,
                                                                  td.page_count);
        }
        const u32 slot = td.slot;
        td = MemoryTeardownPayload{};
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            auto& rec = g_memory_data[slot];
            rec.unmap_in_flight = false;
            if (unmapped)
            {
                rec.mapped_as = nullptr;
                rec.user_mapped_va = 0;
                rec.map_count = 0;
                // A submit that started meanwhile drains the slot when it ends.
                if (MemoryCanFinalizeLocked(rec))
                    td = ExtractMemoryTeardownLocked(slot);
            }
            sync::SpinLockRelease(g_vk_lock, flags);
        }
        if (!td.active)
            return unmapped;
    }
    if (td.contiguous_frames_backed)
    {
        if (td.base_phys != mm::kNullFrame && td.page_count > 0)
            mm::FreeContiguousFrames(td.base_phys, td.page_count);
        if (td.frame_list != nullptr)
            mm::KFree(td.frame_list);
    }
    else if (td.host_ptr != nullptr)
    {
        mm::KFree(td.host_ptr);
    }
    return true;
}

// Finish frees whose unmap was refused earlier.
void RetryRetiringMemory(u64 owner_pid)
{
    for (u32 s = 0; s < kPoolCapacity;)
    {
        MemoryTeardownPayload td{};
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            for (; s < kPoolCapacity && !td.active; ++s)
            {
                const auto& rec = g_memory_data[s];
                if (PoolIsLive(g_memory_pool, s) && rec.owner_pid == owner_pid && rec.retiring &&
                    MemoryCanFinalizeLocked(rec))
                    td = BeginMemoryTeardownLocked(s);
            }
            sync::SpinLockRelease(g_vk_lock, flags);
        }
        (void)FinishMemoryTeardown(td);
    }
}

ImageRecord g_image_data[kPoolCapacity];
ShaderRecord g_shader_data[kPoolCapacity];
BufferRecord g_buffer_data[kPoolCapacity];
ImageViewRecord g_imageview_data[kPoolCapacity];
FramebufferRecord g_framebuffer_data[kPoolCapacity];
DeviceMemoryRecord g_memory_data[kPoolCapacity];
CmdBufferRecord g_cmdbuf_data[kPoolCapacity];
DescriptorSetLayoutRecord g_desc_set_layout_data[kPoolCapacity];
DescriptorPoolRecord g_desc_pool_data[kPoolCapacity];
DescriptorSetRecord g_desc_set_data[kPoolCapacity];
SwapchainRecord g_swapchain_data[kPoolCapacity];
EventRecord g_event_data[kPoolCapacity];
PipelineCacheRecord g_pipeline_cache_data[kPoolCapacity];
QueryPoolRecord g_query_pool_data[kPoolCapacity];
PhysicalDeviceRecord g_phys_data[kPoolCapacity];
QueueRecord g_queue_data[kPoolCapacity];
PipelineRecord g_pipeline_data[kPoolCapacity];
u32 g_pipeline_slot_gen[kPoolCapacity];
u32 g_shader_slot_gen[kPoolCapacity];
SamplerRecord g_sampler_data[kPoolCapacity];
FenceRecord g_fence_data[kPoolCapacity];
u32 g_fence_slot_gen[kPoolCapacity];
SemaphoreRecord g_semaphore_data[kPoolCapacity];

Pool g_instance_pool;
Pool g_phys_pool;
Pool g_device_pool;
Pool g_queue_pool;
Pool g_cmdpool_pool;
Pool g_cmdbuf_pool;
Pool g_shader_pool;
Pool g_pipelinelayout_pool;
Pool g_pipeline_pool;
Pool g_renderpass_pool;
Pool g_framebuffer_pool;
Pool g_image_pool;
Pool g_imageview_pool;
Pool g_buffer_pool;
Pool g_memory_pool;
Pool g_fence_pool;
Pool g_semaphore_pool;
Pool g_desc_set_layout_pool;
Pool g_desc_pool_pool;
Pool g_desc_set_pool;
Pool g_surface_pool;
Pool g_swapchain_pool;
Pool g_sampler_pool;
Pool g_event_pool;
Pool g_pipeline_cache_pool;
Pool g_query_pool_pool;

// -------------------------------------------------------------------
// Aggregate counters.
// -------------------------------------------------------------------

u32 g_queue_submits = 0;
u32 g_command_recorded = 0;
u32 g_command_replayed = 0;
u32 g_clear_pixels_painted = 0;
u32 g_invalid_spirv_rejections = 0;
u32 g_descriptor_writes = 0;
u32 g_swapchain_acquires = 0;
u32 g_swapchain_presents = 0;
u32 g_spirv_modules_parsed = 0;
u32 g_spirv_entry_points_seen = 0;
u32 g_spirv_capabilities_seen = 0;
u32 g_spirv_decorations_seen = 0;
u32 g_spirv_execution_modes_seen = 0;
u32 g_buffer_copy_bytes = 0;
u32 g_buffer_fill_bytes = 0;
u32 g_push_constant_writes = 0;
u32 g_pipeline_barriers = 0;
u32 g_dispatches = 0;
u32 g_queries_executed = 0;
u32 g_memory_maps = 0;
u32 g_image_upload_pixels = 0;
u32 g_triangles_drawn = 0;
u32 g_spirv_programs_built = 0;
u32 g_spirv_program_build_failures = 0;
u32 g_spirv_entry_point_executions = 0; // relaxed atomic (__atomic_*)
u32 g_spirv_step_budget_exhausted = 0;
u32 g_shader_raster_draws_painted = 0;
u32 g_shader_raster_draws_skipped = 0;
u32 g_dynamic_renderings = 0;
u32 g_debug_labels = 0;
u32 g_secondary_executes = 0;
u32 g_secondary_ops_replayed = 0;
u32 g_push_descriptor_writes = 0;
u32 g_image_clear_pixels = 0;

// Tiny debug-utils name table.  A circular slot table keyed by
// the (handle, name) tuple — we never need more than a handful
// of named handles.  Lookup is linear (tiny N).
constexpr u32 kMaxDebugLabels = 16;
struct DebugLabelEntry
{
    u64 handle;
    u64 owner_pid;
    char name[kMaxDebugLabelLen];
};
DebugLabelEntry g_debug_label_table[kMaxDebugLabels] = {};
u32 g_debug_label_head = 0;

#if defined(_MSC_VER)
using AtomicFlag = long;
inline bool AtomicFlagExchangeTrue(AtomicFlag* flag)
{
    return _InterlockedExchange(flag, 1L) != 0L;
}
inline void AtomicFlagStoreFalse(AtomicFlag* flag)
{
    _ReadWriteBarrier();
    _InterlockedExchange(flag, 0L);
}
#else
using AtomicFlag = bool;
inline bool AtomicFlagExchangeTrue(AtomicFlag* flag)
{
    return __atomic_exchange_n(flag, true, __ATOMIC_ACQ_REL);
}
inline void AtomicFlagStoreFalse(AtomicFlag* flag)
{
    __atomic_store_n(flag, false, __ATOMIC_RELEASE);
}
#endif

// One-shot logging keyed by entry point.  Enum + LogOnce
// signature live in `graphics_vk_internal.h` so other TUs can
// participate.  Storage lives here.
AtomicFlag g_logged[EpCount] = {};
void LogOnce(EpId id, const char* name)
{
    if (id < 0 || id >= EpCount)
        return;
    if (AtomicFlagExchangeTrue(&g_logged[id]))
        return;
    // Hold the line guard across the 3-call chain so a concurrent
    // writer (net-smoke, a klog WARN) can't splice between the prefix,
    // the name, and the suffix — observed as
    // `[vk] vkCreateInstance[net-smoke] step 1: PASS`. The per-CPU
    // serial lock makes each SerialWrite atomic on its own; the guard
    // extends that atomicity over the whole logical line.
    arch::SerialLineGuard line;
    arch::SerialWrite("[vk] ");
    arch::SerialWrite(name);
    arch::SerialWrite(" reached (v0 ICD)\n");
}

void StrCopyN(char* dst, const char* src, u32 cap)
{
    if (cap == 0)
        return;
    u32 i = 0;
    if (src != nullptr)
    {
        for (; i + 1 < cap && src[i] != '\0'; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}

u32 PciVendorIdFromName(const char* name)
{
    // Reverse-map of drivers/gpu/gpu.h vendor strings to PCI vendor IDs.
    // display_info reports the short name only; the ID is what
    // vkGetPhysicalDeviceProperties advertises.
    if (name == nullptr)
        return 0;
    if (name[0] == 'I' && name[1] == 'n')
        return 0x8086; // Intel
    if (name[0] == 'A' && name[1] == 'M')
        return 0x1002; // AMD
    if (name[0] == 'N' && name[1] == 'V')
        return 0x10DE; // NVIDIA
    if (name[0] == 'V' && name[1] == 'M')
        return 0x15AD; // VMware
    if (name[0] == 'Q' && name[1] == 'E')
        return 0x1234; // QEMU-Bochs
    if (name[0] == 'V' && name[1] == 'i')
        return 0x1AF4; // virtio
    return 0;
}

u32 ColorToRgb(const VkClearColorValue& c)
{
    // Kernel has no float runtime — read the integer alias.
    // Each lane's low byte is the 0-255 colour component; the
    // upper bits are masked off so a caller filling the union as
    // `{{r, g, b, a}}` directly works without further conversion.
    const u32 r = c.uint32[0] & 0xFFu;
    const u32 g = c.uint32[1] & 0xFFu;
    const u32 b = c.uint32[2] & 0xFFu;
    return (r << 16) | (g << 8) | b;
}

// -------------------------------------------------------------------
// Per-render-target 16-bit software depth surfaces.
// -------------------------------------------------------------------
//
// Keyed by render-target identity (`kScanoutDepthKey` == 0 for the
// live scanout framebuffer, or the off-screen `VkImage` handle for
// image-backed targets) and extent `(w, h)`. All `KMalloc`/`KFree`
// operations run strictly outside `g_vk_lock`.

struct DepthSurfaceEntry
{
    bool active;
    bool retiring;
    u32 pins;
    VkImage key;
    DepthSurface surface;
};

DepthSurfaceEntry g_depth_surfaces[kMaxDepthSurfaces]{};
AtomicFlag g_depth_oom_logged = {};

void FillDepthU16(u16* data, u64 count, u16 value)
{
    for (u64 i = 0; i < count; ++i)
        data[i] = value;
}

bool DepthTargetOwnedLocked(VkImage key, u64 owner_pid)
{
    if (key == kScanoutDepthKey)
        return owner_pid == 0;
    if (!HandleInRange(key, kImageBase))
        return false;
    return PoolIsLiveForCaller(g_image_pool, SlotOf(key, kImageBase), owner_pid);
}

void DepthSurfaceReleaseSlot(u32 slot)
{
    if (slot >= kMaxDepthSurfaces)
        return;
    u16* to_free = nullptr;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        auto& e = g_depth_surfaces[slot];
        if (e.active && e.pins > 0u)
        {
            --e.pins;
            if (e.retiring && e.pins == 0u)
            {
                to_free = e.surface.data;
                e = DepthSurfaceEntry{};
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (to_free != nullptr)
        mm::KFree(to_free);
}

u16* DepthSurfaceDetachLocked(VkImage key)
{
    for (u32 i = 0; i < kMaxDepthSurfaces; ++i)
    {
        auto& e = g_depth_surfaces[i];
        if (e.active && !e.retiring && e.key == key)
        {
            e.key = 0;
            if (e.pins == 0u)
            {
                u16* old_data = e.surface.data;
                e = DepthSurfaceEntry{};
                return old_data;
            }
            e.retiring = true;
            return nullptr;
        }
    }
    return nullptr;
}

DepthSurfaceLease DepthSurfaceAcquireForTarget(VkImage key, u64 owner_pid, u32 w, u32 h)
{
    constexpr u32 kMaxDepthDim = 16384u;
    constexpr u64 kMaxDepthBytes = 64ull * 1024u * 1024u;
    if (w == 0 || h == 0 || w > kMaxDepthDim || h > kMaxDepthDim)
        return {};
    const u64 pixel_count = static_cast<u64>(w) * h;
    const u64 bytes = pixel_count * sizeof(u16);
    if (bytes == 0 || bytes > kMaxDepthBytes)
        return {};

    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (!DepthTargetOwnedLocked(key, owner_pid))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return {};
        }
        bool has_free_slot = false;
        bool found_key = false;
        for (u32 i = 0; i < kMaxDepthSurfaces; ++i)
        {
            auto& e = g_depth_surfaces[i];
            if (e.active && !e.retiring && e.key == key)
            {
                found_key = true;
                if (e.surface.data != nullptr && e.surface.w == w && e.surface.h == h)
                {
                    ++e.pins;
                    DepthSurface* out = &e.surface;
                    sync::SpinLockRelease(g_vk_lock, flags);
                    return DepthSurfaceLease{out, i};
                }
                break;
            }
            if (!e.active)
                has_free_slot = true;
        }
        sync::SpinLockRelease(g_vk_lock, flags);
        if (!found_key && !has_free_slot)
            return {};
    }

    auto* new_data = static_cast<u16*>(mm::KMalloc(bytes));
    if (new_data == nullptr)
    {
        if (!AtomicFlagExchangeTrue(&g_depth_oom_logged))
            KLOG_WARN_V("subsystems/graphics", "depth surface alloc failed; depth test skipped", bytes);
        return {};
    }
    FillDepthU16(new_data, pixel_count, 0xFFFFu);

    u16* to_free = nullptr;
    DepthSurface* out_surf = nullptr;
    u32 out_slot = kMaxDepthSurfaces;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (!DepthTargetOwnedLocked(key, owner_pid))
        {
            to_free = new_data;
        }
        else
        {
            i32 match_idx = -1;
            i32 free_idx = -1;
            for (u32 i = 0; i < kMaxDepthSurfaces; ++i)
            {
                auto& e = g_depth_surfaces[i];
                if (e.active && !e.retiring && e.key == key)
                {
                    match_idx = static_cast<i32>(i);
                    break;
                }
                if (!e.active && free_idx < 0)
                    free_idx = static_cast<i32>(i);
            }
            if (match_idx >= 0)
            {
                auto& e = g_depth_surfaces[match_idx];
                if (e.surface.data != nullptr && e.surface.w == w && e.surface.h == h)
                {
                    to_free = new_data;
                    ++e.pins;
                    out_surf = &e.surface;
                    out_slot = static_cast<u32>(match_idx);
                }
                else if (e.pins == 0u)
                {
                    to_free = e.surface.data;
                    e.surface.data = new_data;
                    e.surface.w = w;
                    e.surface.h = h;
                    e.pins = 1u;
                    out_surf = &e.surface;
                    out_slot = static_cast<u32>(match_idx);
                }
                else if (free_idx >= 0)
                {
                    // Active leases exist on the previous extent: retire
                    // the old entry so its last lease frees it, and
                    // publish the resized buffer in a fresh slot.
                    e.retiring = true;
                    e.key = 0;
                    auto& ne = g_depth_surfaces[free_idx];
                    ne.active = true;
                    ne.retiring = false;
                    ne.pins = 1u;
                    ne.key = key;
                    ne.surface.data = new_data;
                    ne.surface.w = w;
                    ne.surface.h = h;
                    out_surf = &ne.surface;
                    out_slot = static_cast<u32>(free_idx);
                }
                else
                {
                    to_free = new_data;
                }
            }
            else if (free_idx >= 0)
            {
                auto& e = g_depth_surfaces[free_idx];
                e.active = true;
                e.retiring = false;
                e.pins = 1u;
                e.key = key;
                e.surface.data = new_data;
                e.surface.w = w;
                e.surface.h = h;
                out_surf = &e.surface;
                out_slot = static_cast<u32>(free_idx);
            }
            else
            {
                to_free = new_data;
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (to_free != nullptr)
        mm::KFree(to_free);
    return DepthSurfaceLease{out_surf, out_slot};
}

void DepthSurfaceClearForTarget(VkImage key, u64 owner_pid, u16 value)
{
    DepthSurface* surf = nullptr;
    u32 slot = kMaxDepthSurfaces;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (DepthTargetOwnedLocked(key, owner_pid))
        {
            for (u32 i = 0; i < kMaxDepthSurfaces; ++i)
            {
                auto& e = g_depth_surfaces[i];
                if (e.active && !e.retiring && e.key == key && e.surface.data != nullptr)
                {
                    ++e.pins;
                    surf = &e.surface;
                    slot = i;
                    break;
                }
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    const DepthSurfaceLease lease{surf, slot};
    if (lease)
        FillDepthU16(lease.Get()->data, static_cast<u64>(lease.Get()->w) * lease.Get()->h, value);
}

void DepthSurfaceFreeForTarget(VkImage key)
{
    u16* old_data = nullptr;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        old_data = DepthSurfaceDetachLocked(key);
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (old_data != nullptr)
        mm::KFree(old_data);
}

void DepthSurfaceFreeAll()
{
    for (u32 i = 0; i < kMaxDepthSurfaces; ++i)
    {
        u16* old_data = nullptr;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            auto& e = g_depth_surfaces[i];
            if (e.active)
            {
                e.key = 0;
                if (e.pins == 0u)
                {
                    old_data = e.surface.data;
                    e = DepthSurfaceEntry{};
                }
                else
                {
                    e.retiring = true;
                }
            }
            sync::SpinLockRelease(g_vk_lock, flags);
        }
        if (old_data != nullptr)
            mm::KFree(old_data);
    }
    AtomicFlagStoreFalse(&g_depth_oom_logged);
}

u32 DepthSurfaceLiveCount()
{
    u32 count = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    for (u32 i = 0; i < kMaxDepthSurfaces; ++i)
    {
        if (g_depth_surfaces[i].active && g_depth_surfaces[i].surface.data != nullptr)
            ++count;
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return count;
}

} // namespace internal

// -------------------------------------------------------------------
// Instance + physical device.
// -------------------------------------------------------------------

VkResult VkCreateInstance(VkInstance* out)
{
    LogOnce(EpCreateInstance, "vkCreateInstance");
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 slot = 0;
    if (!PoolAlloc(g_instance_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    const VkInstance handle = HandleFor(kInstanceBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyInstance(VkInstance inst)
{
    if (inst == 0 || !HandleInRange(inst, kInstanceBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 inst_slot = SlotOf(inst, kInstanceBase);
    if (!PoolIsLiveForCaller(g_instance_pool, inst_slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return;
    }
    for (u32 s = 0; s < kPoolCapacity; ++s)
    {
        if (PoolIsLiveForCaller(g_phys_pool, s, caller) && g_phys_data[s].owning_instance_slot == inst_slot)
        {
            g_phys_data[s] = PhysicalDeviceRecord{};
            (void)PoolFree(g_phys_pool, s);
        }
    }
    (void)PoolFree(g_instance_pool, inst_slot);
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkEnumeratePhysicalDevices(VkInstance inst, u32* count, VkPhysicalDevice* devs)
{
    LogOnce(EpEnumeratePhysicalDevices, "vkEnumeratePhysicalDevices");
    if (!HandleInRange(inst, kInstanceBase))
        return VkResult::ErrorInitializationFailed;

    u32 reported = static_cast<u32>(drivers::gpu::GpuCount());
    if (reported == 0)
        reported = 1; // virtual fallback so vkCreateDevice can always succeed
    if (reported > kPoolCapacity)
        reported = kPoolCapacity;

    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 inst_slot = SlotOf(inst, kInstanceBase);
    if (!PoolIsLiveForCaller(g_instance_pool, inst_slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }

    if (count != nullptr && devs == nullptr)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        *count = reported;
        return VkResult::Success;
    }
    if (count == nullptr)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }

    const u32 want = *count;
    const u32 give = (want < reported) ? want : reported;
    for (u32 i = 0; i < give; ++i)
    {
        u32 slot = 0;
        if (!PoolAlloc(g_phys_pool, &slot, caller))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            *count = i;
            return VkResult::ErrorOutOfHostMemory;
        }
        g_phys_data[slot].gpu_index = i;
        g_phys_data[slot].owning_instance_slot = inst_slot;
        devs[i] = HandleFor(kPhysDevBase, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    *count = give;
    return (give < reported) ? VkResult::Incomplete : VkResult::Success;
}

VkResult VkGetPhysicalDeviceProperties(VkPhysicalDevice phys, VkPhysicalDeviceProperties* out)
{
    if (out == nullptr || !HandleInRange(phys, kPhysDevBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    u32 gpu_index = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        const u32 pslot = SlotOf(phys, kPhysDevBase);
        if (!PoolIsLiveForCaller(g_phys_pool, pslot, caller))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        gpu_index = g_phys_data[pslot].gpu_index;
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    *out = VkPhysicalDeviceProperties{};
    out->apiVersion = kApiVersion1_3;
    out->driverVersion = MakeApiVersion(0, 0, 1, 0); // DuetOS ICD epoch

    const auto di = drivers::video::Query();
    const char* vendor_str = nullptr;
    const char* family_str = nullptr;
    // Snapshot, not GpuCount() + Gpu(): a driver-domain restart may drop
    // the table between the two.
    drivers::gpu::GpuInfo g{};
    if (drivers::gpu::GpuSnapshot(gpu_index, &g))
    {
        vendor_str = g.vendor;
        family_str = g.family;
        out->vendorID = g.vendor_id;
        out->deviceID = g.device_id;
    }
    else
    {
        vendor_str = di.gpu_vendor;
        family_str = di.gpu_family;
        out->vendorID = di.gpu_present ? PciVendorIdFromName(di.gpu_vendor) : 0u;
        out->deviceID = 0;
    }

    if (vendor_str == nullptr)
        out->deviceType = 4; // CPU
    else if (out->vendorID == 0x8086)
        out->deviceType = 1; // IntegratedGPU
    else if (out->vendorID == 0x1002 || out->vendorID == 0x10DE)
        out->deviceType = 2; // DiscreteGPU
    else
        out->deviceType = 3; // VirtualGpu

    char buf[kMaxDeviceName];
    u32 i = 0;
    auto append = [&](const char* s)
    {
        if (s == nullptr)
            return;
        while (i + 1 < kMaxDeviceName && *s != '\0')
            buf[i++] = *s++;
    };
    append("DuetOS-vk-");
    append(vendor_str != nullptr ? vendor_str : "cpu");
    if (family_str != nullptr)
    {
        append("-");
        append(family_str);
    }
    buf[i] = '\0';
    StrCopyN(out->deviceName, buf, kMaxDeviceName);

    out->limits = VkPhysicalDeviceLimits{};
    out->limits.maxImageDimension2D = 16384;
    out->limits.maxFramebufferWidth = di.available ? di.width : 4096;
    out->limits.maxFramebufferHeight = di.available ? di.height : 4096;
    out->limits.maxBoundDescriptorSets = 4;
    out->limits.maxPushConstantsSize = 128;
    out->limits.maxComputeWorkGroupCount[0] = 65535;
    out->limits.maxComputeWorkGroupCount[1] = 65535;
    out->limits.maxComputeWorkGroupCount[2] = 65535;
    return VkResult::Success;
}

VkResult VkGetPhysicalDeviceFeatures(VkPhysicalDevice phys, VkPhysicalDeviceFeatures* out)
{
    if (out == nullptr || !HandleInRange(phys, kPhysDevBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_phys_pool, SlotOf(phys, kPhysDevBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    *out = VkPhysicalDeviceFeatures{};
    return VkResult::Success;
}

VkResult VkGetPhysicalDeviceMemoryProperties(VkPhysicalDevice phys, VkPhysicalDeviceMemoryProperties* out)
{
    if (out == nullptr || !HandleInRange(phys, kPhysDevBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_phys_pool, SlotOf(phys, kPhysDevBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;

    *out = VkPhysicalDeviceMemoryProperties{};
    const auto di = drivers::video::Query();
    const u64 fb_bytes = di.available ? static_cast<u64>(di.height) * di.pitch : 0u;
    out->memoryHeapCount = 2;
    out->memoryHeaps[0].size = fb_bytes != 0 ? fb_bytes : (64u * 1024u * 1024u);
    out->memoryHeaps[0].flags = kMemoryPropertyDeviceLocal;
    out->memoryHeaps[1].size = 16u * 1024u * 1024u;
    out->memoryHeaps[1].flags = 0;

    out->memoryTypeCount = 2;
    out->memoryTypes[0].propertyFlags = kMemoryPropertyDeviceLocal;
    out->memoryTypes[0].heapIndex = 0;
    out->memoryTypes[1].propertyFlags = kMemoryPropertyHostVisible | kMemoryPropertyHostCoherent;
    out->memoryTypes[1].heapIndex = 1;
    return VkResult::Success;
}

VkResult VkGetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice phys, u32* count, VkQueueFamilyProperties* out)
{
    if (count == nullptr || !HandleInRange(phys, kPhysDevBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_phys_pool, SlotOf(phys, kPhysDevBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    if (out == nullptr)
    {
        *count = 1;
        return VkResult::Success;
    }
    if (*count == 0)
        return VkResult::Incomplete;
    out[0].queueFlags = kQueueGraphicsBit | kQueueComputeBit | kQueueTransferBit;
    out[0].queueCount = 1;
    out[0].timestampValidBits = 0; // no timestamp pool yet
    out[0].minImageTransferGranularity = VkExtent3D{1, 1, 1};
    *count = 1;
    return VkResult::Success;
}

VkResult VkEnumerateInstanceExtensionProperties(u32* count)
{
    if (count == nullptr)
        return VkResult::ErrorInitializationFailed;
    *count = 0; // No extensions yet.
    return VkResult::Success;
}

VkResult VkEnumerateInstanceLayerProperties(u32* count)
{
    if (count == nullptr)
        return VkResult::ErrorInitializationFailed;
    *count = 0;
    return VkResult::Success;
}

VkResult VkEnumerateDeviceExtensionProperties(VkPhysicalDevice phys, u32* count)
{
    if (count == nullptr || !HandleInRange(phys, kPhysDevBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_phys_pool, SlotOf(phys, kPhysDevBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    *count = 0;
    return VkResult::Success;
}

VkResult VkEnumerateInstanceVersion(u32* api_version)
{
    if (api_version == nullptr)
        return VkResult::ErrorInitializationFailed;
    *api_version = kApiVersion1_3;
    return VkResult::Success;
}

namespace internal
{

// Loader-style name -> token table.  The token value is opaque
// (a small integer prefix); only `!= 0` is meaningful to a
// caller.  One table covers both instance + device queries — an
// entry not appropriate for the device-level call returns 0
// from VkGetDeviceProcAddr.
struct NamedEntry
{
    const char* name;
    u64 token;
    bool device_level;
};

constexpr u64 kEpFnBase = 0xF000'0000ull;
constexpr NamedEntry kKnownEntries[] = {
    {"vkCreateInstance", kEpFnBase + 1, false},
    {"vkDestroyInstance", kEpFnBase + 2, false},
    {"vkEnumeratePhysicalDevices", kEpFnBase + 3, false},
    {"vkGetPhysicalDeviceProperties", kEpFnBase + 4, false},
    {"vkGetPhysicalDeviceFeatures", kEpFnBase + 5, false},
    {"vkGetPhysicalDeviceMemoryProperties", kEpFnBase + 6, false},
    {"vkGetPhysicalDeviceQueueFamilyProperties", kEpFnBase + 7, false},
    {"vkCreateDevice", kEpFnBase + 8, false},
    {"vkDestroyDevice", kEpFnBase + 9, true},
    {"vkGetDeviceQueue", kEpFnBase + 10, true},
    {"vkQueueSubmit", kEpFnBase + 11, true},
    {"vkQueueWaitIdle", kEpFnBase + 12, true},
    {"vkDeviceWaitIdle", kEpFnBase + 13, true},
    {"vkAllocateMemory", kEpFnBase + 14, true},
    {"vkFreeMemory", kEpFnBase + 15, true},
    {"vkMapMemory", kEpFnBase + 16, true},
    {"vkUnmapMemory", kEpFnBase + 17, true},
    {"vkCreateBuffer", kEpFnBase + 18, true},
    {"vkDestroyBuffer", kEpFnBase + 19, true},
    {"vkBindBufferMemory", kEpFnBase + 20, true},
    {"vkCreateImage", kEpFnBase + 21, true},
    {"vkDestroyImage", kEpFnBase + 22, true},
    {"vkCreateImageView", kEpFnBase + 23, true},
    {"vkDestroyImageView", kEpFnBase + 24, true},
    {"vkCreateRenderPass", kEpFnBase + 25, true},
    {"vkCreateFramebuffer", kEpFnBase + 26, true},
    {"vkCreateShaderModule", kEpFnBase + 27, true},
    {"vkCreateGraphicsPipelines", kEpFnBase + 28, true},
    {"vkCreateCommandPool", kEpFnBase + 29, true},
    {"vkAllocateCommandBuffers", kEpFnBase + 30, true},
    {"vkBeginCommandBuffer", kEpFnBase + 31, true},
    {"vkEndCommandBuffer", kEpFnBase + 32, true},
    {"vkCmdClearColorImage", kEpFnBase + 33, true},
    {"vkCmdDraw", kEpFnBase + 34, true},
    {"vkCreateSwapchainKHR", kEpFnBase + 35, true},
    {"vkAcquireNextImageKHR", kEpFnBase + 36, true},
    {"vkQueuePresentKHR", kEpFnBase + 37, true},
    {"vkGetInstanceProcAddr", kEpFnBase + 38, false},
    {"vkGetDeviceProcAddr", kEpFnBase + 39, true},
    {"vkEnumerateInstanceVersion", kEpFnBase + 40, false},
};

using duetos::core::StrEqual;

u64 ResolveProc(const char* name, bool device_level_only)
{
    if (name == nullptr)
        return 0;
    for (const auto& e : kKnownEntries)
    {
        if (StrEqual(e.name, name))
        {
            if (device_level_only && !e.device_level)
                return 0;
            return e.token;
        }
    }
    return 0;
}

} // namespace internal

u64 VkGetInstanceProcAddr(VkInstance inst, const char* name)
{
    (void)inst;
    return ResolveProc(name, /*device_level_only=*/false);
}

u64 VkGetDeviceProcAddr(VkDevice dev, const char* name)
{
    (void)dev;
    return ResolveProc(name, /*device_level_only=*/true);
}

VkResult VkGetPhysicalDeviceProperties2(VkPhysicalDevice phys, VkPhysicalDeviceProperties2* out)
{
    if (out == nullptr)
        return VkResult::ErrorInitializationFailed;
    return VkGetPhysicalDeviceProperties(phys, &out->properties);
}

VkResult VkGetPhysicalDeviceFeatures2(VkPhysicalDevice phys, VkPhysicalDeviceFeatures2* out)
{
    if (out == nullptr)
        return VkResult::ErrorInitializationFailed;
    return VkGetPhysicalDeviceFeatures(phys, &out->features);
}

VkResult VkGetPhysicalDeviceMemoryProperties2(VkPhysicalDevice phys, VkPhysicalDeviceMemoryProperties2* out)
{
    if (out == nullptr)
        return VkResult::ErrorInitializationFailed;
    return VkGetPhysicalDeviceMemoryProperties(phys, &out->memoryProperties);
}

// -------------------------------------------------------------------
// Device + queue.
// -------------------------------------------------------------------

VkResult VkCreateDevice(VkPhysicalDevice phys, VkDevice* out)
{
    LogOnce(EpCreateDevice, "vkCreateDevice");
    if (!HandleInRange(phys, kPhysDevBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_phys_pool, SlotOf(phys, kPhysDevBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_device_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    const VkDevice handle = HandleFor(kDeviceBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyDevice(VkDevice dev)
{
    if (dev == 0 || !HandleInRange(dev, kDeviceBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 dev_slot = SlotOf(dev, kDeviceBase);
    if (!PoolIsLiveForCaller(g_device_pool, dev_slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return;
    }
    for (u32 s = 0; s < kPoolCapacity; ++s)
    {
        if (PoolIsLiveForCaller(g_queue_pool, s, caller) && g_queue_data[s].owning_device_slot == dev_slot)
        {
            g_queue_data[s] = QueueRecord{};
            (void)PoolFree(g_queue_pool, s);
        }
        if (PoolIsLiveForCaller(g_fence_pool, s, caller) && g_fence_data[s].owning_device_slot == dev_slot)
        {
            g_fence_data[s] = FenceRecord{};
            (void)PoolFree(g_fence_pool, s);
        }
    }
    (void)PoolFree(g_device_pool, dev_slot);
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkGetDeviceQueue(VkDevice dev, VkQueue* out)
{
    if (!HandleInRange(dev, kDeviceBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 dev_slot = SlotOf(dev, kDeviceBase);
    if (!PoolIsLiveForCaller(g_device_pool, dev_slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    // Reuse the canonical per-device default queue (matching Vulkan spec
    // vkGetDeviceQueue(device, 0, 0) idempotence) so repeated callers such as
    // fenced vkAcquireNextImageKHR never exhaust g_queue_pool.
    for (u32 s = 0; s < kPoolCapacity; ++s)
    {
        if (PoolIsLiveForCaller(g_queue_pool, s, caller) && g_queue_data[s].owning_device_slot == dev_slot)
        {
            const VkQueue handle = HandleFor(kQueueBase, s);
            sync::SpinLockRelease(g_vk_lock, flags);
            if (out != nullptr)
                *out = handle;
            return VkResult::Success;
        }
    }
    u32 slot = 0;
    if (!PoolAlloc(g_queue_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_queue_data[slot].owning_device_slot = dev_slot;
    const VkQueue handle = HandleFor(kQueueBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

VkResult VkQueueWaitIdle(VkQueue q)
{
    if (!HandleInRange(q, kQueueBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_queue_pool, SlotOf(q, kQueueBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    return ok ? VkResult::Success : VkResult::ErrorInitializationFailed;
}

VkResult VkDeviceWaitIdle(VkDevice dev)
{
    if (!HandleInRange(dev, kDeviceBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    return ok ? VkResult::Success : VkResult::ErrorInitializationFailed;
}

// -------------------------------------------------------------------
// Memory + buffer + image + view.
// -------------------------------------------------------------------

VkResult VkAllocateMemory(VkDevice dev, u64 size, u32 memory_type_index, VkDeviceMemory* out)
{
    if (!HandleInRange(dev, kDeviceBase))
        return VkResult::ErrorInitializationFailed;
    if (size == 0)
        return VkResult::ErrorOutOfDeviceMemory;
    if (memory_type_index >= 2)
        return VkResult::ErrorInitializationFailed;

    const u64 caller = CurrentOwnerPid();
    const bool host_visible = (memory_type_index == 1);

    void* host_ptr = nullptr;
    mm::PhysAddr base_phys = mm::kNullFrame;
    u64 page_count = 0;
    u64 charged_bytes = 0;
    mm::PhysAddr* frame_list = nullptr;
    bool contiguous = false;

    if (caller != 0)
    {
        if (size > kMaxUserDeviceMemoryBytes)
            return VkResult::ErrorOutOfDeviceMemory;
        RetryRetiringMemory(caller);
        if (host_visible)
        {
            page_count = (size + mm::kPageSize - 1u) / mm::kPageSize;
            charged_bytes = page_count * mm::kPageSize;
            if (charged_bytes > kMaxUserVkBytesPerProcess)
                return VkResult::ErrorOutOfDeviceMemory;
            auto phys_r = mm::AllocateContiguousFrames(page_count);
            if (!phys_r.has_value())
                return VkResult::ErrorOutOfDeviceMemory;
            base_phys = phys_r.value();
            frame_list = static_cast<mm::PhysAddr*>(mm::KMalloc(page_count * sizeof(mm::PhysAddr)));
            if (frame_list == nullptr)
            {
                mm::FreeContiguousFrames(base_phys, page_count);
                return VkResult::ErrorOutOfDeviceMemory;
            }
            host_ptr = mm::PhysToVirt(base_phys);
            ZeroBytes(static_cast<u8*>(host_ptr), charged_bytes);
            for (u64 i = 0; i < page_count; ++i)
                frame_list[i] = base_phys + i * mm::kPageSize;
            contiguous = true;
        }
    }
    else
    {
        if (size > kMaxKernelDeviceMemoryBytes)
            return VkResult::ErrorOutOfDeviceMemory;
        if (host_visible)
        {
            host_ptr = mm::KMalloc(size);
            if (host_ptr == nullptr)
                return VkResult::ErrorOutOfDeviceMemory;
            ZeroBytes(static_cast<u8*>(host_ptr), size);
        }
    }

    const auto rollback_backing = [&]()
    {
        if (contiguous)
        {
            mm::FreeContiguousFrames(base_phys, page_count);
            mm::KFree(frame_list);
        }
        else if (host_ptr != nullptr)
        {
            mm::KFree(host_ptr);
        }
    };

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        rollback_backing();
        return VkResult::ErrorInitializationFailed;
    }
    if (caller != 0 && charged_bytes > 0)
    {
        u64 proc_bytes = 0;
        for (u32 s = 0; s < kPoolCapacity; ++s)
        {
            if (PoolIsLive(g_memory_pool, s) && g_memory_data[s].owner_pid == caller)
                proc_bytes += g_memory_data[s].charged_bytes;
        }
        if (proc_bytes + charged_bytes > kMaxUserVkBytesPerProcess ||
            g_user_vk_bytes_used + charged_bytes > kMaxUserVkBytesGlobal)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            rollback_backing();
            return VkResult::ErrorOutOfDeviceMemory;
        }
    }
    u32 slot = 0;
    if (!PoolAlloc(g_memory_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        rollback_backing();
        return VkResult::ErrorOutOfHostMemory;
    }
    auto& rec = g_memory_data[slot];
    rec = DeviceMemoryRecord{};
    rec.size = size;
    rec.host_ptr = host_ptr;
    rec.type_index = memory_type_index;
    rec.host_visible = host_visible;
    rec.contiguous_frames_backed = contiguous;
    rec.generation = ++g_memory_next_gen;
    rec.base_phys = base_phys;
    rec.page_count = page_count;
    rec.charged_bytes = charged_bytes;
    rec.frame_list = frame_list;
    rec.owner_pid = caller;
    if (caller != 0 && charged_bytes > 0)
        g_user_vk_bytes_used += charged_bytes;
    const VkDeviceMemory handle = HandleFor(kMemoryBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);

    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkFreeMemory(VkDevice dev, VkDeviceMemory mem)
{
    (void)dev;
    if (mem == 0 || !HandleInRange(mem, kMemoryBase))
        return;
    const u64 caller = CurrentOwnerPid();
    MemoryTeardownPayload td{};
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        const u32 slot = SlotOf(mem, kMemoryBase);
        if (!PoolIsLiveForCaller(g_memory_pool, slot, caller))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return;
        }
        auto& rec = g_memory_data[slot];
        UnbindMemoryDependenciesLocked(mem);
        if (!MemoryCanFinalizeLocked(rec))
        {
            rec.retiring = true;
            g_memory_pool.owner_pid[slot] = 0;
        }
        else
        {
            td = BeginMemoryTeardownLocked(slot);
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    (void)FinishMemoryTeardown(td);
}

VkResult VkMapMemory(VkDevice dev, VkDeviceMemory mem, u64 offset, u64 size, void** out_ptr)
{
    (void)size;
    if (out_ptr == nullptr || !HandleInRange(dev, kDeviceBase) || !HandleInRange(mem, kMemoryBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    if (caller != 0)
        return VkResult::ErrorMemoryMapFailed; // Ring-3 must map via VkMapMemoryUse
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const u32 mslot = SlotOf(mem, kMemoryBase);
    if (!PoolIsLiveForCaller(g_memory_pool, mslot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    auto& rec = g_memory_data[mslot];
    if (rec.retiring || rec.owner_pid != 0 || !rec.host_visible || rec.host_ptr == nullptr || offset >= rec.size)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorMemoryMapFailed;
    }
    ++rec.map_count;
    ++g_memory_maps;
    void* ptr = static_cast<u8*>(rec.host_ptr) + offset;
    sync::SpinLockRelease(g_vk_lock, flags);
    *out_ptr = ptr;
    return VkResult::Success;
}

VkResult VkMapMemoryUser(VkDevice dev, VkDeviceMemory mem, u64* out_user_va)
{
    if (out_user_va == nullptr || !HandleInRange(dev, kDeviceBase) || !HandleInRange(mem, kMemoryBase))
        return VkResult::ErrorInitializationFailed;
    core::Process* caller = core::CurrentProcess();
    if (caller == nullptr || caller->pid == 0 || caller->as == nullptr)
        return VkResult::ErrorMemoryMapFailed;
    const u64 pid = caller->pid;

    mm::PhysAddr* frames = nullptr;
    u64 page_count = 0;
    u64 map_gen = 0;
    u32 mslot = SlotOf(mem, kMemoryBase);
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), pid))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        if (!PoolIsLiveForCaller(g_memory_pool, mslot, pid))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        auto& rec = g_memory_data[mslot];
        if (rec.retiring || !rec.host_visible || !rec.contiguous_frames_backed || rec.frame_list == nullptr ||
            rec.page_count == 0 || rec.page_count > mm::kMaxBorrowedRangePages)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorMemoryMapFailed;
        }
        if (rec.map_in_flight || rec.unmap_in_flight)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorMemoryMapFailed;
        }
        if (rec.mapped_as == caller->as && rec.user_mapped_va != 0)
        {
            ++rec.map_count;
            ++g_memory_maps;
            const u64 existing_va = rec.user_mapped_va;
            sync::SpinLockRelease(g_vk_lock, flags);
            *out_user_va = existing_va;
            return VkResult::Success;
        }
        rec.map_in_flight = true;
        frames = rec.frame_list;
        page_count = rec.page_count;
        map_gen = rec.generation;
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    const u64 map_bytes = page_count * mm::kPageSize;
    u64 base_va = 0;
    bool mapped = false;
    {
        core::ScopedProcessVmTransaction vm_tx(caller);
        if (core::ProcessReserveMmapRange(caller, map_bytes, &base_va) && mm::IsUserAddressRange(base_va, map_bytes))
        {
            constexpr u64 kUserMemFlags = mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute;
            mapped = mm::AddressSpaceMapBorrowedRange(caller->as, base_va, frames, page_count, kUserMemFlags);
        }
    }

    MemoryTeardownPayload retired_td{};
    bool ok = false;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        auto& rec = g_memory_data[mslot];
        rec.map_in_flight = false;
        if (mapped && PoolIsLive(g_memory_pool, mslot) && rec.generation == map_gen && !rec.retiring)
        {
            rec.mapped_as = caller->as;
            rec.user_mapped_va = base_va;
            ++rec.map_count;
            ++g_memory_maps;
            ok = true;
        }
        else
        {
            if (mapped && PoolIsLive(g_memory_pool, mslot) && rec.generation == map_gen)
            {
                rec.mapped_as = caller->as;
                rec.user_mapped_va = base_va;
            }
            if (PoolIsLive(g_memory_pool, mslot) && rec.generation == map_gen && rec.retiring &&
                MemoryCanFinalizeLocked(rec))
            {
                retired_td = BeginMemoryTeardownLocked(mslot);
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    (void)FinishMemoryTeardown(retired_td);
    if (!ok)
        return VkResult::ErrorMemoryMapFailed;
    *out_user_va = base_va;
    return VkResult::Success;
}

void VkUnmapMemory(VkDevice dev, VkDeviceMemory mem)
{
    (void)dev;
    if (mem == 0 || !HandleInRange(mem, kMemoryBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const u32 slot = SlotOf(mem, kMemoryBase);

    mm::AddressSpace* unmap_as = nullptr;
    u64 unmap_va = 0;
    mm::PhysAddr* frames = nullptr;
    u64 pages = 0;
    u64 gen = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (!PoolIsLiveForCaller(g_memory_pool, slot, caller))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return;
        }
        auto& rec = g_memory_data[slot];
        if (rec.map_count > 0)
            --rec.map_count;
        if (rec.map_count == 0 && rec.mapped_as != nullptr && rec.user_mapped_va != 0 && !rec.unmap_in_flight &&
            !rec.map_in_flight)
        {
            rec.unmap_in_flight = true;
            unmap_as = rec.mapped_as;
            unmap_va = rec.user_mapped_va;
            frames = rec.frame_list;
            pages = rec.page_count;
            gen = rec.generation;
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    if (unmap_as == nullptr || unmap_va == 0 || frames == nullptr || pages == 0)
        return;

    bool unmapped = false;
    core::Process* cur = core::CurrentProcess();
    if (cur != nullptr && cur->as == unmap_as)
    {
        core::ScopedProcessVmTransaction vm_tx(cur);
        unmapped = mm::AddressSpaceUnmapBorrowedRangeExpected(unmap_as, unmap_va, frames, pages);
    }
    else
    {
        unmapped = mm::AddressSpaceUnmapBorrowedRangeExpected(unmap_as, unmap_va, frames, pages);
    }

    MemoryTeardownPayload retired_td{};
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (PoolIsLive(g_memory_pool, slot) && g_memory_data[slot].generation == gen)
        {
            auto& rec = g_memory_data[slot];
            rec.unmap_in_flight = false;
            if (unmapped)
            {
                rec.mapped_as = nullptr;
                rec.user_mapped_va = 0;
            }
            if (rec.retiring && MemoryCanFinalizeLocked(rec) && unmapped)
                retired_td = BeginMemoryTeardownLocked(slot);
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    (void)FinishMemoryTeardown(retired_td);
}

VkResult VkFlushMappedMemoryRanges(VkDevice dev, u32 count, const VkDeviceMemory* mems)
{
    (void)dev;
    (void)count;
    (void)mems;
    return VkResult::Success;
}

VkResult VkInvalidateMappedMemoryRanges(VkDevice dev, u32 count, const VkDeviceMemory* mems)
{
    (void)dev;
    (void)count;
    (void)mems;
    return VkResult::Success;
}

VkResult VkCreateBuffer(VkDevice dev, u64 size, VkBuffer* out)
{
    if (!HandleInRange(dev, kDeviceBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_buffer_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_buffer_data[slot] = BufferRecord{};
    g_buffer_data[slot].size = size;
    const VkBuffer handle = HandleFor(kBufferBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyBuffer(VkDevice dev, VkBuffer buf)
{
    (void)dev;
    if (buf == 0 || !HandleInRange(buf, kBufferBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(buf, kBufferBase);
    if (PoolIsLiveForCaller(g_buffer_pool, slot, caller))
    {
        g_buffer_data[slot] = BufferRecord{};
        (void)PoolFree(g_buffer_pool, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkBindBufferMemory(VkDevice dev, VkBuffer buf, VkDeviceMemory mem, u64 offset)
{
    (void)dev;
    if (!HandleInRange(buf, kBufferBase) || !HandleInRange(mem, kMemoryBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 bslot = SlotOf(buf, kBufferBase);
    const u32 mslot = SlotOf(mem, kMemoryBase);
    if (!PoolIsLiveForCaller(g_buffer_pool, bslot, caller) || !PoolIsLiveForCaller(g_memory_pool, mslot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    auto& buf_rec = g_buffer_data[bslot];
    const auto& mem_rec = g_memory_data[mslot];
    if (buf_rec.memory_bound || mem_rec.retiring || offset > mem_rec.size || buf_rec.size > mem_rec.size - offset)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    buf_rec.memory_bound = true;
    buf_rec.bound_memory = mem;
    buf_rec.backing_offset = offset;
    buf_rec.backing = (mem_rec.host_ptr != nullptr) ? static_cast<u8*>(mem_rec.host_ptr) + offset : nullptr;
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkCreateImageWithFormat(VkDevice dev, VkExtent3D extent, u32 format, u32 flags, VkImage* out)
{
    LogOnce(EpCreateImage, "vkCreateImage");
    if (!HandleInRange(dev, kDeviceBase))
        return VkResult::ErrorInitializationFailed;
    constexpr u32 kMaxImageDim = 16384;
    if (extent.width == 0 || extent.width > kMaxImageDim || extent.height == 0 || extent.height > kMaxImageDim ||
        extent.depth == 0 || extent.depth > 1)
    {
        return VkResult::ErrorInitializationFailed;
    }
    if (!IsRecognisedImageFormat(format))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    if (caller != 0)
        flags &= ~kImageScanoutBacked;
    const sync::IrqFlags lflags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, lflags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_image_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, lflags);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_image_data[slot] = ImageRecord{};
    g_image_data[slot].extent = extent;
    g_image_data[slot].format = format;
    g_image_data[slot].flags = flags;
    const VkImage handle = HandleFor(kImageBase, slot);
    sync::SpinLockRelease(g_vk_lock, lflags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

VkResult VkCreateImage(VkDevice dev, VkExtent3D extent, u32 flags, VkImage* out)
{
    return VkCreateImageWithFormat(dev, extent, /*format=*/0u, flags, out);
}

void VkDestroyImage(VkDevice dev, VkImage img)
{
    (void)dev;
    if (img == 0 || !HandleInRange(img, kImageBase))
        return;
    const u64 caller = CurrentOwnerPid();
    u16* depth_to_free = nullptr;
    u8* stencil_to_free = nullptr;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        const u32 slot = SlotOf(img, kImageBase);
        if (PoolIsLiveForCaller(g_image_pool, slot, caller))
        {
            // Detach keyed depth & stencil entries BEFORE freeing the image
            // slot so a concurrently recycled slot can never alias them.
            depth_to_free = DepthSurfaceDetachLocked(img);
            stencil_to_free = StencilSurfaceDetachLocked(img);
            g_image_data[slot] = ImageRecord{};
            (void)PoolFree(g_image_pool, slot);
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (depth_to_free != nullptr)
        mm::KFree(depth_to_free);
    if (stencil_to_free != nullptr)
        mm::KFree(stencil_to_free);
}

VkResult VkBindImageMemory(VkDevice dev, VkImage img, VkDeviceMemory mem, u64 offset)
{
    (void)dev;
    if (!HandleInRange(img, kImageBase) || !HandleInRange(mem, kMemoryBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 islot = SlotOf(img, kImageBase);
    const u32 mslot = SlotOf(mem, kMemoryBase);
    if (!PoolIsLiveForCaller(g_image_pool, islot, caller) || !PoolIsLiveForCaller(g_memory_pool, mslot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    auto& img_rec = g_image_data[islot];
    const auto& mem_rec = g_memory_data[mslot];
    const u64 required =
        static_cast<u64>(img_rec.extent.width) * img_rec.extent.height * BytesPerTexelForFormat(img_rec.format);
    if (img_rec.memory_bound || mem_rec.retiring || offset > mem_rec.size || required > mem_rec.size - offset)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    img_rec.memory_bound = true;
    img_rec.bound_memory = mem;
    img_rec.backing_offset = offset;
    if (mem_rec.host_visible && mem_rec.host_ptr != nullptr)
        img_rec.backing = static_cast<u8*>(mem_rec.host_ptr) + offset;
    else
        img_rec.backing = nullptr;
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkCreateImageView(VkDevice dev, VkImage img, VkImageView* out)
{
    if (!HandleInRange(dev, kDeviceBase) || !HandleInRange(img, kImageBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller) ||
        !PoolIsLiveForCaller(g_image_pool, SlotOf(img, kImageBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_imageview_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_imageview_data[slot].image = img;
    const VkImageView handle = HandleFor(kImageViewBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyImageView(VkDevice dev, VkImageView view)
{
    (void)dev;
    if (view == 0 || !HandleInRange(view, kImageViewBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(view, kImageViewBase);
    if (PoolIsLiveForCaller(g_imageview_pool, slot, caller))
    {
        g_imageview_data[slot] = ImageViewRecord{};
        (void)PoolFree(g_imageview_pool, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

// -------------------------------------------------------------------
// Render pass + framebuffer.
// -------------------------------------------------------------------

VkResult VkCreateRenderPass(VkDevice dev, VkRenderPass* out)
{
    if (!HandleInRange(dev, kDeviceBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_renderpass_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    const VkRenderPass handle = HandleFor(kRenderPassBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyRenderPass(VkDevice dev, VkRenderPass rp)
{
    (void)dev;
    if (rp == 0 || !HandleInRange(rp, kRenderPassBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(rp, kRenderPassBase);
    if (PoolIsLiveForCaller(g_renderpass_pool, slot, caller))
        (void)PoolFree(g_renderpass_pool, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkCreateFramebuffer(VkDevice dev, VkRenderPass rp, VkImageView attachment, VkExtent2D extent,
                             VkFramebuffer* out)
{
    (void)extent;
    if (!HandleInRange(dev, kDeviceBase) || !HandleInRange(rp, kRenderPassBase) ||
        !HandleInRange(attachment, kImageViewBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller) ||
        !PoolIsLiveForCaller(g_renderpass_pool, SlotOf(rp, kRenderPassBase), caller) ||
        !PoolIsLiveForCaller(g_imageview_pool, SlotOf(attachment, kImageViewBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_framebuffer_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_framebuffer_data[slot].attachment = attachment;
    const VkFramebuffer handle = HandleFor(kFramebufferBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyFramebuffer(VkDevice dev, VkFramebuffer fb)
{
    (void)dev;
    if (fb == 0 || !HandleInRange(fb, kFramebufferBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(fb, kFramebufferBase);
    if (PoolIsLiveForCaller(g_framebuffer_pool, slot, caller))
    {
        g_framebuffer_data[slot] = FramebufferRecord{};
        (void)PoolFree(g_framebuffer_pool, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

// -------------------------------------------------------------------
// Shader module + pipeline.
// -------------------------------------------------------------------

namespace internal
{

// SPIR-V opcodes we recognise.  Full opcode table is huge — only
// the instructions whose presence is interesting for v1
// diagnostics are listed.  Reference: SPIR-V 1.6 spec § 3.37.
constexpr u16 kOpSource = 3;
constexpr u16 kOpName = 5;
constexpr u16 kOpMemoryModel = 14;
constexpr u16 kOpEntryPoint = 15;
constexpr u16 kOpExecutionMode = 16;
constexpr u16 kOpCapability = 17;
constexpr u16 kOpDecorate = 71;
constexpr u16 kOpMemberDecorate = 72;

ShaderModuleInfo ParseSpirv(const u32* code, u64 byte_size)
{
    ShaderModuleInfo info{};
    if (code == nullptr || byte_size < 5u * 4u || (byte_size & 3u) != 0u)
        return info;
    if (code[0] != 0x07230203u)
        return info;

    info.word_count = static_cast<u32>(byte_size / 4u);
    info.generator = code[2];
    info.bound = code[3];

    u32 i = 5; // skip 5-word heade
    while (i < info.word_count)
    {
        const u32 instr = code[i];
        const u32 wc = instr >> 16;
        const u16 op = static_cast<u16>(instr & 0xFFFFu);
        if (wc == 0 || i + wc > info.word_count)
            return info; // malformed — leave info.valid == false
        switch (op)
        {
        case kOpEntryPoint:
            ++info.entry_point_count;
            // First entry point's execution model + name fed back
            // for diagnostics.  Layout: [instr][model][id][name...].
            if (info.entry_point_count == 1 && wc >= 4)
            {
                info.first_execution_model = code[i + 1];
                const u32 name_words = wc - 3;
                const u32 name_max_bytes = name_words * 4u;
                const auto* name_bytes = reinterpret_cast<const char*>(&code[i + 3]);
                u32 j = 0;
                const u32 cap = kMaxEntryPointName - 1;
                while (j < name_max_bytes && j < cap && name_bytes[j] != '\0')
                {
                    info.first_entry_name[j] = name_bytes[j];
                    ++j;
                }
                info.first_entry_name[j] = '\0';
            }
            break;
        case kOpExecutionMode:
            ++info.execution_mode_count;
            break;
        case kOpCapability:
            ++info.capability_count;
            break;
        case kOpDecorate:
        case kOpMemberDecorate:
            ++info.decoration_count;
            break;
        case kOpSource:
        case kOpName:
        case kOpMemoryModel:
        default:
            // Recognised but uncounted — instruction stream still
            // advances by `wc` words.
            break;
        }
        i += wc;
    }
    info.valid = true;
    return info;
}

// Would one more shader module charging `charge` bytes fit the quotas of
// `owner`? Pid 0 (kernel-internal callers) is uncharged. Caller holds
// g_vk_lock; O(kPoolCapacity) scan, no allocation. Modules parked in
// `pending_destroy` (still pinned by a pipeline) keep counting: their
// memory is still held.
bool ShaderChargeFitsLocked(u64 owner, u64 charge)
{
    if (owner == 0)
        return true;
    u32 owner_modules = 0;
    u64 owner_bytes = 0;
    u64 user_bytes = 0;
    for (u32 s = 0; s < kPoolCapacity; ++s)
    {
        if (!PoolIsLive(g_shader_pool, s) || g_shader_pool.owner_pid[s] == 0)
            continue;
        user_bytes += g_shader_data[s].charged_bytes;
        if (g_shader_pool.owner_pid[s] == owner)
        {
            ++owner_modules;
            owner_bytes += g_shader_data[s].charged_bytes;
        }
    }
    return owner_modules < kMaxShaderModulesPerProcess && charge <= kMaxShaderBytesPerProcess &&
           owner_bytes <= kMaxShaderBytesPerProcess - charge && user_bytes <= kMaxShaderBytesGlobal - charge;
}

} // namespace internal

VkResult VkCreateShaderModule(VkDevice dev, const u32* code, u64 code_size_bytes, VkShaderModule* out)
{
    LogOnce(EpCreateShaderModule, "vkCreateShaderModule");
    if (!HandleInRange(dev, kDeviceBase))
        return VkResult::ErrorInitializationFailed;
    constexpr u64 kMaxShaderModuleBytes = 1024ull * 1024;
    if (code == nullptr || code_size_bytes < 4 || (code_size_bytes & 3u) != 0 ||
        code_size_bytes > kMaxShaderModuleBytes || code[0] != 0x07230203u)
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        ++g_invalid_spirv_rejections;
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInvalidShaderNV;
    }

    const u64 caller = CurrentOwnerPid();
    // Quota pre-check before any KMalloc, against the worst-case charge
    // (code copy + Program). Re-checked with the real charge under the
    // same lock hold that allocates the slot, below.
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        const bool fits = ShaderChargeFitsLocked(caller, code_size_bytes + sizeof(spirv::Program));
        sync::SpinLockRelease(g_vk_lock, flags);
        if (!fits)
            return VkResult::ErrorOutOfHostMemory;
    }

    const ShaderModuleInfo info = ParseSpirv(code, code_size_bytes);
    u32* code_copy = nullptr;
    u64 code_words = 0;
    spirv::Program* built_prog = nullptr;
    bool build_failed = false;

    if (info.valid)
    {
        const u64 words = code_size_bytes / 4u;
        void* copy = mm::KMalloc(words * 4u);
        if (copy != nullptr)
        {
            code_copy = static_cast<u32*>(copy);
            for (u64 i = 0; i < words; ++i)
                code_copy[i] = code[i];
            code_words = words;
            void* prog_mem = mm::KMalloc(sizeof(spirv::Program));
            if (prog_mem != nullptr)
            {
                auto* prog = static_cast<spirv::Program*>(prog_mem);
                if (spirv::Parse(code_copy, static_cast<u32>(words), prog))
                    built_prog = prog;
                else
                {
                    mm::KFree(prog_mem);
                    build_failed = true;
                }
            }
        }
    }
    // The code copy only backs a built Program (`Program::words` borrows
    // it); without one it is dead weight in the kernel heap.
    if (built_prog == nullptr && code_copy != nullptr)
    {
        mm::KFree(code_copy);
        code_copy = nullptr;
        code_words = 0;
    }
    const u64 charge = code_words * 4u + ((built_prog != nullptr) ? sizeof(spirv::Program) : 0u);

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        if (built_prog != nullptr)
            mm::KFree(built_prog);
        if (code_copy != nullptr)
            mm::KFree(code_copy);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    u32 gen = 0;
    if (!ShaderChargeFitsLocked(caller, charge) || !ShaderAllocSlotLocked(caller, &slot, &gen))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        if (built_prog != nullptr)
            mm::KFree(built_prog);
        if (code_copy != nullptr)
            mm::KFree(code_copy);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_shader_data[slot] = ShaderRecord{};
    g_shader_data[slot].byte_size = code_size_bytes;
    g_shader_data[slot].info = info;
    g_shader_data[slot].code_copy = code_copy;
    g_shader_data[slot].code_word_count = code_words;
    g_shader_data[slot].spirv_program = built_prog;
    g_shader_data[slot].charged_bytes = charge;
    g_shader_data[slot].owner_pid = caller;
    g_shader_data[slot].generation = gen;
    if (info.valid)
    {
        ++g_spirv_modules_parsed;
        g_spirv_entry_points_seen += info.entry_point_count;
        g_spirv_capabilities_seen += info.capability_count;
        g_spirv_decorations_seen += info.decoration_count;
        g_spirv_execution_modes_seen += info.execution_mode_count;
        if (built_prog != nullptr)
            ++g_spirv_programs_built;
        else if (build_failed)
            ++g_spirv_program_build_failures;
    }
    const VkShaderModule handle = ShaderHandleFor(slot, gen);
    sync::SpinLockRelease(g_vk_lock, flags);

    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

VkResult VkGetShaderModuleInfoDuet(VkShaderModule module, ShaderModuleInfo* out)
{
    if (out == nullptr || !ShaderHandleDecode(module, nullptr, nullptr))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 slot = 0;
    if (!ShaderSlotLiveForCallerLocked(module, caller, &slot))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    *out = g_shader_data[slot].info;
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

void VkDestroyShaderModule(VkDevice dev, VkShaderModule module)
{
    (void)dev;
    if (module == 0 || !ShaderHandleDecode(module, nullptr, nullptr))
        return;
    const u64 caller = CurrentOwnerPid();
    ShaderTeardownPayload td{};
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        u32 slot = 0;
        if (!ShaderSlotLiveForCallerLocked(module, caller, &slot))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return;
        }
        auto& rec = g_shader_data[slot];
        if (!ShaderCanFinalizeLocked(rec))
        {
            rec.pending_destroy = true;
            if (rec.pipeline_pins == 0)
                g_shader_pool.owner_pid[slot] = 0;
        }
        else
        {
            td.prog = rec.spirv_program;
            td.code_copy = rec.code_copy;
            rec = ShaderRecord{};
            (void)PoolFree(g_shader_pool, slot);
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (td.prog != nullptr)
        mm::KFree(td.prog);
    if (td.code_copy != nullptr)
        mm::KFree(td.code_copy);
}

VkResult VkCreatePipelineLayout(VkDevice dev, VkPipelineLayout* out)
{
    if (!HandleInRange(dev, kDeviceBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_pipelinelayout_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    const VkPipelineLayout handle = HandleFor(kPipelineLayoutBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyPipelineLayout(VkDevice dev, VkPipelineLayout layout)
{
    (void)dev;
    if (layout == 0 || !HandleInRange(layout, kPipelineLayoutBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(layout, kPipelineLayoutBase);
    if (PoolIsLiveForCaller(g_pipelinelayout_pool, slot, caller))
        (void)PoolFree(g_pipelinelayout_pool, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkCreateGraphicsPipeline(VkDevice dev, VkPipelineLayout layout, VkShaderModule vs, VkShaderModule fs,
                                  VkPipeline* out)
{
    LogOnce(EpCreateGraphicsPipeline, "vkCreateGraphicsPipelines");
    if (!HandleInRange(dev, kDeviceBase) || !HandleInRange(layout, kPipelineLayoutBase) ||
        !ShaderHandleDecode(vs, nullptr, nullptr) || !ShaderHandleDecode(fs, nullptr, nullptr))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 vs_slot = 0;
    u32 fs_slot = 0;
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller) ||
        !PoolIsLiveForCaller(g_pipelinelayout_pool, SlotOf(layout, kPipelineLayoutBase), caller) ||
        !ShaderSlotLiveForCallerLocked(vs, caller, &vs_slot) || !ShaderSlotLiveForCallerLocked(fs, caller, &fs_slot))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    u32 gen = 0;
    if (!PipelineAllocSlotLocked(caller, &slot, &gen))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    ++g_shader_data[vs_slot].pipeline_pins;
    ++g_shader_data[fs_slot].pipeline_pins;
    g_pipeline_data[slot] = PipelineRecord{};
    g_pipeline_data[slot].vertex_shader = vs;
    g_pipeline_data[slot].fragment_shader = fs;
    g_pipeline_data[slot].compute_shader = 0;
    g_pipeline_data[slot].generation = gen;
    const VkPipeline handle = PipelineHandleFor(slot, gen);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

VkResult VkCreateComputePipeline(VkDevice dev, VkPipelineLayout layout, VkShaderModule cs, VkPipeline* out)
{
    if (!HandleInRange(dev, kDeviceBase) || !HandleInRange(layout, kPipelineLayoutBase) ||
        !ShaderHandleDecode(cs, nullptr, nullptr))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 cs_slot = 0;
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller) ||
        !PoolIsLiveForCaller(g_pipelinelayout_pool, SlotOf(layout, kPipelineLayoutBase), caller) ||
        !ShaderSlotLiveForCallerLocked(cs, caller, &cs_slot))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    u32 gen = 0;
    if (!PipelineAllocSlotLocked(caller, &slot, &gen))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    ++g_shader_data[cs_slot].pipeline_pins;
    g_pipeline_data[slot] = PipelineRecord{};
    g_pipeline_data[slot].vertex_shader = 0;
    g_pipeline_data[slot].fragment_shader = 0;
    g_pipeline_data[slot].compute_shader = cs;
    g_pipeline_data[slot].generation = gen;
    const VkPipeline handle = PipelineHandleFor(slot, gen);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

VkResult VkSetVertexInputDuet(VkPipeline pipe, const VkVertexBindingDuet* bindings, u32 binding_count,
                              const VkVertexAttributeDuet* attributes, u32 attribute_count)
{
    if (!PipelineHandleDecode(pipe, nullptr, nullptr))
        return VkResult::ErrorInitializationFailed;
    if ((binding_count > 0 && bindings == nullptr) || (attribute_count > 0 && attributes == nullptr))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 slot = 0;
    if (!PipelineSlotLiveForCallerLocked(pipe, caller, &slot))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const u32 nb = (binding_count < kMaxVertexBindings) ? binding_count : kMaxVertexBindings;
    const u32 na = (attribute_count < kMaxVertexAttributes) ? attribute_count : kMaxVertexAttributes;
    g_pipeline_data[slot].vertex_binding_count = nb;
    g_pipeline_data[slot].vertex_attribute_count = na;
    for (u32 i = 0; i < nb; ++i)
        g_pipeline_data[slot].vertex_bindings[i] = bindings[i];
    for (u32 i = 0; i < na; ++i)
        g_pipeline_data[slot].vertex_attributes[i] = attributes[i];
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

namespace
{

bool StencilFaceSupported(const VkPipelineStencilFaceDuet& f)
{
    return vk_depth::IsValidStencilOp(f.fail_op) && vk_depth::IsValidStencilOp(f.pass_op) &&
           vk_depth::IsValidStencilOp(f.depth_fail_op) && f.compare_op <= 7u;
}

// Every number that the replay later uses without looking again.
bool PipelineStateSupported(const VkPipelineStateDuet& s)
{
    if (s.size != sizeof(VkPipelineStateDuet) || (s.flags & ~kPipelineKnownFlags) != 0u)
        return false;
    // Triangle list, strip, fan. Points and lines have no shader rasterizer yet.
    if (s.topology < 3u || s.topology > 5u)
        return false;
    if ((s.flags & kPipelinePrimitiveRestart) != 0u && s.topology == 3u)
        return false;
    if (s.cull_mode > 3u || s.front_face > 1u)
        return false;
    if ((s.flags & kPipelineDepthTest) != 0u && s.depth_compare > 7u)
        return false;
    if ((s.flags & kPipelineStencilTest) != 0u &&
        (!StencilFaceSupported(s.stencil_front) || !StencilFaceSupported(s.stencil_back)))
        return false;
    if ((s.flags & kPipelineBlend) != 0u &&
        (!vk_depth::IsValidBlendFactor(s.src_color_factor) || !vk_depth::IsValidBlendFactor(s.dst_color_factor) ||
         !vk_depth::IsValidBlendFactor(s.src_alpha_factor) || !vk_depth::IsValidBlendFactor(s.dst_alpha_factor) ||
         !vk_depth::IsValidBlendOp(s.color_blend_op) || !vk_depth::IsValidBlendOp(s.alpha_blend_op)))
        return false;
    if (s.color_write_mask > 0xFu)
        return false;
    if ((s.flags & (kPipelineDynamicViewport | kPipelineRasterDiscard)) == 0u && !ViewportDrawable(s.viewport))
        return false;
    if (s.binding_count > kMaxVertexBindings || s.attribute_count > kMaxVertexAttributes)
        return false;
    for (u32 i = 0; i < s.binding_count; ++i)
    {
        if (s.bindings[i].binding >= RasterState::kMaxVbBindings || s.bindings[i].input_rate > 1u)
            return false;
    }
    for (u32 i = 0; i < s.attribute_count; ++i)
    {
        VkVertexAttributeDuet unused{};
        if (s.attributes[i].binding >= RasterState::kMaxVbBindings ||
            !VertexFormatFromVulkan(s.attributes[i].format, &unused))
            return false;
    }
    return true;
}

vk_depth::StencilOpState StencilStateFrom(const VkPipelineStencilFaceDuet& f)
{
    vk_depth::StencilOpState out{};
    out.fail_op = static_cast<vk_depth::VkStencilOp>(f.fail_op);
    out.pass_op = static_cast<vk_depth::VkStencilOp>(f.pass_op);
    out.depth_fail_op = static_cast<vk_depth::VkStencilOp>(f.depth_fail_op);
    out.compare_op = static_cast<vk_depth::VkCompareOp>(f.compare_op);
    out.compare_mask = f.compare_mask;
    out.write_mask = f.write_mask;
    out.reference = f.reference;
    return out;
}

void ApplyScissor(RasterState& st, const VkRect2D& rect)
{
    st.scissor = rect;
    st.scissor_is_empty = (rect.extent.width == 0u || rect.extent.height == 0u);
    st.has_scissor = !st.scissor_is_empty;
}

// Binding a pipeline with fixed state replaces all of it. `s` passed
// PipelineStateSupported.
void ApplyPipelineState(RasterState& st, const VkPipelineStateDuet& s)
{
    st.vulkan_rules = true;
    st.raster_discard = (s.flags & kPipelineRasterDiscard) != 0u;
    st.primitive_restart = (s.flags & kPipelinePrimitiveRestart) != 0u;
    st.topology = s.topology;
    st.cull_mode = s.cull_mode;
    st.front_face = FrontFaceFromVulkan(s.front_face);
    st.depth_test = (s.flags & kPipelineDepthTest) != 0u;
    // As in Vulkan, nothing is written while the test is off.
    st.depth_write = st.depth_test && (s.flags & kPipelineDepthWrite) != 0u;
    st.depth_compare = s.depth_compare;
    st.stencil_test = (s.flags & kPipelineStencilTest) != 0u;
    st.stencil_front = StencilStateFrom(s.stencil_front);
    st.stencil_back = StencilStateFrom(s.stencil_back);
    st.blend_enable = false;
    st.color_blend.enable = (s.flags & kPipelineBlend) != 0u;
    st.color_blend.src_color_factor = static_cast<vk_depth::VkBlendFactor>(s.src_color_factor);
    st.color_blend.dst_color_factor = static_cast<vk_depth::VkBlendFactor>(s.dst_color_factor);
    st.color_blend.color_blend_op = static_cast<vk_depth::VkBlendOp>(s.color_blend_op);
    st.color_blend.src_alpha_factor = static_cast<vk_depth::VkBlendFactor>(s.src_alpha_factor);
    st.color_blend.dst_alpha_factor = static_cast<vk_depth::VkBlendFactor>(s.dst_alpha_factor);
    st.color_blend.alpha_blend_op = static_cast<vk_depth::VkBlendOp>(s.alpha_blend_op);
    st.color_blend.color_write_mask = static_cast<u8>(s.color_write_mask);
    if ((s.flags & kPipelineDynamicViewport) == 0u)
    {
        st.viewport = s.viewport;
        st.has_viewport = true;
    }
    if ((s.flags & kPipelineDynamicScissor) == 0u)
        ApplyScissor(st, VkRect2D{{s.scissor_x, s.scissor_y}, {s.scissor_width, s.scissor_height}});
}

void ReplayBindPipeline(RasterState& st, VkPipeline pipe, u64 owner_pid)
{
    st.bound_pipeline = pipe;
    st.vulkan_rules = false;
    st.raster_discard = false;
    st.primitive_restart = false;
    VkPipelineStateDuet state{};
    bool fixed = false;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        u32 slot = 0;
        if (PipelineSlotLiveForCallerLocked(pipe, owner_pid, &slot) && g_pipeline_data[slot].has_fixed_state)
        {
            state = g_pipeline_data[slot].fixed_state;
            fixed = true;
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (fixed)
        ApplyPipelineState(st, state);
}

} // namespace

VkResult VkSetPipelineStateDuet(VkPipeline pipe, const VkPipelineStateDuet& state)
{
    if (!PipelineStateSupported(state))
        return VkResult::ErrorFeatureNotPresent;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 slot = 0;
    if (!PipelineSlotLiveForCallerLocked(pipe, caller, &slot) || g_pipeline_data[slot].compute_shader != 0)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    PipelineRecord& rec = g_pipeline_data[slot];
    rec.vertex_binding_count = state.binding_count;
    for (u32 i = 0; i < state.binding_count; ++i)
        rec.vertex_bindings[i] =
            VkVertexBindingDuet{state.bindings[i].binding, state.bindings[i].stride, state.bindings[i].input_rate};
    rec.vertex_attribute_count = state.attribute_count;
    for (u32 i = 0; i < state.attribute_count; ++i)
    {
        VkVertexAttributeDuet& a = rec.vertex_attributes[i];
        (void)VertexFormatFromVulkan(state.attributes[i].format, &a);
        a.location = state.attributes[i].location;
        a.binding = state.attributes[i].binding;
        a.offset_bytes = state.attributes[i].offset;
    }
    rec.fixed_state = state;
    rec.has_fixed_state = true;
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

void VkDestroyPipeline(VkDevice dev, VkPipeline pipe)
{
    (void)dev;
    if (pipe == 0 || !PipelineHandleDecode(pipe, nullptr, nullptr))
        return;
    const u64 caller = CurrentOwnerPid();
    ShaderTeardownPayload tds[3]{};
    u32 td_count = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        u32 slot = 0;
        if (PipelineSlotLiveForCallerLocked(pipe, caller, &slot))
        {
            const VkShaderModule mods[3] = {g_pipeline_data[slot].vertex_shader, g_pipeline_data[slot].fragment_shader,
                                            g_pipeline_data[slot].compute_shader};
            g_pipeline_data[slot] = PipelineRecord{};
            (void)PoolFree(g_pipeline_pool, slot);
            for (u32 i = 0; i < 3; ++i)
            {
                u32 s = 0;
                u32 sgen = 0;
                if (mods[i] == 0 || !ShaderHandleDecode(mods[i], &s, &sgen))
                    continue;
                if (!PoolIsLive(g_shader_pool, s) || g_shader_data[s].generation != sgen)
                    continue;
                auto& srec = g_shader_data[s];
                if (srec.pipeline_pins > 0)
                    --srec.pipeline_pins;
                if (srec.pending_destroy && srec.pipeline_pins == 0)
                {
                    if (ShaderCanFinalizeLocked(srec))
                    {
                        tds[td_count++] = ShaderTeardownPayload{srec.spirv_program, srec.code_copy};
                        srec = ShaderRecord{};
                        (void)PoolFree(g_shader_pool, s);
                    }
                    else
                    {
                        g_shader_pool.owner_pid[s] = 0;
                    }
                }
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    for (u32 i = 0; i < td_count; ++i)
    {
        if (tds[i].prog != nullptr)
            mm::KFree(tds[i].prog);
        if (tds[i].code_copy != nullptr)
            mm::KFree(tds[i].code_copy);
    }
}

// -------------------------------------------------------------------
// Memory requirements + buffer device address.
// -------------------------------------------------------------------

VkResult VkGetBufferMemoryRequirements(VkDevice dev, VkBuffer buffer, VkMemoryRequirements* out)
{
    (void)dev;
    if (out == nullptr || !HandleInRange(buffer, kBufferBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(buffer, kBufferBase);
    if (!PoolIsLiveForCaller(g_buffer_pool, slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const u64 bsize = g_buffer_data[slot].size;
    sync::SpinLockRelease(g_vk_lock, flags);
    *out = VkMemoryRequirements{};
    out->size = bsize;
    out->alignment = 256;
    out->memoryTypeBits = 0x3;
    return VkResult::Success;
}

VkResult VkGetImageMemoryRequirements(VkDevice dev, VkImage image, VkMemoryRequirements* out)
{
    (void)dev;
    if (out == nullptr || !HandleInRange(image, kImageBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(image, kImageBase);
    if (!PoolIsLiveForCaller(g_image_pool, slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const auto img = g_image_data[slot];
    sync::SpinLockRelease(g_vk_lock, flags);
    *out = VkMemoryRequirements{};
    out->size = static_cast<u64>(img.extent.width) * img.extent.height * BytesPerTexelForFormat(img.format);
    out->alignment = 4096;
    out->memoryTypeBits = 0x3;
    return VkResult::Success;
}

VkResult VkGetDeviceMemoryCommitment(VkDevice dev, VkDeviceMemory mem, u64* committed)
{
    (void)dev;
    if (committed == nullptr || !HandleInRange(mem, kMemoryBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(mem, kMemoryBase);
    if (!PoolIsLiveForCaller(g_memory_pool, slot, caller) || g_memory_data[slot].retiring)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const auto& rec = g_memory_data[slot];
    const u64 bytes = (rec.host_ptr != nullptr) ? rec.size : 0;
    sync::SpinLockRelease(g_vk_lock, flags);
    *committed = bytes;
    return VkResult::Success;
}

u64 VkGetBufferDeviceAddress(VkDevice dev, VkBuffer buffer)
{
    (void)dev;
    const u64 caller = CurrentOwnerPid();
    if (caller != 0 || !HandleInRange(buffer, kBufferBase))
        return 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(buffer, kBufferBase);
    u64 addr = 0;
    if (PoolIsLiveForCaller(g_buffer_pool, slot, caller))
        addr = reinterpret_cast<u64>(g_buffer_data[slot].backing);
    sync::SpinLockRelease(g_vk_lock, flags);
    return addr;
}

// -------------------------------------------------------------------
// Dynamic rendering.
// -------------------------------------------------------------------

VkResult VkCmdBeginRendering(VkCommandBuffer cb, VkRect2D render_area, u32 color_attachment_count,
                             const VkRenderingAttachmentInfo* color_attachments)
{
    (void)render_area;
    if (color_attachment_count > 0 && color_attachments == nullptr)
        return VkResult::ErrorInitializationFailed;
    CmdRecord op{};
    op.op = CmdOp::BeginRendering;
    if (color_attachment_count > 0)
    {
        const auto& a = color_attachments[0];
        const u64 caller = CurrentOwnerPid();
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (HandleInRange(a.imageView, kImageViewBase) &&
            PoolIsLiveForCaller(g_imageview_pool, SlotOf(a.imageView, kImageViewBase), caller))
        {
            op.image = g_imageview_data[SlotOf(a.imageView, kImageViewBase)].image;
        }
        sync::SpinLockRelease(g_vk_lock, flags);
        op.color = a.clearValue;
        op.fill_pattern = a.loadOp;
    }
    return AppendOp(cb, op);
}

VkResult VkCmdEndRendering(VkCommandBuffer cb)
{
    CmdRecord op{};
    op.op = CmdOp::EndRendering;
    return AppendOp(cb, op);
}

// -------------------------------------------------------------------
// Dynamic state setters.
// -------------------------------------------------------------------

VkResult VkCmdSetLineWidth(VkCommandBuffer cb, float line_width)
{
    // GAP (U22): value dropped; no dynamic line-width rasterizer consumer yet.
    (void)line_width;
    CmdRecord op{};
    op.op = CmdOp::SetLineWidth;
    return AppendOp(cb, op);
}

VkResult VkCmdSetDepthBias(VkCommandBuffer cb, float constant_factor, float clamp, float slope_factor)
{
    // GAP (U22): values dropped; no depth-bias rasterizer consumer yet.
    (void)constant_factor;
    (void)clamp;
    (void)slope_factor;
    CmdRecord op{};
    op.op = CmdOp::SetDepthBias;
    return AppendOp(cb, op);
}

VkResult VkCmdSetBlendConstants(VkCommandBuffer cb, const float blend_constants[4])
{
    // GAP (U22): value dropped; no blend-constant rasterizer consumer yet.
    (void)blend_constants;
    CmdRecord op{};
    op.op = CmdOp::SetBlendConstants;
    return AppendOp(cb, op);
}

VkResult VkCmdSetDepthBounds(VkCommandBuffer cb, float min_depth_bounds, float max_depth_bounds)
{
    // GAP (U22): values dropped; no depth-bounds rasterizer consumer yet.
    (void)min_depth_bounds;
    (void)max_depth_bounds;
    CmdRecord op{};
    op.op = CmdOp::SetDepthBounds;
    return AppendOp(cb, op);
}

VkResult VkCmdSetStencilCompareMask(VkCommandBuffer cb, u32 face_mask, u32 compare_mask)
{
    // GAP (U22): value dropped; the rasterizer reads StencilOpState compare_mask,
    // so a dynamic-stencil app gets the pipeline's static value. Needs the
    // value carried in CmdRecord and applied at replay (CmdOp::SetStencilState).
    (void)face_mask;
    (void)compare_mask;
    CmdRecord op{};
    op.op = CmdOp::SetStencilState;
    return AppendOp(cb, op);
}

VkResult VkCmdSetStencilWriteMask(VkCommandBuffer cb, u32 face_mask, u32 write_mask)
{
    // GAP (U22): value dropped; the rasterizer reads StencilOpState write_mask,
    // so a dynamic-stencil app gets the pipeline's static value. Needs the
    // value carried in CmdRecord and applied at replay (CmdOp::SetStencilState).
    (void)face_mask;
    (void)write_mask;
    CmdRecord op{};
    op.op = CmdOp::SetStencilState;
    return AppendOp(cb, op);
}

VkResult VkCmdSetStencilReference(VkCommandBuffer cb, u32 face_mask, u32 reference)
{
    // GAP (U22): value dropped; the rasterizer reads StencilOpState reference,
    // so a dynamic-stencil app gets the pipeline's static value. Needs the
    // value carried in CmdRecord and applied at replay (CmdOp::SetStencilState).
    (void)face_mask;
    (void)reference;
    CmdRecord op{};
    op.op = CmdOp::SetStencilState;
    return AppendOp(cb, op);
}

// -------------------------------------------------------------------
// Debug-utils object naming.
// -------------------------------------------------------------------

VkResult VkSetDebugUtilsObjectNameEXT(VkDevice dev, const VkDebugUtilsObjectNameInfoEXT* info)
{
    (void)dev;
    if (info == nullptr || info->objectHandle == 0 || info->pObjectName == nullptr)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    auto& slot = g_debug_label_table[g_debug_label_head];
    slot.handle = info->objectHandle;
    slot.owner_pid = caller;
    u32 i = 0;
    while (i + 1 < kMaxDebugLabelLen && info->pObjectName[i] != '\0')
    {
        slot.name[i] = info->pObjectName[i];
        ++i;
    }
    slot.name[i] = '\0';
    g_debug_label_head = (g_debug_label_head + 1) % kMaxDebugLabels;
    ++g_debug_labels;
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkGetDebugUtilsObjectNameDuet(u64 object_handle, char* out_buf, u32 buf_len)
{
    if (out_buf == nullptr || buf_len == 0)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    for (const auto& e : g_debug_label_table)
    {
        if (e.handle == object_handle && (caller == 0 || e.owner_pid == caller))
        {
            u32 i = 0;
            while (i + 1 < buf_len && e.name[i] != '\0')
            {
                out_buf[i] = e.name[i];
                ++i;
            }
            out_buf[i] = '\0';
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::Success;
        }
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    out_buf[0] = '\0';
    return VkResult::Incomplete;
}

namespace internal
{

VkResult AppendCmdLabel(VkCommandBuffer cb, CmdOp tag, const char* label)
{
    CmdRecord op{};
    op.op = tag;
    op.push_size = 0;
    if (label != nullptr)
    {
        u32 i = 0;
        while (i + 1 < kMaxPushConstantBytes && label[i] != '\0')
        {
            op.push_data[i] = static_cast<u8>(label[i]);
            ++i;
        }
        op.push_data[i] = 0;
        op.push_size = i;
    }
    return AppendOp(cb, op);
}

} // namespace internal

VkResult VkCmdBeginDebugUtilsLabelEXT(VkCommandBuffer cb, const char* label)
{
    return AppendCmdLabel(cb, CmdOp::BeginDebugLabel, label);
}

VkResult VkCmdEndDebugUtilsLabelEXT(VkCommandBuffer cb)
{
    return AppendCmdLabel(cb, CmdOp::EndDebugLabel, nullptr);
}

VkResult VkCmdInsertDebugUtilsLabelEXT(VkCommandBuffer cb, const char* label)
{
    return AppendCmdLabel(cb, CmdOp::InsertDebugLabel, label);
}

VkResult VkCmdPushDescriptorSetKHR(VkCommandBuffer cb, VkPipelineBindPoint bind_point, VkPipelineLayout layout, u32 set,
                                   u32 write_count, const VkWriteDescriptorSet* writes)
{
    (void)bind_point;
    (void)layout;
    (void)set;
    if (write_count == 0)
        return VkResult::Success;
    if (writes == nullptr)
        return VkResult::ErrorInitializationFailed;
    for (u32 i = 0; i < write_count; ++i)
    {
        CmdRecord op{};
        op.op = CmdOp::PushDescriptor;
        op.dst_buffer = writes[i].resourceHandle;
        const VkResult r = AppendOp(cb, op);
        if (r != VkResult::Success)
            return r;
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        ++g_push_descriptor_writes;
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    return VkResult::Success;
}

VkResult VkAllocateCommandBuffers2(VkDevice dev, VkCommandPool pool, VkCommandBufferLevel level, u32 count,
                                   VkCommandBuffer* out)
{
    const VkResult r = VkAllocateCommandBuffers(dev, pool, count, out);
    if (r != VkResult::Success)
        return r;
    if (level == VkCommandBufferLevel::Secondary)
    {
        const u64 caller = CurrentOwnerPid();
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        for (u32 i = 0; i < count; ++i)
        {
            if (HandleInRange(out[i], kCmdBufBase) &&
                PoolIsLiveForCaller(g_cmdbuf_pool, SlotOf(out[i], kCmdBufBase), caller))
                g_cmdbuf_data[SlotOf(out[i], kCmdBufBase)].is_secondary = true;
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    return VkResult::Success;
}

VkResult VkCmdExecuteCommands(VkCommandBuffer cb, u32 count, const VkCommandBuffer* secondaries)
{
    if (count == 0)
        return VkResult::Success;
    if (secondaries == nullptr)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        // Only a primary executes others: a secondary that could would be able to
        // name itself, and the replay recurses on the kernel stack. The replay
        // enforces the one level again (`nested`), since is_secondary can change
        // after this check.
        if (!HandleInRange(cb, kCmdBufBase) || !PoolIsLiveForCaller(g_cmdbuf_pool, SlotOf(cb, kCmdBufBase), caller) ||
            g_cmdbuf_data[SlotOf(cb, kCmdBufBase)].is_secondary)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        for (u32 i = 0; i < count; ++i)
        {
            if (!HandleInRange(secondaries[i], kCmdBufBase) ||
                !PoolIsLiveForCaller(g_cmdbuf_pool, SlotOf(secondaries[i], kCmdBufBase), caller))
            {
                sync::SpinLockRelease(g_vk_lock, flags);
                return VkResult::ErrorInitializationFailed;
            }
            if (!g_cmdbuf_data[SlotOf(secondaries[i], kCmdBufBase)].is_secondary)
            {
                sync::SpinLockRelease(g_vk_lock, flags);
                return VkResult::ErrorInitializationFailed;
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    for (u32 i = 0; i < count; ++i)
    {
        CmdRecord op{};
        op.op = CmdOp::ExecuteCommands;
        op.secondary_cb = secondaries[i];
        const VkResult r = AppendOp(cb, op);
        if (r != VkResult::Success)
            return r;
    }
    return VkResult::Success;
}

VkResult VkBindBufferMemory2(VkDevice dev, u32 count, const VkBindBufferMemoryInfo* infos)
{
    if (count == 0)
        return VkResult::Success;
    if (infos == nullptr)
        return VkResult::ErrorInitializationFailed;
    for (u32 i = 0; i < count; ++i)
    {
        const VkResult r = VkBindBufferMemory(dev, infos[i].buffer, infos[i].memory, infos[i].memoryOffset);
        if (r != VkResult::Success)
            return r;
    }
    return VkResult::Success;
}

VkResult VkBindImageMemory2(VkDevice dev, u32 count, const VkBindImageMemoryInfo* infos)
{
    if (count == 0)
        return VkResult::Success;
    if (infos == nullptr)
        return VkResult::ErrorInitializationFailed;
    for (u32 i = 0; i < count; ++i)
    {
        const VkResult r = VkBindImageMemory(dev, infos[i].image, infos[i].memory, infos[i].memoryOffset);
        if (r != VkResult::Success)
            return r;
    }
    return VkResult::Success;
}

VkResult VkGetPhysicalDeviceFormatProperties(VkPhysicalDevice phys, u32 format, VkFormatProperties* out)
{
    if (out == nullptr || !HandleInRange(phys, kPhysDevBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_phys_pool, SlotOf(phys, kPhysDevBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    *out = VkFormatProperties{};
    // Recognised formats use a small DuetOS-internal numbering:
    //   0  -> VK_FORMAT_B8G8R8A8_UNORM (the canonical scanout)
    //   1  -> VK_FORMAT_R8G8B8A8_UNORM (RGBA8, mirror layout)
    //   2  -> VK_FORMAT_R8_UNORM       (single-channel)
    //   3  -> VK_FORMAT_R8G8_UNORM     (two-channel)
    //   4  -> VK_FORMAT_R16_UNORM      (16-bit single-channel)
    //   5  -> VK_FORMAT_R32G32B32A32_SFLOAT (HDR / compute outputs)
    // All carry the same baseline feature set today: sampleable,
    // valid as a color attachment, valid as transfer src/dst.
    // Spec-correct format-specific feature restrictions land when
    // the format-aware sampler / blit paths arrive.
    const u32 baseline = kFormatFeatureSampledImage | kFormatFeatureColorAttachment | kFormatFeatureTransferSrc |
                         kFormatFeatureTransferDst;
    const u32 buffer_baseline = kFormatFeatureTransferSrc | kFormatFeatureTransferDst;
    switch (format)
    {
    case kVkFormatB8G8R8A8Unorm:
    case kVkFormatR8G8B8A8Unorm:
    case kVkFormatR8Unorm:
    case kVkFormatR8G8Unorm:
    case kVkFormatR16Unorm:
    case kVkFormatR32G32B32A32Sfloat:
    case kVkFormatR8G8B8Unorm:
    case kVkFormatB8G8R8Unorm:
    case kVkFormatR8G8B8A8Srgb:
    case kVkFormatR5G6B5UnormPack16:
        out->linearTilingFeatures = baseline;
        out->optimalTilingFeatures = baseline;
        out->bufferFeatures = buffer_baseline;
        break;
    default:
        // Unknown format reports zero features (the canonical "not
        // supported" answer) but the call still returns Success.
        break;
    }
    return VkResult::Success;
}

VkResult VkGetPhysicalDeviceImageFormatProperties(VkPhysicalDevice phys, u32 format, u32 type, u32 tiling, u32 usage,
                                                  u32 flags, VkImageFormatProperties* out)
{
    (void)type;
    (void)tiling;
    (void)usage;
    (void)flags;
    if (out == nullptr || !HandleInRange(phys, kPhysDevBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags lflags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_phys_pool, SlotOf(phys, kPhysDevBase), caller);
    sync::SpinLockRelease(g_vk_lock, lflags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    // Accept the same internal format set as
    // VkGetPhysicalDeviceFormatProperties — 0..kVkFormatMaxRecognised.
    if (!IsRecognisedImageFormat(format))
        return VkResult::ErrorFormatNotSupported;
    *out = VkImageFormatProperties{};
    out->maxExtent = VkExtent3D{16384, 16384, 1};
    out->maxMipLevels = 14; // log2(16384) + 1
    out->maxArrayLayers = 1;
    out->sampleCounts = 1;
    out->maxResourceSize = 256u * 1024u * 1024u;
    return VkResult::Success;
}

// -------------------------------------------------------------------
// Submit replay.
// -------------------------------------------------------------------

namespace internal
{

void PaintClearForOwner(VkImage image, VkClearColorValue color, u64 owner_pid)
{
    ImageRecord img{};
    if (!SnapshotImageRecord(image, owner_pid, &img))
        return;
    if ((img.flags & kImageScanoutBacked) == 0)
    {
        if (img.backing == nullptr || !IsRecognisedImageFormat(img.format))
            return;
        const u32 w = img.extent.width;
        const u32 h = img.extent.height;
        if (w == 0 || h == 0)
            return;
        const u32 bpt = BytesPerTexelForFormat(img.format);
        u8 clear_texel[16]{};
        if (img.format == kVkFormatR32G32B32A32Sfloat &&
            (color.uint32[0] > 255u || color.uint32[1] > 255u || color.uint32[2] > 255u || color.uint32[3] > 255u))
        {
            // Caller populated IEEE 754 float32[4] lanes directly.
            PackPixelSf32ToFormat(img.format, color.uint32, clear_texel);
        }
        else
        {
            const u32 argb = ((color.uint32[3] & 0xFFu) << 24) | ColorToRgb(color);
            PackPixelArgbToFormat(img.format, argb, clear_texel);
        }
        auto* dst = static_cast<u8*>(img.backing);
        const u64 count = static_cast<u64>(w) * h;
        for (u64 i = 0; i < count; ++i)
        {
            u8* p = dst + i * bpt;
            for (u32 b = 0; b < bpt; ++b)
                p[b] = clear_texel[b];
        }
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        g_image_clear_pixels += w * h;
        sync::SpinLockRelease(g_vk_lock, flags);
        return;
    }
    if (owner_pid != 0)
        return;
    const auto di = drivers::video::Query();
    if (!di.available)
        return;
    u32 w = img.extent.width;
    u32 h = img.extent.height;
    if (w > di.width)
        w = di.width;
    if (h > di.height)
        h = di.height;
    if (w == 0 || h == 0)
        return;
    drivers::video::FramebufferFillRect(0, 0, w, h, ColorToRgb(color));
    drivers::video::FramebufferAddDamage(0, 0, w, h);
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    g_clear_pixels_painted += w * h;
    sync::SpinLockRelease(g_vk_lock, flags);
}

void PaintClear(VkImage image, VkClearColorValue color)
{
    PaintClearForOwner(image, color, CurrentOwnerPid());
}

void ClearTargetDepthForImage(VkImage image, u64 owner_pid, u16 value, bool allocate_if_missing)
{
    if (image == 0)
    {
        // Only the kernel (owner_pid == 0) may allocate or clear the
        // global scanout depth surface.
        if (owner_pid != 0)
            return;
        if (allocate_if_missing)
        {
            const auto di = drivers::video::Query();
            if (di.available && di.width > 0 && di.height > 0)
            {
                const DepthSurfaceLease lease = DepthSurfaceAcquireForTarget(kScanoutDepthKey, 0u, di.width, di.height);
                if (lease)
                    FillDepthU16(lease.Get()->data, static_cast<u64>(lease.Get()->w) * lease.Get()->h, value);
            }
            return;
        }
        DepthSurfaceClearForTarget(kScanoutDepthKey, 0u, value);
        return;
    }
    ImageRecord img{};
    if (!SnapshotImageRecord(image, owner_pid, &img))
        return;
    const bool scanout = (img.flags & kImageScanoutBacked) != 0u;
    if (scanout && owner_pid != 0)
        return;
    const VkImage key = scanout ? kScanoutDepthKey : image;
    if (allocate_if_missing)
    {
        u32 w = img.extent.width;
        u32 h = img.extent.height;
        if (scanout)
        {
            const auto di = drivers::video::Query();
            if (di.available && di.width > 0 && di.height > 0)
            {
                if (w == 0 || w > di.width)
                    w = di.width;
                if (h == 0 || h > di.height)
                    h = di.height;
            }
        }
        if (w > 0 && h > 0)
        {
            const DepthSurfaceLease lease = DepthSurfaceAcquireForTarget(key, owner_pid, w, h);
            if (lease)
                FillDepthU16(lease.Get()->data, static_cast<u64>(lease.Get()->w) * lease.Get()->h, value);
        }
        return;
    }
    DepthSurfaceClearForTarget(key, owner_pid, value);
}

void ReplayClear(const CmdRecord& op, u64 owner_pid)
{
    PaintClearForOwner(op.image, op.color, owner_pid);
}

void ReplayBeginRenderPass(const CmdRecord& op, u64 owner_pid)
{
    VkImageView attachment = 0;
    VkImage image = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (!HandleInRange(op.framebuffer, kFramebufferBase) ||
            !PoolIsLiveForCaller(g_framebuffer_pool, SlotOf(op.framebuffer, kFramebufferBase), owner_pid))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return;
        }
        attachment = g_framebuffer_data[SlotOf(op.framebuffer, kFramebufferBase)].attachment;
        if (!HandleInRange(attachment, kImageViewBase) ||
            !PoolIsLiveForCaller(g_imageview_pool, SlotOf(attachment, kImageViewBase), owner_pid))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return;
        }
        image = g_imageview_data[SlotOf(attachment, kImageViewBase)].image;
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    PaintClearForOwner(image, op.color, owner_pid);
    ClearTargetDepthForImage(image, owner_pid, 0xFFFFu, /*allocate_if_missing=*/false);
}

void ReplayCopyImage(const CmdRecord& op, u64 owner_pid)
{
    ImageRecord src{};
    ImageRecord dst{};
    if (!SnapshotImageRecord(op.src_image, owner_pid, &src) || !SnapshotImageRecord(op.image, owner_pid, &dst))
        return;
    if (src.backing == nullptr || dst.backing == nullptr || !IsRecognisedImageFormat(src.format) ||
        !IsRecognisedImageFormat(dst.format))
        return;
    u32 w = op.region_width;
    u32 h = op.region_height;
    if (w > src.extent.width)
        w = src.extent.width;
    if (w > dst.extent.width)
        w = dst.extent.width;
    if (h > src.extent.height)
        h = src.extent.height;
    if (h > dst.extent.height)
        h = dst.extent.height;
    if (w == 0 || h == 0)
        return;
    const u32 sbpt = BytesPerTexelForFormat(src.format);
    const u32 dbpt = BytesPerTexelForFormat(dst.format);
    const auto* sp_base = static_cast<const u8*>(src.backing);
    auto* dp_base = static_cast<u8*>(dst.backing);
    for (u32 y = 0; y < h; ++y)
    {
        const u8* srow = sp_base + static_cast<u64>(y) * src.extent.width * sbpt;
        u8* drow = dp_base + static_cast<u64>(y) * dst.extent.width * dbpt;
        if (src.format == dst.format)
        {
            const u64 row_bytes = static_cast<u64>(w) * sbpt;
            for (u64 i = 0; i < row_bytes; ++i)
                drow[i] = srow[i];
        }
        else
        {
            for (u32 x = 0; x < w; ++x)
            {
                u32 rgba[4]{};
                UnpackPixelFormatToSf32(src.format, srow + static_cast<u64>(x) * sbpt, rgba);
                PackPixelSf32ToFormat(dst.format, rgba, drow + static_cast<u64>(x) * dbpt);
            }
        }
    }
}

void ReplayCopyImageToBuffer(const CmdRecord& op, u64 owner_pid)
{
    ImageRecord src{};
    BufferRecord dst{};
    if (!SnapshotImageRecord(op.src_image, owner_pid, &src) || !SnapshotBufferRecord(op.dst_buffer, owner_pid, &dst))
        return;
    if (src.backing == nullptr || dst.backing == nullptr || !IsRecognisedImageFormat(src.format))
        return;
    u32 w = op.region_width;
    u32 h = op.region_height;
    if (w > src.extent.width)
        w = src.extent.width;
    if (h > src.extent.height)
        h = src.extent.height;
    if (w == 0 || h == 0)
        return;
    const u64 bpt = BytesPerTexelForFormat(src.format);
    const u64 total_bytes = static_cast<u64>(w) * h * bpt;
    if (op.dst_offset > dst.size || total_bytes > dst.size - op.dst_offset)
        return;
    const auto* sp_base = static_cast<const u8*>(src.backing);
    auto* dp_base = static_cast<u8*>(dst.backing) + op.dst_offset;
    for (u32 y = 0; y < h; ++y)
    {
        const u8* srow = sp_base + static_cast<u64>(y) * src.extent.width * bpt;
        u8* drow = dp_base + static_cast<u64>(y) * w * bpt;
        const u64 row_bytes = static_cast<u64>(w) * bpt;
        for (u64 i = 0; i < row_bytes; ++i)
            drow[i] = srow[i];
    }
}

void ReplayBlitImage(const CmdRecord& op, u64 owner_pid, ReplayWork* work)
{
    using ::duetos::core::Sf32;
    using ::duetos::core::Sf32Div;
    using ::duetos::core::Sf32FromBits;
    using ::duetos::core::Sf32FromU32;
    using ::duetos::core::Sf32Mix;
    using ::duetos::core::Sf32Mul;
    using ::duetos::core::Sf32Sub;
    using ::duetos::core::Sf32ToBits;
    using ::duetos::core::Sf32ToI32;

    ImageRecord src{};
    ImageRecord dst{};
    if (!SnapshotImageRecord(op.src_image, owner_pid, &src) || !SnapshotImageRecord(op.image, owner_pid, &dst))
        return;
    if (src.backing == nullptr || !IsRecognisedImageFormat(src.format))
        return;
    const bool dst_scanout = (dst.flags & kImageScanoutBacked) != 0u;
    if (!dst_scanout && (dst.backing == nullptr || !IsRecognisedImageFormat(dst.format)))
        return;
    if (dst_scanout && owner_pid != 0)
        return;
    if (op.src_rect.offset.x < 0 || op.src_rect.offset.y < 0 || op.dst_rect.offset.x < 0 || op.dst_rect.offset.y < 0)
        return;
    const u32 sw = op.src_rect.extent.width;
    const u32 sh = op.src_rect.extent.height;
    const u32 dw = op.dst_rect.extent.width;
    const u32 dh = op.dst_rect.extent.height;
    if (sw == 0 || sh == 0 || dw == 0 || dh == 0)
        return;
    const u32 sx0 = static_cast<u32>(op.src_rect.offset.x);
    const u32 sy0 = static_cast<u32>(op.src_rect.offset.y);
    const u32 dx0 = static_cast<u32>(op.dst_rect.offset.x);
    const u32 dy0 = static_cast<u32>(op.dst_rect.offset.y);
    if (sx0 > src.extent.width || sw > src.extent.width - sx0 || sy0 > src.extent.height ||
        sh > src.extent.height - sy0)
        return;
    if (dx0 > dst.extent.width || dw > dst.extent.width - dx0 || dy0 > dst.extent.height ||
        dh > dst.extent.height - dy0)
        return;

    const u32 sbpt = BytesPerTexelForFormat(src.format);
    const u32 dbpt = BytesPerTexelForFormat(dst.format);
    const auto* sp_base = static_cast<const u8*>(src.backing);
    auto* dp_base = static_cast<u8*>(dst.backing);

    for (u32 dy = 0; dy < dh; ++dy)
    {
        if (ReplayCancelled(work)) // the whole blit is charged up front
            return;
        for (u32 dx = 0; dx < dw; ++dx)
        {
            u32 rgba[4]{};
            if (op.blit_filter == VkFilter::Nearest || (sw == 1u && sh == 1u))
            {
                const u32 sx = sx0 + static_cast<u32>((static_cast<u64>(dx) * sw) / dw);
                const u32 sy = sy0 + static_cast<u32>((static_cast<u64>(dy) * sh) / dh);
                const u64 soff = (static_cast<u64>(sy) * src.extent.width + sx) * sbpt;
                UnpackPixelFormatToSf32(src.format, sp_base + soff, rgba);
            }
            else
            {
                const Sf32 fx = (dw > 1u)
                                    ? Sf32Div(Sf32Mul(Sf32FromU32(dx), Sf32FromU32(sw - 1u)), Sf32FromU32(dw - 1u))
                                    : ::duetos::core::Sf32Zero();
                const Sf32 fy = (dh > 1u)
                                    ? Sf32Div(Sf32Mul(Sf32FromU32(dy), Sf32FromU32(sh - 1u)), Sf32FromU32(dh - 1u))
                                    : ::duetos::core::Sf32Zero();
                const i32 ix = Sf32ToI32(fx);
                const i32 iy = Sf32ToI32(fy);
                const u32 ux0 = sx0 + ((ix < 0) ? 0u : (static_cast<u32>(ix) >= sw ? sw - 1u : static_cast<u32>(ix)));
                const u32 uy0 = sy0 + ((iy < 0) ? 0u : (static_cast<u32>(iy) >= sh ? sh - 1u : static_cast<u32>(iy)));
                const u32 ux1 = (ux0 + 1u < sx0 + sw) ? (ux0 + 1u) : ux0;
                const u32 uy1 = (uy0 + 1u < sy0 + sh) ? (uy0 + 1u) : uy0;
                const Sf32 tx = Sf32Sub(fx, Sf32FromU32(ux0 - sx0));
                const Sf32 ty = Sf32Sub(fy, Sf32FromU32(uy0 - sy0));
                u32 c00[4]{}, c10[4]{}, c01[4]{}, c11[4]{};
                UnpackPixelFormatToSf32(src.format, sp_base + (static_cast<u64>(uy0) * src.extent.width + ux0) * sbpt,
                                        c00);
                UnpackPixelFormatToSf32(src.format, sp_base + (static_cast<u64>(uy0) * src.extent.width + ux1) * sbpt,
                                        c10);
                UnpackPixelFormatToSf32(src.format, sp_base + (static_cast<u64>(uy1) * src.extent.width + ux0) * sbpt,
                                        c01);
                UnpackPixelFormatToSf32(src.format, sp_base + (static_cast<u64>(uy1) * src.extent.width + ux1) * sbpt,
                                        c11);
                for (u32 c = 0; c < 4u; ++c)
                {
                    const Sf32 top = Sf32Mix(Sf32FromBits(c00[c]), Sf32FromBits(c10[c]), tx);
                    const Sf32 bot = Sf32Mix(Sf32FromBits(c01[c]), Sf32FromBits(c11[c]), tx);
                    rgba[c] = Sf32ToBits(Sf32Mix(top, bot, ty));
                }
            }
            if (dst_scanout)
            {
                u8 bgra[4]{};
                PackPixelSf32ToFormat(kVkFormatB8G8R8A8Unorm, rgba, bgra);
                const u32 rgb =
                    (static_cast<u32>(bgra[2]) << 16) | (static_cast<u32>(bgra[1]) << 8) | static_cast<u32>(bgra[0]);
                drivers::video::FramebufferPutPixel(dx0 + dx, dy0 + dy, rgb);
            }
            else
            {
                const u64 doff = (static_cast<u64>(dy0 + dy) * dst.extent.width + (dx0 + dx)) * dbpt;
                PackPixelSf32ToFormat(dst.format, rgba, dp_base + doff);
            }
        }
    }
    if (dst_scanout)
        drivers::video::FramebufferAddDamage(dx0, dy0, dw, dh);
}

void ReplayClearAttachments(const CmdRecord& op, const RasterState& st, u64 owner_pid)
{
    if (st.rt_image == 0)
        return;
    if (op.attachment_count > 0)
        PaintClearForOwner(st.rt_image, op.color, owner_pid);
    ClearTargetDepthForImage(st.rt_image, owner_pid, 0xFFFFu, /*allocate_if_missing=*/false);
}

void ReplayCopyBuffer(const CmdRecord& op, u64 owner_pid)
{
    BufferRecord src{};
    BufferRecord dst{};
    if (!SnapshotBufferRecord(op.src_buffer, owner_pid, &src) || !SnapshotBufferRecord(op.dst_buffer, owner_pid, &dst))
        return;
    if (src.backing == nullptr || dst.backing == nullptr)
        return;
    if (op.src_offset > src.size || op.region_size > src.size - op.src_offset)
        return;
    if (op.dst_offset > dst.size || op.region_size > dst.size - op.dst_offset)
        return;
    const u8* sp = static_cast<const u8*>(src.backing) + op.src_offset;
    u8* dp = static_cast<u8*>(dst.backing) + op.dst_offset;
    if (sp != dp && op.region_size > 0)
    {
        if (sp < dp && static_cast<u64>(dp - sp) < op.region_size)
        {
            for (u64 i = op.region_size; i > 0; --i)
                dp[i - 1] = sp[i - 1];
        }
        else
        {
            for (u64 i = 0; i < op.region_size; ++i)
                dp[i] = sp[i];
        }
    }
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    g_buffer_copy_bytes += static_cast<u32>(op.region_size);
    sync::SpinLockRelease(g_vk_lock, flags);
}

void ReplayFillBuffer(const CmdRecord& op, u64 owner_pid)
{
    BufferRecord dst{};
    if (!SnapshotBufferRecord(op.dst_buffer, owner_pid, &dst) || dst.backing == nullptr)
        return;
    if (op.dst_offset > dst.size || op.region_size > dst.size - op.dst_offset)
        return;
    u8* dp_bytes = static_cast<u8*>(dst.backing) + op.dst_offset;
    if ((reinterpret_cast<uptr>(dp_bytes) & 3u) != 0u)
        return;
    const u64 words = op.region_size / 4u;
    auto* dp = reinterpret_cast<u32*>(dp_bytes);
    for (u64 i = 0; i < words; ++i)
        dp[i] = op.fill_pattern;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    g_buffer_fill_bytes += static_cast<u32>(words * 4u);
    sync::SpinLockRelease(g_vk_lock, flags);
}

void ReplaySetEvent(const CmdRecord& op, u64 owner_pid)
{
    if (!HandleInRange(op.event, kEventBase))
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(op.event, kEventBase);
    if (PoolIsLiveForCaller(g_event_pool, slot, owner_pid))
        g_event_data[slot].signalled = true;
    sync::SpinLockRelease(g_vk_lock, flags);
}

void ReplayResetEvent(const CmdRecord& op, u64 owner_pid)
{
    if (!HandleInRange(op.event, kEventBase))
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(op.event, kEventBase);
    if (PoolIsLiveForCaller(g_event_pool, slot, owner_pid))
        g_event_data[slot].signalled = false;
    sync::SpinLockRelease(g_vk_lock, flags);
}

void ReplayResetQueryPool(const CmdRecord& op, u64 owner_pid)
{
    if (!HandleInRange(op.query_pool, kQueryPoolBase))
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(op.query_pool, kQueryPoolBase);
    if (PoolIsLiveForCaller(g_query_pool_pool, slot, owner_pid))
    {
        auto& rec = g_query_pool_data[slot];
        if (op.query_first <= rec.query_count && op.query_count <= rec.query_count - op.query_first)
        {
            for (u32 i = 0; i < op.query_count; ++i)
            {
                rec.results[op.query_first + i] = 0;
                rec.available[op.query_first + i] = false;
            }
        }
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

// `nested`: the buffer is run by vkCmdExecuteCommands of another one.
void ReplayCommandBufferWithOwner(VkCommandBuffer cb, u64 expected_owner_pid, ReplayWork* work, bool nested);

void ReplayExecuteCommands(const CmdRecord& op, u64 owner_pid, ReplayWork* work)
{
    u32 sec_ops = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (!HandleInRange(op.secondary_cb, kCmdBufBase) ||
            !PoolIsLiveForCaller(g_cmdbuf_pool, SlotOf(op.secondary_cb, kCmdBufBase), owner_pid))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return;
        }
        const auto& sec = g_cmdbuf_data[SlotOf(op.secondary_cb, kCmdBufBase)];
        if (!sec.is_secondary || sec.state != CbState::Executable)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return;
        }
        sec_ops = sec.op_count;
        ++g_secondary_executes;
        g_secondary_ops_replayed += sec_ops;
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    (void)sec_ops;
    ReplayCommandBufferWithOwner(op.secondary_cb, owner_pid, work, /*nested=*/true);
}

void ReplayUpdateBuffer(const CmdRecord& op, u64 owner_pid)
{
    BufferRecord dst{};
    if (!SnapshotBufferRecord(op.dst_buffer, owner_pid, &dst) || dst.backing == nullptr)
        return;
    if (op.dst_offset > dst.size || op.push_size > dst.size - op.dst_offset || op.push_size > kMaxPushConstantBytes)
        return;
    auto* dp = static_cast<u8*>(dst.backing) + op.dst_offset;
    for (u32 i = 0; i < op.push_size; ++i)
        dp[i] = op.push_data[i];
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    g_buffer_copy_bytes += op.push_size;
    sync::SpinLockRelease(g_vk_lock, flags);
}

void ReplayCopyBufferToImage(const CmdRecord& op, u64 owner_pid)
{
    BufferRecord src{};
    ImageRecord img{};
    if (!SnapshotBufferRecord(op.src_buffer, owner_pid, &src) || !SnapshotImageRecord(op.image, owner_pid, &img))
        return;
    const u32 w = op.region_width;
    const u32 h = op.region_height;
    if (src.backing == nullptr || w == 0 || h == 0 || op.area.offset.x < 0 || op.area.offset.y < 0)
        return;
    const u32 x = static_cast<u32>(op.area.offset.x);
    const u32 y = static_cast<u32>(op.area.offset.y);
    if (x > img.extent.width || w > img.extent.width - x || y > img.extent.height || h > img.extent.height - y)
        return;
    const u32 row_length = (op.buffer_row_length != 0u) ? op.buffer_row_length : w;
    if (row_length < w || op.src_offset > src.size)
        return;
    const u64 bpt = BytesPerTexelForFormat(img.format);
    // An image side is at most 16384 and a texel at most 16 bytes, so this stays
    // far below 2^64 for any 32-bit row length.
    const u64 last_byte = (static_cast<u64>(h - 1u) * row_length + w) * bpt;
    if (last_byte > src.size - op.src_offset)
        return;
    const u8* base = static_cast<const u8*>(src.backing) + op.src_offset;
    if ((img.flags & kImageScanoutBacked) == 0)
    {
        if (img.backing == nullptr)
            return;
        auto* dst = static_cast<u8*>(img.backing);
        for (u32 row = 0; row < h; ++row)
        {
            const u8* from = base + static_cast<u64>(row) * row_length * bpt;
            u8* to = dst + (static_cast<u64>(y + row) * img.extent.width + x) * bpt;
            for (u64 i = 0; i < w * bpt; ++i)
                to[i] = from[i];
        }
    }
    else
    {
        if (owner_pid != 0 || !drivers::video::Query().available || (reinterpret_cast<uptr>(base) & 3u) != 0)
            return;
        drivers::video::FramebufferBlit(x, y, reinterpret_cast<const u32*>(base), w, h, row_length);
        drivers::video::FramebufferAddDamage(x, y, w, h);
    }
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    g_image_upload_pixels += w * h;
    sync::SpinLockRelease(g_vk_lock, flags);
}

void ReplayWriteQueryResult(const CmdRecord& op, bool is_timestamp, u64 owner_pid)
{
    const u64 ts = is_timestamp ? duetos::time::MonotonicNs() : 0u;
    if (!HandleInRange(op.query_pool, kQueryPoolBase))
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(op.query_pool, kQueryPoolBase);
    if (PoolIsLiveForCaller(g_query_pool_pool, slot, owner_pid))
    {
        auto& rec = g_query_pool_data[slot];
        if (op.query_index < rec.query_count)
        {
            rec.results[op.query_index] = is_timestamp ? ts : (static_cast<u64>(g_queries_executed) + 1u);
            rec.available[op.query_index] = true;
            ++g_queries_executed;
        }
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

static VkImage ResolveFramebufferImage(VkFramebuffer fb_handle, u64 owner_pid)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!HandleInRange(fb_handle, kFramebufferBase) ||
        !PoolIsLiveForCaller(g_framebuffer_pool, SlotOf(fb_handle, kFramebufferBase), owner_pid))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return 0;
    }
    const auto& fb = g_framebuffer_data[SlotOf(fb_handle, kFramebufferBase)];
    if (!HandleInRange(fb.attachment, kImageViewBase) ||
        !PoolIsLiveForCaller(g_imageview_pool, SlotOf(fb.attachment, kImageViewBase), owner_pid))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return 0;
    }
    const VkImage img = g_imageview_data[SlotOf(fb.attachment, kImageViewBase)].image;
    sync::SpinLockRelease(g_vk_lock, flags);
    return img;
}

bool ReplayCancelled(ReplayWork* work)
{
    if (work != nullptr && work->stopped)
        return true;
    if (!sched::SchedCurrentTaskKillPending())
        return false;
    if (work != nullptr)
        work->stopped = true;
    return true;
}

bool ReplayWorkCharge(ReplayWork* work, u64 units)
{
    if (work == nullptr)
        return true;
    if (work->stopped)
        return false;
    if (units > work->left)
    {
        work->stopped = true;
        return false;
    }
    work->left -= units;
    if (units < work->until_kill_check)
    {
        work->until_kill_check -= units;
        return true;
    }
    work->until_kill_check = kReplayWorkPerKillCheck;
    return !ReplayCancelled(work);
}

// Upper bound of what an op that works on whole images or buffers costs. Draws
// and dispatches return 0 here: they charge as they go.
u64 ReplayOpWork(const CmdRecord& op, const RasterState& st, u64 owner_pid)
{
    const auto image_pixels = [owner_pid](VkImage image) -> u64
    {
        ImageRecord img{};
        if (!SnapshotImageRecord(image, owner_pid, &img))
            return 0;
        return static_cast<u64>(img.extent.width) * img.extent.height;
    };
    const auto region_pixels = [&](VkImage image) -> u64
    {
        const u64 region = static_cast<u64>(op.region_width) * op.region_height;
        const u64 whole = image_pixels(image);
        return region < whole ? region : whole;
    };
    // Formats are converted in software, a filtered blit reads four texels.
    constexpr u64 kConvertWork = 4;
    constexpr u64 kBlitWork = 16;
    switch (op.op)
    {
    case CmdOp::ClearColorImage:
    case CmdOp::ClearDepthStencilImage:
    case CmdOp::BeginRendering:
        return image_pixels(op.image) * 2u; // colour and depth
    case CmdOp::BeginRenderPass:
        return image_pixels(ResolveFramebufferImage(op.framebuffer, owner_pid)) * 2u;
    case CmdOp::ClearAttachments:
        return image_pixels(st.rt_image) * 2u;
    case CmdOp::CopyBuffer:
    case CmdOp::FillBuffer:
    {
        BufferRecord dst{};
        if (!SnapshotBufferRecord(op.dst_buffer, owner_pid, &dst))
            return 0;
        return (op.region_size < dst.size ? op.region_size : dst.size) / sizeof(u32);
    }
    case CmdOp::CopyBufferToImage:
    case CmdOp::CopyImage:
    case CmdOp::ResolveImage:
        return region_pixels(op.image) * kConvertWork;
    case CmdOp::CopyImageToBuffer:
        return region_pixels(op.src_image) * kConvertWork;
    case CmdOp::BlitImage:
    {
        const u64 region = static_cast<u64>(op.dst_rect.extent.width) * op.dst_rect.extent.height;
        const u64 whole = image_pixels(op.image);
        return (region < whole ? region : whole) * kBlitWork;
    }
    default:
        return 0;
    }
}

void ReplayCommandBufferWithOwner(VkCommandBuffer cb, u64 expected_owner_pid, ReplayWork* work, bool nested)
{
    if (!HandleInRange(cb, kCmdBufBase))
        return;
    const u32 cbslot = SlotOf(cb, kCmdBufBase);
    u32 op_count = 0;
    u64 owner_pid = expected_owner_pid;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        if (!PoolIsLiveForCaller(g_cmdbuf_pool, cbslot, expected_owner_pid))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return;
        }
        const auto& rec = g_cmdbuf_data[cbslot];
        if (rec.state != CbState::Executable)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return;
        }
        op_count = rec.op_count;
        if (expected_owner_pid == 0)
            owner_pid = g_cmdbuf_pool.owner_pid[cbslot];
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    RasterState st{};
    st.work = work;
    st.topology = 3;      // TriangleList
    st.depth_compare = 1; // Less default unless overridden by SetDepthCompareOp
    // Only an in-kernel owner may draw without a bound image, which means to
    // the live screen. A program's replay never learns the screen's extent.
    if (owner_pid == 0)
    {
        const auto di = drivers::video::Query();
        if (di.available)
        {
            st.fb_w = di.width;
            st.fb_h = di.height;
        }
    }

    for (u32 i = 0; i < op_count; ++i)
    {
        // The replay runs on the submitting thread, inside its syscall, and
        // cancellation is cooperative: without this look a killed program
        // would keep its core until the whole tape is through.
        if (ReplayCancelled(work))
            return;
        CmdRecord op{};
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            if (!PoolIsLiveForCaller(g_cmdbuf_pool, cbslot, expected_owner_pid))
            {
                sync::SpinLockRelease(g_vk_lock, flags);
                return;
            }
            const auto& rec = g_cmdbuf_data[cbslot];
            if (rec.state != CbState::Executable || rec.ops == nullptr || i >= rec.op_count || i >= rec.op_capacity)
            {
                sync::SpinLockRelease(g_vk_lock, flags);
                return;
            }
            op = rec.ops[i];
            ++g_command_replayed;
            sync::SpinLockRelease(g_vk_lock, flags);
        }
        if (!ReplayWorkCharge(work, 1u + ReplayOpWork(op, st, owner_pid)))
            return;

        switch (op.op)
        {
        case CmdOp::ClearColorImage:
            ReplayClear(op, owner_pid);
            st.rt_image = op.image;
            break;
        case CmdOp::BeginRenderPass:
            ReplayBeginRenderPass(op, owner_pid);
            st.rt_image = ResolveFramebufferImage(op.framebuffer, owner_pid);
            break;
        case CmdOp::CopyBuffer:
            ReplayCopyBuffer(op, owner_pid);
            break;
        case CmdOp::FillBuffer:
            ReplayFillBuffer(op, owner_pid);
            break;
        case CmdOp::PipelineBarrier:
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            ++g_pipeline_barriers;
            sync::SpinLockRelease(g_vk_lock, flags);
            break;
        }
        case CmdOp::PushConstants:
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            ++g_push_constant_writes;
            sync::SpinLockRelease(g_vk_lock, flags);
            break;
        }
        case CmdOp::Dispatch:
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            ++g_dispatches;
            sync::SpinLockRelease(g_vk_lock, flags);
            (void)ShaderDispatchCompute(st, op.dispatch_x, op.dispatch_y, op.dispatch_z);
            break;
        }
        case CmdOp::SetEvent:
            ReplaySetEvent(op, owner_pid);
            break;
        case CmdOp::ResetEvent:
            ReplayResetEvent(op, owner_pid);
            break;
        case CmdOp::ResetQueryPool:
            ReplayResetQueryPool(op, owner_pid);
            break;
        case CmdOp::EndQuery:
            ReplayWriteQueryResult(op, /*is_timestamp=*/false, owner_pid);
            break;
        case CmdOp::WriteTimestamp:
            ReplayWriteQueryResult(op, /*is_timestamp=*/true, owner_pid);
            break;
        case CmdOp::CopyBufferToImage:
            ReplayCopyBufferToImage(op, owner_pid);
            break;
        case CmdOp::UpdateBuffer:
            ReplayUpdateBuffer(op, owner_pid);
            break;
        case CmdOp::BeginRendering:
        {
            if (op.fill_pattern == 1u)
            {
                PaintClearForOwner(op.image, op.color, owner_pid);
                ClearTargetDepthForImage(op.image, owner_pid, 0xFFFFu, /*allocate_if_missing=*/false);
            }
            st.rt_image = op.image;
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            ++g_dynamic_renderings;
            sync::SpinLockRelease(g_vk_lock, flags);
            break;
        }
        case CmdOp::CopyImage:
        case CmdOp::ResolveImage:
            ReplayCopyImage(op, owner_pid);
            break;
        case CmdOp::BlitImage:
            ReplayBlitImage(op, owner_pid, st.work);
            break;
        case CmdOp::CopyImageToBuffer:
            ReplayCopyImageToBuffer(op, owner_pid);
            break;
        case CmdOp::ClearAttachments:
            ReplayClearAttachments(op, st, owner_pid);
            break;
        case CmdOp::ExecuteCommands:
            // One level only, whatever was recorded: the check at record time
            // and the allocation set and read is_secondary under separate lock
            // holds, and a cycle here would recurse on the kernel stack.
            if (!nested)
                ReplayExecuteCommands(op, owner_pid, st.work);
            break;
        case CmdOp::EndRendering:
        case CmdOp::SetLineWidth:
        case CmdOp::SetDepthBias:
        case CmdOp::SetBlendConstants:
        case CmdOp::SetDepthBounds:
        case CmdOp::SetStencilState:
        case CmdOp::BeginDebugLabel:
        case CmdOp::EndDebugLabel:
        case CmdOp::InsertDebugLabel:
        case CmdOp::PushDescriptor:
            break;
        case CmdOp::BindVertexBuffer:
            if (op.vertex_binding < RasterState::kMaxVbBindings)
            {
                st.vb_per_binding[op.vertex_binding] = op.vertex_buffer;
                st.vb_offset_per_binding[op.vertex_binding] = op.vertex_offset_bytes;
            }
            if (op.vertex_binding == 0)
            {
                st.vertex_buffer = op.vertex_buffer;
                st.vertex_offset = op.vertex_offset_bytes;
            }
            break;
        case CmdOp::BindIndexBuffer:
            st.index_buffer = op.index_buffer;
            st.index_offset = op.index_offset;
            st.index_type = op.index_type;
            st.has_index_buffer = true;
            break;
        case CmdOp::SetScissor:
            ApplyScissor(st, op.area);
            // Without a rectangle the call turns the scissor off.
            if (op.rect_count == 0u)
                st.scissor_is_empty = false;
            break;
        case CmdOp::SetViewport:
            st.viewport = op.viewport;
            st.has_viewport = true;
            break;
        case CmdOp::SetPrimitiveTopology:
            st.topology = op.vertex_count;
            break;
        case CmdOp::SetDepthTestEnable:
            st.depth_test = (op.vertex_count != 0u);
            break;
        case CmdOp::SetDepthWriteEnable:
            st.depth_write = (op.vertex_count != 0u);
            break;
        case CmdOp::SetDepthCompareOp:
            st.depth_compare = op.vertex_count;
            break;
        case CmdOp::SetVertexFormatDuet:
            st.vertex_format = op.vertex_count;
            break;
        case CmdOp::SetCullMode:
            st.cull_mode = op.vertex_count;
            break;
        case CmdOp::SetFrontFace:
            st.front_face = FrontFaceFromVulkan(op.vertex_count);
            break;
        case CmdOp::ClearDepthStencilImage:
        {
            const ::duetos::core::Sf32 d = ::duetos::core::Sf32FromBits(op.depth_bits);
            u16 clear_val = 0xFFFFu;
            if (::duetos::core::Sf32IsNaN(d))
            {
                clear_val = 0xFFFFu;
            }
            else
            {
                const ::duetos::core::Sf32 clamped =
                    ::duetos::core::Sf32Clamp(d, ::duetos::core::Sf32Zero(), ::duetos::core::Sf32One());
                const i32 scaled =
                    ::duetos::core::Sf32ToI32(::duetos::core::Sf32Mul(clamped, ::duetos::core::Sf32FromU32(0xFFFFu)));
                clear_val = (scaled <= 0) ? 0u : (scaled >= 0xFFFF ? 0xFFFFu : static_cast<u16>(scaled));
            }
            ClearTargetDepthForImage(op.image, owner_pid, clear_val, /*allocate_if_missing=*/true);
            break;
        }
        case CmdOp::Draw:
            if (op.instance_count == 0u)
                break;
            if (!ShaderRasterizeDraw(st, op.first_vertex, op.vertex_count, op.instance_count, op.first_instance) &&
                !st.vulkan_rules)
                RasterizeDuetDraw(st, op.first_vertex, op.vertex_count);
            break;
        case CmdOp::DrawIndexed:
            if (op.instance_count == 0u)
                break;
            if (!ShaderRasterizeDrawIndexed(st, op.first_index, op.index_count, op.vertex_offset, op.instance_count,
                                            op.first_instance) &&
                !st.vulkan_rules)
                RasterizeDuetDrawIndexed(st, op.first_index, op.index_count, op.vertex_offset);
            break;
        case CmdOp::BindPipeline:
            ReplayBindPipeline(st, op.pipeline, owner_pid);
            break;
        case CmdOp::BindDescriptorSets:
            if (op.descriptor_set_index < spirv::Program::kMaxDescriptorSets)
                st.bound_descriptor_sets[op.descriptor_set_index] = op.descriptor_set;
            if (op.descriptor_set_index == 0u)
                st.bound_descriptor_set = op.descriptor_set;
            break;
        case CmdOp::WaitEvents:
        case CmdOp::BeginQuery:
        case CmdOp::EndRenderPass:
        case CmdOp::DrawIndirect:
        case CmdOp::DrawIndexedIndirect:
        case CmdOp::DispatchIndirect:
        case CmdOp::SetStencilTestEnable:
        case CmdOp::SetStencilOp:
        case CmdOp::SetDepthBoundsTestEnable:
        case CmdOp::SetViewportWithCount:
        case CmdOp::SetScissorWithCount:
        case CmdOp::BindVertexBuffers2:
        case CmdOp::NextSubpass:
        case CmdOp::CopyQueryPoolResults:
        case CmdOp::BeginQueryIndexed:
        case CmdOp::EndQueryIndexed:
        case CmdOp::SetEvent2:
        case CmdOp::ResetEvent2:
        case CmdOp::WaitEvents2:
        case CmdOp::PipelineBarrier2:
        case CmdOp::None:
            break;
        }
    }
}

void ReplayCommandBuffer(VkCommandBuffer cb)
{
    ReplayWork work{};
    ReplayCommandBufferWithOwner(cb, CurrentOwnerPid(), &work, /*nested=*/false);
}

} // namespace internal

VkResult VkQueueSubmit(VkQueue q, u32 cb_count, const VkCommandBuffer* cbs, VkFence signal_fence)
{
    LogOnce(EpQueueSubmit, "vkQueueSubmit");
    if (!HandleInRange(q, kQueueBase) || (cbs == nullptr && cb_count != 0))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    u32 q_dev_slot = 0u;
    u64 pinned_mem_mask[kPoolBitmapWords]{};
    u64 pinned_shader_mask[kPoolBitmapWords]{};
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        const u32 q_slot = SlotOf(q, kQueueBase);
        if (!PoolIsLiveForCaller(g_queue_pool, q_slot, caller))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        q_dev_slot = g_queue_data[q_slot].owning_device_slot;
        if (!PoolIsLiveForCaller(g_device_pool, q_dev_slot, caller))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        if (signal_fence != 0 && !FenceSlotLiveForDeviceLocked(signal_fence, caller, q_dev_slot, nullptr))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        for (u32 i = 0; i < cb_count; ++i)
        {
            // A buffer that was never ended, or was reset since, has nothing to
            // run: the program hears that here instead of getting an empty frame
            // and a signalled fence.
            if (!HandleInRange(cbs[i], kCmdBufBase) ||
                !PoolIsLiveForCaller(g_cmdbuf_pool, SlotOf(cbs[i], kCmdBufBase), caller) ||
                g_cmdbuf_data[SlotOf(cbs[i], kCmdBufBase)].state != CbState::Executable)
            {
                sync::SpinLockRelease(g_vk_lock, flags);
                return VkResult::ErrorInitializationFailed;
            }
        }
        for (u32 s = 0; s < kPoolCapacity; ++s)
        {
            const u32 word = s >> 6;
            const u64 bit = 1ULL << (s & 63u);
            if (PoolIsLiveForCaller(g_memory_pool, s, caller) && !g_memory_data[s].retiring)
            {
                ++g_memory_data[s].replay_pins;
                pinned_mem_mask[word] |= bit;
            }
            if (PoolIsLiveForCaller(g_shader_pool, s, caller) &&
                (!g_shader_data[s].pending_destroy || g_shader_data[s].pipeline_pins > 0))
            {
                ++g_shader_data[s].replay_pins;
                pinned_shader_mask[word] |= bit;
            }
        }
        ActiveSubmitEnterLocked(caller);
        ++g_queue_submits;
        sync::SpinLockRelease(g_vk_lock, flags);
    }

    // One budget for all command buffers of this submit. When it runs out, or
    // the task is being killed, the rest is dropped. A replay cut short unwinds
    // like a finished one (pins, deferred frees, and the fence below, so that no
    // waiter is left behind), but does not claim success.
    ReplayWork work{};
    for (u32 i = 0; i < cb_count && !work.stopped; ++i)
        ReplayCommandBufferWithOwner(cbs[i], caller, &work, /*nested=*/false);

    // Unpin all slots and drain any deferred teardowns (including memory or
    // shader objects allocated and freed mid-submit while this submit was
    // active) iteratively so the 16 KiB kernel stack never holds
    // kPoolCapacity-sized arrays.
    bool submit_left = false;
    bool overflow_cleared = false;
    for (u32 s = 0; s < kPoolCapacity;)
    {
        MemoryTeardownPayload mem_td{};
        bool has_mem_td = false;
        ShaderTeardownPayload sh_td{};
        bool has_sh_td = false;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            if (!submit_left)
            {
                u32 fslot = 0u;
                if (signal_fence != 0 && FenceSlotLiveForDeviceLocked(signal_fence, caller, q_dev_slot, &fslot))
                    g_fence_data[fslot].signalled = true;
                overflow_cleared = ActiveSubmitLeaveLocked(caller);
                submit_left = true;
            }
            for (; s < kPoolCapacity; ++s)
            {
                const u32 word = s >> 6;
                const u64 bit = 1ULL << (s & 63u);
                if (PoolIsLive(g_memory_pool, s))
                {
                    auto& rec = g_memory_data[s];
                    if ((pinned_mem_mask[word] & bit) != 0ULL && rec.replay_pins > 0)
                        --rec.replay_pins;
                    const bool owner_matches = (rec.owner_pid == caller);
                    const bool foreign_unmapped_drain = (overflow_cleared && rec.mapped_as == nullptr);
                    if (rec.retiring && MemoryCanFinalizeLocked(rec) && (owner_matches || foreign_unmapped_drain))
                    {
                        mem_td = BeginMemoryTeardownLocked(s);
                        has_mem_td = true;
                    }
                }
                if (PoolIsLive(g_shader_pool, s))
                {
                    auto& rec = g_shader_data[s];
                    if ((pinned_shader_mask[word] & bit) != 0ULL && rec.replay_pins > 0)
                        --rec.replay_pins;
                    if (rec.pending_destroy && ShaderCanFinalizeLocked(rec) &&
                        (rec.owner_pid == caller || overflow_cleared))
                    {
                        sh_td = ShaderTeardownPayload{rec.spirv_program, rec.code_copy};
                        rec = ShaderRecord{};
                        (void)PoolFree(g_shader_pool, s);
                        has_sh_td = true;
                    }
                }
                if (has_mem_td || has_sh_td)
                {
                    ++s;
                    break;
                }
            }
            sync::SpinLockRelease(g_vk_lock, flags);
        }
        if (has_sh_td)
        {
            if (sh_td.prog != nullptr)
                mm::KFree(sh_td.prog);
            if (sh_td.code_copy != nullptr)
                mm::KFree(sh_td.code_copy);
        }
        if (has_mem_td)
            (void)FinishMemoryTeardown(mem_td);
    }
    return work.stopped ? VkResult::ErrorDeviceLost : VkResult::Success;
}

// -------------------------------------------------------------------
// Sync primitives.
// -------------------------------------------------------------------

VkResult VkCreateFence(VkDevice dev, bool signalled, VkFence* out)
{
    if (!HandleInRange(dev, kDeviceBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 dev_slot = 0u;
    if (!DeviceSlotLiveForCallerLocked(dev, caller, &dev_slot))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    u32 gen = 0;
    if (!FenceAllocSlotLocked(caller, &slot, &gen))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_fence_data[slot].signalled = signalled;
    g_fence_data[slot].generation = gen;
    g_fence_data[slot].owning_device_slot = dev_slot;
    const VkFence handle = FenceHandleFor(slot, gen);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyFence(VkDevice dev, VkFence fence)
{
    if (fence == 0)
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 dev_slot = 0u;
    u32 slot = 0u;
    if (DeviceSlotLiveForCallerLocked(dev, caller, &dev_slot) &&
        FenceSlotLiveForDeviceLocked(fence, caller, dev_slot, &slot))
    {
        g_fence_data[slot] = FenceRecord{};
        (void)PoolFree(g_fence_pool, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkResetFences(VkDevice dev, u32 count, const VkFence* fences)
{
    if (fences == nullptr && count != 0)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 dev_slot = 0u;
    if (!DeviceSlotLiveForCallerLocked(dev, caller, &dev_slot))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    for (u32 i = 0; i < count; ++i)
    {
        if (fences[i] == 0 || !FenceSlotLiveForDeviceLocked(fences[i], caller, dev_slot, nullptr))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
    }
    for (u32 i = 0; i < count; ++i)
    {
        u32 slot = 0u;
        if (FenceSlotLiveForDeviceLocked(fences[i], caller, dev_slot, &slot))
            g_fence_data[slot].signalled = false;
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkGetFenceStatus(VkDevice dev, VkFence fence)
{
    if (fence == 0)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    u32 dev_slot = 0u;
    u32 slot = 0u;
    if (!DeviceSlotLiveForCallerLocked(dev, caller, &dev_slot) ||
        !FenceSlotLiveForDeviceLocked(fence, caller, dev_slot, &slot))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const bool signalled = g_fence_data[slot].signalled;
    sync::SpinLockRelease(g_vk_lock, flags);
    return signalled ? VkResult::Success : VkResult::NotReady;
}

VkResult VkWaitForFencesMeasured(VkDevice dev, u32 count, const VkFence* fences, u64 timeout_ns, bool wait_all,
                                 u64* elapsed_ns_out)
{
    if (elapsed_ns_out != nullptr)
        *elapsed_ns_out = 0;
    if (fences == nullptr && count != 0)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();

    // One pass over the fence array under g_vk_lock. The lock is released
    // before returning, so the loop can yield to the thread whose
    // VkQueueSubmit will signal the fence. Generation-encoded handles ensure
    // a fence destroyed and immediately reallocated in the same slot still
    // fails validation as Invalid.
    auto poll = [&]() -> FencePoll
    {
        u32 signalled = 0;
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        u32 dev_slot = 0u;
        if (!DeviceSlotLiveForCallerLocked(dev, caller, &dev_slot))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return FencePoll::Invalid;
        }
        for (u32 i = 0; i < count; ++i)
        {
            u32 slot = 0u;
            if (!FenceSlotLiveForDeviceLocked(fences[i], caller, dev_slot, &slot))
            {
                sync::SpinLockRelease(g_vk_lock, flags);
                return FencePoll::Invalid;
            }
            if (g_fence_data[slot].signalled)
                ++signalled;
        }
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkFencePollAggregate(count, signalled, wait_all);
    };
    auto now = []() -> u64 { return ::duetos::time::MonotonicNs(); };
    auto yield = []() { ::duetos::sched::SchedYield(); };

    // GAP: polled wait (yield loop), not a KEvent/timeline wait -- revisit
    // when the drm_syncobj-shaped u64 timeline primitive from
    // GPU-Implementation-Notes "Vulkan WSI -- real sync primitives" lands.
    switch (VkFenceWaitLoop(timeout_ns, poll, now, yield, elapsed_ns_out))
    {
    case FenceWaitOutcome::Satisfied:
        return VkResult::Success;
    case FenceWaitOutcome::TimedOut:
        return VkResult::Timeout;
    case FenceWaitOutcome::Invalid:
        break;
    }
    return VkResult::ErrorInitializationFailed;
}

VkResult VkWaitForFences(VkDevice dev, u32 count, const VkFence* fences, u64 timeout_ns, bool wait_all)
{
    return VkWaitForFencesMeasured(dev, count, fences, timeout_ns, wait_all, nullptr);
}

VkResult VkCreateSemaphore(VkDevice dev, VkSemaphore* out)
{
    if (!HandleInRange(dev, kDeviceBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_semaphore_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_semaphore_data[slot].signalled = false;
    const VkSemaphore handle = HandleFor(kSemaphoreBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

namespace internal
{
bool SignalSemaphoreInternal(VkSemaphore sem)
{
    if (sem == 0 || !HandleInRange(sem, kSemaphoreBase))
        return false;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(sem, kSemaphoreBase);
    const bool ok = PoolIsLiveForCaller(g_semaphore_pool, slot, caller);
    if (ok)
        g_semaphore_data[slot].signalled = true;
    sync::SpinLockRelease(g_vk_lock, flags);
    return ok;
}

bool ConsumeSemaphoreInternal(VkSemaphore sem)
{
    if (sem == 0 || !HandleInRange(sem, kSemaphoreBase))
        return false;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(sem, kSemaphoreBase);
    bool was_signalled = false;
    if (PoolIsLiveForCaller(g_semaphore_pool, slot, caller))
    {
        was_signalled = g_semaphore_data[slot].signalled;
        g_semaphore_data[slot].signalled = false;
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return was_signalled;
}

bool SemaphoreIsSignalled(VkSemaphore sem)
{
    if (sem == 0 || !HandleInRange(sem, kSemaphoreBase))
        return false;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(sem, kSemaphoreBase);
    const bool signalled = PoolIsLiveForCaller(g_semaphore_pool, slot, caller) && g_semaphore_data[slot].signalled;
    sync::SpinLockRelease(g_vk_lock, flags);
    return signalled;
}
} // namespace internal

void VkDestroySemaphore(VkDevice dev, VkSemaphore sem)
{
    (void)dev;
    if (sem == 0 || !HandleInRange(sem, kSemaphoreBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(sem, kSemaphoreBase);
    if (PoolIsLiveForCaller(g_semaphore_pool, slot, caller))
    {
        g_semaphore_data[slot] = SemaphoreRecord{};
        (void)PoolFree(g_semaphore_pool, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}


// -------------------------------------------------------------------
// Stats accessor — graphics.cpp's GraphicsStatsRead reads this and
// then overlays the D3D-side counters.
// -------------------------------------------------------------------

GraphicsStats VkStatsSnapshot()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    GraphicsStats s{};
    s.vk_instances_live = g_instance_pool.live;
    s.vk_instances_created = g_instance_pool.created;
    s.vk_instances_destroyed = g_instance_pool.destroyed;
    s.vk_devices_live = g_device_pool.live;
    s.vk_devices_created = g_device_pool.created;
    s.vk_devices_destroyed = g_device_pool.destroyed;
    s.vk_command_pools_live = g_cmdpool_pool.live;
    s.vk_command_buffers_live = g_cmdbuf_pool.live;
    s.vk_shader_modules_live = g_shader_pool.live;
    s.vk_pipelines_live = g_pipeline_pool.live;
    s.vk_render_passes_live = g_renderpass_pool.live;
    s.vk_framebuffers_live = g_framebuffer_pool.live;
    s.vk_images_live = g_image_pool.live;
    s.vk_image_views_live = g_imageview_pool.live;
    s.vk_buffers_live = g_buffer_pool.live;
    s.vk_device_memory_live = g_memory_pool.live;
    s.vk_fences_live = g_fence_pool.live;
    s.vk_semaphores_live = g_semaphore_pool.live;
    s.vk_pipeline_layouts_live = g_pipelinelayout_pool.live;
    s.vk_descriptor_set_layouts_live = g_desc_set_layout_pool.live;
    s.vk_descriptor_pools_live = g_desc_pool_pool.live;
    s.vk_descriptor_sets_live = g_desc_set_pool.live;
    s.vk_descriptor_writes = g_descriptor_writes;
    s.vk_surfaces_live = g_surface_pool.live;
    s.vk_swapchains_live = g_swapchain_pool.live;
    s.vk_swapchain_acquires = g_swapchain_acquires;
    s.vk_swapchain_presents = g_swapchain_presents;
    s.vk_buffer_copy_bytes = g_buffer_copy_bytes;
    s.vk_buffer_fill_bytes = g_buffer_fill_bytes;
    s.vk_push_constant_writes = g_push_constant_writes;
    s.vk_pipeline_barriers = g_pipeline_barriers;
    s.vk_dispatches = g_dispatches;
    s.vk_image_upload_pixels = g_image_upload_pixels;
    s.vk_triangles_drawn = g_triangles_drawn;
    s.vk_samplers_live = g_sampler_pool.live;
    s.vk_events_live = g_event_pool.live;
    s.vk_pipeline_caches_live = g_pipeline_cache_pool.live;
    s.vk_query_pools_live = g_query_pool_pool.live;
    s.vk_queries_executed = g_queries_executed;
    s.vk_memory_maps = g_memory_maps;
    s.vk_dynamic_renderings = g_dynamic_renderings;
    s.vk_debug_labels = g_debug_labels;
    s.vk_secondary_executes = g_secondary_executes;
    s.vk_secondary_ops_replayed = g_secondary_ops_replayed;
    s.vk_push_descriptor_writes = g_push_descriptor_writes;
    s.vk_queue_submits = g_queue_submits;
    s.vk_command_recorded = g_command_recorded;
    s.vk_command_replayed = g_command_replayed;
    s.vk_clear_pixels_painted = g_clear_pixels_painted;
    s.vk_invalid_spirv_rejections = g_invalid_spirv_rejections;
    s.vk_spirv_modules_parsed = g_spirv_modules_parsed;
    s.vk_spirv_entry_points_seen = g_spirv_entry_points_seen;
    s.vk_spirv_capabilities_seen = g_spirv_capabilities_seen;
    s.vk_spirv_decorations_seen = g_spirv_decorations_seen;
    s.vk_spirv_execution_modes_seen = g_spirv_execution_modes_seen;
    s.vk_spirv_programs_built = g_spirv_programs_built;
    s.vk_spirv_program_build_failures = g_spirv_program_build_failures;
    s.vk_spirv_entry_point_executions = __atomic_load_n(&g_spirv_entry_point_executions, __ATOMIC_RELAXED);
    s.vk_spirv_step_budget_exhausted = g_spirv_step_budget_exhausted;
    s.vk_shader_raster_draws_painted = g_shader_raster_draws_painted;
    s.vk_shader_raster_draws_skipped = g_shader_raster_draws_skipped;
    sync::SpinLockRelease(g_vk_lock, flags);
    return s;
}

u32 VkReapByOwner(u64 pid)
{
    if (pid == 0)
        return 0;

    u32 reaped = 0;

    auto reap_simple_pool = [&](Pool& pool)
    {
        for (u32 s = 0; s < kPoolCapacity; ++s)
        {
            if (PoolIsLive(pool, s) && pool.owner_pid[s] == pid)
            {
                (void)PoolFree(pool, s);
                ++reaped;
            }
        }
    };
    auto reap_zero_pool = [&](Pool& pool, auto& data)
    {
        for (u32 s = 0; s < kPoolCapacity; ++s)
        {
            if (PoolIsLive(pool, s) && pool.owner_pid[s] == pid)
            {
                data[s] = {};
                (void)PoolFree(pool, s);
                ++reaped;
            }
        }
    };

    u16* detached_depths[kMaxDepthSurfaces]{};
    u32 detached_depth_count = 0;
    u8* detached_stencils[kMaxDepthSurfaces]{};
    u32 detached_stencil_count = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);

        for (u32 s = 0; s < kPoolCapacity; ++s)
        {
            if (PoolIsLive(g_swapchain_pool, s) && g_swapchain_pool.owner_pid[s] == pid)
            {
                auto& sc = g_swapchain_data[s];
                for (u32 i = 0; i < sc.image_count; ++i)
                {
                    if (HandleInRange(sc.images[i], kImageBase))
                    {
                        const u32 islot = SlotOf(sc.images[i], kImageBase);
                        u16* d = DepthSurfaceDetachLocked(sc.images[i]);
                        if (d != nullptr && detached_depth_count < kMaxDepthSurfaces)
                            detached_depths[detached_depth_count++] = d;
                        u8* st = StencilSurfaceDetachLocked(sc.images[i]);
                        if (st != nullptr && detached_stencil_count < kMaxDepthSurfaces)
                            detached_stencils[detached_stencil_count++] = st;
                        g_image_data[islot] = ImageRecord{};
                        if (PoolFree(g_image_pool, islot))
                            ++reaped;
                    }
                }
                sc = SwapchainRecord{};
                (void)PoolFree(g_swapchain_pool, s);
                ++reaped;
            }
        }

        reap_simple_pool(g_cmdpool_pool);
        reap_zero_pool(g_framebuffer_pool, g_framebuffer_data);
        reap_zero_pool(g_imageview_pool, g_imageview_data);
        for (u32 s = 0; s < kPoolCapacity; ++s)
        {
            if (PoolIsLive(g_image_pool, s) && g_image_pool.owner_pid[s] == pid)
            {
                const VkImage img_h = HandleFor(kImageBase, s);
                u16* d = DepthSurfaceDetachLocked(img_h);
                if (d != nullptr && detached_depth_count < kMaxDepthSurfaces)
                    detached_depths[detached_depth_count++] = d;
                u8* st = StencilSurfaceDetachLocked(img_h);
                if (st != nullptr && detached_stencil_count < kMaxDepthSurfaces)
                    detached_stencils[detached_stencil_count++] = st;
            }
        }
        reap_zero_pool(g_image_pool, g_image_data);
        reap_zero_pool(g_buffer_pool, g_buffer_data);
        for (u32 s = 0; s < kPoolCapacity; ++s)
        {
            if (!PoolIsLive(g_pipeline_pool, s) || g_pipeline_pool.owner_pid[s] != pid)
                continue;
            const VkShaderModule mods[3] = {g_pipeline_data[s].vertex_shader, g_pipeline_data[s].fragment_shader,
                                            g_pipeline_data[s].compute_shader};
            for (u32 m = 0; m < 3; ++m)
            {
                u32 sh = 0;
                u32 sgen = 0;
                if (mods[m] != 0 && ShaderHandleDecode(mods[m], &sh, &sgen))
                {
                    if (PoolIsLive(g_shader_pool, sh) && g_shader_data[sh].generation == sgen &&
                        g_shader_data[sh].pipeline_pins > 0)
                        --g_shader_data[sh].pipeline_pins;
                }
            }
        }
        reap_zero_pool(g_pipeline_pool, g_pipeline_data);
        reap_simple_pool(g_pipelinelayout_pool);
        reap_simple_pool(g_renderpass_pool);
        reap_zero_pool(g_desc_set_pool, g_desc_set_data);
        reap_zero_pool(g_desc_pool_pool, g_desc_pool_data);
        reap_zero_pool(g_desc_set_layout_pool, g_desc_set_layout_data);
        reap_zero_pool(g_fence_pool, g_fence_data);
        reap_zero_pool(g_semaphore_pool, g_semaphore_data);
        reap_zero_pool(g_sampler_pool, g_sampler_data);
        reap_zero_pool(g_event_pool, g_event_data);
        reap_zero_pool(g_pipeline_cache_pool, g_pipeline_cache_data);
        reap_zero_pool(g_query_pool_pool, g_query_pool_data);
        reap_zero_pool(g_queue_pool, g_queue_data);
        reap_simple_pool(g_device_pool);
        reap_zero_pool(g_phys_pool, g_phys_data);
        reap_simple_pool(g_surface_pool);
        reap_simple_pool(g_instance_pool);

        for (u32 i = 0; i < kMaxDebugLabels; ++i)
        {
            if (g_debug_label_table[i].owner_pid == pid)
                g_debug_label_table[i] = DebugLabelEntry{};
        }

        sync::SpinLockRelease(g_vk_lock, flags);
    }

    for (u32 i = 0; i < detached_depth_count; ++i)
        mm::KFree(detached_depths[i]);
    for (u32 i = 0; i < detached_stencil_count; ++i)
        mm::KFree(detached_stencils[i]);
    // iteratively outside g_vk_lock to avoid kPoolCapacity-sized stack frames.
    for (u32 s = 0; s < kPoolCapacity;)
    {
        CmdRecord* ops_to_free = nullptr;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            for (; s < kPoolCapacity; ++s)
            {
                if (PoolIsLive(g_cmdbuf_pool, s) && g_cmdbuf_pool.owner_pid[s] == pid)
                {
                    ops_to_free = DetachCmdBufferLocked(s);
                    (void)PoolFree(g_cmdbuf_pool, s);
                    ++reaped;
                    if (ops_to_free != nullptr)
                    {
                        ++s;
                        break;
                    }
                }
            }
            sync::SpinLockRelease(g_vk_lock, flags);
        }
        if (ops_to_free != nullptr)
            mm::KFree(ops_to_free);
    }

    for (u32 s = 0; s < kPoolCapacity;)
    {
        ShaderTeardownPayload sh_td{};
        bool has_sh_td = false;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            for (; s < kPoolCapacity; ++s)
            {
                if (PoolIsLive(g_shader_pool, s) && g_shader_data[s].owner_pid == pid)
                {
                    auto& rec = g_shader_data[s];
                    ++reaped;
                    if (!ShaderCanFinalizeLocked(rec))
                    {
                        rec.pending_destroy = true;
                        g_shader_pool.owner_pid[s] = 0;
                    }
                    else
                    {
                        sh_td = ShaderTeardownPayload{rec.spirv_program, rec.code_copy};
                        rec = ShaderRecord{};
                        (void)PoolFree(g_shader_pool, s);
                        has_sh_td = true;
                        ++s;
                        break;
                    }
                }
            }
            sync::SpinLockRelease(g_vk_lock, flags);
        }
        if (has_sh_td)
        {
            if (sh_td.prog != nullptr)
                mm::KFree(sh_td.prog);
            if (sh_td.code_copy != nullptr)
                mm::KFree(sh_td.code_copy);
        }
    }

    for (u32 s = 0; s < kPoolCapacity;)
    {
        MemoryTeardownPayload mem_td{};
        bool has_mem_td = false;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
            for (; s < kPoolCapacity; ++s)
            {
                if (PoolIsLive(g_memory_pool, s) && g_memory_data[s].owner_pid == pid)
                {
                    UnbindMemoryDependenciesLocked(HandleFor(kMemoryBase, s));
                    auto& rec = g_memory_data[s];
                    ++reaped;
                    if (!MemoryCanFinalizeLocked(rec))
                    {
                        rec.retiring = true;
                        g_memory_pool.owner_pid[s] = 0;
                    }
                    else
                    {
                        mem_td = BeginMemoryTeardownLocked(s);
                        has_mem_td = true;
                        ++s;
                        break;
                    }
                }
            }
            sync::SpinLockRelease(g_vk_lock, flags);
        }
        // The process has no task left, so nothing should hold a lease any
        // more. If the unmap is refused all the same, keeping the frames is the
        // only safe answer: they are still mapped.
        if (has_mem_td && !FinishMemoryTeardown(mem_td))
            KLOG_WARN_V("subsystems/graphics", "vk reap: device memory still mapped, bytes kept",
                        mem_td.page_count * mm::kPageSize);
    }

    return reaped;
}

bool VkHasBorrowedUserMappings(const core::Process* owner)
{
    if (owner == nullptr || owner->pid == 0)
        return false;
    const u64 pid = owner->pid;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    for (u32 s = 0; s < kPoolCapacity; ++s)
    {
        if (!PoolIsLive(g_memory_pool, s))
            continue;
        const auto& rec = g_memory_data[s];
        if (rec.owner_pid == pid &&
            ((rec.mapped_as != nullptr && rec.user_mapped_va != 0) || rec.map_in_flight || rec.unmap_in_flight))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return true;
        }
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return false;
}

// -------------------------------------------------------------------
// Cross-TU bridge for the boot self-test (graphics_vk_selftest.cpp).
// -------------------------------------------------------------------
//
// The selftest needs read access to a handful of internal counters
// and the leak-walk over every per-kind handle pool.  We expose
// those through a thin `internal::` namespace declared in
// `graphics_vk_internal.h` rather than reaching into the anon-ns
// state directly — this keeps the implementation TU's static
// storage truly private while the selftest TU stays
// self-contained.

} // namespace duetos::subsystems::graphics

namespace duetos::subsystems::graphics::internal
{

u32 DynamicRenderingsCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_dynamic_renderings;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 SecondaryExecutesCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_secondary_executes;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 SecondaryOpsReplayedCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_secondary_ops_replayed;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 PushDescriptorWritesCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_push_descriptor_writes;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 InvalidSpirvRejectionsCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_invalid_spirv_rejections;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 CommandRecordedCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_command_recorded;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 CommandReplayedCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_command_replayed;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 SpirvModulesParsedCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_spirv_modules_parsed;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 SpirvEntryPointsSeenCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_spirv_entry_points_seen;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 SpirvCapabilitiesSeenCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_spirv_capabilities_seen;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 TrianglesDrawnCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_triangles_drawn;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}
u32 ImageClearPixelsCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 v = g_image_clear_pixels;
    sync::SpinLockRelease(g_vk_lock, flags);
    return v;
}

bool LeakCheckHandlePools()
{
    const Pool* pools[] = {
        &g_instance_pool,    &g_phys_pool,      &g_device_pool,          &g_queue_pool,     &g_cmdpool_pool,
        &g_cmdbuf_pool,      &g_shader_pool,    &g_pipelinelayout_pool,  &g_pipeline_pool,  &g_renderpass_pool,
        &g_framebuffer_pool, &g_image_pool,     &g_imageview_pool,       &g_buffer_pool,    &g_memory_pool,
        &g_fence_pool,       &g_semaphore_pool, &g_desc_set_layout_pool, &g_desc_pool_pool, &g_desc_set_pool,
        &g_surface_pool,     &g_swapchain_pool, &g_sampler_pool,         &g_event_pool,     &g_pipeline_cache_pool,
        &g_query_pool_pool};
    const char* names[] = {
        "instance",        "physical-device", "device",        "queue",       "command-pool", "command-buffer",
        "shader-module",   "pipeline-layout", "pipeline",      "render-pass", "framebuffer",  "image",
        "image-view",      "buffer",          "device-memory", "fence",       "semaphore",    "descriptor-set-layout",
        "descriptor-pool", "descriptor-set",  "surface",       "swapchain",   "sampler",      "event",
        "pipeline-cache",  "query-pool"};
    constexpr u32 n = static_cast<u32>(sizeof(pools) / sizeof(pools[0]));
    u32 leaked_live = 0;
    const char* leaked_name = nullptr;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        for (u32 i = 0; i < n; ++i)
        {
            if (pools[i]->live != 0)
            {
                leaked_live = pools[i]->live;
                leaked_name = names[i];
                break;
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    if (leaked_name != nullptr)
    {
        KLOG_WARN_V("subsystems/graphics", "[selftest:graphics] handle pool leaked after teardown", leaked_live);
        KLOG_WARN(leaked_name, "  ^-- which pool");
        return false;
    }
    return true;
}

} // namespace duetos::subsystems::graphics::internal
