#pragma once

#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_spirv.h"
#include "subsystems/graphics/vk_depth_rt.h"

#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "sync/spinlock.h"
#include "util/types.h"

/*
 * DuetOS — Vulkan ICD internal interface.
 *
 * Cross-TU surface used to split the Vulkan ICD across more
 * than one TU.  Today: graphics_vk.cpp (entry-point
 * implementations + storage definitions) and
 * graphics_vk_selftest.cpp (boot self-test).  The header is
 * sized for arbitrary further splits — every per-kind handle
 * pool, every record struct, every shared helper and every
 * counter is declared here so a follow-on slice can carve out
 * graphics_vk_commands.cpp / _wsi.cpp / _misc.cpp without
 * further header churn.
 *
 * Discipline:
 *   - Types + constants live here as inline definitions.
 *   - Helpers small enough to inline (Pool primitives + handle
 *     range maths) live here as inline functions.
 *   - Per-kind handle storage lives here as `extern` decls;
 *     the storage is defined exactly once in graphics_vk.cpp.
 *   - Counters likewise — `extern` here, defined in
 *     graphics_vk.cpp.
 *
 * Not part of the public Vulkan ICD surface.  Userland code
 * never includes this file.
 */

namespace duetos::subsystems::graphics::internal
{

// -------------------------------------------------------------------
// Pool primitive + per-kind base ranges.
// -------------------------------------------------------------------
//
// Every Vk* type has its own handle pool: a fixed-size bitmap
// of live slots plus a per-kind base.  A handle is `base + slot`.
// Capacity is sized for the canonical self-test path plus a
// comfortable headroom; this is a v0 ICD, not a benchmark.

inline constexpr u32 kPoolCapacity = 256;
inline constexpr u32 kPoolBitmapWords = (kPoolCapacity + 63u) / 64u;
static_assert(kPoolCapacity <= kPoolBitmapWords * 64u, "kPoolBitmapWords must cover kPoolCapacity");

struct Pool
{
    u32 live = 0;
    u32 created = 0;
    u32 destroyed = 0;
    u64 used_bitmap[kPoolBitmapWords] = {}; // bit (slot & 63) of word (slot >> 6) = slot live
    u64 owner_pid[kPoolCapacity] = {};
};

inline bool PoolAlloc(Pool& p, u32* slot_out, u64 owner_pid = 0)
{
    for (u32 i = 0; i < kPoolCapacity; ++i)
    {
        const u32 word = i >> 6;
        const u64 bit = 1ULL << (i & 63u);
        if ((p.used_bitmap[word] & bit) == 0ULL)
        {
            p.used_bitmap[word] |= bit;
            p.owner_pid[i] = owner_pid;
            ++p.live;
            ++p.created;
            *slot_out = i;
            return true;
        }
    }
    return false;
}

inline bool PoolFree(Pool& p, u32 slot)
{
    if (slot >= kPoolCapacity)
        return false;
    const u32 word = slot >> 6;
    const u64 bit = 1ULL << (slot & 63u);
    if ((p.used_bitmap[word] & bit) == 0ULL)
        return false;
    p.used_bitmap[word] &= ~bit;
    p.owner_pid[slot] = 0;
    --p.live;
    ++p.destroyed;
    return true;
}

inline bool PoolIsLive(const Pool& p, u32 slot)
{
    if (slot >= kPoolCapacity)
        return false;
    return (p.used_bitmap[slot >> 6] & (1ULL << (slot & 63u))) != 0ULL;
}

inline bool PoolIsLiveForCaller(const Pool& p, u32 slot, u64 caller_pid)
{
    return PoolIsLive(p, slot) && (caller_pid == 0 || p.owner_pid[slot] == caller_pid);
}

inline constexpr u64 kInstanceBase = 0x1'0000;
inline constexpr u64 kPhysDevBase = 0x2'0000;
inline constexpr u64 kDeviceBase = 0x3'0000;
inline constexpr u64 kQueueBase = 0x4'0000;
inline constexpr u64 kCmdPoolBase = 0x5'0000;
inline constexpr u64 kCmdBufBase = 0x6'0000;
inline constexpr u64 kShaderBase = 0x7'0000;
inline constexpr u64 kPipelineLayoutBase = 0x8'0000;
inline constexpr u64 kPipelineBase = 0x9'0000;
inline constexpr u64 kRenderPassBase = 0xA'0000;
inline constexpr u64 kFramebufferBase = 0xB'0000;
inline constexpr u64 kImageBase = 0xC'0000;
inline constexpr u64 kImageViewBase = 0xD'0000;
inline constexpr u64 kBufferBase = 0xE'0000;
inline constexpr u64 kMemoryBase = 0xF'0000;
inline constexpr u64 kFenceBase = 0x10'0000;
inline constexpr u64 kSemaphoreBase = 0x11'0000;
inline constexpr u64 kDescSetLayoutBase = 0x12'0000;
inline constexpr u64 kDescPoolBase = 0x13'0000;
inline constexpr u64 kDescSetBase = 0x14'0000;
inline constexpr u64 kSurfaceBase = 0x15'0000;
inline constexpr u64 kSwapchainBase = 0x16'0000;
inline constexpr u64 kSamplerBase = 0x17'0000;
inline constexpr u64 kEventBase = 0x18'0000;
inline constexpr u64 kPipelineCacheBase = 0x19'0000;
inline constexpr u64 kQueryPoolBase = 0x1A'0000;

inline constexpr u32 kFenceGenShift = 32u;
inline constexpr u32 kFenceGenMask = 0x7FFFFFFFu;

inline u64 FenceHandleFor(u32 slot, u32 gen)
{
    return (static_cast<u64>(gen & kFenceGenMask) << kFenceGenShift) | (kFenceBase + slot);
}

inline bool FenceHandleDecode(u64 h, u32* slot_out, u32* gen_out)
{
    if ((h & (1ull << 63)) != 0)
        return false;
    const u64 low = h & 0xFFFFFFFFull;
    const u32 gen = static_cast<u32>(h >> kFenceGenShift);
    if (gen == 0u || low < kFenceBase || low >= kFenceBase + kPoolCapacity)
        return false;
    if (slot_out != nullptr)
        *slot_out = static_cast<u32>(low - kFenceBase);
    if (gen_out != nullptr)
        *gen_out = gen;
    return true;
}

inline u64 ShaderHandleFor(u32 slot, u32 gen)
{
    return (static_cast<u64>(gen & kFenceGenMask) << kFenceGenShift) | (kShaderBase + slot);
}

inline bool ShaderHandleDecode(u64 h, u32* slot_out, u32* gen_out)
{
    if ((h & (1ull << 63)) != 0)
        return false;
    const u64 low = h & 0xFFFFFFFFull;
    const u32 gen = static_cast<u32>(h >> kFenceGenShift);
    if (gen == 0u || low < kShaderBase || low >= kShaderBase + kPoolCapacity)
        return false;
    if (slot_out != nullptr)
        *slot_out = static_cast<u32>(low - kShaderBase);
    if (gen_out != nullptr)
        *gen_out = gen;
    return true;
}

inline u64 PipelineHandleFor(u32 slot, u32 gen)
{
    return (static_cast<u64>(gen & kFenceGenMask) << kFenceGenShift) | (kPipelineBase + slot);
}

inline bool PipelineHandleDecode(u64 h, u32* slot_out, u32* gen_out)
{
    if ((h & (1ull << 63)) != 0)
        return false;
    const u64 low = h & 0xFFFFFFFFull;
    const u32 gen = static_cast<u32>(h >> kFenceGenShift);
    if (gen == 0u || low < kPipelineBase || low >= kPipelineBase + kPoolCapacity)
        return false;
    if (slot_out != nullptr)
        *slot_out = static_cast<u32>(low - kPipelineBase);
    if (gen_out != nullptr)
        *gen_out = gen;
    return true;
}

inline bool HandleInRange(u64 h, u64 base)
{
    return h >= base && h < base + kPoolCapacity;
}
inline u32 SlotOf(u64 h, u64 base)
{
    return static_cast<u32>(h - base);
}
inline u64 HandleFor(u64 base, u32 slot)
{
    return base + slot;
}

// -------------------------------------------------------------------
// Per-kind record types.
// -------------------------------------------------------------------

struct ImageRecord
{
    VkExtent3D extent;
    u32 flags;
    // DuetOS-internal format id. Maps to the same numbering as
    // VkGetPhysicalDeviceFormatProperties:
    //   0 = B8G8R8A8_UNORM (default), 1 = R8G8B8A8_UNORM,
    //   2 = R8_UNORM,                 3 = R8G8_UNORM,
    //   4 = R16_UNORM,                5 = R32G32B32A32_SFLOAT,
    //   6 = R8G8B8_UNORM,             7 = B8G8R8_UNORM,
    //   8 = R8G8B8A8_SRGB,            9 = R5G6B5_UNORM_PACK16,
    //  10 = R16G16B16A16_SFLOAT.
    // Drives texel-byte-stride + per-channel unpack/pack at sample
    // and storage-image read/write time. Defaults to 0 for any
    // legacy caller that goes through `VkCreateImage` without a
    // format param.
    u32 format;
    bool memory_bound;
    // Direct pointer into the bound DeviceMemory's host_ptr (when
    // the memory is HOST_VISIBLE). Set by `VkBindImageMemory`; the
    // texture-sample path reads through it to fetch texels.
    // nullptr when no memory has been bound or the memory type
    // isn't host-visible.
    void* backing;
    VkDeviceMemory bound_memory;
    u64 backing_offset;
};

// DuetOS-internal format ids. Maps to the same numbering as
// VkGetPhysicalDeviceFormatProperties and ImageRecord::format.
inline constexpr u32 kVkFormatB8G8R8A8Unorm = 0u;
inline constexpr u32 kVkFormatR8G8B8A8Unorm = 1u;
inline constexpr u32 kVkFormatR8Unorm = 2u;
inline constexpr u32 kVkFormatR8G8Unorm = 3u;
inline constexpr u32 kVkFormatR16Unorm = 4u;
inline constexpr u32 kVkFormatR32G32B32A32Sfloat = 5u;
inline constexpr u32 kVkFormatR8G8B8Unorm = 6u;
inline constexpr u32 kVkFormatB8G8R8Unorm = 7u;
inline constexpr u32 kVkFormatR8G8B8A8Srgb = 8u;
inline constexpr u32 kVkFormatR5G6B5UnormPack16 = 9u;
inline constexpr u32 kVkFormatR16G16B16A16Sfloat = 10u;
inline constexpr u32 kVkFormatMaxRecognised = 10u;

inline bool IsRecognisedImageFormat(u32 format)
{
    return format <= kVkFormatMaxRecognised;
}

/// Bytes consumed per texel for each recognised DuetOS-internal
/// format id. Drives offset arithmetic in the storage-image and
/// render-target paths. Returns 4 (BGRA8 stride) for any unknown
/// format so a bogus id can't divide-by-zero or wander past backing.
u32 BytesPerTexelForFormat(u32 format);

/// Canonical single-source format pack/unpack helpers used by
/// rasterizer targets, shader rasterizer targets, clears, copies,
/// blits, sampling, and storage-image reads/writes.
/// `argb` is packed 0xAARRGGBB; `rgba_sf32[4]` holds four Sf32 bit
/// patterns (R, G, B, A).
void PackPixelArgbToFormat(u32 format, u32 argb, u8* dst);
u32 UnpackPixelFormatToArgb(u32 format, const u8* src);
void PackPixelSf32ToFormat(u32 format, const u32 rgba_sf32[4], u8* dst);
void UnpackPixelFormatToSf32(u32 format, const u8* src, u32 out_rgba_sf32[4]);

struct ShaderRecord
{
    u64 byte_size;
    ShaderModuleInfo info;
    // Owning copy of the SPIR-V word stream (we keep our own
    // copy so the caller's pointer can go out of scope afte
    // VkCreateShaderModule). Allocated via mm::KMalloc; freed by
    // VkDestroyShaderModule.
    u32* code_copy;
    u64 code_word_count;
    // Parsed program — also owned, lazily allocated when the
    // module is first bound to a pipeline that the rasterize
    // can execute. nullptr if the module's structure doesn't
    // pass the v1 parser, in which case the rasterizer falls
    // back to the fixed-function path.
    spirv::Program* spirv_program;
    // Kernel-heap bytes this module holds (code_copy + spirv_program),
    // charged to the slot's owner pid until the record is freed. The
    // per-process / global shader quotas in VkCreateShaderModule sum it
    // over live g_shader_pool slots.
    u64 charged_bytes;
    u64 owner_pid;
    u32 generation;
    u32 replay_pins;
    u32 pipeline_pins;
    bool pending_destroy;
};

struct BufferRecord
{
    u64 size;
    bool memory_bound;
    void* backing;
    u64 backing_offset;
    VkDeviceMemory bound_memory;
};

struct ImageViewRecord
{
    VkImage image;
};

struct FramebufferRecord
{
    VkImageView attachment;
};

struct DeviceMemoryRecord
{
    u64 size;
    void* host_ptr;
    u32 type_index;
    bool host_visible;
    bool contiguous_frames_backed;
    bool map_in_flight;
    bool unmap_in_flight;
    bool retiring;
    u32 map_count;
    u32 replay_pins;
    u64 generation;
    mm::PhysAddr base_phys;
    u64 page_count;
    u64 charged_bytes;
    mm::PhysAddr* frame_list;
    mm::AddressSpace* mapped_as;
    u64 user_mapped_va;
    u64 owner_pid;
};

enum class CmdOp : u8
{
    None = 0,
    BeginRenderPass = 1,
    EndRenderPass = 2,
    BindPipeline = 3,
    ClearColorImage = 4,
    Draw = 5,
    DrawIndexed = 6,
    SetViewport = 7,
    SetScissor = 8,
    BindVertexBuffer = 9,
    BindIndexBuffer = 10,
    CopyBuffer = 11,
    FillBuffer = 12,
    PipelineBarrier = 13,
    PushConstants = 14,
    Dispatch = 15,
    CopyBufferToImage = 16,
    SetEvent = 17,
    ResetEvent = 18,
    WaitEvents = 19,
    BeginQuery = 20,
    EndQuery = 21,
    ResetQueryPool = 22,
    WriteTimestamp = 23,
    CopyImage = 24,
    BlitImage = 25,
    CopyImageToBuffer = 26,
    ResolveImage = 27,
    UpdateBuffer = 28,
    ClearAttachments = 29,
    ClearDepthStencilImage = 30,
    BeginRendering = 31,
    EndRendering = 32,
    SetLineWidth = 33,
    SetDepthBias = 34,
    SetBlendConstants = 35,
    SetDepthBounds = 36,
    SetStencilState = 37,
    BeginDebugLabel = 38,
    EndDebugLabel = 39,
    InsertDebugLabel = 40,
    PushDescriptor = 41,
    ExecuteCommands = 42,
    DrawIndirect = 43,
    DrawIndexedIndirect = 44,
    DispatchIndirect = 45,
    SetCullMode = 46,
    SetFrontFace = 47,
    SetPrimitiveTopology = 48,
    SetDepthTestEnable = 49,
    SetDepthWriteEnable = 50,
    SetDepthCompareOp = 51,
    SetStencilTestEnable = 52,
    SetStencilOp = 53,
    SetDepthBoundsTestEnable = 54,
    SetViewportWithCount = 55,
    SetScissorWithCount = 56,
    BindVertexBuffers2 = 57,
    NextSubpass = 58,
    CopyQueryPoolResults = 59,
    BeginQueryIndexed = 60,
    EndQueryIndexed = 61,
    SetEvent2 = 62,
    ResetEvent2 = 63,
    WaitEvents2 = 64,
    PipelineBarrier2 = 65,
    SetVertexFormatDuet = 66, // DuetOS extension: rasterizer vertex layout (0 = v0, 1 = v1)
    BindDescriptorSets = 67,  // Records the first bound descriptor set so the rasterizer hook can
                              // walk its bindings + call spirv::BindDescriptor per draw.
};

struct CmdRecord
{
    CmdOp op;
    VkImage image;
    VkRenderPass render_pass;
    VkFramebuffer framebuffer;
    VkRect2D area;
    VkClearColorValue color;
    VkPipelineBindPoint bind_point;
    VkPipeline pipeline;
    u32 vertex_count;
    u32 instance_count;
    u32 first_vertex;
    u32 first_instance;
    u32 index_count;
    u32 first_index;
    i32 vertex_offset;
    VkBuffer index_buffer;
    u64 index_offset;
    VkIndexType index_type;
    VkBuffer vertex_buffer;
    u64 vertex_offset_bytes;
    u32 vertex_binding;
    VkBuffer src_buffer;
    VkBuffer dst_buffer;
    u64 src_offset;
    u64 dst_offset;
    u64 region_size;
    u32 fill_pattern;
    u32 push_offset;
    u32 push_size;
    u8 push_data[kMaxPushConstantBytes];
    u32 dispatch_x;
    u32 dispatch_y;
    u32 dispatch_z;
    VkEvent event;
    VkQueryPool query_pool;
    u32 query_first;
    u32 query_count;
    u32 query_index;
    u32 region_width;
    u32 region_height;
    VkImage src_image;
    VkRect2D src_rect;
    VkRect2D dst_rect;
    VkFilter blit_filter;
    u32 depth_bits;
    u32 stencil;
    u32 attachment_count;
    u32 rect_count;
    VkCommandBuffer secondary_cb;
    u32 buffer_row_length;          // CopyBufferToImage
    VkViewportBitsDuet viewport;    // SetViewport
    VkDescriptorSet descriptor_set; // set handle on the BindDescriptorSets op
    u32 descriptor_set_index;       // target descriptor set slot (first_set + i)
};

inline constexpr u32 kCmdTapeInitialCapacity = 32;
inline constexpr u32 kCmdTapeCapacity = 1024;

enum class CbState : u8
{
    Initial = 0,
    Recording = 1,
    Executable = 2,
};

struct CmdBufferRecord
{
    CbState state;
    bool is_secondary;
    // First recording failure since Begin / Reset. vkCmd* returns nothing to the
    // program, so VkEndCommandBuffer reports it and refuses to make the buffer
    // executable.
    VkResult record_error;
    u32 op_count;
    u32 op_capacity;
    u64 generation; // bumped on alloc/free/reap so AppendOp unlock/relock detects slot reuse
    u32 pool_slot;  // the command pool it came from: reset and freed with that pool
    CmdRecord* ops; // KMalloc-backed growable tape (kCmdTapeInitialCapacity .. kCmdTapeCapacity)
};

/// Return a live command buffer slot to its initial, empty state and refund its
/// tape charge. Caller holds g_vk_lock, calls this before PoolFree (the charge is
/// keyed by the slot's owner) and KFrees the returned tape after dropping the lock.
[[nodiscard]] CmdRecord* DetachCmdBufferLocked(u32 slot);

/// Per-pipeline record. Today only tracks the bound shade
/// handles so the rasterizer can find the SPIR-V Program at
/// replay time. Future extensions: vertex input bindings,
/// rasterization state, blend state — each layer lands here
/// as it becomes meaningful.
struct PipelineRecord
{
    VkShaderModule vertex_shader;   // 0 if none (compute pipeline)
    VkShaderModule fragment_shader; // 0 if none (compute pipeline)
    VkShaderModule compute_shader;  // 0 if graphics
    u32 generation;
    // Vertex input description (set by VkSetVertexInputDuet).
    // When attribute_count > 0 the shader-rasterizer uses these
    // tuples to fetch each VS Input; otherwise it falls back to
    // the canonical 16-byte-per-Location layout.
    u32 vertex_binding_count;
    u32 vertex_attribute_count;
    VkVertexBindingDuet vertex_bindings[kMaxVertexBindings];
    VkVertexAttributeDuet vertex_attributes[kMaxVertexAttributes];
    // Set by VkSetPipelineStateDuet, which checked every value.
    bool has_fixed_state;
    VkPipelineStateDuet fixed_state;
};

struct DescriptorSetLayoutRecord
{
    u32 binding_count;
    VkDescriptorSetLayoutBinding bindings[kMaxDescriptorBindings];
};

struct DescriptorPoolRecord
{
    u32 max_sets;
    u32 sets_allocated;
};

/// Per-binding entry inside a DescriptorSetRecord. Captures the
/// type the binding was declared with + the resource handle the
/// caller pinned via VkUpdateDescriptorSet (an image / image-view
/// for sampled / storage types; a buffer for uniform / storage
/// buffer types).
struct DescriptorBinding
{
    u32 type;           // VkDescriptorType (Sampler / SampledImage / UniformBuffer / ...)
    u64 handle;         // VkImage / VkImageView / VkBuffer handle, or 0
    u64 sampler_handle; // For CombinedImageSampler: the VkSampler whose addressing
                        // mode + filter the executor honours at OpImageSample time.
                        // For Sampler bindings: the sampler handle itself (handle==0).
                        // 0 means "no sampler specified — fall back to default".
};

struct DescriptorSetRecord
{
    VkDescriptorPool pool;
    VkDescriptorSetLayout layout;
    u32 writes;
    // Snapshot of declared bindings captured from `layout` at
    // VkAllocateDescriptorSets time, so later VkDestroyDescriptorSetLayout
    // calls do not break descriptor-copy layout validation.
    u32 declared_mask;
    u32 declared_types[kMaxDescriptorBindings];
    // Per-binding state. v0 supports up to kMaxDescriptorBindings
    // bindings per set; the shader-rasterizer hook walks this on
    // each draw to populate the SPIR-V Program's descriptor table.
    DescriptorBinding bindings[kMaxDescriptorBindings];
};
static_assert(kMaxDescriptorBindings <= 32u, "DescriptorSetRecord::declared_mask is a u32 bitmask");

struct SwapchainRecord
{
    VkSurfaceKHR surface;
    VkExtent2D extent;
    u32 image_count;
    u32 next_image;
    u32 acquired_mask; // bit i set = image i is acquired and not yet presented
    u32 owning_device_slot;
    VkImage images[kMaxSwapchainImages];
};

struct EventRecord
{
    bool signalled;
};

struct PipelineCacheRecord
{
    u64 stored_size;
};

/// Per-sampler record. v0 captures the VkSamplerCreateInfo fields
/// the SPIR-V executor's OpImageSample path actually consults —
/// the three per-axis address modes and the mag/min filters.
/// `border_color` is fixed to 0 (transparent black) because the v0
/// VkSamplerCreateInfo doesn't expose a borderColor field yet; a
/// follow-on slice can plumb it through when callers need
/// per-sampler border tints.
struct SamplerRecord
{
    u8 address_mode_u; // VkSamplerAddressMode cast to u8
    u8 address_mode_v;
    u8 address_mode_w;
    u8 mag_filter; // VkFilter::Nearest = 0, Linear = 1
    u8 min_filter;
};

/// Per-fence state. `signalled` flips true when the submit that
/// the fence rides on completes; flips false on VkResetFences.
/// `VkWaitForFences` consults the bit. v0 submits are synchronous
/// so the bit is set at VkQueueSubmit return time — no blocking
/// path is needed today, but the structural backing is in place
/// for a real-GPU back-end to set it asynchronously.
struct FenceRecord
{
    bool signalled;
    u32 generation;
    u32 owning_device_slot;
};

/// Per-semaphore state. Binary semaphores: `signalled` flips true
/// on a queue-side signal (e.g. VkQueueSubmit's signal-semaphore
/// list), flips false on a queue-side wait that consumes it. The
/// signal/wait surface for VkQueueSubmit grows in a follow-on
/// slice; v0 captures the bit so VkAcquireNextImageKHR /
/// VkQueuePresentKHR can interact with it once the WSI side
/// passes real semaphores through.
struct SemaphoreRecord
{
    bool signalled;
};

inline constexpr u32 kMaxQueriesPerPool = 16;
struct QueryPoolRecord
{
    VkQueryType type;
    u32 query_count;
    u64 results[kMaxQueriesPerPool];
    bool available[kMaxQueriesPerPool];
};

struct PhysicalDeviceRecord
{
    u32 gpu_index;
    u32 owning_instance_slot; ///< Slot in g_instance_pool that allocated this phys; freed on VkDestroyInstance.
};

struct QueueRecord
{
    u32 owning_device_slot; ///< Slot in g_device_pool that vkGetDeviceQueue allocated from; freed on VkDestroyDevice.
};

// -------------------------------------------------------------------
// Synchronization + per-kind storage. Defined once in graphics_vk.cpp.
// -------------------------------------------------------------------

extern sync::SpinLock g_vk_lock;
u64 CurrentOwnerPid();
bool SnapshotBufferRecord(VkBuffer buffer, u64 expected_owner_pid, BufferRecord* out);
bool SnapshotImageRecord(VkImage image, u64 expected_owner_pid, ImageRecord* out);

extern Pool g_instance_pool;
extern Pool g_phys_pool;
extern Pool g_device_pool;
extern Pool g_queue_pool;
extern Pool g_cmdpool_pool;
extern Pool g_cmdbuf_pool;
extern Pool g_shader_pool;
extern Pool g_pipelinelayout_pool;
extern Pool g_pipeline_pool;
extern Pool g_renderpass_pool;
extern Pool g_framebuffer_pool;
extern Pool g_image_pool;
extern Pool g_imageview_pool;
extern Pool g_buffer_pool;
extern Pool g_memory_pool;
extern Pool g_fence_pool;
extern Pool g_semaphore_pool;
extern Pool g_desc_set_layout_pool;
extern Pool g_desc_pool_pool;
extern Pool g_desc_set_pool;
extern Pool g_surface_pool;
extern Pool g_swapchain_pool;
extern Pool g_sampler_pool;
extern Pool g_event_pool;
extern Pool g_pipeline_cache_pool;
extern Pool g_query_pool_pool;

extern ImageRecord g_image_data[kPoolCapacity];
extern ShaderRecord g_shader_data[kPoolCapacity];
extern BufferRecord g_buffer_data[kPoolCapacity];
extern ImageViewRecord g_imageview_data[kPoolCapacity];
extern FramebufferRecord g_framebuffer_data[kPoolCapacity];
extern DeviceMemoryRecord g_memory_data[kPoolCapacity];
extern CmdBufferRecord g_cmdbuf_data[kPoolCapacity];
extern DescriptorSetLayoutRecord g_desc_set_layout_data[kPoolCapacity];
extern DescriptorPoolRecord g_desc_pool_data[kPoolCapacity];
extern DescriptorSetRecord g_desc_set_data[kPoolCapacity];
extern SwapchainRecord g_swapchain_data[kPoolCapacity];
extern EventRecord g_event_data[kPoolCapacity];
extern PipelineCacheRecord g_pipeline_cache_data[kPoolCapacity];
extern QueryPoolRecord g_query_pool_data[kPoolCapacity];
extern PhysicalDeviceRecord g_phys_data[kPoolCapacity];
extern QueueRecord g_queue_data[kPoolCapacity];
extern PipelineRecord g_pipeline_data[kPoolCapacity];
extern u32 g_pipeline_slot_gen[kPoolCapacity];
extern u32 g_shader_slot_gen[kPoolCapacity];
extern SamplerRecord g_sampler_data[kPoolCapacity];
extern FenceRecord g_fence_data[kPoolCapacity];
extern u32 g_fence_slot_gen[kPoolCapacity];
extern SemaphoreRecord g_semaphore_data[kPoolCapacity];

/// Per-shader-slot execution lock helpers. ALWAYS acquire strictly OUTSIDE
/// `g_vk_lock` while holding a `replay_pins` reference, in ascending slot order
/// when acquiring two slots (`vs_slot`, `fs_slot`).
bool ShaderExecLockSlot(u32 slot);
void ShaderExecUnlockSlot(u32 slot, bool locked);
/// Release one `replay_pins` reference acquired on `g_shader_data[slot]`,
/// draining any deferred teardown outside `g_vk_lock` if the last pin drops.
void ShaderPinRelease(u32 slot);

inline u32 ShaderNextGenerationLocked(u32 slot)
{
    if (slot >= kPoolCapacity || g_shader_slot_gen[slot] >= kFenceGenMask)
        return 0u;
    const u32 gen = g_shader_slot_gen[slot] + 1u;
    g_shader_slot_gen[slot] = gen;
    return gen;
}

inline bool ShaderAllocSlotLocked(u64 caller_pid, u32* slot_out, u32* gen_out)
{
    for (u32 i = 0u; i < kPoolCapacity; ++i)
    {
        const u32 word = i >> 6;
        const u64 bit = 1ULL << (i & 63u);
        if ((g_shader_pool.used_bitmap[word] & bit) != 0ULL)
            continue;
        if (g_shader_slot_gen[i] >= kFenceGenMask)
            continue;
        g_shader_pool.used_bitmap[word] |= bit;
        g_shader_pool.owner_pid[i] = caller_pid;
        ++g_shader_pool.live;
        ++g_shader_pool.created;
        const u32 gen = ShaderNextGenerationLocked(i);
        *slot_out = i;
        *gen_out = gen;
        return true;
    }
    return false;
}

inline bool ShaderSlotLiveForCallerLocked(VkShaderModule handle, u64 caller_pid, u32* slot_out,
                                          bool allow_pending_pinned = false)
{
    u32 slot = 0u;
    u32 gen = 0u;
    if (!ShaderHandleDecode(handle, &slot, &gen))
        return false;
    if (!PoolIsLiveForCaller(g_shader_pool, slot, caller_pid) || g_shader_data[slot].generation != gen)
        return false;
    if (!allow_pending_pinned)
    {
        if (g_shader_data[slot].pending_destroy)
            return false;
    }
    else
    {
        if (g_shader_data[slot].pending_destroy && g_shader_data[slot].pipeline_pins == 0u &&
            g_shader_data[slot].replay_pins == 0u)
            return false;
    }
    if (slot_out != nullptr)
        *slot_out = slot;
    return true;
}

inline u32 PipelineNextGenerationLocked(u32 slot)
{
    if (slot >= kPoolCapacity || g_pipeline_slot_gen[slot] >= kFenceGenMask)
        return 0u;
    const u32 gen = g_pipeline_slot_gen[slot] + 1u;
    g_pipeline_slot_gen[slot] = gen;
    return gen;
}

inline bool PipelineAllocSlotLocked(u64 caller_pid, u32* slot_out, u32* gen_out)
{
    for (u32 i = 0u; i < kPoolCapacity; ++i)
    {
        const u32 word = i >> 6;
        const u64 bit = 1ULL << (i & 63u);
        if ((g_pipeline_pool.used_bitmap[word] & bit) != 0ULL)
            continue;
        if (g_pipeline_slot_gen[i] >= kFenceGenMask)
            continue;
        g_pipeline_pool.used_bitmap[word] |= bit;
        g_pipeline_pool.owner_pid[i] = caller_pid;
        ++g_pipeline_pool.live;
        ++g_pipeline_pool.created;
        const u32 gen = PipelineNextGenerationLocked(i);
        *slot_out = i;
        *gen_out = gen;
        return true;
    }
    return false;
}

inline bool PipelineSlotLiveForCallerLocked(VkPipeline handle, u64 caller_pid, u32* slot_out)
{
    u32 slot = 0u;
    u32 gen = 0u;
    if (!PipelineHandleDecode(handle, &slot, &gen))
        return false;
    if (!PoolIsLiveForCaller(g_pipeline_pool, slot, caller_pid) || g_pipeline_data[slot].generation != gen)
        return false;
    if (slot_out != nullptr)
        *slot_out = slot;
    return true;
}

inline u32 FenceNextGenerationLocked(u32 slot)
{
    if (slot >= kPoolCapacity || g_fence_slot_gen[slot] >= kFenceGenMask)
        return 0u; // exhausted: retire slot permanently rather than wrap a handle
    const u32 gen = g_fence_slot_gen[slot] + 1u;
    g_fence_slot_gen[slot] = gen;
    return gen;
}

inline bool FenceAllocSlotLocked(u64 caller_pid, u32* slot_out, u32* gen_out)
{
    for (u32 i = 0u; i < kPoolCapacity; ++i)
    {
        const u32 word = i >> 6;
        const u64 bit = 1ULL << (i & 63u);
        if ((g_fence_pool.used_bitmap[word] & bit) != 0ULL)
            continue;
        if (g_fence_slot_gen[i] >= kFenceGenMask)
            continue; // generation exhausted: slot retired permanently
        g_fence_pool.used_bitmap[word] |= bit;
        g_fence_pool.owner_pid[i] = caller_pid;
        ++g_fence_pool.live;
        ++g_fence_pool.created;
        const u32 gen = FenceNextGenerationLocked(i);
        *slot_out = i;
        *gen_out = gen;
        return true;
    }
    return false;
}

inline bool DeviceSlotLiveForCallerLocked(VkDevice dev, u64 caller_pid, u32* dev_slot_out)
{
    if (!HandleInRange(dev, kDeviceBase))
        return false;
    const u32 dev_slot = SlotOf(dev, kDeviceBase);
    if (!PoolIsLiveForCaller(g_device_pool, dev_slot, caller_pid))
        return false;
    if (dev_slot_out != nullptr)
        *dev_slot_out = dev_slot;
    return true;
}

inline bool FenceSlotLiveForCallerLocked(VkFence handle, u64 caller_pid, u32* slot_out)
{
    u32 slot = 0u;
    u32 gen = 0u;
    if (!FenceHandleDecode(handle, &slot, &gen))
        return false;
    if (!PoolIsLiveForCaller(g_fence_pool, slot, caller_pid) || g_fence_data[slot].generation != gen)
        return false;
    if (slot_out != nullptr)
        *slot_out = slot;
    return true;
}

inline bool FenceSlotLiveForDeviceLocked(VkFence handle, u64 caller_pid, u32 dev_slot, u32* slot_out)
{
    u32 slot = 0u;
    if (!FenceSlotLiveForCallerLocked(handle, caller_pid, &slot))
        return false;
    if (g_fence_data[slot].owning_device_slot != dev_slot)
        return false;
    if (slot_out != nullptr)
        *slot_out = slot;
    return true;
}

// -------------------------------------------------------------------
// Aggregate counters.
// -------------------------------------------------------------------

extern u32 g_queue_submits;
extern u32 g_command_recorded;
extern u32 g_command_replayed;
extern u32 g_clear_pixels_painted;
extern u32 g_invalid_spirv_rejections;
extern u32 g_descriptor_writes;
extern u32 g_swapchain_acquires;
extern u32 g_swapchain_presents;
extern u32 g_spirv_modules_parsed;
extern u32 g_spirv_entry_points_seen;
extern u32 g_spirv_capabilities_seen;
extern u32 g_spirv_decorations_seen;
extern u32 g_spirv_execution_modes_seen;
extern u32 g_buffer_copy_bytes;
extern u32 g_buffer_fill_bytes;
extern u32 g_push_constant_writes;
extern u32 g_pipeline_barriers;
extern u32 g_dispatches;
extern u32 g_queries_executed;
extern u32 g_memory_maps;
extern u32 g_image_upload_pixels;
extern u32 g_dynamic_renderings;
extern u32 g_debug_labels;
extern u32 g_secondary_executes;
extern u32 g_secondary_ops_replayed;
extern u32 g_push_descriptor_writes;
extern u32 g_triangles_drawn;
// Pixels written by clear replay against an image-backed
// (host-visible, non-scanout) render target — the D3D11→Vulkan
// back-buffer path. Scanout clears tick g_clear_pixels_painted
// instead.
extern u32 g_image_clear_pixels;

// SPIR-V interpreter counters. Bump in graphics_vk_spirv_exec.cpp
// (per ExecuteEntryPoint call + per step) and in
// graphics_vk_shaderraster.cpp (per draw routed through shaders).
extern u32 g_spirv_programs_built;         // VkCreateShaderModule that produced a parseable Program
extern u32 g_spirv_program_build_failures; // VkCreateShaderModule that rejected at the v1 parse
extern u32 g_spirv_entry_point_executions; // total ExecuteEntryPoint successes (__atomic_*, relaxed)
extern u32 g_spirv_step_budget_exhausted;  // ExecuteEntryPoint runs that hit kStepBudget
extern u32 g_shader_raster_draws_painted;  // ShaderRasterizeDraw calls that actually painted
extern u32 g_shader_raster_draws_skipped;  // ShaderRasterizeDraw calls that fell back to fixed-function

// -------------------------------------------------------------------
// Shared helper functions.
// -------------------------------------------------------------------

u32 ColorToRgb(const VkClearColorValue& c);
/// Paint a clear against `image`. Scanout-backed images fill the
/// live framebuffer (bumps g_clear_pixels_painted); non-scanout
/// images with host-visible BGRA8 backing fill the backing words
/// with the packed 0xAARRGGBB color (bumps g_image_clear_pixels).
/// Anything else is a silent no-op.
void PaintClear(VkImage image, VkClearColorValue color);
VkResult AppendOp(VkCommandBuffer cb, const CmdRecord& op);
void ReplayCommandBuffer(VkCommandBuffer cb);

/// Work one VkQueueSubmit may do before its replay stops, in units of about
/// one pixel, one copied word or one shader step. The default is far above any
/// real frame (some 18 full-HD passes of a small fragment shader). Host tests
/// set a small one.
#ifndef DUETOS_VK_REPLAY_WORK_PER_SUBMIT
#define DUETOS_VK_REPLAY_WORK_PER_SUBMIT (1ull << 32)
#endif
inline constexpr u64 kReplayWorkPerSubmit = DUETOS_VK_REPLAY_WORK_PER_SUBMIT;
/// Units between two looks at the submitting task's kill flag.
inline constexpr u64 kReplayWorkPerKillCheck = 65536;
/// Fixed cost of fetching one vertex (or assembling one fixed-function
/// primitive), of setting up one shaded triangle (about 20 soft-float divisions
/// and multiplications, and the locks of its depth and stencil surfaces), and of
/// setting up one shader run.
inline constexpr u64 kReplayPrimitiveWork = 8;
inline constexpr u64 kReplayTriangleWork = 64;
inline constexpr u64 kReplayShaderRunWork = 32;

/// Work budget of one submit. Lives on the submitting task's stack and is only
/// touched by that task, so it needs no lock.
struct ReplayWork
{
    u64 left = kReplayWorkPerSubmit;
    u64 until_kill_check = kReplayWorkPerKillCheck;
    bool stopped = false;
};

/// Take `units` from the budget. False when the replay has to end: the budget
/// is used up or the task is being killed; it then stays false. A null `work`
/// (a rasterizer called outside a replay) is not metered.
bool ReplayWorkCharge(ReplayWork* work, u64 units);

/// Look at the submitting task's kill flag now, without waiting for the next
/// kReplayWorkPerKillCheck units: for the steps that cost little budget each but
/// come in thousands (tape ops, workgroups), or were charged in one sum (a
/// blit). True when the replay has to end; it then stays true. A null `work`
/// only reads the flag.
bool ReplayCancelled(ReplayWork* work);

/// State the replay walker hands the rasterizer for each Draw /
/// DrawIndexed dispatch. Carries every bound resource the v1
/// rasterizer cares about — render target, vertex buffer, index
/// buffer, scissor rect, topology, vertex-format hint, depth-test
/// state, and the framebuffer extent (snapshotted at submit time
/// so the rasterizer doesn't keep calling into
/// `display_info::Query()` per pixel).
struct RasterState
{
    VkImage rt_image;
    VkBuffer vertex_buffer;
    u64 vertex_offset;
    VkBuffer index_buffer;
    u64 index_offset;
    VkIndexType index_type;
    bool has_index_buffer;
    bool has_scissor;
    bool scissor_is_empty = false; // a set scissor of no pixels; see vulkan_rules
    VkRect2D scissor;
    u32 topology;      // Vulkan-spec VkPrimitiveTopology value (0..5 supported; 0/1/2 = point/line/line-strip;
                       // 3/4/5 = triangle list/strip/fan)
    u32 vertex_format; // 0 = v0 (8 bytes, no Z); 1 = v1 (12 bytes, with i16 Z + reserved)
    u32 depth_compare; // VkCompareOp: 0=Never, 1=Less, 2=Equal, 3=LessOrEqual, 4=Greater, 5=NotEqual, 6=GtEq, 7=Always
    bool depth_test;   // SetDepthTestEnable
    bool depth_write;  // SetDepthWriteEnable
    u32 cull_mode;     // VkCullModeFlagBits: 0=None, 1=Front, 2=Back, 3=Both
    // Which triangles are front-facing: 0 = those whose vertices run clockwise
    // on the screen (positive EdgeFn area, y down), 1 = the others. This is NOT
    // VkFrontFace; FrontFaceFromVulkan() translates at the replay.
    u32 front_face;
    u32 fb_w;
    u32 fb_h;
    VkPipeline bound_pipeline;            // pipeline handle bound at the last `BindPipeline` op (0 if none)
    VkDescriptorSet bound_descriptor_set; // set 0 bound at the last `BindDescriptorSets` op (0 if none)
    VkDescriptorSet bound_descriptor_sets[spirv::Program::kMaxDescriptorSets];
    // Multi-binding vertex buffers. binding N's buffer + offset
    // sit in slots[N]. v0 supports 4 bindings; legacy
    // single-binding callers use slot 0 (the existing
    // vertex_buffer / vertex_offset fields above mirror slots[0]
    // for back-compat).
    static constexpr u32 kMaxVbBindings = 4;
    VkBuffer vb_per_binding[kMaxVbBindings];
    u64 vb_offset_per_binding[kMaxVbBindings];
    // Per-draw stencil test state (front & back faces) and configurable
    // color-blend pipeline state. Default-initialized disabled so existing
    // `RasterState st{};` callers preserve legacy behaviour identically.
    bool stencil_test = false;
    vk_depth::StencilOpState stencil_front{};
    vk_depth::StencilOpState stencil_back{};
    bool blend_enable = false;
    vk_depth::ColorBlendState color_blend{};
    // The bound pipeline has fixed state: viewport transform, coverage at pixel
    // centres with the top-left rule, depth range [0, 1], and no fall-back to
    // the fixed-function vertex records. Without it the shader path keeps its
    // old conventions (whole target, z in [-1, 1]).
    bool vulkan_rules = false;
    bool raster_discard = false;
    bool primitive_restart = false;
    bool has_viewport = false;
    VkViewportBitsDuet viewport{};
    // Budget of the submit being replayed; not owned, null outside a replay.
    ReplayWork* work = nullptr;
};

/// A viewport the rasterizer can map to pixels: finite numbers, 0 < width and
/// 0 < |height| up to 16384, position within +-32768, depths in [0, 1].
bool ViewportDrawable(const VkViewportBitsDuet& viewport);

/// Fill `format` and `byte_size` for a VkFormat number. False for a vertex
/// format that the shader rasterizer does not read.
bool VertexFormatFromVulkan(u32 vk_format, VkVertexAttributeDuet* out);

/// VkFrontFace (0 = counter-clockwise) in the terms of RasterState::front_face.
inline u32 FrontFaceFromVulkan(u32 vk_front_face)
{
    return (vk_front_face == 0u) ? 1u : 0u;
}

/// True when a triangle of this signed EdgeFn area is dropped by cull_mode.
inline bool TriangleCulled(i64 area2, const RasterState& st)
{
    if (st.cull_mode == 0u)
        return false;
    if (st.cull_mode == 3u)
        return true;
    const bool is_front = ((area2 > 0) == (st.front_face == 0u));
    return (st.cull_mode == 1u) ? is_front : !is_front;
}

/// Cut an inclusive pixel box to the scissor. 64-bit, because a program may pass
/// any offset and extent (an extent of 0x7FFFFFFF is a common "no limit").
inline void ClipBoxToScissor(const RasterState& st, i32* min_x, i32* min_y, i32* max_x, i32* max_y)
{
    if (!st.has_scissor)
        return;
    const i64 sx0 = st.scissor.offset.x;
    const i64 sy0 = st.scissor.offset.y;
    const i64 sx1 = sx0 + st.scissor.extent.width - 1;
    const i64 sy1 = sy0 + st.scissor.extent.height - 1;
    if (sx0 > *min_x)
        *min_x = static_cast<i32>(sx0);
    if (sy0 > *min_y)
        *min_y = static_cast<i32>(sy0);
    // An i64 below the i32 range means an empty box: any max below 0 will do.
    if (sx1 < *max_x)
        *max_x = (sx1 < -1) ? -1 : static_cast<i32>(sx1);
    if (sy1 < *max_y)
        *max_y = (sy1 < -1) ? -1 : static_cast<i32>(sy1);
}

/// The bound index buffer, resolved once per draw. `base` points into memory the
/// submit has pinned, as the vertex buffer's does; not owned.
struct IndexSource
{
    const u8* base = nullptr;
    u64 count = 0; // whole indices from the bound offset to the buffer's end
    bool wide = false;
};

inline bool ResolveIndexBuffer(const RasterState& st, IndexSource& out)
{
    if (!st.has_index_buffer)
        return false;
    BufferRecord ib{};
    if (!SnapshotBufferRecord(st.index_buffer, CurrentOwnerPid(), &ib) || ib.backing == nullptr)
        return false;
    if (st.index_offset > ib.size)
        return false;
    out.wide = (st.index_type == VkIndexType::Uint32);
    out.base = static_cast<const u8*>(ib.backing) + st.index_offset;
    out.count = (ib.size - st.index_offset) / (out.wide ? 4u : 2u);
    return true;
}

/// Fetch one index, UINT16 zero-extended. False past the end of the buffer.
inline bool FetchIndex(const IndexSource& src, u64 index_pos, u32& out)
{
    if (index_pos >= src.count)
        return false;
    const u8* p = src.base + index_pos * (src.wide ? 4u : 2u);
    out = static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8);
    if (src.wide)
        out |= (static_cast<u32>(p[2]) << 16) | (static_cast<u32>(p[3]) << 24);
    return true;
}

/// `count` elements from `first`, cut to the `available` ones a buffer holds: a
/// primitive that needs a missing element is not drawn, so the rest is no work.
/// The count is the program's number; without the cut a draw of 0xFFFFFFFF
/// vertices would step through all of them.
inline u32 ClampDrawCount(u32 first, u32 count, u64 available)
{
    const u64 rest = (available > first) ? available - first : 0u;
    return (count < rest) ? count : static_cast<u32>(rest);
}

/// Look up the cached SPIR-V Program of a shader handle (returns
/// nullptr if the shader hasn't been loaded, the handle is bad,
/// or the Program parse failed at module-create time).
spirv::Program* ShaderProgram(VkShaderModule shader);

/// Look up the (vs, fs) shader handles bound to a pipeline.
/// Both can be 0 (compute pipeline / unknown).
struct PipelineShaders
{
    VkShaderModule vs;
    VkShaderModule fs;
};
PipelineShaders PipelineShaderHandles(VkPipeline pipe);

struct DrawLookups; // below, after SamplerAddressMode

/// Look up the (width, height, depth) of an image referenced by
/// a VkImage or VkImageView handle (the same kinds
/// `SampleImageRgba8` accepts). Writes width to out_w, height to
/// out_h, depth to out_d (3D images aren't supported in v0;
/// depth is always 1). Returns true on success, false when the
/// handle doesn't resolve to a live image. Used by the SPIR-V
/// executor's `OpImageQuerySize` / `OpImageQuerySizeLod`
/// handlers so a shader that asks `textureSize(tex, 0)` gets
/// the correct dimensions.
bool QueryImageSize(u64 resource_handle, u32* out_w, u32* out_h, u32* out_d, DrawLookups* lookups = nullptr);

/// Sampler addressing modes — passed to SampleImageRgba8 to
/// control what happens at the [0, 1] UV boundary. Values match
/// `VkSamplerAddressMode` (graphics.h) so we can cast without a
/// remap table.
enum class SamplerAddressMode : u8
{
    Repeat = 0,         // UV wraps modulo 1.0 (Sf32 fract)
    MirroredRepeat = 1, // UV wraps modulo 2.0 with reflection
    ClampToEdge = 2,    // texel at the edge is replicated for out-of-range UV
    ClampToBorder = 3,  // out-of-range UV returns the sampler's border colour;
                        // v0 always uses transparent black (0,0,0,0).
};

/// Image and sampler records as one draw found them. The draw looks each handle
/// up once, under g_vk_lock, and then reads texels without the lock: a submit
/// pins every memory object of its owner, so an image's backing outlives the
/// draw even when another thread destroys the image meanwhile. A handle beyond
/// the slots is looked up every time, as without the cache.
struct DrawLookups
{
    static constexpr u32 kSlots = 8;
    struct ImageSlot
    {
        u64 handle;
        bool live;
        ImageRecord rec;
    };
    struct SamplerSlot
    {
        u64 handle;
        SamplerAddressMode mode_u;
        SamplerAddressMode mode_v;
        u8 filter;
    };
    u32 image_count;
    u32 sampler_count;
    ImageSlot images[kSlots];
    SamplerSlot samplers[kSlots];
};

/// Sample a 2D RGBA8 texel from an image bound via descriptor.
/// `resource_handle` is a VkImage or VkImageView handle as
/// returned by `spirv::LookupDescriptor`; both kinds resolve
/// to the underlying image. u_bits / v_bits are Sf32 bit
/// patterns (raw float values; the addressing mode determines
/// how out-of-range UV gets folded). `mode` selects between
/// clamp-to-edge / repeat / mirrored-repeat. Filtering is
/// bilinear (the v0 sampler doesn't expose a separate
/// Vk_SAMPLER_FILTER_NEAREST option yet). Returns the packed
/// BGRA8 word (0xAARRGGBB). Returns 0xFF000000 (opaque black)
/// on any lookup failure — caller treats it as a fallback.
/// Sample a 2D RGBA8 texel from an image bound via descriptor.
/// `resource_handle` is a VkImage or VkImageView handle as
/// returned by `spirv::LookupDescriptor`; both kinds resolve
/// to the underlying image. u_bits / v_bits are Sf32 bit
/// patterns (raw float values; the addressing mode determines
/// how out-of-range UV gets folded). `mode_u` selects the U-axis
/// addressing mode; `mode_v` selects the V-axis mode (defaults
/// to the same as U for legacy callers that don't care about the
/// asymmetric case). Filtering is bilinear (the v0 sample
/// doesn't expose a separate Vk_SAMPLER_FILTER_NEAREST option
/// yet). Returns the packed BGRA8 word (0xAARRGGBB). Returns
/// 0xFF000000 (opaque black) on any lookup failure — calle
/// treats it as a fallback.
/// `filter`: 0 = Nearest (single-texel fetch, no blend),
/// 1 = Linear (bilinear blend). Default is Linear because the
/// pre-decouple executor always blended; callers that want
/// nearest-neighbour sample a VkSampler whose `magFilter` is
/// `VkFilter::Nearest` and the executor passes 0 here.
u32 SampleImageRgba8(u64 resource_handle, u32 u_bits, u32 v_bits,
                     SamplerAddressMode mode_u = SamplerAddressMode::ClampToEdge,
                     SamplerAddressMode mode_v = SamplerAddressMode::ClampToEdge, u8 filter = 1u);

/// Format-preserving 2D texture sample into four linear Sf32 RGBA bit
/// patterns (`out_rgba_sf32[0..3]`). Decodes `R8G8B8A8_SRGB` to linear
/// before bilinear filtering and preserves HDR / 16-bit / RGB565
/// precision. Returns true on success; on lookup failure or invalid
/// handle writes opaque black `(0, 0, 0, 1)` and returns false.
bool SampleImageSf32(u64 resource_handle, u32 u_bits, u32 v_bits, u32 out_rgba_sf32[4],
                     SamplerAddressMode mode_u = SamplerAddressMode::ClampToEdge,
                     SamplerAddressMode mode_v = SamplerAddressMode::ClampToEdge, u8 filter = 1u,
                     DrawLookups* lookups = nullptr);

/// Look up the address-mode-U recorded by VkCreateSampler against
/// a VkSampler handle. Returns `ClampToEdge` for handle == 0 o
/// an unrecognised handle so a binding without a sampler still
/// produces a defined result.
SamplerAddressMode SamplerAddressModeFor(u64 sampler_handle);

/// V-axis counterpart of `SamplerAddressModeFor`. v0's
/// `SamplerRecord` captures all three axes at VkCreateSample
/// time; the executor reads U + V independently so a sampler with
/// `(REPEAT, CLAMP_TO_EDGE)` produces tileable-X clamped-Y output
/// (the right shape for a scrolling-strip background pattern).
SamplerAddressMode SamplerAddressModeVFor(u64 sampler_handle);

/// Return the magnification filter recorded by VkCreateSampler.
/// 0 = Nearest (single-texel fetch, no blend), 1 = Linea
/// (bilinear, the existing path). Used by `SampleImageRgba8` to
/// pick the per-pixel sample shape. Falls back to Linear (1) fo
/// handle == 0 / unknown so a binding without a sampler keeps
/// the previous filtered behaviour.
u8 SamplerMagFilterFor(u64 sampler_handle);

/// Unfiltered, integer-coordinate BGRA8 texel fetch from an
/// image bound via descriptor. Used by the SPIR-V executor's
/// OpImageFetch / OpImageRead path. Returns 0x00000000
/// (transparent black) on any lookup failure; caller is
/// responsible for the bounds check (so a deliberate
/// out-of-bounds is distinguishable from a failed lookup at the
/// call site). Bit layout: 0xAARRGGBB.
u32 FetchTexelBgra8(u64 resource_handle, u32 x, u32 y);

/// Unfiltered, integer-coordinate BGRA8 texel store to an image
/// bound via descriptor. Used by the SPIR-V executor's
/// OpImageWrite path. Silently no-ops on lookup failure o
/// out-of-bounds coordinate. Bit layout of `argb`: 0xAARRGGBB.
void WriteTexelBgra8(u64 resource_handle, u32 x, u32 y, u32 argb);

/// Format-aware unfiltered texel fetch. Writes four Sf32 bit
/// patterns to `out[4]` — (R, G, B, A) in linear [0, 1] for UNORM
/// formats; raw f32 for SFLOAT. Out-of-bounds coordinates produce
/// (0, 0, 0, 1) per the Vulkan spec for sampler-less reads.
/// Backing-format-dispatched: reads bytes_per_texel from the bound
/// image's `format` field and unpacks accordingly.
void FetchTexel(u64 resource_handle, u32 x, u32 y, u32 out_components[4], DrawLookups* lookups = nullptr);

/// Format-aware unfiltered texel store. Reads four Sf32 bit
/// patterns from `in[4]` — (R, G, B, A) clamped to [0, 1] fo
/// UNORM formats; raw f32 for SFLOAT. Out-of-bounds coordinates
/// drop the write silently per the Vulkan spec. Backing-format-
/// dispatched: packs into the bytes_per_texel layout the image's
/// `format` declares.
void WriteTexel(u64 resource_handle, u32 x, u32 y, const u32 in_components[4], DrawLookups* lookups = nullptr);

/// Binary-semaphore signal / consume / poll. Used by VkQueueSubmit
/// (signal after CB replay) and VkAcquireNextImageKHR /
/// VkQueuePresentKHR (signal-then-consume across the swapchain
/// boundary). Returns false on a 0 or unrecognised handle. The
/// consume path returns the pre-consume bit so the caller can tell
/// "had to wait" from "was already signalled".
bool SignalSemaphoreInternal(VkSemaphore sem);
bool ConsumeSemaphoreInternal(VkSemaphore sem);
bool SemaphoreIsSignalled(VkSemaphore sem);

/// Run the SPIR-V shader-based rasterizer for the current draw.
/// Returns true if the shader path actually painted (in which
/// case the caller skips the fixed-function fallback). Returns
/// false if the pipeline doesn't carry interpretable SPIR-V
/// programs OR the input layout doesn't match the supported v1
/// shape — caller falls back to RasterizeDuetDraw.
/// Topologies: triangle list, strip and fan.
bool ShaderRasterizeDraw(const RasterState& st, u32 first_vertex, u32 vertex_count, u32 instance_count = 1,
                         u32 first_instance = 0);
/// The same with vertices named by the bound index buffer. The count is cut to
/// the indices the buffer holds.
bool ShaderRasterizeDrawIndexed(const RasterState& st, u32 first_index, u32 index_count, i32 vertex_offset,
                                u32 instance_count = 1, u32 first_instance = 0);

/// Dispatch a compute shader. Looks up the bound compute
/// pipeline's CS Program, reads its OpExecutionMode LocalSize
/// (defaults 1,1,1), and runs the entry point once per (workgroup
/// × local invocation) tuple — total invocations =
/// `group_count_xyz * local_size_xyz`. gl_WorkGroupID,
/// gl_LocalInvocationID, gl_GlobalInvocationID, gl_NumWorkgroups,
/// and gl_LocalInvocationIndex are written to the matching Input
/// builtins before each execution.
///
/// Returns true if the bound pipeline carried an interpretable
/// compute shader and at least one invocation ran. Returns false
/// for graphics-only pipelines or when no shader is bound — the
/// caller treats false as "no-op dispatch" (the cmd-buffe
/// counter still bumps).
///
/// Per-dispatch budget cap (kMaxInvocationsPerDispatch) bounds
/// pathological 1024×1024×1024 dispatches; the CPU interprete
/// would otherwise saturate for minutes.
bool ShaderDispatchCompute(const RasterState& st, u32 group_count_x, u32 group_count_y, u32 group_count_z);

/// Lazy-allocated per-render-target software depth buffer.
///
/// Storage: 16-bit unorm depth, `width * height * 2` bytes, one
/// entry per pixel. Keyed by render-target identity (`kScanoutDepthKey`
/// for the scanout framebuffer, or the off-screen `VkImage` handle for
/// image-backed render targets) and sized to the target extent.
/// Cleared to `0xFFFF` (far) on alloc.
inline constexpr VkImage kScanoutDepthKey = 0;
inline constexpr u32 kMaxDepthSurfaces = 64;

struct DepthSurface
{
    u16* data;
    u32 w;
    u32 h;
};

/// Compare `src` against `dst` using a Vulkan `VkCompareOp` value
/// (0=Never, 1=Less, 2=Equal, 3=LessOrEqual, 4=Greater, 5=NotEqual,
/// 6=GreaterOrEqual, 7=Always). Invalid ops (> 7) fail closed (`false`).
inline bool DepthCompareOp(u32 src, u32 dst, u32 op)
{
    return vk_depth::EvaluateDepthCompare(src, dst, op);
}

/// Configurable SoftFloat RGBA color blend (Add, Subtract, ReverseSubtract,
/// Min, Max with Vulkan blend factors and color_write_mask). Implemented in
/// `graphics_vk_shaderraster.cpp`.
void BlendSf32Color(const u32 src_bits[4], const u32 dst_bits[4], const vk_depth::ColorBlendState& blend,
                    u32 out_bits[4]);

/// Lazy-allocated per-render-target 8-bit software stencil buffer.
/// Keyed by render-target identity (`kScanoutDepthKey` == 0 for scanout, or
/// off-screen `VkImage` handle). Cleared to 0 on alloc.
struct StencilSurface
{
    u8* data;
    u32 w;
    u32 h;
};

void StencilSurfaceReleaseSlot(u32 slot);

struct StencilSurfaceLease
{
    StencilSurface* surface = nullptr;
    u32 slot = kMaxDepthSurfaces;

    StencilSurfaceLease() = default;
    StencilSurfaceLease(StencilSurface* s, u32 sl) : surface(s), slot(sl) {}
    StencilSurfaceLease(const StencilSurfaceLease&) = delete;
    StencilSurfaceLease& operator=(const StencilSurfaceLease&) = delete;
    StencilSurfaceLease(StencilSurfaceLease&& other) noexcept : surface(other.surface), slot(other.slot)
    {
        other.surface = nullptr;
        other.slot = kMaxDepthSurfaces;
    }
    ~StencilSurfaceLease()
    {
        if (slot < kMaxDepthSurfaces)
            StencilSurfaceReleaseSlot(slot);
    }

    StencilSurface* Get() const { return surface; }
    explicit operator bool() const { return surface != nullptr && surface->data != nullptr; }
};

/// Acquire (or lazy-allocate) a pinned 8-bit stencil surface for
/// `(key, owner_pid, w, h)` under `g_vk_lock` (KMalloc/KFree outside lock).
StencilSurfaceLease StencilSurfaceAcquireForTarget(VkImage key, u64 owner_pid, u32 w, u32 h);
void StencilSurfaceClearForTarget(VkImage key, u64 owner_pid, u8 value);
u8* StencilSurfaceDetachLocked(VkImage key);
void StencilSurfaceFreeForTarget(VkImage key);
void StencilSurfaceFreeAll();
u32 StencilSurfaceLiveCount();

/// Release a pinned depth-surface slot acquired via
/// `DepthSurfaceAcquireForTarget`. If the entry was detached while
/// pinned, the last release reclaims the slot and frees its backing
/// strictly outside `g_vk_lock`.
void DepthSurfaceReleaseSlot(u32 slot);

/// RAII pin holding a live depth surface across rasterization / clear
/// work outside `g_vk_lock`. Prevents concurrent `VkDestroyImage`,
/// `VkDestroySwapchainKHR`, `VkReapByOwner`, or extent-resize
/// reallocation from freeing the backing buffer while in use.
struct DepthSurfaceLease
{
    DepthSurface* surface = nullptr;
    u32 slot = kMaxDepthSurfaces;

    DepthSurfaceLease() = default;
    DepthSurfaceLease(DepthSurface* s, u32 sl) : surface(s), slot(sl) {}
    DepthSurfaceLease(const DepthSurfaceLease&) = delete;
    DepthSurfaceLease& operator=(const DepthSurfaceLease&) = delete;
    DepthSurfaceLease(DepthSurfaceLease&& other) noexcept : surface(other.surface), slot(other.slot)
    {
        other.surface = nullptr;
        other.slot = kMaxDepthSurfaces;
    }
    ~DepthSurfaceLease()
    {
        if (slot < kMaxDepthSurfaces)
            DepthSurfaceReleaseSlot(slot);
    }

    DepthSurface* Get() const { return surface; }
    explicit operator bool() const { return surface != nullptr && surface->data != nullptr; }
};

/// Acquire (or lazy-allocate) a pinned 16-bit depth surface for
/// `(key, owner_pid, w, h)`. Enforces target ownership (`kScanoutDepthKey`
/// requires `owner_pid == 0`; non-zero `VkImage` requires a live image
/// owned by `owner_pid`) under `g_vk_lock`. Returns an empty lease if
/// bounds/ownership fail, the table is full, or `KMalloc` fails
/// (fail-closed, OOM-safe).
DepthSurfaceLease DepthSurfaceAcquireForTarget(VkImage key, u64 owner_pid, u32 w, u32 h);

/// Clear the keyed depth surface owned by `owner_pid` to `value`
/// (0..65535). Pins the entry under `g_vk_lock` and clears outside the
/// lock. No-op if not allocated or not owned by `owner_pid`.
void DepthSurfaceClearForTarget(VkImage key, u64 owner_pid, u16 value);

/// Detach the depth surface associated with `key` while the caller
/// ALREADY holds `g_vk_lock` (must run BEFORE `PoolFree(g_image_pool, ...)`
/// so a concurrently recycled `VkImage` slot can never alias or steal
/// this entry). Returns a `u16*` buffer to pass to `mm::KFree` AFTER
/// releasing `g_vk_lock`, or `nullptr` if none was attached or if
/// active leases remain (in which case the entry is marked retiring and
/// the final `DepthSurfaceReleaseSlot` frees it outside `g_vk_lock`).
u16* DepthSurfaceDetachLocked(VkImage key);

/// Reclaim the depth surface associated with `key` (standalone wrapper
/// acquiring `g_vk_lock`, detaching, and freeing outside the lock).
void DepthSurfaceFreeForTarget(VkImage key);

/// Free every allocated depth surface (used by teardown / tests).
void DepthSurfaceFreeAll();

/// Number of currently allocated depth surfaces (including retiring
/// entries still held by active leases, for leak checks).
u32 DepthSurfaceLiveCount();

/// Legacy scanout-target depth & stencil surface wrappers (implemented in
/// `graphics_vk_depth.cpp`, delegating to `kScanoutDepthKey`).
DepthSurface* DepthSurfaceGetOrAlloc();
void DepthSurfaceClear(u16 value);
void DepthSurfaceFree();
StencilSurface* StencilSurfaceGetOrAlloc();
void StencilSurfaceClear(u8 value);
void StencilSurfaceFree();
void DepthStencilClearForTarget(VkImage key, u64 owner_pid, u16 depth_value, u8 stencil_value);
bool DepthStencilTestAndWriteForTarget(VkImage key, u64 owner_pid, u32 w, u32 h, u32 x, u32 y, u16 incoming_z,
                                       bool depth_test, u32 depth_compare_op, bool depth_write, bool stencil_test,
                                       const vk_depth::StencilOpState& stencil_state);

/// Non-indexed draw: walk the vertex buffer in topology order.
void RasterizeDuetDraw(const RasterState& st, u32 first_vertex, u32 vertex_count);

/// Indexed draw: walk the index buffer, dereferencing each
/// `index + vertex_offset` into the vertex buffer.
void RasterizeDuetDrawIndexed(const RasterState& st, u32 first_index, u32 index_count, i32 vertex_offset);

/// Legacy entry point used by older sites + tests. Internally
/// builds a RasterState with `topology = TriangleList` and the
/// live framebuffer extent, then calls `RasterizeDuetDraw`.
void RasterizeDuetTriangles(VkImage rt_image, VkBuffer vertex_buffer, u64 vb_offset, u32 first_vertex,
                            u32 vertex_count);

// One-shot logging dedupe across the ICD.  Each entry-point id
// gets a single boot-log line the first time it's reached;
// subsequent calls are silent.  Storage (the seen-bitmap) lives
// in graphics_vk.cpp.
enum EpId
{
    EpCreateInstance,
    EpEnumeratePhysicalDevices,
    EpCreateDevice,
    EpQueueSubmit,
    EpCreateShaderModule,
    EpCreateGraphicsPipeline,
    EpCreateImage,
    EpClearColorImage,
    EpCount
};
void LogOnce(EpId id, const char* name);

// ----- counter accessors used by the boot self-test ----------------
//
// Same shape as before the header expanded — the selftest TU
// sticks to function-call accessors so it doesn't depend on the
// exact storage layout.

u32 DynamicRenderingsCount();
u32 SecondaryExecutesCount();
u32 SecondaryOpsReplayedCount();
u32 PushDescriptorWritesCount();
u32 InvalidSpirvRejectionsCount();
u32 CommandRecordedCount();
u32 CommandReplayedCount();
u32 SpirvModulesParsedCount();
u32 SpirvEntryPointsSeenCount();
u32 SpirvCapabilitiesSeenCount();
u32 TrianglesDrawnCount();
u32 ImageClearPixelsCount();

// ----- leak check ---------------------------------------------------

bool LeakCheckHandlePools();

} // namespace duetos::subsystems::graphics::internal

namespace duetos::subsystems::graphics::spirv
{

/// Execute the named entry point exactly like `ExecuteEntryPoint` and
/// report through `out_killed` whether this invocation hit `OpKill`
/// (fragment discard). The flag is per call, so concurrent shader runs on
/// other CPUs, or a task that preempts this one, cannot change it. Writes
/// false on entry; `out_killed` may be null. Defined in
/// graphics_vk_spirv_exec.cpp. Thread affinity: any; `prog` must not be
/// executed concurrently by another caller (it holds per-run I/O heaps).
bool ExecuteEntryPointReportKill(Program* prog, const char* name, bool* out_killed);

} // namespace duetos::subsystems::graphics::spirv
