#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_internal.h"

/*
 * DuetOS — Vulkan ICD: sampler / event / pipeline-cache /
 * query-pool entry points.
 *
 * Four small subsystems whose entry points share a shape
 * (Create / Destroy + a few accessors) and whose storage is
 * already declared in `graphics_vk_internal.h`.  Lives in its
 * own TU so a future "what does the cache surface do?" change
 * has a single, focused file to edit.
 */

namespace duetos::subsystems::graphics
{

using namespace internal;
// -------------------------------------------------------------------
// Sampler.
// -------------------------------------------------------------------

VkResult VkCreateSampler(VkDevice dev, const VkSamplerCreateInfo* info, VkSampler* out)
{
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!HandleInRange(dev, kDeviceBase) || !PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_sampler_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    SamplerRecord& rec = g_sampler_data[slot];
    if (info != nullptr)
    {
        rec.address_mode_u = static_cast<u8>(info->addressModeU);
        rec.address_mode_v = static_cast<u8>(info->addressModeV);
        rec.address_mode_w = static_cast<u8>(info->addressModeW);
        rec.mag_filter = static_cast<u8>(info->magFilter);
        rec.min_filter = static_cast<u8>(info->minFilter);
    }
    else
    {
        rec.address_mode_u = static_cast<u8>(VkSamplerAddressMode::Repeat);
        rec.address_mode_v = static_cast<u8>(VkSamplerAddressMode::Repeat);
        rec.address_mode_w = static_cast<u8>(VkSamplerAddressMode::Repeat);
        rec.mag_filter = static_cast<u8>(VkFilter::Nearest);
        rec.min_filter = static_cast<u8>(VkFilter::Nearest);
    }
    const VkSampler handle = HandleFor(kSamplerBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

namespace internal
{
namespace
{
SamplerAddressMode SamplerAxisMode(u64 sampler_handle, u8 SamplerRecord::*axis_field)
{
    if (sampler_handle == 0 || !HandleInRange(sampler_handle, kSamplerBase))
        return SamplerAddressMode::ClampToEdge;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(sampler_handle, kSamplerBase);
    if (!PoolIsLiveForCaller(g_sampler_pool, slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return SamplerAddressMode::ClampToEdge;
    }
    const u8 raw = g_sampler_data[slot].*axis_field;
    sync::SpinLockRelease(g_vk_lock, flags);
    if (raw > static_cast<u8>(SamplerAddressMode::ClampToBorder))
        return SamplerAddressMode::ClampToEdge;
    return static_cast<SamplerAddressMode>(raw);
}
} // namespace

SamplerAddressMode SamplerAddressModeFor(u64 sampler_handle)
{
    return SamplerAxisMode(sampler_handle, &SamplerRecord::address_mode_u);
}

SamplerAddressMode SamplerAddressModeVFor(u64 sampler_handle)
{
    return SamplerAxisMode(sampler_handle, &SamplerRecord::address_mode_v);
}

u8 SamplerMagFilterFor(u64 sampler_handle)
{
    if (sampler_handle == 0 || !HandleInRange(sampler_handle, kSamplerBase))
        return 1u; // default Linear preserves the pre-decouple path
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(sampler_handle, kSamplerBase);
    if (!PoolIsLiveForCaller(g_sampler_pool, slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return 1u;
    }
    const u8 filter = g_sampler_data[slot].mag_filter;
    sync::SpinLockRelease(g_vk_lock, flags);
    return filter;
}
} // namespace internal

void VkDestroySampler(VkDevice dev, VkSampler sampler)
{
    (void)dev;
    if (sampler == 0 || !HandleInRange(sampler, kSamplerBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(sampler, kSamplerBase);
    if (PoolIsLiveForCaller(g_sampler_pool, slot, caller))
    {
        g_sampler_data[slot] = SamplerRecord{};
        (void)PoolFree(g_sampler_pool, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

// -------------------------------------------------------------------
// Event.
// -------------------------------------------------------------------

VkResult VkCreateEvent(VkDevice dev, VkEvent* out)
{
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!HandleInRange(dev, kDeviceBase) || !PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_event_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_event_data[slot].signalled = false;
    const VkEvent handle = HandleFor(kEventBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyEvent(VkDevice dev, VkEvent event)
{
    (void)dev;
    if (event == 0 || !HandleInRange(event, kEventBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(event, kEventBase);
    if (PoolIsLiveForCaller(g_event_pool, slot, caller))
    {
        g_event_data[slot] = EventRecord{};
        (void)PoolFree(g_event_pool, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkSetEvent(VkDevice dev, VkEvent event)
{
    (void)dev;
    if (!HandleInRange(event, kEventBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(event, kEventBase);
    if (!PoolIsLiveForCaller(g_event_pool, slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    g_event_data[slot].signalled = true;
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkResetEvent(VkDevice dev, VkEvent event)
{
    (void)dev;
    if (!HandleInRange(event, kEventBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(event, kEventBase);
    if (!PoolIsLiveForCaller(g_event_pool, slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    g_event_data[slot].signalled = false;
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkGetEventStatus(VkDevice dev, VkEvent event)
{
    (void)dev;
    if (!HandleInRange(event, kEventBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(event, kEventBase);
    if (!PoolIsLiveForCaller(g_event_pool, slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const bool signalled = g_event_data[slot].signalled;
    sync::SpinLockRelease(g_vk_lock, flags);
    return signalled ? VkResult::EventSet : VkResult::EventReset;
}

VkResult VkCmdSetEvent(VkCommandBuffer cb, VkEvent event, u32 stage_mask)
{
    (void)stage_mask;
    if (!HandleInRange(event, kEventBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_event_pool, SlotOf(event, kEventBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    CmdRecord op{};
    op.op = CmdOp::SetEvent;
    op.event = event;
    return AppendOp(cb, op);
}

VkResult VkCmdResetEvent(VkCommandBuffer cb, VkEvent event, u32 stage_mask)
{
    (void)stage_mask;
    if (!HandleInRange(event, kEventBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_event_pool, SlotOf(event, kEventBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    CmdRecord op{};
    op.op = CmdOp::ResetEvent;
    op.event = event;
    return AppendOp(cb, op);
}

VkResult VkCmdWaitEvents(VkCommandBuffer cb, u32 count, const VkEvent* events)
{
    if (count == 0)
        return VkResult::Success;
    if (events == nullptr)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    for (u32 i = 0; i < count; ++i)
    {
        if (!HandleInRange(events[i], kEventBase) ||
            !PoolIsLiveForCaller(g_event_pool, SlotOf(events[i], kEventBase), caller))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    CmdRecord op{};
    op.op = CmdOp::WaitEvents;
    op.event = events[0]; // first event only — multi-event isn't recorded individually
    return AppendOp(cb, op);
}

// -------------------------------------------------------------------
// Pipeline cache.
// -------------------------------------------------------------------

VkResult VkCreatePipelineCache(VkDevice dev, const void* initial_data, u64 initial_size, VkPipelineCache* out)
{
    (void)initial_data;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!HandleInRange(dev, kDeviceBase) || !PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_pipeline_cache_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_pipeline_cache_data[slot].stored_size = initial_size;
    const VkPipelineCache handle = HandleFor(kPipelineCacheBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyPipelineCache(VkDevice dev, VkPipelineCache cache)
{
    (void)dev;
    if (cache == 0 || !HandleInRange(cache, kPipelineCacheBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(cache, kPipelineCacheBase);
    if (PoolIsLiveForCaller(g_pipeline_cache_pool, slot, caller))
    {
        g_pipeline_cache_data[slot] = PipelineCacheRecord{};
        (void)PoolFree(g_pipeline_cache_pool, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkMergePipelineCaches(VkDevice dev, VkPipelineCache dst, u32 src_count, const VkPipelineCache* sources)
{
    (void)dev;
    if (sources == nullptr && src_count != 0)
        return VkResult::ErrorInitializationFailed;
    if (!HandleInRange(dst, kPipelineCacheBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!PoolIsLiveForCaller(g_pipeline_cache_pool, SlotOf(dst, kPipelineCacheBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    for (u32 i = 0; i < src_count; ++i)
    {
        if (!HandleInRange(sources[i], kPipelineCacheBase) ||
            !PoolIsLiveForCaller(g_pipeline_cache_pool, SlotOf(sources[i], kPipelineCacheBase), caller))
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkGetPipelineCacheData(VkDevice dev, VkPipelineCache cache, u64* size, void* data)
{
    (void)dev;
    if (size == nullptr || !HandleInRange(cache, kPipelineCacheBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_pipeline_cache_pool, SlotOf(cache, kPipelineCacheBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    constexpr u64 kHeaderBytes = 16 + 16; // 16-byte header struct + 16-byte UUID
    if (data == nullptr)
    {
        *size = kHeaderBytes;
        return VkResult::Success;
    }
    if (*size < kHeaderBytes)
    {
        *size = kHeaderBytes;
        return VkResult::Incomplete;
    }
    auto* p = static_cast<u32*>(data);
    p[0] = static_cast<u32>(kHeaderBytes);
    p[1] = 1; // header version
    p[2] = 0; // vendor id
    p[3] = 0; // device id
    auto* uuid = static_cast<u8*>(data) + 16;
    for (u32 i = 0; i < 16; ++i)
        uuid[i] = 0;
    *size = kHeaderBytes;
    return VkResult::Success;
}

// -------------------------------------------------------------------
// Query pool.
// -------------------------------------------------------------------

VkResult VkCreateQueryPool(VkDevice dev, VkQueryType type, u32 query_count, VkQueryPool* out)
{
    if (query_count == 0 || query_count > kMaxQueriesPerPool)
        return VkResult::ErrorTooManyObjects;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!HandleInRange(dev, kDeviceBase) || !PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_query_pool_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    auto& rec = g_query_pool_data[slot];
    rec = QueryPoolRecord{};
    rec.type = type;
    rec.query_count = query_count;
    const VkQueryPool handle = HandleFor(kQueryPoolBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyQueryPool(VkDevice dev, VkQueryPool pool)
{
    (void)dev;
    if (pool == 0 || !HandleInRange(pool, kQueryPoolBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(pool, kQueryPoolBase);
    if (PoolIsLiveForCaller(g_query_pool_pool, slot, caller))
    {
        g_query_pool_data[slot] = QueryPoolRecord{};
        (void)PoolFree(g_query_pool_pool, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkResetQueryPool(VkDevice dev, VkQueryPool pool, u32 first_query, u32 query_count)
{
    (void)dev;
    if (!HandleInRange(pool, kQueryPoolBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(pool, kQueryPoolBase);
    if (!PoolIsLiveForCaller(g_query_pool_pool, slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    auto& rec = g_query_pool_data[slot];
    if (first_query > rec.query_count || query_count > rec.query_count - first_query)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    for (u32 i = 0; i < query_count; ++i)
    {
        rec.results[first_query + i] = 0;
        rec.available[first_query + i] = false;
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkCmdResetQueryPool(VkCommandBuffer cb, VkQueryPool pool, u32 first_query, u32 query_count)
{
    if (!HandleInRange(pool, kQueryPoolBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_query_pool_pool, SlotOf(pool, kQueryPoolBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    CmdRecord op{};
    op.op = CmdOp::ResetQueryPool;
    op.query_pool = pool;
    op.query_first = first_query;
    op.query_count = query_count;
    return AppendOp(cb, op);
}

VkResult VkCmdBeginQuery(VkCommandBuffer cb, VkQueryPool pool, u32 query, u32 flags)
{
    (void)flags;
    if (!HandleInRange(pool, kQueryPoolBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags lflags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_query_pool_pool, SlotOf(pool, kQueryPoolBase), caller);
    sync::SpinLockRelease(g_vk_lock, lflags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    CmdRecord op{};
    op.op = CmdOp::BeginQuery;
    op.query_pool = pool;
    op.query_index = query;
    return AppendOp(cb, op);
}

VkResult VkCmdEndQuery(VkCommandBuffer cb, VkQueryPool pool, u32 query)
{
    if (!HandleInRange(pool, kQueryPoolBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_query_pool_pool, SlotOf(pool, kQueryPoolBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    CmdRecord op{};
    op.op = CmdOp::EndQuery;
    op.query_pool = pool;
    op.query_index = query;
    return AppendOp(cb, op);
}

VkResult VkCmdWriteTimestamp(VkCommandBuffer cb, u32 stage, VkQueryPool pool, u32 query)
{
    (void)stage;
    if (!HandleInRange(pool, kQueryPoolBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const bool ok = PoolIsLiveForCaller(g_query_pool_pool, SlotOf(pool, kQueryPoolBase), caller);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (!ok)
        return VkResult::ErrorInitializationFailed;
    CmdRecord op{};
    op.op = CmdOp::WriteTimestamp;
    op.query_pool = pool;
    op.query_index = query;
    return AppendOp(cb, op);
}

VkResult VkGetQueryPoolResults(VkDevice dev, VkQueryPool pool, u32 first_query, u32 query_count, u64* data, u32 stride,
                               u32 flags)
{
    (void)dev;
    (void)flags;
    if (data == nullptr || stride == 0 || !HandleInRange(pool, kQueryPoolBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags lflags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(pool, kQueryPoolBase);
    if (!PoolIsLiveForCaller(g_query_pool_pool, slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, lflags);
        return VkResult::ErrorInitializationFailed;
    }
    auto& rec = g_query_pool_data[slot];
    if (first_query > rec.query_count || query_count > rec.query_count - first_query)
    {
        sync::SpinLockRelease(g_vk_lock, lflags);
        return VkResult::ErrorInitializationFailed;
    }
    bool any_unavailable = false;
    for (u32 i = 0; i < query_count; ++i)
    {
        const u32 q = first_query + i;
        if (!rec.available[q])
        {
            any_unavailable = true;
            data[i] = 0;
        }
        else
        {
            data[i] = rec.results[q];
        }
    }
    sync::SpinLockRelease(g_vk_lock, lflags);
    return any_unavailable ? VkResult::NotReady : VkResult::Success;
}

} // namespace duetos::subsystems::graphics
