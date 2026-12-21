#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_internal.h"

/*
 * DuetOS — Vulkan ICD: descriptor set / descriptor pool /
 * descriptor set layout entry points.
 *
 * Lifted into its own TU so a future "real shader, real
 * resource binding" slice has a focused file to evolve.
 * Per-handle storage + counters live in graphics_vk.cpp; this
 * TU reaches them through `graphics_vk_internal.h`.
 */

namespace duetos::subsystems::graphics
{

using namespace internal;

// -------------------------------------------------------------------
// Descriptor sets + pools.
// -------------------------------------------------------------------

VkResult VkCreateDescriptorSetLayout(VkDevice dev, u32 binding_count, const VkDescriptorSetLayoutBinding* bindings,
                                     VkDescriptorSetLayout* out)
{
    if (binding_count > kMaxDescriptorBindings)
        return VkResult::ErrorTooManyObjects;
    if (binding_count > 0 && bindings == nullptr)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!HandleInRange(dev, kDeviceBase) || !PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_desc_set_layout_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    auto& rec = g_desc_set_layout_data[slot];
    rec.binding_count = binding_count;
    for (u32 i = 0; i < binding_count; ++i)
        rec.bindings[i] = bindings[i];
    const VkDescriptorSetLayout handle = HandleFor(kDescSetLayoutBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyDescriptorSetLayout(VkDevice dev, VkDescriptorSetLayout layout)
{
    (void)dev;
    if (layout == 0 || !HandleInRange(layout, kDescSetLayoutBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(layout, kDescSetLayoutBase);
    if (PoolIsLiveForCaller(g_desc_set_layout_pool, slot, caller))
    {
        g_desc_set_layout_data[slot] = DescriptorSetLayoutRecord{};
        (void)PoolFree(g_desc_set_layout_pool, slot);
    }
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkCreateDescriptorPool(VkDevice dev, u32 max_sets, u32 pool_size_count, const VkDescriptorPoolSize* pool_sizes,
                                VkDescriptorPool* out)
{
    (void)pool_sizes;
    if (max_sets == 0)
        return VkResult::ErrorInitializationFailed;
    if (pool_size_count > 0 && pool_sizes == nullptr)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!HandleInRange(dev, kDeviceBase) || !PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    u32 slot = 0;
    if (!PoolAlloc(g_desc_pool_pool, &slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorOutOfHostMemory;
    }
    g_desc_pool_data[slot].max_sets = max_sets;
    g_desc_pool_data[slot].sets_allocated = 0;
    const VkDescriptorPool handle = HandleFor(kDescPoolBase, slot);
    sync::SpinLockRelease(g_vk_lock, flags);
    if (out != nullptr)
        *out = handle;
    return VkResult::Success;
}

void VkDestroyDescriptorPool(VkDevice dev, VkDescriptorPool pool)
{
    (void)dev;
    if (pool == 0 || !HandleInRange(pool, kDescPoolBase))
        return;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 pool_slot = SlotOf(pool, kDescPoolBase);
    if (!PoolIsLiveForCaller(g_desc_pool_pool, pool_slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return;
    }
    // Free any sets that still claim this pool — protects against
    // a caller that destroys the pool without first freeing the
    // sets (matches the spec's implicit free behaviour).
    for (u32 i = 0; i < kPoolCapacity; ++i)
    {
        if (PoolIsLiveForCaller(g_desc_set_pool, i, caller) && g_desc_set_data[i].pool == pool)
        {
            g_desc_set_data[i] = DescriptorSetRecord{};
            (void)PoolFree(g_desc_set_pool, i);
        }
    }
    g_desc_pool_data[pool_slot] = DescriptorPoolRecord{};
    (void)PoolFree(g_desc_pool_pool, pool_slot);
    sync::SpinLockRelease(g_vk_lock, flags);
}

VkResult VkResetDescriptorPool(VkDevice dev, VkDescriptorPool pool)
{
    (void)dev;
    if (!HandleInRange(pool, kDescPoolBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 pool_slot = SlotOf(pool, kDescPoolBase);
    if (!PoolIsLiveForCaller(g_desc_pool_pool, pool_slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    for (u32 i = 0; i < kPoolCapacity; ++i)
    {
        if (PoolIsLiveForCaller(g_desc_set_pool, i, caller) && g_desc_set_data[i].pool == pool)
        {
            g_desc_set_data[i] = DescriptorSetRecord{};
            (void)PoolFree(g_desc_set_pool, i);
        }
    }
    g_desc_pool_data[pool_slot].sets_allocated = 0;
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkAllocateDescriptorSets(VkDevice dev, VkDescriptorPool pool, u32 count, const VkDescriptorSetLayout* layouts,
                                  VkDescriptorSet* out)
{
    if (out == nullptr || layouts == nullptr || count == 0)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    if (!HandleInRange(dev, kDeviceBase) || !PoolIsLiveForCaller(g_device_pool, SlotOf(dev, kDeviceBase), caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    const u32 pool_slot = SlotOf(pool, kDescPoolBase);
    if (!HandleInRange(pool, kDescPoolBase) || !PoolIsLiveForCaller(g_desc_pool_pool, pool_slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }

    auto& pool_rec = g_desc_pool_data[pool_slot];
    if (count > pool_rec.max_sets || pool_rec.sets_allocated > pool_rec.max_sets - count)
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorFragmentedPool;
    }

    for (u32 i = 0; i < count; ++i)
    {
        if (!HandleInRange(layouts[i], kDescSetLayoutBase) ||
            !PoolIsLiveForCaller(g_desc_set_layout_pool, SlotOf(layouts[i], kDescSetLayoutBase), caller))
        {
            for (u32 j = 0; j < i; ++j)
            {
                const u32 rel_slot = SlotOf(out[j], kDescSetBase);
                g_desc_set_data[rel_slot] = DescriptorSetRecord{};
                (void)PoolFree(g_desc_set_pool, rel_slot);
                if (pool_rec.sets_allocated > 0)
                    --pool_rec.sets_allocated;
            }
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        u32 slot = 0;
        if (!PoolAlloc(g_desc_set_pool, &slot, caller))
        {
            for (u32 j = 0; j < i; ++j)
            {
                const u32 rel_slot = SlotOf(out[j], kDescSetBase);
                g_desc_set_data[rel_slot] = DescriptorSetRecord{};
                (void)PoolFree(g_desc_set_pool, rel_slot);
                if (pool_rec.sets_allocated > 0)
                    --pool_rec.sets_allocated;
            }
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorOutOfHostMemory;
        }
        DescriptorSetRecord& dsr = g_desc_set_data[slot];
        dsr = DescriptorSetRecord{};
        dsr.pool = pool;
        dsr.layout = layouts[i];
        const auto& lrec = g_desc_set_layout_data[SlotOf(layouts[i], kDescSetLayoutBase)];
        for (u32 lb = 0; lb < lrec.binding_count && lb < kMaxDescriptorBindings; ++lb)
        {
            const u32 bidx = lrec.bindings[lb].binding;
            if (bidx < kMaxDescriptorBindings && lrec.bindings[lb].count > 0u)
            {
                dsr.declared_mask |= (1u << bidx);
                dsr.declared_types[bidx] = static_cast<u32>(lrec.bindings[lb].type);
                dsr.bindings[bidx].type = static_cast<u32>(lrec.bindings[lb].type);
            }
        }
        out[i] = HandleFor(kDescSetBase, slot);
        ++pool_rec.sets_allocated;
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkFreeDescriptorSets(VkDevice dev, VkDescriptorPool pool, u32 count, const VkDescriptorSet* sets)
{
    (void)dev;
    if (sets == nullptr && count != 0)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 pool_slot = SlotOf(pool, kDescPoolBase);
    if (!HandleInRange(pool, kDescPoolBase) || !PoolIsLiveForCaller(g_desc_pool_pool, pool_slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    auto& pool_rec = g_desc_pool_data[pool_slot];
    for (u32 i = 0; i < count; ++i)
    {
        if (!HandleInRange(sets[i], kDescSetBase))
            continue;
        const u32 slot = SlotOf(sets[i], kDescSetBase);
        if (!PoolIsLiveForCaller(g_desc_set_pool, slot, caller))
            continue;
        if (g_desc_set_data[slot].pool != pool)
            continue; // not from this pool — spec forbids
        g_desc_set_data[slot] = DescriptorSetRecord{};
        (void)PoolFree(g_desc_set_pool, slot);
        if (pool_rec.sets_allocated > 0)
            --pool_rec.sets_allocated;
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkUpdateDescriptorSetSampled(VkDescriptorSet set, u32 binding, VkDescriptorType type, u64 resource_handle,
                                      u64 sampler_handle)
{
    if (!HandleInRange(set, kDescSetBase))
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
    const u32 slot = SlotOf(set, kDescSetBase);
    if (!PoolIsLiveForCaller(g_desc_set_pool, slot, caller))
    {
        sync::SpinLockRelease(g_vk_lock, flags);
        return VkResult::ErrorInitializationFailed;
    }
    ++g_desc_set_data[slot].writes;
    ++g_descriptor_writes;
    // Record the (binding, type, image, sampler) tuple so the
    // shader-rasterizer hook can hand it to spirv::BindDescripto
    // at draw time. Out-of-range binding silently no-ops the write
    // (keeps the existing counter behaviour).
    if (binding < kMaxDescriptorBindings)
    {
        g_desc_set_data[slot].bindings[binding].type = static_cast<u32>(type);
        g_desc_set_data[slot].bindings[binding].handle = resource_handle;
        g_desc_set_data[slot].bindings[binding].sampler_handle = sampler_handle;
    }
    sync::SpinLockRelease(g_vk_lock, flags);
    return VkResult::Success;
}

VkResult VkUpdateDescriptorSet(VkDescriptorSet set, u32 binding, VkDescriptorType type, u64 resource_handle)
{
    return VkUpdateDescriptorSetSampled(set, binding, type, resource_handle, 0);
}

VkResult VkUpdateDescriptorSets(VkDevice dev, u32 write_count, const VkWriteDescriptorSet* writes, u32 copy_count,
                                const VkCopyDescriptorSet* copies)
{
    (void)dev;
    if (write_count == 0 && copy_count == 0)
        return VkResult::Success;
    if ((write_count > 0 && writes == nullptr) || (copy_count > 0 && copies == nullptr))
        return VkResult::ErrorInitializationFailed;
    // Vulkan applies every write first, then every copy, in array order.
    for (u32 i = 0; i < write_count; ++i)
    {
        const VkResult r = VkUpdateDescriptorSetSampled(writes[i].dstSet, writes[i].dstBinding, writes[i].type,
                                                        writes[i].resourceHandle, writes[i].samplerHandle);
        if (r != VkResult::Success)
            return r;
    }
    const u64 caller = CurrentOwnerPid();
    for (u32 i = 0; i < copy_count; ++i)
    {
        const VkCopyDescriptorSet& c = copies[i];
        if (!HandleInRange(c.srcSet, kDescSetBase) || !HandleInRange(c.dstSet, kDescSetBase))
            return VkResult::ErrorInitializationFailed;
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        const u32 src_slot = SlotOf(c.srcSet, kDescSetBase);
        const u32 dst_slot = SlotOf(c.dstSet, kDescSetBase);
        // Validate the whole range (live sets, bounds, declared bindings and
        // matching descriptor types) before touching the destination so a bad
        // copy never leaves it half-written. The subtractions cannot wrap:
        // the `>=` binding checks short-circuit first.
        if (!PoolIsLiveForCaller(g_desc_set_pool, src_slot, caller) ||
            !PoolIsLiveForCaller(g_desc_set_pool, dst_slot, caller) || c.srcBinding >= kMaxDescriptorBindings ||
            c.dstBinding >= kMaxDescriptorBindings || c.descriptorCount > kMaxDescriptorBindings - c.srcBinding ||
            c.descriptorCount > kMaxDescriptorBindings - c.dstBinding)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        if (c.descriptorCount == 0u)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            continue;
        }
        const auto& src_rec = g_desc_set_data[src_slot];
        auto& dst_rec = g_desc_set_data[dst_slot];
        for (u32 k = 0; k < c.descriptorCount; ++k)
        {
            const u32 sb = c.srcBinding + k;
            const u32 db = c.dstBinding + k;
            if ((src_rec.declared_mask & (1u << sb)) == 0u || (dst_rec.declared_mask & (1u << db)) == 0u ||
                src_rec.declared_types[sb] != dst_rec.declared_types[db])
            {
                sync::SpinLockRelease(g_vk_lock, flags);
                return VkResult::ErrorInitializationFailed;
            }
        }
        // Stage through a local copy so an overlapping range inside one set
        // behaves like memmove.
        DescriptorBinding staged[kMaxDescriptorBindings];
        for (u32 k = 0; k < c.descriptorCount; ++k)
        {
            staged[k] = src_rec.bindings[c.srcBinding + k];
            staged[k].type = dst_rec.declared_types[c.dstBinding + k];
        }
        for (u32 k = 0; k < c.descriptorCount; ++k)
            dst_rec.bindings[c.dstBinding + k] = staged[k];
        ++dst_rec.writes;
        ++g_descriptor_writes;
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    return VkResult::Success;
}

VkResult VkCmdBindDescriptorSets(VkCommandBuffer cb, VkPipelineBindPoint bind_point, VkPipelineLayout layout,
                                 u32 first_set, u32 set_count, const VkDescriptorSet* sets)
{
    (void)bind_point;
    (void)layout;
    if (!HandleInRange(cb, kCmdBufBase))
        return VkResult::ErrorInitializationFailed;
    if (set_count > 0 && sets == nullptr)
        return VkResult::ErrorInitializationFailed;
    const u64 caller = CurrentOwnerPid();
    VkDescriptorSet validated[spirv::Program::kMaxDescriptorSets]{};
    u32 validated_idx[spirv::Program::kMaxDescriptorSets]{};
    u32 emit_count = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_vk_lock);
        const u32 cbslot = SlotOf(cb, kCmdBufBase);
        if (!PoolIsLiveForCaller(g_cmdbuf_pool, cbslot, caller) || g_cmdbuf_data[cbslot].state != CbState::Recording)
        {
            sync::SpinLockRelease(g_vk_lock, flags);
            return VkResult::ErrorInitializationFailed;
        }
        // Validate every handle up front to catch a stale-handle bug
        // at record time rather than at submit replay.
        for (u32 i = 0; i < set_count; ++i)
        {
            if (!HandleInRange(sets[i], kDescSetBase) ||
                !PoolIsLiveForCaller(g_desc_set_pool, SlotOf(sets[i], kDescSetBase), caller))
            {
                sync::SpinLockRelease(g_vk_lock, flags);
                return VkResult::ErrorInitializationFailed;
            }
            if (first_set < spirv::Program::kMaxDescriptorSets && i < spirv::Program::kMaxDescriptorSets - first_set &&
                emit_count < spirv::Program::kMaxDescriptorSets)
            {
                validated[emit_count] = sets[i];
                validated_idx[emit_count] = first_set + i;
                ++emit_count;
            }
        }
        sync::SpinLockRelease(g_vk_lock, flags);
    }
    for (u32 i = 0; i < emit_count; ++i)
    {
        CmdRecord op{};
        op.op = CmdOp::BindDescriptorSets;
        op.descriptor_set = validated[i];
        op.descriptor_set_index = validated_idx[i];
        const VkResult r = AppendOp(cb, op);
        if (r != VkResult::Success)
            return r;
    }
    return VkResult::Success;
}

} // namespace duetos::subsystems::graphics
