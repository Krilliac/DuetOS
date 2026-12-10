#include "subsystems/graphics/vk_depth_rt.h"

namespace duetos::subsystems::graphics::vk_depth
{

namespace
{

struct InlineInterval
{
    u32 start;
    u32 end;
};

bool FindSlotIndex(const VkDepthTargetPool& pool, u64 fb_handle, u32* out_idx) noexcept
{
    if (fb_handle == 0u || out_idx == nullptr)
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxDepthTargets; ++i)
    {
        if (pool.slots[i].active && pool.slots[i].framebuffer_handle == fb_handle)
        {
            *out_idx = i;
            return true;
        }
    }
    return false;
}

bool FindFreeSlotIndex(const VkDepthTargetPool& pool, u32* out_idx) noexcept
{
    if (out_idx == nullptr)
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxDepthTargets; ++i)
    {
        if (!pool.slots[i].active)
        {
            *out_idx = i;
            return true;
        }
    }
    return false;
}

bool AllocateInlineSpan(const VkDepthTargetPool& pool, u32 need_pixels, u32 ignore_slot, u32* out_offset) noexcept
{
    if (need_pixels == 0u || need_pixels > kInlineDepthSlabPixels || out_offset == nullptr)
    {
        return false;
    }

    InlineInterval used[kMaxDepthTargets];
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxDepthTargets; ++i)
    {
        if (i == ignore_slot)
        {
            continue;
        }
        const DepthTargetSlot& s = pool.slots[i];
        if (!s.active || s.external_backed || s.inline_count == 0u)
        {
            continue;
        }
        const u32 seg_start = s.inline_offset;
        const u32 seg_end = seg_start + s.inline_count;
        if (seg_end < seg_start || seg_end > kInlineDepthSlabPixels)
        {
            return false;
        }
        used[count++] = InlineInterval{seg_start, seg_end};
    }

    // Insertion-sort <= 16 intervals by start offset.
    for (u32 i = 1u; i < count; ++i)
    {
        const InlineInterval key = used[i];
        u32 j = i;
        while (j > 0u && used[j - 1u].start > key.start)
        {
            used[j] = used[j - 1u];
            --j;
        }
        used[j] = key;
    }

    u32 cursor = 0u;
    for (u32 i = 0u; i < count; ++i)
    {
        if (used[i].start >= cursor && (used[i].start - cursor) >= need_pixels)
        {
            *out_offset = cursor;
            return true;
        }
        if (used[i].end > cursor)
        {
            cursor = used[i].end;
        }
    }

    if (kInlineDepthSlabPixels >= cursor && (kInlineDepthSlabPixels - cursor) >= need_pixels)
    {
        *out_offset = cursor;
        return true;
    }
    return false;
}

bool ValidateExternalBuffer(u32 w, u32 h, DepthFormat fmt, const ExternalDepthBuffer& ext, u32* out_stride) noexcept
{
    if (w == 0u || h == 0u || out_stride == nullptr)
    {
        return false;
    }
    const bool has_16 = (ext.data_16 != nullptr);
    const bool has_32 = (ext.data_32 != nullptr);
    if (has_16 == has_32)
    {
        // Reject both-null and ambiguous both-non-null descriptors.
        return false;
    }
    if ((fmt == DepthFormat::D24Unorm || fmt == DepthFormat::D24S8) && !has_32)
    {
        return false;
    }

    const u32 eff_stride = (ext.stride_px == 0u) ? w : ext.stride_px;
    if (eff_stride < w)
    {
        return false;
    }

    u64 last_row_off = 0u;
    if (!CheckedMulU64(static_cast<u64>(h - 1u), static_cast<u64>(eff_stride), &last_row_off))
    {
        return false;
    }
    u64 required_elems = 0u;
    if (!CheckedAddU64(last_row_off, static_cast<u64>(w), &required_elems))
    {
        return false;
    }
    if (required_elems > static_cast<u64>(ext.element_count))
    {
        return false;
    }

    // Verify the byte extent does not overflow u64, exceed kMaxSurfaceSpanBytes,
    // or wrap the address space.
    const u64 elem_bytes = has_16 ? 2u : 4u;
    u64 required_bytes = 0u;
    if (!CheckedMulU64(required_elems, elem_bytes, &required_bytes) || required_bytes > kMaxSurfaceSpanBytes)
    {
        return false;
    }
    u64 full_elems = 0u;
    u64 full_bytes = 0u;
    if (!CheckedMulU64(static_cast<u64>(h), static_cast<u64>(eff_stride), &full_elems) ||
        !CheckedMulU64(full_elems, elem_bytes, &full_bytes) || full_bytes > kMaxSurfaceSpanBytes)
    {
        return false;
    }
    const uptr base_addr = has_16 ? reinterpret_cast<uptr>(ext.data_16) : reinterpret_cast<uptr>(ext.data_32);
    u64 end_addr = 0u;
    if (!CheckedAddU64(static_cast<u64>(base_addr), required_bytes, &end_addr))
    {
        return false;
    }

    if (ext.stencil_data != nullptr)
    {
        const u32 s_stride = (ext.stencil_stride_px == 0u) ? w : ext.stencil_stride_px;
        if (s_stride < w)
        {
            return false;
        }
        u64 s_last_row = 0u;
        u64 s_req = 0u;
        u64 s_full = 0u;
        if (!CheckedMulU64(static_cast<u64>(h - 1u), static_cast<u64>(s_stride), &s_last_row) ||
            !CheckedAddU64(s_last_row, static_cast<u64>(w), &s_req) || s_req > static_cast<u64>(ext.stencil_count) ||
            s_req > kMaxSurfaceSpanBytes || !CheckedMulU64(static_cast<u64>(h), static_cast<u64>(s_stride), &s_full) ||
            s_full > kMaxSurfaceSpanBytes)
        {
            return false;
        }
        const uptr s_base = reinterpret_cast<uptr>(ext.stencil_data);
        u64 s_end = 0u;
        if (!CheckedAddU64(static_cast<u64>(s_base), s_req, &s_end))
        {
            return false;
        }
    }

    *out_stride = eff_stride;
    return true;
}

inline u32 ClampDepth(u32 z_val, DepthFormat fmt) noexcept
{
    const u32 max_z = MaxDepthValue(fmt);
    return (z_val > max_z) ? max_z : z_val;
}

inline bool SlotHasStencilPlane(const DepthTargetSlot& slot) noexcept
{
    if (!slot.external_backed)
    {
        return true;
    }
    return slot.external.stencil_data != nullptr ||
           (slot.format == DepthFormat::D24S8 && slot.external.data_32 != nullptr);
}

u8 ReadSlotStencil(const VkDepthTargetPool& pool, const DepthTargetSlot& slot, u32 x, u32 y) noexcept
{
    if (!slot.external_backed)
    {
        const usize idx = static_cast<usize>(y) * static_cast<usize>(slot.stride_px) + static_cast<usize>(x);
        return static_cast<u8>((pool.inline_storage[static_cast<usize>(slot.inline_offset) + idx] >> 24u) & 0xFFu);
    }
    if (slot.external.stencil_data != nullptr)
    {
        const u32 s_stride = (slot.external.stencil_stride_px == 0u) ? slot.width : slot.external.stencil_stride_px;
        const usize s_idx = static_cast<usize>(y) * static_cast<usize>(s_stride) + static_cast<usize>(x);
        return slot.external.stencil_data[s_idx];
    }
    if (slot.format == DepthFormat::D24S8 && slot.external.data_32 != nullptr)
    {
        const usize idx = static_cast<usize>(y) * static_cast<usize>(slot.stride_px) + static_cast<usize>(x);
        return static_cast<u8>((slot.external.data_32[idx] >> 24u) & 0xFFu);
    }
    return 0u;
}

void WriteSlotStencil(VkDepthTargetPool& pool, const DepthTargetSlot& slot, u32 x, u32 y, u8 stencil_val) noexcept
{
    if (!slot.external_backed)
    {
        const usize idx = static_cast<usize>(y) * static_cast<usize>(slot.stride_px) + static_cast<usize>(x);
        u32& cell = pool.inline_storage[static_cast<usize>(slot.inline_offset) + idx];
        cell = (cell & 0x00FFFFFFu) | (static_cast<u32>(stencil_val) << 24u);
        return;
    }
    if (slot.external.stencil_data != nullptr)
    {
        const u32 s_stride = (slot.external.stencil_stride_px == 0u) ? slot.width : slot.external.stencil_stride_px;
        const usize s_idx = static_cast<usize>(y) * static_cast<usize>(s_stride) + static_cast<usize>(x);
        slot.external.stencil_data[s_idx] = stencil_val;
        return;
    }
    if (slot.format == DepthFormat::D24S8 && slot.external.data_32 != nullptr)
    {
        const usize idx = static_cast<usize>(y) * static_cast<usize>(slot.stride_px) + static_cast<usize>(x);
        slot.external.data_32[idx] =
            (slot.external.data_32[idx] & 0x00FFFFFFu) | (static_cast<u32>(stencil_val) << 24u);
    }
}

u32 ReadSlotPixel(const VkDepthTargetPool& pool, const DepthTargetSlot& slot, u32 x, u32 y) noexcept
{
    const usize idx = static_cast<usize>(y) * static_cast<usize>(slot.stride_px) + static_cast<usize>(x);
    if (slot.external_backed)
    {
        if (slot.external.data_16 != nullptr)
        {
            return static_cast<u32>(slot.external.data_16[idx]);
        }
        return slot.external.data_32[idx] & MaxDepthValue(slot.format);
    }
    return pool.inline_storage[static_cast<usize>(slot.inline_offset) + idx] & MaxDepthValue(slot.format);
}

void WriteSlotPixel(VkDepthTargetPool& pool, const DepthTargetSlot& slot, u32 x, u32 y, u32 clamped_z) noexcept
{
    const usize idx = static_cast<usize>(y) * static_cast<usize>(slot.stride_px) + static_cast<usize>(x);
    if (slot.external_backed)
    {
        if (slot.external.data_16 != nullptr)
        {
            slot.external.data_16[idx] = static_cast<u16>(clamped_z & kDepth16Max);
        }
        else if (slot.format == DepthFormat::D24S8)
        {
            slot.external.data_32[idx] = (slot.external.data_32[idx] & 0xFF000000u) | (clamped_z & kDepth24Max);
        }
        else
        {
            slot.external.data_32[idx] = clamped_z;
        }
        return;
    }
    u32& cell = pool.inline_storage[static_cast<usize>(slot.inline_offset) + idx];
    cell = (cell & 0xFF000000u) | clamped_z;
}

void FillSlot(VkDepthTargetPool& pool, const DepthTargetSlot& slot, u32 clear_z, bool preserve_stencil) noexcept
{
    const u32 clamped = ClampDepth(clear_z, slot.format);
    for (u32 y = 0u; y < slot.height; ++y)
    {
        const usize row_base = static_cast<usize>(y) * static_cast<usize>(slot.stride_px);
        if (slot.external_backed)
        {
            if (slot.external.data_16 != nullptr)
            {
                const u16 val16 = static_cast<u16>(clamped & kDepth16Max);
                u16* row = slot.external.data_16 + row_base;
                for (u32 x = 0u; x < slot.width; ++x)
                {
                    row[x] = val16;
                }
            }
            else if (slot.format == DepthFormat::D24S8 && preserve_stencil)
            {
                u32* row = slot.external.data_32 + row_base;
                for (u32 x = 0u; x < slot.width; ++x)
                {
                    row[x] = (row[x] & 0xFF000000u) | clamped;
                }
            }
            else
            {
                u32* row = slot.external.data_32 + row_base;
                for (u32 x = 0u; x < slot.width; ++x)
                {
                    row[x] = clamped;
                }
            }
        }
        else
        {
            u32* row = pool.inline_storage + static_cast<usize>(slot.inline_offset) + row_base;
            if (preserve_stencil)
            {
                for (u32 x = 0u; x < slot.width; ++x)
                {
                    row[x] = (row[x] & 0xFF000000u) | clamped;
                }
            }
            else
            {
                for (u32 x = 0u; x < slot.width; ++x)
                {
                    row[x] = clamped;
                }
            }
        }
    }
}

void FillSlotStencil(VkDepthTargetPool& pool, const DepthTargetSlot& slot, u8 clear_s) noexcept
{
    if (!slot.external_backed)
    {
        const u32 s_hi = static_cast<u32>(clear_s) << 24u;
        for (u32 y = 0u; y < slot.height; ++y)
        {
            u32* row = pool.inline_storage + static_cast<usize>(slot.inline_offset) +
                       static_cast<usize>(y) * static_cast<usize>(slot.stride_px);
            for (u32 x = 0u; x < slot.width; ++x)
            {
                row[x] = (row[x] & 0x00FFFFFFu) | s_hi;
            }
        }
        return;
    }
    if (slot.external.stencil_data != nullptr)
    {
        const u32 s_stride = (slot.external.stencil_stride_px == 0u) ? slot.width : slot.external.stencil_stride_px;
        for (u32 y = 0u; y < slot.height; ++y)
        {
            u8* row = slot.external.stencil_data + static_cast<usize>(y) * static_cast<usize>(s_stride);
            for (u32 x = 0u; x < slot.width; ++x)
            {
                row[x] = clear_s;
            }
        }
        return;
    }
    if (slot.format == DepthFormat::D24S8 && slot.external.data_32 != nullptr)
    {
        const u32 s_hi = static_cast<u32>(clear_s) << 24u;
        for (u32 y = 0u; y < slot.height; ++y)
        {
            u32* row = slot.external.data_32 + static_cast<usize>(y) * static_cast<usize>(slot.stride_px);
            for (u32 x = 0u; x < slot.width; ++x)
            {
                row[x] = (row[x] & 0x00FFFFFFu) | s_hi;
            }
        }
    }
}

bool ComputeSurfaceSpan(PixelFormat fmt, u32 width, u32 height, usize stride, u64* out_row_bytes,
                        u64* out_total_span) noexcept
{
    if (width == 0u || height == 0u || out_row_bytes == nullptr || out_total_span == nullptr)
    {
        return false;
    }
    const u32 bpp = BytesPerPixel(fmt);
    if (bpp == 0u)
    {
        return false;
    }
    u64 row_bytes = 0u;
    if (!CheckedMulU64(static_cast<u64>(width), static_cast<u64>(bpp), &row_bytes))
    {
        return false;
    }
    if (static_cast<u64>(stride) < row_bytes)
    {
        return false;
    }
    u64 full_span = 0u;
    if (!CheckedMulU64(static_cast<u64>(height), static_cast<u64>(stride), &full_span) ||
        full_span > kMaxSurfaceSpanBytes)
    {
        return false;
    }
    u64 last_row_off = 0u;
    if (!CheckedMulU64(static_cast<u64>(height - 1u), static_cast<u64>(stride), &last_row_off))
    {
        return false;
    }
    u64 total_span = 0u;
    if (!CheckedAddU64(last_row_off, row_bytes, &total_span) || total_span > kMaxSurfaceSpanBytes)
    {
        return false;
    }
    *out_row_bytes = row_bytes;
    *out_total_span = total_span;
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// VkDepthTargetPool Implementation
// ---------------------------------------------------------------------------

void VkDepthTargetPool::Reset() noexcept
{
    for (u32 i = 0u; i < kMaxDepthTargets; ++i)
    {
        slots[i] = DepthTargetSlot{};
    }
}

bool VkDepthTargetPool::BindTargetDepth(u64 framebuffer_handle, u32 width, u32 height, DepthFormat format,
                                        const ExternalDepthBuffer* external) noexcept
{
    if (framebuffer_handle == 0u || width == 0u || height == 0u || !IsValidDepthFormat(format))
    {
        return false;
    }

    u32 target_slot = kMaxDepthTargets;
    const bool already_bound = FindSlotIndex(*this, framebuffer_handle, &target_slot);
    if (!already_bound)
    {
        if (!FindFreeSlotIndex(*this, &target_slot))
        {
            return false;
        }
    }

    DepthTargetSlot next{};
    next.framebuffer_handle = framebuffer_handle;
    next.width = width;
    next.height = height;
    next.format = format;
    next.active = true;

    if (external != nullptr)
    {
        u32 eff_stride = 0u;
        if (!ValidateExternalBuffer(width, height, format, *external, &eff_stride))
        {
            return false;
        }
        next.external_backed = true;
        next.stride_px = eff_stride;
        next.external = *external;
        next.inline_offset = 0u;
        next.inline_count = 0u;
    }
    else
    {
        if (width > kMaxInlineDepthWidth || height > kMaxInlineDepthHeight)
        {
            return false;
        }
        const u32 pixel_count = width * height;
        u32 offset = 0u;
        const u32 ignore_idx = already_bound ? target_slot : kMaxDepthTargets;
        if (!AllocateInlineSpan(*this, pixel_count, ignore_idx, &offset))
        {
            return false;
        }
        next.external_backed = false;
        next.stride_px = width;
        next.inline_offset = offset;
        next.inline_count = pixel_count;
    }

    slots[target_slot] = next;
    FillSlot(*this, slots[target_slot], MaxDepthValue(format), /*preserve_stencil=*/false);
    if (SlotHasStencilPlane(slots[target_slot]))
    {
        FillSlotStencil(*this, slots[target_slot], 0u);
    }
    return true;
}

bool VkDepthTargetPool::ReleaseTargetDepth(u64 framebuffer_handle) noexcept
{
    u32 idx = 0u;
    if (!FindSlotIndex(*this, framebuffer_handle, &idx))
    {
        return false;
    }
    slots[idx] = DepthTargetSlot{};
    return true;
}

bool VkDepthTargetPool::ClearDepth(u64 framebuffer_handle, u32 clear_z) noexcept
{
    u32 idx = 0u;
    if (!FindSlotIndex(*this, framebuffer_handle, &idx))
    {
        return false;
    }
    FillSlot(*this, slots[idx], clear_z, /*preserve_stencil=*/true);
    return true;
}

bool VkDepthTargetPool::ClearStencil(u64 framebuffer_handle, u8 clear_s) noexcept
{
    u32 idx = 0u;
    if (!FindSlotIndex(*this, framebuffer_handle, &idx))
    {
        return false;
    }
    if (!SlotHasStencilPlane(slots[idx]))
    {
        return false;
    }
    FillSlotStencil(*this, slots[idx], clear_s);
    return true;
}

bool VkDepthTargetPool::ClearDepthStencil(u64 framebuffer_handle, u32 clear_z, u8 clear_s) noexcept
{
    u32 idx = 0u;
    if (!FindSlotIndex(*this, framebuffer_handle, &idx))
    {
        return false;
    }
    FillSlot(*this, slots[idx], clear_z, /*preserve_stencil=*/false);
    if (SlotHasStencilPlane(slots[idx]))
    {
        FillSlotStencil(*this, slots[idx], clear_s);
    }
    return true;
}

bool VkDepthTargetPool::TestAndWriteDepth(u64 framebuffer_handle, u32 x, u32 y, u32 z_val, u32 compare_op,
                                          bool depth_write_enable) noexcept
{
    if (compare_op > 7u)
    {
        return false;
    }
    u32 idx = 0u;
    if (!FindSlotIndex(*this, framebuffer_handle, &idx))
    {
        return false;
    }
    const DepthTargetSlot& slot = slots[idx];
    if (x >= slot.width || y >= slot.height)
    {
        return false;
    }
    const u32 incoming = ClampDepth(z_val, slot.format);
    const u32 stored = ReadSlotPixel(*this, slot, x, y);
    if (!EvaluateDepthCompare(incoming, stored, compare_op))
    {
        return false;
    }
    if (depth_write_enable)
    {
        WriteSlotPixel(*this, slot, x, y, incoming);
    }
    return true;
}

bool VkDepthTargetPool::TestAndWriteDepthStencil(u64 framebuffer_handle, u32 x, u32 y, u32 z_val,
                                                 bool depth_test_enable, u32 depth_compare_op, bool depth_write_enable,
                                                 bool stencil_test_enable, const StencilOpState& stencil_state) noexcept
{
    if (depth_test_enable && depth_compare_op > 7u)
    {
        return false;
    }
    if (stencil_test_enable && (static_cast<u32>(stencil_state.compare_op) > 7u ||
                                !IsValidStencilOp(static_cast<u32>(stencil_state.fail_op)) ||
                                !IsValidStencilOp(static_cast<u32>(stencil_state.pass_op)) ||
                                !IsValidStencilOp(static_cast<u32>(stencil_state.depth_fail_op))))
    {
        return false;
    }
    u32 idx = 0u;
    if (!FindSlotIndex(*this, framebuffer_handle, &idx))
    {
        return false;
    }
    const DepthTargetSlot& slot = slots[idx];
    if (x >= slot.width || y >= slot.height)
    {
        return false;
    }

    const bool has_stencil = stencil_test_enable && SlotHasStencilPlane(slot);
    u8 stored_s = 0u;
    if (stencil_test_enable)
    {
        if (!has_stencil)
        {
            return false;
        }
        stored_s = ReadSlotStencil(*this, slot, x, y);
        if (!EvaluateStencilCompare(stored_s, stencil_state))
        {
            const u8 next_s =
                UpdateStencilByte(stored_s, stencil_state.fail_op, stencil_state.reference, stencil_state.write_mask);
            WriteSlotStencil(*this, slot, x, y, next_s);
            return false;
        }
    }

    if (depth_test_enable)
    {
        const u32 incoming = ClampDepth(z_val, slot.format);
        const u32 stored_z = ReadSlotPixel(*this, slot, x, y);
        if (!EvaluateDepthCompare(incoming, stored_z, depth_compare_op))
        {
            if (has_stencil)
            {
                const u8 next_s = UpdateStencilByte(stored_s, stencil_state.depth_fail_op, stencil_state.reference,
                                                    stencil_state.write_mask);
                WriteSlotStencil(*this, slot, x, y, next_s);
            }
            return false;
        }
        if (depth_write_enable)
        {
            WriteSlotPixel(*this, slot, x, y, incoming);
        }
    }

    if (has_stencil)
    {
        const u8 next_s =
            UpdateStencilByte(stored_s, stencil_state.pass_op, stencil_state.reference, stencil_state.write_mask);
        WriteSlotStencil(*this, slot, x, y, next_s);
    }
    return true;
}

bool VkDepthTargetPool::ReadDepth(u64 framebuffer_handle, u32 x, u32 y, u32* out_z) const noexcept
{
    if (out_z == nullptr)
    {
        return false;
    }
    u32 idx = 0u;
    if (!FindSlotIndex(*this, framebuffer_handle, &idx))
    {
        return false;
    }
    const DepthTargetSlot& slot = slots[idx];
    if (x >= slot.width || y >= slot.height)
    {
        return false;
    }
    *out_z = ReadSlotPixel(*this, slot, x, y);
    return true;
}

bool VkDepthTargetPool::ReadStencil(u64 framebuffer_handle, u32 x, u32 y, u8* out_s) const noexcept
{
    if (out_s == nullptr)
    {
        return false;
    }
    u32 idx = 0u;
    if (!FindSlotIndex(*this, framebuffer_handle, &idx))
    {
        return false;
    }
    const DepthTargetSlot& slot = slots[idx];
    if (x >= slot.width || y >= slot.height || !SlotHasStencilPlane(slot))
    {
        return false;
    }
    *out_s = ReadSlotStencil(*this, slot, x, y);
    return true;
}

bool VkDepthTargetPool::QueryTarget(u64 framebuffer_handle, DepthTargetDesc* out_desc) const noexcept
{
    if (out_desc == nullptr)
    {
        return false;
    }
    u32 idx = 0u;
    if (!FindSlotIndex(*this, framebuffer_handle, &idx))
    {
        return false;
    }
    const DepthTargetSlot& slot = slots[idx];
    out_desc->framebuffer_handle = slot.framebuffer_handle;
    out_desc->width = slot.width;
    out_desc->height = slot.height;
    out_desc->stride_px = slot.stride_px;
    out_desc->format = slot.format;
    out_desc->external_backed = slot.external_backed;
    return true;
}

u32 VkDepthTargetPool::ActiveTargetCount() const noexcept
{
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxDepthTargets; ++i)
    {
        if (slots[i].active)
        {
            ++count;
        }
    }
    return count;
}

// ---------------------------------------------------------------------------
// Multi-Format Pixel Pack / Unpack / Surface Conversion
// ---------------------------------------------------------------------------

bool PackArgbPixel(PixelFormat fmt, u32 argb, u8* dst) noexcept
{
    if (dst == nullptr)
    {
        return false;
    }
    const u8 a = static_cast<u8>((argb >> 24u) & 0xFFu);
    const u8 r = static_cast<u8>((argb >> 16u) & 0xFFu);
    const u8 g = static_cast<u8>((argb >> 8u) & 0xFFu);
    const u8 b = static_cast<u8>(argb & 0xFFu);

    switch (fmt)
    {
    case PixelFormat::BGRA8:
        dst[0] = b;
        dst[1] = g;
        dst[2] = r;
        dst[3] = a;
        return true;
    case PixelFormat::RGBA8:
    case PixelFormat::RGBA8_SRGB:
        dst[0] = r;
        dst[1] = g;
        dst[2] = b;
        dst[3] = a;
        return true;
    case PixelFormat::R8:
        dst[0] = r;
        return true;
    case PixelFormat::R8G8:
        dst[0] = r;
        dst[1] = g;
        return true;
    case PixelFormat::R16:
    {
        // Exact unorm expansion: r * 257 == (r << 8) | r.
        const u32 r16 = (static_cast<u32>(r) << 8u) | static_cast<u32>(r);
        dst[0] = static_cast<u8>(r16 & 0xFFu);
        dst[1] = static_cast<u8>((r16 >> 8u) & 0xFFu);
        return true;
    }
    case PixelFormat::RGB8:
        dst[0] = r;
        dst[1] = g;
        dst[2] = b;
        return true;
    case PixelFormat::BGR8:
        dst[0] = b;
        dst[1] = g;
        dst[2] = r;
        return true;
    case PixelFormat::RGB565:
    {
        const u32 r5 = (static_cast<u32>(r) * 31u + 127u) / 255u;
        const u32 g6 = (static_cast<u32>(g) * 63u + 127u) / 255u;
        const u32 b5 = (static_cast<u32>(b) * 31u + 127u) / 255u;
        const u32 packed = (r5 << 11u) | (g6 << 5u) | b5;
        dst[0] = static_cast<u8>(packed & 0xFFu);
        dst[1] = static_cast<u8>((packed >> 8u) & 0xFFu);
        return true;
    }
    case PixelFormat::RGBA16F:
    {
        const u16 hr = U8UnormToFloat16(r);
        const u16 hg = U8UnormToFloat16(g);
        const u16 hb = U8UnormToFloat16(b);
        const u16 ha = U8UnormToFloat16(a);
        dst[0] = static_cast<u8>(hr & 0xFFu);
        dst[1] = static_cast<u8>((hr >> 8u) & 0xFFu);
        dst[2] = static_cast<u8>(hg & 0xFFu);
        dst[3] = static_cast<u8>((hg >> 8u) & 0xFFu);
        dst[4] = static_cast<u8>(hb & 0xFFu);
        dst[5] = static_cast<u8>((hb >> 8u) & 0xFFu);
        dst[6] = static_cast<u8>(ha & 0xFFu);
        dst[7] = static_cast<u8>((ha >> 8u) & 0xFFu);
        return true;
    }
    default:
        return false;
    }
}

u32 UnpackPixelToArgb(PixelFormat fmt, const u8* src) noexcept
{
    if (src == nullptr)
    {
        return 0xFF000000u;
    }

    switch (fmt)
    {
    case PixelFormat::BGRA8:
        return (static_cast<u32>(src[3]) << 24u) | (static_cast<u32>(src[2]) << 16u) |
               (static_cast<u32>(src[1]) << 8u) | static_cast<u32>(src[0]);
    case PixelFormat::RGBA8:
    case PixelFormat::RGBA8_SRGB:
        return (static_cast<u32>(src[3]) << 24u) | (static_cast<u32>(src[0]) << 16u) |
               (static_cast<u32>(src[1]) << 8u) | static_cast<u32>(src[2]);
    case PixelFormat::R8:
        return 0xFF000000u | (static_cast<u32>(src[0]) << 16u);
    case PixelFormat::R8G8:
        return 0xFF000000u | (static_cast<u32>(src[0]) << 16u) | (static_cast<u32>(src[1]) << 8u);
    case PixelFormat::R16:
    {
        const u32 r16 = static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8u);
        const u32 r8 = (r16 * 255u + 32767u) / 65535u;
        return 0xFF000000u | (r8 << 16u);
    }
    case PixelFormat::RGB8:
        return 0xFF000000u | (static_cast<u32>(src[0]) << 16u) | (static_cast<u32>(src[1]) << 8u) |
               static_cast<u32>(src[2]);
    case PixelFormat::BGR8:
        return 0xFF000000u | (static_cast<u32>(src[2]) << 16u) | (static_cast<u32>(src[1]) << 8u) |
               static_cast<u32>(src[0]);
    case PixelFormat::RGB565:
    {
        const u32 p = static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8u);
        const u32 r5 = (p >> 11u) & 0x1Fu;
        const u32 g6 = (p >> 5u) & 0x3Fu;
        const u32 b5 = p & 0x1Fu;
        const u32 r8 = (r5 << 3u) | (r5 >> 2u);
        const u32 g8 = (g6 << 2u) | (g6 >> 4u);
        const u32 b8 = (b5 << 3u) | (b5 >> 2u);
        return 0xFF000000u | (r8 << 16u) | (g8 << 8u) | b8;
    }
    case PixelFormat::RGBA16F:
    {
        const u16 hr = static_cast<u16>(static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8u));
        const u16 hg = static_cast<u16>(static_cast<u32>(src[2]) | (static_cast<u32>(src[3]) << 8u));
        const u16 hb = static_cast<u16>(static_cast<u32>(src[4]) | (static_cast<u32>(src[5]) << 8u));
        const u16 ha = static_cast<u16>(static_cast<u32>(src[6]) | (static_cast<u32>(src[7]) << 8u));
        const u32 r8 = static_cast<u32>(Float16ToU8Unorm(hr));
        const u32 g8 = static_cast<u32>(Float16ToU8Unorm(hg));
        const u32 b8 = static_cast<u32>(Float16ToU8Unorm(hb));
        const u32 a8 = static_cast<u32>(Float16ToU8Unorm(ha));
        return (a8 << 24u) | (r8 << 16u) | (g8 << 8u) | b8;
    }
    default:
        return 0xFF000000u;
    }
}

bool ConvertImageSurface(PixelFormat src_fmt, const u8* src, PixelFormat dst_fmt, u8* dst, u32 width, u32 height,
                         usize src_stride, usize dst_stride) noexcept
{
    if (src == nullptr || dst == nullptr)
    {
        return false;
    }

    u64 src_row_bytes = 0u;
    u64 src_span = 0u;
    if (!ComputeSurfaceSpan(src_fmt, width, height, src_stride, &src_row_bytes, &src_span))
    {
        return false;
    }

    u64 dst_row_bytes = 0u;
    u64 dst_span = 0u;
    if (!ComputeSurfaceSpan(dst_fmt, width, height, dst_stride, &dst_row_bytes, &dst_span))
    {
        return false;
    }

    const uptr src_begin = reinterpret_cast<uptr>(src);
    const uptr dst_begin = reinterpret_cast<uptr>(dst);
    u64 src_end = 0u;
    u64 dst_end = 0u;
    if (!CheckedAddU64(static_cast<u64>(src_begin), src_span, &src_end) ||
        !CheckedAddU64(static_cast<u64>(dst_begin), dst_span, &dst_end))
    {
        return false;
    }

    const u32 src_bpp = BytesPerPixel(src_fmt);
    const u32 dst_bpp = BytesPerPixel(dst_fmt);

    if (src_begin == dst_begin)
    {
        if (src_bpp != dst_bpp || src_stride != dst_stride)
        {
            return false;
        }
        if (src_fmt == dst_fmt)
        {
            return true;
        }
    }
    else if (static_cast<u64>(src_begin) < dst_end && static_cast<u64>(dst_begin) < src_end)
    {
        // Reject partially overlapping buffers to prevent aliasing corruption.
        return false;
    }

    if (src_fmt == dst_fmt)
    {
        const usize row_copy = static_cast<usize>(src_row_bytes);
        for (u32 y = 0u; y < height; ++y)
        {
            const u8* srow = src + static_cast<usize>(y) * src_stride;
            u8* drow = dst + static_cast<usize>(y) * dst_stride;
            for (usize i = 0u; i < row_copy; ++i)
            {
                drow[i] = srow[i];
            }
        }
        return true;
    }

    for (u32 y = 0u; y < height; ++y)
    {
        const u8* srow = src + static_cast<usize>(y) * src_stride;
        u8* drow = dst + static_cast<usize>(y) * dst_stride;
        for (u32 x = 0u; x < width; ++x)
        {
            const u32 argb = UnpackPixelToArgb(src_fmt, srow + static_cast<usize>(x) * static_cast<usize>(src_bpp));
            PackArgbPixel(dst_fmt, argb, drow + static_cast<usize>(x) * static_cast<usize>(dst_bpp));
        }
    }
    return true;
}

bool ConvertImageSurfaceChecked(PixelFormat src_fmt, const u8* src, usize src_size, PixelFormat dst_fmt, u8* dst,
                                usize dst_size, u32 width, u32 height, usize src_stride, usize dst_stride) noexcept
{
    if (src == nullptr || dst == nullptr)
    {
        return false;
    }
    u64 src_row_bytes = 0u;
    u64 src_span = 0u;
    if (!ComputeSurfaceSpan(src_fmt, width, height, src_stride, &src_row_bytes, &src_span))
    {
        return false;
    }
    if (src_span > static_cast<u64>(src_size))
    {
        return false;
    }

    u64 dst_row_bytes = 0u;
    u64 dst_span = 0u;
    if (!ComputeSurfaceSpan(dst_fmt, width, height, dst_stride, &dst_row_bytes, &dst_span))
    {
        return false;
    }
    if (dst_span > static_cast<u64>(dst_size))
    {
        return false;
    }

    return ConvertImageSurface(src_fmt, src, dst_fmt, dst, width, height, src_stride, dst_stride);
}

} // namespace duetos::subsystems::graphics::vk_depth
