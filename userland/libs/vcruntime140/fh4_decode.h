#ifndef DUETOS_USERLAND_VCRUNTIME140_FH4_DECODE_H
#define DUETOS_USERLAND_VCRUNTIME140_FH4_DECODE_H

/*
 * userland/libs/vcruntime140/fh4_decode.h
 *
 * Freestanding, bounds-checked MSVC x64 FH4 (__CxxFrameHandler4)
 * compressed exception metadata decoder.
 *
 * Shared cleanly between userland/libs/vcruntime140/vcruntime140.c
 * (clang --target=x86_64-pc-windows-msvc -ffreestanding -nostdlib)
 * and tests/host/test_vcruntime_fh4.cpp (C++23 ASan + UBSan).
 *
 * Every read stays strictly inside caller-supplied byte spans via
 * forward byte loads - no unaligned pointer aliasing and no
 * negative-offset overreads.
 */

#ifdef __cplusplus
extern "C"
{
#endif

    typedef unsigned char fh4_u8;
    typedef unsigned int fh4_u32;
    typedef int fh4_i32;
    typedef unsigned long long fh4_u64;

/* FuncInfoHeader flags (1 byte). */
#define FH4_FUNC_IS_CATCH 0x01u
#define FH4_FUNC_IS_SEPARATED 0x02u
#define FH4_FUNC_BBT 0x04u
#define FH4_FUNC_UNWIND_MAP 0x08u
#define FH4_FUNC_TRY_BLOCK_MAP 0x10u
#define FH4_FUNC_EHS 0x20u
#define FH4_FUNC_NOEXCEPT 0x40u
#define FH4_FUNC_RESERVED 0x80u

/* UnwindMapEntry4 entry type (low 2 bits of packed header). */
#define FH4_UW_NO_UW 0u
#define FH4_UW_DTOR_WITH_OBJ 1u
#define FH4_UW_DTOR_WITH_PTR_TO_OBJ 2u
#define FH4_UW_RVA 3u

/* HandlerTypeHeader flags (1 byte). */
#define FH4_HT_ADJECTIVES 0x01u
#define FH4_HT_DISP_TYPE 0x02u
#define FH4_HT_DISP_CATCH_OBJ 0x04u
#define FH4_HT_CONT_IS_RVA 0x08u
#define FH4_HT_CONT_ADDR_SHIFT 4u
#define FH4_HT_CONT_ADDR_MASK 0x30u
#define FH4_HT_CONT_NONE 0u
#define FH4_HT_CONT_ONE 1u
#define FH4_HT_CONT_TWO 2u
#define FH4_HT_CONT_RESERVED 3u
#define FH4_HT_UNUSED_MASK 0xC0u

#define FH4_MAX_CONT_ADDRESSES 2u

    typedef struct Fh4Cursor
    {
        const fh4_u8* base;
        fh4_u32 size;
        fh4_u32 off;
    } Fh4Cursor;

    typedef struct Fh4FuncInfo
    {
        fh4_u8 header;
        fh4_u32 bbt_flags;
        fh4_i32 disp_unwind_map;
        fh4_i32 disp_try_block_map;
        fh4_i32 disp_ip_to_state_map;
        fh4_u32 disp_frame;
    } Fh4FuncInfo;

    typedef struct Fh4UnwindEntry
    {
        fh4_u32 next_offset;
        fh4_u32 type;
        fh4_i32 action;
        fh4_u32 object;
    } Fh4UnwindEntry;

    typedef struct Fh4TryBlockEntry
    {
        fh4_u32 try_low;
        fh4_u32 try_high;
        fh4_u32 catch_high;
        fh4_i32 disp_handler_array;
    } Fh4TryBlockEntry;

    typedef struct Fh4TryBlockCursor
    {
        Fh4Cursor cur;
        fh4_u32 count;
        fh4_u32 index;
    } Fh4TryBlockCursor;

    typedef struct Fh4HandlerType
    {
        fh4_u8 header;
        fh4_u32 adjectives;
        fh4_i32 disp_type;
        fh4_u32 disp_catch_obj;
        fh4_i32 disp_of_handler;
        fh4_u32 cont_count;
        fh4_u32 cont_rvas[FH4_MAX_CONT_ADDRESSES];
    } Fh4HandlerType;

    typedef struct Fh4HandlerCursor
    {
        Fh4Cursor cur;
        fh4_u32 func_start_rva;
        fh4_u32 count;
        fh4_u32 index;
    } Fh4HandlerCursor;

    static inline Fh4Cursor fh4_cursor_make(const fh4_u8* base, fh4_u32 size)
    {
        Fh4Cursor c;
        c.base = base;
        c.size = (base != (const fh4_u8*)0) ? size : 0u;
        c.off = 0u;
        return c;
    }

    static inline int fh4_read_u8(Fh4Cursor* c, fh4_u8* out)
    {
        if (c == (Fh4Cursor*)0 || c->base == (const fh4_u8*)0 || out == (fh4_u8*)0)
            return 0;
        if (c->off >= c->size)
            return 0;
        *out = c->base[c->off];
        c->off += 1u;
        return 1;
    }

    static inline int fh4_read_u32_le(Fh4Cursor* c, fh4_u32* out)
    {
        if (c == (Fh4Cursor*)0 || c->base == (const fh4_u8*)0 || out == (fh4_u32*)0)
            return 0;
        if (c->off > c->size || (c->size - c->off) < 4u)
            return 0;
        const fh4_u8* p = c->base + c->off;
        *out = (fh4_u32)p[0] | ((fh4_u32)p[1] << 8u) | ((fh4_u32)p[2] << 16u) | ((fh4_u32)p[3] << 24u);
        c->off += 4u;
        return 1;
    }

    static inline int fh4_read_i32(Fh4Cursor* c, fh4_i32* out)
    {
        fh4_u32 raw = 0u;
        if (!fh4_read_u32_le(c, &raw))
            return 0;
        *out = (fh4_i32)raw;
        return 1;
    }

    /* Decode MSVC FH4 variable-length unsigned integer (1..5 bytes):
 *   xxx0 -> 1 byte  (value >> 1)
 *   xx01 -> 2 bytes (value >> 2)
 *   x011 -> 3 bytes (value >> 3)
 *   0111 -> 4 bytes (value >> 4)
 *   1111 -> 5 bytes (raw 32-bit LE in bytes [1..4]) */
    static inline int fh4_read_compressed(Fh4Cursor* c, fh4_u32* out)
    {
        if (c == (Fh4Cursor*)0 || c->base == (const fh4_u8*)0 || out == (fh4_u32*)0)
            return 0;
        if (c->off >= c->size)
            return 0;
        const fh4_u8 b0 = c->base[c->off];
        const fh4_u32 avail = c->size - c->off;
        const fh4_u8* p = c->base + c->off;

        if ((b0 & 0x01u) == 0u)
        {
            *out = (fh4_u32)(b0 >> 1u);
            c->off += 1u;
            return 1;
        }
        if ((b0 & 0x03u) == 0x01u)
        {
            if (avail < 2u)
                return 0;
            const fh4_u32 v = (fh4_u32)p[0] | ((fh4_u32)p[1] << 8u);
            *out = v >> 2u;
            c->off += 2u;
            return 1;
        }
        if ((b0 & 0x07u) == 0x03u)
        {
            if (avail < 3u)
                return 0;
            const fh4_u32 v = (fh4_u32)p[0] | ((fh4_u32)p[1] << 8u) | ((fh4_u32)p[2] << 16u);
            *out = v >> 3u;
            c->off += 3u;
            return 1;
        }
        if ((b0 & 0x0Fu) == 0x07u)
        {
            if (avail < 4u)
                return 0;
            const fh4_u32 v = (fh4_u32)p[0] | ((fh4_u32)p[1] << 8u) | ((fh4_u32)p[2] << 16u) | ((fh4_u32)p[3] << 24u);
            *out = v >> 4u;
            c->off += 4u;
            return 1;
        }
        if (avail < 5u)
            return 0;
        *out = (fh4_u32)p[1] | ((fh4_u32)p[2] << 8u) | ((fh4_u32)p[3] << 16u) | ((fh4_u32)p[4] << 24u);
        c->off += 5u;
        return 1;
    }

    static inline int fh4_parse_func_info(const fh4_u8* buf, fh4_u32 max_len, Fh4FuncInfo* out, fh4_u32* out_consumed)
    {
        if (out == (Fh4FuncInfo*)0)
            return 0;
        out->header = 0u;
        out->bbt_flags = 0u;
        out->disp_unwind_map = 0;
        out->disp_try_block_map = 0;
        out->disp_ip_to_state_map = 0;
        out->disp_frame = 0u;

        Fh4Cursor c = fh4_cursor_make(buf, max_len);
        if (!fh4_read_u8(&c, &out->header))
            return 0;
        if ((out->header & FH4_FUNC_RESERVED) != 0u)
            return 0;
        if ((out->header & FH4_FUNC_BBT) != 0u && !fh4_read_compressed(&c, &out->bbt_flags))
            return 0;
        if ((out->header & FH4_FUNC_UNWIND_MAP) != 0u && !fh4_read_i32(&c, &out->disp_unwind_map))
            return 0;
        if ((out->header & FH4_FUNC_TRY_BLOCK_MAP) != 0u && !fh4_read_i32(&c, &out->disp_try_block_map))
            return 0;
        if (!fh4_read_i32(&c, &out->disp_ip_to_state_map))
            return 0;
        if ((out->header & FH4_FUNC_IS_CATCH) != 0u && !fh4_read_compressed(&c, &out->disp_frame))
            return 0;
        if (out_consumed != (fh4_u32*)0)
            *out_consumed = c.off;
        return 1;
    }

    /* Resolve the IPtoStateMap RVA for either unified or separated code segments.
 * When `isSeparated == 0`, `sep_buf`/`sep_len` are unused and
 * `fi->disp_ip_to_state_map` is returned directly. */
    static inline int fh4_resolve_ip2state_rva(const Fh4FuncInfo* fi, const fh4_u8* sep_buf, fh4_u32 sep_len,
                                               fh4_i32 func_start_rva, fh4_i32* out_ip2state_rva)
    {
        if (fi == (const Fh4FuncInfo*)0 || out_ip2state_rva == (fh4_i32*)0)
            return 0;
        if ((fi->header & FH4_FUNC_IS_SEPARATED) == 0u)
        {
            *out_ip2state_rva = fi->disp_ip_to_state_map;
            return 1;
        }
        *out_ip2state_rva = 0;
        if (fi->disp_ip_to_state_map == 0)
            return 0;

        Fh4Cursor c = fh4_cursor_make(sep_buf, sep_len);
        fh4_u32 num_entries = 0u;
        if (!fh4_read_compressed(&c, &num_entries))
            return 0;
        if (num_entries > (c.size - c.off) / 8u)
            return 0;
        for (fh4_u32 i = 0u; i < num_entries; ++i)
        {
            fh4_i32 seg_rva = 0;
            fh4_i32 disp_map = 0;
            if (!fh4_read_i32(&c, &seg_rva) || !fh4_read_i32(&c, &disp_map))
                return 0;
            if (seg_rva == func_start_rva)
            {
                *out_ip2state_rva = disp_map;
                return 1;
            }
        }
        return 1;
    }

    /* Map `control_pc_rva` within function starting at `func_start_rva` to an EH
 * state using delta-encoded IPs and `+1`-shifted states (`0 -> -1`). */
    static inline int fh4_state_from_ip(const fh4_u8* ipmap_buf, fh4_u32 ipmap_len, fh4_u32 func_start_rva,
                                        fh4_u32 control_pc_rva, fh4_i32* out_state)
    {
        if (out_state == (fh4_i32*)0)
            return 0;
        *out_state = -1;
        if (ipmap_buf == (const fh4_u8*)0 || ipmap_len == 0u)
            return 1;
        if (control_pc_rva < func_start_rva)
            return 1;

        Fh4Cursor c = fh4_cursor_make(ipmap_buf, ipmap_len);
        fh4_u32 num_entries = 0u;
        if (!fh4_read_compressed(&c, &num_entries))
            return 0;
        /* Each entry requires at least 2 bytes (1-byte delta_ip + 1-byte state). */
        if (num_entries > (c.size - c.off) / 2u)
            return 0;

        const fh4_u32 rel_pc = control_pc_rva - func_start_rva;
        fh4_u32 prev_ip = 0u;
        fh4_i32 matched_state = -1;
        for (fh4_u32 i = 0u; i < num_entries; ++i)
        {
            fh4_u32 delta_ip = 0u;
            fh4_u32 raw_state = 0u;
            if (!fh4_read_compressed(&c, &delta_ip) || !fh4_read_compressed(&c, &raw_state))
                return 0;
            if (delta_ip > 0xFFFFFFFFu - prev_ip)
                return 0;
            if (raw_state > 0x7FFFFFFFu)
                return 0;
            prev_ip += delta_ip;
            const fh4_i32 state = (fh4_i32)raw_state - 1;
            if (prev_ip <= rel_pc)
                matched_state = state;
            else
                break;
        }
        *out_state = matched_state;
        return 1;
    }

    static inline int fh4_read_unwind_entry(Fh4Cursor* c, Fh4UnwindEntry* out)
    {
        if (c == (Fh4Cursor*)0 || out == (Fh4UnwindEntry*)0)
            return 0;
        fh4_u32 packed = 0u;
        if (!fh4_read_compressed(c, &packed))
            return 0;
        out->type = packed & 0x03u;
        out->next_offset = packed >> 2u;
        out->action = 0;
        out->object = 0u;

        if (out->type == FH4_UW_DTOR_WITH_OBJ || out->type == FH4_UW_DTOR_WITH_PTR_TO_OBJ)
        {
            if (!fh4_read_i32(c, &out->action) || !fh4_read_compressed(c, &out->object))
                return 0;
        }
        else if (out->type == FH4_UW_RVA)
        {
            if (!fh4_read_i32(c, &out->action))
                return 0;
        }
        return 1;
    }

    /* Parse UWMap4 header and resolve the byte offsets of `cur_state` and
 * `target_state` inside the entry table `[entries_start, size)`.
 * Sets `*out_found_cur` = 1 iff `0 <= cur_state < num_entries` and
 * sets `*out_target_off` to `-1` (when `target_state < 0`) or the byte
 * offset of `target_state`. Fails closed (returns 0) on truncation. */
    static inline int fh4_unwind_locate_bounds(const fh4_u8* uw_buf, fh4_u32 uw_len, fh4_i32 cur_state,
                                               fh4_i32 target_state, Fh4Cursor* out_entries, fh4_u32* out_num_entries,
                                               fh4_i32* out_cur_off, fh4_i32* out_target_off, int* out_found_cur)
    {
        if (out_entries == (Fh4Cursor*)0 || out_num_entries == (fh4_u32*)0 || out_cur_off == (fh4_i32*)0 ||
            out_target_off == (fh4_i32*)0 || out_found_cur == (int*)0)
            return 0;

        *out_num_entries = 0u;
        *out_cur_off = -1;
        *out_target_off = -1;
        *out_found_cur = 0;

        if (uw_buf == (const fh4_u8*)0 || uw_len == 0u || cur_state < 0 || cur_state <= target_state)
            return 1;

        Fh4Cursor hdr = fh4_cursor_make(uw_buf, uw_len);
        fh4_u32 num_entries = 0u;
        if (!fh4_read_compressed(&hdr, &num_entries))
            return 0;
        /* Each UWMap entry needs at least 1 byte. */
        if (num_entries > (hdr.size - hdr.off))
            return 0;
        if ((fh4_u32)cur_state >= num_entries)
            return 1;

        *out_entries = fh4_cursor_make(hdr.base + hdr.off, hdr.size - hdr.off);
        *out_num_entries = num_entries;

        Fh4Cursor walk = *out_entries;
        for (fh4_u32 i = 0u; i <= (fh4_u32)cur_state; ++i)
        {
            const fh4_u32 entry_off = walk.off;
            if (entry_off > 0x7FFFFFFFu)
                return 0;
            if (target_state >= 0 && i == (fh4_u32)target_state)
                *out_target_off = (fh4_i32)entry_off;
            if (i == (fh4_u32)cur_state)
            {
                *out_cur_off = (fh4_i32)entry_off;
                *out_found_cur = 1;
                break;
            }
            Fh4UnwindEntry entry;
            if (!fh4_read_unwind_entry(&walk, &entry))
                return 0;
        }
        return 1;
    }

    static inline int fh4_try_block_init(Fh4TryBlockCursor* cur, const fh4_u8* buf, fh4_u32 len, fh4_u32* out_count)
    {
        if (cur == (Fh4TryBlockCursor*)0 || out_count == (fh4_u32*)0)
            return 0;
        *out_count = 0u;
        cur->cur = fh4_cursor_make(buf, len);
        cur->count = 0u;
        cur->index = 0u;
        if (buf == (const fh4_u8*)0 || len == 0u)
            return 1;
        if (!fh4_read_compressed(&cur->cur, &cur->count))
            return 0;
        /* Each TryBlockMapEntry4 consumes at least 3 compressed ints + 4-byte RVA = 7 bytes. */
        if (cur->count > (cur->cur.size - cur->cur.off) / 7u)
            return 0;
        *out_count = cur->count;
        return 1;
    }

    static inline int fh4_try_block_next(Fh4TryBlockCursor* cur, Fh4TryBlockEntry* out)
    {
        if (cur == (Fh4TryBlockCursor*)0 || out == (Fh4TryBlockEntry*)0)
            return 0;
        if (cur->index >= cur->count)
            return 0;
        if (!fh4_read_compressed(&cur->cur, &out->try_low) || !fh4_read_compressed(&cur->cur, &out->try_high) ||
            !fh4_read_compressed(&cur->cur, &out->catch_high) || !fh4_read_i32(&cur->cur, &out->disp_handler_array))
            return 0;
        if (out->try_low > 0x7FFFFFFFu || out->try_high > 0x7FFFFFFFu || out->catch_high > 0x7FFFFFFFu)
            return 0;
        if (out->try_low > out->try_high || out->try_high > out->catch_high)
            return 0;
        cur->index += 1u;
        return 1;
    }

    static inline int fh4_handler_init(Fh4HandlerCursor* cur, const fh4_u8* buf, fh4_u32 len, fh4_u32 func_start_rva,
                                       fh4_u32* out_count)
    {
        if (cur == (Fh4HandlerCursor*)0 || out_count == (fh4_u32*)0)
            return 0;
        *out_count = 0u;
        cur->cur = fh4_cursor_make(buf, len);
        cur->func_start_rva = func_start_rva;
        cur->count = 0u;
        cur->index = 0u;
        if (buf == (const fh4_u8*)0 || len == 0u)
            return 1;
        if (!fh4_read_compressed(&cur->cur, &cur->count))
            return 0;
        /* Minimum HandlerType4 encoding is 1-byte header + 4-byte dispOfHandler = 5 bytes. */
        if (cur->count > (cur->cur.size - cur->cur.off) / 5u)
            return 0;
        *out_count = cur->count;
        return 1;
    }

    static inline int fh4_handler_next(Fh4HandlerCursor* cur, Fh4HandlerType* out)
    {
        if (cur == (Fh4HandlerCursor*)0 || out == (Fh4HandlerType*)0)
            return 0;
        if (cur->index >= cur->count)
            return 0;

        out->header = 0u;
        out->adjectives = 0u;
        out->disp_type = 0;
        out->disp_catch_obj = 0u;
        out->disp_of_handler = 0;
        out->cont_count = 0u;
        out->cont_rvas[0] = 0u;
        out->cont_rvas[1] = 0u;

        if (!fh4_read_u8(&cur->cur, &out->header))
            return 0;
        if ((out->header & FH4_HT_UNUSED_MASK) != 0u)
            return 0;

        const fh4_u32 cont_kind = (fh4_u32)((out->header & FH4_HT_CONT_ADDR_MASK) >> FH4_HT_CONT_ADDR_SHIFT);
        if (cont_kind == FH4_HT_CONT_RESERVED)
            return 0;

        if ((out->header & FH4_HT_ADJECTIVES) != 0u && !fh4_read_compressed(&cur->cur, &out->adjectives))
            return 0;
        if ((out->header & FH4_HT_DISP_TYPE) != 0u && !fh4_read_i32(&cur->cur, &out->disp_type))
            return 0;
        if ((out->header & FH4_HT_DISP_CATCH_OBJ) != 0u && !fh4_read_compressed(&cur->cur, &out->disp_catch_obj))
            return 0;
        if (!fh4_read_i32(&cur->cur, &out->disp_of_handler))
            return 0;

        out->cont_count = cont_kind;
        for (fh4_u32 k = 0u; k < cont_kind; ++k)
        {
            if ((out->header & FH4_HT_CONT_IS_RVA) != 0u)
            {
                fh4_i32 rva = 0;
                if (!fh4_read_i32(&cur->cur, &rva) || rva < 0)
                    return 0;
                out->cont_rvas[k] = (fh4_u32)rva;
            }
            else
            {
                fh4_u32 func_rel = 0u;
                if (!fh4_read_compressed(&cur->cur, &func_rel))
                    return 0;
                if (func_rel > 0xFFFFFFFFu - cur->func_start_rva)
                    return 0;
                out->cont_rvas[k] = cur->func_start_rva + func_rel;
            }
        }

        cur->index += 1u;
        return 1;
    }

#ifdef __cplusplus
}
#endif

#endif /* DUETOS_USERLAND_VCRUNTIME140_FH4_DECODE_H */
