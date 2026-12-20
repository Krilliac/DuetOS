#pragma once

#include "util/types.h"

/*
 * DuetOS — PE base-relocation block walker.
 *
 * One source of truth for IMAGE_BASE_RELOCATION header validation, shared by
 * pe_loader.cpp (ApplyRelocations, ApplyRelocationsFromMappedAs,
 * ReportRelocs) and dll_loader.cpp (ApplyRelocations).
 *
 * The all-zero header is tested FIRST: DataDirectory[5].Size may cover
 * linker/packer zero padding after the last block, and that must terminate
 * the walk, not fail the SizeOfBlock < 8 test. A block is malformed when
 * SizeOfBlock < 8, odd (entries are u16; Windows truncates, we reject — see
 * Design-Decisions), or overruns the directory. The overrun test is written
 * as `block_sz > end - cursor` so it cannot overflow.
 *
 * Context: pure, freestanding, any context, no allocation. Also compiled by
 * hosted tests (tests/host/test_pe_reloc_block.cpp).
 */

namespace duetos::core
{

enum class PeRelocBlockKind : u8
{
    Block,
    Terminator,
    Malformed,
};

constexpr PeRelocBlockKind ClassifyPeRelocBlock(u32 page_rva, u32 block_sz, u64 cursor, u64 end)
{
    if (page_rva == 0 && block_sz == 0)
        return PeRelocBlockKind::Terminator;
    if (block_sz < 8 || (block_sz & 1u) != 0 || cursor > end || static_cast<u64>(block_sz) > end - cursor)
        return PeRelocBlockKind::Malformed;
    return PeRelocBlockKind::Block;
}

namespace pe_reloc_detail
{
// Distinct names: pe_loader.cpp and dll_loader.cpp define LeU16/LeU32 in an
// anonymous namespace inside duetos::core.
constexpr u16 RdU16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | static_cast<u16>(static_cast<u16>(p[1]) << 8));
}
constexpr u32 RdU32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}
} // namespace pe_reloc_detail

enum class PeRelocWalkStatus : u8
{
    Ok,             // clean end: terminator, or fewer than 8 bytes left
    MalformedBlock, // a block header failed ClassifyPeRelocBlock
    EntryRejected,  // the per-entry callback returned false
};

struct PeRelocWalkResult
{
    PeRelocWalkStatus status;
    u32 blocks;       // complete blocks walked (terminator not counted)
    u32 bad_page_rva; // header fields of the malformed block, else 0
    u32 bad_block_sz;
};

// Walk a .reloc directory held in kernel memory (`dir`, `dir_len` bytes).
// Calls on_entry(page_rva, entry_u16) for every entry, ABSOLUTE padding
// included; on_entry returns false to abort (e.g. target outside the image).
template <typename EntryFn>
constexpr PeRelocWalkResult PeWalkRelocBlocks(const u8* dir, u64 dir_len, EntryFn&& on_entry)
{
    PeRelocWalkResult r{PeRelocWalkStatus::Ok, 0, 0, 0};
    if (dir == nullptr)
    {
        if (dir_len != 0)
            r.status = PeRelocWalkStatus::MalformedBlock;
        return r;
    }
    u64 cursor = 0;
    while (dir_len >= 8 && cursor <= dir_len - 8)
    {
        const u32 page_rva = pe_reloc_detail::RdU32(dir + cursor);
        const u32 block_sz = pe_reloc_detail::RdU32(dir + cursor + 4);
        const PeRelocBlockKind kind = ClassifyPeRelocBlock(page_rva, block_sz, cursor, dir_len);
        if (kind == PeRelocBlockKind::Terminator)
            break;
        if (kind == PeRelocBlockKind::Malformed)
        {
            r.status = PeRelocWalkStatus::MalformedBlock;
            r.bad_page_rva = page_rva;
            r.bad_block_sz = block_sz;
            return r;
        }
        const u64 entries = (static_cast<u64>(block_sz) - 8) / 2;
        for (u64 i = 0; i < entries; ++i)
        {
            if (!on_entry(page_rva, pe_reloc_detail::RdU16(dir + cursor + 8 + i * 2)))
            {
                r.status = PeRelocWalkStatus::EntryRejected;
                return r;
            }
        }
        ++r.blocks;
        cursor += block_sz;
    }
    return r;
}

} // namespace duetos::core
