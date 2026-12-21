// Hosted test for kernel/loader/pe_reloc_block.h — the shared PE
// base-relocation walker used by the pe_loader/dll_loader file-bytes paths
// (and the classifier used by ApplyRelocationsFromMappedAs / ReportRelocs).

#include "host_test_helper.h"
#include "loader/pe_reloc_block.h"

#include <cstddef>
#include <cstdint>
#include <random>
#include <vector>

using duetos::core::ClassifyPeRelocBlock;
using duetos::core::PeRelocBlockKind;
using duetos::core::PeRelocWalkResult;
using duetos::core::PeRelocWalkStatus;
using duetos::core::PeWalkRelocBlocks;

namespace
{

void put32(std::vector<uint8_t>& b, size_t off, uint32_t v)
{
    for (size_t i = 0; i < 4; ++i)
        b[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
}

uint32_t get32(const std::vector<uint8_t>& d, uint64_t off)
{
    return static_cast<uint32_t>(d[off]) | (static_cast<uint32_t>(d[off + 1]) << 8) |
           (static_cast<uint32_t>(d[off + 2]) << 16) | (static_cast<uint32_t>(d[off + 3]) << 24);
}

// The pre-fix ordering of pe_loader ApplyRelocations / dll_loader
// ApplyRelocations, transliterated: the size test ran before the all-zero
// terminator test, so the terminator was unreachable. Documents that the
// padded directory was rejected before the fix.
bool legacy_walk(const std::vector<uint8_t>& d)
{
    uint64_t cursor = 0;
    while (cursor + 8 <= d.size())
    {
        const uint32_t rva = get32(d, cursor);
        const uint32_t sz = get32(d, cursor + 4);
        if (sz < 8 || cursor + sz > d.size())
            return false;
        if (rva == 0 && sz == 0)
            break;
        cursor += sz;
    }
    return true;
}

bool accept_all(uint32_t, uint16_t)
{
    return true;
}

void padded_dir()
{
    // One 12-byte block (2 entries) followed by 8 bytes of zero padding that
    // DataDirectory[5].Size still covers.
    std::vector<uint8_t> dir(12 + 8, 0);
    put32(dir, 0, 0x2000);
    put32(dir, 4, 12);
    dir[8] = 0x10;
    dir[9] = 0xA0; // DIR64 @ +0x010
    unsigned entries = 0;
    const PeRelocWalkResult r = PeWalkRelocBlocks(dir.data(), dir.size(),
                                                  [&](uint32_t rva, uint16_t e)
                                                  {
                                                      EXPECT_EQ(rva, 0x2000u);
                                                      if (entries == 0)
                                                          EXPECT_EQ(e, 0xA010u);
                                                      ++entries;
                                                      return true;
                                                  });
    EXPECT_TRUE(r.status == PeRelocWalkStatus::Ok);
    EXPECT_EQ(r.blocks, 1u);
    EXPECT_EQ(entries, 2u);
    EXPECT_FALSE(legacy_walk(dir)); // the bug before the fix
}

void header_only_block_then_padding()
{
    std::vector<uint8_t> dir(16, 0);
    put32(dir, 0, 0x1000);
    put32(dir, 4, 8);
    unsigned entries = 0;
    const PeRelocWalkResult r = PeWalkRelocBlocks(dir.data(), dir.size(),
                                                  [&](uint32_t, uint16_t)
                                                  {
                                                      ++entries;
                                                      return true;
                                                  });
    EXPECT_TRUE(r.status == PeRelocWalkStatus::Ok);
    EXPECT_EQ(r.blocks, 1u);
    EXPECT_EQ(entries, 0u);
}

void two_blocks_counted()
{
    std::vector<uint8_t> dir(12 + 16, 0);
    put32(dir, 0, 0x1000);
    put32(dir, 4, 12);
    put32(dir, 12, 0x3000);
    put32(dir, 16, 16);
    unsigned entries = 0;
    const PeRelocWalkResult r = PeWalkRelocBlocks(dir.data(), dir.size(),
                                                  [&](uint32_t, uint16_t)
                                                  {
                                                      ++entries;
                                                      return true;
                                                  });
    EXPECT_TRUE(r.status == PeRelocWalkStatus::Ok);
    EXPECT_EQ(r.blocks, 2u);
    EXPECT_EQ(entries, 2u + 4u);
}

void malformed_cases()
{
    auto rejects = [](uint32_t rva, uint32_t sz, size_t len)
    {
        std::vector<uint8_t> d(len, 0);
        put32(d, 0, rva);
        put32(d, 4, sz);
        const PeRelocWalkResult r = PeWalkRelocBlocks(d.data(), d.size(), accept_all);
        return r.status == PeRelocWalkStatus::MalformedBlock && r.bad_page_rva == rva && r.bad_block_sz == sz;
    };
    EXPECT_TRUE(rejects(0x1000, 0, 16));  // zero size, nonzero rva
    EXPECT_TRUE(rejects(0x1000, 4, 16));  // < header
    EXPECT_TRUE(rejects(0x1000, 9, 16));  // odd
    EXPECT_TRUE(rejects(0x1000, 24, 16)); // overrun
    EXPECT_TRUE(rejects(0x1000, 0xFFFFFFF0u, 16));
    EXPECT_TRUE(rejects(0x1000, 0xFFFFFFF8u, 16));                             // would wrap a 32-bit cursor + size
    EXPECT_TRUE(ClassifyPeRelocBlock(0, 8, 0, 16) == PeRelocBlockKind::Block); // header-page relocs legal
    EXPECT_TRUE(ClassifyPeRelocBlock(0x1000, 12, 0, 16) == PeRelocBlockKind::Block);
    EXPECT_TRUE(ClassifyPeRelocBlock(0x1000, 8, 17, 16) == PeRelocBlockKind::Malformed);
    EXPECT_TRUE(ClassifyPeRelocBlock(0x1000, 0xFFFFFFF8u, 8, 16) == PeRelocBlockKind::Malformed);
    EXPECT_TRUE(ClassifyPeRelocBlock(0, 0, 8, 16) == PeRelocBlockKind::Terminator);
    // The classifier is constexpr (usable in kernel static_asserts).
    static_assert(ClassifyPeRelocBlock(0x1000, 9, 0, 16) == PeRelocBlockKind::Malformed);
}

void null_and_short_dirs()
{
    EXPECT_TRUE(PeWalkRelocBlocks(nullptr, 0, accept_all).status == PeRelocWalkStatus::Ok);
    EXPECT_TRUE(PeWalkRelocBlocks(nullptr, 8, accept_all).status == PeRelocWalkStatus::MalformedBlock);
    std::vector<uint8_t> tail(7, 0xFF); // fewer than 8 bytes: nothing to walk
    const PeRelocWalkResult r = PeWalkRelocBlocks(tail.data(), tail.size(), accept_all);
    EXPECT_TRUE(r.status == PeRelocWalkStatus::Ok);
    EXPECT_EQ(r.blocks, 0u);
}

void callback_abort_propagates()
{
    std::vector<uint8_t> dir(12, 0);
    put32(dir, 0, 0x1000);
    put32(dir, 4, 12);
    const PeRelocWalkResult r = PeWalkRelocBlocks(dir.data(), dir.size(), [](uint32_t, uint16_t) { return false; });
    EXPECT_TRUE(r.status == PeRelocWalkStatus::EntryRejected);
}

// Property pass: random directories must never read out of bounds. The
// vector is exactly sized, so ASan (host preset) flags any overread.
void random_dirs_never_overread()
{
    std::mt19937 rng(0xD0E7u);
    for (int iter = 0; iter < 20000; ++iter)
    {
        std::vector<uint8_t> dir(rng() % 64);
        for (auto& b : dir)
            b = static_cast<uint8_t>(rng());
        if (dir.size() >= 8 && (iter & 1) == 0)
            put32(dir, 4, static_cast<uint32_t>(8 + 2 * (rng() % 28)));
        uint64_t seen = 0;
        const PeRelocWalkResult r = PeWalkRelocBlocks(dir.data(), dir.size(),
                                                      [&](uint32_t, uint16_t)
                                                      {
                                                          ++seen;
                                                          return true;
                                                      });
        // Every entry read lies inside the directory.
        EXPECT_TRUE(seen * 2 <= dir.size());
        (void)r;
    }
}

} // namespace

int main()
{
    padded_dir();
    header_only_block_then_padding();
    two_blocks_counted();
    malformed_cases();
    null_and_short_dirs();
    callback_abort_propagates();
    random_dirs_never_overread();
    return duetos_host_test::finish_main("pe_reloc_block");
}
