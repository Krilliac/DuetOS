// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding B58
// (kernel/diag/selfthink_persist.cpp): LoadPriorFromDisk copied the prior
// boot's KERNEL.THK entries verbatim. The file is untrusted input; a tag with
// no NUL in its 16 bytes made every reader (`selfthink prev causality`
// prints e.tag with ConsoleWrite) run past the tag into the next entry.
//
// LoadPriorFromDisk is compiled verbatim from the kernel source
// (host_kernel_function); the FAT32 volume is a fake that serves one
// in-memory KERNEL.THK image.

#include "host_test_helper.h"

#include "diag/selfthink_persist.h"
#include "util/types.h"

#include <cstring>

namespace
{
duetos::u8 g_file[4096];
duetos::u64 g_file_len = 0;
} // namespace

namespace duetos::fs::fat32
{
struct Volume
{
    int unused;
};
struct DirEntry
{
    u64 size_bytes;
};
Volume g_vol{};
bool Fat32LookupPath(const Volume*, const char*, DirEntry* out)
{
    out->size_bytes = g_file_len;
    return g_file_len != 0;
}
i64 Fat32ReadFile(const Volume*, const DirEntry*, void* out, u64 max)
{
    const u64 n = g_file_len < max ? g_file_len : max;
    std::memcpy(out, g_file, n);
    return static_cast<i64>(n);
}
} // namespace duetos::fs::fat32

namespace duetos::diag::selfthink::persist
{
namespace
{
struct DiskHeader
{
    u32 magic;
    u32 version;
    u32 entry_count;
    u32 reserved;
};
CausalEntry g_prior_ring[kCausalRingCap] = {};
u32 g_prior_count = 0;
bool g_prior_loaded = false;
constexpr u64 kScratchBytes = sizeof(DiskHeader) + kCausalRingCap * sizeof(CausalEntry);
u8 g_scratch[kScratchBytes] = {};

const ::duetos::fs::fat32::Volume* RootVolume()
{
    return &::duetos::fs::fat32::g_vol;
}

#include "w3eg3_selfthink_load_prior.inc"
} // namespace

void TestUnterminatedTagIsTerminated()
{
    DiskHeader hdr{kPersistMagic, kPersistVersion, 2, 0};
    CausalEntry entries[2] = {};
    entries[0].tick = 10;
    std::memset(entries[0].tag, 'A', sizeof(entries[0].tag)); // 16 bytes, no NUL
    entries[1].tick = 11;
    std::memcpy(entries[1].tag, "heal", 5);
    std::memcpy(g_file, &hdr, sizeof(hdr));
    std::memcpy(g_file + sizeof(hdr), entries, sizeof(entries));
    g_file_len = sizeof(hdr) + sizeof(entries);

    LoadPriorFromDisk();

    EXPECT_TRUE(g_prior_loaded);
    EXPECT_EQ(g_prior_count, 2u);
    // Every loaded tag is a C string within its own 16 bytes.
    EXPECT_TRUE(std::memchr(g_prior_ring[0].tag, '\0', sizeof(g_prior_ring[0].tag)) != nullptr);
    EXPECT_EQ(g_prior_ring[0].tag[0], 'A');
    // A valid tag is unchanged.
    EXPECT_EQ(std::strcmp(g_prior_ring[1].tag, "heal"), 0);
    EXPECT_EQ(g_prior_ring[1].tick, 11u);
}
} // namespace duetos::diag::selfthink::persist

int main()
{
    duetos::diag::selfthink::persist::TestUnterminatedTagIsTerminated();
    return duetos_host_test::finish_main("diag_selfthink_tag_load_g3");
}
