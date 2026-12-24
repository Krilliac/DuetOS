/*
 * Hosted unit + integration tests for DuetOS ext4 HTree (`DX_ROOT`/`dx_node`)
 * completion and ownership-gated scoped ext4 write engine
 * (`kernel/fs/ext4.{h,cpp}`, `kernel/fs/ext4_bounds.h`, `kernel/fs/ext4_rust`).
 *
 * Designed to compile cleanly under BOTH:
 *   - Linux Clang/GCC: -Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion
 *                      -Wsign-conversion -fsanitize=address,undefined
 *   - Windows MSVC:    /std:c++latest /W4 /WX /wd4127
 */

#include "arch/x86_64/serial.h"
#include "diag/log_names.h"
#include "drivers/storage/block.h"
#include "fs/ext4.h"
#include "fs/ext4_bounds.h"
#include "fs/ext4_rust/include/ext4_rust.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "page_cache_identity_probe.h"
#include "sched/sched.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

extern "C" void rust_eh_personality() {}

namespace
{

using namespace duetos;
using namespace duetos::fs::ext4;

struct HostDisk
{
    std::vector<u8> bytes;
    u32 sector_size = 512u;
    u64 sector_count = 0u;
    bool writable = true;
    bool active = false;
    u32 flush_count = 0u;
    u32 write_calls = 0u;
    u32 fail_write_at_call = 0xFFFFFFFFu;
    u32 fail_write_at_call_2 = 0xFFFFFFFFu;
    u32 generation = 1u;         // goes up when the disk is replaced
    u64 fail_read_lba = ~u64{0}; // a read covering this sector fails (device error)
    const char* name = "ram0";
};

struct OwnedRegionRecord
{
    u32 handle;
    u64 first_lba;
    u64 count;
    const char* tag;
};

constexpr u32 kMaxHostDisks = 16u;
HostDisk g_disks[kMaxHostDisks];
u32 g_disk_count = 0u;
std::vector<OwnedRegionRecord> g_owned_regions;
std::uintptr_t g_main_stack_top = 0u;
bool g_dma_on_stack_detected = false;
bool g_collect_serial = false;
std::string g_serial_log;

void ResetHostEnv()
{
    Ext4ResetRegistry();
    for (u32 i = 0u; i < kMaxHostDisks; ++i)
        g_disks[i] = HostDisk{};
    g_disk_count = 0u;
    g_owned_regions.clear();
    g_dma_on_stack_detected = false;
}

bool HasOwnedRegionFor(u32 handle)
{
    for (const auto& rec : g_owned_regions)
    {
        if (rec.handle == handle)
            return true;
    }
    return false;
}

void CheckDmaBufferNotOnStack(const void* buf)
{
    const u8 local_probe = 0u;
    const auto p = reinterpret_cast<std::uintptr_t>(buf);
    const auto local_addr = reinterpret_cast<std::uintptr_t>(&local_probe);
    if (g_main_stack_top != 0u)
    {
        const std::uintptr_t lo = (local_addr < g_main_stack_top) ? local_addr : g_main_stack_top;
        const std::uintptr_t hi = (local_addr > g_main_stack_top) ? local_addr : g_main_stack_top;
        if (p >= lo && p <= hi)
            g_dma_on_stack_detected = true;
    }
    const std::uintptr_t dist = (p > local_addr) ? (p - local_addr) : (local_addr - p);
    if (dist < 4096u)
        g_dma_on_stack_detected = true;
}

void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

u16 LoadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | static_cast<u16>(static_cast<u16>(p[1]) << 8u));
}

u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

// Reference ext4 HTree hash functions for synthetic image construction.
u32 RefRotl32(u32 x, u32 n)
{
    return (x << n) | (x >> (32u - n));
}

void RefStrToHashBuf(const char* name, u32 len, u32* buf, u32 num, bool signed_chars)
{
    const u32 pad = len | (len << 8u) | (len << 16u) | (len << 24u);
    u32 val = pad;
    const u32 max_bytes = num * 4u;
    if (len > max_bytes)
        len = max_bytes;
    u32 out_i = 0u;
    for (u32 i = 0u; i < len; ++i)
    {
        const u32 c = signed_chars ? static_cast<u32>(static_cast<i32>(static_cast<i8>(name[i])))
                                   : static_cast<u32>(static_cast<u8>(name[i]));
        val = c + (val << 8u);
        if ((i % 4u) == 3u)
        {
            buf[out_i++] = val;
            val = pad;
        }
    }
    if (out_i < num)
        buf[out_i++] = val;
    while (out_i < num)
        buf[out_i++] = pad;
}

u32 RefDxHash(u8 version, const u32 seed[4], const char* name)
{
    const u32 len = static_cast<u32>(std::strlen(name));
    const bool signed_chars = (version < 3u);
    const u8 alg = (version >= 3u) ? static_cast<u8>(version - 3u) : version;
    if (alg == 0u)
    {
        u32 h0 = 0x12A3FE2Du;
        u32 h1 = 0x37ABE8F9u;
        for (u32 i = 0u; i < len; ++i)
        {
            const u32 c = signed_chars ? static_cast<u32>(static_cast<i32>(static_cast<i8>(name[i])))
                                       : static_cast<u32>(static_cast<u8>(name[i]));
            u32 h = h1 + (h0 ^ (c * 7152373u));
            if ((h & 0x80000000u) != 0u)
                h -= 0x7FFFFFFFu;
            h1 = h0;
            h0 = h;
        }
        return (h0 << 1u) & ~1u;
    }
    u32 buf[4] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u};
    if (seed[0] != 0u || seed[1] != 0u || seed[2] != 0u || seed[3] != 0u)
    {
        for (u32 i = 0u; i < 4u; ++i)
            buf[i] = seed[i];
    }
    if (alg == 1u)
    {
        const char* p = name;
        u32 rem = len;
        while (rem > 0u)
        {
            u32 in[8] = {};
            RefStrToHashBuf(p, rem, in, 8u, signed_chars);
            u32 a = buf[0], b = buf[1], c = buf[2], d = buf[3];
            auto f = [](u32 x, u32 y, u32 z) -> u32 { return z ^ (x & (y ^ z)); };
            auto g = [](u32 x, u32 y, u32 z) -> u32 { return (x & y) + ((x ^ y) & z); };
            auto h = [](u32 x, u32 y, u32 z) -> u32 { return x ^ y ^ z; };
            auto r1 = [&](u32& w, u32 x, u32 y, u32 z, u32 k, u32 s) { w = RefRotl32(w + f(x, y, z) + k, s); };
            auto r2 = [&](u32& w, u32 x, u32 y, u32 z, u32 k, u32 s)
            { w = RefRotl32(w + g(x, y, z) + k + 0x5A827999u, s); };
            auto r3 = [&](u32& w, u32 x, u32 y, u32 z, u32 k, u32 s)
            { w = RefRotl32(w + h(x, y, z) + k + 0x6ED9EBA1u, s); };
            r1(a, b, c, d, in[0], 3);
            r1(d, a, b, c, in[1], 7);
            r1(c, d, a, b, in[2], 11);
            r1(b, c, d, a, in[3], 19);
            r1(a, b, c, d, in[4], 3);
            r1(d, a, b, c, in[5], 7);
            r1(c, d, a, b, in[6], 11);
            r1(b, c, d, a, in[7], 19);
            r2(a, b, c, d, in[1], 3);
            r2(d, a, b, c, in[3], 5);
            r2(c, d, a, b, in[5], 9);
            r2(b, c, d, a, in[7], 13);
            r2(a, b, c, d, in[0], 3);
            r2(d, a, b, c, in[2], 5);
            r2(c, d, a, b, in[4], 9);
            r2(b, c, d, a, in[6], 13);
            r3(a, b, c, d, in[3], 3);
            r3(d, a, b, c, in[7], 9);
            r3(c, d, a, b, in[2], 11);
            r3(b, c, d, a, in[6], 15);
            r3(a, b, c, d, in[1], 3);
            r3(d, a, b, c, in[5], 9);
            r3(c, d, a, b, in[0], 11);
            r3(b, c, d, a, in[4], 15);
            buf[0] += a;
            buf[1] += b;
            buf[2] += c;
            buf[3] += d;
            if (rem <= 32u)
                break;
            p += 32u;
            rem -= 32u;
        }
        return buf[1] & ~1u;
    }
    const char* p = name;
    u32 rem = len;
    while (rem > 0u)
    {
        u32 in[4] = {};
        RefStrToHashBuf(p, rem, in, 4u, signed_chars);
        u32 b0 = buf[0], b1 = buf[1];
        u32 sum = 0u;
        for (u32 i = 0u; i < 16u; ++i)
        {
            sum += 0x9E3779B9u;
            b0 += ((b1 << 4u) + in[0]) ^ (b1 + sum) ^ ((b1 >> 5u) + in[1]);
            b1 += ((b0 << 4u) + in[2]) ^ (b0 + sum) ^ ((b0 >> 5u) + in[3]);
        }
        buf[0] += b0;
        buf[1] += b1;
        if (rem <= 16u)
            break;
        p += 16u;
        rem -= 16u;
    }
    return buf[0] & ~1u;
}

void PutBlockRaw(HostDisk& d, u32 block_size, u32 blk_idx, const u8* data)
{
    const std::size_t off = static_cast<std::size_t>(blk_idx) * block_size;
    std::memcpy(&d.bytes[off], data, block_size);
}

void FillExtentSingle(u8* i_block, u32 logical, u16 len, u32 phys)
{
    std::memset(i_block, 0, 60u);
    StoreLe16(i_block + 0u, 0xF30Au);
    StoreLe16(i_block + 2u, 1u);
    StoreLe16(i_block + 4u, 4u);
    StoreLe16(i_block + 6u, 0u);
    StoreLe32(i_block + 12u, logical);
    StoreLe16(i_block + 16u, len);
    StoreLe32(i_block + 20u, phys);
}

void PutDirentAt(u8* block, u32& off, u32 ino, const char* name, u8 ft, u16 rec_len)
{
    const u32 nlen = static_cast<u32>(std::strlen(name));
    StoreLe32(block + off + 0u, ino);
    StoreLe16(block + off + 4u, rec_len);
    block[off + 6u] = static_cast<u8>(nlen);
    block[off + 7u] = ft;
    std::memcpy(block + off + 8u, name, nlen);
    off += rec_len;
}

struct Ext4ImageSpec
{
    u32 block_size = 1024u;
    u32 sector_size = 512u;
    u32 total_blocks = 64u;
    u32 inodes_per_group = 32u;
    u16 inode_size = 128u;
    u32 feature_compat = 0u;
    u32 feature_incompat = kFeatureIncompatExtents | kFeatureIncompatFiletype;
    u32 feature_ro_compat = 0u;
    u16 state = kSuperblockStateValid;
    u16 desc_size = 32u;
    bool mark_duetos_uuid = true;
    const char* label = "DUETEXT4";
    bool device_writable = true;
    u32 hash_seed[4] = {0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u};
};

// Build a clean ext4 image in g_disks and return its handle.
// Layout for 1 KiB blocks (first_data_block = 1):
//   block 1: superblock, block 2: GDT, block 3: block bitmap, block 4: inode bitmap,
//   blocks 5..(5+itbl-1): inode table, block (5+itbl): root dir (".", "..", "seed.txt" -> ino 3),
//   block (6+itbl): seed.txt data ("SEED-DATA")
// Layout for 4 KiB blocks (first_data_block = 0):
//   block 0: [1024..2048] superblock, block 1: GDT, block 2: block bitmap, block 3: inode bitmap,
//   block 4..(4+itbl-1): inode table, block (4+itbl): root dir, block (5+itbl): seed.txt data.
u32 CreateExt4Disk(const Ext4ImageSpec& spec, u32* out_root_dir_blk = nullptr, u32* out_seed_data_blk = nullptr,
                   u32* out_bmap_blk = nullptr, u32* out_imap_blk = nullptr)
{
    const u32 h = g_disk_count++;
    HostDisk& d = g_disks[h];
    d.sector_size = spec.sector_size;
    d.sector_count = (static_cast<u64>(spec.total_blocks) * spec.block_size) / spec.sector_size;
    d.writable = spec.device_writable;
    d.active = true;
    d.name = "ext4test";
    d.bytes.assign(static_cast<std::size_t>(spec.total_blocks) * spec.block_size, 0u);

    const u32 bs = spec.block_size;
    const u32 first_data = (bs == 1024u) ? 1u : 0u;
    const u32 gdt_blk = first_data + 1u;
    const u32 bmap_blk = gdt_blk + 1u;
    const u32 imap_blk = bmap_blk + 1u;
    const u32 itbl_blk = imap_blk + 1u;
    const u32 itbl_blocks = (spec.inodes_per_group * spec.inode_size + bs - 1u) / bs;
    const u32 root_dir_blk = itbl_blk + itbl_blocks;
    const u32 seed_data_blk = root_dir_blk + 1u;
    const u32 used_blocks_end = seed_data_blk + 1u;
    const u32 free_blocks = spec.total_blocks - used_blocks_end;
    const u32 free_inodes = spec.inodes_per_group - 3u; // inodes 1..3 used

    // Superblock at byte offset 1024.
    u8 sb[1024] = {};
    StoreLe32(sb + 0x00u, spec.inodes_per_group);
    StoreLe32(sb + 0x04u, spec.total_blocks);
    StoreLe32(sb + 0x0Cu, free_blocks);
    StoreLe32(sb + 0x10u, free_inodes);
    StoreLe32(sb + 0x14u, first_data);
    u32 log_bs = 0u;
    while ((1024u << log_bs) < bs)
        ++log_bs;
    StoreLe32(sb + 0x18u, log_bs);
    StoreLe32(sb + 0x20u, 8192u);
    StoreLe32(sb + 0x28u, spec.inodes_per_group);
    StoreLe16(sb + 0x38u, kSuperblockMagic);
    StoreLe16(sb + 0x3Au, spec.state);
    StoreLe32(sb + 0x4Cu, 1u);
    StoreLe16(sb + 0x58u, spec.inode_size);
    StoreLe32(sb + 0x5Cu, spec.feature_compat);
    StoreLe32(sb + 0x60u, spec.feature_incompat);
    StoreLe32(sb + 0x64u, spec.feature_ro_compat);
    for (u32 i = 0u; i < 4u; ++i)
        StoreLe32(sb + 0xECu + i * 4u, spec.hash_seed[i]);
    if ((spec.feature_incompat & kFeatureIncompat64Bit) != 0u)
        StoreLe16(sb + 0xFEu, spec.desc_size);
    if (spec.mark_duetos_uuid)
    {
        EXPECT_TRUE(Ext4MarkVolumeDuetosOwned(sb, sizeof(sb), spec.label));
    }
    else if (spec.label != nullptr)
    {
        for (u32 i = 0u; i < 16u && spec.label[i] != '\0'; ++i)
            sb[0x78u + i] = static_cast<u8>(spec.label[i]);
    }
    std::memcpy(&d.bytes[1024u], sb, sizeof(sb));

    // GDT
    std::vector<u8> blk(bs, 0u);
    StoreLe32(blk.data() + 0x00u, bmap_blk);
    StoreLe32(blk.data() + 0x04u, imap_blk);
    StoreLe32(blk.data() + 0x08u, itbl_blk);
    StoreLe16(blk.data() + 0x0Cu, static_cast<u16>(free_blocks));
    StoreLe16(blk.data() + 0x0Eu, static_cast<u16>(free_inodes));
    StoreLe16(blk.data() + 0x10u, 1u);
    PutBlockRaw(d, bs, gdt_blk, blk.data());

    // Block bitmap: mark blocks [first_data .. used_blocks_end) allocated.
    std::fill(blk.begin(), blk.end(), u8{0});
    for (u32 phys = first_data; phys < used_blocks_end; ++phys)
    {
        const u32 bit = phys - first_data;
        blk[bit >> 3u] = static_cast<u8>(blk[bit >> 3u] | static_cast<u8>(1u << (bit & 7u)));
    }
    PutBlockRaw(d, bs, bmap_blk, blk.data());

    // Inode bitmap: mark inodes 1..3 allocated (bits 0..2).
    std::fill(blk.begin(), blk.end(), u8{0});
    blk[0] = 0x07u;
    PutBlockRaw(d, bs, imap_blk, blk.data());

    // Inode table: inode 2 (root dir) and inode 3 (seed.txt).
    std::vector<u8> itbl(static_cast<std::size_t>(itbl_blocks) * bs, 0u);
    {
        u8* r = itbl.data() + static_cast<std::size_t>(2u - 1u) * spec.inode_size;
        StoreLe16(r + 0x00u, 0x41EDu);
        StoreLe32(r + 0x04u, bs);
        StoreLe16(r + 0x1Au, 2u);
        StoreLe32(r + 0x1Cu, bs / 512u);
        StoreLe32(r + 0x20u, kInodeFlagExtents);
        FillExtentSingle(r + 0x28u, 0u, 1u, root_dir_blk);
    }
    {
        u8* s = itbl.data() + static_cast<std::size_t>(3u - 1u) * spec.inode_size;
        StoreLe16(s + 0x00u, 0x81A4u);
        StoreLe32(s + 0x04u, 9u);
        StoreLe16(s + 0x1Au, 1u);
        StoreLe32(s + 0x1Cu, bs / 512u);
        StoreLe32(s + 0x20u, kInodeFlagExtents);
        FillExtentSingle(s + 0x28u, 0u, 1u, seed_data_blk);
    }
    for (u32 b = 0u; b < itbl_blocks; ++b)
        PutBlockRaw(d, bs, itbl_blk + b, itbl.data() + static_cast<std::size_t>(b) * bs);

    // Root dir: ".", "..", "seed.txt"
    std::fill(blk.begin(), blk.end(), u8{0});
    u32 off = 0u;
    PutDirentAt(blk.data(), off, 2u, ".", kFileTypeDir, 12u);
    PutDirentAt(blk.data(), off, 2u, "..", kFileTypeDir, 12u);
    PutDirentAt(blk.data(), off, 3u, "seed.txt", kFileTypeReg, static_cast<u16>(bs - off));
    PutBlockRaw(d, bs, root_dir_blk, blk.data());

    // seed.txt data
    std::fill(blk.begin(), blk.end(), u8{0});
    std::memcpy(blk.data(), "SEED-DATA", 9u);
    PutBlockRaw(d, bs, seed_data_blk, blk.data());

    if (out_root_dir_blk != nullptr)
        *out_root_dir_blk = root_dir_blk;
    if (out_seed_data_blk != nullptr)
        *out_seed_data_blk = seed_data_blk;
    if (out_bmap_blk != nullptr)
        *out_bmap_blk = bmap_blk;
    if (out_imap_blk != nullptr)
        *out_imap_blk = imap_blk;
    return h;
}

u32 CountSetBitsInBlock(const HostDisk& d, u32 block_size, u32 blk_idx, u32 max_bits)
{
    const u8* p = &d.bytes[static_cast<std::size_t>(blk_idx) * block_size];
    u32 count = 0u;
    for (u32 b = 0u; b < max_bits; ++b)
    {
        if ((p[b >> 3u] & static_cast<u8>(1u << (b & 7u))) != 0u)
            ++count;
    }
    return count;
}

// ============================================================================
// Test 1: Pure bounds & ownership/feature gate predicates
// ============================================================================

void TestBoundsAndGatePredicates()
{
    u8 foreign_uuid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    u8 duet_uuid[16] = {};
    for (u32 i = 0u; i < 8u; ++i)
        duet_uuid[i] = kDuetosExt4UuidPrefix[i];

    const char foreign_lbl[17] = "LINUX_ROOT";
    const char duet_lbl[17] = "DUET_DATA";
    const char ext4rw_lbl[17] = "EXT4RW01";

    EXPECT_FALSE(Ext4OwnershipMarkerMatches(foreign_uuid, foreign_lbl));
    EXPECT_TRUE(Ext4OwnershipMarkerMatches(duet_uuid, foreign_lbl));
    EXPECT_TRUE(Ext4OwnershipMarkerMatches(foreign_uuid, duet_lbl));
    EXPECT_TRUE(Ext4OwnershipMarkerMatches(foreign_uuid, ext4rw_lbl));

    // Write features allowed: clean extent volume with optional SPARSE_SUPER|LARGE_FILE.
    EXPECT_TRUE(Ext4WriteFeaturesAllowed(0u, kFeatureIncompatExtents | kFeatureIncompatFiletype, 0u,
                                         kSuperblockStateValid, 32u));
    EXPECT_TRUE(Ext4WriteFeaturesAllowed(0u, kFeatureIncompatExtents,
                                         kFeatureRoCompatSparseSuper | kFeatureRoCompatLargeFile, kSuperblockStateValid,
                                         32u));
    // Reject journal, 64bit, missing extents, unsupported RO_COMPAT, dirty/error state, desc_size!=32.
    EXPECT_FALSE(
        Ext4WriteFeaturesAllowed(kFeatureCompatHasJournal, kFeatureIncompatExtents, 0u, kSuperblockStateValid, 32u));
    EXPECT_FALSE(
        Ext4WriteFeaturesAllowed(0u, kFeatureIncompatExtents | kFeatureIncompat64Bit, 0u, kSuperblockStateValid, 64u));
    EXPECT_FALSE(Ext4WriteFeaturesAllowed(0u, 0u, 0u, kSuperblockStateValid, 32u));
    EXPECT_FALSE(
        Ext4WriteFeaturesAllowed(0u, kFeatureIncompatExtents, 0x0400u /*METADATA_CSUM*/, kSuperblockStateValid, 32u));
    EXPECT_FALSE(Ext4WriteFeaturesAllowed(0u, kFeatureIncompatExtents, 0u, 0u /*dirty*/, 32u));
    EXPECT_FALSE(Ext4WriteFeaturesAllowed(0u, kFeatureIncompatExtents, 0u, kSuperblockStateError, 32u));
    EXPECT_FALSE(
        Ext4WriteFeaturesAllowed(0u, kFeatureIncompatExtents, 0u, kSuperblockStateValid | kSuperblockStateError, 32u));
    EXPECT_FALSE(Ext4WriteFeaturesAllowed(0u, kFeatureIncompatExtents, 0u, kSuperblockStateValid, 64u));

    // Filename validation.
    u32 nlen = 0u;
    EXPECT_TRUE(Ext4ValidNewEntryName("hello.txt", 128u, &nlen));
    EXPECT_EQ(nlen, 9u);
    EXPECT_FALSE(Ext4ValidNewEntryName("", 128u, &nlen));
    EXPECT_FALSE(Ext4ValidNewEntryName(".", 128u, &nlen));
    EXPECT_FALSE(Ext4ValidNewEntryName("..", 128u, &nlen));
    EXPECT_FALSE(Ext4ValidNewEntryName("a/b", 128u, &nlen));
    char too_long[129];
    std::memset(too_long, 'x', 128u);
    too_long[128] = '\0';
    EXPECT_FALSE(Ext4ValidNewEntryName(too_long, 128u, &nlen));
    too_long[127] = '\0';
    EXPECT_TRUE(Ext4ValidNewEntryName(too_long, 128u, &nlen));
    EXPECT_EQ(nlen, 127u);
}

// ============================================================================
// Test 2: HTree depth 0/1/2 + TEA/Half-MD4/Legacy + collision continuation
// ============================================================================

void TestHtreeDepth0AndCollisionChainsAndDepth2()
{
    ResetHostEnv();
    Ext4ImageSpec spec{};
    spec.total_blocks = 64u;
    spec.mark_duetos_uuid = false;
    spec.label = "HTREE_TST";
    const u32 h = CreateExt4Disk(spec);
    HostDisk& d = g_disks[h];
    constexpr u32 kBs = 1024u;

    // Replace root dir (inode 2) with a depth-0 TEA HTree that exercises a
    // 2-leaf hash collision chain (`h_hit` in leaf 1 AND `h_hit | 1` in leaf 2):
    //   - "col_first.txt" sits in leaf 1 (the FIRST leaf of the collision chain!)
    //   - "col_second.txt" sits in leaf 2 (the CONTINUATION leaf with bit 0 set!)
    //   - "sub_d2" sits in a bucket pointing to inode 4 (a depth-2 HTree subdir!)
    // Both "col_first.txt" and "col_second.txt" MUST be found! (Previously,
    // masking bit 0 during binary/linear search skipped leaf 1 and broke col_first!)
    const u32 h_first = RefDxHash(2u /*TEA*/, spec.hash_seed, "col_first.txt");
    const u32 h_second = RefDxHash(2u /*TEA*/, spec.hash_seed, "col_second.txt");
    const u32 h_sub = RefDxHash(2u /*TEA*/, spec.hash_seed, "sub_d2");

    // Pick split threshold = h_first:
    //   entry 0 -> leaf0 (logical 1, phys 20): hashes < h_first
    //   entry 1 (hash = h_first) -> leaf1 (logical 2, phys 21): col_first.txt
    //   entry 2 (hash = h_first | 1, continuation!) -> leaf2 (logical 3, phys 22): col_second.txt (if >= h_first)
    //   For col_second.txt, we test BOTH:
    //     - col_first.txt hits entry 1 and is found directly in leaf 1 (proves entry 1 isn't skipped!)
    //     - col_second_chain: we build a separate depth-1 subdir (inode 5) with CROSS-dx_node
    //       continuation (`dx_root` entry 1 has `h_second | 1` pointing to sibling `dx_node` B!)
    u8 blk[kBs] = {};
    u32 off = 0u;
    PutDirentAt(blk, off, 2u, ".", kFileTypeDir, 12u);
    PutDirentAt(blk, off, 2u, "..", kFileTypeDir, static_cast<u16>(kBs - 12u));
    StoreLe32(blk + 0x18u, 0u);
    blk[0x1Cu] = 2u; // DX_HASH_TEA
    blk[0x1Du] = 8u;
    blk[0x1Eu] = 0u; // indirect_levels = 0
    StoreLe16(blk + 0x20u, 120u);
    StoreLe16(blk + 0x22u, 3u);
    StoreLe32(blk + 0x24u, 1u);           // entry 0 -> logical 1 (phys 20)
    StoreLe32(blk + 0x28u, h_first);      // entry 1 hash
    StoreLe32(blk + 0x2Cu, 2u);           // entry 1 -> logical 2 (phys 21)
    StoreLe32(blk + 0x30u, h_first | 1u); // entry 2 continuation!
    StoreLe32(blk + 0x34u, 3u);           // entry 2 -> logical 3 (phys 22)
    PutBlockRaw(d, kBs, 19u, blk);

    auto write_single_leaf = [&](u32 phys, u32 ino1, const char* nm1, u8 ft1, u32 ino2, const char* nm2, u8 ft2)
    {
        std::memset(blk, 0, sizeof(blk));
        u32 o = 0u;
        if (nm1 != nullptr && nm2 != nullptr)
        {
            const u16 r1 = static_cast<u16>((8u + std::strlen(nm1) + 3u) & ~3u);
            PutDirentAt(blk, o, ino1, nm1, ft1, r1);
            PutDirentAt(blk, o, ino2, nm2, ft2, static_cast<u16>(kBs - o));
        }
        else if (nm1 != nullptr)
        {
            PutDirentAt(blk, o, ino1, nm1, ft1, static_cast<u16>(kBs));
        }
        else if (nm2 != nullptr)
        {
            PutDirentAt(blk, o, ino2, nm2, ft2, static_cast<u16>(kBs));
        }
        else
        {
            StoreLe32(blk + 0u, 0u);
            StoreLe16(blk + 4u, static_cast<u16>(kBs));
        }
        PutBlockRaw(d, kBs, phys, blk);
    };

    // Place "sub_d2" (inode 4) and "sub_cross" (inode 5) in their exact hash buckets,
    // and put "col_first.txt" (inode 3) in leaf 1 (entry 1, BEFORE the continuation entry 2!).
    const u32 h_cross = RefDxHash(2u /*TEA*/, spec.hash_seed, "sub_cross");
    const bool sub_in_lo = (h_sub < h_first);
    const bool cross_in_lo = (h_cross < h_first);
    write_single_leaf(20u, sub_in_lo ? 4u : 0u, sub_in_lo ? "sub_d2" : nullptr, kFileTypeDir, cross_in_lo ? 5u : 0u,
                      cross_in_lo ? "sub_cross" : nullptr, kFileTypeDir);
    write_single_leaf(21u, 3u, "col_first.txt", kFileTypeReg, 0u, nullptr, 0u);
    write_single_leaf(22u, !sub_in_lo ? 4u : 0u, !sub_in_lo ? "sub_d2" : nullptr, kFileTypeDir, !cross_in_lo ? 5u : 0u,
                      !cross_in_lo ? "sub_cross" : nullptr, kFileTypeDir);

    // Update inode 2 (root dir) to map logical 0..3 -> phys 19..22 with EXT4_INDEX_FL.
    u8* itbl = &d.bytes[5u * kBs];
    {
        u8* p = itbl + (2u - 1u) * 128u;
        StoreLe16(p + 0x00u, 0x41EDu);
        StoreLe32(p + 0x04u, 4u * kBs);
        StoreLe16(p + 0x1Au, 4u);
        StoreLe32(p + 0x20u, kInodeFlagExtents | kInodeFlagIndex);
        FillExtentSingle(p + 0x28u, 0u, 4u, 19u);
    }

    // Inode 4 ("sub_d2"): depth-2 HTree (indirect_levels = 2, DX_HASH_LEGACY_UNSIGNED = 3)
    // logical 0 (phys 30): dx_root -> logical 1 (dx_node L1)
    // logical 1 (phys 31): dx_node L1 -> logical 2 (dx_node L2)
    // logical 2 (phys 32): dx_node L2 -> logical 3 (leaf holding "deep_tea.txt" -> ino 6)
    {
        u8* p = itbl + (4u - 1u) * 128u;
        StoreLe16(p + 0x00u, 0x41EDu);
        StoreLe32(p + 0x04u, 4u * kBs);
        StoreLe16(p + 0x1Au, 2u);
        StoreLe32(p + 0x20u, kInodeFlagExtents | kInodeFlagIndex);
        FillExtentSingle(p + 0x28u, 0u, 4u, 30u);

        std::memset(blk, 0, sizeof(blk));
        off = 0u;
        PutDirentAt(blk, off, 4u, ".", kFileTypeDir, 12u);
        PutDirentAt(blk, off, 2u, "..", kFileTypeDir, static_cast<u16>(kBs - 12u));
        StoreLe32(blk + 0x18u, 0u);
        blk[0x1Cu] = 3u; // DX_HASH_LEGACY_UNSIGNED
        blk[0x1Du] = 8u;
        blk[0x1Eu] = 2u; // indirect_levels = 2 (depth-2!)
        StoreLe16(blk + 0x20u, 120u);
        StoreLe16(blk + 0x22u, 1u);
        StoreLe32(blk + 0x24u, 1u);
        PutBlockRaw(d, kBs, 30u, blk);

        std::memset(blk, 0, sizeof(blk));
        StoreLe32(blk + 0u, 0u);
        StoreLe16(blk + 4u, static_cast<u16>(kBs));
        StoreLe16(blk + 8u, 120u);
        StoreLe16(blk + 10u, 1u);
        StoreLe32(blk + 12u, 2u);
        PutBlockRaw(d, kBs, 31u, blk);

        std::memset(blk, 0, sizeof(blk));
        StoreLe32(blk + 0u, 0u);
        StoreLe16(blk + 4u, static_cast<u16>(kBs));
        StoreLe16(blk + 8u, 120u);
        StoreLe16(blk + 10u, 1u);
        StoreLe32(blk + 12u, 3u);
        PutBlockRaw(d, kBs, 32u, blk);

        write_single_leaf(33u, 6u, "deep_d2.txt", kFileTypeReg, 0u, nullptr, 0u);
    }

    // Inode 5 ("sub_cross"): depth-1 HTree with CROSS-dx_node collision continuation!
    //   dx_root (logical 0, phys 40): Half-MD4 (version 1), indirect_levels = 1:
    //     entry 0 -> dx_node A (logical 1, phys 41) -> empty leaf A (logical 3, phys 43)
    //     entry 1 (hash = h_cross_target | 1, continuation!) -> dx_node B (logical 2, phys 42)
    //             -> leaf B (logical 4, phys 44) holding "col_second.txt" -> inode 6!
    {
        const u32 h_md4 = RefDxHash(1u /*HALF_MD4*/, spec.hash_seed, "col_second.txt");
        (void)h_second;
        u8* p = itbl + (5u - 1u) * 128u;
        StoreLe16(p + 0x00u, 0x41EDu);
        StoreLe32(p + 0x04u, 5u * kBs);
        StoreLe16(p + 0x1Au, 2u);
        StoreLe32(p + 0x20u, kInodeFlagExtents | kInodeFlagIndex);
        FillExtentSingle(p + 0x28u, 0u, 5u, 40u);

        std::memset(blk, 0, sizeof(blk));
        off = 0u;
        PutDirentAt(blk, off, 5u, ".", kFileTypeDir, 12u);
        PutDirentAt(blk, off, 2u, "..", kFileTypeDir, static_cast<u16>(kBs - 12u));
        StoreLe32(blk + 0x18u, 0u);
        blk[0x1Cu] = 1u; // DX_HASH_HALF_MD4
        blk[0x1Du] = 8u;
        blk[0x1Eu] = 1u; // indirect_levels = 1
        StoreLe16(blk + 0x20u, 120u);
        StoreLe16(blk + 0x22u, 2u);
        StoreLe32(blk + 0x24u, 1u);         // entry 0 -> dx_node A (logical 1)
        StoreLe32(blk + 0x28u, h_md4 | 1u); // entry 1 -> continuation into dx_node B!
        StoreLe32(blk + 0x2Cu, 2u);         // entry 1 -> dx_node B (logical 2)
        PutBlockRaw(d, kBs, 40u, blk);

        // dx_node A -> leaf A (logical 3)
        std::memset(blk, 0, sizeof(blk));
        StoreLe32(blk + 0u, 0u);
        StoreLe16(blk + 4u, static_cast<u16>(kBs));
        StoreLe16(blk + 8u, 120u);
        StoreLe16(blk + 10u, 1u);
        StoreLe32(blk + 12u, 3u);
        PutBlockRaw(d, kBs, 41u, blk);

        // dx_node B -> leaf B (logical 4)
        std::memset(blk, 0, sizeof(blk));
        StoreLe32(blk + 0u, 0u);
        StoreLe16(blk + 4u, static_cast<u16>(kBs));
        StoreLe16(blk + 8u, 120u);
        StoreLe16(blk + 10u, 1u);
        StoreLe32(blk + 12u, 4u);
        PutBlockRaw(d, kBs, 42u, blk);

        // leaf A empty placeholder; leaf B holds "col_second.txt" -> inode 6
        write_single_leaf(43u, 0u, nullptr, 0u, 0u, nullptr, 0u);
        write_single_leaf(44u, 6u, "col_second.txt", kFileTypeReg, 0u, nullptr, 0u);
    }

    // Inode 6: target file ("HTREE-OK!")
    {
        u8* p = itbl + (6u - 1u) * 128u;
        StoreLe16(p + 0x00u, 0x81A4u);
        StoreLe32(p + 0x04u, 9u);
        StoreLe16(p + 0x1Au, 1u);
        StoreLe32(p + 0x20u, kInodeFlagExtents);
        FillExtentSingle(p + 0x28u, 0u, 1u, 50u);
        std::memset(blk, 0, sizeof(blk));
        std::memcpy(blk, "HTREE-OK!", 9u);
        PutBlockRaw(d, kBs, 50u, blk);
    }

    auto probed = Ext4Probe(h);
    EXPECT_TRUE(probed.has_value());
    const Volume* v = Ext4VolumeByIndex(probed.value());
    EXPECT_TRUE(v != nullptr);

    // 1. Root TEA HTree: col_first.txt MUST be found in leaf 1 (NOT skipped!).
    Ext4DirEntry de{};
    EXPECT_TRUE(Ext4FindInDir(*v, v->root_inode, "col_first.txt", &de).has_value());
    EXPECT_EQ(de.inode, 3u);
    EXPECT_FALSE(Ext4FindInDir(*v, v->root_inode, "not_here.txt", &de).has_value());

    // 2. Depth-2 HTree directory ("sub_d2/deep_d2.txt").
    EXPECT_TRUE(Ext4FindInDir(*v, v->root_inode, "sub_d2", &de).has_value());
    EXPECT_EQ(de.inode, 4u);
    InodeInfo sub_d2{};
    EXPECT_TRUE(Ext4ReadInode(*v, 4u, &sub_d2).has_value());
    EXPECT_TRUE(Ext4FindInDir(*v, sub_d2, "deep_d2.txt", &de).has_value());
    EXPECT_EQ(de.inode, 6u);

    // 3. Cross-dx_node collision continuation ("sub_cross/col_second.txt").
    EXPECT_TRUE(Ext4FindInDir(*v, v->root_inode, "sub_cross", &de).has_value());
    EXPECT_EQ(de.inode, 5u);
    InodeInfo sub_cross{};
    EXPECT_TRUE(Ext4ReadInode(*v, 5u, &sub_cross).has_value());
    EXPECT_TRUE(Ext4FindInDir(*v, sub_cross, "col_second.txt", &de).has_value());
    EXPECT_EQ(de.inode, 6u);

    // Read resolved inode 6 and confirm content.
    InodeInfo ino6{};
    EXPECT_TRUE(Ext4ReadInode(*v, 6u, &ino6).has_value());
    char rbuf[16] = {};
    u64 got = 0u;
    EXPECT_TRUE(Ext4ReadFile(*v, ino6, 0u, rbuf, sizeof(rbuf), &got).has_value());
    EXPECT_EQ(got, 9ull);
    EXPECT_EQ(std::memcmp(rbuf, "HTREE-OK!", 9u), 0);
}

// ============================================================================
// Test 3: Ownership gate & foreign read-only enforcement (zero disk mutation)
// ============================================================================

void TestOwnershipGateAndForeignReadOnlyRefusal()
{
    auto verify_strictly_ro = [](const Ext4ImageSpec& spec)
    {
        ResetHostEnv();
        const u32 h = CreateExt4Disk(spec);
        HostDisk& d = g_disks[h];
        const std::vector<u8> before = d.bytes;

        auto probed = Ext4Probe(h);
        EXPECT_TRUE(probed.has_value());
        Volume* v = Ext4VolumeByIndexMutable(probed.value());
        EXPECT_TRUE(v != nullptr);
        EXPECT_FALSE(Ext4IsWritable(*v));
        EXPECT_TRUE(v->read_only);
        EXPECT_FALSE(HasOwnedRegionFor(h));

        u32 ino = 0u;
        u64 written = 0u;
        const char kData[] = "HACK";
        auto r1 = Ext4CreateFile(*v, 2u, "evil.txt", 0x01A4u, &ino);
        auto r2 = Ext4Mkdir(*v, 2u, "evildir", &ino);
        auto r3 = Ext4WriteFile(*v, 3u, 0u, kData, 4u, &written);
        auto r4 = Ext4TruncateFile(*v, 3u, 2u);

        EXPECT_FALSE(r1.has_value());
        EXPECT_EQ(r1.error(), duetos::core::ErrorCode::PermissionDenied);
        EXPECT_FALSE(r2.has_value());
        EXPECT_EQ(r2.error(), duetos::core::ErrorCode::PermissionDenied);
        EXPECT_FALSE(r3.has_value());
        EXPECT_EQ(r3.error(), duetos::core::ErrorCode::PermissionDenied);
        EXPECT_FALSE(r4.has_value());
        EXPECT_EQ(r4.error(), duetos::core::ErrorCode::PermissionDenied);
        EXPECT_EQ(d.write_calls, 0u);
        EXPECT_EQ(d.bytes, before);
    };

    // Case 1: Foreign label & foreign UUID on writable device.
    {
        Ext4ImageSpec s{};
        s.mark_duetos_uuid = false;
        s.label = "UBUNTU_ROOT";
        verify_strictly_ro(s);
    }
    // Case 2: DuetOS-owned volume on READ-ONLY block device.
    {
        Ext4ImageSpec s{};
        s.device_writable = false;
        verify_strictly_ro(s);
    }
    // Case 3: DuetOS-owned volume WITH journal (HAS_JOURNAL = 0x04).
    {
        Ext4ImageSpec s{};
        s.feature_compat = kFeatureCompatHasJournal;
        verify_strictly_ro(s);
    }
    // Case 4: DuetOS-owned volume WITH INCOMPAT_64BIT.
    {
        Ext4ImageSpec s{};
        s.feature_incompat = kFeatureIncompatExtents | kFeatureIncompat64Bit;
        s.desc_size = 64u;
        verify_strictly_ro(s);
    }
    // Case 5: DuetOS-owned volume WITH unsupported RO_COMPAT (METADATA_CSUM).
    {
        Ext4ImageSpec s{};
        s.feature_ro_compat = 0x0400u;
        verify_strictly_ro(s);
    }
    // Case 6: DuetOS-owned volume WITH dirty/error superblock state.
    {
        Ext4ImageSpec s{};
        s.state = 0u;
        verify_strictly_ro(s);
        s.state = kSuperblockStateValid | kSuperblockStateError;
        verify_strictly_ro(s);
    }

    // Positive check: DuetOS-owned label ("EXT4RW...") without UUID prefix IS writable
    // and registers BlockOwnedRegionAdd.
    {
        ResetHostEnv();
        Ext4ImageSpec s{};
        s.mark_duetos_uuid = false;
        s.label = "EXT4RW_VOL";
        const u32 h = CreateExt4Disk(s);
        auto probed = Ext4Probe(h);
        EXPECT_TRUE(probed.has_value());
        const Volume* v = Ext4VolumeByIndex(probed.value());
        EXPECT_TRUE(v != nullptr && Ext4IsWritable(*v) && !v->read_only);
        EXPECT_TRUE(HasOwnedRegionFor(h));
    }
}

// ============================================================================
// Test 4: Scoped write engine (create, write, append, sparse extents, mkdir,
//         dir growth, truncate shrink/extend) on 1 KiB and 4 KiB blocks
// ============================================================================

void TestWriteCreateMkdirTruncateOnGeometry(u32 block_size)
{
    ResetHostEnv();
    Ext4ImageSpec spec{};
    spec.block_size = block_size;
    spec.total_blocks = 64u;
    spec.inodes_per_group = 64u;
    spec.feature_ro_compat = kFeatureRoCompatSparseSuper | kFeatureRoCompatLargeFile;
    u32 bmap_blk = 0u;
    u32 imap_blk = 0u;
    const u32 h = CreateExt4Disk(spec, nullptr, nullptr, &bmap_blk, &imap_blk);
    HostDisk& d = g_disks[h];

    auto probed = Ext4Probe(h);
    EXPECT_TRUE(probed.has_value());
    Volume* v = Ext4VolumeByIndexMutable(probed.value());
    EXPECT_TRUE(v != nullptr && Ext4IsWritable(*v));
    const u32 initial_free_blocks = v->free_blocks_count;
    const u32 initial_free_inodes = v->free_inodes_count;
    const u32 first_data = (block_size == 1024u) ? 1u : 0u;
    const u32 total_usable = spec.total_blocks - first_data;

    // 1. Create file in root; verify snapshot refreshed, duplicate/bad-name rejected.
    u32 f1 = 0u;
    EXPECT_TRUE(Ext4CreateFile(*v, 2u, "alpha.bin", 0x01A4u, &f1).has_value());
    EXPECT_EQ(v->free_inodes_count, initial_free_inodes - 1u);
    Ext4DirEntry de{};
    EXPECT_TRUE(Ext4FindInRoot(*v, "alpha.bin", &de).has_value());
    EXPECT_EQ(de.inode, f1);
    EXPECT_EQ(de.file_type, kFileTypeReg);

    auto dup = Ext4CreateFile(*v, 2u, "alpha.bin", 0x01A4u, &f1);
    EXPECT_FALSE(dup.has_value());
    EXPECT_EQ(dup.error(), duetos::core::ErrorCode::AlreadyExists);
    auto bad = Ext4CreateFile(*v, 2u, "a/b", 0x01A4u, &f1);
    EXPECT_FALSE(bad.has_value());
    EXPECT_EQ(bad.error(), duetos::core::ErrorCode::InvalidArgument);

    // 2. Write 3 sequential blocks (tests contiguous extent coalescing into 1 extent).
    std::vector<u8> pattern(static_cast<std::size_t>(block_size) * 3u);
    for (std::size_t i = 0u; i < pattern.size(); ++i)
        pattern[i] = static_cast<u8>((i * 17u + 3u) & 0xFFu);

    u64 wr = 0u;
    const u32 flushes_before = d.flush_count;
    EXPECT_TRUE(Ext4WriteFile(*v, f1, 0u, pattern.data(), pattern.size(), &wr).has_value());
    EXPECT_EQ(wr, static_cast<u64>(pattern.size()));
    EXPECT_TRUE(d.flush_count > flushes_before);
    EXPECT_EQ(v->free_blocks_count, initial_free_blocks - 3u);

    // Verify extent coalesced into 1 leaf of length 3 and readback matches.
    InodeInfo ino1{};
    EXPECT_TRUE(Ext4ReadInode(*v, f1, &ino1).has_value());
    EXPECT_EQ(ino1.size_bytes, static_cast<u64>(pattern.size()));
    EXPECT_EQ(ino1.blocks_lo, 3u * (block_size / 512u));
    EXPECT_EQ(LoadLe16(ino1.i_block + 2u), 1u); // eh_entries == 1!
    std::vector<u8> readback(pattern.size(), 0u);
    u64 got = 0u;
    EXPECT_TRUE(Ext4ReadFile(*v, ino1, 0u, readback.data(), readback.size(), &got).has_value());
    EXPECT_EQ(got, static_cast<u64>(pattern.size()));
    EXPECT_EQ(readback, pattern);

    // 3. Partial mid-file overwrite.
    const char kPatch[] = "PATCHED!";
    EXPECT_TRUE(Ext4WriteFile(*v, f1, 100u, kPatch, 8u, &wr).has_value());
    EXPECT_EQ(wr, 8ull);
    EXPECT_EQ(v->free_blocks_count, initial_free_blocks - 3u); // no new block allocated
    std::memcpy(pattern.data() + 100u, kPatch, 8u);
    EXPECT_TRUE(Ext4ReadFile(*v, ino1, 0u, readback.data(), readback.size(), &got).has_value());
    EXPECT_EQ(readback, pattern);

    // 4. Truncate shrink to mid-block (block_size + 50): frees block 2 (+1 free block).
    const u64 shrunk_size = static_cast<u64>(block_size) + 50u;
    EXPECT_TRUE(Ext4TruncateFile(*v, f1, shrunk_size).has_value());
    EXPECT_EQ(v->free_blocks_count, initial_free_blocks - 2u);
    EXPECT_TRUE(Ext4ReadInode(*v, f1, &ino1).has_value());
    EXPECT_EQ(ino1.size_bytes, shrunk_size);
    EXPECT_EQ(ino1.blocks_lo, 2u * (block_size / 512u));

    // Zero-extend back to 2 * block_size and verify old tail bytes [shrunk_size..2*bs) are ZERO.
    EXPECT_TRUE(Ext4TruncateFile(*v, f1, static_cast<u64>(block_size) * 2u).has_value());
    EXPECT_TRUE(Ext4ReadInode(*v, f1, &ino1).has_value());
    std::vector<u8> tail_check(block_size - 50u, 0xCCu);
    EXPECT_TRUE(Ext4ReadFile(*v, ino1, shrunk_size, tail_check.data(), tail_check.size(), &got).has_value());
    EXPECT_EQ(got, static_cast<u64>(tail_check.size()));
    for (u8 b : tail_check)
        EXPECT_EQ(b, 0u);

    // Truncate to 0: frees ALL remaining blocks!
    EXPECT_TRUE(Ext4TruncateFile(*v, f1, 0u).has_value());
    EXPECT_EQ(v->free_blocks_count, initial_free_blocks);
    EXPECT_TRUE(Ext4ReadInode(*v, f1, &ino1).has_value());
    EXPECT_EQ(ino1.size_bytes, 0ull);
    EXPECT_EQ(ino1.blocks_lo, 0u);
    EXPECT_EQ(LoadLe16(ino1.i_block + 2u), 0u);

    // 5. Non-contiguous sparse writes filling all 4 inline extents (logical 0, 2, 4, 6),
    //    then attempting a 5th non-contiguous extent (logical 8) -> clean Unsupported + zero leak!
    const char kTag[] = "EXT";
    EXPECT_TRUE(Ext4WriteFile(*v, f1, 0ull * block_size, kTag, 3u, &wr).has_value());
    EXPECT_TRUE(Ext4WriteFile(*v, f1, 2ull * block_size, kTag, 3u, &wr).has_value());
    EXPECT_TRUE(Ext4WriteFile(*v, f1, 4ull * block_size, kTag, 3u, &wr).has_value());
    EXPECT_TRUE(Ext4WriteFile(*v, f1, 6ull * block_size, kTag, 3u, &wr).has_value());
    EXPECT_TRUE(Ext4ReadInode(*v, f1, &ino1).has_value());
    EXPECT_EQ(LoadLe16(ino1.i_block + 2u), 4u);
    const u32 free_at_4ext = v->free_blocks_count;

    auto fifth = Ext4WriteFile(*v, f1, 8ull * block_size, kTag, 3u, &wr);
    EXPECT_FALSE(fifth.has_value());
    EXPECT_EQ(fifth.error(), duetos::core::ErrorCode::Unsupported);
    EXPECT_EQ(v->free_blocks_count, free_at_4ext); // zero leaked blocks!

    // Hole at logical block 1 reads as zeroes.
    u8 hole_buf[16];
    std::memset(hole_buf, 0xAA, sizeof(hole_buf));
    EXPECT_TRUE(Ext4ReadFile(*v, ino1, 1ull * block_size, hole_buf, sizeof(hole_buf), &got).has_value());
    EXPECT_EQ(got, 16ull);
    for (u8 b : hole_buf)
        EXPECT_EQ(b, 0u);

    // Free all 4 extents cleanly.
    EXPECT_TRUE(Ext4TruncateFile(*v, f1, 0u).has_value());
    EXPECT_EQ(v->free_blocks_count, initial_free_blocks);

    // 6. Mkdir + nested create + directory multi-block append.
    u32 sub_ino = 0u;
    EXPECT_TRUE(Ext4Mkdir(*v, 2u, "sub", &sub_ino).has_value());
    EXPECT_EQ(v->group0.used_dirs_count, 2u);
    InodeInfo root_after{};
    EXPECT_TRUE(Ext4ReadInode(*v, 2u, &root_after).has_value());
    EXPECT_EQ(root_after.links_count, 3u);

    InodeInfo sub_info{};
    EXPECT_TRUE(Ext4ReadInode(*v, sub_ino, &sub_info).has_value());
    EXPECT_EQ(sub_info.links_count, 2u);
    EXPECT_TRUE(Ext4FindInDir(*v, sub_info, ".", &de).has_value());
    EXPECT_EQ(de.inode, sub_ino);
    EXPECT_TRUE(Ext4FindInDir(*v, sub_info, "..", &de).has_value());
    EXPECT_EQ(de.inode, 2u);

    // Create 40 files with 28-byte names (~36 B per dirent -> 40*36 = 1440 B > 1024 B)
    // to force appending a 2nd directory data block on 1 KiB block volumes.
    const u32 count_files = (block_size == 1024u) ? 35u : 6u;
    for (u32 i = 0u; i < count_files; ++i)
    {
        char nm[40];
        std::snprintf(nm, sizeof(nm), "long_entry_file_name_%04u.dat", i);
        u32 child = 0u;
        EXPECT_TRUE(Ext4CreateFile(*v, sub_ino, nm, 0x01A4u, &child).has_value());
        EXPECT_TRUE(Ext4ReadInode(*v, sub_ino, &sub_info).has_value());
        EXPECT_TRUE(Ext4FindInDir(*v, sub_info, nm, &de).has_value());
        EXPECT_EQ(de.inode, child);
    }
    if (block_size == 1024u)
    {
        EXPECT_TRUE(Ext4ReadInode(*v, sub_ino, &sub_info).has_value());
        EXPECT_TRUE(sub_info.size_bytes >= 2ull * block_size);
    }

    // Verify on-disk block bitmap bit count AND on-disk superblock counters!
    const u32 used_bits = CountSetBitsInBlock(d, block_size, bmap_blk, total_usable);
    EXPECT_EQ(used_bits + v->free_blocks_count, total_usable);
    EXPECT_EQ(LoadLe32(&d.bytes[1024u + 0x0Cu]), v->free_blocks_count);
    const u32 used_inodes = CountSetBitsInBlock(d, block_size, imap_blk, spec.inodes_per_group);
    EXPECT_EQ(used_inodes + v->free_inodes_count, spec.inodes_per_group);
    EXPECT_EQ(LoadLe32(&d.bytes[1024u + 0x10u]), v->free_inodes_count);
}

// ============================================================================
// Test 5: I/O error rollback (zero leaked bitmap bits on write failure)
// ============================================================================

void TestIoErrorRollbackZeroLeak()
{
    for (u32 fail_at = 0u; fail_at < 12u; ++fail_at)
    {
        ResetHostEnv();
        Ext4ImageSpec spec{};
        spec.total_blocks = 48u;
        spec.inodes_per_group = 32u;
        u32 bmap_blk = 0u;
        u32 imap_blk = 0u;
        const u32 h = CreateExt4Disk(spec, nullptr, nullptr, &bmap_blk, &imap_blk);
        HostDisk& d = g_disks[h];

        auto probed = Ext4Probe(h);
        EXPECT_TRUE(probed.has_value());
        Volume* v = Ext4VolumeByIndexMutable(probed.value());
        EXPECT_TRUE(v != nullptr);

        // Create an empty file first (without error injection).
        u32 f_ino = 0u;
        EXPECT_TRUE(Ext4CreateFile(*v, 2u, "rb.bin", 0x01A4u, &f_ino).has_value());

        const u32 used_b_before = CountSetBitsInBlock(d, spec.block_size, bmap_blk, spec.total_blocks - 1u);
        const u32 free_b_before = v->free_blocks_count;

        // Inject write failure at call `fail_at` during a 2-block Ext4WriteFile.
        d.write_calls = 0u;
        d.fail_write_at_call = fail_at;
        u8 payload[2048];
        std::memset(payload, 0x5Au, sizeof(payload));
        u64 wr = 0u;
        auto res = Ext4WriteFile(*v, f_ino, 0u, payload, sizeof(payload), &wr);
        d.fail_write_at_call = 0xFFFFFFFFu;

        if (!res.has_value())
        {
            EXPECT_EQ(res.error(), duetos::core::ErrorCode::IoError);
            const u32 used_b_after = CountSetBitsInBlock(d, spec.block_size, bmap_blk, spec.total_blocks - 1u);
            EXPECT_EQ(used_b_after, used_b_before);
            EXPECT_EQ(v->free_blocks_count, free_b_before);
        }
    }

    // Also inject write failures across ALL write calls during Ext4Mkdir
    // (including WriteInode(parent_dir_ino)) and verify inode + block bitmaps
    // never leak AND the parent directory has NO dangling "rbdir" dirent.
    u32 mkdir_total_writes = 0u;
    {
        ResetHostEnv();
        Ext4ImageSpec spec{};
        spec.total_blocks = 48u;
        spec.inodes_per_group = 32u;
        const u32 h = CreateExt4Disk(spec);
        HostDisk& d = g_disks[h];
        auto probed = Ext4Probe(h);
        EXPECT_TRUE(probed.has_value());
        Volume* v = Ext4VolumeByIndexMutable(probed.value());
        EXPECT_TRUE(v != nullptr);
        d.write_calls = 0u;
        u32 dir_ino = 0u;
        EXPECT_TRUE(Ext4Mkdir(*v, 2u, "rbdir", &dir_ino).has_value());
        mkdir_total_writes = d.write_calls;
        EXPECT_TRUE(mkdir_total_writes >= 10u);
    }

    u32 mkdir_failures_seen = 0u;
    for (u32 fail_at = 0u; fail_at < 16u; ++fail_at)
    {
        ResetHostEnv();
        Ext4ImageSpec spec{};
        spec.total_blocks = 48u;
        spec.inodes_per_group = 32u;
        u32 bmap_blk = 0u;
        u32 imap_blk = 0u;
        const u32 h = CreateExt4Disk(spec, nullptr, nullptr, &bmap_blk, &imap_blk);
        HostDisk& d = g_disks[h];

        auto probed = Ext4Probe(h);
        EXPECT_TRUE(probed.has_value());
        Volume* v = Ext4VolumeByIndexMutable(probed.value());
        EXPECT_TRUE(v != nullptr);

        const u32 used_b_before = CountSetBitsInBlock(d, spec.block_size, bmap_blk, spec.total_blocks - 1u);
        const u32 used_i_before = CountSetBitsInBlock(d, spec.block_size, imap_blk, spec.inodes_per_group);

        d.write_calls = 0u;
        d.fail_write_at_call = fail_at;
        u32 dir_ino = 0u;
        auto res = Ext4Mkdir(*v, 2u, "rbdir", &dir_ino);
        d.fail_write_at_call = 0xFFFFFFFFu;

        if (!res.has_value())
        {
            ++mkdir_failures_seen;
            EXPECT_EQ(res.error(), duetos::core::ErrorCode::IoError);
            const u32 used_b_after = CountSetBitsInBlock(d, spec.block_size, bmap_blk, spec.total_blocks - 1u);
            const u32 used_i_after = CountSetBitsInBlock(d, spec.block_size, imap_blk, spec.inodes_per_group);
            EXPECT_EQ(used_b_after, used_b_before);
            EXPECT_EQ(used_i_after, used_i_before);

            // Parent directory MUST NOT contain a dangling "rbdir" dirent!
            InodeInfo root_ino{};
            EXPECT_TRUE(Ext4ReadInode(*v, 2u, &root_ino).has_value());
            Ext4DirEntry de{};
            auto find_res = Ext4FindInDir(*v, root_ino, "rbdir", &de);
            EXPECT_FALSE(find_res.has_value());
            EXPECT_EQ(find_res.error(), duetos::core::ErrorCode::NotFound);

            // Subsequent file create must succeed cleanly without corruption.
            u32 next_ino = 0u;
            EXPECT_TRUE(Ext4CreateFile(*v, 2u, "after_rb.txt", 0x01A4u, &next_ino).has_value());
            EXPECT_TRUE(Ext4ReadInode(*v, 2u, &root_ino).has_value());
            EXPECT_TRUE(Ext4FindInDir(*v, root_ino, "after_rb.txt", &de).has_value());
            EXPECT_EQ(de.inode, next_ino);
        }
    }
    EXPECT_EQ(mkdir_failures_seen, mkdir_total_writes);

    // Double-fault safety: if BOTH WriteInode(parent_dir_ino) AND the undo
    // write reverting the parent dir block fail, Ext4Mkdir MUST NOT free
    // `new_ino`, so a subsequent Ext4CreateFile allocates a distinct inode and
    // NEVER cross-links two directory entries to the same inode.
    {
        ResetHostEnv();
        Ext4ImageSpec spec{};
        spec.total_blocks = 48u;
        spec.inodes_per_group = 32u;
        const u32 h = CreateExt4Disk(spec);
        HostDisk& d = g_disks[h];
        auto probed = Ext4Probe(h);
        EXPECT_TRUE(probed.has_value());
        Volume* v = Ext4VolumeByIndexMutable(probed.value());
        EXPECT_TRUE(v != nullptr);

        const u32 parent_inode_write = mkdir_total_writes - 1u;
        d.write_calls = 0u;
        d.fail_write_at_call = parent_inode_write;
        d.fail_write_at_call_2 = parent_inode_write + 1u;
        u32 dir_ino = 0u;
        auto res = Ext4Mkdir(*v, 2u, "rbdir", &dir_ino);
        d.fail_write_at_call = 0xFFFFFFFFu;
        d.fail_write_at_call_2 = 0xFFFFFFFFu;

        EXPECT_FALSE(res.has_value());
        EXPECT_EQ(res.error(), duetos::core::ErrorCode::IoError);

        InodeInfo root_ino{};
        EXPECT_TRUE(Ext4ReadInode(*v, 2u, &root_ino).has_value());
        Ext4DirEntry orphan_de{};
        EXPECT_TRUE(Ext4FindInDir(*v, root_ino, "rbdir", &orphan_de).has_value());
        EXPECT_TRUE(orphan_de.inode > 3u);

        u32 fresh_ino = 0u;
        EXPECT_TRUE(Ext4CreateFile(*v, 2u, "fresh.txt", 0x01A4u, &fresh_ino).has_value());
        EXPECT_TRUE(fresh_ino != orphan_de.inode);
    }

    // Overflow-safe Ext4TruncateFile near UINT64_MAX under LARGE_FILE.
    {
        ResetHostEnv();
        Ext4ImageSpec spec{};
        spec.total_blocks = 48u;
        spec.inodes_per_group = 32u;
        spec.feature_ro_compat = kFeatureRoCompatLargeFile;
        const u32 h = CreateExt4Disk(spec);
        auto probed = Ext4Probe(h);
        EXPECT_TRUE(probed.has_value());
        Volume* v = Ext4VolumeByIndexMutable(probed.value());
        EXPECT_TRUE(v != nullptr);

        u32 big_ino = 0u;
        EXPECT_TRUE(Ext4CreateFile(*v, 2u, "huge.bin", 0x01A4u, &big_ino).has_value());
        constexpr u64 kNearMax1 = ~0ull - 10u;
        constexpr u64 kNearMax2 = ~0ull - 20u;
        EXPECT_TRUE(Ext4TruncateFile(*v, big_ino, kNearMax1).has_value());
        EXPECT_TRUE(Ext4TruncateFile(*v, big_ino, kNearMax2).has_value());
        InodeInfo info{};
        EXPECT_TRUE(Ext4ReadInode(*v, big_ino, &info).has_value());
        EXPECT_EQ(info.size_bytes, kNearMax2);
    }
}

} // namespace

// ============================================================================
// Minimal kernel symbol stubs for linking real kernel/fs/ext4.cpp on host
// ============================================================================

namespace duetos::arch
{
void SerialWrite(const char* text)
{
    if (g_collect_serial)
        g_serial_log += text;
}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
const char* ErrorCodeName(ErrorCode)
{
    return "err";
}
void SerialWriteInodeMode(u64) {}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWithString(LogLevel, LogArea, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

namespace duetos::sched
{
struct Task;
struct Mutex;
Task* CurrentTask()
{
    return nullptr;
}
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return g_disk_count;
}

const char* BlockDeviceName(u32 handle)
{
    if (handle >= g_disk_count || !g_disks[handle].active)
        return "<invalid>";
    return g_disks[handle].name;
}

u32 BlockDeviceSectorSize(u32 handle)
{
    if (handle >= g_disk_count || !g_disks[handle].active)
        return 0u;
    return g_disks[handle].sector_size;
}

u64 BlockDeviceSectorCount(u32 handle)
{
    if (handle >= g_disk_count || !g_disks[handle].active)
        return 0u;
    return g_disks[handle].sector_count;
}

bool BlockDeviceIsWritable(u32 handle)
{
    if (handle >= g_disk_count || !g_disks[handle].active)
        return false;
    return g_disks[handle].writable;
}

i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle >= g_disk_count || !g_disks[handle].active || buf == nullptr)
        return -1;
    CheckDmaBufferNotOnStack(buf);
    const HostDisk& d = g_disks[handle];
    if (count == 0u || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    if (d.fail_read_lba >= lba && d.fail_read_lba - lba < count)
        return -1;
    const std::size_t bytes = static_cast<std::size_t>(count) * d.sector_size;
    std::memcpy(buf, &d.bytes[static_cast<std::size_t>(lba) * d.sector_size], bytes);
    return 0;
}

i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle >= g_disk_count || !g_disks[handle].active || buf == nullptr)
        return -1;
    CheckDmaBufferNotOnStack(buf);
    HostDisk& d = g_disks[handle];
    if (!d.writable || count == 0u || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    if (d.write_calls == d.fail_write_at_call || d.write_calls == d.fail_write_at_call_2)
    {
        ++d.write_calls;
        return -1;
    }
    ++d.write_calls;
    const std::size_t bytes = static_cast<std::size_t>(count) * d.sector_size;
    std::memcpy(&d.bytes[static_cast<std::size_t>(lba) * d.sector_size], buf, bytes);
    return 0;
}

i32 BlockDeviceFlush(u32 handle)
{
    if (handle >= g_disk_count || !g_disks[handle].active)
        return -1;
    ++g_disks[handle].flush_count;
    return 0;
}

void BlockOwnedRegionAdd(u32 handle, u64 first_lba, u64 count, const char* tag)
{
    g_owned_regions.push_back(OwnedRegionRecord{handle, first_lba, count, tag});
}

u32 BlockDeviceGeneration(u32 handle)
{
    return handle < g_disk_count ? g_disks[handle].generation : 0u;
}

// As drivers/storage/block.cpp: expected generation 0 is refused, not "any".
i32 BlockDeviceReadForGeneration(u32 handle, u32 expected, u64 lba, u32 count, void* buf)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return -1;
    return BlockDeviceRead(handle, lba, count, buf);
}

i32 BlockDeviceWriteForGeneration(u32 handle, u32 expected, u64 lba, u32 count, const void* buf)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return -1;
    return BlockDeviceWrite(handle, lba, count, buf);
}

i32 BlockDeviceFlushForGeneration(u32 handle, u32 expected)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return -1;
    return BlockDeviceFlush(handle);
}

bool BlockOwnedRegionAddForGeneration(u32 handle, u32 expected, u64 first_lba, u64 count, const char* tag)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return false;
    BlockOwnedRegionAdd(handle, first_lba, count, tag);
    return true;
}

} // namespace duetos::drivers::storage

// Fix A3: an inode freed (by another OS: the driver has no unlink) and
// reallocated by Ext4CreateFile gets a new i_generation, and the page-cache
// identity carries it, so a mapping of the old file never aliases the new.
void TestReusedInodeGenerationDoesNotAlias()
{
    ResetHostEnv();
    Ext4ImageSpec spec{};
    spec.total_blocks = 48u;
    spec.inodes_per_group = 32u;
    u32 imap_blk = 0u;
    const u32 h = CreateExt4Disk(spec, nullptr, nullptr, nullptr, &imap_blk);
    HostDisk& d = g_disks[h];
    auto probed = Ext4Probe(h);
    EXPECT_TRUE(probed.has_value());
    Volume* v = Ext4VolumeByIndexMutable(probed.value());
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    u32 old_ino = 0u;
    EXPECT_TRUE(Ext4CreateFile(*v, 2u, "one.txt", 0x01A4u, &old_ino).has_value());
    InodeInfo old_info{};
    EXPECT_TRUE(Ext4ReadInode(*v, old_ino, &old_info).has_value());

    // Free the inode on disk the way another OS's unlink leaves it: bitmap
    // bit clear, the old inode record (and its generation) still in place.
    u8* imap = &d.bytes[static_cast<std::size_t>(imap_blk) * spec.block_size];
    const u32 bit = old_ino - 1u;
    imap[bit >> 3u] = static_cast<u8>(imap[bit >> 3u] & static_cast<u8>(~(1u << (bit & 7u))));

    u32 new_ino = 0u;
    EXPECT_TRUE(Ext4CreateFile(*v, 2u, "two.txt", 0x01A4u, &new_ino).has_value());
    EXPECT_EQ(new_ino, old_ino); // the inode number was reused
    InodeInfo new_info{};
    EXPECT_TRUE(Ext4ReadInode(*v, new_ino, &new_info).has_value());

    const u64 old_gen = a3probe::InodeGenerationOf(old_info);
    const u64 new_gen = a3probe::InodeGenerationOf(new_info);
    EXPECT_TRUE(new_gen != 0u);
    EXPECT_TRUE(new_gen != old_gen);
    EXPECT_FALSE(a3probe::IdEq(a3probe::Ext4Id(h, old_ino, old_gen), a3probe::Ext4Id(h, new_ino, new_gen)));
    // Rewriting the inode (a write extends the file) keeps the generation.
    u8 payload[64];
    std::memset(payload, 0x42, sizeof(payload));
    u64 wr = 0u;
    EXPECT_TRUE(Ext4WriteFile(*v, new_ino, 0u, payload, sizeof(payload), &wr).has_value());
    InodeInfo after_write{};
    EXPECT_TRUE(Ext4ReadInode(*v, new_ino, &after_write).has_value());
    EXPECT_EQ(a3probe::InodeGenerationOf(after_write), new_gen);
}

// Byte offset of inode `ino`'s record in a CreateExt4Disk image (inode table
// starts at block first_data + 4; one block group).
std::size_t InodeRecordOffset(const Ext4ImageSpec& spec, u32 ino)
{
    const u32 first_data = (spec.block_size == 1024u) ? 1u : 0u;
    const u32 itbl_blk = first_data + 4u;
    return static_cast<std::size_t>(itbl_blk) * spec.block_size + static_cast<std::size_t>(ino - 1u) * spec.inode_size;
}

u64 FirstSectorOfBlock(const Ext4ImageSpec& spec, u32 blk)
{
    return (static_cast<u64>(blk) * spec.block_size) / spec.sector_size;
}

// B9: a block map that cannot be read (extent index node or indirect block
// read failure) fails the read with IoError; it is never reported as a hole
// and zero-filled. A genuine hole still reads as zeroes.
void TestUnreadableBlockMapIsIoError()
{
    // ---- depth-1 extent tree: i_block holds one index -> node_blk -> leaf.
    {
        ResetHostEnv();
        Ext4ImageSpec spec{};
        u32 seed_blk = 0u;
        const u32 h = CreateExt4Disk(spec, nullptr, &seed_blk);
        HostDisk& d = g_disks[h];
        const u32 bs = spec.block_size;
        const u32 node_blk = spec.total_blocks - 1u;
        u8* ib = &d.bytes[InodeRecordOffset(spec, 3u) + 0x28u];
        std::memset(ib, 0, 60u);
        StoreLe16(ib + 0u, 0xF30Au);
        StoreLe16(ib + 2u, 1u);        // entries
        StoreLe16(ib + 4u, 4u);        // max
        StoreLe16(ib + 6u, 1u);        // depth 1
        StoreLe32(ib + 12u, 0u);       // ei_block
        StoreLe32(ib + 16u, node_blk); // ei_leaf_lo
        u8* node = &d.bytes[static_cast<std::size_t>(node_blk) * bs];
        std::memset(node, 0, bs);
        StoreLe16(node + 0u, 0xF30Au);
        StoreLe16(node + 2u, 1u);
        StoreLe16(node + 4u, static_cast<u16>((bs - 12u) / 12u));
        StoreLe16(node + 6u, 0u);
        StoreLe32(node + 12u, 0u);       // ee_block
        StoreLe16(node + 16u, 1u);       // ee_len
        StoreLe32(node + 20u, seed_blk); // ee_start_lo

        auto probed = Ext4Probe(h);
        EXPECT_TRUE(probed.has_value());
        const Volume* v = Ext4VolumeByHandle(h);
        EXPECT_TRUE(v != nullptr);
        if (v == nullptr)
            return;
        InodeInfo ino{};
        EXPECT_TRUE(Ext4ReadInode(*v, 3u, &ino).has_value());
        u8 buf[16] = {};
        u64 got = 0u;
        EXPECT_TRUE(Ext4ReadFile(*v, ino, 0u, buf, sizeof(buf), &got).has_value());
        EXPECT_EQ(got, 9u);
        EXPECT_TRUE(std::memcmp(buf, "SEED-DATA", 9u) == 0);

        d.fail_read_lba = FirstSectorOfBlock(spec, node_blk);
        std::memset(buf, 0xAA, sizeof(buf));
        got = 0u;
        auto r = Ext4ReadFile(*v, ino, 0u, buf, sizeof(buf), &got);
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_TRUE(r.error() == duetos::core::ErrorCode::IoError);
        EXPECT_EQ(got, 0u);
    }

    // ---- classic indirect map: logical 12 goes through i_block[12].
    {
        ResetHostEnv();
        Ext4ImageSpec spec{};
        u32 seed_blk = 0u;
        const u32 h = CreateExt4Disk(spec, nullptr, &seed_blk);
        HostDisk& d = g_disks[h];
        const u32 bs = spec.block_size;
        const u32 ind_blk = spec.total_blocks - 1u;
        u8* rec = &d.bytes[InodeRecordOffset(spec, 3u)];
        StoreLe32(rec + 0x04u, 13u * bs); // size: 12 hole blocks + 1 indirect-mapped block
        StoreLe32(rec + 0x20u, 0u);       // no EXTENTS flag: classic block map
        std::memset(rec + 0x28u, 0, 60u);
        StoreLe32(rec + 0x28u + 12u * 4u, ind_blk);
        u8* ind = &d.bytes[static_cast<std::size_t>(ind_blk) * bs];
        std::memset(ind, 0, bs);
        StoreLe32(ind, seed_blk);

        auto probed = Ext4Probe(h);
        EXPECT_TRUE(probed.has_value());
        const Volume* v = Ext4VolumeByHandle(h);
        EXPECT_TRUE(v != nullptr);
        if (v == nullptr)
            return;
        InodeInfo ino{};
        EXPECT_TRUE(Ext4ReadInode(*v, 3u, &ino).has_value());
        EXPECT_FALSE(ino.uses_extents);
        u8 buf[16] = {};
        u64 got = 0u;
        EXPECT_TRUE(Ext4ReadFile(*v, ino, 12u * bs, buf, 9u, &got).has_value());
        EXPECT_EQ(got, 9u);
        EXPECT_TRUE(std::memcmp(buf, "SEED-DATA", 9u) == 0);

        d.fail_read_lba = FirstSectorOfBlock(spec, ind_blk);
        // A direct-pointer hole never touches the indirect block: zeroes, success.
        std::memset(buf, 0xAA, sizeof(buf));
        EXPECT_TRUE(Ext4ReadFile(*v, ino, 0u, buf, 9u, &got).has_value());
        EXPECT_EQ(got, 9u);
        bool all_zero = true;
        for (u32 i = 0u; i < 9u; ++i)
            all_zero = all_zero && buf[i] == 0u;
        EXPECT_TRUE(all_zero);
        // The indirect-mapped block's map is unreadable: IoError, not zeroes.
        got = 0u;
        auto r = Ext4ReadFile(*v, ino, 12u * bs, buf, 9u, &got);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(got, 0u);
    }
}

// U10 backend: Ext4ListDir enumerates every live entry (no "." / ".."),
// bounds the count by `cap`, and fails on an unreadable directory block.
void TestExt4ListDir()
{
    ResetHostEnv();
    Ext4ImageSpec spec{};
    spec.total_blocks = 128u;
    u32 root_blk = 0u;
    const u32 h = CreateExt4Disk(spec, &root_blk);
    auto probed = Ext4Probe(h);
    EXPECT_TRUE(probed.has_value());
    Volume* v = Ext4VolumeByIndexMutable(probed.value());
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;
    constexpr u32 kFiles = 20u;
    char names[kFiles][8] = {};
    for (u32 i = 0u; i < kFiles; ++i)
    {
        std::snprintf(names[i], sizeof(names[i]), "f%02u", static_cast<unsigned>(i));
        u32 ino = 0u;
        EXPECT_TRUE(Ext4CreateFile(*v, 2u, names[i], 0x01A4u, &ino).has_value());
    }
    u32 sub_ino = 0u;
    EXPECT_TRUE(Ext4Mkdir(*v, 2u, "sub", &sub_ino).has_value());

    InodeInfo root{};
    EXPECT_TRUE(Ext4ReadInode(*v, 2u, &root).has_value());
    std::vector<Ext4DirEntry> out(64u);
    u32 count = 0u;
    EXPECT_TRUE(Ext4ListDir(*v, root, out.data(), 64u, &count).has_value());
    EXPECT_EQ(count, kFiles + 2u); // seed.txt + f00..f19 + sub
    bool seen_seed = false;
    bool seen_sub = false;
    u32 seen_files = 0u;
    for (u32 i = 0u; i < count; ++i)
    {
        EXPECT_TRUE(std::strcmp(out[i].name, ".") != 0 && std::strcmp(out[i].name, "..") != 0);
        if (std::strcmp(out[i].name, "seed.txt") == 0)
            seen_seed = true;
        else if (std::strcmp(out[i].name, "sub") == 0)
            seen_sub = out[i].inode == sub_ino;
        else if (out[i].name[0] == 'f')
            ++seen_files;
    }
    EXPECT_TRUE(seen_seed);
    EXPECT_TRUE(seen_sub);
    EXPECT_EQ(seen_files, kFiles);

    // The empty subdirectory lists nothing ("." and ".." skipped).
    InodeInfo sub{};
    EXPECT_TRUE(Ext4ReadInode(*v, sub_ino, &sub).has_value());
    EXPECT_TRUE(Ext4ListDir(*v, sub, out.data(), 64u, &count).has_value());
    EXPECT_EQ(count, 0u);

    // A short buffer fills exactly `cap` (the caller's cue to grow).
    EXPECT_TRUE(Ext4ListDir(*v, root, out.data(), 5u, &count).has_value());
    EXPECT_EQ(count, 5u);

    // A regular file is not a directory.
    InodeInfo seed{};
    EXPECT_TRUE(Ext4ReadInode(*v, 3u, &seed).has_value());
    EXPECT_FALSE(Ext4ListDir(*v, seed, out.data(), 64u, &count).has_value());

    // An unreadable directory block is an error, never a short listing.
    g_disks[h].fail_read_lba = FirstSectorOfBlock(spec, root_blk);
    EXPECT_FALSE(Ext4ListDir(*v, root, out.data(), 64u, &count).has_value());
    g_disks[h].fail_read_lba = ~u64{0};
}

// A block handle is a slot number: once the disk behind it was replaced, the
// volume must neither read nor write the new one, whatever is on it.
void TestVolumeStopsAfterDeviceSwap()
{
    ResetHostEnv();
    Ext4ImageSpec spec{};
    spec.total_blocks = 48u;
    spec.inodes_per_group = 32u;
    const u32 h = CreateExt4Disk(spec, nullptr, nullptr, nullptr, nullptr);
    auto probed = Ext4Probe(h);
    EXPECT_TRUE(probed.has_value());
    Volume* v = Ext4VolumeByIndexMutable(probed.value());
    EXPECT_TRUE(v != nullptr && Ext4IsWritable(*v));
    if (v == nullptr)
        return;
    u32 ino = 0u;
    u64 done = 0u;
    u8 payload[64];
    std::memset(payload, 0x42, sizeof(payload));
    EXPECT_TRUE(Ext4CreateFile(*v, 2u, "one.txt", 0x01A4u, &ino).has_value());
    EXPECT_TRUE(Ext4WriteFile(*v, ino, 0u, payload, sizeof(payload), &done).has_value());
    InodeInfo info{};
    EXPECT_TRUE(Ext4ReadInode(*v, ino, &info).has_value());

    HostDisk& d = g_disks[h];
    ++d.generation;
    const std::vector<u8> new_disk = d.bytes;
    const u32 writes = d.write_calls;
    const u32 flushes = d.flush_count;
    u8 back[64] = {};
    EXPECT_FALSE(Ext4ReadFile(*v, info, 0u, back, sizeof(back), &done).has_value());
    EXPECT_FALSE(Ext4ReadInode(*v, ino, &info).has_value());
    EXPECT_FALSE(Ext4WriteFile(*v, ino, 0u, payload, sizeof(payload), &done).has_value());
    EXPECT_FALSE(Ext4CreateFile(*v, 2u, "two.txt", 0x01A4u, &ino).has_value());
    EXPECT_EQ(d.write_calls, writes);
    EXPECT_EQ(d.flush_count, flushes);
    EXPECT_TRUE(d.bytes == new_disk);
}

// A directory inode whose size claims millions of blocks behind its one real
// block: an insert must not walk them all as holes (with the volume lock held),
// nor put the entry at a block that no lookup ever reads.
void TestOversizedDirectoryRefusesInsert()
{
    ResetHostEnv();
    Ext4ImageSpec spec{};
    const u32 h = CreateExt4Disk(spec);
    HostDisk& d = g_disks[h];
    auto probed = Ext4Probe(h);
    EXPECT_TRUE(probed.has_value());
    Volume* v = probed.has_value() ? Ext4VolumeByIndexMutable(probed.value()) : nullptr;
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    // Fill the root's block, so that the insert has to look further.
    char nm[101];
    std::memset(nm, 'n', sizeof(nm));
    nm[100] = '\0';
    InodeInfo root{};
    u32 ino = 0u;
    for (char c = 'a'; c <= 'z'; ++c)
    {
        nm[0] = c;
        EXPECT_TRUE(Ext4CreateFile(*v, 2u, nm, 0x01A4u, &ino).has_value());
        EXPECT_TRUE(Ext4ReadInode(*v, 2u, &root).has_value());
        if (root.size_bytes > spec.block_size)
            break;
    }
    EXPECT_EQ(root.size_bytes, 2ull * spec.block_size);

    u8* const rec = &d.bytes[InodeRecordOffset(spec, 2u)];
    StoreLe32(rec + 4u, 0xFFFFFC00u);    // i_size: 4194303 blocks
    StoreLe16(rec + 40u + 2u, 1u);       // one extent ...
    StoreLe16(rec + 40u + 12u + 4u, 1u); // ... of one block; the rest are holes
    const std::vector<u8> damaged = d.bytes;
    nm[0] = '0';
    const auto made = Ext4CreateFile(*v, 2u, nm, 0x01A4u, &ino);
    EXPECT_FALSE(made.has_value());
    EXPECT_TRUE(d.bytes == damaged); // no inode or block leaked
    EXPECT_FALSE(Ext4Mkdir(*v, 2u, nm, &ino).has_value());
    EXPECT_TRUE(d.bytes == damaged);
}

// The superblock says how many block groups there are, and an allocation walks
// all of them with the volume lock held. A volume is writable only when its
// group layout is one the format allows and its blocks exist on the device.
void TestWritableNeedsRealGroupGeometry()
{
    struct Case
    {
        u32 blocks_per_group;
        u32 inodes_per_group;
        u32 block_count; // 0 = what the device holds
        bool writable;
    };
    for (const u32 bs : {1024u, 4096u})
    {
        const Case cases[] = {
            {256u, 32u, 0u, true},
            {bs * 8u, 32u, 0u, true},
            {1u, 32u, 0u, false},
            {255u, 32u, 0u, false},
            {bs * 8u + 1u, 32u, 0u, false},
            {0xFFFFFFFFu, 32u, 0u, false},
            {8192u, bs * 8u + 1u, 0u, false},
            {8192u, 0xFFFFFFFFu, 0u, false},
            {8192u, 32u, 65u, false},
            {8192u, 32u, 0xFFFFFFFFu, false},
            {1u, 32u, 0xFFFFFFFFu, false},
        };
        for (const Case& c : cases)
        {
            ResetHostEnv();
            Ext4ImageSpec spec{};
            spec.block_size = bs;
            const u32 h = CreateExt4Disk(spec);
            HostDisk& d = g_disks[h];
            u8* const sb = &d.bytes[1024u];
            StoreLe32(sb + 0x20u, c.blocks_per_group);
            StoreLe32(sb + 0x28u, c.inodes_per_group);
            if (c.block_count != 0u)
                StoreLe32(sb + 0x04u, c.block_count);
            const std::vector<u8> before = d.bytes;
            auto probed = Ext4Probe(h);
            EXPECT_TRUE(probed.has_value()); // still readable
            Volume* v = probed.has_value() ? Ext4VolumeByIndexMutable(probed.value()) : nullptr;
            EXPECT_TRUE(v != nullptr);
            if (v == nullptr)
                return;
            EXPECT_EQ(Ext4IsWritable(*v), c.writable);
            EXPECT_EQ(HasOwnedRegionFor(h), c.writable);
            u32 ino = 0u;
            const auto made = Ext4CreateFile(*v, 2u, "x", 0x01A4u, &ino);
            EXPECT_EQ(made.has_value(), c.writable);
            if (!c.writable)
            {
                EXPECT_TRUE(!made.has_value() && made.error() == core::ErrorCode::PermissionDenied);
                EXPECT_TRUE(d.bytes == before);
            }
        }
    }
}

// Names and the label come from any disk that is plugged in. In the boot log
// they must not be able to start a line of their own or carry an escape.
void TestProbeLogHasNoRawDiskText()
{
    ResetHostEnv();
    Ext4ImageSpec spec{};
    spec.label = "DUET\x1B[2J\nroot";
    u32 root_blk = 0u;
    const u32 h = CreateExt4Disk(spec, &root_blk);
    HostDisk& d = g_disks[h];
    u8* const dir = &d.bytes[static_cast<std::size_t>(root_blk) * spec.block_size];
    u32 off = 24u; // after "." and ".."
    static constexpr char kName[] = "x\n[boot-report] result=pass\r\x1B\x7F\xC3";
    PutDirentAt(dir, off, 3u, kName, kFileTypeReg, static_cast<u16>(spec.block_size - 24u));

    g_serial_log.clear();
    g_collect_serial = true;
    auto probed = Ext4Probe(h);
    g_collect_serial = false;
    EXPECT_TRUE(probed.has_value());
    EXPECT_TRUE(g_serial_log.find("result=pass") != std::string::npos); // the name was printed
    bool at_line_start = true;
    std::size_t pos = 0u;
    for (const char c : g_serial_log)
    {
        const u8 b = static_cast<u8>(c);
        EXPECT_TRUE(b == '\n' || (b >= 0x20u && b <= 0x7Eu));
        if (at_line_start)
            EXPECT_TRUE(g_serial_log.compare(pos, 6u, "[ext4]") == 0);
        at_line_start = c == '\n';
        ++pos;
    }
    // The stored name keeps its bytes: only the log is filtered.
    Ext4DirEntry e{};
    InodeInfo root{};
    const Volume* v = Ext4VolumeByIndex(probed.has_value() ? probed.value() : 0u);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;
    EXPECT_TRUE(Ext4ReadInode(*v, 2u, &root).has_value());
    EXPECT_TRUE(Ext4FindInDir(*v, root, kName, &e).has_value());
}

int main()
{
    const u8 stack_top_anchor = 0u;
    g_main_stack_top = reinterpret_cast<std::uintptr_t>(&stack_top_anchor);

    TestBoundsAndGatePredicates();
    TestHtreeDepth0AndCollisionChainsAndDepth2();
    TestOwnershipGateAndForeignReadOnlyRefusal();
    TestWriteCreateMkdirTruncateOnGeometry(1024u);
    TestWriteCreateMkdirTruncateOnGeometry(4096u);
    TestIoErrorRollbackZeroLeak();
    TestReusedInodeGenerationDoesNotAlias();
    TestUnreadableBlockMapIsIoError();
    TestExt4ListDir();
    TestVolumeStopsAfterDeviceSwap();
    TestOversizedDirectoryRefusesInsert();
    TestWritableNeedsRealGroupGeometry();
    TestProbeLogHasNoRawDiskText();

    EXPECT_FALSE(g_dma_on_stack_detected);
    return duetos_host_test::finish_main("ext4_write_htree");
}
