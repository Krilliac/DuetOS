// DuetOS - NTFS volume fuzz harness (parser, reader and owned-volume writer).
//
// Two kinds of input:
//   >= 4096 bytes  a disk image (whole-sector prefix) plus an operation
//                  script (the rest), see host_shim/fuzz_disk.h.
//   <  4096 bytes  only a script. It runs on a fresh volume made by the
//                  kernel's own NtfsFormatOwnedForTest, and its "poke"
//                  operation damages that volume. A valid volume is what the
//                  index, runlist, $Bitmap and $LogFile code needs, and no
//                  mutated image keeps one for long.
//
// After every mount the read side runs: enumerate, find, resolve $DATA, read.
// Byte parsing lives in the instrumented `duetos_ntfs` Rust crate.

#include "fs/ntfs.h"
#include "fuzz_disk.h"
#include "fuzz_input.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace duetos::fuzz
{
const duetos::u8* g_fuzz_block_img = nullptr;
duetos::u64 g_fuzz_block_len = 0;
} // namespace duetos::fuzz

namespace
{
using namespace duetos::fs::ntfs;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kList = 8;
constexpr u32 kMaxOps = 48;
constexpr size_t kFreshBytes = 128 * 1024;
u8 g_buf[8192];

// One formatted volume, made once and copied for every script-only input.
const std::vector<u8>& FreshImage()
{
    static const std::vector<u8> image = []
    {
        std::vector<u8> img(kFreshBytes, 0);
        fuzzdisk::Disk disk(img.data(), img.size());
        FUZZ_ASSERT(static_cast<bool>(NtfsFormatOwnedForTest(0, kFreshBytes / 512u)));
        std::memcpy(img.data(), duetos::fuzz::g_fuzz_block_img, img.size());
        NtfsResetRegistry();
        return img;
    }();
    return image;
}

Volume* Mount()
{
    NtfsResetRegistry();
    const auto probed = NtfsProbe(0);
    // The registry owns the Volume; the write API takes it mutable.
    return probed ? const_cast<Volume*>(NtfsVolumeByIndex(probed.value())) : nullptr;
}

u32 ReadSide(const Volume& v, DirEntry* root)
{
    u32 count = 0;
    if (!NtfsEnumerateRoot(v, root, kList, &count))
        count = 0;
    FUZZ_ASSERT(count <= kList);
    for (u32 i = 0; i < count; ++i)
    {
        DirEntry found{};
        (void)NtfsFindInRoot(v, root[i].name, &found);
        if (root[i].is_directory)
        {
            static DirEntry sub[kList];
            u32 n = 0;
            (void)NtfsEnumerateDir(v, root[i].mft_reference, sub, kList, &n);
            FUZZ_ASSERT(n <= kList);
            continue;
        }
        // The read every caller outside the driver makes: by full reference.
        u64 nread = 0;
        u64 live_size = 0;
        if (NtfsReadByReference(v, root[i].mft_reference, root[i].sequence, 0, g_buf, sizeof(g_buf), &nread,
                                &live_size))
            FUZZ_ASSERT(nread <= sizeof(g_buf) && nread <= live_size);
        static u8 rec[kMaxMftRecordSize];
        DataLocation loc{};
        if (!NtfsReadMftRecord(v, root[i].mft_reference, rec) || !NtfsResolveData(v, rec, &loc))
            continue;
        (void)NtfsReadFile(v, rec, loc, 0, g_buf, sizeof(g_buf), &nread);
        FUZZ_ASSERT(nread <= sizeof(g_buf));
        (void)NtfsReadFile(v, rec, loc, loc.size_bytes / 2u, g_buf, 700, &nread);
        FUZZ_ASSERT(nread <= 700);
    }
    return count;
}

void RunScript(Volume* v, fuzzin::Cursor& ops)
{
    static DirEntry root[kList];
    u32 count = ReadSide(*v, root);
    char path[fuzzdisk::kPathCap];
    char path2[fuzzdisk::kPathCap];
    for (u32 i = 0; i < kMaxOps && ops.n != 0; ++i)
    {
        const u8 op = ops.U8() % 9u;
        if (op == 7u)
        {
            const u32 at = ops.U16() * 2u + (ops.U8() & 1u);
            fuzzdisk::Poke(at, ops.U8());
            continue;
        }
        if (op == 8u)
        {
            v = Mount();
            if (v == nullptr)
                return;
            count = ReadSide(*v, root);
            continue;
        }
        fuzzdisk::PickPath(ops, root, count, path);
        DirEntry e{};
        u64 out = 0;
        switch (op)
        {
        case 0:
        case 1:
            (void)NtfsCreateFile(*v, path, op == 1u, &out);
            break;
        case 2:
        {
            const u64 off = ops.U16();
            const u64 len = ops.U16() % sizeof(g_buf);
            if (NtfsLookupPath(*v, path, &e))
                (void)NtfsWriteFile(*v, e.mft_reference, off, g_buf, len, &out);
            break;
        }
        case 3:
        {
            const u64 len = ops.U16() % 1500u;
            if (NtfsLookupPath(*v, path, &e))
                (void)NtfsWriteFileNoHole(*v, e.mft_reference, 0, g_buf, len, &out);
            break;
        }
        case 4:
        {
            const u64 size = ops.U16();
            if (NtfsLookupPath(*v, path, &e))
                (void)NtfsTruncateFile(*v, e.mft_reference, size);
            break;
        }
        case 5:
            (void)NtfsDeleteFile(*v, path);
            break;
        default:
            fuzzdisk::PickPath(ops, root, count, path2);
            (void)NtfsRename(*v, path, path2);
            break;
        }
    }
    (void)ReadSide(*v, root);
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > (1u << 20))
        return 0;
    const bool script_only = size < 4096;
    const u8* const img = script_only ? FreshImage().data() : data;
    fuzzdisk::Disk disk(img, script_only ? kFreshBytes : size);
    fuzzin::Cursor script{data, size};
    Volume* const v = Mount();
    FUZZ_ASSERT(v != nullptr || !script_only);
    if (v != nullptr)
        RunScript(v, script_only ? script : disk.Ops());
    NtfsResetRegistry();
    return 0;
}
