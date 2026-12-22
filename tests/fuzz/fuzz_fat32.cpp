// DuetOS - FAT32 volume fuzz harness (parser, reader and writer).
//
// A USB stick or a disk image chooses every byte of the BPB, the FAT and the
// directory clusters. The harness mounts the image the way the kernel does:
// Fat32Probe for a volume that carries the DuetOS marker, otherwise the
// foreign read-only mount. It then lists, looks up and reads through the
// public API, and runs the input's operation script (host_shim/fuzz_disk.h)
// through the write side: create, append, truncate, rename, mkdir, delete on
// a volume whose FAT and directories are hostile.
//
// Fat32Shutdown() empties the volume registry, so every input starts clean.

#include "fs/fat32.h"
#include "fuzz_disk.h"
#include "fuzz_input.h"

#include <cstddef>
#include <cstdint>

namespace duetos::fuzz
{
const duetos::u8* g_fuzz_block_img = nullptr;
duetos::u64 g_fuzz_block_len = 0;
} // namespace duetos::fuzz

namespace
{
using namespace duetos::fs::fat32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kList = 8;
constexpr u32 kMaxOps = 12;
u8 g_buf[8192];

void ReadSide(const Volume* v)
{
    static DirEntry root[kList];
    const u32 n = Fat32ListDirByCluster(v, v->root_cluster, root, kList);
    FUZZ_ASSERT(n <= kList);
    for (u32 i = 0; i < n; ++i)
    {
        DirEntry hit{};
        (void)Fat32LookupPath(v, root[i].name, &hit);
        if ((root[i].attributes & 0x10u) != 0)
        {
            static DirEntry sub[kList];
            u32 got = 0;
            (void)Fat32ListDirByClusterChecked(v, root[i].first_cluster, sub, kList, &got);
            FUZZ_ASSERT(got <= kList);
            u64 next = 0;
            bool end = false;
            (void)Fat32ListDirWindow(v, root[i].first_cluster, got, sub, 2, &next, &end);
            continue;
        }
        const i64 r = Fat32ReadFile(v, &root[i], g_buf, sizeof(g_buf));
        FUZZ_ASSERT(r <= static_cast<i64>(sizeof(g_buf)));
        const i64 at = Fat32ReadAt(v, &root[i], root[i].size_bytes / 2u, g_buf, 700);
        FUZZ_ASSERT(at <= 700);
    }
}

void RunScript(const Volume* v, fuzzin::Cursor& ops)
{
    char path[fuzzdisk::kPathCap];
    char other[fuzzdisk::kPathCap];
    for (u32 i = 0; i < kMaxOps && ops.n != 0; ++i)
    {
        const u8 op = ops.U8();
        fuzzdisk::PickPath(ops, v->root_entries, v->root_entry_count, path);
        const u64 len = ops.U16() % sizeof(g_buf);
        switch (op % 10u)
        {
        case 0:
            (void)Fat32CreateAtPath(v, path, g_buf, len);
            break;
        case 1:
            (void)Fat32AppendAtPath(v, path, g_buf, len);
            break;
        case 2:
            (void)Fat32TruncateAtPath(v, path, len * 3u);
            break;
        case 3:
            (void)Fat32DeleteAtPath(v, path);
            break;
        case 4:
            (void)Fat32MkdirAtPath(v, path);
            break;
        case 5:
            (void)Fat32RmdirAtPath(v, path);
            break;
        case 6:
        case 7:
            fuzzdisk::PickPath(ops, v->root_entries, v->root_entry_count, other);
            if (op % 10u == 6u)
                (void)Fat32RenameAtPath(v, path, other);
            else
                (void)Fat32RenameAtPathOverwrite(v, path, other);
            break;
        case 8:
            (void)Fat32WriteAtPath(v, path, ops.U16(), g_buf, len % 1500u);
            break;
        default:
        {
            DirEntry e{};
            if (Fat32LookupPath(v, path, &e))
                (void)Fat32WriteInPlace(v, &e, ops.U8(), g_buf, len % 1500u);
            break;
        }
        }
    }
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Need at least a boot sector; cap to keep the FAT / dir
    // cluster walk bounded.
    if (size < 512 || size > (1u << 20))
        return 0;

    fuzzdisk::Disk disk(data, size);
    u32 idx = 0;
    if (Fat32Probe(0, &idx) || Fat32MountForeignReadOnly(0, &idx))
    {
        const Volume* v = Fat32Volume(idx);
        if (v != nullptr)
        {
            ReadSide(v);
            RunScript(v, disk.Ops());
            ReadSide(v);
        }
    }
    (void)Fat32Shutdown();
    return 0;
}
