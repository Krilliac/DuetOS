// DuetOS - ext4 volume fuzz harness (parser, reader and owned-volume writer).
//
// The input is a disk image (whole-sector prefix) plus an operation script
// (the remaining bytes, see host_shim/fuzz_disk.h). The harness mounts it,
// lists directories, reads files and symlinks, and runs the script through
// the write API. The driver itself refuses writes on a volume without the
// DuetOS marker; the generated seeds carry it. Byte parsing lives in the
// instrumented `duetos_ext4` Rust crate.

#include "fs/ext4.h"
#include "fuzz_disk.h"
#include "fuzz_input.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace duetos::fuzz
{
const duetos::u8* g_fuzz_block_img = nullptr;
duetos::u64 g_fuzz_block_len = 0;
} // namespace duetos::fuzz

namespace
{
using namespace duetos::fs::ext4;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kList = 8;
constexpr u32 kMaxOps = 32;
constexpr u32 kRootInode = 2;
u8 g_buf[8192];

void ReadInodeData(const Volume& v, const InodeInfo& ino)
{
    u64 got = 0;
    (void)Ext4ReadFile(v, ino, 0, g_buf, sizeof(g_buf), &got);
    FUZZ_ASSERT(got <= sizeof(g_buf));
    (void)Ext4ReadFile(v, ino, ino.size_bytes / 2u, g_buf, 700, &got);
    FUZZ_ASSERT(got <= 700);
    char sym[128] = {};
    u64 sym_len = 0;
    (void)Ext4ReadSymlink(v, ino, sym, sizeof(sym), &sym_len);
}

u32 ReadSide(const Volume& v, Ext4DirEntry* root)
{
    u32 count = 0;
    Ext4DirEntry hit{};
    (void)Ext4FindInRoot(v, "hello.txt", &hit);
    if (v.root_inode_valid && !Ext4ListDir(v, v.root_inode, root, kList, &count))
        count = 0;
    FUZZ_ASSERT(count <= kList);
    for (u32 i = 0; i < count; ++i)
    {
        InodeInfo ino{};
        (void)Ext4FindInRoot(v, root[i].name, &hit);
        if (!Ext4ReadInode(v, root[i].inode, &ino))
            continue;
        if ((ino.mode & kInodeModeMask) == kInodeModeDir)
        {
            static Ext4DirEntry sub[kList];
            u32 n = 0;
            (void)Ext4ListDir(v, ino, sub, kList, &n);
            FUZZ_ASSERT(n <= kList);
            (void)Ext4FindInDir(v, ino, "no such name", &hit);
        }
        ReadInodeData(v, ino);
    }
    return count;
}

Volume* Mount()
{
    Ext4ResetRegistry();
    const auto probed = Ext4Probe(0);
    return probed ? Ext4VolumeByIndexMutable(probed.value()) : nullptr;
}

void RunScript(Volume* v, fuzzin::Cursor& ops)
{
    static Ext4DirEntry root[kList];
    u32 count = ReadSide(*v, root);
    char name[fuzzdisk::kPathCap];
    for (u32 i = 0; i < kMaxOps && ops.n != 0; ++i)
    {
        const u8 op = ops.U8() % 7u;
        if (op == 5u)
        {
            const u32 at = ops.U16() * 2u + (ops.U8() & 1u);
            fuzzdisk::Poke(at, ops.U8());
            continue;
        }
        if (op == 6u)
        {
            v = Mount();
            if (v == nullptr)
                return;
            count = ReadSide(*v, root);
            continue;
        }
        // Low values: the root or an entry's inode. High ones: any number.
        const u8 sel = ops.U8();
        const u32 ino = (sel & 0x80u) != 0         ? sel & 0x7Fu
                        : (count != 0 && sel != 0) ? root[sel % count].inode
                                                   : kRootInode;
        u32 out_ino = 0;
        u64 written = 0;
        switch (op)
        {
        case 0:
        {
            const u64 off = ops.U16();
            (void)Ext4WriteFile(*v, ino, off, g_buf, ops.U16() % sizeof(g_buf), &written);
            FUZZ_ASSERT(written <= sizeof(g_buf));
            break;
        }
        case 1:
            fuzzdisk::PickPath(ops, root, count, name);
            (void)Ext4CreateFile(*v, ino, name, 0644, &out_ino);
            break;
        case 2:
            fuzzdisk::PickPath(ops, root, count, name);
            (void)Ext4Mkdir(*v, ino, name, &out_ino);
            break;
        case 3:
            (void)Ext4TruncateFile(*v, ino, ops.U16());
            break;
        default:
            count = ReadSide(*v, root);
            break;
        }
    }
    (void)ReadSide(*v, root);
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1536 || size > (1u << 20)) // need >= SB offset (1024) + 512
        return 0;
    fuzzdisk::Disk disk(data, size);
    Volume* const v = Mount();
    if (v != nullptr)
        RunScript(v, disk.Ops());
    Ext4ResetRegistry();
    return 0;
}
