// SPDX-License-Identifier: MIT
//
// Hosted ASan + UBSan test, lane d-rofs: `cat` on a file of an exFAT, ext4 or
// NTFS mount prints the whole file. Before, VfsCatNode had no arm for these
// backends, so cat answered "CAT: READ ERROR" for a file head could read.

#include "host_test_helper.h"

#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/ntfs.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"

#include <cstring>
#include <string>

using namespace duetos;

namespace
{
std::string g_console;
std::string g_body;          // file content every fake backend serves
u64 g_fail_at = ~u64{0};     // reads at or past this offset fail
fs::exfat::Volume g_exfat{}; // only the addresses matter
fs::ext4::Volume g_ext4{};
fs::ntfs::Volume g_ntfs{};

i64 Serve(u64 offset, void* out, u64 len)
{
    if (offset >= g_fail_at)
        return -1;
    if (offset >= g_body.size())
        return 0;
    const u64 left = g_body.size() - offset;
    const u64 take = len < left ? len : left;
    std::memcpy(out, g_body.data() + offset, static_cast<std::size_t>(take));
    return static_cast<i64>(take);
}

void ConsoleWriteChar(char c)
{
    g_console.push_back(c);
}
} // namespace

namespace duetos::fs
{
i64 RamVolRead(const char*, u64 offset, void* out, u64 len)
{
    return Serve(offset, out, len);
}
namespace fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
bool Fat32ReadFileStream(const Volume*, const DirEntry*, ReadChunkCb, void*)
{
    return false;
}
} // namespace fat32
namespace duetfs
{
Device DeviceForMountHandleForGeneration(u32, u32)
{
    return Device{};
}
} // namespace duetfs
namespace exfat
{
const Volume* ExfatVolumeByIndex(u32 index)
{
    return index == 1u ? &g_exfat : nullptr;
}
i64 ExfatReadAt(const Volume*, const DirEntry*, u64 offset, void* out, u64 len)
{
    return Serve(offset, out, len);
}
} // namespace exfat
namespace ext4
{
const Volume* Ext4VolumeByHandle(u32 handle)
{
    return handle == 1u ? &g_ext4 : nullptr;
}
core::Result<void> Ext4ReadInode(const Volume&, u32, InodeInfo*)
{
    return {};
}
core::Result<void> Ext4ReadFile(const Volume&, const InodeInfo&, u64 offset, void* out, u64 len, u64* out_read)
{
    const i64 got = Serve(offset, out, len);
    if (got < 0)
        return core::Err{core::ErrorCode::IoError};
    *out_read = static_cast<u64>(got);
    return {};
}
} // namespace ext4
namespace ntfs
{
const Volume* NtfsVolumeByHandle(u32 handle)
{
    return handle == 1u ? &g_ntfs : nullptr;
}
core::Result<void> NtfsReadMftRecord(const Volume&, u64, u8*)
{
    return {};
}
core::Result<void> NtfsResolveData(const Volume&, const u8*, DataLocation* out)
{
    out->valid = true;
    return {};
}
core::Result<void> NtfsReadFile(const Volume&, const u8*, const DataLocation&, u64 offset, void* out, u64 len,
                                u64* out_read)
{
    const i64 got = Serve(offset, out, len);
    if (got < 0)
        return core::Err{core::ErrorCode::IoError};
    *out_read = static_cast<u64>(got);
    return {};
}
} // namespace ntfs
} // namespace duetos::fs

extern "C" u32 duetfs_read_file(const fs::duetfs::Device*, u32, u32, void*, usize, usize*)
{
    return fs::duetfs::kStatusIo;
}

namespace
{
#include "scf_vfs_cat_node.inc"

void CheckBackend(fs::VfsBackend backend, const char* name)
{
    static fs::VfsNode n{};
    n = fs::VfsNode{};
    n.backend = backend;
    n.exfat_volume_idx = 1u;
    n.ext4_block_handle = 1u;
    n.ntfs_block_handle = 1u;
    std::printf("  %s\n", name);

    g_fail_at = ~u64{0};
    g_body.clear();
    for (int i = 0; i < 3000; ++i) // several read chunks
        g_body.push_back(static_cast<char>('a' + i % 23));
    g_console.clear();
    EXPECT_TRUE(VfsCatNode(n));
    EXPECT_TRUE(g_console == g_body + "\n"); // cat always ends on a fresh row

    g_body = "line\n";
    g_console.clear();
    EXPECT_TRUE(VfsCatNode(n));
    EXPECT_TRUE(g_console == "line\n");

    g_body.clear();
    g_console.clear();
    EXPECT_TRUE(VfsCatNode(n));
    EXPECT_TRUE(g_console == "\n");

    g_body.assign(3000, 'x');
    g_fail_at = 1024;
    EXPECT_FALSE(VfsCatNode(n)); // a read error is never taken for the end

    n.exfat_volume_idx = 2u; // volume gone
    n.ext4_block_handle = 2u;
    n.ntfs_block_handle = 2u;
    EXPECT_FALSE(VfsCatNode(n));
}
} // namespace

int main()
{
    CheckBackend(fs::VfsBackend::Exfat, "exfat");
    CheckBackend(fs::VfsBackend::Ext4, "ext4");
    CheckBackend(fs::VfsBackend::Ntfs, "ntfs");
    return ::duetos_host_test::finish_main("shell_cat_foreign_rofs");
}
