// SPDX-License-Identifier: MIT
//
// Hosted ASan + UBSan test, lane d-rofs: `cat` on a file of an exFAT, ext4 or
// NTFS mount prints the whole file. Before, VfsCatNode had no arm for these
// backends, so cat answered "CAT: READ ERROR" for a file head could read.
//
// Lane n-rv-cat: the size cat reads up to is the one the file system claims,
// so every arm has to stop at Ctrl+C, and no arm may go on with the clusters
// of the first disk when another one is mounted into the same slot. fatcat and
// xxd end like cat when a pipe or drsh takes no more.

#include "host_test_helper.h"

#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/ntfs.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "shell/shell_internal.h"

#include <cstring>
#include <string>

using namespace duetos;

namespace
{
std::string g_console;
std::string g_body;      // file content every fake backend serves
u64 g_claimed = 0;       // size the metadata claims; zeros from g_body's end up to here
u64 g_swap_at = ~u64{0}; // the read at this offset finds another disk in the slot
u64 g_epoch = 7;         // exFAT mount epoch of the slot
u32 g_polls = 0;         // Ctrl+C checks made
u32 g_interrupt_at = 0;  // the check that finds Ctrl+C (0 = never pressed)
i32 g_exit = 0;
std::size_t g_capture_size = ~std::size_t{0}; // a pipe or drsh takes this much
constexpr std::size_t kRunaway = 4u << 20;    // printed characters that prove cat does not stop
u64 g_fail_at = ~u64{0};                      // reads at or past this offset fail
fs::ext4::Volume g_ext4{};
fs::ntfs::Volume g_ntfs{};

// The user swaps the stick between two reads: same slot, other disk.
void SwapDisk()
{
    g_swap_at = ~u64{0};
    g_body.assign(g_body.size(), 'Z');
    ++g_epoch;
    ++g_ext4.block_generation;
    ++g_ntfs.block_generation;
}

i64 Serve(u64 offset, void* out, u64 len)
{
    if (offset >= g_swap_at)
        SwapDisk();
    if (offset < g_claimed)
    {
        const u64 take = len < g_claimed - offset ? len : g_claimed - offset;
        std::memset(out, 0, static_cast<std::size_t>(take));
        if (offset < g_body.size())
            std::memcpy(out, g_body.data() + offset, g_body.size() - static_cast<std::size_t>(offset));
        return g_console.size() > kRunaway ? -1 : static_cast<i64>(take);
    }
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
void ConsoleWrite(const char* text)
{
    g_console += text;
}
void ConsoleWriteln(const char* line)
{
    g_console += line;
    g_console += '\n';
}
} // namespace

// shell_interrupt.cpp (test_shell_local_interrupt runs the real one).
bool duetos::core::shell::internal::ShellStopRequested()
{
    if (g_interrupt_at == 0 || ++g_polls < g_interrupt_at)
        return false;
    ConsoleWriteln("^C");
    g_exit = 130;
    return true;
}

namespace duetos::drivers::video
{
bool ConsoleCaptureFull()
{
    return g_console.size() >= g_capture_size;
}
} // namespace duetos::drivers::video

namespace duetos::drivers::storage
{
// A device large enough for every claimed size here.
u32 BlockDeviceSectorSize(u32)
{
    return 512;
}
u64 BlockDeviceSectorCount(u32)
{
    return 1u << 20;
}
} // namespace duetos::drivers::storage

namespace duetos::fs::exfat
{
bool ExfatVolumeInfo(u32, u64, VolumeInfo* out)
{
    *out = {};
    return true;
}
} // namespace duetos::fs::exfat

namespace duetos::fs
{
i64 RamVolRead(const char*, u64 offset, void* out, u64 len)
{
    return Serve(offset, out, len);
}
namespace fat32
{
Volume g_fat{};
const Volume* Fat32Volume(u32 index)
{
    return index == 1u ? &g_fat : nullptr;
}
u32 Fat32VolumeCount()
{
    return 2;
}
bool Fat32FindInRootCopy(const Volume*, const char*, DirEntry*)
{
    return true;
}
bool Fat32ReadFileStream(const Volume*, const DirEntry*, ReadChunkCb cb, void* ctx)
{
    static u8 cluster[4096];
    for (u64 off = 0;;)
    {
        const i64 got = Serve(off, cluster, sizeof(cluster));
        if (got < 0)
            return false;
        if (got == 0 || !cb(cluster, static_cast<u64>(got), ctx))
            return true;
        off += static_cast<u64>(got);
    }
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
i64 ExfatReadAtPinned(u32 index, u64 expected_epoch, const DirEntry*, u64 offset, void* out, u64 len)
{
    if (offset >= g_swap_at)
        SwapDisk();
    return index == 1u && expected_epoch == g_epoch ? Serve(offset, out, len) : -1;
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

extern "C" u32 duetfs_read_file(const fs::duetfs::Device*, u32, u32 offset, void* out, usize len, usize* got)
{
    const i64 n = Serve(offset, out, len);
    if (n < 0)
        return fs::duetfs::kStatusIo;
    *got = static_cast<usize>(n);
    return fs::duetfs::kStatusOk;
}

// The readers under cat: shared by the shell's translation units.
namespace duetos::core::shell::internal
{
#include "scf_stream_fat32.inc"
#include "scf_stream_fat32_file.inc"
#include "scf_stream_node.inc"
} // namespace duetos::core::shell::internal

namespace
{
using duetos::core::shell::internal::ShellReadStatus;
using duetos::core::shell::internal::ShellStreamFat32;
using duetos::core::shell::internal::VfsStreamNode;
#include "scf_vfs_cat_node.inc"

bool ShellRequireFsRead(const char*)
{
    return true;
}
bool ParseU64Str(const char* s, u64* out)
{
    *out = static_cast<u64>(s[0] - '0');
    return true;
}
#include "scf_cmd_fatcat.inc"
#include "scf_xxd_rows.inc"
; // the span ends with the declaration of XxdChunkCb
#include "scf_xxd_chunk.inc"

void CheckBackend(fs::VfsBackend backend, const char* name)
{
    static fs::VfsNode n{};
    n = fs::VfsNode{};
    n.backend = backend;
    n.exfat_volume_idx = 1u;
    n.expected_mount_incarnation = g_epoch;
    n.expected_block_generation = g_ext4.block_generation;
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

fs::VfsNode& Node(fs::VfsBackend backend)
{
    static fs::VfsNode n{};
    n = fs::VfsNode{};
    n.backend = backend;
    n.fat32_volume_idx = 1u;
    n.exfat_volume_idx = 1u;
    n.expected_mount_incarnation = g_epoch;
    n.expected_block_generation = g_ext4.block_generation;
    n.ext4_block_handle = 1u;
    n.ntfs_block_handle = 1u;
    g_fail_at = ~u64{0};
    g_swap_at = ~u64{0};
    g_console.clear();
    g_polls = 0;
    g_interrupt_at = 0;
    g_exit = 0;
    return n;
}

// Three bytes on the disk, a size of 2^50 in the metadata (exFAT DataLength
// past ValidDataLength, a sparse ext4 file, an NTFS initialized_size): the
// driver serves zeros without reading the device. Ctrl+C ends it.
void CheckInterrupt(fs::VfsBackend backend, const char* name)
{
    std::printf("  interrupt: %s\n", name);
    g_body = "abc";
    g_claimed = u64{1} << 50;
    for (const u32 at : {1u, 5u})
    {
        fs::VfsNode& n = Node(backend);
        g_interrupt_at = at;
        EXPECT_TRUE(VfsCatNode(n)); // stopped, not a read error
        EXPECT_TRUE(g_console.size() < 64u * 1024u);
        EXPECT_TRUE(g_console.size() >= 3u && g_console.compare(g_console.size() - 3u, 3u, "^C\n") == 0);
        EXPECT_EQ(g_exit, 130);
    }
    // Into a pipe, `$(...)` or drsh, where nobody can press it: cat ends when
    // the buffer takes no more.
    fs::VfsNode& n = Node(backend);
    g_capture_size = 5000;
    EXPECT_TRUE(VfsCatNode(n));
    EXPECT_TRUE(g_console.size() < 5000u + 4096u + 2u);
    g_capture_size = ~std::size_t{0};
    g_claimed = 0;
}

// The stick is swapped while cat prints and the slot is mounted again: a read
// error, and not one byte of the other disk.
void CheckSwappedDisk(fs::VfsBackend backend, const char* name)
{
    std::printf("  swapped disk: %s\n", name);
    for (const u64 at : {u64{512}, u64{1024}})
    {
        g_body.assign(3000, 'a');
        fs::VfsNode& n = Node(backend);
        g_swap_at = at;
        EXPECT_FALSE(VfsCatNode(n));
        EXPECT_TRUE(g_console == std::string(static_cast<std::size_t>(at), 'a'));
    }
    // Before the first read: the lookup still found the first disk.
    fs::VfsNode& n = Node(backend);
    SwapDisk();
    EXPECT_FALSE(VfsCatNode(n));
    EXPECT_TRUE(g_console.empty());
}

// fatcat and xxd into a pipe or drsh: the largest FAT32 file is 4 GiB.
void CheckOtherPrintersEndWithTheCapture()
{
    char cmd[] = "fatcat";
    char vol[] = "1";
    char name[] = "BIG";
    char* argv[] = {cmd, vol, name};
    Node(fs::VfsBackend::Fat32);
    g_body = "abc";
    g_claimed = u64{1} << 50;
    g_capture_size = 5000;
    CmdFatcat(3, argv);
    EXPECT_TRUE(g_console.size() < 5000u + 4096u + 2u);
    Node(fs::VfsBackend::Fat32);
    XxdStreamCtx s{};
    bool stopped = false;
    EXPECT_TRUE(ShellStreamFat32(nullptr, nullptr, &XxdChunkCb, &s, &stopped));
    EXPECT_FALSE(stopped);
    EXPECT_TRUE(g_console.size() < 5000u + 256u * 80u);
    g_capture_size = ~std::size_t{0};
    g_claimed = 0;

    // To the screen the whole file, on a row of its own.
    Node(fs::VfsBackend::Fat32);
    g_body.assign(9000, 'x');
    CmdFatcat(3, argv);
    EXPECT_TRUE(g_console == g_body + "\n");
}
} // namespace

int main()
{
    g_ext4.block_handle = 1u;
    g_ext4.block_generation = 3u;
    g_ntfs.block_handle = 1u;
    g_ntfs.block_generation = 3u;
    CheckInterrupt(fs::VfsBackend::RamVol, "ramvol");
    CheckInterrupt(fs::VfsBackend::Fat32, "fat32");
    CheckInterrupt(fs::VfsBackend::DuetFs, "duetfs");
    CheckInterrupt(fs::VfsBackend::Exfat, "exfat");
    CheckInterrupt(fs::VfsBackend::Ext4, "ext4");
    CheckInterrupt(fs::VfsBackend::Ntfs, "ntfs");
    CheckSwappedDisk(fs::VfsBackend::Exfat, "exfat");
    CheckSwappedDisk(fs::VfsBackend::Ext4, "ext4");
    CheckSwappedDisk(fs::VfsBackend::Ntfs, "ntfs");
    CheckBackend(fs::VfsBackend::Exfat, "exfat");
    CheckBackend(fs::VfsBackend::Ext4, "ext4");
    CheckBackend(fs::VfsBackend::Ntfs, "ntfs");
    CheckOtherPrintersEndWithTheCapture();
    return ::duetos_host_test::finish_main("shell_cat_foreign_rofs");
}
