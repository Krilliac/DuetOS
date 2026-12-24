/*
 * DuetOS — kernel shell: filesystem commands.
 *
 * Sibling TU of shell.cpp. Houses the coreutils-flavoured
 * commands that walk the layered shell namespace:
 *
 *   /tmp/...    writable tmpfs (shell-only synth backend)
 *   everything else  resolved through the cross-mount
 *                    `VfsResolve`: ramfs boot image, FAT32
 *                    disks at /disk/<idx> (legacy /fat alias),
 *                    and the native DuetFS "main drive"
 *
 * Commands moved here as one bucket because they share both the
 * mount-routing pattern and a small set of TU-private helpers
 * (ParseLineCount, SubstringPresent, LineCompare, FindWalk,
 * LsTmpDir). Hoisting the helpers as well as the commands keeps
 * the surface area declared in shell_internal.h limited to the
 * Cmd* entry points; helpers stay in this file's anon namespace.
 *
 * Cp / Mv / Wc / Head / Tail / Sort / Uniq / Grep / Find / Ls /
 * Cat / Touch / Rm / Echo. Any FS-adjacent command tightly tied
 * to the Dispatch path (Source, Repeat) stays in shell.cpp.
 */

#include "shell/shell_internal.h"
#include "shell/shell_fs_gate.h"

#include "drivers/storage/block.h"
#include "drivers/video/console.h"
#include "fs/duetfs.h"
#include "fs/duetfs_dir_page.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/mount.h"
#include "fs/ntfs.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"

namespace duetos::core::shell::internal
{

// Stream a resolved file to `sink`, every `VfsResolve` backend. The end of the
// file is not a limit: see the foreign volumes below.
ShellReadStatus VfsStreamNode(const duetos::fs::VfsNode& n, ShellSinkFn sink, void* ctx)
{
    using duetos::fs::VfsBackend;
    if (n.backend == VfsBackend::Ramfs)
    {
        const auto* node = n.ramfs;
        for (u64 off = 0; off < node->file_size;)
        {
            if (ShellStopRequested())
            {
                return ShellReadStatus::Stopped;
            }
            const u64 take = node->file_size - off < 512u ? node->file_size - off : 512u;
            if (!sink(node->file_bytes + off, take, ctx))
            {
                break;
            }
            off += take;
        }
        return ShellReadStatus::Ok;
    }
    if (n.backend == VfsBackend::RamVol)
    {
        // Small fixed stack buffer + offset loop — never size a
        // stack buffer by file size (the kstack-overflow class).
        u8 buf[256];
        for (u64 off = 0;;)
        {
            if (ShellStopRequested())
            {
                return ShellReadStatus::Stopped;
            }
            const duetos::i64 got = duetos::fs::RamVolRead(n.ramvol_path, off, buf, sizeof(buf));
            if (got < 0)
            {
                return ShellReadStatus::IoError;
            }
            if (got == 0 || !sink(buf, static_cast<u64>(got), ctx))
            {
                return ShellReadStatus::Ok;
            }
            off += static_cast<u64>(got);
        }
    }
    if (n.backend == VfsBackend::Fat32)
    {
        namespace fat = duetos::fs::fat32;
        const fat::Volume* v = fat::Fat32Volume(n.fat32_volume_idx);
        if (v == nullptr)
        {
            return ShellReadStatus::IoError;
        }
        return ShellStreamFat32File(v, &n.fat32_entry, sink, ctx);
    }
    if (n.backend == VfsBackend::DuetFs)
    {
        namespace df = duetos::fs::duetfs;
        const df::Device dev =
            df::DeviceForMountHandleForGeneration(n.duetfs_block_handle, n.expected_block_generation);
        u8 scratch[512];
        for (u32 off = 0;;)
        {
            if (ShellStopRequested())
            {
                return ShellReadStatus::Stopped;
            }
            duetos::usize got = 0;
            const u32 st = df::duetfs_read_file(&dev, n.duetfs_node_id, off, scratch, sizeof(scratch), &got);
            if (st != df::kStatusOk)
            {
                return ShellReadStatus::IoError;
            }
            // Only an empty read is the end: a short one is not.
            if (got == 0 || !sink(scratch, got, ctx))
            {
                return ShellReadStatus::Ok;
            }
            off += static_cast<u32>(got);
        }
    }
    if (n.backend != VfsBackend::Exfat && n.backend != VfsBackend::Ext4 && n.backend != VfsBackend::Ntfs)
    {
        return ShellReadStatus::IoError; // network shares have no streaming read here
    }

    // Foreign volumes: find the file once, then read it in small pieces. The
    // size is the one the metadata claims, checked against the device below.
    namespace exf = duetos::fs::exfat;
    namespace ext4 = duetos::fs::ext4;
    namespace ntfs = duetos::fs::ntfs;
    const ext4::Volume* ext4_vol = nullptr;
    const ntfs::Volume* ntfs_vol = nullptr;
    ext4::InodeInfo inode{};
    u64 ntfs_size = 0;
    if (n.backend == VfsBackend::Ext4)
    {
        ext4_vol = ext4::Ext4VolumeByHandle(n.ext4_block_handle);
        if (ext4_vol == nullptr || !ext4::Ext4ReadInode(*ext4_vol, n.ext4_inode, &inode))
        {
            return ShellReadStatus::IoError;
        }
    }
    else if (n.backend == VfsBackend::Ntfs)
    {
        ntfs_vol = ntfs::NtfsVolumeByHandle(n.ntfs_block_handle);
        if (ntfs_vol == nullptr || !ntfs::NtfsReadByReference(*ntfs_vol, n.ntfs_mft_reference, n.ntfs_sequence, 0,
                                                              nullptr, 0, nullptr, &ntfs_size))
        {
            return ShellReadStatus::IoError;
        }
    }
    // Refuse a claim the device cannot hold: the part never written is served
    // without a device access, so such a file has no practical end. The limit
    // is the device's own size, never a figure from its superblock.
    u32 device = 0;
    u64 claimed = 0;
    if (ext4_vol != nullptr)
    {
        device = n.ext4_block_handle;
        claimed = inode.size_bytes;
    }
    else if (ntfs_vol != nullptr)
    {
        device = n.ntfs_block_handle;
        claimed = ntfs_size;
    }
    else
    {
        exf::VolumeInfo info{};
        if (!exf::ExfatVolumeInfo(n.exfat_volume_idx, n.expected_mount_incarnation, &info))
        {
            return ShellReadStatus::IoError;
        }
        device = info.block_handle;
        claimed = n.exfat_entry.size_bytes;
    }
    const u32 sector = duetos::drivers::storage::BlockDeviceSectorSize(device);
    const u64 sectors = duetos::drivers::storage::BlockDeviceSectorCount(device);
    if (sector == 0)
    {
        return ShellReadStatus::IoError;
    }
    // Rounded up by division, so no product can overflow.
    if (claimed / sector + (claimed % sector != 0 ? 1u : 0u) > sectors)
    {
        return ShellReadStatus::TooBigForDevice;
    }
    u8 chunk[512];
    for (u64 off = 0;;)
    {
        if (ShellStopRequested())
        {
            return ShellReadStatus::Stopped;
        }
        u64 got = 0;
        bool ok = false;
        // Another disk may be mounted into the slot meanwhile. The driver
        // checks a transfer against the disk the slot holds then, not against
        // the one the file was found on, so that check is made here: by exFAT
        // under its lock, for the other two after the read and before anything
        // of it is handed on.
        if (ext4_vol != nullptr)
        {
            ok = static_cast<bool>(ext4::Ext4ReadFile(*ext4_vol, inode, off, chunk, sizeof(chunk), &got)) &&
                 ext4_vol->block_handle == n.ext4_block_handle &&
                 ext4_vol->block_generation == n.expected_block_generation;
        }
        else if (ntfs_vol != nullptr)
        {
            // By reference every time: the file can be truncated or deleted,
            // and its clusters given to another one, between two pieces.
            ok = static_cast<bool>(ntfs::NtfsReadByReference(*ntfs_vol, n.ntfs_mft_reference, n.ntfs_sequence, off,
                                                             chunk, sizeof(chunk), &got)) &&
                 ntfs_vol->block_handle == n.ntfs_block_handle &&
                 ntfs_vol->block_generation == n.expected_block_generation;
        }
        else
        {
            const duetos::i64 n_read = exf::ExfatReadAtPinned(n.exfat_volume_idx, n.expected_mount_incarnation,
                                                              &n.exfat_entry, off, chunk, sizeof(chunk));
            ok = n_read >= 0;
            got = ok ? static_cast<u64>(n_read) : 0;
        }
        if (!ok)
        {
            return ShellReadStatus::IoError;
        }
        if (got == 0 || !sink(chunk, got, ctx))
        {
            return ShellReadStatus::Ok;
        }
        off += got;
    }
}

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

// List the FAT32 directory at `cluster`. A cluster number means nothing on
// another volume, so a mount other than `incarnation` in the slot is an error.
// False = error; `*out_count` entries were still read before it.
bool ListFat32Dir(const duetos::fs::fat32::Volume* v, duetos::u64 incarnation, u32 cluster,
                  duetos::fs::fat32::DirEntry* out, u32 cap, u32* out_count)
{
    *out_count = 0;
    duetos::fs::fat32::Fat32PinnedVolumeGuard pin(v, duetos::drivers::storage::kBlockHandleInvalid, 0u, incarnation);
    return pin.Valid() && duetos::fs::fat32::Fat32ListDirByClusterChecked(v, cluster, out, cap, out_count);
}

// Parse an optional `-N` line count at argv[1]. Returns the
// parsed count (or default_n if no -N flag) and writes the
// path-arg index to `*path_idx_out`.
u32 ParseLineCount(u32 argc, char** argv, u32 default_n, u32* path_idx_out)
{
    if (argc >= 3 && argv[1][0] == '-')
    {
        u32 n = 0;
        for (u32 i = 1; argv[1][i] != '\0'; ++i)
        {
            if (argv[1][i] < '0' || argv[1][i] > '9')
            {
                n = default_n;
                break;
            }
            u64 wide = n;
            if (!AccumulateDigit(&wide, 10, static_cast<u64>(argv[1][i] - '0'), 0xFFFFFFFFull))
                wide = 0xFFFFFFFFull; // a line count: every line
            n = static_cast<u32>(wide);
        }
        *path_idx_out = 2;
        return (n == 0) ? default_n : n;
    }
    *path_idx_out = 1;
    return default_n;
}

// True iff `needle` is a substring of `haystack[0..hay_len)`.
// Case-sensitive — all our commands run in a mostly-uppercase
// world already, and a lowercase option is a one-flag extension
// for later.
bool SubstringPresent(const char* haystack, u32 hay_len, const char* needle)
{
    if (needle == nullptr || needle[0] == '\0')
    {
        return true; // empty needle matches every line (`grep "" x`)
    }
    u32 nlen = 0;
    while (needle[nlen] != '\0')
        ++nlen;
    if (nlen > hay_len)
    {
        return false;
    }
    for (u32 i = 0; i + nlen <= hay_len; ++i)
    {
        u32 j = 0;
        for (; j < nlen; ++j)
        {
            if (haystack[i + j] != needle[j])
                break;
        }
        if (j == nlen)
            return true;
    }
    return false;
}

// Compare two byte ranges lexicographically. Returns -1/0/+1.
int LineCompare(const char* a, u32 alen, const char* b, u32 blen)
{
    const u32 min = (alen < blen) ? alen : blen;
    for (u32 i = 0; i < min; ++i)
    {
        if (a[i] != b[i])
        {
            return (a[i] < b[i]) ? -1 : 1;
        }
    }
    if (alen == blen)
        return 0;
    return (alen < blen) ? -1 : 1;
}

// Recursive ramfs walker for `find`. Builds the absolute path
// in `path_buf` as it descends; restores the length on the way
// back so sibling subtrees see the correct prefix. Root's name
// is empty — we skip the name-match test there but still walk
// its children.
void FindWalk(const duetos::fs::RamfsNode* node, const char* needle, char* path_buf, u32& path_len, u32 path_cap)
{
    if (node == nullptr)
    {
        return;
    }
    if (node->name != nullptr && node->name[0] != '\0')
    {
        u32 nlen = 0;
        while (node->name[nlen] != '\0')
            ++nlen;
        if (SubstringPresent(node->name, nlen, needle))
        {
            for (u32 i = 0; i < path_len; ++i)
            {
                ConsoleWriteChar(path_buf[i]);
            }
            ConsoleWriteChar('\n');
        }
    }
    if (node->type != duetos::fs::RamfsNodeType::kDir || node->children == nullptr)
    {
        return;
    }
    for (u32 i = 0; node->children[i] != nullptr; ++i)
    {
        const auto* c = node->children[i];
        const u32 saved = path_len;
        if (path_len + 1 < path_cap)
        {
            path_buf[path_len++] = '/';
        }
        for (u32 k = 0; c->name[k] != '\0' && path_len + 1 < path_cap; ++k)
        {
            path_buf[path_len++] = c->name[k];
        }
        path_buf[path_len] = '\0';
        FindWalk(c, needle, path_buf, path_len, path_cap);
        path_len = saved;
        path_buf[path_len] = '\0';
    }
}

void LsTmpDir()
{
    bool any = false;
    struct Cookie
    {
        bool* any;
    };
    auto cb = [](const char* name, u32 len, void* cookie)
    {
        auto* c = static_cast<Cookie*>(cookie);
        *c->any = true;
        ConsoleWrite("  ");
        ConsoleWrite(name);
        ConsoleWrite("   ");
        WriteU64Dec(len);
        ConsoleWriteln(" BYTES");
    };
    Cookie cookie{&any};
    duetos::fs::TmpFsEnumerate(cb, &cookie);
    if (!any)
    {
        ConsoleWriteln("(EMPTY DIRECTORY)");
    }
}

// Stream a resolved file's bytes to the console, ending on a fresh
// row. Handles every `VfsResolve` backend so `cat` works on any
// mounted volume (ramfs boot image, FAT32 disks, the native DuetFS
// "main drive"), not just the three hard-coded prefixes.
bool VfsCatNode(const duetos::fs::VfsNode& n)
{
    struct Print
    {
        u8 last;
        bool any;
        bool full;
    };
    Print print{0, false, false};
    const ShellReadStatus status = VfsStreamNode(
        n,
        [](const u8* data, u64 len, void* cx) -> bool
        {
            auto* p = static_cast<Print*>(cx);
            for (u64 i = 0; i < len; ++i)
            {
                ConsoleWriteChar(static_cast<char>(data[i]));
            }
            if (len > 0)
            {
                p->last = data[len - 1];
                p->any = true;
            }
            // Into a pipe or drsh that takes no more, cat ends here.
            p->full = duetos::drivers::video::ConsoleCaptureFull();
            return !p->full;
        },
        &print);
    if (status == ShellReadStatus::Ok && !print.full && (!print.any || print.last != '\n'))
    {
        ConsoleWriteChar('\n');
    }
    return status == ShellReadStatus::Ok || status == ShellReadStatus::Stopped;
}

// Enumerate a resolved directory to the console. Every backend
// has a walker now: ramfs children, FAT32 cluster listing, and
// the DuetFS duetfs_readdir FFI.
void VfsLsDir(const duetos::fs::VfsNode& n)
{
    using duetos::fs::VfsBackend;
    if (n.backend == VfsBackend::Ramfs)
    {
        const auto* node = n.ramfs;
        if (node->children == nullptr)
        {
            ConsoleWriteln("(EMPTY DIRECTORY)");
            return;
        }
        for (u32 i = 0; node->children[i] != nullptr; ++i)
        {
            const auto* c = node->children[i];
            ConsoleWrite("  ");
            ConsoleWrite(c->name);
            if (c->type == duetos::fs::RamfsNodeType::kDir)
            {
                ConsoleWriteln("/");
            }
            else
            {
                ConsoleWrite("   ");
                WriteU64Dec(c->file_size);
                ConsoleWriteln(" BYTES");
            }
        }
        return;
    }
    if (n.backend == VfsBackend::RamVol)
    {
        struct LsCtx
        {
            bool any;
        };
        LsCtx ctx{false};
        duetos::fs::RamVolReaddir(
            n.ramvol_path,
            [](const char* name, duetos::u64 size, bool is_dir, bool sealed, void* cookie)
            {
                static_cast<LsCtx*>(cookie)->any = true;
                ConsoleWrite("  ");
                ConsoleWrite(name);
                if (is_dir)
                {
                    ConsoleWriteln("/");
                }
                else
                {
                    ConsoleWrite("   ");
                    WriteU64Dec(size);
                    ConsoleWrite(sealed ? " BYTES (SEALED)\n" : " BYTES\n");
                }
            },
            &ctx);
        if (!ctx.any)
        {
            ConsoleWriteln("(EMPTY DIRECTORY)");
        }
        return;
    }
    if (n.backend == VfsBackend::Fat32)
    {
        namespace fat = duetos::fs::fat32;
        const fat::Volume* v = fat::Fat32Volume(n.fat32_volume_idx);
        if (v == nullptr)
        {
            ShellSetExit(1);
            ConsoleWriteln("LS: FAT32 NOT MOUNTED");
            return;
        }
        static fat::DirEntry listing[32];
        u32 count = 0;
        const bool ok =
            ListFat32Dir(v, n.fat32_entry.mount_incarnation, n.fat32_entry.first_cluster, listing, 32, &count);
        if (ok && count == 0)
        {
            ConsoleWriteln("(EMPTY DIRECTORY)");
            return;
        }
        for (u32 i = 0; i < count; ++i)
        {
            const fat::DirEntry& e = listing[i];
            ConsoleWrite("  ");
            ConsoleWrite(e.name);
            if (e.attributes & 0x10)
            {
                ConsoleWriteln("/");
            }
            else
            {
                ConsoleWrite("   ");
                WriteU64Dec(e.size_bytes);
                ConsoleWriteln(" BYTES");
            }
        }
        if (!ok)
        {
            ShellSetExit(1);
            ConsoleWriteln("LS: DISK REPLACED OR READ ERROR");
        }
        return;
    }
    // DuetFS — page through the directory via the crate's
    // duetfs_readdir FFI.
    namespace df = duetos::fs::duetfs;
    const df::Device dev = df::DeviceForMountHandleForGeneration(n.duetfs_block_handle, n.expected_block_generation);
    const df::DirPage page;
    const df::DirEntry* const batch = page.Entries();
    if (batch == nullptr)
    {
        ShellSetExit(1);
        ConsoleWriteln("LS: OUT OF MEMORY");
        return;
    }
    u32 start = 0;
    bool any = false;
    for (;;)
    {
        duetos::usize got = 0;
        const u32 st = df::duetfs_readdir(&dev, n.duetfs_node_id, start, page.Entries(), page.Capacity(), &got);
        if (st != df::kStatusOk)
        {
            ShellSetExit(1);
            ConsoleWriteln("LS: DUETFS READDIR ERROR");
            return;
        }
        if (got == 0)
        {
            break;
        }
        if (ShellStopRequested())
        {
            return;
        }
        for (duetos::usize i = 0; i < got; ++i)
        {
            const df::DirEntry& e = batch[i];
            any = true;
            ConsoleWrite("  ");
            char nm[df::kNameMax + 1];
            u32 nl = e.name_len < df::kNameMax ? e.name_len : df::kNameMax;
            for (u32 k = 0; k < nl; ++k)
            {
                nm[k] = static_cast<char>(e.name[k]);
            }
            nm[nl] = '\0';
            ConsoleWrite(nm);
            if (e.kind == df::kKindDir)
            {
                ConsoleWriteln("/");
            }
            else
            {
                ConsoleWrite("   ");
                WriteU64Dec(e.size_bytes);
                ConsoleWriteln(" BYTES");
            }
        }
        if (got < page.Capacity())
        {
            break; // the end: the next call would read the whole directory again
        }
        start += static_cast<u32>(got);
    }
    if (!any)
    {
        ConsoleWriteln("(EMPTY DIRECTORY)");
    }
}

// Bound on how deep `find` recurses into a DuetFS tree. Keeps the
// recursion's per-frame buffer footprint predictable on the
// kernel stack while still covering realistic user trees.
constexpr u32 kFindMaxDepth = 8;

// Recursive DuetFS name search for `find`. `path_buf[0..path_len)`
// holds the absolute path of the directory `node_id` (mount point
// included). Prints every descendant whose leaf contains `needle`.
// False when Ctrl+C ended it. A directory that cannot be read is
// reported and skipped. Each level holds its own page (80 KiB of heap,
// less when memory is short).
bool FindDuetFs(const duetos::fs::duetfs::Device& dev, u32 node_id, const char* needle, char* path_buf, u32 path_len,
                u32 path_cap, u32 depth)
{
    if (depth > kFindMaxDepth)
    {
        return true;
    }
    namespace df = duetos::fs::duetfs;
    const df::DirPage page;
    const df::DirEntry* const batch = page.Entries();
    u32 start = 0;
    for (;;)
    {
        duetos::usize got = 0;
        if (batch == nullptr ||
            df::duetfs_readdir(&dev, node_id, start, page.Entries(), page.Capacity(), &got) != df::kStatusOk)
        {
            ShellSetExit(1);
            ConsoleWrite(batch == nullptr ? "FIND: OUT OF MEMORY: " : "FIND: DUETFS READDIR ERROR: ");
            ConsoleWriteln(path_buf);
            return true;
        }
        if (got == 0)
        {
            return true;
        }
        if (ShellStopRequested())
        {
            return false;
        }
        for (duetos::usize i = 0; i < got; ++i)
        {
            const df::DirEntry& e = batch[i];
            const u32 nl = e.name_len < df::kNameMax ? e.name_len : df::kNameMax;
            const u32 saved = path_len;
            if (path_len + 1 < path_cap)
            {
                path_buf[path_len++] = '/';
            }
            for (u32 k = 0; k < nl && path_len + 1 < path_cap; ++k)
            {
                path_buf[path_len++] = static_cast<char>(e.name[k]);
            }
            path_buf[path_len] = '\0';
            if (SubstringPresent(reinterpret_cast<const char*>(e.name), nl, needle))
            {
                for (u32 j = 0; j < path_len; ++j)
                {
                    ConsoleWriteChar(path_buf[j]);
                }
                ConsoleWriteChar('\n');
            }
            if (e.kind == df::kKindDir && !FindDuetFs(dev, e.node_id, needle, path_buf, path_len, path_cap, depth + 1))
            {
                return false;
            }
            path_len = saved;
            path_buf[path_len] = '\0';
        }
        if (got < page.Capacity())
        {
            return true;
        }
        start += static_cast<u32>(got);
    }
}

// Recursive FAT32 name search for one mount. The FAT32 driver lists one
// directory per call (at most fat::kMaxDirEntries entries, no offset
// cursor), so each recursion level owns one fixed listing buffer and the
// walk is depth-bounded; a directory with more than kMaxDirEntries entries
// is searched only through the entries the driver returns for it. The
// shell runs one command at a time, so the static buffers are not shared.
constexpr u32 kFindFatMaxDepth = 6;
constexpr u32 kFindPathMax = 256;

// False when Ctrl+C ended it: a damaged tree can hold every directory many
// times over.
bool FindFat32Dir(const duetos::fs::fat32::Volume* v, duetos::u64 incarnation, u32 cluster, char* path, u32 path_len,
                  const char* needle, u32 depth)
{
    namespace fat = duetos::fs::fat32;
    static fat::DirEntry listing[kFindFatMaxDepth][fat::kMaxDirEntries];
    if (ShellStopRequested())
        return false;
    u32 n = 0;
    if (!ListFat32Dir(v, incarnation, cluster, listing[depth], fat::kMaxDirEntries, &n))
    {
        path[path_len] = '\0';
        ShellSetExit(1);
        ConsoleWrite("FIND: DISK REPLACED OR READ ERROR: ");
        ConsoleWriteln(path);
    }
    for (u32 i = 0; i < n; ++i)
    {
        const fat::DirEntry& e = listing[depth][i];
        u32 nlen = 0;
        while (e.name[nlen] != '\0')
        {
            ++nlen;
        }
        if (nlen == 0)
            continue;
        const bool is_dot = (nlen == 1 && e.name[0] == '.') || (nlen == 2 && e.name[0] == '.' && e.name[1] == '.');
        if (is_dot)
            continue;
        if (SubstringPresent(e.name, nlen, needle))
        {
            path[path_len] = '\0';
            ConsoleWrite(path);
            ConsoleWrite("/");
            ConsoleWriteln(e.name);
        }
        const bool is_dir = (e.attributes & 0x10) != 0;
        if (!is_dir || e.first_cluster < 2 || depth + 1 >= kFindFatMaxDepth)
            continue;
        if (path_len + 1 + nlen + 1 > kFindPathMax)
            continue;
        path[path_len] = '/';
        for (u32 k = 0; k < nlen; ++k)
            path[path_len + 1 + k] = e.name[k];
        if (!FindFat32Dir(v, incarnation, e.first_cluster, path, path_len + 1 + nlen, needle, depth + 1))
            return false;
    }
    return true;
}

bool FindFat32Mount(const duetos::fs::fat32::Volume* v, duetos::u64 incarnation, const char* mount_point,
                    const char* needle)
{
    char path[kFindPathMax];
    u32 len = 0;
    while (mount_point[len] != '\0' && len + 1 < kFindPathMax)
    {
        path[len] = mount_point[len];
        ++len;
    }
    path[len] = '\0';
    duetos::fs::fat32::DirEntry root{}; // copied under the volume lock; the listing checks its mount
    if (v == nullptr || !duetos::fs::fat32::Fat32LookupPath(v, "/", &root))
    {
        ShellSetExit(1);
        ConsoleWrite("FIND: FAT32 NOT MOUNTED: ");
        ConsoleWriteln(path);
        return true;
    }
    return FindFat32Dir(v, incarnation, root.first_cluster, path, len, needle, 0);
}

} // namespace

void CmdCp(u32 argc, char** argv)
{
    if (argc < 3)
    {
        ShellSetExit(2);
        ConsoleWriteln("CP: USAGE: CP SRC DST");
        return;
    }
    const char* dst_leaf = TmpLeaf(argv[2]);
    if (dst_leaf == nullptr || *dst_leaf == '\0')
    {
        ShellSetExit(1);
        ConsoleWriteln("CP: DST MUST BE /tmp/<NAME>");
        return;
    }
    // One byte past the tmpfs ceiling: ReadFileToBuf clamps silently,
    // so a full kTmpFsContentMax + 1 read is the only way to tell a
    // source that fits from one that would be truncated (B60).
    char scratch[duetos::fs::kTmpFsContentMax + 1];
    const u32 n = ReadFileToBuf(argv[1], scratch, sizeof(scratch));
    if (n == static_cast<u32>(-1))
    {
        ShellSetExit(1);
        ConsoleWrite("CP: CANNOT READ: ");
        ConsoleWriteln(argv[1]);
        return;
    }
    if (n > duetos::fs::kTmpFsContentMax)
    {
        ShellSetExit(1);
        ConsoleWrite("CP: SOURCE TOO LARGE FOR /tmp (MAX ");
        WriteU64Dec(duetos::fs::kTmpFsContentMax);
        ConsoleWrite(" BYTES): ");
        ConsoleWriteln(argv[1]);
        return;
    }
    if (!duetos::fs::TmpFsWrite(dst_leaf, scratch, n))
    {
        ShellSetExit(1);
        ConsoleWrite("CP: WRITE FAILED: ");
        ConsoleWriteln(argv[2]);
    }
}

void CmdMv(u32 argc, char** argv)
{
    if (argc < 3)
    {
        ShellSetExit(2);
        ConsoleWriteln("MV: USAGE: MV SRC DST");
        return;
    }
    const char* src_leaf = TmpLeaf(argv[1]);
    const char* dst_leaf = TmpLeaf(argv[2]);
    if (src_leaf == nullptr || *src_leaf == '\0' || dst_leaf == nullptr || *dst_leaf == '\0')
    {
        ShellSetExit(1);
        ConsoleWriteln("MV: SRC AND DST MUST BOTH BE /tmp/<NAME>");
        return;
    }
    // Copy through a scratch buffer (a locked snapshot) so we don't
    // alias the tmpfs slot's own storage during write.
    // One byte past a public file's limit: a longer (pipe) source is refused.
    char scratch[duetos::fs::kTmpFsContentMax + 1];
    u32 n = 0;
    if (!duetos::fs::TmpFsReadCopy(src_leaf, scratch, sizeof(scratch), &n))
    {
        ShellSetExit(1);
        ConsoleWrite("MV: NO SUCH FILE: ");
        ConsoleWriteln(argv[1]);
        return;
    }
    // Same leaf: the write below would land in the source's own slot and
    // the unlink would then delete the only copy (B25). Refuse, as GNU
    // mv does, and leave the file untouched.
    if (StrEq(src_leaf, dst_leaf))
    {
        ShellSetExit(1);
        ConsoleWrite("MV: SRC AND DST ARE THE SAME FILE: ");
        ConsoleWriteln(argv[1]);
        return;
    }
    if (n > duetos::fs::kTmpFsContentMax)
    {
        ShellSetExit(1);
        ConsoleWrite("MV: SOURCE TOO LARGE FOR /tmp (MAX ");
        WriteU64Dec(duetos::fs::kTmpFsContentMax);
        ConsoleWrite(" BYTES): ");
        ConsoleWriteln(argv[1]);
        return;
    }
    if (!duetos::fs::TmpFsWrite(dst_leaf, scratch, n))
    {
        ShellSetExit(1);
        ConsoleWrite("MV: WRITE FAILED: ");
        ConsoleWriteln(argv[2]);
        return;
    }
    // Only unlink the source AFTER the write succeeded —
    // partial failure mustn't lose data.
    duetos::fs::TmpFsUnlink(src_leaf);
}

// CmdWc lives in shell_wget.cpp with the other streaming hashes and counts.

namespace
{

// `head`: print until `want` lines are out, then stop reading.
struct HeadCtx
{
    u32 want;
    u32 lines;
    u8 last;
    bool any;
};

bool HeadChunkCb(const u8* data, u64 len, void* ctx)
{
    auto* h = static_cast<HeadCtx*>(ctx);
    for (u64 i = 0; i < len && h->lines < h->want; ++i)
    {
        ConsoleWriteChar(static_cast<char>(data[i]));
        h->last = data[i];
        h->any = true;
        h->lines += data[i] == '\n' ? 1u : 0u;
    }
    return h->lines < h->want && !duetos::drivers::video::ConsoleCaptureFull();
}

// `grep`: collects one line at a time, so the file may be any size.
struct GrepCtx
{
    const char* pattern = nullptr;
    ShellFileBody line;
    ShellAppend failed = ShellAppend::Ok;
    bool any = false;
    bool stopped = false;
};

void GrepFlushLine(GrepCtx& g)
{
    if (SubstringPresent(g.line.Text(), g.line.Size(), g.pattern))
    {
        g.any = true;
        g.stopped = !ShellPrintBytes(g.line.Text(), g.line.Size());
        if (!g.stopped)
        {
            ConsoleWriteChar('\n');
        }
    }
    g.line.Clear();
}

bool GrepChunkCb(const u8* data, u64 len, void* ctx)
{
    auto* g = static_cast<GrepCtx*>(ctx);
    for (u64 start = 0; start < len;)
    {
        u64 end = start;
        while (end < len && data[end] != '\n')
        {
            ++end;
        }
        g->failed = g->line.Append(data + start, end - start, kShellFileMax);
        if (g->failed != ShellAppend::Ok)
        {
            return false;
        }
        if (end == len)
        {
            break;
        }
        GrepFlushLine(*g);
        if (g->stopped)
        {
            return false;
        }
        start = end + 1;
    }
    // `$?` says whether ANY line matches, so a full capture ends the read only
    // once one has.
    return !(g->any && duetos::drivers::video::ConsoleCaptureFull());
}

} // namespace

void CmdHead(u32 argc, char** argv)
{
    if (!ShellRequireFsReadForHeadTail("HEAD", argc, argv))
        return;
    u32 path_idx = 1;
    const u32 want = ParseLineCount(argc, argv, 5, &path_idx);
    if (path_idx >= argc)
    {
        ShellSetExit(2);
        ConsoleWriteln("HEAD: MISSING PATH");
        return;
    }
    HeadCtx head{want, 0, 0, false};
    const ShellReadStatus status = ShellStreamFile(argv[path_idx], &HeadChunkCb, &head, ShellLookup::MountTable);
    if (status != ShellReadStatus::Ok)
    {
        ShellReportRead("HEAD", argv[path_idx], status);
        return;
    }
    if (head.lines < head.want && head.any && head.last != '\n')
    {
        ConsoleWriteChar('\n');
    }
}

void CmdTail(u32 argc, char** argv)
{
    if (!ShellRequireFsReadForHeadTail("TAIL", argc, argv))
        return;
    u32 path_idx = 1;
    const u32 want = ParseLineCount(argc, argv, 5, &path_idx);
    if (path_idx >= argc)
    {
        ShellSetExit(2);
        ConsoleWriteln("TAIL: MISSING PATH");
        return;
    }
    ShellFileBody body;
    if (!body.Load("TAIL", argv[path_idx], kShellFileMax, ShellLookup::MountTable))
    {
        return;
    }
    const char* text = body.Text();
    const u32 n = body.Size();
    // Count total newlines, then skip forward to reach
    // (total_lines - want) before printing. Unterminated last
    // line counts as a line.
    u32 total = 0;
    for (u32 i = 0; i < n; ++i)
    {
        if (text[i] == '\n')
        {
            ++total;
        }
    }
    if (n > 0 && text[n - 1] != '\n')
    {
        ++total;
    }
    const u32 skip = (total > want) ? total - want : 0;
    u32 seen = 0;
    u32 start = 0;
    for (; start < n && seen < skip; ++start)
    {
        if (text[start] == '\n')
        {
            ++seen;
        }
    }
    if (ShellPrintBytes(text + start, n - start) && n > 0 && text[n - 1] != '\n')
    {
        ConsoleWriteChar('\n');
    }
}

void CmdSort(u32 argc, char** argv)
{
    if (!ShellRequireFsReadForSinglePath("SORT", argc, argv, 1u))
        return;
    if (argc < 2)
    {
        ShellSetExit(2);
        ConsoleWriteln("SORT: MISSING PATH");
        return;
    }
    ShellFileBody body;
    ShellLineTable table;
    if (!body.Load("SORT", argv[1], kShellFileMax, ShellLookup::MountTable) ||
        !table.Build("SORT", argv[1], body.Text(), body.Size()))
    {
        return;
    }
    const char* text = body.Text();
    u32* offs = table.Offsets();
    u32* lens = table.Lengths();
    const u32 count = table.Count();
    // Insertion sort — O(N^2) with N <= kShellMaxLines, so Ctrl+C is asked
    // per line; the line bodies stay in place (we only swap the index pairs).
    for (u32 i = 1; i < count; ++i)
    {
        if (ShellStopRequested())
        {
            return;
        }
        const u32 off_i = offs[i];
        const u32 len_i = lens[i];
        u32 j = i;
        while (j > 0 && LineCompare(&text[offs[j - 1]], lens[j - 1], &text[off_i], len_i) > 0)
        {
            offs[j] = offs[j - 1];
            lens[j] = lens[j - 1];
            --j;
        }
        offs[j] = off_i;
        lens[j] = len_i;
    }
    for (u32 i = 0; i < count; ++i)
    {
        if (!ShellPrintBytes(text + offs[i], lens[i]))
        {
            return;
        }
        ConsoleWriteChar('\n');
    }
}

void CmdUniq(u32 argc, char** argv)
{
    if (!ShellRequireFsReadForSinglePath("UNIQ", argc, argv, 1u))
        return;
    if (argc < 2)
    {
        ShellSetExit(2);
        ConsoleWriteln("UNIQ: MISSING PATH");
        return;
    }
    ShellFileBody body;
    if (!body.Load("UNIQ", argv[1], kShellFileMax, ShellLookup::MountTable))
    {
        return;
    }
    const char* scratch = body.Text();
    const u32 n = body.Size();
    // Classic uniq: only suppress consecutive duplicates. Walk
    // line by line and remember the PREVIOUS line's range to
    // compare against the current. First line always prints.
    u32 prev_off = 0;
    u32 prev_len = 0;
    bool have_prev = false;
    u32 start = 0;
    for (u32 i = 0; i <= n; ++i)
    {
        const bool at_end = (i == n);
        if (at_end || scratch[i] == '\n')
        {
            const u32 len = i - start;
            const bool is_dup = have_prev && LineCompare(&scratch[prev_off], prev_len, &scratch[start], len) == 0;
            if (!is_dup)
            {
                if (!ShellPrintBytes(scratch + start, len))
                {
                    return;
                }
                ConsoleWriteChar('\n');
                prev_off = start;
                prev_len = len;
                have_prev = true;
            }
            start = i + 1;
        }
    }
}

void CmdGrep(u32 argc, char** argv)
{
    if (!ShellRequireFsReadForSinglePath("GREP", argc, argv, 2u))
        return;
    if (argc < 3)
    {
        ShellSetExit(2);
        ConsoleWriteln("GREP: USAGE: GREP PATTERN PATH");
        return;
    }
    const char* pattern = argv[1];
    const char* path = argv[2];
    // A line runs from the last newline+1 to the next newline (or EOF); each
    // is substring-matched on `pattern`. `$?` is POSIX-flavoured: 1 if no
    // line matched or the file could not be read, 0 if at least one did.
    GrepCtx grep;
    grep.pattern = pattern;
    const ShellReadStatus status = ShellStreamFile(path, &GrepChunkCb, &grep, ShellLookup::MountTable);
    if (status != ShellReadStatus::Ok)
    {
        ShellReportRead("GREP", path, status);
        return;
    }
    if (grep.failed != ShellAppend::Ok)
    {
        ShellSetExit(1);
        if (grep.failed == ShellAppend::TooLarge)
        {
            ConsoleWrite("GREP: LINE TOO LONG (MAX ");
            WriteU64Dec(kShellFileMax);
            ConsoleWrite(" BYTES): ");
        }
        else
        {
            ConsoleWrite("GREP: OUT OF MEMORY: ");
        }
        ConsoleWriteln(path);
        return;
    }
    if (!grep.stopped)
    {
        GrepFlushLine(grep);
    }
    if (!grep.any && !grep.stopped)
        ShellSetExit(1);
}

void CmdFind(u32 argc, char** argv)
{
    if (!ShellRequireFsRead("FIND"))
        return;
    if (argc < 2)
    {
        ShellSetExit(2);
        ConsoleWriteln("FIND: USAGE: FIND NAME");
        return;
    }
    const char* needle = argv[1];
    char path_buf[128] = {};
    u32 path_len = 0;
    FindWalk(duetos::fs::RamfsTrustedRoot(), needle, path_buf, path_len, sizeof(path_buf));
    // tmpfs is flat under /tmp/ — enumerate directly.
    struct Cookie
    {
        const char* needle;
    };
    Cookie cookie{needle};
    duetos::fs::TmpFsEnumerate(
        [](const char* name, u32 /*len*/, void* ck)
        {
            auto* c = static_cast<Cookie*>(ck);
            u32 nlen = 0;
            while (name[nlen] != '\0')
                ++nlen;
            if (SubstringPresent(name, nlen, c->needle))
            {
                ConsoleWrite("/tmp/");
                ConsoleWriteln(name);
            }
        },
        &cookie);
    // Search every registered mount too, so a user finds files on
    // their FAT32 disks and the native DuetFS "main drive" — not
    // just the ramfs boot image and tmpfs scratch.
    duetos::fs::VfsMountEnumerate(
        [](const duetos::fs::MountEntry& e, duetos::fs::MountId /*id*/, void* ck) -> bool
        {
            const char* nd = static_cast<Cookie*>(ck)->needle;
            if (e.fs_type == duetos::fs::FsType::Fat32)
            {
                const auto* v = duetos::fs::fat32::Fat32Volume(e.block_handle);
                return FindFat32Mount(v,
                                      e.expected_mount_incarnation != 0u
                                          ? e.expected_mount_incarnation
                                          : duetos::fs::fat32::Fat32VolumeMountIncarnation(v),
                                      e.mount_point, nd);
            }
            else if (e.fs_type == duetos::fs::FsType::DuetFs)
            {
                const auto dev =
                    duetos::fs::duetfs::DeviceForMountHandleForGeneration(e.block_handle, e.expected_block_generation);
                char pbuf[192] = {};
                u32 plen = 0;
                for (; e.mount_point[plen] != '\0' && plen + 1 < sizeof(pbuf); ++plen)
                {
                    pbuf[plen] = e.mount_point[plen];
                }
                return FindDuetFs(dev, duetos::fs::duetfs::kRootNodeId, nd, pbuf, plen, sizeof(pbuf), 0);
            }
            return true;
        },
        &cookie);
}

void CmdLs(u32 argc, char** argv)
{
    if (!ShellRequireFsRead("LS"))
        return;
    const char* path = (argc >= 2) ? argv[1] : "/";

    // Writable /tmp takes priority. "ls /tmp" lists the flat
    // namespace; "ls /tmp/FOO" looks up the single file.
    if (const char* tmp_leaf = TmpLeaf(path); tmp_leaf != nullptr)
    {
        if (*tmp_leaf == '\0')
        {
            LsTmpDir();
            return;
        }
        u32 len = 0;
        if (duetos::fs::TmpFsRead(tmp_leaf, nullptr, &len))
        {
            ConsoleWrite(tmp_leaf);
            ConsoleWrite("   ");
            WriteU64Dec(len);
            ConsoleWriteln(" BYTES");
        }
        else
        {
            ConsoleWrite("LS: NO SUCH PATH: ");
            ConsoleWriteln(path);
        }
        return;
    }

    // Everything else routes through the one cross-mount resolver
    // the rest of the OS uses, so `ls` reaches every mounted volume
    // — the ramfs boot image, FAT32 disks at /disk/<idx> (and the
    // legacy /fat alias), and the native DuetFS "main drive" — not
    // just a hard-coded prefix list.
    char alias_buf[256];
    const char* rpath = DiskAliasPath(path, alias_buf, sizeof(alias_buf));
    const duetos::fs::VfsNode n = duetos::fs::VfsResolve(duetos::fs::RamfsTrustedRoot(), rpath, sizeof(alias_buf));
    if (!duetos::fs::VfsNodeIsValid(n))
    {
        ConsoleWrite("LS: NO SUCH PATH: ");
        ConsoleWriteln(path);
        return;
    }
    if (duetos::fs::VfsNodeIsFile(n))
    {
        // POSIX-style: `ls file` prints the basename and size.
        const char* base = path;
        for (const char* p = path; *p != '\0'; ++p)
        {
            if (*p == '/' && *(p + 1) != '\0')
            {
                base = p + 1;
            }
        }
        ConsoleWrite(base);
        ConsoleWrite("   ");
        WriteU64Dec(duetos::fs::VfsNodeSize(n));
        ConsoleWriteln(" BYTES");
        return;
    }
    VfsLsDir(n);
    // When listing the root, also surface the writable tmpfs and
    // every registered mount so a user can discover their drive
    // without having to know the mount points are hard-coded.
    if (StrEq(path, "/") || StrEq(path, ""))
    {
        ConsoleWriteln("  tmp/   (WRITABLE)");
        duetos::fs::VfsMountEnumerate(
            [](const duetos::fs::MountEntry& e, duetos::fs::MountId /*id*/, void* /*cookie*/) -> bool
            {
                ConsoleWrite("  ");
                ConsoleWrite(e.mount_point);
                ConsoleWrite("   (");
                ConsoleWrite(duetos::fs::FsTypeName(e.fs_type));
                ConsoleWriteln(")");
                return true;
            },
            nullptr);
    }
}

void CmdCat(u32 argc, char** argv)
{
    if (!ShellRequireFsReadForSinglePath("CAT", argc, argv, 1u))
        return;
    if (argc < 2)
    {
        ShellSetExit(2);
        ConsoleWriteln("CAT: MISSING PATH");
        return;
    }
    const char* path = argv[1];

    // /tmp served from tmpfs; /fat served from FAT32 volume 0;
    // everything else from the read-only ramfs.
    if (const char* tmp_leaf = TmpLeaf(path); tmp_leaf != nullptr && *tmp_leaf != '\0')
    {
        // In pieces (a pipe file can be large); each is a locked copy, and a
        // file rewritten between two ends in an error.
        char piece[duetos::fs::kTmpFsContentMax];
        u64 generation = 0;
        char last = '\0';
        for (u32 offset = 0;;)
        {
            u32 len = 0;
            if (!duetos::fs::TmpFsReadAt(tmp_leaf, offset, piece, sizeof(piece), &len, &generation))
            {
                ShellSetExit(1);
                ConsoleWrite(generation == 0 ? "CAT: NO SUCH FILE: " : "CAT: FILE CHANGED WHILE READING: ");
                ConsoleWriteln(path);
                return;
            }
            if (len == 0)
            {
                break;
            }
            if (ShellStopRequested())
            {
                return;
            }
            for (u32 i = 0; i < len; ++i)
            {
                ConsoleWriteChar(piece[i]);
            }
            last = piece[len - 1];
            offset += len;
        }
        if (last != '\n')
        {
            ConsoleWriteChar('\n');
        }
        return;
    }

    // Everything else routes through the one cross-mount resolver:
    // ramfs boot image, FAT32 disks at /disk/<idx> (and the legacy
    // /fat alias), and the native DuetFS "main drive". The per-
    // backend streaming lives in VfsCatNode so all three large-file
    // paths share one newline-termination convention.
    char alias_buf[256];
    const char* rpath = DiskAliasPath(path, alias_buf, sizeof(alias_buf));
    const duetos::fs::VfsNode n = duetos::fs::VfsResolve(duetos::fs::RamfsTrustedRoot(), rpath, sizeof(alias_buf));
    if (!duetos::fs::VfsNodeIsValid(n))
    {
        ShellSetExit(1);
        ConsoleWrite("CAT: NO SUCH FILE: ");
        ConsoleWriteln(path);
        return;
    }
    if (!duetos::fs::VfsNodeIsFile(n))
    {
        ShellSetExit(1);
        ConsoleWrite("CAT: IS A DIRECTORY: ");
        ConsoleWriteln(path);
        return;
    }
    if (!VfsCatNode(n))
    {
        ShellSetExit(1);
        ConsoleWriteln("CAT: READ ERROR");
        return;
    }
}

void CmdTouch(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ShellSetExit(2);
        ConsoleWriteln("TOUCH: MISSING PATH");
        return;
    }
    const char* leaf = TmpLeaf(argv[1]);
    if (leaf == nullptr || *leaf == '\0')
    {
        ShellSetExit(1);
        ConsoleWriteln("TOUCH: ONLY /tmp/<NAME> IS WRITABLE");
        return;
    }
    if (!duetos::fs::TmpFsTouch(leaf))
    {
        ShellSetExit(1);
        ConsoleWrite("TOUCH: FAILED: ");
        ConsoleWriteln(argv[1]);
    }
}

void CmdRm(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ShellSetExit(2);
        ConsoleWriteln("RM: MISSING PATH");
        return;
    }
    const char* leaf = TmpLeaf(argv[1]);
    if (leaf == nullptr || *leaf == '\0')
    {
        ShellSetExit(1);
        ConsoleWriteln("RM: ONLY /tmp/<NAME> IS WRITABLE");
        return;
    }
    if (!duetos::fs::TmpFsUnlink(leaf))
    {
        ShellSetExit(1);
        ConsoleWrite("RM: NO SUCH FILE: ");
        ConsoleWriteln(argv[1]);
    }
}

// ---------------------------------------------------------------
// FAT32 commands. Volume-0-rooted by default; some accept an
// explicit volume index. Operate against the read-write FAT
// driver (sata0p1 / nvme0n1p1 in QEMU).
// ---------------------------------------------------------------

void CmdFatls(u32 argc, char** argv)
{
    if (!ShellRequireFsRead("FATLS"))
        return;
    namespace fat = duetos::fs::fat32;
    u32 vol_idx = 0;
    if (argc >= 2)
    {
        u64 v = 0;
        if (!ParseU64Str(argv[1], &v) || v >= fat::Fat32VolumeCount())
        {
            ConsoleWriteln("FATLS: BAD VOLUME INDEX");
            return;
        }
        vol_idx = static_cast<u32>(v);
    }
    const fat::Volume* v = fat::Fat32Volume(vol_idx);
    if (v == nullptr)
    {
        ConsoleWriteln("FATLS: NO VOLUMES (did FAT32 self-test find one?)");
        return;
    }
    ConsoleWriteln("NAME          ATTR  FIRST_CLUSTER  SIZE");
    for (u32 i = 0; i < v->root_entry_count; ++i)
    {
        const fat::DirEntry& e = v->root_entries[i];
        ConsoleWrite(e.name);
        u32 len = 0;
        while (e.name[len] != 0)
            ++len;
        for (u32 p = len; p < 13; ++p)
            ConsoleWriteChar(' ');
        ConsoleWriteChar(' ');
        WriteU64Hex(e.attributes, 2);
        ConsoleWrite("    ");
        WriteU64Hex(e.first_cluster, 8);
        ConsoleWriteChar(' ');
        WriteU64Hex(e.size_bytes, 8);
        ConsoleWriteln("");
    }
}

void CmdFatcat(u32 argc, char** argv)
{
    if (!ShellRequireFsRead("FATCAT"))
        return;
    namespace fat = duetos::fs::fat32;
    if (argc < 2)
    {
        ConsoleWriteln("FATCAT: USAGE: FATCAT [VOL] NAME");
        return;
    }
    u32 vol_idx = 0;
    const char* name = argv[1];
    if (argc >= 3)
    {
        u64 v = 0;
        if (ParseU64Str(argv[1], &v) && v < fat::Fat32VolumeCount())
        {
            vol_idx = static_cast<u32>(v);
            name = argv[2];
        }
    }
    const fat::Volume* v = fat::Fat32Volume(vol_idx);
    if (v == nullptr)
    {
        ConsoleWriteln("FATCAT: NO SUCH VOLUME");
        return;
    }
    fat::DirEntry e{};
    if (!fat::Fat32FindInRootCopy(v, name, &e))
    {
        ConsoleWrite("FATCAT: NO SUCH FILE: ");
        ConsoleWriteln(name);
        return;
    }
    struct StreamCtx
    {
        u8 last_byte;
        bool any;
    };
    StreamCtx ctx{0, false};
    bool stopped = false;
    const bool ok = ShellStreamFat32(
        v, &e,
        [](const duetos::u8* data, duetos::u64 len, void* cx) -> bool
        {
            auto* s = static_cast<StreamCtx*>(cx);
            for (duetos::u64 i = 0; i < len; ++i)
            {
                const char c = static_cast<char>(data[i]);
                ConsoleWriteChar((c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t' ? c : '.');
            }
            if (len > 0)
            {
                s->last_byte = data[len - 1];
                s->any = true;
            }
            return !duetos::drivers::video::ConsoleCaptureFull();
        },
        &ctx, &stopped);
    if (!ok)
    {
        ConsoleWriteln("FATCAT: READ ERROR");
        return;
    }
    if (stopped)
    {
        return;
    }
    if (!ctx.any || ctx.last_byte != '\n')
    {
        ConsoleWriteln("");
    }
}

void CmdEcho(u32 argc, char** argv, u32 redirect_idx)
{
    // `redirect_idx` is the index of the `>` / `>>` operator token, or argc
    // for a plain print. The dispatcher locates it (DispatchFreeText): only
    // it knows which tokens were quoted, and a quoted '>' is text. Arguments
    // before the operator form the payload and the token right after it is
    // the target path (tmpfs-only in v0).
    const bool append = redirect_idx < argc && argv[redirect_idx][1] == '>';

    if (redirect_idx < argc)
    {
        if (redirect_idx + 1 >= argc)
        {
            ConsoleWriteln("ECHO: MISSING REDIRECT TARGET");
            return;
        }
        const char* target = argv[redirect_idx + 1];
        const char* leaf = TmpLeaf(target);
        if (leaf == nullptr || *leaf == '\0')
        {
            ConsoleWriteln("ECHO: ONLY /tmp/<NAME> IS WRITABLE");
            return;
        }
        char buf[duetos::fs::kTmpFsContentMax];
        u32 out = 0;
        for (u32 i = 1; i < redirect_idx; ++i)
        {
            if (i > 1 && out < sizeof(buf))
            {
                buf[out++] = ' ';
            }
            for (u32 j = 0; argv[i][j] != '\0' && out < sizeof(buf); ++j)
            {
                buf[out++] = argv[i][j];
            }
        }
        if (out < sizeof(buf))
        {
            buf[out++] = '\n'; // match /bin/echo's trailing newline
        }
        const bool ok = append ? duetos::fs::TmpFsAppend(leaf, buf, out) : duetos::fs::TmpFsWrite(leaf, buf, out);
        if (!ok)
        {
            ConsoleWrite("ECHO: WRITE FAILED: ");
            ConsoleWriteln(target);
        }
        return;
    }

    // Plain print — each arg separated by a single space,
    // regardless of how the user spaced the input. Matches
    // /bin/echo defaults.
    for (u32 i = 1; i < argc; ++i)
    {
        if (i > 1)
        {
            ConsoleWriteChar(' ');
        }
        ConsoleWrite(argv[i]);
    }
    ConsoleWriteChar('\n');
}

void CmdFatwrite(u32 argc, char** argv)
{
    namespace fat = duetos::fs::fat32;
    if (argc < 4)
    {
        ConsoleWriteln("FATWRITE: USAGE: FATWRITE PATH OFFSET BYTES...");
        return;
    }
    const char* path = argv[1];
    u64 off = 0;
    if (!ParseU64Str(argv[2], &off))
    {
        ConsoleWriteln("FATWRITE: BAD OFFSET");
        return;
    }
    static u8 payload[1024];
    u64 plen = 0;
    for (u32 i = 3; i < argc; ++i)
    {
        if (i > 3 && plen + 1 < sizeof(payload))
        {
            payload[plen++] = ' ';
        }
        for (u32 j = 0; argv[i][j] != 0 && plen + 1 < sizeof(payload); ++j)
        {
            payload[plen++] = static_cast<u8>(argv[i][j]);
        }
    }
    const char* leaf = FatLeaf(path);
    if (leaf == nullptr)
        leaf = (path[0] == '/') ? path + 1 : path;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        ConsoleWriteln("FATWRITE: FAT32 NOT MOUNTED");
        return;
    }
    fat::DirEntry entry;
    if (!fat::Fat32LookupPath(v, leaf, &entry))
    {
        ConsoleWrite("FATWRITE: NO SUCH FILE: ");
        ConsoleWriteln(path);
        return;
    }
    if (entry.attributes & 0x10)
    {
        ConsoleWriteln("FATWRITE: PATH IS A DIRECTORY");
        return;
    }
    const i64 rc = fat::Fat32WriteInPlace(v, &entry, off, payload, plen);
    if (rc < 0)
    {
        ConsoleWriteln("FATWRITE: WRITE FAILED (offset+len > size? backend RO?)");
        return;
    }
    ConsoleWrite("FATWRITE: WROTE ");
    WriteU64Dec(static_cast<u64>(rc));
    ConsoleWrite(" BYTES AT OFFSET ");
    WriteU64Dec(off);
    ConsoleWriteln("");
}

void CmdFatappend(u32 argc, char** argv)
{
    namespace fat = duetos::fs::fat32;
    if (argc < 3)
    {
        ConsoleWriteln("FATAPPEND: USAGE: FATAPPEND NAME BYTES...");
        return;
    }
    const char* name = argv[1];
    if (const char* leaf = FatLeaf(name); leaf != nullptr && *leaf != '\0')
    {
        name = leaf;
    }
    else if (name[0] == '/')
    {
        ++name;
    }
    static u8 payload[1024];
    u64 plen = 0;
    for (u32 i = 2; i < argc; ++i)
    {
        if (i > 2 && plen + 1 < sizeof(payload))
        {
            payload[plen++] = ' ';
        }
        for (u32 j = 0; argv[i][j] != 0 && plen + 1 < sizeof(payload); ++j)
        {
            payload[plen++] = static_cast<u8>(argv[i][j]);
        }
    }
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        ConsoleWriteln("FATAPPEND: FAT32 NOT MOUNTED");
        return;
    }
    bool has_slash = false;
    for (u32 i = 0; name[i] != 0; ++i)
    {
        if (name[i] == '/')
        {
            has_slash = true;
            break;
        }
    }
    const i64 rc =
        has_slash ? fat::Fat32AppendAtPath(v, name, payload, plen) : fat::Fat32AppendInRoot(v, name, payload, plen);
    if (rc < 0)
    {
        ConsoleWriteln("FATAPPEND: APPEND FAILED (backend RO? disk full? file not in root?)");
        return;
    }
    ConsoleWrite("FATAPPEND: APPENDED ");
    WriteU64Dec(static_cast<u64>(rc));
    ConsoleWrite(" BYTES TO ");
    ConsoleWriteln(name);
}

void CmdFatnew(u32 argc, char** argv)
{
    namespace fat = duetos::fs::fat32;
    if (argc < 2)
    {
        ConsoleWriteln("FATNEW: USAGE: FATNEW NAME [BYTES...]");
        return;
    }
    const char* name = argv[1];
    if (const char* leaf = FatLeaf(name); leaf != nullptr && *leaf != '\0')
    {
        name = leaf;
    }
    else if (name[0] == '/')
    {
        ++name;
    }
    static u8 payload[1024];
    u64 plen = 0;
    for (u32 i = 2; i < argc; ++i)
    {
        if (i > 2 && plen + 1 < sizeof(payload))
        {
            payload[plen++] = ' ';
        }
        for (u32 j = 0; argv[i][j] != 0 && plen + 1 < sizeof(payload); ++j)
        {
            payload[plen++] = static_cast<u8>(argv[i][j]);
        }
    }
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        ConsoleWriteln("FATNEW: FAT32 NOT MOUNTED");
        return;
    }
    bool has_slash = false;
    for (u32 i = 0; name[i] != 0; ++i)
    {
        if (name[i] == '/')
        {
            has_slash = true;
            break;
        }
    }
    const i64 rc =
        has_slash ? fat::Fat32CreateAtPath(v, name, payload, plen) : fat::Fat32CreateInRoot(v, name, payload, plen);
    if (rc < 0)
    {
        ConsoleWriteln("FATNEW: CREATE FAILED (bad name? exists? full dir? disk full?)");
        return;
    }
    ConsoleWrite("FATNEW: CREATED ");
    ConsoleWrite(name);
    ConsoleWrite(" (");
    WriteU64Dec(static_cast<u64>(rc));
    ConsoleWriteln(" BYTES)");
}

void CmdFatrm(u32 argc, char** argv)
{
    namespace fat = duetos::fs::fat32;
    if (argc < 2)
    {
        ConsoleWriteln("FATRM: USAGE: FATRM NAME");
        return;
    }
    const char* name = argv[1];
    if (const char* leaf = FatLeaf(name); leaf != nullptr && *leaf != '\0')
    {
        name = leaf;
    }
    else if (name[0] == '/')
    {
        ++name;
    }
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        ConsoleWriteln("FATRM: FAT32 NOT MOUNTED");
        return;
    }
    bool has_slash = false;
    for (u32 i = 0; name[i] != 0; ++i)
    {
        if (name[i] == '/')
        {
            has_slash = true;
            break;
        }
    }
    const bool ok = has_slash ? fat::Fat32DeleteAtPath(v, name) : fat::Fat32DeleteInRoot(v, name);
    if (!ok)
    {
        ConsoleWrite("FATRM: FAILED: ");
        ConsoleWriteln(name);
        return;
    }
    ConsoleWrite("FATRM: DELETED ");
    ConsoleWriteln(name);
}

void CmdFattrunc(u32 argc, char** argv)
{
    namespace fat = duetos::fs::fat32;
    if (argc < 3)
    {
        ConsoleWriteln("FATTRUNC: USAGE: FATTRUNC NAME NEW_SIZE");
        return;
    }
    const char* name = argv[1];
    if (const char* leaf = FatLeaf(name); leaf != nullptr && *leaf != '\0')
    {
        name = leaf;
    }
    else if (name[0] == '/')
    {
        ++name;
    }
    u64 new_size = 0;
    if (!ParseU64Str(argv[2], &new_size))
    {
        ConsoleWriteln("FATTRUNC: BAD SIZE");
        return;
    }
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        ConsoleWriteln("FATTRUNC: FAT32 NOT MOUNTED");
        return;
    }
    bool has_slash = false;
    for (u32 i = 0; name[i] != 0; ++i)
    {
        if (name[i] == '/')
        {
            has_slash = true;
            break;
        }
    }
    const i64 rc =
        has_slash ? fat::Fat32TruncateAtPath(v, name, new_size) : fat::Fat32TruncateInRoot(v, name, new_size);
    if (rc < 0)
    {
        ConsoleWriteln("FATTRUNC: FAILED");
        return;
    }
    ConsoleWrite("FATTRUNC: ");
    ConsoleWrite(name);
    ConsoleWrite(" -> ");
    WriteU64Dec(static_cast<u64>(rc));
    ConsoleWriteln(" BYTES");
}

void CmdFatmkdir(u32 argc, char** argv)
{
    namespace fat = duetos::fs::fat32;
    if (argc < 2)
    {
        ConsoleWriteln("FATMKDIR: USAGE: FATMKDIR PATH");
        return;
    }
    const char* path = argv[1];
    if (const char* leaf = FatLeaf(path); leaf != nullptr && *leaf != '\0')
    {
        path = leaf;
    }
    else if (path[0] == '/')
    {
        ++path;
    }
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        ConsoleWriteln("FATMKDIR: FAT32 NOT MOUNTED");
        return;
    }
    if (!fat::Fat32MkdirAtPath(v, path))
    {
        ConsoleWrite("FATMKDIR: FAILED: ");
        ConsoleWriteln(path);
        return;
    }
    ConsoleWrite("FATMKDIR: CREATED ");
    ConsoleWriteln(path);
}

void CmdFatrmdir(u32 argc, char** argv)
{
    namespace fat = duetos::fs::fat32;
    if (argc < 2)
    {
        ConsoleWriteln("FATRMDIR: USAGE: FATRMDIR PATH");
        return;
    }
    const char* path = argv[1];
    if (const char* leaf = FatLeaf(path); leaf != nullptr && *leaf != '\0')
    {
        path = leaf;
    }
    else if (path[0] == '/')
    {
        ++path;
    }
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        ConsoleWriteln("FATRMDIR: FAT32 NOT MOUNTED");
        return;
    }
    if (!fat::Fat32RmdirAtPath(v, path))
    {
        ConsoleWriteln("FATRMDIR: FAILED (not a dir? not empty? not found?)");
        return;
    }
    ConsoleWrite("FATRMDIR: REMOVED ");
    ConsoleWriteln(path);
}

} // namespace duetos::core::shell::internal
