/*
 * DuetOS — kernel shell: filesystem I/O helpers.
 *
 * Sibling TU of shell.cpp. Houses the read-only file-to-buffer
 * + line-slicing helpers shared by every command that processes
 * file content (cat, sort, uniq, head, tail, wc, hexdump, stat,
 * tac, nl, checksum, source, exec, readelf, ...).
 *
 * Hoisted out of shell.cpp so the next round of command bucket
 * extractions has a public surface to share.
 */

#include "shell/shell_internal.h"

#include "drivers/video/console.h"
#include "fs/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/ntfs.h"
#include "fs/quota_bridge.h"
#include "fs/quota_policy.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"

namespace duetos::core::shell::internal
{

// Read a tmpfs/ramfs file into a stack scratch buffer. Resolves
// either tmpfs (/tmp/<leaf>) or the read-only ramfs. Returns
// the number of bytes copied (up to `cap`) or u32 max on miss.
// Never dereferences a nullptr out buffer.
//
// A file longer than `cap` is clamped silently. A caller that must
// not act on a truncated body (CmdCp) passes `cap = limit + 1` and
// treats a return above `limit` as "too large".
u32 ReadFileToBuf(const char* path, char* buf, u32 cap)
{
    if (path == nullptr || buf == nullptr || cap == 0)
    {
        return static_cast<u32>(-1);
    }
    if (const char* tmp_leaf = TmpLeaf(path); tmp_leaf != nullptr && *tmp_leaf != '\0')
    {
        u32 n = 0;
        if (!duetos::fs::TmpFsReadCopy(tmp_leaf, buf, cap, &n))
        {
            return static_cast<u32>(-1);
        }
        return n;
    }
    // Everything else resolves through the one cross-mount path so
    // the line-processing commands (head/tail/grep/wc/sort/uniq/
    // stat/...) reach the same volumes `cat` does — ramfs, FAT32
    // disks at /disk/<idx> (and the /fat alias), and DuetFS.
    char alias_buf[256];
    const char* rpath = DiskAliasPath(path, alias_buf, sizeof(alias_buf));
    const duetos::fs::VfsNode v = duetos::fs::VfsResolve(duetos::fs::RamfsTrustedRoot(), rpath, sizeof(alias_buf));
    if (!duetos::fs::VfsNodeIsValid(v) || !duetos::fs::VfsNodeIsFile(v))
    {
        return static_cast<u32>(-1);
    }
    using duetos::fs::VfsBackend;
    if (v.backend == VfsBackend::Ramfs)
    {
        const u32 n = (v.ramfs->file_size > cap) ? cap : static_cast<u32>(v.ramfs->file_size);
        for (u32 i = 0; i < n; ++i)
        {
            buf[i] = static_cast<char>(v.ramfs->file_bytes[i]);
        }
        return n;
    }
    if (v.backend == VfsBackend::Fat32)
    {
        namespace fat = duetos::fs::fat32;
        const fat::Volume* vol = fat::Fat32Volume(v.fat32_volume_idx);
        if (vol == nullptr)
        {
            return static_cast<u32>(-1);
        }
        struct Ctx
        {
            char* buf;
            u32 cap;
            u32 used;
        };
        Ctx ctx{buf, cap, 0};
        const bool ok = fat::Fat32ReadFileStream(
            vol, &v.fat32_entry,
            [](const duetos::u8* data, duetos::u64 len, void* cx) -> bool
            {
                auto* c = static_cast<Ctx*>(cx);
                for (duetos::u64 i = 0; i < len && c->used < c->cap; ++i)
                {
                    c->buf[c->used++] = static_cast<char>(data[i]);
                }
                return c->used < c->cap; // stop streaming once full
            },
            &ctx);
        if (!ok && ctx.used == 0)
        {
            return static_cast<u32>(-1);
        }
        return ctx.used;
    }
    if (v.backend == VfsBackend::Ext4)
    {
        // ext4 read-only: re-derive the inode from its number (a stable
        // handle the VfsNode snapshotted), then stream the extent-mapped
        // body into `buf` clamped to `cap`.
        namespace ext4 = duetos::fs::ext4;
        const ext4::Volume* vol = ext4::Ext4VolumeByHandle(v.ext4_block_handle);
        if (vol == nullptr)
        {
            return static_cast<u32>(-1);
        }
        const u32 generation = vol->block_generation;
        ext4::InodeInfo info{};
        if (!ext4::Ext4ReadInode(*vol, v.ext4_inode, &info))
        {
            return static_cast<u32>(-1);
        }
        duetos::u64 got = 0;
        // Another disk in the slot since the inode was read: not this file.
        if (!ext4::Ext4ReadFile(*vol, info, 0, buf, cap, &got) || vol->block_generation != generation)
        {
            return static_cast<u32>(-1);
        }
        return static_cast<u32>(got);
    }
    if (v.backend == VfsBackend::Ntfs)
    {
        // NTFS read-only: re-read the MFT record for the snapshotted
        // reference, apply the USA fixup, resolve $DATA, then stream the
        // body into `buf` clamped to `cap`.
        namespace ntfs = duetos::fs::ntfs;
        const ntfs::Volume* vol = ntfs::NtfsVolumeByHandle(v.ntfs_block_handle);
        if (vol == nullptr || vol->mft_record_size > ntfs::kMaxMftRecordSize)
        {
            return static_cast<u32>(-1);
        }
        const u32 generation = vol->block_generation;
        duetos::u8 rec[ntfs::kMaxMftRecordSize];
        if (!ntfs::NtfsReadMftRecord(*vol, v.ntfs_mft_reference, rec))
        {
            return static_cast<u32>(-1);
        }
        ntfs::DataLocation data{};
        if (!ntfs::NtfsResolveData(*vol, rec, &data) || !data.valid)
        {
            return static_cast<u32>(-1);
        }
        duetos::u64 got = 0;
        if (!ntfs::NtfsReadFile(*vol, rec, data, 0, buf, cap, &got) || vol->block_generation != generation)
        {
            return static_cast<u32>(-1);
        }
        return static_cast<u32>(got);
    }
    if (v.backend == VfsBackend::Exfat)
    {
        // The node carries the DirEntry and the mount it came from: a disk
        // mounted into the slot since then is refused.
        const i64 got = duetos::fs::exfat::ExfatReadAtPinned(v.exfat_volume_idx, v.expected_mount_incarnation,
                                                             &v.exfat_entry, 0, buf, cap);
        if (got < 0)
        {
            return static_cast<u32>(-1);
        }
        return static_cast<u32>(got);
    }
    if (v.backend != VfsBackend::DuetFs)
    {
        // RamVol / unknown backends have no streaming read path here.
        return static_cast<u32>(-1);
    }
    // DuetFS — read sequential chunks until the buffer is full or
    // the file ends.
    namespace df = duetos::fs::duetfs;
    const df::Device dev = df::DeviceForMountHandleForGeneration(v.duetfs_block_handle, v.expected_block_generation);
    u32 used = 0;
    while (used < cap)
    {
        duetos::usize got = 0;
        const u32 st = df::duetfs_read_file(&dev, v.duetfs_node_id, used, buf + used, cap - used, &got);
        if (st != df::kStatusOk)
        {
            return used > 0 ? used : static_cast<u32>(-1);
        }
        if (got == 0)
        {
            break;
        }
        used += static_cast<u32>(got);
    }
    return used;
}

bool ShellStreamFat32(const duetos::fs::fat32::Volume* v, const duetos::fs::fat32::DirEntry* e,
                      bool (*cb)(const u8* data, u64 len, void* ctx), void* ctx, bool* stopped)
{
    struct Stream
    {
        bool (*cb)(const u8* data, u64 len, void* ctx);
        void* ctx;
        bool stopped;
    };
    Stream s{cb, ctx, false};
    const bool ok = duetos::fs::fat32::Fat32ReadFileStream(
        v, e,
        [](const u8* data, u64 len, void* cx) -> bool
        {
            auto* st = static_cast<Stream*>(cx);
            st->stopped = ShellStopRequested();
            return !st->stopped && st->cb(data, len, st->ctx);
        },
        &s);
    *stopped = s.stopped;
    return ok || s.stopped;
}

// Walk `scratch[0..n)` and populate `offs`/`lens` with one
// entry per line (excluding the terminating '\n'). Unterminated
// final line is counted. Returns number of lines written (capped).
u32 SliceLines(const char* scratch, u32 n, u32* offs, u32* lens, u32 cap)
{
    u32 count = 0;
    u32 start = 0;
    for (u32 i = 0; i <= n && count < cap; ++i)
    {
        const bool at_end = (i == n);
        if (at_end || scratch[i] == '\n')
        {
            offs[count] = start;
            lens[count] = i - start;
            ++count;
            start = i + 1;
        }
    }
    return count;
}

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteln;
namespace quota = duetos::fs::quota;

const char* QuotaPolicyErrorText(quota::QuotaPolicyStatus st)
{
    switch (st)
    {
    case quota::QuotaPolicyStatus::Ok:
        return "OK";
    case quota::QuotaPolicyStatus::BadArg:
        return "BAD MOUNT POINT OR LIMIT (SOFT MUST NOT EXCEED HARD)";
    case quota::QuotaPolicyStatus::Unsupported:
        return "ONLY FAT32 AND RAMVOL VOLUMES SUPPORT QUOTAS";
    case quota::QuotaPolicyStatus::NotEnabled:
        return "NO QUOTA ON THAT MOUNT (USE `quota on`)";
    case quota::QuotaPolicyStatus::Full:
        return "QUOTA TABLE FULL";
    case quota::QuotaPolicyStatus::Busy:
        return "THAT VOLUME ALREADY HAS A QUOTA THROUGH ANOTHER MOUNT POINT";
    }
    return "ERROR";
}

// A limit in KiB or files; 0 = none. Capped so the byte value cannot wrap.
bool ParseLimit(const char* s, u64* out)
{
    return ParseU64Str(s, out) && *out <= (1ull << 50);
}

void QuotaReport()
{
    quota::QuotaPolicyMount mount{};
    u32 shown = 0;
    for (u32 i = 0; quota::QuotaPolicyGet(i, &mount); ++i, ++shown)
    {
        ConsoleWrite(mount.mount_point);
        ConsoleWriteln(mount.attached ? "  (ENFORCED)" : "  (NOT MOUNTED)");
        for (u32 u = 0; mount.attached && u < mount.user_count; ++u)
        {
            char text[512];
            if (quota::QuotaFormatReport(mount.volume_id, mount.users[u].uid, false, text, sizeof(text),
                                         quota::QuotaPolicyNow()) != 0u)
            {
                ConsoleWrite(text);
            }
        }
    }
    if (shown == 0u)
    {
        ConsoleWriteln("QUOTA: NONE ENABLED");
    }
}

} // namespace

void CmdQuota(u32 argc, char** argv)
{
    if (argc < 2 || StrEq(argv[1], "report"))
    {
        QuotaReport();
        return;
    }
    const bool on = argc == 3 && StrEq(argv[1], "on");
    const bool off = argc == 3 && StrEq(argv[1], "off");
    const bool set = (argc == 6 || argc == 8) && StrEq(argv[1], "set");
    if (!on && !off && !set)
    {
        ConsoleWriteln("USAGE: quota [report | on MOUNT | off MOUNT |");
        ConsoleWriteln("              set MOUNT UID SOFT-KIB HARD-KIB [SOFT-FILES HARD-FILES]]");
        ShellSetExit(1);
        return;
    }
    if (!RequireAdmin("QUOTA"))
    {
        return;
    }
    quota::QuotaPolicyStatus st = quota::QuotaPolicyStatus::BadArg;
    if (on)
    {
        st = quota::QuotaPolicyEnable(argv[2]);
    }
    else if (off)
    {
        st = quota::QuotaPolicyDisable(argv[2]);
    }
    else
    {
        u64 uid = 0;
        u64 soft_kib = 0;
        u64 hard_kib = 0;
        u64 soft_files = 0;
        u64 hard_files = 0;
        const bool parsed = ParseU64Str(argv[3], &uid) && uid < quota::kQuotaPolicyMaxUid &&
                            ParseLimit(argv[4], &soft_kib) && ParseLimit(argv[5], &hard_kib) &&
                            (argc == 6 || (ParseLimit(argv[6], &soft_files) && ParseLimit(argv[7], &hard_files)));
        if (parsed)
        {
            st = quota::QuotaPolicySetLimit(argv[2], static_cast<u32>(uid), soft_kib * 1024u, hard_kib * 1024u,
                                            soft_files, hard_files);
        }
    }
    if (st != quota::QuotaPolicyStatus::Ok)
    {
        ConsoleWrite("QUOTA: ");
        ConsoleWriteln(QuotaPolicyErrorText(st));
        ShellSetExit(1);
        return;
    }
    ConsoleWriteln(quota::QuotaPolicySave() ? "QUOTA: SAVED"
                                            : "QUOTA: APPLIED, BUT NOT SAVED (NO SYSTEM VOLUME, OR THE WRITE FAILED)");
}

} // namespace duetos::core::shell::internal
