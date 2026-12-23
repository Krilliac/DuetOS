/*
 * DuetOS — kernel shell: filesystem I/O helpers.
 *
 * Sibling TU of shell.cpp. Houses the read-only file readers (by
 * path: streaming or whole onto the heap) and the line-slicing
 * helpers shared by every command that processes file content.
 *
 * Hoisted out of shell.cpp so the next round of command bucket
 * extractions has a public surface to share.
 */

#include "shell/shell_internal.h"

#include "crypto/wipe.h"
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
#include "mm/kheap.h"

namespace duetos::core::shell::internal
{

// Read the start of a file into a small fixed buffer: tmpfs (/tmp/<leaf>)
// or any mount but RamVol. Returns the number of bytes copied (up to `cap`)
// or u32 max on a miss or a failed read. Never dereferences a nullptr out
// buffer.
//
// A file longer than `cap` is clamped silently, so only the callers named in
// shell_internal.h may use this. CmdCp passes `cap = limit + 1` and treats a
// return above `limit` as "too large".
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
    // Everything else resolves through the one cross-mount path, so this
    // reaches the same volumes `cat` does — ramfs, FAT32 disks at
    // /disk/<idx> (and the /fat alias), and DuetFS.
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
        // A failed read, or a chain that ends before the size, is not the file.
        if (!ok || (ctx.used < ctx.cap && ctx.used < v.fat32_entry.size_bytes))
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
        ext4::InodeInfo info{};
        if (!ext4::Ext4ReadInode(*vol, v.ext4_inode, &info))
        {
            return static_cast<u32>(-1);
        }
        duetos::u64 got = 0;
        // Another disk in the slot since the lookup: not this file.
        if (!ext4::Ext4ReadFile(*vol, info, 0, buf, cap, &got) || vol->block_generation != v.expected_block_generation)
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
        if (!ntfs::NtfsReadFile(*vol, rec, data, 0, buf, cap, &got) ||
            vol->block_generation != v.expected_block_generation)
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
            return static_cast<u32>(-1);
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

ShellReadStatus ShellStreamFat32File(const duetos::fs::fat32::Volume* v, const duetos::fs::fat32::DirEntry* e,
                                     ShellSinkFn sink, void* ctx)
{
    struct Count
    {
        ShellSinkFn sink;
        void* ctx;
        u64 got;
        bool refused;
    };
    Count c{sink, ctx, 0, false};
    bool stopped = false;
    const bool ok = ShellStreamFat32(
        v, e,
        [](const u8* data, u64 len, void* cx) -> bool
        {
            auto* s = static_cast<Count*>(cx);
            s->got += len;
            s->refused = !s->sink(data, len, s->ctx);
            return !s->refused;
        },
        &c, &stopped);
    if (stopped)
    {
        return ShellReadStatus::Stopped;
    }
    // A chain that ends before the entry's size streams "successfully".
    if (!ok || (!c.refused && c.got < e->size_bytes))
    {
        return ShellReadStatus::IoError;
    }
    return ShellReadStatus::Ok;
}

ShellReadStatus ShellStreamFile(const char* path, ShellSinkFn sink, void* ctx, ShellLookup lookup)
{
    if (path == nullptr)
    {
        return ShellReadStatus::NotFound;
    }
    if (const char* tmp_leaf = TmpLeaf(path); tmp_leaf != nullptr && *tmp_leaf != '\0')
    {
        // In pieces: a pipe file can be large. A public file fits one piece.
        // One replaced or removed between two pieces is an error, never a
        // mix of two bodies.
        char piece[duetos::fs::kTmpFsContentMax];
        const duetos::crypto::ScopeWipe wipe_piece{piece, sizeof(piece)};
        u64 generation = 0;
        for (u32 offset = 0;;)
        {
            u32 len = 0;
            if (!duetos::fs::TmpFsReadAt(tmp_leaf, offset, piece, sizeof(piece), &len, &generation))
            {
                return generation == 0 ? ShellReadStatus::NotFound : ShellReadStatus::IoError;
            }
            if (ShellStopRequested())
            {
                return ShellReadStatus::Stopped;
            }
            if (len == 0 || !sink(reinterpret_cast<const u8*>(piece), len, ctx))
            {
                return ShellReadStatus::Ok;
            }
            offset += len;
        }
    }
    bool root_directory = false;
    if (lookup == ShellLookup::Fat32RootDir)
    {
        const auto* vol = duetos::fs::fat32::Fat32Volume(0);
        duetos::fs::fat32::DirEntry ent;
        if (vol != nullptr && duetos::fs::fat32::Fat32LookupPath(vol, path, &ent))
        {
            if ((ent.attributes & 0x10) == 0)
            {
                return ShellStreamFat32File(vol, &ent, sink, ctx);
            }
            root_directory = true;
        }
    }
    char alias_buf[256];
    const char* rpath = DiskAliasPath(path, alias_buf, sizeof(alias_buf));
    const duetos::fs::VfsNode n = duetos::fs::VfsResolve(duetos::fs::RamfsTrustedRoot(), rpath, sizeof(alias_buf));
    if (!duetos::fs::VfsNodeIsValid(n))
    {
        return root_directory ? ShellReadStatus::IsDirectory : ShellReadStatus::NotFound;
    }
    if (!duetos::fs::VfsNodeIsFile(n))
    {
        return ShellReadStatus::IsDirectory;
    }
    return VfsStreamNode(n, sink, ctx);
}

void ShellReportRead(const char* cmd, const char* path, ShellReadStatus status)
{
    const char* why = nullptr;
    switch (status)
    {
    case ShellReadStatus::Ok:
    case ShellReadStatus::Stopped:
        return;
    case ShellReadStatus::NotFound:
        why = ": NO SUCH FILE: ";
        break;
    case ShellReadStatus::IsDirectory:
        why = ": IS A DIRECTORY: ";
        break;
    case ShellReadStatus::IoError:
        why = ": I/O ERROR: ";
        break;
    case ShellReadStatus::TooBigForDevice:
        why = ": FILE CLAIMS MORE THAN ITS DEVICE HOLDS: ";
        break;
    }
    ShellSetExit(1);
    duetos::drivers::video::ConsoleWrite(cmd);
    duetos::drivers::video::ConsoleWrite(why);
    duetos::drivers::video::ConsoleWriteln(path);
}

ShellFileBody::~ShellFileBody()
{
    if (m_data != nullptr)
    {
        duetos::crypto::VolatileZero(m_data, m_capacity);
        duetos::mm::KFree(m_data);
    }
}

ShellAppend ShellFileBody::Append(const u8* data, u64 len, u32 max)
{
    if (m_size > max || len > max - m_size)
    {
        return ShellAppend::TooLarge;
    }
    const u32 need = m_size + static_cast<u32>(len);
    if (m_data == nullptr || need > m_capacity)
    {
        u32 capacity = m_capacity != 0 ? m_capacity : 4096u;
        while (capacity < need)
        {
            capacity = capacity > max / 2u ? max : capacity * 2u;
        }
        auto* grown = static_cast<u8*>(duetos::mm::KMalloc(capacity));
        if (grown == nullptr)
        {
            return ShellAppend::NoMemory;
        }
        for (u32 i = 0; i < m_size; ++i)
        {
            grown[i] = m_data[i];
        }
        if (m_data != nullptr)
        {
            duetos::crypto::VolatileZero(m_data, m_capacity);
            duetos::mm::KFree(m_data);
        }
        m_data = grown;
        m_capacity = capacity;
    }
    for (u64 i = 0; i < len; ++i)
    {
        m_data[m_size + i] = data[i];
    }
    m_size = need;
    return ShellAppend::Ok;
}

bool ShellFileBody::Load(const char* cmd, const char* path, u32 max, ShellLookup lookup)
{
    struct Ctx
    {
        ShellFileBody* body;
        u32 max;
        ShellAppend result;
    };
    Clear();
    Ctx ctx{this, max, Append(nullptr, 0, max)}; // an empty file has a buffer too
    ShellReadStatus status = ShellReadStatus::Ok;
    if (ctx.result == ShellAppend::Ok)
    {
        status = ShellStreamFile(
            path,
            [](const u8* data, u64 len, void* cx) -> bool
            {
                auto* c = static_cast<Ctx*>(cx);
                c->result = c->body->Append(data, len, c->max);
                return c->result == ShellAppend::Ok;
            },
            &ctx, lookup);
    }
    if (status != ShellReadStatus::Ok)
    {
        ShellReportRead(cmd, path, status);
        return false;
    }
    if (ctx.result == ShellAppend::Ok)
    {
        return true;
    }
    ShellSetExit(1);
    duetos::drivers::video::ConsoleWrite(cmd);
    if (ctx.result == ShellAppend::TooLarge)
    {
        duetos::drivers::video::ConsoleWrite(": FILE TOO LARGE (MAX ");
        WriteU64Dec(max);
        duetos::drivers::video::ConsoleWrite(" BYTES): ");
    }
    else
    {
        duetos::drivers::video::ConsoleWrite(": OUT OF MEMORY: ");
    }
    duetos::drivers::video::ConsoleWriteln(path);
    return false;
}

bool ShellPrintBytes(const char* text, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        if (i % 512u == 0 && ShellStopRequested())
        {
            return false;
        }
        duetos::drivers::video::ConsoleWriteChar(text[i]);
    }
    return true;
}

ShellLineTable::~ShellLineTable()
{
    if (m_offs != nullptr)
    {
        duetos::mm::KFree(m_offs);
    }
}

bool ShellLineTable::Build(const char* cmd, const char* path, const char* text, u32 n)
{
    u32 lines = 0;
    for (u32 i = 0; i < n; ++i)
    {
        lines += text[i] == '\n' ? 1u : 0u;
    }
    lines += (n > 0 && text[n - 1] != '\n') ? 1u : 0u;
    // One entry more: SliceLines also gives the empty line after a final '\n'.
    const u32 cap = lines + 1u;
    if (lines <= kShellMaxLines)
    {
        m_offs = static_cast<u32*>(duetos::mm::KMalloc(u64{cap} * 2u * sizeof(u32)));
        if (m_offs != nullptr)
        {
            m_lens = m_offs + cap;
            m_count = SliceLines(text, n, m_offs, m_lens, cap);
            return true;
        }
    }
    ShellSetExit(1);
    duetos::drivers::video::ConsoleWrite(cmd);
    if (lines > kShellMaxLines)
    {
        duetos::drivers::video::ConsoleWrite(": TOO MANY LINES (MAX ");
        WriteU64Dec(kShellMaxLines);
        duetos::drivers::video::ConsoleWrite("): ");
    }
    else
    {
        duetos::drivers::video::ConsoleWrite(": OUT OF MEMORY: ");
    }
    duetos::drivers::video::ConsoleWriteln(path);
    return false;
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
