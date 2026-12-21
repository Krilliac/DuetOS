// DuetFS — boot bring-up + root-boot handoff + self-test.
//
// DuetFsBoot creates the kernel's primary DuetFS volume on a 256 KiB
// RAM block device, formats it (mkfs), seeds the root-boot layout
// (/etc, /bin, /system, /tmp, /etc/version, /etc/root_mode), registers
// it in the VFS mount table at "/duetfs", and scans kernel block
// devices to mount any on-disk v9 DuetFS volumes at "/disks/duetfs<N>".
//
// DuetFsSelfTest exercises the full v9 surface (mkfs, create, write,
// read, readdir, unlink, truncate, multi-extent, SB/block CRC, fsck +
// repair, symlinks + loop detection, hard links, journal apply + torn-
// write replay, AES-256-XTS, Argon2id, LZ4, snapshots, xattrs, and
// idempotent root-layout seeding) against a SCRATCH RAM disk so the
// boot mount stays untouched. All large scratch buffers live on the
// kernel heap (`SelfTestScratch`) and sub-phases are split with
// `[[gnu::noinline]]` so `-O0` debug builds keep stack frames tiny.

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/mount.h"
#include "fs/object_generation.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/types.h"

namespace duetos::fs::duetfs
{

namespace
{

bool BytesEqual(const u8* a, const char* literal, usize n)
{
    for (usize i = 0; i < n; ++i)
    {
        if (a[i] != static_cast<u8>(literal[i]))
        {
            return false;
        }
    }
    return true;
}

void ZeroBytes(u8* dst, usize len)
{
    for (usize i = 0; i < len; ++i)
    {
        dst[i] = 0;
    }
}

usize BoundedStrLen(const char* s, usize max_len)
{
    if (s == nullptr)
    {
        return 0;
    }
    usize n = 0;
    while (n < max_len && s[n] != '\0')
    {
        ++n;
    }
    return n;
}

void Expect(bool cond, const char* what)
{
    if (!cond)
    {
        duetos::core::Panic("duetfs/selftest", what);
    }
}

void ExpectStatus(u32 got, u32 want, const char* what)
{
    if (got != want)
    {
        duetos::core::PanicWithValue("duetfs/selftest", what, static_cast<u64>(got));
    }
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

constexpr u32 kNodeParentIdOffset = 20;

u32 NodeFieldOffset(u32 node_id, u32 field_off)
{
    constexpr u32 kNodeTableLba = 3;
    constexpr u32 kNodesPerBlock = kBlockSize / kNodeSize;
    // Cap node_id so `lba * kBlockSize` can't wrap u32. With
    // kBlockSize=4096 the wrap point is lba >= 2^20, i.e.
    // node_id >= 2^20 * kNodesPerBlock. Real DuetFS images
    // never reach that — but a malformed on-disk inode pointer
    // could, so refuse before the multiply. Callers treat a
    // returned 0 as "block 0 / superblock" which then fails the
    // downstream signature check.
    constexpr u32 kMaxNodeId = 0x10000000U; // 256 Mi nodes
    if (node_id >= kMaxNodeId)
        return 0;
    const u32 lba = kNodeTableLba + node_id / kNodesPerBlock;
    return lba * kBlockSize + (node_id % kNodesPerBlock) * kNodeSize + field_off;
}

u32 ReadNodeField(const u8* image, u32 node_id, u32 field_off)
{
    return ReadLe32(image + NodeFieldOffset(node_id, field_off));
}

void WriteNodeField(u8* image, u32 node_id, u32 field_off, u32 v)
{
    WriteLe32(image + NodeFieldOffset(node_id, field_off), v);
}

u32 ReadNodeExtentCount(const u8* image, u32 node_id)
{
    constexpr u32 kNodeExtentCountOffset = 8;
    return ReadNodeField(image, node_id, kNodeExtentCountOffset);
}

u32 ReadNodeExtentBlocks(const u8* image, u32 node_id, u32 extent_idx)
{
    constexpr u32 kNodeExtentsOffset = 32 + 64;
    return ReadNodeField(image, node_id, kNodeExtentsOffset + extent_idx * 8 + 4);
}

u32 ReadNodeXattrLba(const u8* image, u32 node_id)
{
    constexpr u32 kNodeXattrExtentOffset = 32 + 64 + kMaxInlineExtents * 8;
    return ReadNodeField(image, node_id, kNodeXattrExtentOffset);
}

// Boot RAM disk + on-disk mount registry state.
constinit sync::SpinLock g_mount_registry_lock = {};
constinit u32 g_boot_handle = kBootHandleSentinel;
constinit bool g_boot_mounted = false;
constinit DiskMountRegistry g_disk_mounts = {};

// Boot RAM disk + scratch RAM disk live in .bss. mkfs zeroes them
// in place via the block-device read/write callbacks.
alignas(16) u8 g_boot_image[kBootImageBytes];
alignas(16) u8 g_scratch_image[kBootImageBytes];

struct ScopedSelfTestScratch
{
    SelfTestScratch* ptr = nullptr;

    explicit ScopedSelfTestScratch(SelfTestScratch* p) : ptr(p) {}
    ~ScopedSelfTestScratch()
    {
        if (ptr != nullptr)
        {
            duetos::mm::KFree(ptr);
        }
    }
    ScopedSelfTestScratch(const ScopedSelfTestScratch&) = delete;
    ScopedSelfTestScratch& operator=(const ScopedSelfTestScratch&) = delete;
};

bool EnsureRootDir(const Device& dev, const char* path, usize path_with_nul)
{
    u32 id = 0;
    const u32 st = duetfs_create_path(&dev, reinterpret_cast<const u8*>(path), path_with_nul, kKindDir, &id);
    if (st == kStatusOk)
    {
        return true;
    }
    if (st == kStatusNameExists)
    {
        LookupResult res{};
        const u32 lst = duetfs_lookup(&dev, reinterpret_cast<const u8*>(path), path_with_nul, &res);
        return lst == kStatusOk && res.kind == kKindDir;
    }
    return false;
}

bool EnsureRootFile(const Device& dev, const char* path, usize path_with_nul, const char* content, usize content_len)
{
    u32 file_id = 0;
    u32 prev_size = 0;
    const u32 st = duetfs_create_path(&dev, reinterpret_cast<const u8*>(path), path_with_nul, kKindFile, &file_id);
    if (st == kStatusNameExists)
    {
        LookupResult res{};
        const u32 lst = duetfs_lookup(&dev, reinterpret_cast<const u8*>(path), path_with_nul, &res);
        if (lst != kStatusOk || res.kind != kKindFile)
        {
            return false;
        }
        file_id = res.node_id;
        prev_size = res.size_bytes;
    }
    else if (st != kStatusOk)
    {
        return false;
    }

    if (content_len > 0)
    {
        usize wrote = 0;
        const u32 wst = duetfs_write_at(&dev, file_id, 0, content, content_len, &wrote);
        if (wst != kStatusOk || wrote != content_len)
        {
            return false;
        }
    }
    if (prev_size > content_len)
    {
        if (duetfs_truncate(&dev, file_id, static_cast<u32>(content_len)) != kStatusOk)
        {
            return false;
        }
    }
    return true;
}

// -----------------------------------------------------------------
// Self-test sub-phases (`[[gnu::noinline]]`, tiny stack frames).
// -----------------------------------------------------------------

[[gnu::noinline]] void SelfTestPhaseCore(const Device& scratch, u32* out_hello_id)
{
    // 1. mkfs round-trip.
    Expect(duetfs_probe(&scratch) == 0, "fresh buffer probed as valid before mkfs");
    ExpectStatus(duetfs_mkfs(&scratch), kStatusOk, "mkfs failed");
    Expect(duetfs_probe(&scratch) == 1, "post-mkfs probe rejected");

    // 2. Resolve the root dir.
    LookupResult res{};
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/"), 2, &res), kStatusOk, "lookup / failed");
    Expect(res.kind == kKindDir && res.node_id == kRootNodeId, "root not a dir");

    // 3. Create + write + read back a file.
    u32 hello_id = 0;
    ExpectStatus(duetfs_create_path(&scratch, reinterpret_cast<const u8*>("/hello.txt"), 11, kKindFile, &hello_id),
                 kStatusOk, "create /hello.txt failed");
    const char payload[] = "Hello, DuetFS v1!";
    usize wrote = 0;
    ExpectStatus(duetfs_write_at(&scratch, hello_id, 0, payload, sizeof(payload) - 1, &wrote), kStatusOk,
                 "write /hello.txt failed");
    Expect(wrote == sizeof(payload) - 1, "write short");

    u8 read_buf[64] = {};
    usize got = 0;
    ExpectStatus(duetfs_read_file(&scratch, hello_id, 0, read_buf, sizeof(read_buf), &got), kStatusOk,
                 "read /hello.txt failed");
    Expect(got == sizeof(payload) - 1, "read short");
    Expect(BytesEqual(read_buf, payload, got), "read payload mismatch");

    // 4. Nested directory + file.
    u32 etc_id = 0;
    ExpectStatus(duetfs_create_path(&scratch, reinterpret_cast<const u8*>("/etc"), 5, kKindDir, &etc_id), kStatusOk,
                 "mkdir /etc failed");
    u32 ver_id = 0;
    ExpectStatus(duetfs_create_path(&scratch, reinterpret_cast<const u8*>("/etc/version"), 13, kKindFile, &ver_id),
                 kStatusOk, "create /etc/version failed");
    const char ver[] = "v1.0\n";
    ExpectStatus(duetfs_write_at(&scratch, ver_id, 0, ver, sizeof(ver) - 1, &wrote), kStatusOk,
                 "write /etc/version failed");
    Expect(wrote == sizeof(ver) - 1, "etc/version write short");
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/etc/version"), 13, &res), kStatusOk,
                 "lookup /etc/version failed");
    Expect(res.kind == kKindFile && res.size_bytes == sizeof(ver) - 1, "etc/version mis-stat");

    // 4b. readdir — /etc holds exactly one child ("version"); a
    //     second page returns 0; readdir on a file is NotADir.
    DirEntry dents[4];
    duetos::usize dcount = 99;
    ExpectStatus(duetfs_readdir(&scratch, etc_id, 0, dents, 4, &dcount), kStatusOk, "readdir /etc failed");
    Expect(dcount == 1, "readdir /etc count != 1");
    Expect(dents[0].node_id == ver_id && dents[0].kind == kKindFile, "readdir /etc entry mis-stat");
    Expect(dents[0].name_len == 7 && dents[0].name[0] == 'v' && dents[0].name[6] == 'n', "readdir /etc name mismatch");
    dcount = 99;
    ExpectStatus(duetfs_readdir(&scratch, etc_id, 1, dents, 4, &dcount), kStatusOk, "readdir /etc page2 failed");
    Expect(dcount == 0, "readdir /etc page2 not empty");
    Expect(duetfs_readdir(&scratch, ver_id, 0, dents, 4, &dcount) == kStatusNotADir,
           "readdir on a file did not return NotADir");

    // 5. Unlink ordering — non-empty dir refused, file allowed,
    //    then empty dir allowed.
    Expect(duetfs_unlink_path(&scratch, reinterpret_cast<const u8*>("/etc"), 5) == kStatusDirNotEmpty,
           "unlink /etc on non-empty dir succeeded");
    ExpectStatus(duetfs_unlink_path(&scratch, reinterpret_cast<const u8*>("/etc/version"), 13), kStatusOk,
                 "unlink /etc/version failed");
    ExpectStatus(duetfs_unlink_path(&scratch, reinterpret_cast<const u8*>("/etc"), 5), kStatusOk,
                 "unlink /etc (empty) failed");
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/etc/version"), 13, &res), kStatusNotFound,
                 "post-unlink lookup unexpectedly hit");

    // 6. Truncate — grow + shrink + read.
    ExpectStatus(duetfs_truncate(&scratch, hello_id, 8192), kStatusOk, "grow truncate failed");
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/hello.txt"), 11, &res), kStatusOk,
                 "post-truncate lookup failed");
    Expect(res.size_bytes == 8192, "post-truncate size wrong");
    ExpectStatus(duetfs_truncate(&scratch, hello_id, 4), kStatusOk, "shrink truncate failed");
    Expect(ReadNodeExtentCount(g_scratch_image, hello_id) == 1, "shrink truncate retained extra extents");
    Expect(ReadNodeExtentBlocks(g_scratch_image, hello_id, 0) == 1, "shrink truncate retained tail blocks");

    // Re-grow across the just-freed range. Bytes beyond the 4-byte
    // logical size must come back zero, not stale pre-shrink data.
    ExpectStatus(duetfs_truncate(&scratch, hello_id, 8192), kStatusOk, "regrow truncate failed");
    u8 zero_probe[32] = {};
    usize zero_got = 0;
    ExpectStatus(duetfs_read_file(&scratch, hello_id, 4, zero_probe, sizeof(zero_probe), &zero_got), kStatusOk,
                 "read post-regrow zero range failed");
    Expect(zero_got == sizeof(zero_probe), "post-regrow zero range short");
    for (usize i = 0; i < sizeof(zero_probe); ++i)
    {
        Expect(zero_probe[i] == 0, "post-regrow exposed stale truncate bytes");
    }
    ExpectStatus(duetfs_truncate(&scratch, hello_id, 4), kStatusOk, "second shrink truncate failed");

    // 7. ".." rejection.
    Expect(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/.."), 4, &res) == kStatusInvalid,
           "/.. unexpectedly accepted");

    *out_hello_id = hello_id;
}

[[gnu::noinline]] void SelfTestPhaseMultiExtentAndFsck(const Device& scratch, u32 hello_id, SelfTestScratch& buf)
{
    LookupResult res{};
    usize wrote = 0;
    usize got = 0;

    // 8. Multi-extent grow using off-stack 12 KiB pattern + readback buffers.
    u32 big_id = 0;
    ExpectStatus(duetfs_create_path(&scratch, reinterpret_cast<const u8*>("/big.bin"), 9, kKindFile, &big_id),
                 kStatusOk, "create /big.bin failed");
    u8* pattern = buf.buf_a;
    u8* readback = buf.buf_b;
    for (u32 i = 0; i < kSelfTestBigBytes; ++i)
    {
        pattern[i] = static_cast<u8>((i * 7 + 13) & 0xFF);
        readback[i] = 0;
    }
    ExpectStatus(duetfs_write_at(&scratch, big_id, 0, pattern, kSelfTestBigBytes, &wrote), kStatusOk,
                 "write /big.bin failed");
    Expect(wrote == kSelfTestBigBytes, "big write short");
    ExpectStatus(duetfs_read_file(&scratch, big_id, 0, readback, kSelfTestBigBytes, &got), kStatusOk,
                 "read /big.bin failed");
    Expect(got == kSelfTestBigBytes, "big read short");
    for (u32 i = 0; i < kSelfTestBigBytes; ++i)
    {
        if (readback[i] != pattern[i])
        {
            duetos::core::PanicWithValue("duetfs/selftest", "big readback mismatch", i);
        }
    }

    // 9. CRC32 corruption detection on superblock.
    g_scratch_image[8] ^= 0x01u;
    Expect(duetfs_probe(&scratch) == 0, "probe accepted a CRC-corrupted SB");
    g_scratch_image[8] ^= 0x01u;

    // 10. fsck on a clean FS + parent-id cycle detection.
    FsckReport rep{};
    ExpectStatus(duetfs_fsck(&scratch, /*repair=*/0u, &rep), kStatusOk, "fsck clean failed");
    Expect(rep.leaked_blocks == 0 && rep.missing_blocks == 0 && rep.bad_extents == 0,
           "fsck bitmap reported issues on clean FS");
    Expect(rep.block_crc_mismatch == 0, "fsck found per-block CRC mismatch on clean FS");
    Expect(rep.link_count_mismatch == 0, "fsck found link_count drift on clean FS");
    Expect(rep.orphan_nodes == 0, "fsck found orphan nodes on clean FS");

    WriteNodeField(g_scratch_image, hello_id, kNodeParentIdOffset, hello_id);
    rep = FsckReport{};
    ExpectStatus(duetfs_fsck(&scratch, /*repair=*/0u, &rep), kStatusOk, "fsck parent-cycle probe failed");
    Expect(rep.orphan_nodes >= 1, "fsck missed parent_id cycle");
    WriteNodeField(g_scratch_image, hello_id, kNodeParentIdOffset, kRootNodeId);
    rep = FsckReport{};
    ExpectStatus(duetfs_fsck(&scratch, /*repair=*/0u, &rep), kStatusOk, "fsck post-cycle-restore failed");
    Expect(rep.orphan_nodes == 0, "fsck parent-cycle restore left orphan count");

    // 11. Symbolic link + lookup_follow + self-cycle detection.
    u32 sym_id = 0;
    ExpectStatus(duetfs_create_symlink(&scratch, reinterpret_cast<const u8*>("/linkme.txt"), 12,
                                       reinterpret_cast<const u8*>("/big.bin"), 9, &sym_id),
                 kStatusOk, "create_symlink failed");
    u8 lbuf[16] = {};
    usize lcopied = 0;
    ExpectStatus(duetfs_readlink(&scratch, sym_id, lbuf, sizeof(lbuf), &lcopied), kStatusOk, "readlink failed");
    Expect(lcopied == 8 && BytesEqual(lbuf, "/big.bin", 8), "readlink content wrong");
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/linkme.txt"), 12, &res), kStatusOk,
                 "lookup symlink failed");
    Expect(res.kind == kKindSymlink, "lookup symlink kind wrong");

    LookupResult fres{};
    ExpectStatus(duetfs_lookup_follow(&scratch, reinterpret_cast<const u8*>("/linkme.txt"), 12, &fres), kStatusOk,
                 "lookup_follow symlink failed");
    Expect(fres.kind == kKindFile, "lookup_follow returned non-file kind");
    Expect(fres.node_id != sym_id, "lookup_follow did not pivot off the symlink");
    u32 cycle_id = 0;
    ExpectStatus(duetfs_create_symlink(&scratch, reinterpret_cast<const u8*>("/cycle"), 7,
                                       reinterpret_cast<const u8*>("/cycle"), 7, &cycle_id),
                 kStatusOk, "create self-cycle symlink failed");
    Expect(duetfs_lookup_follow(&scratch, reinterpret_cast<const u8*>("/cycle"), 7, &fres) == kStatusSymlinkLoop,
           "self-cycle did not surface kStatusSymlinkLoop");
    ExpectStatus(duetfs_unlink_path(&scratch, reinterpret_cast<const u8*>("/cycle"), 7), kStatusOk,
                 "unlink self-cycle symlink failed");

    // 12. Hard link across directories.
    u32 hl_id = 0;
    ExpectStatus(duetfs_create_path(&scratch, reinterpret_cast<const u8*>("/hl.bin"), 8, kKindFile, &hl_id), kStatusOk,
                 "create /hl.bin failed");
    u32 etc2_id = 0;
    ExpectStatus(duetfs_create_path(&scratch, reinterpret_cast<const u8*>("/etc"), 5, kKindDir, &etc2_id), kStatusOk,
                 "rebuild /etc failed");
    ExpectStatus(duetfs_link(&scratch, reinterpret_cast<const u8*>("/hl.bin"), 8,
                             reinterpret_cast<const u8*>("/etc/hl.bin"), 12),
                 kStatusOk, "duetfs_link failed");
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/hl.bin"), 8, &res), kStatusOk,
                 "lookup /hl.bin post-link failed");
    Expect(res.node_id == hl_id, "hardlink node_id mismatch");
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/etc/hl.bin"), 12, &res), kStatusOk,
                 "lookup /etc/hl.bin post-link failed");
    Expect(res.node_id == hl_id, "hardlink dual-path node_id mismatch");

    // 13. Per-block CRC corruption detection on root dir block (kDataLba = 22).
    g_scratch_image[kDataLba * kBlockSize] ^= 0x01u;
    Expect(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/hello.txt"), 11, &res) == kStatusCorrupt,
           "read-time CRC check missed data-block corruption");
    rep = FsckReport{};
    ExpectStatus(duetfs_fsck(&scratch, /*repair=*/0u, &rep), kStatusOk, "fsck post-corrupt failed");
    Expect(rep.block_crc_mismatch >= 1, "fsck missed per-block CRC corruption");
    g_scratch_image[kDataLba * kBlockSize] ^= 0x01u;

    // 14. fsck repair + clean re-check.
    rep = FsckReport{};
    ExpectStatus(duetfs_fsck(&scratch, /*repair=*/1u, &rep), kStatusOk, "fsck repair failed");
    Expect(rep.repaired == 1, "fsck didn't claim repaired");
    rep = FsckReport{};
    ExpectStatus(duetfs_fsck(&scratch, /*repair=*/0u, &rep), kStatusOk, "post-repair fsck failed");
    Expect(rep.block_crc_mismatch == 0, "post-repair still has CRC mismatch");
}

[[gnu::noinline]] void SelfTestPhaseJournal(const Device& scratch, SelfTestScratch& buf)
{
    // 15. Journal happy-path: write a known block via duetfs_journal_apply,
    //     read it back through duetfs_block_read, verify descriptor cleared.
    {
        u8* jpayload = buf.buf_a;
        u8* jread = buf.buf_b;
        for (u32 i = 0; i < kBlockSize; ++i)
        {
            jpayload[i] = static_cast<u8>((i * 31 + 5) & 0xFF);
            jread[i] = 0;
        }
        const u32 tail_lba = kBootImageBlocks - 1;
        ExpectStatus(duetfs_journal_apply(&scratch, tail_lba, jpayload), kStatusOk, "journal_apply happy-path failed");
        ExpectStatus(duetfs_block_read(&scratch, tail_lba, jread), kStatusOk, "block_read post-journal_apply failed");
        for (u32 i = 0; i < kBlockSize; ++i)
        {
            if (jread[i] != jpayload[i])
            {
                duetos::core::PanicWithValue("duetfs/selftest", "journal_apply readback mismatch", i);
            }
        }
        Expect(duetfs_journal_state(&scratch) == 0, "journal state non-zero post-apply");
    }

    // 16. Journal torn-write recovery: inject COMMITTED descriptor without
    //     applying; verify read-only `duetfs_probe` preserves journal state,
    //     then trigger `Fs::open` via `duetfs_lookup` to replay the txn.
    {
        u8* torn_payload = buf.buf_a;
        u8* pre = buf.block_c;
        u8* mid = buf.block_d;
        u8* post = buf.block_e;
        for (u32 i = 0; i < kBlockSize; ++i)
        {
            torn_payload[i] = static_cast<u8>(0xA0u ^ (i & 0xFFu));
            pre[i] = 0;
            mid[i] = 0;
            post[i] = 0;
        }
        const u32 tail_lba = kBootImageBlocks - 2;
        ExpectStatus(duetfs_block_read(&scratch, tail_lba, pre), kStatusOk, "pre-injection block_read failed");

        ExpectStatus(duetfs_journal_inject_for_test(&scratch, tail_lba, torn_payload), kStatusOk,
                     "journal inject failed");
        Expect(duetfs_journal_state(&scratch) == 1, "journal state not COMMITTED after inject");

        ExpectStatus(duetfs_block_read(&scratch, tail_lba, mid), kStatusOk, "mid block_read failed");
        bool unchanged_pre_replay = true;
        for (u32 i = 0; i < kBlockSize; ++i)
        {
            if (mid[i] != pre[i])
            {
                unchanged_pre_replay = false;
                break;
            }
        }
        Expect(unchanged_pre_replay, "tail block changed before replay");

        // duetfs_probe inspects only block 0 (read-only, no Fs::open replay).
        Expect(duetfs_probe(&scratch) == 1, "probe failed pre-replay");
        Expect(duetfs_journal_state(&scratch) == 1, "read-only probe unexpectedly cleared journal");

        // A read-only device cannot replay: its FFI view overlays the
        // committed txn, so it reads the post-replay block, mounts, and
        // leaves the descriptor COMMITTED (triage B7).
        {
            Device read_only_view = scratch;
            read_only_view.read_only = 1;
            u8* ro_read = buf.buf_b;
            ExpectStatus(duetfs_block_read(&read_only_view, tail_lba, ro_read), kStatusOk,
                         "read-only block_read failed with a committed txn");
            for (u32 i = 0; i < kBlockSize; ++i)
            {
                if (ro_read[i] != torn_payload[i])
                {
                    duetos::core::PanicWithValue("duetfs/selftest", "read-only view missed the committed txn", i);
                }
            }
            LookupResult ro_res{};
            ExpectStatus(duetfs_lookup(&read_only_view, reinterpret_cast<const u8*>("/"), 2, &ro_res), kStatusOk,
                         "read-only mount refused a replayable committed txn");
            Expect(duetfs_journal_state(&scratch) == 1, "read-only mount cleared the journal");
        }

        // Trigger Fs::open via duetfs_lookup — replays the committed journal txn.
        LookupResult replay_res{};
        ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/"), 2, &replay_res), kStatusOk,
                     "lookup failed during journal replay");
        Expect(duetfs_journal_state(&scratch) == 0, "journal state non-zero post-replay");

        ExpectStatus(duetfs_block_read(&scratch, tail_lba, post), kStatusOk, "post block_read failed");
        for (u32 i = 0; i < kBlockSize; ++i)
        {
            if (post[i] != torn_payload[i])
            {
                duetos::core::PanicWithValue("duetfs/selftest", "torn-write replay mismatch", i);
            }
        }
    }
}

[[gnu::noinline]] void SelfTestPhaseCryptoAndLz4(const Device& scratch, SelfTestScratch& buf)
{
    // 17. AES-256-XTS round-trip on off-stack 4 KiB buffers.
    {
        u8 key[kXtsKeyBytes] = {};
        for (u32 i = 0; i < kXtsKeyBytes; ++i)
        {
            key[i] = static_cast<u8>(0x40u + i);
        }
        u8* plain = buf.block_c;
        u8* cipher = buf.block_d;
        for (u32 i = 0; i < kBlockSize; ++i)
        {
            plain[i] = static_cast<u8>((i * 11 + 17) & 0xFF);
            cipher[i] = plain[i];
        }
        ExpectStatus(duetfs_xts_encrypt_block(key, /*sector=*/42, cipher), kStatusOk, "xts encrypt failed");
        bool any_diff = false;
        for (u32 i = 0; i < kBlockSize; ++i)
        {
            if (cipher[i] != plain[i])
            {
                any_diff = true;
                break;
            }
        }
        Expect(any_diff, "xts encrypt produced identity");
        ExpectStatus(duetfs_xts_decrypt_block(key, /*sector=*/42, cipher), kStatusOk, "xts decrypt failed");
        for (u32 i = 0; i < kBlockSize; ++i)
        {
            if (cipher[i] != plain[i])
            {
                duetos::core::PanicWithValue("duetfs/selftest", "xts round-trip mismatch", i);
            }
        }
    }

    // 18. Argon2id KDF determinism (8 KiB, 1 iter, 1 lane).
    {
        const u8 pw1[] = "correct horse battery staple";
        const u8 salt[16] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                             0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10};
        u8 k1[kXtsKeyBytes] = {};
        u8 k2[kXtsKeyBytes] = {};
        ExpectStatus(duetfs_kdf_argon2id(pw1, sizeof(pw1) - 1, salt, sizeof(salt),
                                         /*m=*/8u, /*t=*/1u, /*p=*/1u, k1),
                     kStatusOk, "argon2id #1 failed");
        ExpectStatus(duetfs_kdf_argon2id(pw1, sizeof(pw1) - 1, salt, sizeof(salt),
                                         /*m=*/8u, /*t=*/1u, /*p=*/1u, k2),
                     kStatusOk, "argon2id #2 failed");
        for (u32 i = 0; i < kXtsKeyBytes; ++i)
        {
            if (k1[i] != k2[i])
            {
                duetos::core::PanicWithValue("duetfs/selftest", "argon2id determinism failed", i);
            }
        }
        const u8 pw2[] = "incorrect horse battery staple";
        u8 k3[kXtsKeyBytes] = {};
        ExpectStatus(duetfs_kdf_argon2id(pw2, sizeof(pw2) - 1, salt, sizeof(salt),
                                         /*m=*/8u, /*t=*/1u, /*p=*/1u, k3),
                     kStatusOk, "argon2id #3 failed");
        bool diff_pw = false;
        for (u32 i = 0; i < kXtsKeyBytes; ++i)
        {
            if (k3[i] != k1[i])
            {
                diff_pw = true;
                break;
            }
        }
        Expect(diff_pw, "argon2id different passwords produced same key");
    }

    // 19. LZ4 round-trip + DuetFS storage composition using off-stack buffers.
    {
        constexpr usize kPayloadLen = kSelfTestLz4PayloadBytes;
        constexpr usize kCompressCap = kSelfTestLz4CompressCap;
        u8* lz_plain = buf.block_c;
        u8* compressed = buf.buf_a;
        u8* decompressed = buf.block_d;
        u8* lz_readback = buf.buf_b;
        u8* final_decomp = buf.block_e;

        const char phrase[] = "duetfs/lz4 v7! ";
        for (usize i = 0; i < kPayloadLen; ++i)
        {
            lz_plain[i] = static_cast<u8>(phrase[i % (sizeof(phrase) - 1)]);
            decompressed[i] = 0;
            final_decomp[i] = 0;
        }
        ZeroBytes(compressed, kCompressCap);
        ZeroBytes(lz_readback, kCompressCap);

        const usize bound = duetfs_lz4_compress_bound(kPayloadLen);
        Expect(bound > 0 && bound <= kCompressCap, "lz4 bound out of range");
        usize comp_len = 0;
        ExpectStatus(duetfs_lz4_compress(lz_plain, kPayloadLen, compressed, kCompressCap, &comp_len), kStatusOk,
                     "lz4_compress failed");
        Expect(comp_len > 0 && comp_len < kPayloadLen, "lz4_compress produced no shrink");

        usize decomp_len = 0;
        ExpectStatus(duetfs_lz4_decompress(compressed, comp_len, decompressed, kPayloadLen, &decomp_len), kStatusOk,
                     "lz4_decompress failed");
        Expect(decomp_len == kPayloadLen, "lz4 decompressed size wrong");
        for (usize i = 0; i < kPayloadLen; ++i)
        {
            if (decompressed[i] != lz_plain[i])
            {
                duetos::core::PanicWithValue("duetfs/selftest", "lz4 round-trip mismatch", i);
            }
        }

        u32 lz_id = 0;
        ExpectStatus(duetfs_create_path(&scratch, reinterpret_cast<const u8*>("/lz4.bin"), 9, kKindFile, &lz_id),
                     kStatusOk, "create /lz4.bin failed");
        usize lz_wrote = 0;
        ExpectStatus(duetfs_write_at(&scratch, lz_id, 0, compressed, comp_len, &lz_wrote), kStatusOk,
                     "write /lz4.bin failed");
        Expect(lz_wrote == comp_len, "lz4 fs write short");
        usize lz_got = 0;
        ExpectStatus(duetfs_read_file(&scratch, lz_id, 0, lz_readback, kCompressCap, &lz_got), kStatusOk,
                     "read /lz4.bin failed");
        Expect(lz_got == comp_len, "lz4 fs read short");
        usize final_len = 0;
        ExpectStatus(duetfs_lz4_decompress(lz_readback, lz_got, final_decomp, kPayloadLen, &final_len), kStatusOk,
                     "lz4 final decompress failed");
        Expect(final_len == kPayloadLen, "lz4 final decompressed size wrong");
        for (usize i = 0; i < kPayloadLen; ++i)
        {
            if (final_decomp[i] != lz_plain[i])
            {
                duetos::core::PanicWithValue("duetfs/selftest", "lz4 fs round-trip mismatch", i);
            }
        }
    }
}

[[gnu::noinline]] void SelfTestPhaseSnapshotAndXattr(const Device& scratch, u32 hello_id)
{
    LookupResult res{};

    // 20. Snapshot round-trip.
    {
        u32 pre_id = 0;
        ExpectStatus(duetfs_create_path(&scratch, reinterpret_cast<const u8*>("/snap_pre.bin"), 14, kKindFile, &pre_id),
                     kStatusOk, "create /snap_pre.bin failed");
        const char pre_payload[] = "pre-snapshot";
        usize sw = 0;
        ExpectStatus(duetfs_write_at(&scratch, pre_id, 0, pre_payload, sizeof(pre_payload) - 1, &sw), kStatusOk,
                     "pre-snapshot write failed");

        Expect(duetfs_snapshot_present(&scratch) == 0, "snapshot already present pre-create");
        ExpectStatus(duetfs_snapshot_create(&scratch, /*ts_ns=*/123456789u), kStatusOk, "snapshot_create failed");
        Expect(duetfs_snapshot_present(&scratch) == 1, "snapshot not present post-create");

        u32 post_id = 0;
        ExpectStatus(
            duetfs_create_path(&scratch, reinterpret_cast<const u8*>("/snap_post.bin"), 15, kKindFile, &post_id),
            kStatusOk, "create /snap_post.bin failed");
        const char overwrite_payload[] = "post-overwrite";
        ExpectStatus(duetfs_write_at(&scratch, pre_id, 0, overwrite_payload, sizeof(overwrite_payload) - 1, &sw),
                     kStatusOk, "post-snapshot write failed");

        ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/snap_post.bin"), 15, &res), kStatusOk,
                     "post-snapshot lookup failed");
        u8 snap_buf[32] = {};
        usize rg = 0;
        ExpectStatus(duetfs_read_file(&scratch, pre_id, 0, snap_buf, sizeof(snap_buf), &rg), kStatusOk,
                     "post-snapshot read failed");
        Expect(BytesEqual(snap_buf, "post-overwrite", sizeof(overwrite_payload) - 1), "post-snapshot content wrong");

        ExpectStatus(duetfs_snapshot_restore(&scratch), kStatusOk, "snapshot_restore failed");
        Expect(duetfs_snapshot_present(&scratch) == 1, "snapshot vanished after restore");
        Expect(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/snap_post.bin"), 15, &res) == kStatusNotFound,
               "post-snapshot file survived restore");

        ZeroBytes(snap_buf, sizeof(snap_buf));
        ExpectStatus(duetfs_read_file(&scratch, pre_id, 0, snap_buf, sizeof(snap_buf), &rg), kStatusOk,
                     "post-restore read failed");
        Expect(BytesEqual(snap_buf, "pre-snapshot", sizeof(pre_payload) - 1), "post-restore content wrong");
    }

    // 21. xattr / ACL round-trip on /hello.txt.
    {
        const char* xpath = "/hello.txt";
        const u8 acl_value[8] = {0x02, 0x00, 0x00, 0x00, 0x07, 0x00, 0xFF, 0xFF};
        const char* acl_name = "system.posix_acl_access";
        const usize acl_name_len = 23;
        const char* note_name = "user.note";
        const usize note_name_len = 9;
        const char note_value[] = "the quick brown fox";
        const usize note_value_len = sizeof(note_value) - 1;

        ExpectStatus(duetfs_xattr_set(&scratch, reinterpret_cast<const u8*>(xpath), 11,
                                      reinterpret_cast<const u8*>(acl_name), acl_name_len, acl_value,
                                      sizeof(acl_value)),
                     kStatusOk, "xattr_set acl failed");
        ExpectStatus(duetfs_xattr_set(&scratch, reinterpret_cast<const u8*>(xpath), 11,
                                      reinterpret_cast<const u8*>(note_name), note_name_len,
                                      reinterpret_cast<const u8*>(note_value), note_value_len),
                     kStatusOk, "xattr_set note failed");

        u8 xbuf[64] = {};
        usize xlen = 0;
        ExpectStatus(duetfs_xattr_get(&scratch, reinterpret_cast<const u8*>(xpath), 11,
                                      reinterpret_cast<const u8*>(acl_name), acl_name_len, xbuf, sizeof(xbuf), &xlen),
                     kStatusOk, "xattr_get acl failed");
        Expect(xlen == sizeof(acl_value), "xattr acl wrong size");
        for (usize i = 0; i < sizeof(acl_value); ++i)
        {
            Expect(xbuf[i] == acl_value[i], "xattr acl content mismatch");
        }

        ZeroBytes(xbuf, sizeof(xbuf));
        ExpectStatus(duetfs_xattr_get(&scratch, reinterpret_cast<const u8*>(xpath), 11,
                                      reinterpret_cast<const u8*>(note_name), note_name_len, xbuf, sizeof(xbuf), &xlen),
                     kStatusOk, "xattr_get note failed");
        Expect(xlen == note_value_len, "xattr note wrong size");
        Expect(BytesEqual(xbuf, note_value, note_value_len), "xattr note content mismatch");

        u8 lbuf2[128] = {};
        usize llen = 0;
        ExpectStatus(duetfs_xattr_list(&scratch, reinterpret_cast<const u8*>(xpath), 11, lbuf2, sizeof(lbuf2), &llen),
                     kStatusOk, "xattr_list failed");
        Expect(llen == acl_name_len + 1 + note_name_len + 1, "xattr_list size wrong");

        const u32 xattr_lba = ReadNodeXattrLba(g_scratch_image, hello_id);
        Expect(xattr_lba >= kDataLba, "xattr lba missing before corruption probe");
        g_scratch_image[xattr_lba * kBlockSize] ^= 0x01u;
        xlen = 0;
        Expect(duetfs_xattr_get(&scratch, reinterpret_cast<const u8*>(xpath), 11, reinterpret_cast<const u8*>(acl_name),
                                acl_name_len, xbuf, sizeof(xbuf), &xlen) == kStatusCorrupt,
               "xattr_get accepted CRC-corrupted block");
        llen = 0;
        Expect(duetfs_xattr_list(&scratch, reinterpret_cast<const u8*>(xpath), 11, lbuf2, sizeof(lbuf2), &llen) ==
                   kStatusCorrupt,
               "xattr_list accepted CRC-corrupted block");
        Expect(duetfs_xattr_set(&scratch, reinterpret_cast<const u8*>(xpath), 11,
                                reinterpret_cast<const u8*>(note_name), note_name_len,
                                reinterpret_cast<const u8*>(note_value), note_value_len) == kStatusCorrupt,
               "xattr_set rewrote CRC-corrupted block");
        Expect(duetfs_xattr_remove(&scratch, reinterpret_cast<const u8*>(xpath), 11,
                                   reinterpret_cast<const u8*>(note_name), note_name_len) == kStatusCorrupt,
               "xattr_remove rewrote CRC-corrupted block");
        g_scratch_image[xattr_lba * kBlockSize] ^= 0x01u;

        ExpectStatus(duetfs_xattr_remove(&scratch, reinterpret_cast<const u8*>(xpath), 11,
                                         reinterpret_cast<const u8*>(note_name), note_name_len),
                     kStatusOk, "xattr_remove note failed");
        llen = 0;
        ExpectStatus(duetfs_xattr_list(&scratch, reinterpret_cast<const u8*>(xpath), 11, lbuf2, sizeof(lbuf2), &llen),
                     kStatusOk, "xattr_list post-remove failed");
        Expect(llen == acl_name_len + 1, "xattr_list post-remove size wrong");

        Expect(duetfs_xattr_get(&scratch, reinterpret_cast<const u8*>(xpath), 11,
                                reinterpret_cast<const u8*>(note_name), note_name_len, xbuf, sizeof(xbuf),
                                &xlen) == kStatusNotFound,
               "xattr_get of removed name returned ok");
    }
}

[[gnu::noinline]] void SelfTestPhaseRootSeedIdempotent(const Device& scratch)
{
    // 22. Idempotent root-boot layout seeding on a volume that already has /etc.
    const char banner[] = "DuetOS selftest v9\n";
    SeedBootRootLayout(scratch, banner);
    SeedBootRootLayout(scratch, banner);

    LookupResult res{};
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/etc"), 5, &res), kStatusOk, "root /etc missing");
    Expect(res.kind == kKindDir, "root /etc not dir");
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/bin"), 5, &res), kStatusOk, "root /bin missing");
    Expect(res.kind == kKindDir, "root /bin not dir");
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/system"), 8, &res), kStatusOk,
                 "root /system missing");
    Expect(res.kind == kKindDir, "root /system not dir");
    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/tmp"), 5, &res), kStatusOk, "root /tmp missing");
    Expect(res.kind == kKindDir, "root /tmp not dir");

    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/etc/version"), 13, &res), kStatusOk,
                 "root /etc/version missing");
    Expect(res.kind == kKindFile && res.size_bytes == sizeof(banner) - 1, "root /etc/version size mismatch");
    u8 vbuf[64] = {};
    usize vgot = 0;
    ExpectStatus(duetfs_read_file(&scratch, res.node_id, 0, vbuf, sizeof(vbuf), &vgot), kStatusOk,
                 "root /etc/version read failed");
    Expect(vgot == sizeof(banner) - 1 && BytesEqual(vbuf, banner, vgot), "root /etc/version content mismatch");

    ExpectStatus(duetfs_lookup(&scratch, reinterpret_cast<const u8*>("/etc/root_mode"), 15, &res), kStatusOk,
                 "root /etc/root_mode missing");
    Expect(res.kind == kKindFile && res.size_bytes == 7, "root /etc/root_mode size mismatch");
    ZeroBytes(vbuf, sizeof(vbuf));
    ExpectStatus(duetfs_read_file(&scratch, res.node_id, 0, vbuf, sizeof(vbuf), &vgot), kStatusOk,
                 "root /etc/root_mode read failed");
    Expect(vgot == 7 && BytesEqual(vbuf, "duetfs\n", 7), "root /etc/root_mode content mismatch");

    FsckReport rep{};
    ExpectStatus(duetfs_fsck(&scratch, /*repair=*/0u, &rep), kStatusOk, "post-seed fsck failed");
    Expect(rep.leaked_blocks == 0 && rep.missing_blocks == 0 && rep.bad_extents == 0 && rep.block_crc_mismatch == 0 &&
               rep.link_count_mismatch == 0 && rep.orphan_nodes == 0,
           "post-seed fsck reported inconsistency");
}

} // namespace

u32 BootHandle()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_registry_lock);
    const u32 h = g_boot_handle;
    sync::SpinLockRelease(g_mount_registry_lock, flags);
    return h;
}

bool IsBootMounted()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_registry_lock);
    const bool mounted = g_boot_mounted;
    sync::SpinLockRelease(g_mount_registry_lock, flags);
    return mounted;
}

u32 DiskMountCount()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_registry_lock);
    const u32 n = g_disk_mounts.Count();
    sync::SpinLockRelease(g_mount_registry_lock, flags);
    return n;
}

u32 DiskMountHandle(u32 index)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_registry_lock);
    const u32 h = g_disk_mounts.Handle(index);
    sync::SpinLockRelease(g_mount_registry_lock, flags);
    return h;
}

bool DiskMountFlush(u32 index)
{
    const u32 handle = DiskMountHandle(index);
    if (handle == kBootHandleSentinel)
        return false;
    return drivers::storage::BlockDeviceFlush(handle) >= 0;
}

const char* DiskMountPoint(u32 index)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_registry_lock);
    const char* mp = g_disk_mounts.MountPoint(index);
    sync::SpinLockRelease(g_mount_registry_lock, flags);
    return mp;
}

bool ResolveRootPivotTarget(const char* cmdline, u32* out_block_handle, char* out_mount_path, usize mount_cap)
{
    bool boot_mounted = false;
    DiskMountRegistry snapshot{};
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_registry_lock);
        boot_mounted = g_boot_mounted;
        snapshot = g_disk_mounts;
        sync::SpinLockRelease(g_mount_registry_lock, flags);
    }
    return ResolveRootPivotTargetFromRegistry(cmdline, boot_mounted, snapshot, out_block_handle, out_mount_path,
                                              mount_cap);
}

void SeedBootRootLayout(const Device& dev, const char* release_banner)
{
    if (dev.read == nullptr || dev.write == nullptr || dev.block_count < kMinDiskBlocks || dev.read_only != 0)
    {
        KLOG_WARN("duetfs/root", "SeedBootRootLayout skipped (invalid or read-only device)");
        return;
    }

    if (!EnsureRootDir(dev, "/etc", 5))
    {
        KLOG_WARN("duetfs/root", "SeedBootRootLayout: ensure /etc failed");
        return;
    }
    if (!EnsureRootDir(dev, "/bin", 5))
    {
        KLOG_WARN("duetfs/root", "SeedBootRootLayout: ensure /bin failed");
    }
    if (!EnsureRootDir(dev, "/system", 8))
    {
        KLOG_WARN("duetfs/root", "SeedBootRootLayout: ensure /system failed");
    }
    if (!EnsureRootDir(dev, "/tmp", 5))
    {
        KLOG_WARN("duetfs/root", "SeedBootRootLayout: ensure /tmp failed");
    }

    const char kFallbackBanner[] = "DuetFS v9 (kernel boot)\n";
    const char* banner = kFallbackBanner;
    usize banner_len = sizeof(kFallbackBanner) - 1u;
    if (release_banner != nullptr && release_banner[0] != '\0')
    {
        const usize n = BoundedStrLen(release_banner, kBlockSize);
        if (n > 0)
        {
            banner = release_banner;
            banner_len = n;
        }
    }

    if (!EnsureRootFile(dev, "/etc/version", 13, banner, banner_len))
    {
        KLOG_WARN("duetfs/root", "SeedBootRootLayout: ensure /etc/version failed");
    }
    const char kRootMode[] = "duetfs\n";
    if (!EnsureRootFile(dev, "/etc/root_mode", 15, kRootMode, sizeof(kRootMode) - 1u))
    {
        KLOG_WARN("duetfs/root", "SeedBootRootLayout: ensure /etc/root_mode failed");
    }
}

void DuetFsMountDiskVolumes()
{
    // Probe every registered kernel block device. Anything that
    // already holds a valid v9 DuetFS superblock (magic, version,
    // DuetOS owner GUID, DiskLayout, CRC32) gets mounted at
    // /disks/duetfs<N>; blank or non-DuetFS devices fast-reject on
    // block 0 via the page-aligned DMA bounce buffer in
    // ProbeBlockHandle (auto-mkfs of a real disk is too destructive
    // to do silently). Skip partition-view handles and handles
    // already registered in `g_disk_mounts`.
    const u32 dev_count = drivers::storage::BlockDeviceCount();
    u32 newly_mounted = 0;
    for (u32 h = 0; h < dev_count; ++h)
    {
        if (h == kBootHandleSentinel)
        {
            continue;
        }
        if (drivers::storage::BlockDeviceIsPartition(h))
        {
            continue;
        }
        const u32 ssz = drivers::storage::BlockDeviceSectorSize(h);
        if (ssz == 0 || (kBlockSize % ssz) != 0)
        {
            continue;
        }
        const u64 block_count = drivers::storage::BlockDeviceSectorCount(h) / (kBlockSize / ssz);
        if (block_count < kMinDiskBlocks)
        {
            continue;
        }

        char mp[kDiskMountPathCap] = {};
        bool skip = false;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_registry_lock);
            if (g_disk_mounts.ContainsHandle(h) || !g_disk_mounts.NextMountPath(mp, sizeof(mp)))
            {
                skip = true;
            }
            sync::SpinLockRelease(g_mount_registry_lock, flags);
        }
        if (skip)
        {
            continue;
        }

        if (!ProbeBlockHandle(h))
        {
            continue;
        }

        const auto pmid = duetos::fs::VfsMount(mp, duetos::fs::FsType::DuetFs, h);
        if (pmid != duetos::fs::kInvalidMountId)
        {
            // ProbeBlockHandle verified DuetFS magic, superblock CRC32,
            // and the DuetOS owner GUID; register the disk-backed volume
            // with the block-layer write chokepoint so writes succeed
            // under ownedwrite=advisory|deny.
            drivers::storage::BlockOwnedRegionAdd(h, 0, drivers::storage::BlockDeviceSectorCount(h), "duetfs-disk");
            bool registered = false;
            {
                const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_registry_lock);
                registered = g_disk_mounts.Register(h);
                sync::SpinLockRelease(g_mount_registry_lock, flags);
            }
            if (registered)
            {
                ++newly_mounted;
                KLOG_INFO_V("duetfs/boot", "mounted on-disk DuetFS at /disks/duetfsN; handle", h);
            }
        }
    }
    if (newly_mounted > 0)
    {
        KLOG_INFO_V("duetfs/boot", "on-disk DuetFS volumes mounted", newly_mounted);
    }
}

Device DeviceForMountHandle(u32 block_handle)
{
    if (block_handle == kBootHandleSentinel)
    {
        return MakeMemoryDevice(g_boot_image, kBootImageBytes, false);
    }
    return MakeBlockHandleDevice(block_handle);
}

Device DeviceForMountHandleForGeneration(u32 block_handle, u32 expected_generation)
{
    if (block_handle == kBootHandleSentinel)
    {
        return MakeMemoryDevice(g_boot_image, kBootImageBytes, false);
    }
    return MakeBlockHandleDeviceForGeneration(block_handle, expected_generation);
}

u32 DuetFsBoot()
{
    // 1. Wrap the .bss-resident 256 KiB boot RAM volume directly.
    Device dev = MakeMemoryDevice(g_boot_image, kBootImageBytes, false);

    // 2. Format.
    const u32 mkfs_st = duetfs_mkfs(&dev);
    if (mkfs_st != kStatusOk)
    {
        duetos::core::PanicWithValue("duetfs/boot", "mkfs failed", mkfs_st);
    }

    // 3. Seed root-boot layout (/etc, /bin, /system, /tmp, /etc/version, /etc/root_mode).
    SeedBootRootLayout(dev, "DuetFS v9 (kernel boot)\n");
    LookupResult ver_check{};
    const u32 ver_st = duetfs_lookup(&dev, reinterpret_cast<const u8*>("/etc/version"), 13, &ver_check);
    if (ver_st != kStatusOk || ver_check.kind != kKindFile)
    {
        duetos::core::PanicWithValue("duetfs/boot", "boot seed /etc/version failed", ver_st);
    }

    // 4. Register in the VFS mount table at /duetfs.
    const auto mid = duetos::fs::VfsMount("/duetfs", duetos::fs::FsType::DuetFs, kBootHandleSentinel);
    if (mid == duetos::fs::kInvalidMountId)
    {
        duetos::core::Panic("duetfs/boot", "VfsMount /duetfs failed");
    }
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_mount_registry_lock);
        g_boot_handle = kBootHandleSentinel;
        g_boot_mounted = true;
        sync::SpinLockRelease(g_mount_registry_lock, flags);
    }
    KLOG_INFO("duetfs/boot", "OK — /duetfs mounted (256 KiB RAM, root layout seeded)");

    // 5. Probe and mount any pre-formatted on-disk v9 DuetFS volumes.
    DuetFsMountDiskVolumes();
    return kBootHandleSentinel;
}

namespace
{

// (mount handle, node id) -> generation; see duetfs.h "Node generations".
constinit ObjectGenerationMap g_node_gens{};
constinit sched::Mutex g_node_gens_lock{};
// Serializes the tracked unlink / rename wrappers, so the link-count check
// and the operation it decides on are not interleaved with another tracked
// unlink of the same node's other name. Outer to g_node_gens_lock.
constinit sched::Mutex g_tracked_unlink_lock{};

u64 NodeGenerationKey(u32 mount_handle, u32 node_id)
{
    // +1 keeps the key non-zero (0 = empty bucket) for handle 0 / node 0.
    // The mask keeps handle 0xFFFFFFFF (+1 = 2^32) from shifting bits out of the u64.
    return (((static_cast<u64>(mount_handle) + 1u) & 0xFFFFFFFFu) << 32) | node_id;
}

// Retire `node_id`: give it a fresh generation. False on OOM.
bool RetireNode(u32 mount_handle, u32 node_id)
{
    sched::MutexLock(&g_node_gens_lock);
    const bool ok = g_node_gens.Set(NodeGenerationKey(mount_handle, node_id), NextObjectGeneration());
    sched::MutexUnlock(&g_node_gens_lock);
    return ok;
}

// Look `path` up without following a final symlink (unlink / rename act on
// the link itself). False on a miss.
bool LookupNodeNoFollow(const Device* dev, const u8* path, usize path_max, u32* node_id_out)
{
    LookupResult r{};
    if (duetfs_lookup(dev, path, path_max, &r) != kStatusOk || r.kind == kKindMiss)
        return false;
    *node_id_out = r.node_id;
    return true;
}

// Make sure the generation map already holds a key for `node_id`, so the
// post-success RetireNode is an in-place update that cannot fail (only a NEW
// key can hit OOM / the cap). Stores the current generation: no observable
// change. False on OOM.
bool ReserveNodeGeneration(u32 mount_handle, u32 node_id)
{
    sched::MutexLock(&g_node_gens_lock);
    const u64 key = NodeGenerationKey(mount_handle, node_id);
    const bool ok = g_node_gens.Set(key, g_node_gens.Get(key, 0));
    sched::MutexUnlock(&g_node_gens_lock);
    return ok;
}

// Decide, BEFORE an unlink / rename-over, whether removing one name of
// `node_id` frees it (its last hard link): only then does the id become
// reusable by another file, so only then is it retired -- and only AFTER the
// operation succeeded (a failed unlink must leave the node and every fd /
// mapping of it untouched). Removing one of several links never retires.
// `*retire_out` = retire after success. kStatusOk or the failure status (the
// operation must then not run).
u32 PrepareRetireIfLastLink(const Device* dev, u32 mount_handle, u32 node_id, bool* retire_out)
{
    *retire_out = false;
    u32 links = 0;
    const u32 st = duetfs_node_link_count(dev, node_id, &links);
    if (st != kStatusOk)
        return st;
    if (links > 1)
        return kStatusOk;
    if (!ReserveNodeGeneration(mount_handle, node_id))
        return kStatusIo;
    *retire_out = true;
    return kStatusOk;
}

} // namespace

u64 DuetFsNodeGeneration(u32 mount_handle, u32 node_id)
{
    sched::MutexLock(&g_node_gens_lock);
    const u64 gen = g_node_gens.Get(NodeGenerationKey(mount_handle, node_id), 0);
    sched::MutexUnlock(&g_node_gens_lock);
    return gen;
}

u32 DuetFsNodeModeOr(u32 mount_handle, u32 node_id, u32 fallback, u32 expected_block_gen)
{
    const Device dev = DeviceForMountHandleForGeneration(mount_handle, expected_block_gen);
    if (dev.read == nullptr)
        return fallback;
    u32 mode = 0;
    if (duetfs_node_mode(&dev, node_id, &mode) != kStatusOk)
        return fallback;
    return mode;
}

u32 DuetFsUnlinkPathTracked(const Device* dev, u32 mount_handle, const u8* path, usize path_max)
{
    sched::MutexLock(&g_tracked_unlink_lock);
    u32 victim = 0;
    bool retire = false;
    u32 st = kStatusOk;
    if (LookupNodeNoFollow(dev, path, path_max, &victim))
        st = PrepareRetireIfLastLink(dev, mount_handle, victim, &retire);
    if (st == kStatusOk)
        st = duetfs_unlink_path(dev, path, path_max);
    // Retire only once the last name is really gone (the key was reserved
    // above, so this update cannot fail).
    if (st == kStatusOk && retire)
        (void)RetireNode(mount_handle, victim);
    sched::MutexUnlock(&g_tracked_unlink_lock);
    return st;
}

u32 DuetFsRenameTracked(const Device* dev, u32 mount_handle, const u8* old_path, usize old_max, const u8* new_path,
                        usize new_max)
{
    sched::MutexLock(&g_tracked_unlink_lock);
    u32 src = 0;
    u32 victim = 0;
    u32 st = kStatusOk;
    const bool have_src = LookupNodeNoFollow(dev, old_path, old_max, &src);
    // Only the replaced target can lose a name, and only its last one frees
    // it; renaming a name onto another link of the same node frees nothing.
    bool retire = false;
    if (LookupNodeNoFollow(dev, new_path, new_max, &victim) && (!have_src || victim != src))
        st = PrepareRetireIfLastLink(dev, mount_handle, victim, &retire);
    if (st == kStatusOk)
        st = duetfs_rename(dev, old_path, old_max, new_path, new_max);
    // The replaced target is retired only after the rename succeeded.
    if (st == kStatusOk && retire)
        (void)RetireNode(mount_handle, victim);
    sched::MutexUnlock(&g_tracked_unlink_lock);
    return st;
}

u32 DuetFsSetModeTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 mode)
{
    // Every retirement runs under g_tracked_unlink_lock, so holding it across
    // the generation check and the store keeps the id from being retired (and
    // reused by another file) in between.
    sched::MutexLock(&g_tracked_unlink_lock);
    u32 st = kStatusIo;
    if (DuetFsNodeGeneration(mount_handle, node_id) == generation)
        st = duetfs_set_mode(dev, node_id, mode);
    sched::MutexUnlock(&g_tracked_unlink_lock);
    return st;
}

u32 DuetFsWriteInPlaceTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 offset,
                              const void* src, usize src_max, usize* out_written)
{
    if (out_written != nullptr)
        *out_written = 0;
    sched::MutexLock(&g_tracked_unlink_lock);
    u32 st = kStatusIo;
    if (DuetFsNodeGeneration(mount_handle, node_id) == generation)
        st = duetfs_write_in_place(dev, node_id, offset, src, src_max, out_written);
    sched::MutexUnlock(&g_tracked_unlink_lock);
    return st;
}

u32 DuetFsGrowTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 min_size, u32* out_old_size,
                      u32* out_new_size)
{
    if (out_old_size != nullptr)
        *out_old_size = 0;
    if (out_new_size != nullptr)
        *out_new_size = 0;
    sched::MutexLock(&g_tracked_unlink_lock);
    u32 st = kStatusIo;
    if (DuetFsNodeGeneration(mount_handle, node_id) == generation)
    {
        u32 live_size = 0;
        st = duetfs_node_size(dev, node_id, &live_size);
        if (st == kStatusOk)
        {
            if (out_old_size != nullptr)
                *out_old_size = live_size;
            if (min_size > live_size)
            {
                st = duetfs_truncate(dev, node_id, min_size);
                if (st == kStatusOk && out_new_size != nullptr)
                    *out_new_size = min_size;
            }
            else if (out_new_size != nullptr)
            {
                *out_new_size = live_size;
            }
        }
    }
    sched::MutexUnlock(&g_tracked_unlink_lock);
    return st;
}

void DuetFsSelfTest()
{
    ZeroBytes(g_scratch_image, kBootImageBytes);

    void* raw_scratch = duetos::mm::KMalloc(sizeof(SelfTestScratch));
    if (raw_scratch == nullptr)
    {
        duetos::core::Panic("duetfs/selftest", "KMalloc SelfTestScratch failed");
    }
    ScopedSelfTestScratch scratch_guard(static_cast<SelfTestScratch*>(raw_scratch));
    ZeroBytes(reinterpret_cast<u8*>(scratch_guard.ptr), sizeof(SelfTestScratch));

    Device scratch = MakeMemoryDevice(g_scratch_image, kBootImageBytes, false);

    u32 hello_id = 0;
    SelfTestPhaseCore(scratch, &hello_id);
    SelfTestPhaseMultiExtentAndFsck(scratch, hello_id, *scratch_guard.ptr);
    SelfTestPhaseJournal(scratch, *scratch_guard.ptr);
    SelfTestPhaseCryptoAndLz4(scratch, *scratch_guard.ptr);
    SelfTestPhaseSnapshotAndXattr(scratch, hello_id);
    SelfTestPhaseRootSeedIdempotent(scratch);

    arch::SerialWrite("[duetfs/selftest] PASS\n");
    KLOG_INFO("duetfs/selftest", "OK — v9 xattrs + snapshots + LZ4 + AES-XTS + Argon2 + journal + CRC passed");
}

} // namespace duetos::fs::duetfs
