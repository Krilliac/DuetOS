#pragma once

#include "fs/duetfs/include/duetfs.h"
#include "util/types.h"

/*
 * DuetFS — kernel-side adapter for the Rust crate at
 * kernel/fs/duetfs/. The crate exposes its FFI through
 * kernel/fs/duetfs/include/duetfs.h; this header layers the
 * kernel-facing concerns on top:
 *
 *   - Device-builder helpers (memory + block-handle backed).
 *   - The kernel-side mount table integration
 *     (DuetFsBoot mounts the boot RAM disk at /duetfs).
 *   - The boot self-test (DuetFsSelfTest).
 *
 * Lineage: clean-room rewrite inspired by RedoxFS
 * (https://github.com/redox-os/redoxfs, MIT). v1 ships persistent
 * write path + mount integration; the on-disk format
 * documentation lives in wiki/filesystem/DuetFS.md.
 */

namespace duetos::fs::duetfs
{

/// Build a Device that stores data in a kernel-owned byte buffer.
/// `buf` must remain valid for the full call chain that uses the
/// returned Device. `len` must be a multiple of kBlockSize.
Device MakeMemoryDevice(u8* buf, usize len, bool read_only);

/// Build a Device whose I/O routes to a kernel block-device handle
/// (registered in kernel/drivers/storage/block.h). Sector
/// translation lives inside this adapter — the Rust crate always
/// sees 4 KiB blocks. `block_handle` must be a valid handle whose
/// sector_size divides 4096. The Device is pinned to the medium behind the
/// handle now: if the handle is re-registered, its transfers fail.
Device MakeBlockHandleDevice(u32 block_handle);

/// Generation-checked sibling of `MakeBlockHandleDevice`: routes every 4 KiB
/// read/write through `BlockDevice{Read,Write}ForGeneration(...,
/// expected_generation, ...)` and fails closed if `expected_generation == 0` or
/// `block_handle` detaches / changes generation.
Device MakeBlockHandleDeviceForGeneration(u32 block_handle, u32 expected_generation);

/// How many block writes went out through the Devices built above, on any
/// volume. A reader that samples it before it walks a volume knows, while the
/// count stands still, that the walk still describes the volume.
u64 DeviceWriteCount();

/// Fast header check on raw block 0 bytes before invoking the full Rust
/// superblock/layout/CRC validator. Verifies little-endian magic `"DuetFS01"`
/// at offset 0 and version == `kVersion` at offset 8.
inline constexpr bool DuetFsSuperblockMagicCheck(const u8* block0, usize len)
{
    if (block0 == nullptr || len < 12u)
    {
        return false;
    }
    u64 magic = 0;
    for (u32 i = 0; i < 8u; ++i)
    {
        magic |= static_cast<u64>(block0[i]) << (i * 8u);
    }
    if (magic != kMagic)
    {
        return false;
    }
    const u32 version = static_cast<u32>(block0[8]) | (static_cast<u32>(block0[9]) << 8) |
                        (static_cast<u32>(block0[10]) << 16) | (static_cast<u32>(block0[11]) << 24);
    return version == kVersion;
}

/// True when `block_handle`'s underlying device holds a valid
/// DuetFS v9 superblock. Cheap and DMA-safe — reads block 0 into a
/// page-aligned static bounce buffer, fast-rejects non-DuetFS magic,
/// and validates layout + owner GUID + CRC32 via Rust `duetfs_probe`.
bool ProbeBlockHandle(u32 block_handle);

/// Boot-time DuetFS bring-up:
///   1. Create the in-memory boot volume (kBootImageBytes in .bss).
///   2. mkfs it + seed /etc/version + mount at /duetfs.
///   3. Walk every kernel block-device handle. For each handle
///      that's not a partition view and is at least kMinDiskBlocks
///      blocks: probe — if the device already holds a v2 DuetFS
///      superblock, mount it at /disks/duetfs<N>; if it's blank
///      (probe fails), do nothing (we never auto-mkfs a real
///      device, that's a destructive operation that requires an
///      explicit user command).
///
/// On failure of step 1/2, panics with subsystem `duetfs/boot`.
/// Steps 3+ log + skip on failure (never panic — a misbehaving
/// disk shouldn't take down the boot).
u32 DuetFsBoot();

/// Boot-time self-test. Runs after DuetFsBoot. Exercises:
///   1. probe — accepts the boot-mounted FS
///   2. mkfs round-trip on a separate scratch RAM disk
///   3. create file, write, read back
///   4. create dir, nested file, lookup, read
///   5. unlink (file + dir), DirNotEmpty rejection
///   6. truncate (grow + shrink)
///
/// Panics on any failure with `duetfs/selftest`.
void DuetFsSelfTest();

/// Size of the boot-time DuetFS image (256 KiB = 64 blocks).
inline constexpr u32 kBootImageBlocks = 64;
inline constexpr u32 kBootImageBytes = kBootImageBlocks * kBlockSize;

/// Minimum block count for an existing kernel block device to be
/// considered as a candidate DuetFS volume during the boot probe.
/// 23 blocks is the minimum a v7 image can occupy (1 SB + 1 bitmap
/// + 1 CRC table + 4 node table + 8 journal + 7 snapshot slot + 1
/// data block).
inline constexpr u32 kMinDiskBlocks = 23;

/// Sentinel block_handle stored in the mount table for the
/// memory-backed boot volume (the real kernel block-device
/// handles are 0..kBlockHandleInvalid-1, so this collides with
/// nothing).
inline constexpr u32 kBootHandleSentinel = 0xFFFFFFFFu;

/// Maximum on-disk DuetFS volumes tracked at `/disks/duetfs<N>`.
inline constexpr u32 kMaxDiskMounts = 8;
inline constexpr usize kDiskMountPathCap = 24;

/// Off-stack scratch buffer dimensions for `DuetFsSelfTest()`.
/// Keeping these ~36 KiB of work buffers off the kernel stack prevents
/// `-O0` debug frames from overflowing the boot stack.
inline constexpr usize kSelfTestBigBytes = 12u * 1024u;
inline constexpr usize kSelfTestLz4PayloadBytes = 4096u;
inline constexpr usize kSelfTestLz4CompressCap = 2u * kSelfTestLz4PayloadBytes + 64u;
static_assert(kSelfTestLz4CompressCap <= kSelfTestBigBytes);
static_assert(kBlockSize <= kSelfTestBigBytes);

struct SelfTestScratch
{
    alignas(16) u8 buf_a[kSelfTestBigBytes];
    alignas(16) u8 buf_b[kSelfTestBigBytes];
    alignas(16) u8 block_c[kBlockSize];
    alignas(16) u8 block_d[kBlockSize];
    alignas(16) u8 block_e[kBlockSize];
};

/// Format `/disks/duetfs<index>` into `out_path` (NUL-terminated).
/// Fails closed (writes `""` and returns false) if `out_path` is null
/// or `out_cap` is too small.
inline bool FormatDiskMountPath(u32 index, char* out_path, usize out_cap)
{
    if (out_path == nullptr || out_cap == 0)
    {
        return false;
    }
    const char prefix[] = "/disks/duetfs";
    constexpr usize kPrefixLen = sizeof(prefix) - 1u;
    char digits[10] = {};
    usize nd = 0;
    u32 n = index;
    do
    {
        digits[nd++] = static_cast<char>('0' + (n % 10u));
        n /= 10u;
    } while (n != 0 && nd < sizeof(digits));
    if (kPrefixLen + nd + 1u > out_cap)
    {
        out_path[0] = '\0';
        return false;
    }
    for (usize i = 0; i < kPrefixLen; ++i)
    {
        out_path[i] = prefix[i];
    }
    for (usize i = 0; i < nd; ++i)
    {
        out_path[kPrefixLen + i] = digits[nd - 1u - i];
    }
    out_path[kPrefixLen + nd] = '\0';
    return true;
}

struct DiskMountEntry
{
    u32 block_handle = kBootHandleSentinel;
    char mount_path[kDiskMountPathCap] = {};
};

/// Fixed-capacity registry of mounted on-disk DuetFS volumes (`/disks/duetfs0..7`).
struct DiskMountRegistry
{
    u32 count = 0;
    DiskMountEntry entries[kMaxDiskMounts] = {};

    void Clear()
    {
        count = 0;
        for (u32 i = 0; i < kMaxDiskMounts; ++i)
        {
            entries[i].block_handle = kBootHandleSentinel;
            entries[i].mount_path[0] = '\0';
        }
    }

    bool ContainsHandle(u32 handle) const
    {
        for (u32 i = 0; i < count && i < kMaxDiskMounts; ++i)
        {
            if (entries[i].block_handle == handle)
            {
                return true;
            }
        }
        return false;
    }

    bool NextMountPath(char* out_path, usize out_cap) const
    {
        if (count >= kMaxDiskMounts)
        {
            if (out_path != nullptr && out_cap > 0)
            {
                out_path[0] = '\0';
            }
            return false;
        }
        return FormatDiskMountPath(count, out_path, out_cap);
    }

    bool Register(u32 handle, char* out_path = nullptr, usize out_cap = 0)
    {
        if (handle == kBootHandleSentinel || count >= kMaxDiskMounts || ContainsHandle(handle))
        {
            if (out_path != nullptr && out_cap > 0)
            {
                out_path[0] = '\0';
            }
            return false;
        }
        if (out_path != nullptr)
        {
            if (!FormatDiskMountPath(count, out_path, out_cap))
            {
                return false;
            }
        }
        DiskMountEntry& slot = entries[count];
        if (!FormatDiskMountPath(count, slot.mount_path, kDiskMountPathCap))
        {
            if (out_path != nullptr && out_cap > 0)
            {
                out_path[0] = '\0';
            }
            return false;
        }
        slot.block_handle = handle;
        ++count;
        return true;
    }

    u32 Count() const { return count; }

    u32 Handle(u32 index) const
    {
        if (index >= count || index >= kMaxDiskMounts)
        {
            return kBootHandleSentinel;
        }
        return entries[index].block_handle;
    }

    const char* MountPoint(u32 index) const
    {
        if (index >= count || index >= kMaxDiskMounts)
        {
            return nullptr;
        }
        return entries[index].mount_path;
    }

    bool FindByPath(const char* path, usize path_len, u32* out_handle) const
    {
        if (path == nullptr || path_len == 0)
        {
            return false;
        }
        for (u32 i = 0; i < count && i < kMaxDiskMounts; ++i)
        {
            const char* mp = entries[i].mount_path;
            usize mp_len = 0;
            while (mp_len < kDiskMountPathCap && mp[mp_len] != '\0')
            {
                ++mp_len;
            }
            if (mp_len != path_len)
            {
                continue;
            }
            bool eq = true;
            for (usize j = 0; j < mp_len; ++j)
            {
                if (mp[j] != path[j])
                {
                    eq = false;
                    break;
                }
            }
            if (eq)
            {
                if (out_handle != nullptr)
                {
                    *out_handle = entries[i].block_handle;
                }
                return true;
            }
        }
        return false;
    }
};

/// Pure root-pivot resolver over an explicit boot-mount state + disk mount
/// registry. Parses whitespace-separated `root=` tokens from `cmdline` (last
/// `root=` wins):
///   - `root=duetfs`        -> first mounted on-disk DuetFS volume when present,
///                             else `/duetfs` if `boot_mounted`.
///   - `root=/duetfs`       -> `/duetfs` (`kBootHandleSentinel`) if `boot_mounted`.
///   - `root=/disks/duetfsN`-> exact mounted on-disk volume handle + path.
/// Fails closed (returns false, clears `out_mount_path`) on missing, unknown,
/// malformed, unmounted, or buffer-overflowing tokens.
inline bool ResolveRootPivotTargetFromRegistry(const char* cmdline, bool boot_mounted,
                                               const DiskMountRegistry& registry, u32* out_block_handle,
                                               char* out_mount_path, usize mount_cap)
{
    if (out_mount_path != nullptr && mount_cap > 0)
    {
        out_mount_path[0] = '\0';
    }
    if (out_block_handle != nullptr)
    {
        *out_block_handle = kBootHandleSentinel;
    }
    if (cmdline == nullptr || out_block_handle == nullptr || out_mount_path == nullptr || mount_cap == 0)
    {
        return false;
    }

    auto is_space = [](char c) -> bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    auto slice_eq = [](const char* s, usize n, const char* lit, usize lit_len) -> bool
    {
        if (n != lit_len)
        {
            return false;
        }
        for (usize i = 0; i < n; ++i)
        {
            if (s[i] != lit[i])
            {
                return false;
            }
        }
        return true;
    };

    constexpr usize kCmdlineScanMax = 4096u;
    usize cmd_len = 0;
    while (cmd_len < kCmdlineScanMax && cmdline[cmd_len] != '\0')
    {
        ++cmd_len;
    }
    if (cmd_len == kCmdlineScanMax && cmdline[cmd_len] != '\0')
    {
        return false;
    }

    bool saw_root = false;
    const char* last_val = nullptr;
    usize last_val_len = 0;

    usize pos = 0;
    while (pos < cmd_len)
    {
        while (pos < cmd_len && is_space(cmdline[pos]))
        {
            ++pos;
        }
        if (pos >= cmd_len)
        {
            break;
        }
        const usize tok_start = pos;
        while (pos < cmd_len && !is_space(cmdline[pos]))
        {
            ++pos;
        }
        const usize tok_len = pos - tok_start;
        if (tok_len >= 5u && cmdline[tok_start] == 'r' && cmdline[tok_start + 1u] == 'o' &&
            cmdline[tok_start + 2u] == 'o' && cmdline[tok_start + 3u] == 't' && cmdline[tok_start + 4u] == '=')
        {
            saw_root = true;
            last_val = cmdline + tok_start + 5u;
            last_val_len = tok_len - 5u;
        }
    }

    if (!saw_root || last_val == nullptr || last_val_len == 0)
    {
        return false;
    }

    u32 chosen_handle = kBootHandleSentinel;
    const char* chosen_path = nullptr;

    if (slice_eq(last_val, last_val_len, "duetfs", 6u))
    {
        if (registry.Count() > 0)
        {
            chosen_handle = registry.Handle(0);
            chosen_path = registry.MountPoint(0);
            if (chosen_handle == kBootHandleSentinel || chosen_path == nullptr)
            {
                return false;
            }
        }
        else if (boot_mounted)
        {
            chosen_handle = kBootHandleSentinel;
            chosen_path = "/duetfs";
        }
        else
        {
            return false;
        }
    }
    else if (slice_eq(last_val, last_val_len, "/duetfs", 7u))
    {
        if (!boot_mounted)
        {
            return false;
        }
        chosen_handle = kBootHandleSentinel;
        chosen_path = "/duetfs";
    }
    else
    {
        constexpr usize kDiskPrefixLen = 13u; // "/disks/duetfs"
        if (last_val_len <= kDiskPrefixLen || !slice_eq(last_val, kDiskPrefixLen, "/disks/duetfs", kDiskPrefixLen))
        {
            return false;
        }
        for (usize i = kDiskPrefixLen; i < last_val_len; ++i)
        {
            if (last_val[i] < '0' || last_val[i] > '9')
            {
                return false;
            }
        }
        u32 found_handle = kBootHandleSentinel;
        if (!registry.FindByPath(last_val, last_val_len, &found_handle) || found_handle == kBootHandleSentinel)
        {
            return false;
        }
        chosen_handle = found_handle;
        // Retrieve the canonical NUL-terminated mount point string from the registry.
        for (u32 i = 0; i < registry.Count(); ++i)
        {
            if (registry.Handle(i) == found_handle)
            {
                chosen_path = registry.MountPoint(i);
                break;
            }
        }
        if (chosen_path == nullptr)
        {
            return false;
        }
    }

    usize chosen_len = 0;
    while (chosen_len < kDiskMountPathCap && chosen_path[chosen_len] != '\0')
    {
        ++chosen_len;
    }
    if (chosen_len == 0 || chosen_len + 1u > mount_cap)
    {
        out_mount_path[0] = '\0';
        *out_block_handle = kBootHandleSentinel;
        return false;
    }
    for (usize i = 0; i < chosen_len; ++i)
    {
        out_mount_path[i] = chosen_path[i];
    }
    out_mount_path[chosen_len] = '\0';
    *out_block_handle = chosen_handle;
    return true;
}

/// Block handle of the boot DuetFS volume after DuetFsBoot ran.
/// Returns 0xFFFFFFFFu before boot.
u32 BootHandle();

/// True once `DuetFsBoot()` has mounted `/duetfs`.
bool IsBootMounted();

/// Scan all kernel block-device handles and mount any unmounted v9 DuetFS
/// disk volumes at `/disks/duetfs<N>` (up to `kMaxDiskMounts`). Idempotent:
/// handles already present in the registry are skipped.
void DuetFsMountDiskVolumes();

/// Number of on-disk DuetFS volumes registered at `/disks/duetfs<N>`.
u32 DiskMountCount();

/// Block handle for registered on-disk mount `index` (or `kBootHandleSentinel`
/// if out of range).
u32 DiskMountHandle(u32 index);

/// Flush the device cache under registered on-disk mount `index` (NVMe
/// Flush / ATA FLUSH CACHE EXT / virtio FLUSH). True when durable or when the
/// device has no flush command; false on a flush error or a bad index.
/// Task context (the flush sleeps).
bool DiskMountFlush(u32 index);

/// Mount point string (e.g. `"/disks/duetfs0"`) for registered on-disk mount
/// `index`, or `nullptr` if out of range.
const char* DiskMountPoint(u32 index);

/// Resolve a kernel cmdline `root=` directive against the live DuetFS boot +
/// on-disk mount registry. See `ResolveRootPivotTargetFromRegistry` for the
/// exact fail-closed grammar.
bool ResolveRootPivotTarget(const char* cmdline, u32* out_block_handle, char* out_mount_path, usize mount_cap);

/// Idempotently ensure the root-boot directory and metadata layout
/// (`/etc`, `/bin`, `/system`, `/tmp`, `/etc/version`, `/etc/root_mode`) is
/// present on `dev`. Never fails or panics if directories already exist on disk.
void SeedBootRootLayout(const Device& dev, const char* release_banner);

/// Build a `Device` for the mount table's `block_handle` field.
/// Used by the VFS routing layer in mount.cpp's `DuetFsLookup`.
/// For the boot sentinel, points at the .bss-resident boot image;
/// for any other handle, wraps the kernel block-device.
Device DeviceForMountHandle(u32 block_handle);

/// Generation-pinned sibling of `DeviceForMountHandle`: for `kBootHandleSentinel`
/// returns the .bss boot image; for any non-boot handle returns a generation-pinned
/// adapter via `MakeBlockHandleDeviceForGeneration` (failing closed when
/// `expected_generation == 0` or the slot was unregistered/replaced).
Device DeviceForMountHandleForGeneration(u32 block_handle, u32 expected_generation);

// ---------------------------------------------------------------
// Node generations (page-cache / fd identity).
//
// The crate reuses node ids (`alloc_node` takes the lowest unused id), so a
// node id alone does not name one file: an fd, Win32 handle or page-cache
// object kept for a deleted file would otherwise read / write / see the
// cached bytes of whatever file reuses the id. The kernel keeps an in-memory
// generation per (mount handle, node id): 0 for a node never freed since
// boot, then a kernel-wide unique value (fs/object_generation.h) each time
// the node is freed. Identities record the generation at open and every
// by-node-id access checks it is still current.
//
// Every production unlink / overwriting rename of a mounted DuetFS volume
// goes through the *Tracked wrappers below. They retire the victim node only
// when the operation removes its LAST hard link (duetfs_node_link_count <= 1,
// i.e. the crate frees the node and the id becomes reusable), and BEFORE the
// crate frees it (a failed unlink just leaves it retired). Removing one of
// several links changes nothing: the node and every fd / mapping of it
// through its other names keep working. If the link count cannot be read or
// the generation cannot be recorded (OOM) the operation is refused instead
// of freeing an id whose stale identities would stay current.
//
// Thread-safe (the wrappers serialize on one sleepable mutex, the table on
// another); task context only. A duetfs_link() racing the last-link unlink
// can leave a still-linked node retired (its holders see EIO: fail closed).
// ---------------------------------------------------------------

/// Current generation of `node_id` on mount `mount_handle`.
u64 DuetFsNodeGeneration(u32 mount_handle, u32 node_id);

/// Permission bits (0..=kModePermMask) of `node_id` on mount `mount_handle`
/// (duetfs_node_mode: the stored mode, else the kind's default), or
/// `fallback` when the volume or node cannot be read (or `expected_block_gen`
/// does not match a non-boot block handle). Takes the DuetFS metadata lock, so
/// it may sleep: process context only.
u32 DuetFsNodeModeOr(u32 mount_handle, u32 node_id, u32 fallback, u32 expected_block_gen = 0u);

/// fchmod by node id: `duetfs_set_mode(dev, node_id, mode)` only while the
/// node's generation is still `generation` (the incarnation an fd opened),
/// else kStatusIo without touching the node. The check and the store run
/// under the lock every node retirement takes, so the id cannot be retired
/// and reused in between. May sleep: process context only.
u32 DuetFsSetModeTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 mode);

/// In-place write by node id: runs `duetfs_write_in_place` only while the
/// node's generation is still `generation` under `g_tracked_unlink_lock`,
/// preventing concurrent unlink + node-id reuse from redirecting a page-cache
/// writeback into a newly allocated file (gm:s40:05). May sleep: task context.
u32 DuetFsWriteInPlaceTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 offset,
                              const void* src, usize src_max, usize* out_written);

/// Grow-only fallocate by node id: checks generation, queries live size, and
/// invokes `duetfs_truncate` only when `min_size > live_size` -- all under
/// `g_tracked_unlink_lock` so an unlink + node-id reuse cannot race the resize
/// and `fallocate` can never shrink the file (gm:s41:00). May sleep: task context.
u32 DuetFsGrowTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 min_size, u32* out_old_size,
                      u32* out_new_size);

/// `duetfs_unlink_path` that first retires the unlinked node's identity.
u32 DuetFsUnlinkPathTracked(const Device* dev, u32 mount_handle, const u8* path, usize path_max);

/// `duetfs_rename` that first retires the identity of an existing
/// destination node (which an overwriting rename frees). The renamed node
/// keeps its id and generation: identities follow the file.
u32 DuetFsRenameTracked(const Device* dev, u32 mount_handle, const u8* old_path, usize old_max, const u8* new_path,
                        usize new_max);

} // namespace duetos::fs::duetfs
