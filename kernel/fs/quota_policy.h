#pragma once

#include "fs/mount.h"
#include "fs/quota.h"
#include "fs/quota_hooks.h"
#include "util/types.h"

/*
 * DuetOS - which mounts have disk quotas, and the limits on them.
 *
 * The quota engine (`fs/quota.h`) and the mount binding table
 * (`fs/quota_bridge.h`) live only as long as the boot. This module keeps
 * the administrator's settings, keyed by mount point (stable across boots,
 * unlike a block handle), binds them to the volume when that mount point is
 * mounted, and saves them with each limited user's usage to
 * `/QUOTA.DAT` on the system volume.
 *
 * Default off: a mount has no quota until `QuotaPolicyEnable` names it.
 *
 * A quota is per uid, not per signed-in account. DuetOS processes have one of
 * two uids: 0 (the trusted root: system services and what they start) and
 * 65534 (the sandbox root: what a user starts from Files, the menus or the
 * Terminal). The sandbox root shows no mounted volume, so today only a limit
 * on uid 0 has an effect. Kernel tasks (the desktop's own apps and the shell,
 * the log and settings writers) are not limited.
 *
 * Supported volumes: RamVol and FAT32. Their mutators refund on delete
 * (fs/quota_hooks.h); on other backends usage would only ever grow, so
 * `QuotaPolicyEnable` refuses them.
 *
 * GAP: accounts have no uid of their own, so two users cannot be limited
 * separately, and a limit on 65534 waits for sandboxed programs that can
 * reach a volume - revisit when a signed-in account gets a stable process uid.
 * GAP: DuetFS volumes cannot have a quota - revisit when its create and
 * unlink paths call the quota hooks.
 * GAP: FAT32 stores no owner, so a refund goes to the process that deletes
 * (RamVol: the recorded creator), capped at what that user has charged. A
 * file a program wrote and the desktop (Files, Trash) deletes stays counted
 * until `quota off` then `on`; a file the kernel wrote, or one older than the
 * quota, and a program deletes or truncates is refunded though never charged -
 * revisit with a filesystem that stores owners.
 *
 * Context: boot and task context, never IRQ (a spinlock guards the table;
 * the /QUOTA.DAT calls sleep on their own mutex and need the scheduler).
 */

namespace duetos::fs::quota
{

inline constexpr u32 kQuotaPolicyMaxMounts = kMaxMounts;
inline constexpr u32 kQuotaPolicyMaxUsers = 8u;
inline constexpr u64 kQuotaPolicyMaxUid = 0xFFFFFFFEull; ///< exclusive; "nobody" and "the caller" follow
inline constexpr u64 kQuotaPolicyGraceTicks = 7ull * 24ull * 3600ull * 100ull; ///< 7 days at 100 Hz
/// Big enough for `QuotaPolicySerialize` with every slot full.
inline constexpr u32 kQuotaPolicyTextCap = 32768u;

enum class QuotaPolicyStatus : u8
{
    Ok,
    BadArg,
    Unsupported, ///< the mounted filesystem cannot account refunds
    NotEnabled,
    Full,
    Busy, ///< the volume already has a quota through another mount point
};

struct QuotaPolicyUser
{
    u32 uid;
    u64 block_soft;
    u64 block_hard;
    u64 inode_soft;
    u64 inode_hard;
    u64 blocks_used; ///< as of the last report / serialize / detach
    u64 inodes_used;
    u64 block_grace_until; ///< wall-clock second the soft-limit grace ends, 0 = not running
    u64 inode_grace_until;
    u64 block_grace_tick; ///< the engine deadline `*_until` belongs to; not saved
    u64 inode_grace_tick;
};

struct QuotaPolicyMount
{
    char mount_point[64];
    bool configured; ///< the administrator enabled a quota here
    bool attached;   ///< and it is enforced on a mounted volume now
    u32 volume_id;   ///< engine id while attached
    u32 user_count;
    QuotaPolicyUser users[kQuotaPolicyMaxUsers];
};

/// Install the hook table (fs/quota_hooks.h). Idempotent.
void QuotaPolicyInit();

/// Enable a quota on `mount_point`, now if it is mounted and otherwise when it
/// is next mounted.
QuotaPolicyStatus QuotaPolicyEnable(const char* mount_point);

/// Stop enforcing and forget the settings for `mount_point`.
QuotaPolicyStatus QuotaPolicyDisable(const char* mount_point);

/// Set `uid`'s limits in bytes and files on an enabled mount. 0 = no limit.
QuotaPolicyStatus QuotaPolicySetLimit(const char* mount_point, u32 uid, u64 soft_bytes, u64 hard_bytes, u64 inode_soft,
                                      u64 inode_hard);

/// The mount registry reports every mount and unmount here, after its table
/// lock is dropped and so possibly out of order: `mount_seq`
/// (MountEntry::mount_seq) names the mount. A newer mount replaces an older one
/// on the same mount point, and a report about a replaced mount does nothing.
void QuotaPolicyOnMount(const char* mount_point, FsType fs_type, u32 block_handle, u32 mount_seq);
void QuotaPolicyOnUmount(const char* mount_point, u32 mount_seq);

/// True when at least one mount point has a quota configured.
bool QuotaPolicyAnyConfigured();

/// Copy the `index`-th configured mount, usage refreshed. False past the end.
bool QuotaPolicyGet(u32 index, QuotaPolicyMount* out);

/// Write the settings and usage as text. Returns the length, 0 if `cap` is
/// too small. Files that are unlinked but still open count while they are open
/// and are left out here: they do not outlive the boot.
u32 QuotaPolicySerialize(char* out, u32 cap);

/// Replace the settings with `text` and attach to what is mounted. A
/// malformed file changes nothing and returns false.
bool QuotaPolicyParse(const char* text, u32 len);

/// Detach and forget everything (test isolation).
void QuotaPolicyResetAll();

/// Read `/QUOTA.DAT` from the system volume, then keep it up to date.
void QuotaPolicyLoad();

/// Write `/QUOTA.DAT` now. False when there is no system volume or the write
/// failed.
bool QuotaPolicySave();

/// Write `/QUOTA.DAT` if it is out of date: for the flush task and the
/// shutdown hook. Does nothing while no quota was ever configured.
bool QuotaPolicyFlush();

// Kernel services the policy needs; a host test supplies its own.
u32 QuotaPolicyCallerUid(); ///< `kQuotaNoUid` for a task with no Process
u64 QuotaPolicyNow();
u64 QuotaPolicyWallSeconds(); ///< seconds that keep counting across boots
u32 QuotaPolicyFat32Index(const void* volume);
bool QuotaPolicySystemWrite(const void* volume);
/// Blocks (of kQuotaDefaultBlockSize) held by `uid`'s unlinked but still open
/// files on FAT32 volume `index`. May sleep; called without the policy lock.
u64 QuotaPolicyOrphanBlocks(u32 index, u32 uid);

} // namespace duetos::fs::quota
