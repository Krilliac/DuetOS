/*
 * DuetOS - the kernel half of the disk quota policy (fs/quota_policy.h): the
 * caller's uid, the clock, FAT32 volume lookup, and `/QUOTA.DAT`.
 *
 * `QUOTA.DAT` is system-reserved (fs/system_reserved.h), so a limited user
 * cannot edit or delete their own limit. It is written only here, under a
 * SystemFileWriteScope, through a temp file and a rename.
 *
 * GAP: usage is saved every few seconds, so a crash or power cut loses the
 * last few seconds of charges. After a streak of failed writes it loses more:
 * everything since the last save that worked, and the next try may be 5 minutes
 * away - revisit with per-file owners to recount.
 * GAP: no system volume (live media) means the settings last one boot -
 * revisit if the live image gains a settings partition.
 */

#include "fs/quota_policy.h"

#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/quota_bridge.h"
#include "fs/system_reserved.h"
#include "log/klog.h"
#include "proc/credentials.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "util/string.h"

namespace duetos::fs::quota
{

namespace
{

constexpr const char* kQuotaFile = "QUOTA.DAT";
constexpr const char* kQuotaStaging = "QUOTA.DAT.tmp";
constexpr u64 kFlushTicks = 500u;           // 5 s at 100 Hz
constexpr u64 kFlushRetryMaxTicks = 30000u; // 5 min, the longest pause while writes fail

// g_file_lock guards everything below but g_task_started. g_next is the text
// being written, g_saved the text on disk.
constinit sched::Mutex g_file_lock{};
constinit sched::Condvar g_save_done{}; // wakes the flush task
constinit bool g_unsaved = false;       // the last save failed
constinit u64 g_pause = kFlushTicks;    // until the flush task's next try
constinit bool g_write_failing = false; // and was reported: one WARN per streak
constinit char g_next[kQuotaPolicyTextCap] = {};
constinit char g_saved[kQuotaPolicyTextCap] = {};
constinit u32 g_saved_len = 0;
// QUOTA.DAT may be on the disk but could not be read at boot. It may hold
// other mounts' limits, so nothing is written over it until a walk of the
// directory shows that there is no such file.
constinit bool g_disk_copy_unread = false;
constinit bool g_task_started = false;

bool SameAsSaved(u32 len)
{
    if (len != g_saved_len)
    {
        return false;
    }
    for (u32 i = 0; i < len; ++i)
    {
        if (g_next[i] != g_saved[i])
        {
            return false;
        }
    }
    return true;
}

enum class QuotaFile : u8
{
    Found,
    Absent,     // the root directory reads to its end and has no such name
    Unreadable, // cannot tell
};

// One walk of the root directory decides. Fat32LookupPath answers false for a
// missing name and for a failed directory read alike, and a second walk that
// works does not say what the first one missed.
QuotaFile FindQuotaFile(const fat32::Volume* vol, fat32::DirEntry* out)
{
    constexpr u32 kBatch = 8;
    constexpr u32 kMaxRounds = 65536u; // more records than a 2 MiB directory holds
    fat32::DirEntry batch[kBatch];
    u64 slot = 0;
    bool end = false;
    for (u32 round = 0; !end && round < kMaxRounds; ++round)
    {
        const i64 got = fat32::Fat32ListDirWindow(vol, vol->root_cluster, slot, batch, kBatch, &slot, &end);
        if (got < 0)
        {
            return QuotaFile::Unreadable;
        }
        for (i64 i = 0; i < got; ++i)
        {
            if (core::StrEqualCaseInsensitive(batch[i].name, kQuotaFile))
            {
                *out = batch[i];
                return QuotaFile::Found;
            }
        }
    }
    return end ? QuotaFile::Absent : QuotaFile::Unreadable;
}

// g_file_lock held.
bool WriteLocked(u32 len)
{
    const fat32::Volume* vol = fat32::Fat32SystemVolume();
    if (vol == nullptr)
    {
        return false;
    }
    if (g_disk_copy_unread)
    {
        fat32::DirEntry entry{};
        if (FindQuotaFile(vol, &entry) != QuotaFile::Absent)
        {
            if (!g_write_failing)
            {
                KLOG_WARN("fs/quota", "QUOTA.DAT was not read at boot: not writing over it (restart to load it)");
            }
            g_write_failing = true;
            return false;
        }
        g_disk_copy_unread = false; // the directory reads and holds no such file
    }
    SystemFileWriteScope scope(vol);
    (void)fat32::Fat32DeleteAtPath(vol, kQuotaStaging);
    if (fat32::Fat32CreateAtPath(vol, kQuotaStaging, g_next, len) != static_cast<i64>(len) ||
        !fat32::Fat32RenameAtPathOverwrite(vol, kQuotaStaging, kQuotaFile))
    {
        if (!g_write_failing)
        {
            KLOG_WARN("fs/quota", "could not write QUOTA.DAT (will keep trying)");
        }
        g_write_failing = true;
        return false;
    }
    for (u32 i = 0; i < len; ++i)
    {
        g_saved[i] = g_next[i];
    }
    g_saved_len = len;
    g_write_failing = false;
    return true;
}

bool Save(bool only_if_changed)
{
    sched::MutexLock(&g_file_lock);
    const u32 len = QuotaPolicySerialize(g_next, sizeof(g_next));
    bool ok = len != 0u;
    if (ok && !(only_if_changed && SameAsSaved(len)))
    {
        ok = WriteLocked(len);
    }
    g_unsaved = !ok;
    if (ok)
    {
        g_pause = kFlushTicks;
    }
    else
    {
        g_pause = (g_pause < kFlushRetryMaxTicks / 2u) ? g_pause * 2u : kFlushRetryMaxTicks;
    }
    (void)sched::CondvarBroadcast(&g_save_done);
    sched::MutexUnlock(&g_file_lock);
    return ok;
}

// No quota is configured and the disk says so too. g_file_lock held; every
// change of the settings is followed by a save, which signals g_save_done.
bool NothingToKeep()
{
    return !QuotaPolicyAnyConfigured() && (g_saved_len == 0u || !g_unsaved);
}

void FlushTask(void*)
{
    sched::SchedExemptCurrentFromHungTask(); // with no quota it may block for good
    for (;;)
    {
        sched::MutexLock(&g_file_lock);
        while (NothingToKeep())
        {
            sched::CondvarWait(&g_save_done, &g_file_lock);
        }
        // Another task's save was a try too and set the pause: wait anew.
        const bool saved = sched::CondvarWaitTimeout(&g_save_done, &g_file_lock, g_pause);
        sched::MutexUnlock(&g_file_lock);
        if (!saved)
        {
            (void)QuotaPolicyFlush();
        }
    }
}

void StartFlushTask()
{
    if (!__atomic_exchange_n(&g_task_started, true, __ATOMIC_ACQ_REL))
    {
        (void)sched::SchedCreate(FlushTask, nullptr, "quota-flush");
    }
}

} // namespace

u32 QuotaPolicyCallerUid()
{
    const core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        return kQuotaNoUid; // a kernel task
    }
    core::CredentialSnapshot cred{};
    if (!core::CredentialInspectExact(proc->credentials, &cred))
    {
        return 0u;
    }
    return cred.security.fs_uid;
}

u64 QuotaPolicyNow()
{
    return time::TickCount();
}

u64 QuotaPolicyWallSeconds()
{
    return time::RealtimeUnixFloored();
}

u32 QuotaPolicyFat32Index(const void* volume)
{
    const u32 count = fat32::Fat32VolumeCount();
    for (u32 i = 0; i < count; ++i)
    {
        if (fat32::Fat32Volume(i) == volume)
        {
            return i;
        }
    }
    return ~0u;
}

bool QuotaPolicySystemWrite(const void* volume)
{
    return fat32::internal::Fat32SystemWriteActive(*static_cast<const fat32::Volume*>(volume));
}

u64 QuotaPolicyOrphanBlocks(u32 index, u32 uid)
{
    return fat32::Fat32OrphanBlocks(fat32::Fat32Volume(index), uid, kQuotaDefaultBlockSize);
}

bool QuotaPolicySave()
{
    StartFlushTask();
    return Save(false);
}

bool QuotaPolicyFlush()
{
    // Nothing configured and nothing saved: leave the disk alone.
    if (!QuotaPolicyAnyConfigured())
    {
        sched::MutexLock(&g_file_lock);
        const bool nothing_saved = g_saved_len == 0u;
        sched::MutexUnlock(&g_file_lock);
        if (nothing_saved)
        {
            return true;
        }
    }
    return Save(true);
}

void QuotaPolicyLoad()
{
    QuotaPolicyInit();
    const fat32::Volume* vol = fat32::Fat32SystemVolume();
    if (vol == nullptr)
    {
        return;
    }
    fat32::DirEntry entry{};
    const QuotaFile looked_up = FindQuotaFile(vol, &entry);
    if (looked_up != QuotaFile::Found)
    {
        // A read error is not "no quota was ever set": say so, and keep the file.
        const bool unreadable = looked_up == QuotaFile::Unreadable;
        sched::MutexLock(&g_file_lock);
        g_disk_copy_unread = unreadable;
        sched::MutexUnlock(&g_file_lock);
        if (unreadable)
        {
            KLOG_WARN("fs/quota", "QUOTA.DAT could not be looked up (read error): no quotas applied, file kept");
        }
        return;
    }
    sched::MutexLock(&g_file_lock);
    const i64 got = fat32::Fat32ReadFile(vol, &entry, g_next, sizeof(g_next));
    const bool ok = got > 0 && QuotaPolicyParse(g_next, static_cast<u32>(got));
    if (ok)
    {
        for (i64 i = 0; i < got; ++i)
        {
            g_saved[i] = g_next[i];
        }
        g_saved_len = static_cast<u32>(got);
    }
    // A file whose content cannot be read is kept like one that cannot be
    // looked up. A malformed one is replaced by the next save.
    g_disk_copy_unread = got < 0;
    sched::MutexUnlock(&g_file_lock);
    if (!ok)
    {
        KLOG_WARN("fs/quota", got < 0 ? "QUOTA.DAT could not be read: no quotas applied, file kept"
                                      : "QUOTA.DAT is malformed: no quotas applied");
        return;
    }
    StartFlushTask();
}

} // namespace duetos::fs::quota
