/*
 * DuetOS - the kernel half of the disk quota policy (fs/quota_policy.h): the
 * caller's uid, the clock, FAT32 volume lookup, and `/QUOTA.DAT`.
 *
 * `QUOTA.DAT` is system-reserved (fs/system_reserved.h), so a limited user
 * cannot edit or delete their own limit. It is written only here, under a
 * SystemFileWriteScope, through a temp file and a rename.
 *
 * GAP: usage is saved every few seconds, so a crash or power cut loses the
 * last few seconds of charges - revisit with per-file owners to recount.
 * GAP: no system volume (live media) means the settings last one boot -
 * revisit if the live image gains a settings partition.
 */

#include "fs/quota_policy.h"

#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/system_reserved.h"
#include "log/klog.h"
#include "proc/credentials.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "time/timekeeper.h"

namespace duetos::fs::quota
{

namespace
{

constexpr const char* kQuotaFile = "QUOTA.DAT";
constexpr const char* kQuotaStaging = "QUOTA.DAT.tmp";
constexpr u64 kFlushTicks = 500u; // 5 s at 100 Hz

// Both guarded by g_file_lock: the text being written, and the text on disk.
constinit sched::Mutex g_file_lock{};
constinit char g_next[kQuotaPolicyTextCap] = {};
constinit char g_saved[kQuotaPolicyTextCap] = {};
constinit u32 g_saved_len = 0;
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

// g_file_lock held.
bool WriteLocked(u32 len)
{
    const fat32::Volume* vol = fat32::Fat32SystemVolume();
    if (vol == nullptr)
    {
        return false;
    }
    SystemFileWriteScope scope(vol);
    (void)fat32::Fat32DeleteAtPath(vol, kQuotaStaging);
    if (fat32::Fat32CreateAtPath(vol, kQuotaStaging, g_next, len) != static_cast<i64>(len) ||
        !fat32::Fat32RenameAtPathOverwrite(vol, kQuotaStaging, kQuotaFile))
    {
        KLOG_WARN("fs/quota", "could not write QUOTA.DAT");
        return false;
    }
    for (u32 i = 0; i < len; ++i)
    {
        g_saved[i] = g_next[i];
    }
    g_saved_len = len;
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
    sched::MutexUnlock(&g_file_lock);
    return ok;
}

void FlushTask(void*)
{
    for (;;)
    {
        sched::SchedSleepTicks(kFlushTicks);
        (void)QuotaPolicyFlush();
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

bool QuotaPolicySave()
{
    StartFlushTask();
    return Save(false);
}

bool QuotaPolicyFlush()
{
    QuotaPolicyMount first{};
    // Nothing configured and nothing saved: leave the disk alone.
    if (!QuotaPolicyGet(0u, &first) && g_saved_len == 0u)
    {
        return true;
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
    if (!fat32::Fat32LookupPath(vol, kQuotaFile, &entry))
    {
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
    sched::MutexUnlock(&g_file_lock);
    if (!ok)
    {
        KLOG_WARN("fs/quota", "QUOTA.DAT is unreadable or malformed: no quotas applied");
        return;
    }
    StartFlushTask();
}

} // namespace duetos::fs::quota
