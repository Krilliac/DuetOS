/*
 * DuetOS -- the platform's shutdown hooks (power/shutdown.h).
 *
 * One place that wires the storage stack into the shutdown registry, so
 * a reviewer sees the whole pre-reset sequence at once:
 *
 *   Filesystem     session-restore (SESSION.CFG), registry-save (REGISTRY.HIV),
 *                  quota-save (QUOTA.DAT), klog-persist (KERNEL.LOG)
 *   BlockFlush     block-flush: BlockDeviceFlush on every live whole device
 *                  (virtio-blk, NVMe, AHCI, USB MSC, RAID, ...)
 *   ControllerOff  fat32-clean (mark FAT32 volumes clean and freeze them),
 *                  nvme-shn (CC.SHN normal shutdown), ahci-standby
 *                  (flush + STANDBY IMMEDIATE on power-off + port stop),
 *                  tpm-clear (TPM2_Shutdown(CLEAR), only with a TPM),
 *                  watchdog-off (only with watchdog=1)
 *
 * It also installs PowerFlushStorage as the S3 / S0ix pre-prepare flush.
 *
 * Kernel only. Context: boot, single-threaded bring-up, after the storage
 * drivers attach.
 */

#include "power/shutdown.h"

#include "arch/x86_64/serial.h"
#include "core/session_restore.h"
#include "drivers/storage/ahci.h"
#include "drivers/storage/block.h"
#include "drivers/storage/nvme.h"
#include "drivers/tpm/tpm.h"
#include "drivers/watchdog/watchdog.h"
#include "fs/fat32.h"
#include "fs/quota_policy.h"
#include "log/klog.h"
#include "log/klog_persist.h"
#include "power/suspend.h"
#include "sched/sched.h"
#include "subsystems/win32/registry.h"

namespace duetos::power
{

namespace
{

void SessionRestoreHook(ShutdownKind /*kind*/)
{
    core::SessionRestoreSave();
}

void RegistrySaveHook(ShutdownKind /*kind*/)
{
    // Changes are otherwise saved some seconds later by the lazy writer.
    if (subsystems::win32::registry::RegistryHiveSave() == subsystems::win32::registry::HiveSaveResult::Failed)
        KLOG_WARN("power/shutdown", "registry not saved");
}

void QuotaSaveHook(ShutdownKind /*kind*/)
{
    // Usage is otherwise saved every few seconds by the quota flush task.
    if (!fs::quota::QuotaPolicyFlush())
        KLOG_WARN("power/shutdown", "disk quota usage not saved");
}

void WatchdogOffHook(ShutdownKind /*kind*/)
{
    drivers::watchdog::WatchdogDisarm();
}

void KlogPersistHook(ShutdownKind /*kind*/)
{
    // KlogPersistFlush returns false only while another process-context
    // caller (the 1 Hz UI ticker) owns the single-consumer gate. Retry a
    // bounded number of times so the last lines before the reset land.
    constexpr u32 kMaxAttempts = 64;
    for (u32 attempt = 0; attempt < kMaxAttempts; ++attempt)
    {
        if (core::KlogPersistFlush())
            return;
        sched::SchedYield();
    }
    KLOG_WARN("power/shutdown", "klog persist busy; last log lines may not reach KERNEL.LOG");
}

void AppendDec(char* buf, u32 cap, u32* len, u32 v)
{
    char digits[10];
    u32 n = 0;
    do
    {
        digits[n++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    } while (v != 0u && n < sizeof(digits));
    while (n > 0u && *len + 1u < cap)
        buf[(*len)++] = digits[--n];
}

void AppendStr(char* buf, u32 cap, u32* len, const char* s)
{
    for (u32 i = 0; s[i] != '\0' && *len + 1u < cap; ++i)
        buf[(*len)++] = s[i];
}

// Commit every block device's volatile write cache. Partition views
// forward to their parent and RAM disks have nothing to commit, so only
// live whole devices are flushed (once each). Devices stay online.
void BlockFlushAllHook(ShutdownKind /*kind*/)
{
    using namespace drivers::storage;
    u32 flushed = 0;
    u32 failed = 0;
    u32 unsupported = 0;
    const u32 count = BlockDeviceCount();
    for (u32 h = 0; h < count; ++h)
    {
        if (!BlockDeviceIsAlive(h) || BlockDeviceIsPartition(h) || BlockDeviceIsRamBacked(h))
            continue;
        const i32 rc = BlockDeviceFlush(h);
        if (rc < 0)
        {
            ++failed;
            KLOG_WARN_S("power/shutdown", "block flush failed", "dev", BlockDeviceName(h));
        }
        else if (rc == kBlockFlushUnsupported)
        {
            ++unsupported;
        }
        else
        {
            ++flushed;
        }
    }

    // Structural sentinel, one write (the shutdown smoke greps it).
    char line[96];
    constexpr u32 kTextCap = sizeof(line) - 1u; // one byte kept for '\n'
    u32 len = 0;
    AppendStr(line, kTextCap, &len, "[shutdown] block-flush flushed=");
    AppendDec(line, kTextCap, &len, flushed);
    AppendStr(line, kTextCap, &len, " failed=");
    AppendDec(line, kTextCap, &len, failed);
    AppendStr(line, kTextCap, &len, " unsupported=");
    AppendDec(line, kTextCap, &len, unsupported);
    line[len++] = '\n';
    line[len] = '\0';
    arch::SerialWrite(line);
}

// The last file system writes: every writable FAT32 volume is made durable,
// marked clean and frozen, so the next boot has nothing to repair.
void Fat32CleanHook(ShutdownKind /*kind*/)
{
    const fs::fat32::Fat32FreezeResult r = fs::fat32::Fat32FreezeForShutdown();

    // Structural sentinel, one write (the shutdown smoke greps it).
    char line[96];
    constexpr u32 kTextCap = sizeof(line) - 1u; // one byte kept for '\n'
    u32 len = 0;
    AppendStr(line, kTextCap, &len, "[shutdown] fat32-clean clean=");
    AppendDec(line, kTextCap, &len, r.clean);
    AppendStr(line, kTextCap, &len, " dirty=");
    AppendDec(line, kTextCap, &len, r.dirty);
    AppendStr(line, kTextCap, &len, " busy=");
    AppendDec(line, kTextCap, &len, r.busy);
    line[len++] = '\n';
    line[len] = '\0';
    arch::SerialWrite(line);
}

} // namespace

void PowerShutdownInit()
{
    static bool s_done = false;
    if (s_done)
        return;
    s_done = true;

    // Order within a phase is registration order: the session file is
    // written before the klog flush, so its log lines persist too.
    PowerShutdownRegister("session-restore", ShutdownPhase::Filesystem, &SessionRestoreHook);
    PowerShutdownRegister("registry-save", ShutdownPhase::Filesystem, &RegistrySaveHook);
    PowerShutdownRegister("quota-save", ShutdownPhase::Filesystem, &QuotaSaveHook);
    PowerShutdownRegister("klog-persist", ShutdownPhase::Filesystem, &KlogPersistHook);
    PowerShutdownRegister("block-flush", ShutdownPhase::BlockFlush, &BlockFlushAllHook);
    // Not a Filesystem-phase hook: that phase also runs before S3 / S0ix, and
    // a resumed system must keep writing. First in its phase, so the devices
    // are still online; it flushes them itself.
    PowerShutdownRegister("fat32-clean", ShutdownPhase::ControllerOff, &Fat32CleanHook);
    PowerShutdownRegister("nvme-shn", ShutdownPhase::ControllerOff, &drivers::storage::NvmeShutdownPrepare);
    PowerShutdownRegister("ahci-standby", ShutdownPhase::ControllerOff, &drivers::storage::AhciShutdownPrepare);
    if (drivers::tpm::TpmPresent())
        PowerShutdownRegister("tpm-clear", ShutdownPhase::ControllerOff, &drivers::tpm::TpmShutdownPrepare);
    // Last: a machine that stops dead inside a hook above is still reset.
    if (drivers::watchdog::WatchdogRequested())
        PowerShutdownRegister("watchdog-off", ShutdownPhase::ControllerOff, &WatchdogOffHook);

    // S3 / S0ix entry flushes through the same Filesystem + BlockFlush
    // hooks before any participant prepare takes storage offline.
    PowerSuspendSetStorageFlush(&PowerFlushStorage);
}

} // namespace duetos::power
