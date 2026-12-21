#pragma once

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/mount.h"
#include "util/types.h"

/*
 * DuetOS - installer partition rollback.
 *
 * `Install()` takes the three partition views (ESP, system, crash-dump) its
 * GptProbe of the fresh table registered, then probes FAT32 volumes on them
 * and mounts /esp and /system. Any failure
 * after the devices exist used to leave them registered: the next install
 * attempt (or a retry in the same boot) then ran against stale partition
 * handles and leaked block-registry slots. This guard undoes the registrations
 * on every early return and is released by Commit() once the install is whole.
 *
 * Teardown order is the reverse of creation: mounts first (they name a
 * handle), then the FAT32 volumes riding the partition handles (a volume must
 * never outlive its device), then the devices. Entries still holding
 * `kBlockHandleInvalid` / `kInvalidMountId` were never created and are
 * skipped, so the guard can be armed right after the views are looked up.
 *
 * Ownership: the guard owns no memory; it holds handle / mount ids by value.
 * Thread affinity: construct, Commit and destroy on the installing task
 * (VfsUmount, Fat32ForgetVolume and BlockDeviceUnregister take their own
 * locks). Not copyable or movable.
 *
 * GAP: the partition-device cookies (PartitionBlockDeviceCreate) are not
 * freed by BlockDeviceUnregister and leak until the block-cookie-leak lane
 * lands; this guard only keeps the registry and the FAT32 / VFS tables clean.
 */

namespace duetos::fs::installer
{

struct InstallPartitionRollback
{
    u32 handles[3];     // ESP, system, crash-dump partition devices
    u32 generations[3]; // generation captured atomically at create (0 = unchecked legacy)
    MountId mounts[2];  // /esp, /system
    bool active;

    InstallPartitionRollback(u32 esp, u32 sys, u32 crash)
        : handles{esp, sys, crash}, generations{0u, 0u, 0u}, mounts{kInvalidMountId, kInvalidMountId}, active(true)
    {
    }
    InstallPartitionRollback(u32 esp, u32 esp_gen, u32 sys, u32 sys_gen, u32 crash, u32 crash_gen)
        : handles{esp, sys, crash}, generations{esp_gen, sys_gen, crash_gen}, mounts{kInvalidMountId, kInvalidMountId},
          active(true)
    {
    }
    InstallPartitionRollback(const InstallPartitionRollback&) = delete;
    InstallPartitionRollback& operator=(const InstallPartitionRollback&) = delete;
    InstallPartitionRollback(InstallPartitionRollback&&) = delete;
    InstallPartitionRollback& operator=(InstallPartitionRollback&&) = delete;

    ~InstallPartitionRollback()
    {
        if (!active)
            return;
        for (u32 i = 2; i-- > 0;)
        {
            if (mounts[i] != kInvalidMountId)
                (void)VfsUmount(mounts[i]);
        }
        // Volumes first: when a generation was captured, forget only that exact
        // incarnation so rollback can never retract a replacement disk's mount
        // if a partition handle was already detached and recycled.
        for (u32 i = 0; i < 2; ++i)
        {
            if (handles[i] != drivers::storage::kBlockHandleInvalid)
            {
                if (generations[i] != 0u)
                    (void)fat32::Fat32ForgetVolumeForGeneration(handles[i], generations[i]);
                else
                    (void)fat32::Fat32ForgetVolume(handles[i]);
            }
        }
        for (u32 i = 3; i-- > 0;)
        {
            if (handles[i] != drivers::storage::kBlockHandleInvalid)
            {
                if (generations[i] != 0u)
                    (void)drivers::storage::BlockDeviceUnregisterForGeneration(handles[i], generations[i]);
                else
                    (void)drivers::storage::BlockDeviceUnregister(handles[i]);
            }
        }
    }

    void Commit() { active = false; }
};

} // namespace duetos::fs::installer
