// Hosted test, fleet lane L02 item 4: Install() created the ESP / system /
// crash-dump partition block devices and then returned on any later failure
// (third create failing, a format, a probe, boot-artifact staging, a mount)
// without unregistering them, leaking registry slots and leaving FAT32 volumes
// and mounts bound to handles nobody owned. kernel/fs/installer_rollback.h is
// the RAII guard InstallWithArtifacts arms right after the creates.
//
//   1. The guard, compiled verbatim, tears down in order: mounts, then FAT32
//      volumes, then devices (reverse of creation); skips ids that were never
//      created; does nothing once Commit()ed.
//   2. installer.cpp wires it: the guard is armed before the first failure
//      branch after the partition views are looked up, records both mounts,
//      and is committed next to the owned-region guard (a source-shape scan,
//      because InstallWithArtifacts itself needs the whole GPT / auth /
//      scheduler stack).
//   3. Lane installer-esp: InstallWithArtifacts registers no partition views
//      of its own (it takes the ones its GptProbe registered, so no partition
//      gets a second block device and FAT32 a second Volume over the same
//      sectors), and holds ONE function-scope storage-pass mutex from before
//      the GPT write to the return, so the settle task's late pass cannot
//      probe or run a legacy-migration selection mid-install.

#include "host_test_helper.h"

#include "fs/installer_rollback.h"

#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#ifndef DUETOS_SOURCE_DIR
#error "DUETOS_SOURCE_DIR must be defined by tests/host/CMakeLists.txt"
#endif

namespace
{
std::vector<std::string> g_calls;

std::string Tag(const char* what, duetos::u32 id)
{
    return std::string(what) + ":" + std::to_string(id);
}

std::string TagGen(const char* what, duetos::u32 id, duetos::u32 gen)
{
    return std::string(what) + ":" + std::to_string(id) + "@" + std::to_string(gen);
}
} // namespace

namespace duetos::drivers::storage
{
bool BlockDeviceUnregister(u32 handle)
{
    g_calls.push_back(Tag("unregister", handle));
    return true;
}
bool BlockDeviceUnregisterForGeneration(u32 handle, u32 expected_generation)
{
    g_calls.push_back(TagGen("unregister_gen", handle, expected_generation));
    return true;
}
} // namespace duetos::drivers::storage

namespace duetos::fs
{
bool VfsUmount(MountId id)
{
    g_calls.push_back(Tag("umount", id));
    return true;
}
namespace fat32
{
bool Fat32ForgetVolume(u32 block_handle)
{
    g_calls.push_back(Tag("forget", block_handle));
    return true;
}
bool Fat32ForgetVolumeForGeneration(u32 block_handle, u32 expected_generation)
{
    g_calls.push_back(TagGen("forget_gen", block_handle, expected_generation));
    return true;
}
} // namespace fat32
} // namespace duetos::fs

namespace
{
using duetos::drivers::storage::kBlockHandleInvalid;
using duetos::fs::kInvalidMountId;
using duetos::fs::installer::InstallPartitionRollback;

void TestThirdCreateFailedRollsBackTheFirstTwo()
{
    g_calls.clear();
    {
        InstallPartitionRollback guard(10, 11, kBlockHandleInvalid);
    }
    const std::vector<std::string> want = {"forget:10", "forget:11", "unregister:11", "unregister:10"};
    EXPECT_TRUE(g_calls == want);
}

void TestFullRollbackOrder()
{
    g_calls.clear();
    {
        InstallPartitionRollback guard(10, 11, 12);
        guard.mounts[0] = 5;
        guard.mounts[1] = 6;
    }
    const std::vector<std::string> want = {"umount:6",      "umount:5",      "forget:10",    "forget:11",
                                           "unregister:12", "unregister:11", "unregister:10"};
    EXPECT_TRUE(g_calls == want);
}

void TestPartialMountRollsBackOnlyTheMountedOne()
{
    g_calls.clear();
    {
        InstallPartitionRollback guard(10, 11, 12);
        guard.mounts[0] = 5;
        EXPECT_EQ(guard.mounts[1], kInvalidMountId);
    }
    EXPECT_EQ(g_calls.size(), 6u);
    EXPECT_TRUE(!g_calls.empty() && g_calls[0] == "umount:5");
}

void TestCommittedGuardDoesNothing()
{
    g_calls.clear();
    {
        InstallPartitionRollback guard(10, 11, 12);
        guard.mounts[0] = 5;
        guard.mounts[1] = 6;
        guard.Commit();
    }
    EXPECT_TRUE(g_calls.empty());
}

std::string ReadSource(const char* rel)
{
    std::ifstream in(std::string(DUETOS_SOURCE_DIR) + "/" + rel, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

std::size_t Find(const std::string& hay, const char* needle, std::size_t from = 0)
{
    return hay.find(needle, from);
}

void TestGenerationPinnedRollbackUsesExactGenerations()
{
    g_calls.clear();
    {
        InstallPartitionRollback guard(10, 101, 11, 102, 12, 103);
        guard.mounts[0] = 5;
        guard.mounts[1] = 6;
    }
    const std::vector<std::string> want = {"umount:6",
                                           "umount:5",
                                           "forget_gen:10@101",
                                           "forget_gen:11@102",
                                           "unregister_gen:12@103",
                                           "unregister_gen:11@102",
                                           "unregister_gen:10@101"};
    EXPECT_TRUE(g_calls == want);
}

void TestInstallWiresTheGuard()
{
    const std::string src = ReadSource("kernel/fs/installer.cpp");
    EXPECT_TRUE(!src.empty());
    const std::size_t install = Find(src, "Status InstallWithArtifacts(");
    EXPECT_TRUE(install != std::string::npos);
    const std::size_t third_create =
        Find(src, "gpt::GptPartitionBlockHandle(gpt_idx, i, &views[i], &gens[i]);", install);
    const std::size_t guard = Find(src, "InstallPartitionRollback part_guard(", install);
    const std::size_t first_fail = Find(src, "return Status::PartitionRegisterFailed;", install);
    const std::size_t esp_mount = Find(src, "part_guard.mounts[0] = esp_mount;", install);
    const std::size_t sys_mount = Find(src, "part_guard.mounts[1] = sys_mount;", install);
    const std::size_t commit = Find(src, "part_guard.Commit();", install);
    const std::size_t owned_commit = Find(src, "owned_guard.Commit();", install);
    EXPECT_TRUE(third_create != std::string::npos && guard != std::string::npos);
    EXPECT_TRUE(third_create < guard); // armed after the view lookups ...
    EXPECT_TRUE(guard < first_fail);   // ... and before the first failure branch
    EXPECT_TRUE(esp_mount != std::string::npos && esp_mount < sys_mount);
    EXPECT_TRUE(commit != std::string::npos && commit < owned_commit);
    // The guard is destroyed before the owned-region guard rolls back.
    EXPECT_TRUE(Find(src, "OwnedRegionRollbackGuard owned_guard", install) < guard);
    // L15 r3 (B6): target and child operations must stay generation-pinned end-to-end.
    EXPECT_TRUE(Find(src, "BlockOwnedRegionAddForGeneration(block_handle, validated_generation", install) !=
                std::string::npos);
    EXPECT_TRUE(Find(src, "GptInitDiskForGeneration(block_handle, validated_generation", install) != std::string::npos);
    EXPECT_TRUE(Find(src, "GptProbeForGeneration(block_handle, validated_generation", install) != std::string::npos);
    // Partition views are created generation-pinned inside GptProbeForGeneration
    // (kernel/fs/gpt.cpp) and reused by InstallWithArtifacts via GptPartitionBlockHandle.
    const std::string gpt_src = ReadSource("kernel/fs/gpt.cpp");
    EXPECT_TRUE(Find(gpt_src, "PartitionBlockDeviceCreateForGeneration(") != std::string::npos);
    EXPECT_TRUE(
        Find(src,
             "InstallPartitionRollback part_guard(esp_handle, esp_gen, sys_handle, sys_gen, crash_handle, crash_gen);",
             install) != std::string::npos);
    EXPECT_TRUE(Find(src, "Fat32FormatForGeneration(esp_handle, esp_gen", install) != std::string::npos);
    EXPECT_TRUE(Find(src, "Fat32ProbeForGeneration(esp_handle, esp_gen, &esp_vol_idx, &esp_incarnation)", install) !=
                std::string::npos);
    EXPECT_TRUE(Find(src, "Fat32PinnedVolumeGuard sys_pin(sys_vol, sys_handle, sys_gen, sys_incarnation)", install) !=
                std::string::npos);
    EXPECT_TRUE(Find(src, "Fat32PinnedVolumeGuard esp_pin(esp_vol, esp_handle, esp_gen, esp_incarnation)", install) !=
                std::string::npos);
    EXPECT_TRUE(Find(src, "SystemVolumeRecordInstallPinned(esp_vol, esp_handle, esp_gen, esp_incarnation", install) !=
                std::string::npos);
    const std::size_t esp_vfs_mount = Find(src, "VfsMountPinned(", install);
    EXPECT_TRUE(esp_vfs_mount != std::string::npos);
    EXPECT_TRUE(Find(src, "\"/esp\", FsType::Fat32", esp_vfs_mount) != std::string::npos);
    EXPECT_TRUE(Find(src, "VfsMountPinned(\"/system\", sys_fs_type", install) != std::string::npos);
    EXPECT_TRUE(Find(src, "MakeBlockHandleDeviceForGeneration(sys_handle, sys_gen)", install) != std::string::npos);
    // L15 r5 (#141 I5): reject missing FAT32 system volume when split install requested.
    EXPECT_TRUE(Find(src, "if (sys_vol_for_rec == nullptr)", install) != std::string::npos);
    // L15 r5 (#141 B1): FindBootSlotVolume must use guarded Fat32VolumeIsReadOnly.
    const std::size_t find_bs = Find(src, "const fat32::Volume* FindBootSlotVolume()");
    EXPECT_TRUE(find_bs != std::string::npos);
    EXPECT_TRUE(Find(src, "Fat32VolumeIsReadOnly(esp)", find_bs) != std::string::npos);
}

// L15 r5 (#141 B1 + B4 + I4): verify end-to-end wiring of bounded heartbeat ESP
// acquisition, synchronized mount publication order, and pinned mount identity
// propagation through VfsBackendTarget, vfs.cpp symlink readlink, and file_route.cpp.
void TestPinnedMountAndHeartbeatWatchdogWiring()
{
    // 1. Heartbeat watchdog must never take unbounded Fat32EspVolume/Fat32VolumeIsReadOnly.
    const std::string hb = ReadSource("kernel/diag/heartbeat.cpp");
    EXPECT_TRUE(!hb.empty());
    const std::size_t no_vol = Find(hb, "bool BootSlotNoVolumeHandled()");
    const std::size_t step_end = Find(hb, "if (rc == upd::UpdateStatus::PersistStateFailed)", no_vol);
    EXPECT_TRUE(no_vol != std::string::npos && step_end != std::string::npos);
    const std::string hb_boot = hb.substr(no_vol, step_end - no_vol);
    EXPECT_TRUE(hb_boot.find("Fat32TryAcquireEspVolume(") != std::string::npos);
    EXPECT_TRUE(hb_boot.find("BootSlotLayoutPresentBestEffort(") != std::string::npos);
    EXPECT_TRUE(hb_boot.find("Fat32EndBestEffortForVolume(") != std::string::npos);
    EXPECT_TRUE(hb_boot.find("FindBootSlotVolume(") == std::string::npos);
    EXPECT_TRUE(hb_boot.find("Fat32EspVolume(") == std::string::npos);
    EXPECT_TRUE(hb_boot.find("Fat32VolumeIsReadOnly(") == std::string::npos);
    EXPECT_TRUE(hb_boot.find("Fat32BeginBestEffort(") == std::string::npos);

    // 2. mount.cpp publishes expected_block_generation & expected_mount_incarnation
    // BEFORE release-storing in_use = true under g_mount_table_lock.
    const std::string mnt = ReadSource("kernel/fs/mount.cpp");
    EXPECT_TRUE(!mnt.empty());
    const std::size_t mnt_impl = Find(mnt, "MountId MountPinnedImpl(");
    EXPECT_TRUE(mnt_impl != std::string::npos);
    const std::size_t mnt_lock = Find(mnt, "SpinLockAcquire(g_mount_table_lock)", mnt_impl);
    const std::size_t mnt_gen = Find(mnt, "expected_block_generation = pinned_block_gen;", mnt_lock);
    const std::size_t mnt_inc = Find(mnt, "expected_mount_incarnation = pinned_incarnation;", mnt_lock);
    const std::size_t mnt_pub = Find(mnt, "__atomic_store_n(&g_mounts[i].in_use, true, __ATOMIC_RELEASE);", mnt_lock);
    EXPECT_TRUE(mnt_lock != std::string::npos && mnt_gen != std::string::npos && mnt_inc != std::string::npos &&
                mnt_pub != std::string::npos);
    EXPECT_TRUE(mnt_gen < mnt_pub && mnt_inc < mnt_pub);

    // 3. vfs.cpp propagates identity into VfsBackendTarget, closes
    // VfsMountResolveVisible ABA via mount_seq, rejects DuetFS second-lookup
    // handle/gen mismatch, and never calls unpinned DeviceForMountHandle(.
    const std::string vfs = ReadSource("kernel/fs/vfs.cpp");
    EXPECT_TRUE(!vfs.empty());
    const std::size_t fill_t = Find(vfs, "bool FillTargetFromMount(");
    EXPECT_TRUE(fill_t != std::string::npos);
    EXPECT_TRUE(Find(vfs, "out_target->expected_block_generation = me->expected_block_generation;", fill_t) !=
                std::string::npos);
    EXPECT_TRUE(Find(vfs, "out_target->expected_mount_incarnation = me->expected_mount_incarnation;", fill_t) !=
                std::string::npos);
    EXPECT_TRUE(vfs.find("DeviceForMountHandle(") == std::string::npos);
    EXPECT_TRUE(vfs.find("VfsMountEntryById(st.best_id, st.best_copy.mount_seq)") != std::string::npos);
    EXPECT_TRUE(vfs.find("node.duetfs_block_handle != mapped.handle ||") != std::string::npos);
    EXPECT_TRUE(vfs.find("node.expected_block_generation != mapped.expected_block_generation") != std::string::npos);

    // 3b. mount.cpp validates expected_mount_seq in VfsMountEntryById and
    // enforces expected_block_gen even when expected_incarnation is 0.
    EXPECT_TRUE(mnt.find("VfsMountEntryById(MountId id, u32 expected_mount_seq)") != std::string::npos);
    EXPECT_TRUE(mnt.find("g_mounts[id].mount_seq == expected_mount_seq") != std::string::npos);
    EXPECT_TRUE(mnt.find("expected_incarnation != 0u || expected_block_gen != 0u") != std::string::npos);
    EXPECT_TRUE(mnt.find("root->expected_mount_incarnation != 0u || root->expected_block_generation != 0u") !=
                std::string::npos);

    // 4. file_route.cpp validates pinned FAT32 & DuetFS targets continuously
    // across write/truncate/create/rollback and rejects DuetFS second-lookup
    // identity substitution.
    const std::string fr = ReadSource("kernel/fs/file_route.cpp");
    EXPECT_TRUE(!fr.empty());
    EXPECT_TRUE(fr.find("DeviceForMountHandleForGeneration(block_handle, expected_gen)") != std::string::npos);
    EXPECT_TRUE(fr.find("class Fat32RoutePinGuard") != std::string::npos);
    EXPECT_TRUE(fr.find("VfsMountFind(mount_point) != nullptr") != std::string::npos);
    EXPECT_TRUE(fr.find("Fat32RoutePinGuard pin_guard(vol, disk_pin)") != std::string::npos);
    EXPECT_TRUE(fr.find("Fat32RoutePinGuard pin_guard(vol, write_pin)") != std::string::npos);
    EXPECT_TRUE(fr.find("Fat32RoutePinGuard pin_guard(vol, trunc_pin)") != std::string::npos);
    EXPECT_TRUE(fr.find("Fat32RoutePinGuard pin_guard(vol, create_pin)") != std::string::npos);
    EXPECT_TRUE(fr.find("Fat32RoutePinGuard pin_guard(vol, rollback_pin)") != std::string::npos);
    EXPECT_TRUE(fr.find("DuetFsResolvedMatchesPin(resolved, duet_handle, duet_expected_gen)") != std::string::npos);
    EXPECT_TRUE(
        fr.find("fat32::Fat32LookupPath(vol, disk_rest, &live_check) && live_check.slot_pos == entry.slot_pos") !=
        std::string::npos);
    EXPECT_TRUE(fr.find("if (live_inc == 0u)") != std::string::npos);
    EXPECT_TRUE(fr.find("if (live_inc != 0u)") == std::string::npos);

    // 4b. dir_snapshot.cpp enforces mount pins for both DuetFS and FAT32, fails
    // closed when mount_incarnation == 0, revalidates FAT32 directory slot
    // identity before SnapshotFat32ByCluster, and never bypasses mounted
    // /disk/<idx> entries.
    const std::string ds = ReadSource("kernel/fs/dir_snapshot.cpp");
    EXPECT_TRUE(!ds.empty());
    EXPECT_TRUE(ds.find("DeviceForMountHandle(") == std::string::npos);
    EXPECT_TRUE(ds.find("DeviceForMountHandleForGeneration(block_handle, expected_block_generation)") !=
                std::string::npos);
    EXPECT_TRUE(ds.find("VfsMountFind(mount_point) != nullptr") != std::string::npos);
    EXPECT_TRUE(ds.find("Fat32PinnedVolumeGuard pin(") != std::string::npos);
    EXPECT_TRUE(ds.find("const bool pin_ok = (live_inc == 0u)") == std::string::npos);
    EXPECT_TRUE(ds.find("if (inc == 0u)") != std::string::npos);
    EXPECT_TRUE(ds.find("fat32::Fat32EntryAtSlot(v, dir.fat32_entry.slot_pos, dir.fat32_entry.slot_gen, &live)") !=
                std::string::npos);

    // 5. xhci_init.cpp restarts healthy controllers even on partial shutdown,
    // quarantines stuck controllers by PCI BDF, delivers saved pre-bump tokens
    // to class drivers on quarantined-device reclaim, and advances
    // g_controller_count only after InitOne succeeds; xhci_enum.cpp only calls
    // CollectDevicePages() inside FinalizeDrainedDeviceReset (never on timeout).
    const std::string xi = ReadSource("kernel/drivers/usb/xhci_init.cpp");
    EXPECT_TRUE(!xi.empty());
    const std::size_t restart_fn = Find(xi, "::duetos::core::Result<void> XhciRestart()");
    EXPECT_TRUE(restart_fn != std::string::npos);
    const std::string restart_body = xi.substr(restart_fn);
    EXPECT_TRUE(restart_body.find("if (auto r = XhciShutdownLocked(); !r)") == std::string::npos);
    EXPECT_TRUE(restart_body.find("XhciInitLocked();") != std::string::npos);
    EXPECT_TRUE(xi.find("g_ctrlr_quarantine.AllocateRuntimeSlotForPci(") != std::string::npos);
    EXPECT_TRUE(xi.find("g_ctrlr_quarantine.QuarantineSlot(") != std::string::npos);
    EXPECT_TRUE(xi.find("&g_controller_count, &rt_slot") == std::string::npos);
    EXPECT_TRUE(xi.find("&next_count, &rt_slot") != std::string::npos);
    EXPECT_TRUE(xi.find("TryReclaimDrainQuarantinedDevice(dev, dma_released, /*keep_gone=*/true, &saved_token)") !=
                std::string::npos);
    EXPECT_TRUE(xi.find("CdcEcmDetachDevice(saved_token, dma_released)") != std::string::npos);
    EXPECT_TRUE(xi.find("MscDetachDevice(saved_token, dma_released)") != std::string::npos);

    // 6. fat32.cpp revalidates the system volume on late-ESP failure and rejects
    // null out_vol before acquiring any slot mutex.
    const std::string f32 = ReadSource("kernel/fs/fat32.cpp");
    EXPECT_TRUE(!f32.empty());
    const std::size_t try_esp_fn = Find(f32, "Fat32TryStatus Fat32TryAcquireEspVolume(");
    EXPECT_TRUE(try_esp_fn != std::string::npos);
    EXPECT_TRUE(Find(f32, "if (out_vol == nullptr)", try_esp_fn) < Find(f32, "BeginBestEffortSlot(slot,", try_esp_fn));
    const std::size_t attach_fn = Find(f32, "Fat32EspAttachStatus Fat32TryAttachSelectedEspPinned(");
    EXPECT_TRUE(attach_fn != std::string::npos);
    EXPECT_TRUE(Find(f32, "PackSelection(system, sys_incarnation, sys_gen, &recheck_sys)", attach_fn) !=
                std::string::npos);

    const std::string xe = ReadSource("kernel/drivers/usb/xhci_enum.cpp");
    EXPECT_TRUE(!xe.empty());
    const std::size_t first_cdp = xe.find("CollectDevicePages(");
    const std::size_t second_cdp =
        (first_cdp != std::string::npos) ? xe.find("CollectDevicePages(", first_cdp + 1) : std::string::npos;
    const std::size_t third_cdp =
        (second_cdp != std::string::npos) ? xe.find("CollectDevicePages(", second_cdp + 1) : std::string::npos;
    // Exactly two occurrences: definition + the single post-drain call in FinalizeDrainedDeviceReset.
    EXPECT_TRUE(first_cdp != std::string::npos && second_cdp != std::string::npos && third_cdp == std::string::npos);
}

// The body of InstallWithArtifacts: from its signature to the first line that
// is a lone closing brace at column 0.
std::string InstallBody(const std::string& src)
{
    const std::size_t install = Find(src, "Status InstallWithArtifacts(");
    if (install == std::string::npos)
        return std::string();
    const std::size_t end = Find(src, "\n}\n", install);
    if (end == std::string::npos)
        return std::string();
    return src.substr(install, end - install);
}

std::size_t Count(const std::string& hay, const char* needle)
{
    std::size_t n = 0;
    for (std::size_t at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + 1))
        ++n;
    return n;
}

void TestInstallReusesGptViewsUnderOneStoragePass()
{
    const std::string fn = InstallBody(ReadSource("kernel/fs/installer.cpp"));
    EXPECT_TRUE(!fn.empty());
    // No second set of partition views over the fresh table's LBAs (neither
    // unpinned PartitionBlockDeviceCreate nor PartitionBlockDeviceCreateForGeneration).
    EXPECT_EQ(Count(fn, "PartitionBlockDeviceCreate"), 0u);
    // One storage-pass hold, at function scope (4-space indent: not inside a
    // nested block that would release it before the install ends).
    EXPECT_EQ(Count(fn, "SystemVolumeStoragePassScope"), 1u);
    const std::size_t scope = Find(fn, "\n    SystemVolumeStoragePassScope storage_pass;\n");
    const std::size_t owned = Find(fn, "OwnedRegionRollbackGuard owned_guard");
    const std::size_t gpt_init = Find(fn, "gpt::GptInitDiskForGeneration(");
    const std::size_t gpt_probe = Find(fn, "gpt::GptProbeForGeneration(block_handle, validated_generation, &gpt_idx)");
    const std::size_t views = Find(fn, "gpt::GptPartitionBlockHandle(gpt_idx,");
    const std::size_t guard = Find(fn, "InstallPartitionRollback part_guard(");
    const std::size_t record = Find(fn, "SystemVolumeRecordInstallPinned(");
    EXPECT_TRUE(scope != std::string::npos);
    // Marked and rolled back inside the hold, so the row of a pass that ran
    // before this one is never taken for the install's own.
    EXPECT_TRUE(owned != std::string::npos && scope < owned && owned < gpt_init);
    EXPECT_TRUE(gpt_init != std::string::npos && scope < gpt_init);
    EXPECT_TRUE(gpt_probe != std::string::npos && gpt_init < gpt_probe);
    EXPECT_TRUE(views != std::string::npos && gpt_probe < views);
    EXPECT_TRUE(guard != std::string::npos && views < guard); // part_guard dies first, under the hold
    EXPECT_TRUE(record != std::string::npos && guard < record);
}
} // namespace

int main()
{
    TestThirdCreateFailedRollsBackTheFirstTwo();
    TestFullRollbackOrder();
    TestPartialMountRollsBackOnlyTheMountedOne();
    TestCommittedGuardDoesNothing();
    TestGenerationPinnedRollbackUsesExactGenerations();
    TestInstallWiresTheGuard();
    TestInstallReusesGptViewsUnderOneStoragePass();
    TestPinnedMountAndHeartbeatWatchdogWiring();
    return duetos_host_test::finish_main("installer_partition_rollback_l02");
}
