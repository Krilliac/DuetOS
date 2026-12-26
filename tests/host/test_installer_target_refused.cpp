// b1-install (fr-04): Install() itself refuses a disk that is in use, that is
// not a whole disk, or that has sectors it cannot lay out, before the first
// write. The shell's list says the same, but it is this check that guards the
// `install <handle> INSTALL` form and any race with a mount.

#include "installer_host_world.h"

#include "fs/installer_report_text.h"

#include <string>

namespace
{
using namespace duetos;
namespace inst = duetos::fs::installer;
namespace bs = duetos::fs::boot_slot;

constexpr u64 kGiB = 1024ull * 1024 * 1024;

// By name, so this file also compiled before the statuses existed (RED).
void ExpectRefused(u32 handle, u32 disk, const char* want)
{
    inst::Report rep{};
    const inst::Status st = inst::Install(handle, false, &rep);
    if (std::strcmp(inst::StatusName(st), want) != 0)
        std::fprintf(stderr, "%s: status is %s, want %s\n", world::g.devs[handle].name.c_str(), inst::StatusName(st),
                     want);
    EXPECT_TRUE(std::strcmp(inst::StatusName(st), want) == 0);
    EXPECT_EQ(world::g.devs[disk].writes, 0u);
    EXPECT_EQ(world::g.grants, 0u);
}

// Same, after an install of the same test already took a grant.
void ExpectRefusedNow(u32 disk, const char* want)
{
    inst::Report rep{};
    const inst::Status st = inst::Install(disk, false, &rep);
    if (std::strcmp(inst::StatusName(st), want) != 0)
        std::fprintf(stderr, "%s: status is %s, want %s\n", world::g.devs[disk].name.c_str(), inst::StatusName(st),
                     want);
    EXPECT_TRUE(std::strcmp(inst::StatusName(st), want) == 0);
}

void TestMountedVolumeRefused()
{
    world::Reset();
    const u32 other = world::AddDisk("sata0", kGiB);
    const u32 disk = world::AddDisk("sata1", kGiB);
    const u32 part = world::AddPartition(disk, 2048, 1000000);
    const u32 vol = world::AddVolume(part);
    // A FAT32 mount names the volume index, not the block handle.
    world::AddMount("/disk/0", duetos::fs::FsType::Fat32, vol);
    ExpectRefused(disk, disk, "DiskInUse");

    // DuetFS mounts name the device itself.
    world::g.mounts.clear();
    world::AddMount("/disks/duetfs0", duetos::fs::FsType::DuetFs, part);
    ExpectRefused(disk, disk, "DiskInUse");

    // The mount is on sata1: sata0 stays installable.
    inst::Report rep{};
    EXPECT_TRUE(inst::Install(other, false, &rep) == inst::Status::Ok);

    // Unmounted, but the volume is still open: writes to it would go on.
    world::g.mounts.clear();
    ExpectRefusedNow(disk, "DiskInUse");
    EXPECT_EQ(world::g.devs[disk].writes, 0u);

    // Detached (`mount -u` forgets the volume too): installable again.
    world::g.vols[vol].live = false;
    EXPECT_TRUE(inst::Install(disk, false, &rep) == inst::Status::Ok);
}

// `--replace` on `disk`, which must be refused without a write.
void ExpectReplaceRefused(u32 disk, const char* want)
{
    inst::InstallOptions opt{};
    opt.replace_mounted = true;
    inst::Report rep{};
    const inst::Status st = inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt);
    if (std::strcmp(inst::StatusName(st), want) != 0)
        std::fprintf(stderr, "--replace: status is %s, want %s (cmdline '%s')\n", inst::StatusName(st), want,
                     world::g.cmdline.c_str());
    EXPECT_TRUE(std::strcmp(inst::StatusName(st), want) == 0);
    EXPECT_EQ(world::g.devs[disk].writes, 0u);
    EXPECT_EQ(world::g.grants, 0u);
}

bool ReplaceWorks(u32 disk)
{
    inst::InstallOptions opt{};
    opt.replace_mounted = true;
    inst::Report rep{};
    return inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt) == inst::Status::Ok;
}

// A disk with one mounted FAT32 volume. Returns the disk; `*vol` its volume.
u32 AddMountedDisk(const char* name, u32* vol)
{
    const u32 disk = world::AddDisk(name, kGiB);
    world::g.devs[disk].has_data = true;
    *vol = world::AddVolume(world::AddPartition(disk, 2048, 1000000));
    world::AddMount("/disk/0", duetos::fs::FsType::Fat32, *vol);
    return disk;
}

void TestRunningSystemRefused()
{
    u32 vol = 0;
    // Slot entry of an installed disk, the "legacy single-kernel" entry (its
    // cmdline names no slot, and GRUB falls back to it by itself), no cmdline.
    for (const char* cmdline : {"slot=a", "slot=b", "boot=desktop", ""})
    {
        world::Reset();
        const u32 disk = AddMountedDisk("nvme0n1", &vol);
        world::g.system_volume = vol;
        world::g.cmdline = cmdline;
        bs::SetBootRunningSlot(std::strcmp(cmdline, "slot=a") == 0 ? bs::Slot::kA : bs::Slot::kInvalid);
        ExpectReplaceRefused(disk, "DiskInUse");
        world::g.mounts.clear(); // selected but not mounted
        ExpectReplaceRefused(disk, "DiskInUse");
    }
    bs::SetBootRunningSlot(bs::Slot::kInvalid);
}

// Two installs attached: the selection names neither, so either disk may be
// the running one.
void TestUndecidedSystemRefusesEveryInstall()
{
    u32 vol = 0;
    world::Reset();
    const u32 first = AddMountedDisk("sata0", &vol);
    world::g.vols[vol].files["/SYSVOL.DAT"].assign(64, 1);
    const u32 second = AddMountedDisk("sata1", &vol);
    const u32 raw = world::AddDisk("sata2", kGiB); // holds something no table or volume describes
    world::g.devs[raw].has_data = true;
    const u32 blank = world::AddDisk("sata3", kGiB);
    world::g.cmdline = "slot=b";
    bs::SetBootRunningSlot(bs::Slot::kB);
    ExpectReplaceRefused(first, "DiskInUse");
    ExpectReplaceRefused(second, "DiskInUse");
    ExpectReplaceRefused(raw, "DiskInUse");
    EXPECT_TRUE(ReplaceWorks(blank));
    bs::SetBootRunningSlot(bs::Slot::kInvalid);
}

// The selected volume may be another disk's: whatever else can start DuetOS
// may be the running system too.
void TestEveryBootableDuetOsRefused()
{
    for (const char* file : {"/SYSVOL.DAT", "/boot/duetos-slot.cfg", "/boot/duetos-kernel.elf",
                             "/boot/duetos-kernel-a.elf", "/boot/duetos-kernel-b.elf"})
    {
        u32 vol = 0;
        world::Reset();
        (void)AddMountedDisk("sata0", &vol);
        world::g.system_volume = vol;
        const u32 other = AddMountedDisk("sata1", &vol);
        world::g.vols[vol].files[file].assign(64, 1);
        world::g.cmdline = "";
        ExpectReplaceRefused(other, "DiskInUse");
    }
    // An ordinary data disk stays replaceable, and so does a partition table
    // that is not ours; a DuetOS table (its ESP not probed) does not.
    u32 vol = 0;
    world::Reset();
    (void)AddMountedDisk("sata0", &vol);
    world::g.system_volume = vol;
    const u32 data = AddMountedDisk("sata1", &vol);
    const u32 table = world::AddDisk("sata2", kGiB);
    world::g.cmdline = "";
    world::g.tables.resize(1);
    world::g.tables[0].block_handle = table;
    world::g.tables[0].block_generation = world::g.devs[table].gen;
    world::g.tables[0].partition_count = 1;
    std::memcpy(world::g.tables[0].partitions[0].type_guid, duetos::fs::gpt::kDuetCrashDumpTypeGuid, 16);
    ExpectReplaceRefused(table, "DiskInUse");
    std::memcpy(world::g.tables[0].partitions[0].type_guid, inst::kPlanLinuxDataGuid, 16);
    EXPECT_TRUE(ReplaceWorks(table));
    EXPECT_TRUE(ReplaceWorks(data));
}

// Started from the ISO, an old install on the disk is selected as system
// volume too, but reinstalling over it must stay possible.
void TestInstallMediaMayReplaceAnInstall()
{
    for (const bs::Slot slot : {bs::Slot::kInvalid, bs::Slot::kA}) // the ISO menu has slot entries too
    {
        u32 vol = 0;
        world::Reset();
        const u32 disk = AddMountedDisk("nvme0n1", &vol);
        world::g.system_volume = vol;
        world::g.vols[vol].files["/SYSVOL.DAT"].assign(64, 1);
        bs::SetBootRunningSlot(slot);
        ExpectRefused(disk, disk, "DiskInUse"); // mounted, no --replace
        EXPECT_TRUE(ReplaceWorks(disk));
    }
    bs::SetBootRunningSlot(bs::Slot::kInvalid);
    // The menu written to the disk must not claim to be install media.
    for (const world::Vol& v : world::g.vols)
    {
        const auto cfg = v.files.find("/boot/grub/grub.cfg");
        if (cfg == v.files.end())
            continue;
        const std::string text(cfg->second.begin(), cfg->second.end());
        EXPECT_TRUE(text.find("slot=a") != std::string::npos);
        EXPECT_TRUE(text.find("install-media") == std::string::npos);
        return;
    }
    EXPECT_TRUE(false); // no grub.cfg was written
}

// The ISO written to a stick or disk, the way a PC gets its install media.
void TestInstallMediaIsNotATarget()
{
    world::Reset();
    const u32 stick = world::AddDisk("usbmsc0", 2 * kGiB);
    world::g.devs[stick].has_data = true;
    world::g.devs[stick].iso_id = "DUETOS_INSTALL";
    ExpectRefused(stick, stick, "InstallMedia");
    ExpectReplaceRefused(stick, "InstallMedia");
    // Asked for by name, and then the new install is not mistaken for media
    // although the descriptor survives in the ESP's reserved sectors.
    inst::InstallOptions opt{};
    opt.replace_media = true;
    inst::Report rep{};
    EXPECT_TRUE(inst::InstallWithArtifacts(stick, false, nullptr, &rep, &opt) == inst::Status::Ok);
    world::g.tables.resize(1);
    world::g.tables[0].block_handle = stick;
    world::g.tables[0].partition_count = 1;
    std::memcpy(world::g.tables[0].partitions[0].type_guid, duetos::fs::gpt::kDuetCrashDumpTypeGuid, 16);
    inst::TargetDisk d{};
    inst::DescribeTarget(stick, &d);
    EXPECT_FALSE(d.install_media);

    // Another system's disc image is only data.
    world::Reset();
    EXPECT_EQ(world::AddDisk("usbmsc0", 2 * kGiB), stick);
    world::g.devs[stick].iso_id = "DUETOS_INSTALLER";
    EXPECT_TRUE(ReplaceWorks(stick));
}

// Refused by the layout planner, so nothing was written: the shell must not
// say the disk was erased.
void TestOversizedDiskIsNotCalledErased()
{
    // The planner's ceiling, the one CheckTarget repeats (test_installer_plan).
    constexpr u64 kMost = (1ull << 41) - 1 + inst::kCrashDumpSectors + 33;
    inst::Report plan{};
    EXPECT_TRUE(inst::PlanLayout(kMost, &plan) == inst::Status::Ok);
    EXPECT_TRUE(inst::PlanLayout(kMost + 1, &plan) == inst::Status::DiskTooLarge);
    world::Reset();
    const u32 disk = world::AddDisk("sata0", 4ull * 1024 * 1024 * kGiB);
    ExpectRefused(disk, disk, "DiskTooLarge");
    inst::Report rep{};
    EXPECT_FALSE(inst::StatusLeavesDiskErased(inst::Install(disk, false, &rep)));
}

// A read error must not make the install stick, or a disk with somebody's
// data on it, look like an ordinary target.
void TestUnreadableDiskRefused()
{
    for (const u64 bad : {u64(32768), u64(0)}) // the ISO's descriptor, the start of the disk
    {
        world::Reset();
        const u32 stick = world::AddDisk("usbmsc0", 2 * kGiB);
        world::g.devs[stick].has_data = true;
        world::g.devs[stick].iso_id = "DUETOS_INSTALL";
        world::g.devs[stick].bad_byte = bad;
        ExpectRefused(stick, stick, "DiskUnreadable");
        inst::InstallOptions opt{};
        opt.replace_mounted = true;
        opt.replace_media = true; // no flag erases what could not be looked at
        inst::Report rep{};
        const inst::Status st = inst::InstallWithArtifacts(stick, false, nullptr, &rep, &opt);
        EXPECT_TRUE(std::strcmp(inst::StatusName(st), "DiskUnreadable") == 0);
        EXPECT_EQ(world::g.devs[stick].writes, 0u);
        EXPECT_FALSE(inst::StatusLeavesDiskErased(st));
    }
}

void TestNotAWholeDiskRefused()
{
    world::Reset();
    const u32 disk = world::AddDisk("sata0", 4 * kGiB);
    const u32 part = world::AddPartition(disk, 2048, 2 * kGiB / 512);
    ExpectRefused(part, disk, "NotWholeDisk");
    const u32 ram = world::AddDisk("ram0", kGiB);
    world::g.devs[ram].ram = true;
    ExpectRefused(ram, ram, "NotWholeDisk");
}

void TestSectorSizeRefused()
{
    world::Reset();
    const u32 disk = world::AddDisk("nvme0n1", 16 * kGiB, 4096);
    ExpectRefused(disk, disk, "UnsupportedSectorSize");
}

void TestReplaceDetachesTheOldInstall()
{
    world::Reset();
    const u32 disk = world::AddDisk("sata0", kGiB);
    const u32 other = world::AddDisk("sata1", kGiB);
    const u32 vol = world::AddVolume(world::AddPartition(disk, 2048, 1000000));
    const u32 other_vol = world::AddVolume(world::AddPartition(other, 2048, 1000000));
    world::AddMount("/disk/0", duetos::fs::FsType::Fat32, vol);
    world::AddMount("/disk/1", duetos::fs::FsType::Fat32, other_vol);
    inst::InstallOptions opt{};
    opt.replace_mounted = true;
    inst::Report rep{};
    EXPECT_TRUE(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt) == inst::Status::Ok);
    EXPECT_FALSE(world::g.mounts[0].in_use);
    EXPECT_TRUE(world::g.mounts[1].in_use);
    EXPECT_TRUE(world::g.vols[other_vol].live);
}

// Two disks, one after the other, without a restart in between: /esp and /system
// move to the disk installed last, and the first one stays as it was written.
void TestSecondInstallInOneSession()
{
    world::Reset();
    const u32 first = world::AddDisk("nvme0n1", kGiB);
    const u32 second = world::AddDisk("usbmsc0", kGiB);
    inst::Report rep{};
    EXPECT_TRUE(inst::Install(first, false, &rep) == inst::Status::Ok);
    const u32 writes = world::g.devs[first].writes;
    const inst::Status st = inst::Install(second, false, &rep);
    EXPECT_TRUE(std::strcmp(inst::StatusName(st), "Ok") == 0);
    EXPECT_EQ(world::g.devs[first].writes, writes);
    u32 mounted = 0;
    for (const auto& e : world::g.mounts)
    {
        if (!e.in_use)
            continue;
        ++mounted;
        const u32 dev = world::g.vols[e.block_handle].v.block_handle;
        EXPECT_EQ(world::g.devs[dev].parent, second);
    }
    EXPECT_EQ(mounted, 2u);

    // Back onto the first disk: its volumes are still open (one may even be the
    // system volume), so erasing it takes the same opt-in as a mounted disk.
    ExpectRefusedNow(first, "DiskInUse");
    EXPECT_EQ(world::g.devs[first].writes, writes);
    EXPECT_TRUE(ReplaceWorks(first));
}

// `mount -t` takes any path, so /esp or /system can be somebody else's: refuse
// before the first write instead of pulling it away.
void TestForeignMountPointIsNotTaken()
{
    for (const char* point : {"/esp", "/system"})
    {
        world::Reset();
        const u32 disk = world::AddDisk("sata0", kGiB);
        const u32 other = world::AddDisk("sata1", kGiB);
        world::AddMount(point, duetos::fs::FsType::Smb2, 1);
        ExpectRefused(disk, disk, "MountPointInUse");
        EXPECT_TRUE(world::g.mounts[0].in_use);

        // The same path with a local volume that no install put there.
        world::g.mounts.clear();
        const u32 vol = world::AddVolume(world::AddPartition(other, 2048, 1000000));
        world::AddMount(point, duetos::fs::FsType::Fat32, vol);
        ExpectRefused(disk, disk, "MountPointInUse");
        EXPECT_TRUE(world::g.mounts[0].in_use);

        // On the disk itself, `--replace` detaches it like any other mount.
        EXPECT_TRUE(ReplaceWorks(other));
    }
}

bool Owned(u32 disk)
{
    return world::g.owned.IsOwned(disk, 0, 1) || world::g.owned.IsOwned(disk, 0, world::g.devs[disk].sectors);
}

// The write allow-list (boot option ownedwrite=) names the target only once
// nothing can refuse it any more, and an install that fails later takes exactly
// its own rows back, a row in a reused slot included.
void TestAllowListRowsAreTakenBack()
{
    for (const bool reused_slot : {false, true})
    {
        world::Reset();
        const u32 disk = world::AddDisk("sata0", kGiB);
        const u32 stick = world::AddDisk("usbmsc0", kGiB);
        const u32 keep = world::AddDisk("sata1", kGiB);
        if (reused_slot)
            EXPECT_TRUE(world::g.owned.Add(stick, 0, 64, "fat32-system"));
        EXPECT_TRUE(world::g.owned.Add(keep, 0, 64, "fat32-system"));
        (void)world::g.owned.InvalidateHandle(stick); // pulled out

        world::g.devs[disk].bad_byte = 0;
        ExpectRefused(disk, disk, "DiskUnreadable");
        EXPECT_FALSE(Owned(disk));
        world::g.devs[disk].bad_byte = ~0ull;

        world::g.session.role = duetos::core::AuthRole::User;
        ExpectRefused(disk, disk, "NotAuthorized");
        EXPECT_FALSE(Owned(disk));
        world::g.session.role = duetos::core::AuthRole::Admin;

        world::g.gpt_write_fails = true;
        inst::Report rep{};
        EXPECT_TRUE(inst::Install(disk, false, &rep) == inst::Status::GptInitFailed);
        EXPECT_FALSE(Owned(disk));
        EXPECT_TRUE(Owned(keep));

        world::g.gpt_write_fails = false;
        EXPECT_TRUE(inst::Install(disk, false, &rep) == inst::Status::Ok);
        EXPECT_TRUE(world::g.owned.IsOwned(disk, 0, world::g.devs[disk].sectors));
        EXPECT_TRUE(Owned(keep));
    }
}

// While the install waits for the storage pass before it, that pass can adopt a
// DuetOS volume on the target and put the disk on the allow-list. The refusal
// that follows must leave that row alone.
void TestAllowListRowOfAnotherPassStays()
{
    world::Reset();
    const u32 disk = world::AddDisk("sata0", kGiB);
    world::AddPartition(disk, 2048, 1000000);
    world::g.before_storage_pass = []
    {
        (void)world::AddVolume(1);
        EXPECT_TRUE(world::g.owned.Add(0, 2048, 1000000, "fat32-system"));
    };
    ExpectRefused(disk, disk, "DiskInUse");
    EXPECT_TRUE(world::g.owned.IsOwned(disk, 2048, 1000000));
}

// Leaves 0xAA in the stack memory (ASan's fake frames included) that the next
// calls get.
u32 __attribute__((noinline)) DirtyStack(u32 depth)
{
    volatile u8 junk[4096];
    for (volatile u8& b : junk)
        b = 0xAA;
    return depth == 0 ? junk[7] : DirtyStack(depth - 1) + junk[9];
}

// Sectors that do not divide the 4 KiB buffer fill only a part of it.
void TestBlankLooksOnlyAtWhatWasRead()
{
    for (const u32 sector_size : {520u, 528u, 4096u, 512u})
    {
        world::Reset();
        const u32 disk = world::AddDisk("sas0", kGiB, sector_size);
        inst::TargetDisk d{};
        EXPECT_TRUE(DirtyStack(300) != 0);
        inst::DescribeTarget(disk, &d);
        if (d.contents != inst::DiskContents::Blank)
            std::fprintf(stderr, "blank disk with %u-byte sectors is not listed as blank\n", sector_size);
        EXPECT_TRUE(d.contents == inst::DiskContents::Blank);
    }
}

// "looks blank" is what a person bases an erase on. Some disks keep nothing in
// their first 4 KiB: Linux MD 1.2, btrfs and ZFS a little further in, MD 0.90
// and 1.0 at the very end.
void TestBlankMeansBothEnds()
{
    const u64 used[] = {4096, 65536 + 64, 128 * 1024 - 1, kGiB - 65536, kGiB - 8192, kGiB - 1};
    for (const u64 at : used)
    {
        world::Reset();
        const u32 disk = world::AddDisk("sata0", kGiB);
        world::g.devs[disk].data_byte = at;
        inst::TargetDisk d{};
        inst::DescribeTarget(disk, &d);
        if (d.contents != inst::DiskContents::Other)
            std::fprintf(stderr, "data at byte %llu reads as blank\n", static_cast<unsigned long long>(at));
        EXPECT_TRUE(d.contents == inst::DiskContents::Other);
        // An end that cannot be read is not blank either.
        world::g.devs[disk].data_byte = ~0ull;
        world::g.devs[disk].bad_byte = at;
        inst::DescribeTarget(disk, &d);
        EXPECT_TRUE(d.contents == inst::DiskContents::Unknown);
    }
    world::Reset();
    const u32 disk = world::AddDisk("sata0", kGiB);
    inst::TargetDisk d{};
    inst::DescribeTarget(disk, &d);
    EXPECT_TRUE(d.contents == inst::DiskContents::Blank);
}

// What the person confirmed is pinned: another device in the slot, or another
// session on the console, is refused without a write.
void TestConfirmedDiskAndSessionArePinned()
{
    world::Reset();
    const u32 disk = world::AddDisk("usbmsc0", kGiB);
    inst::InstallOptions opt{};
    opt.expected_generation = world::g.devs[disk].gen;
    opt.expected_session = world::g.session.generation;
    inst::Report rep{};
    ++world::g.devs[disk].gen;
    EXPECT_TRUE(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt) == inst::Status::DiskChanged);
    --world::g.devs[disk].gen;
    world::g.session.generation++;
    EXPECT_TRUE(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt) == inst::Status::NotAuthorized);
    world::g.session.generation--;
    world::g.line = duetos::core::AuthChannel::Serial; // the line does not own the Local session
    EXPECT_TRUE(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt) == inst::Status::NotAuthorized);
    world::g.line = duetos::core::AuthChannel::Remote;
    world::g.session.channel = duetos::core::AuthChannel::Remote;
    EXPECT_TRUE(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt) == inst::Status::NotAuthorized);
    EXPECT_EQ(world::g.devs[disk].writes, 0u);
    world::g.line = duetos::core::AuthChannel::Local;
    world::g.session.channel = duetos::core::AuthChannel::Local;
    EXPECT_TRUE(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt) == inst::Status::Ok);
}

struct Steps
{
    std::string order;
    bool backwards = false;
    bool complete[inst::kInstallStepCount + 1] = {};
    u32 starts[inst::kInstallStepCount + 1] = {}; // calls with nothing done yet
    u64 last = 0;
    u32 calls = 0;
    u64 last_tick = 0;
    u64 longest_silence = 0; // ticks between two calls
};

void NoteStep(void* ctx, inst::InstallStep step, u64 done, u64 total)
{
    auto* s = static_cast<Steps*>(ctx);
    ++s->calls;
    const u64 silence = world::g.ticks - s->last_tick;
    s->longest_silence = silence > s->longest_silence ? silence : s->longest_silence;
    s->last_tick = world::g.ticks;
    if (done == 0)
        ++s->starts[static_cast<int>(step)];
    const char c = static_cast<char>('0' + static_cast<int>(step));
    if (s->order.empty() || s->order.back() != c)
    {
        s->order.push_back(c);
        s->last = 0;
    }
    s->backwards = s->backwards || done < s->last || done > total;
    s->last = done;
    if (total != 0 && done == total)
        s->complete[static_cast<int>(step)] = true;
}

void TestProgressCoversEveryStep()
{
    world::Reset();
    const u32 disk = world::AddDisk("sata0", kGiB);
    Steps steps;
    inst::InstallOptions opt{};
    opt.progress = &NoteStep;
    opt.progress_ctx = &steps;
    inst::Report rep{};
    EXPECT_TRUE(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt) == inst::Status::Ok);
    EXPECT_TRUE(steps.order == "12345678");
    EXPECT_FALSE(steps.backwards);
    EXPECT_TRUE(steps.complete[4] && steps.complete[5] && steps.complete[6] && steps.complete[7]);
    // The formats report too: they take minutes on a big or slow disk.
    EXPECT_TRUE(steps.complete[2] && steps.complete[3]);
    for (u32 i = 1; i <= inst::kInstallStepCount; ++i)
        EXPECT_EQ(steps.starts[i], 1u);
    EXPECT_TRUE(world::HasFile(0, "/boot/duetos-kernel-a.elf", world::g.kernel));
    EXPECT_TRUE(world::HasFile(0, "/boot/duetos-kernel-b.elf", world::g.kernel));
    EXPECT_TRUE(world::HasFile(1, "/boot/duetos-kernel.elf", world::g.kernel));
}

// The size of a copy step follows the speed of the disk: a USB stick that moves
// 10 KiB/s still gets a progress call within three seconds, and a fast disk
// is not slowed down by small appends.
void TestCopyChunksFollowTheDisk()
{
    world::Reset();
    world::g.ticks_per_kib = 10;
    Steps slow;
    inst::InstallOptions opt{};
    opt.progress = &NoteStep;
    opt.progress_ctx = &slow;
    inst::Report rep{};
    EXPECT_TRUE(inst::InstallWithArtifacts(world::AddDisk("usbmsc0", kGiB), false, nullptr, &rep, &opt) ==
                inst::Status::Ok);
    std::printf("slow disk: longest silence %llu ticks\n", static_cast<unsigned long long>(slow.longest_silence));
    EXPECT_TRUE(slow.longest_silence <= 300);
    EXPECT_FALSE(slow.backwards);
    EXPECT_TRUE(world::HasFile(0, "/boot/duetos-kernel-a.elf", world::g.kernel));

    world::Reset();
    world::g.kernel.assign(4 * 1024 * 1024 + 123, 0x5A);
    Steps fast;
    opt.progress_ctx = &fast;
    EXPECT_TRUE(inst::InstallWithArtifacts(world::AddDisk("nvme0n1", kGiB), false, nullptr, &rep, &opt) ==
                inst::Status::Ok);
    std::printf("fast disk: %u appends for three 4 MiB copies\n", world::g.appends);
    EXPECT_TRUE(world::g.appends <= 3 * 21);
    EXPECT_TRUE(world::HasFile(0, "/boot/duetos-kernel-b.elf", world::g.kernel));
}

// A dropped transfer in the middle of a copy is tried again: giving up costs a
// boot slot and minutes of deleting on the USB stick that dropped it. A disk that
// keeps failing still ends the copy, and no partial kernel stays behind.
void TestDroppedTransferIsRetried()
{
    const char* const path = "/boot/duetos-kernel-b.elf";
    inst::InstallOptions opt{};
    Steps steps;
    opt.progress = &NoteStep;
    opt.progress_ctx = &steps;
    for (const u32 drops : {1u, 1000u})
    {
        world::Reset();
        world::g.flaky = path;
        world::g.flaky_appends = drops;
        world::g.flaky_reads = drops;
        steps = Steps{};
        inst::Report rep{};
        const inst::Status st = inst::InstallWithArtifacts(world::AddDisk("usbmsc0", kGiB), false, nullptr, &rep, &opt);
        EXPECT_TRUE((st == inst::Status::Ok) == (drops == 1));
        EXPECT_TRUE(rep.slot_a_staged == (drops == 1));
        EXPECT_TRUE(rep.slot_b_staged == (drops == 1));
        EXPECT_TRUE(world::HasFile(0, path, world::g.kernel) == (drops == 1));
        EXPECT_TRUE(world::g.vols[0].files.count(path) == (drops == 1 ? 1u : 0u));
        EXPECT_FALSE(steps.backwards);
    }
}

bool MountedAt(const char* point)
{
    for (const auto& e : world::g.mounts)
    {
        if (e.in_use && std::strcmp(e.mount_point, point) == 0)
            return true;
    }
    return false;
}

bool VolumeOpenOn(u32 disk)
{
    for (const auto& v : world::g.vols)
    {
        const world::Dev& dev = world::g.devs[v.v.block_handle];
        if (v.live && dev.partition && dev.parent == disk)
            return true;
    }
    return false;
}

// No slot record on the first volume (the ESP), or one whose every slot has its
// kernel: a record must never send GRUB to a kernel that is not there.
void ExpectRecordNamesOnlyKernels()
{
    const auto& files = world::g.vols[0].files;
    const auto rec = files.find(bs::kSlotStateFilePath);
    if (rec == files.end())
        return;
    bs::State st{};
    EXPECT_TRUE(bs::Parse(rec->second.data(), rec->second.size(), &st) && st.valid);
    for (const bs::Slot slot : {st.active, st.last_healthy, st.pending})
    {
        if (slot == bs::Slot::kInvalid && slot == st.pending)
            continue;
        const char* const path = bs::SlotKernelPath(slot);
        const bool there = path != nullptr && world::HasFile(0, path, world::g.kernel);
        if (!there)
            std::fprintf(stderr, "the slot record names %s, which is not on the disk\n", path ? path : "no slot");
        EXPECT_TRUE(there);
    }
}

// What a later boot takes for an installed DuetOS (fs/system_volume.cpp,
// registry_hive_sysvol.cpp for DuetFS). Left on a second disk by a failed
// install, any of it makes the computer's own install ambiguous: no system
// volume and no ESP are selected any more.
u32 InstallEvidence(const char* when)
{
    u32 found = world::g.duetfs_sentinel ? 1u : 0u;
    if (world::g.duetfs_sentinel)
        std::fprintf(stderr, "%s: /etc/installed is on the disk\n", when);
    for (const world::Vol& v : world::g.vols)
    {
        for (const char* path : {"/boot/.duetos-installed", bs::kSlotStateFilePath, "/SYSVOL.DAT"})
        {
            if (v.files.count(path) == 0u)
                continue;
            std::fprintf(stderr, "%s: %s is on the disk\n", when, path);
            ++found;
        }
    }
    return found;
}

// What a failed install leaves in the running system: nothing of the disk. And
// on the disk, when it could still be written: nothing that reads as an install.
void ExpectFailedAndGone(inst::Status st, u32 disk)
{
    if (world::g.devs[disk].alive && !world::g.deletes_fail)
        EXPECT_EQ(InstallEvidence("after the failure"), 0u);
    ExpectRecordNamesOnlyKernels();
    if (st == inst::Status::Ok)
        std::fprintf(stderr, "%s: the install says Ok\n", world::g.devs[disk].name.c_str());
    EXPECT_TRUE(st != inst::Status::Ok);
    EXPECT_TRUE(inst::StatusLeavesDiskErased(st));
    EXPECT_FALSE(MountedAt("/esp"));
    EXPECT_FALSE(MountedAt("/system"));
    EXPECT_FALSE(VolumeOpenOn(disk));
    EXPECT_FALSE(Owned(disk));
}

// One file that the disk never takes, for each file an install copies, while it
// takes every other one: the install promised that copy, so it failed. With and
// without a progress callback, which are two copy paths. `--layout-only` drops
// the promise only for files that this build does not carry.
void TestEveryFailedCopyFailsTheInstall()
{
    for (const char* path :
         {"/EFI/BOOT/BOOTX64.EFI", "/boot/duetos-kernel-a.elf", "/boot/duetos-kernel-b.elf", "/boot/duetos-kernel.elf",
          "/boot/.duetos-installed", bs::kSlotStateFilePath, bs::kGrubCfgPath, bs::kGrubEnvPath, "/SYSVOL.DAT"})
    {
        for (const u32 mode : {0u, 1u, 2u, 3u})
        {
            world::Reset();
            const u32 disk = world::AddDisk("usbmsc0", kGiB);
            world::g.refused = path;
            Steps steps;
            inst::InstallOptions opt{};
            opt.progress = (mode & 1) != 0 ? &NoteStep : nullptr;
            opt.progress_ctx = &steps;
            opt.layout_only = (mode & 2) != 0;
            inst::Report rep{};
            const inst::Status st = inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt);
            if (st == inst::Status::Ok)
                std::fprintf(stderr, "%s refused (mode %u):\n", path, mode);
            ExpectFailedAndGone(st, disk);
            EXPECT_TRUE(world::g.vols[0].files.count("/SYSVOL.DAT") == 0u);
        }
    }
}

// The disk goes read-only with the failure, or is pulled out, and nothing can be
// taken back: then the note must not have been written yet. It comes last, right
// before the install record.
void TestTheNoteComesLast()
{
    for (const bool duetfs : {false, true})
    {
        for (const char* path : {"/EFI/BOOT/BOOTX64.EFI", "/boot/duetos-kernel-a.elf", "/boot/duetos-kernel-b.elf",
                                 "/boot/duetos-kernel.elf", bs::kSlotStateFilePath, bs::kGrubCfgPath, bs::kGrubEnvPath})
        {
            if (duetfs && std::strcmp(path, "/boot/duetos-kernel.elf") == 0)
                continue; // no fallback kernel on DuetFS
            world::Reset();
            const u32 disk = world::AddDisk("usbmsc0", kGiB);
            world::g.refused = path;
            world::g.deletes_fail = true;
            inst::Report rep{};
            ExpectFailedAndGone(inst::Install(disk, duetfs, &rep), disk);
            EXPECT_EQ(world::g.vols[1].files.count("/boot/.duetos-installed"), 0u);
            EXPECT_FALSE(world::g.duetfs_sentinel);
        }
    }

    // Nothing that reads as an install while the kernels are still being copied:
    // a power cut there runs no clean-up at all.
    for (const bool duetfs : {false, true})
    {
        world::Reset();
        const u32 disk = world::AddDisk("usbmsc0", kGiB);
        inst::InstallOptions opt{};
        u32 menu_starts = 0;
        opt.progress = [](void* ctx, inst::InstallStep step, u64, u64)
        {
            EXPECT_EQ(InstallEvidence("during the copies"), 0u);
            *static_cast<u32*>(ctx) += step == inst::InstallStep::BootMenu ? 1u : 0u;
        };
        opt.progress_ctx = &menu_starts;
        inst::Report rep{};
        EXPECT_TRUE(inst::InstallWithArtifacts(disk, duetfs, nullptr, &rep, &opt) == inst::Status::Ok);
        EXPECT_EQ(menu_starts, 1u);
        // Finished: both volumes say so.
        EXPECT_EQ(world::g.vols[0].files.count("/SYSVOL.DAT"), 1u);
        EXPECT_EQ(world::g.vols[1].files.count("/boot/.duetos-installed"), duetfs ? 0u : 1u);
        EXPECT_EQ(world::g.vols[1].files.count("/SYSVOL.DAT"), duetfs ? 0u : 1u);
        EXPECT_EQ(world::g.duetfs_sentinel, duetfs);
    }
}

// The last steps, after every file is written: a mount that fails takes the
// records back as well.
void TestFailedMountTakesTheRecordsBack()
{
    for (const bool duetfs : {false, true})
    {
        for (const char* point : {"/esp", "/system"})
        {
            world::Reset();
            const u32 disk = world::AddDisk("usbmsc0", kGiB);
            world::g.mount_refused = point;
            inst::Report rep{};
            ExpectFailedAndGone(inst::Install(disk, duetfs, &rep), disk);
        }
    }
}

// Half a copy, then no more: the appends of one kernel fail for good.
void TestCutOffKernelCopyFailsTheInstall()
{
    for (const char* path :
         {"/boot/duetos-kernel-a.elf", "/boot/duetos-kernel-b.elf", "/boot/duetos-kernel-", "/boot/duetos-kernel.elf"})
    {
        world::Reset();
        const u32 disk = world::AddDisk("usbmsc0", kGiB);
        world::g.flaky = path;
        world::g.flaky_appends = 1000;
        Steps steps;
        inst::InstallOptions opt{};
        opt.progress = &NoteStep;
        opt.progress_ctx = &steps;
        inst::Report rep{};
        ExpectFailedAndGone(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt), disk);
    }
}

// The DuetFS system partition gets one file, /etc/installed.
void TestDuetFsInstall()
{
    for (const bool fails : {false, true})
    {
        world::Reset();
        const u32 disk = world::AddDisk("sata0", kGiB);
        world::g.duetfs_sentinel_fails = fails;
        inst::Report rep{};
        const inst::Status st = inst::Install(disk, true, &rep);
        if (fails)
        {
            ExpectFailedAndGone(st, disk);
            continue;
        }
        EXPECT_TRUE(st == inst::Status::Ok);
        EXPECT_TRUE(inst::ReportStartsAlone(rep));
        EXPECT_TRUE(MountedAt("/esp") && MountedAt("/system"));
        ExpectRecordNamesOnlyKernels();
    }
}

// A caller that brings only one kernel: the active slot is the one it is in.
void TestOneExplicitKernelIsTheActiveSlot()
{
    for (const bs::Slot slot : {bs::Slot::kA, bs::Slot::kB})
    {
        world::Reset();
        inst::BootArtifacts art{};
        art.allow_ramfs_fallback = false;
        art.initial_epoch = 7;
        art.efi_bytes = world::g.loader.data();
        art.efi_size = world::g.loader.size();
        (slot == bs::Slot::kA ? art.kernel_a_bytes : art.kernel_b_bytes) = world::g.kernel.data();
        (slot == bs::Slot::kA ? art.kernel_a_size : art.kernel_b_size) = world::g.kernel.size();
        inst::Report rep{};
        const u32 disk = world::AddDisk("sata0", kGiB);
        EXPECT_TRUE(inst::InstallWithArtifacts(disk, false, &art, &rep) == inst::Status::Ok);
        ExpectRecordNamesOnlyKernels();
        const auto& rec = world::g.vols[0].files[bs::kSlotStateFilePath];
        bs::State st{};
        EXPECT_TRUE(bs::Parse(rec.data(), rec.size(), &st));
        EXPECT_TRUE(st.active == slot);
        EXPECT_EQ(st.installed_epoch, 7u);
        EXPECT_EQ(rep.staged_slot, static_cast<u32>(slot));
    }
}

// Slot A was written and read back; that its directory entry cannot be read a
// moment later does not make B the only slot.
void TestReadErrorDoesNotDropSlotA()
{
    world::Reset();
    world::g.hidden_by_error = bs::SlotKernelPath(bs::Slot::kA);
    world::g.hidden_once = bs::SlotKernelPath(bs::Slot::kB);
    inst::Report rep{};
    EXPECT_TRUE(inst::Install(world::AddDisk("sata0", kGiB), false, &rep) == inst::Status::Ok);
    const auto& rec = world::g.vols[0].files[bs::kSlotStateFilePath];
    bs::State st{};
    EXPECT_TRUE(bs::Parse(rec.data(), rec.size(), &st));
    EXPECT_TRUE(st.active == bs::Slot::kA);
    EXPECT_TRUE(st.pending == bs::Slot::kB);
}

// A disk that stops taking data in the middle of the copies, at every point from
// the first file to the last: never Ok, and nothing of it stays mounted, open or
// on the allow-list. With and without a progress callback, which are two
// different copy paths.
void TestDiskThatStopsTakingData()
{
    world::Reset();
    const u64 whole = 3 * world::g.kernel.size() + world::g.loader.size() + 64 * 1024;
    u32 failed = 0;
    for (const bool with_progress : {false, true})
    {
        for (u64 budget = 0; budget < whole; budget += 37 * 1024)
        {
            world::Reset();
            const u32 disk = world::AddDisk("usbmsc0", kGiB);
            world::g.file_bytes_left = budget;
            Steps steps;
            inst::InstallOptions opt{};
            opt.progress = with_progress ? &NoteStep : nullptr;
            opt.progress_ctx = &steps;
            inst::Report rep{};
            const inst::Status st = inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt);
            if (st == inst::Status::Ok)
            {
                EXPECT_TRUE(rep.efi_staged && rep.staged_slot != 0u);
                EXPECT_TRUE(rep.slot_a_staged && rep.slot_b_staged);
                EXPECT_TRUE(world::HasFile(1, "/boot/duetos-kernel.elf", world::g.kernel));
                ExpectRecordNamesOnlyKernels();
                continue;
            }
            ++failed;
            ExpectFailedAndGone(st, disk);
        }
    }
    EXPECT_TRUE(failed >= 20u);
}

// The same in fine steps over the small files at the end (slot record, grub.cfg,
// grubenv, install record), which the sweep above steps across: a disk whose
// boot menu or install record is cut off is not installed.
void TestCutOffInTheLastSmallFiles()
{
    world::Reset();
    u64 at_menu = 0;
    inst::InstallOptions opt{};
    opt.progress = [](void* ctx, inst::InstallStep step, u64, u64)
    {
        if (step == inst::InstallStep::BootMenu)
            *static_cast<u64*>(ctx) = ~0ull - world::g.file_bytes_left;
    };
    opt.progress_ctx = &at_menu;
    inst::Report rep{};
    EXPECT_TRUE(inst::InstallWithArtifacts(world::AddDisk("usbmsc0", kGiB), false, nullptr, &rep, &opt) ==
                inst::Status::Ok);
    const u64 whole = ~0ull - world::g.file_bytes_left;
    EXPECT_TRUE(at_menu != 0 && whole >= at_menu + 1024);

    u32 runs = 0;
    for (u64 budget = at_menu; budget < whole; budget += 61, ++runs)
    {
        world::Reset();
        const u32 disk = world::AddDisk("usbmsc0", kGiB);
        world::g.file_bytes_left = budget;
        ExpectFailedAndGone(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt), disk);
    }
    EXPECT_TRUE(runs >= 16u);

    // One byte short, and exactly enough.
    world::Reset();
    u32 disk = world::AddDisk("usbmsc0", kGiB);
    world::g.file_bytes_left = whole - 1;
    ExpectFailedAndGone(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt), disk);
    world::Reset();
    disk = world::AddDisk("usbmsc0", kGiB);
    world::g.file_bytes_left = whole;
    EXPECT_TRUE(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt) == inst::Status::Ok);
    EXPECT_TRUE(world::g.vols[0].files.count("/boot/grub/grub.cfg") == 1u);
    EXPECT_TRUE(world::g.vols[0].files.count("/SYSVOL.DAT") == 1u);
    EXPECT_TRUE(MountedAt("/esp") && MountedAt("/system"));
}

// The stick is pulled out, or another one takes its slot, while the last files
// are written: the install fails, and neither the old nor the new device stays
// mounted or on the allow-list.
void TestDiskGoneBeforeTheMounts()
{
    struct Pull
    {
        u32 disk;
        bool swapped;
    };
    for (const bool swapped : {false, true})
    {
        world::Reset();
        Pull pull{world::AddDisk("usbmsc0", kGiB), swapped};
        inst::InstallOptions opt{};
        opt.progress = [](void* ctx, inst::InstallStep step, u64, u64)
        {
            const auto* p = static_cast<const Pull*>(ctx);
            if (step != inst::InstallStep::BootMenu)
                return;
            if (p->swapped)
                ++world::g.devs[p->disk].gen;
            else
                world::g.devs[p->disk].alive = false;
        };
        opt.progress_ctx = &pull;
        inst::Report rep{};
        const inst::Status st = inst::InstallWithArtifacts(pull.disk, false, nullptr, &rep, &opt);
        EXPECT_TRUE(std::strcmp(inst::StatusName(st), "EspMountFailed") == 0);
        ExpectFailedAndGone(st, pull.disk);
    }
}

// The computer runs an INSTALLED DuetOS (no install-media word) and the install
// on a second, blank disk fails after the erase. The disk now carries DuetOS
// partitions, but this session wrote them, so the running system was not started
// from it: "Run install again" has to be true.
void TestRetryAfterAFailedInstall()
{
    enum Failure
    {
        kGptWrite,
        kFirstKernel,
        kInstallRecord,
    };
    for (const bool undecided : {false, true}) // no system volume selected: refuses the most
    {
        for (const Failure failure : {kGptWrite, kFirstKernel, kInstallRecord})
        {
            world::Reset();
            world::g.cmdline = "boot=desktop slot=a";
            u32 vol = 0;
            const u32 system = AddMountedDisk("nvme0n1", &vol);
            world::g.system_volume = undecided ? ~0u : vol;
            const u32 disk = world::AddDisk("sata0", kGiB);
            inst::Report rep{};
            EXPECT_TRUE(inst::Install(world::AddDisk("sata1", kGiB), false, &rep) == inst::Status::Ok);
            const u64 whole = ~0ull - world::g.file_bytes_left;

            world::g.gpt_write_fails = failure == kGptWrite;
            world::g.file_bytes_left = failure == kFirstKernel ? 200 * 1024 : whole - 1;
            inst::Status st = inst::Install(disk, false, &rep);
            EXPECT_TRUE(st != inst::Status::Ok && inst::StatusLeavesDiskErased(st));
            world::g.devs[disk].has_data = true; // half a table is no blank disk
            world::g.gpt_write_fails = false;
            world::g.file_bytes_left = ~0ull;

            // The list offers it again, and the system's own disk stays refused.
            inst::TargetDisk d{};
            inst::DescribeTarget(disk, &d);
            EXPECT_TRUE(inst::CheckTarget(d, inst::kMinInstallSectors) == inst::TargetProblem::None);
            ExpectRefusedNow(system, "DiskInUse");
            EXPECT_FALSE(ReplaceWorks(system));

            st = inst::Install(disk, false, &rep);
            if (st != inst::Status::Ok)
                std::fprintf(stderr, "retry (failure %d): %s\n", failure, inst::StatusName(st));
            EXPECT_TRUE(st == inst::Status::Ok);
            // Installed now: it can start DuetOS, and nothing overrides that.
            EXPECT_FALSE(ReplaceWorks(disk));
        }
    }
}

// Another disk in the slot is not the one that was erased.
void TestRetryPassIsForThatDiskOnly()
{
    world::Reset();
    world::g.cmdline = "boot=desktop";
    const u32 disk = world::AddDisk("usbmsc0", kGiB);
    world::g.file_bytes_left = 200 * 1024;
    inst::Report rep{};
    EXPECT_TRUE(inst::Install(disk, false, &rep) != inst::Status::Ok);
    world::g.file_bytes_left = ~0ull;
    const u32 writes = world::g.devs[disk].writes;
    world::g.devs[disk].gen += 2; // detach + attach
    world::g.devs[disk].has_data = true;
    ExpectRefusedNow(disk, "DiskInUse");
    EXPECT_EQ(world::g.devs[disk].writes, writes);
}

// The same, but a storage pass has picked a volume of the half-installed disk as
// the system volume or as the ESP since: then the running system does use it.
void TestRetryIsRefusedOnceTheSystemUsesTheDisk()
{
    for (const bool as_esp : {false, true})
    {
        world::Reset();
        world::g.cmdline = "boot=desktop";
        u32 vol = 0;
        (void)AddMountedDisk("nvme0n1", &vol);
        const u32 disk = world::AddDisk("sata0", kGiB);
        world::g.file_bytes_left = 200 * 1024;
        inst::Report rep{};
        EXPECT_TRUE(inst::Install(disk, false, &rep) != inst::Status::Ok);
        world::g.file_bytes_left = ~0ull;
        const u32 picked = world::AddVolume(world::AddPartition(disk, 2048, 1000000));
        world::g.system_volume = as_esp ? vol : picked;
        world::g.esp_volume = as_esp ? picked : ~0u;
        ExpectRefusedNow(disk, "DiskInUse");
        EXPECT_FALSE(ReplaceWorks(disk));
    }
}

// Another disk takes the slot, or the disk goes, while the install waits for its
// turn: nothing is written, and the reason is not "read-only".
void TestDiskChangedWhileWaiting()
{
    static u32 s_disk;
    for (const bool swapped : {true, false})
    {
        for (const bool pinned : {true, false})
        {
            world::Reset();
            s_disk = world::AddDisk("usbmsc0", kGiB);
            world::g.before_storage_pass =
                swapped ? +[] { world::g.devs[s_disk].gen += 2; } : +[] { world::g.devs[s_disk].alive = false; };
            inst::InstallOptions opt{};
            opt.expected_generation = pinned ? world::g.devs[s_disk].gen : 0;
            inst::Report rep{};
            const inst::Status st = inst::InstallWithArtifacts(s_disk, false, nullptr, &rep, &opt);
            const char* const want = swapped ? "DiskChanged" : "InvalidHandle";
            if (std::strcmp(inst::StatusName(st), want) != 0)
                std::fprintf(stderr, "status is %s, want %s\n", inst::StatusName(st), want);
            EXPECT_TRUE(std::strcmp(inst::StatusName(st), want) == 0);
            EXPECT_EQ(world::g.devs[s_disk].writes, 0u);
            EXPECT_EQ(world::g.grants, 0u);
            EXPECT_FALSE(Owned(s_disk));
        }
    }
    // Gone before the install even looked.
    world::Reset();
    const u32 gone = world::AddDisk("usbmsc0", kGiB);
    world::g.devs[gone].alive = false;
    ExpectRefused(gone, gone, "InvalidHandle");
}

// `--replace` on a disk whose volume cannot be closed: not "in use" (the flag
// was given), and nothing was written.
void TestReplaceThatCannotDetach()
{
    world::Reset();
    u32 vol = 0;
    const u32 disk = AddMountedDisk("sata0", &vol);
    world::g.umount_fails = true;
    inst::InstallOptions opt{};
    opt.replace_mounted = true;
    inst::Report rep{};
    const inst::Status st = inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt);
    EXPECT_TRUE(std::strcmp(inst::StatusName(st), "DetachFailed") == 0);
    EXPECT_EQ(world::g.devs[disk].writes, 0u);
    EXPECT_FALSE(inst::StatusLeavesDiskErased(st));
}

void TestLayoutOnlyIsExplicit()
{
    world::Reset();
    world::g.kernel.clear();
    const u32 disk = world::AddDisk("sata0", kGiB);
    inst::InstallOptions opt{};
    opt.layout_only = true;
    inst::Report rep{};
    EXPECT_TRUE(inst::InstallWithArtifacts(disk, false, nullptr, &rep, &opt) == inst::Status::Ok);
    EXPECT_EQ(rep.staged_slot, 0u);
    // The one case of a slot record without a kernel (installer.h): slot A is
    // where the developer's own kernel goes.
    const auto& rec = world::g.vols[0].files[bs::kSlotStateFilePath];
    bs::State st{};
    EXPECT_TRUE(bs::Parse(rec.data(), rec.size(), &st) && st.valid);
    EXPECT_TRUE(st.active == bs::Slot::kA && st.last_healthy == bs::Slot::kA);
    EXPECT_TRUE(st.pending == bs::Slot::kInvalid);
    EXPECT_EQ(world::g.vols[0].files.count(bs::SlotKernelPath(bs::Slot::kA)), 0u);
}
} // namespace

int main()
{
    TestReplaceDetachesTheOldInstall();
    TestSecondInstallInOneSession();
    TestForeignMountPointIsNotTaken();
    TestAllowListRowsAreTakenBack();
    TestAllowListRowOfAnotherPassStays();
    TestBlankMeansBothEnds();
    TestBlankLooksOnlyAtWhatWasRead();
    TestConfirmedDiskAndSessionArePinned();
    TestProgressCoversEveryStep();
    TestCopyChunksFollowTheDisk();
    TestDroppedTransferIsRetried();
    TestEveryFailedCopyFailsTheInstall();
    TestTheNoteComesLast();
    TestFailedMountTakesTheRecordsBack();
    TestCutOffKernelCopyFailsTheInstall();
    TestDuetFsInstall();
    TestOneExplicitKernelIsTheActiveSlot();
    TestReadErrorDoesNotDropSlotA();
    TestDiskThatStopsTakingData();
    TestCutOffInTheLastSmallFiles();
    TestDiskGoneBeforeTheMounts();
    TestRetryAfterAFailedInstall();
    TestRetryPassIsForThatDiskOnly();
    TestRetryIsRefusedOnceTheSystemUsesTheDisk();
    TestDiskChangedWhileWaiting();
    TestReplaceThatCannotDetach();
    TestLayoutOnlyIsExplicit();
    TestMountedVolumeRefused();
    TestRunningSystemRefused();
    TestUndecidedSystemRefusesEveryInstall();
    TestEveryBootableDuetOsRefused();
    TestInstallMediaMayReplaceAnInstall();
    TestInstallMediaIsNotATarget();
    TestOversizedDiskIsNotCalledErased();
    TestUnreadableDiskRefused();
    TestNotAWholeDiskRefused();
    TestSectorSizeRefused();
    return ::duetos_host_test::finish_main("installer_target_refused");
}
