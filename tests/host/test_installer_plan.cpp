// b1-install (fr-04): the disk list, the reason a disk is not offered and the
// erase confirmation (kernel/fs/installer_plan.h), on a device table.

#include "host_test_helper.h"

#include "fs/installer.h"
#include "fs/installer_plan.h"

#include <string>
#include <vector>

namespace
{
using namespace duetos;
using namespace duetos::fs::installer;

constexpr u64 kMiB = 1024ull * 1024;
constexpr u64 kGiB = 1024 * kMiB;

TargetDisk Disk(const char* name, u64 bytes)
{
    TargetDisk d{};
    PlanText(d.name, sizeof(d.name)).Add(name);
    d.generation = 1;
    d.alive = true;
    d.writable = true;
    d.sector_size = 512;
    d.sector_count = bytes / 512;
    d.contents = DiskContents::Blank;
    return d;
}

std::string Row(const TargetDisk& d)
{
    char buf[kPlanTextMax];
    TargetRowText(d, kMinInstallSectors, buf, sizeof(buf));
    return buf;
}

std::string Size(u64 bytes)
{
    char buf[32];
    PlanText(buf, sizeof(buf)).AddSize(bytes);
    return buf;
}

bool Has(const std::string& s, const char* part)
{
    const bool ok = s.find(part) != std::string::npos;
    if (!ok)
        std::fprintf(stderr, "'%s' lacks '%s'\n", s.c_str(), part);
    return ok;
}

void TestOnlyTheBlankDiskIsOffered()
{
    TargetDisk mounted = Disk("sata0", 4 * kGiB);
    PlanText(mounted.mounted_at, sizeof(mounted.mounted_at)).Add("/disk/0");
    TargetDisk part = Disk("sata0p1", 512 * kMiB);
    part.is_partition = true;
    const TargetDisk small = Disk("usbmsc0", 16 * kMiB);
    const TargetDisk blank = Disk("sata1", kGiB);

    std::vector<std::string> offered;
    for (const TargetDisk* d : std::vector<const TargetDisk*>{&mounted, &part, &small, &blank})
        if (CheckTarget(*d, kMinInstallSectors) == TargetProblem::None)
            offered.push_back(d->name);
    EXPECT_TRUE(offered == std::vector<std::string>{"sata1"});

    // The list has rows for disks only.
    TargetDisk ram = Disk("ram0", kGiB);
    ram.ram_backed = true;
    EXPECT_TRUE(IsListed(blank) && IsListed(mounted) && IsListed(small));
    EXPECT_FALSE(IsListed(part) || IsListed(ram) || IsListed(TargetDisk{}));

    EXPECT_TRUE(Has(Row(blank), "sata1"));
    EXPECT_TRUE(Has(Row(blank), "1.0 GiB"));
    EXPECT_TRUE(Has(Row(blank), "looks blank"));
    EXPECT_TRUE(Has(Row(mounted), "in use at /disk/0"));
    EXPECT_TRUE(Has(Row(mounted), "install sata0 --replace"));
    EXPECT_TRUE(Has(Row(part), "a partition; choose the whole disk"));
    EXPECT_TRUE(Has(Row(small), "16 MiB"));
    EXPECT_TRUE(Has(Row(small), "too small; 551 MiB needed"));
}

void TestOtherReasons()
{
    TargetDisk d = Disk("nvme0n1", 100 * kGiB);
    d.sector_size = 4096;
    EXPECT_TRUE(Has(Row(d), "4096-byte sectors"));
    d = Disk("nvme0n1", 100 * kGiB);
    d.writable = false;
    EXPECT_TRUE(Has(Row(d), "read-only"));
    d = Disk("ram0", 100 * kGiB);
    d.ram_backed = true;
    EXPECT_TRUE(Has(Row(d), "memory disk"));
    d = Disk("nvme0n1", 100 * kGiB);
    d.runs_system = true;
    // Running from it wins over "mounted": --replace must not be suggested.
    PlanText(d.mounted_at, sizeof(d.mounted_at)).Add("/disk/0");
    EXPECT_TRUE(Has(Row(d), "may be running DuetOS; use install media to replace it"));
    EXPECT_TRUE(CheckTarget(d, kMinInstallSectors, {true, true}) == TargetProblem::RunsSystem);
    d.contents = DiskContents::Unknown;
    EXPECT_TRUE(CheckTarget(d, kMinInstallSectors, {true, true}) == TargetProblem::Unreadable);
    EXPECT_TRUE(Has(Row(d), "could not be read"));
    d.alive = false;
    EXPECT_TRUE(CheckTarget(d, kMinInstallSectors) == TargetProblem::Gone);
}

void TestEachFlagAllowsOneThing()
{
    TargetDisk d = Disk("usbmsc0", 2 * kGiB);
    d.contents = DiskContents::Other;
    d.install_media = true;
    EXPECT_TRUE(Has(Row(d), "DuetOS install media (install usbmsc0 --replace-media)"));
    EXPECT_TRUE(CheckTarget(d, kMinInstallSectors, {true, false}) == TargetProblem::InstallMedia);
    EXPECT_TRUE(CheckTarget(d, kMinInstallSectors, {false, true}) == TargetProblem::None);
    PlanText(d.mounted_at, sizeof(d.mounted_at)).Add("/disk/0");
    EXPECT_TRUE(CheckTarget(d, kMinInstallSectors, {false, true}) == TargetProblem::Mounted);
    EXPECT_TRUE(CheckTarget(d, kMinInstallSectors, {true, true}) == TargetProblem::None);
    // Open but mounted nowhere: the same opt-in, without a made-up path.
    d = Disk("nvme1n1", kGiB);
    d.open_volume = true;
    EXPECT_TRUE(Has(Row(d), "in use (install nvme1n1 --replace)"));
    EXPECT_TRUE(CheckTarget(d, kMinInstallSectors) == TargetProblem::Mounted);
    EXPECT_TRUE(CheckTarget(d, kMinInstallSectors, {true, false}) == TargetProblem::None);
    d = Disk("usbmsc0", 2 * kGiB);
    d.install_media = true;
    // The question before the erase names it too.
    char text[kPlanTextMax];
    ContentsText(d, text, sizeof(text));
    EXPECT_TRUE(Has(text, "DuetOS install media"));
}

void TestSizes()
{
    EXPECT_TRUE(Size(512 * kMiB) == "512 MiB");
    EXPECT_TRUE(Size(kGiB) == "1.0 GiB");
    EXPECT_TRUE(Size(kGiB - 1) == "1023 MiB");
    EXPECT_TRUE(Size(kGiB * 3 / 2) == "1.5 GiB");
    EXPECT_TRUE(Size(2 * kGiB - 1) == "1.9 GiB");
    EXPECT_TRUE(Size(500107862016ull) == "465.7 GiB");
    EXPECT_TRUE(Size(2000398934016ull) == "1.8 TiB");
    EXPECT_TRUE(Size(~0ull) == "16777215.9 TiB");
    EXPECT_TRUE(Size(4096) == "4 KiB");
}

// The largest disk PlanLayout takes (test_installer_target_refused checks that
// it is), one sector more, and sizes whose bytes do not fit 64 bits.
void TestTooLarge()
{
    TargetDisk d = Disk("sata0", kGiB);
    d.sector_count = kMaxInstallSectors;
    EXPECT_TRUE(CheckTarget(d, kMinInstallSectors) == TargetProblem::None);
    for (const u64 sectors : {d.sector_count + 1, 1ull << 55, (1ull << 55) + 2 * kGiB / 512, ~0ull})
    {
        d.sector_count = sectors;
        EXPECT_TRUE(CheckTarget(d, kMinInstallSectors, {true, true}) != TargetProblem::None);
        EXPECT_TRUE(Has(Row(d), "too large; "));
        EXPECT_TRUE(Has(Row(d), " TiB"));
    }
}

void TestContents()
{
    TargetDisk d = Disk("sata0", kGiB);
    d.contents = DiskContents::Gpt;
    d.part_count = 3;
    d.parts[0] = PartKind::EfiSystem;
    d.parts[1] = PartKind::BasicData;
    d.parts[2] = PartKind::WindowsRecovery;
    EXPECT_TRUE(Has(Row(d), "3 partitions: EFI system, Windows/FAT data, Windows recovery"));
    d.part_count = 1;
    EXPECT_TRUE(Has(Row(d), "1 partition: EFI system"));
    d.part_count = 0;
    EXPECT_TRUE(Has(Row(d), "empty partition table"));
    // A full table is cut, never overflowed.
    d.part_count = kPlanMaxParts;
    char small[24];
    std::memset(small, 'x', sizeof(small));
    ContentsText(d, small, 20);
    EXPECT_EQ(std::strlen(small), 19u);
    EXPECT_TRUE(small[20] == 'x');
}

void TestHandlesAreHex()
{
    u32 h = 0;
    EXPECT_TRUE(ParseHandleHex("0010", &h) && h == 16u); // lsblk's spelling of disk 16
    EXPECT_TRUE(ParseHandleHex("0x3", &h) && h == 3u);
    EXPECT_TRUE(ParseHandleHex("000A", &h) && h == 10u);
    for (const char* bad : {"", "0x", "sata0", "00010", "-1", "1 "})
        EXPECT_FALSE(ParseHandleHex(bad, &h));
}

void TestConfirmationNamesTheDisk()
{
    EXPECT_TRUE(IsEraseConfirmation("ERASE sata1", "sata1"));
    EXPECT_TRUE(IsEraseConfirmation("  ERASE  sata1 ", "sata1"));
    for (const char* wrong : {"", "sata1", "ERASE", "ERASE ", "ERASE sata0", "ERASE sata10", "ERASE sata",
                              "erase sata1", "ERASEsata1", "ERASE sata1 sata0", "y", "INSTALL"})
        EXPECT_FALSE(IsEraseConfirmation(wrong, "sata1"));
    EXPECT_FALSE(IsEraseConfirmation("ERASE ", ""));
    EXPECT_FALSE(IsEraseConfirmation(nullptr, "sata1"));
}
} // namespace

int main()
{
    TestOnlyTheBlankDiskIsOffered();
    TestOtherReasons();
    TestEachFlagAllowsOneThing();
    TestSizes();
    TestTooLarge();
    TestContents();
    TestHandlesAreHex();
    TestConfirmationNamesTheDisk();
    return ::duetos_host_test::finish_main("installer_plan");
}
