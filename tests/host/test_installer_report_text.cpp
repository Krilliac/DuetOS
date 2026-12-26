// b1-install (fr-07): the progress and result text of `install`
// (kernel/fs/installer_report_text.h): one honest sentence, sizes and names
// instead of hex handles and LBAs, and a pace that keeps the watchdogs quiet.

#include "host_test_helper.h"

#include "fs/installer_report_text.h"

#include <string>

namespace
{
using namespace duetos;
using namespace duetos::fs::installer;

Report GoodReport()
{
    Report r{};
    r.disk_handle = 0x3;
    r.esp_first_lba = 34;
    r.esp_last_lba = 34 + kEspSectors - 1;
    r.system_first_lba = r.esp_last_lba + 1;
    r.crashdump_last_lba = 2097152 - 34;
    r.crashdump_first_lba = r.crashdump_last_lba - kCrashDumpSectors + 1;
    r.system_last_lba = r.crashdump_first_lba - 1;
    r.efi_staged = true;
    r.staged_slot = 2;
    return r;
}

std::string Whole(const Report& r, bool duetfs)
{
    std::string s = ReportHeadline(r);
    for (u32 i = 0; i < kReportDetailLines; ++i)
    {
        char line[kPlanTextMax];
        ReportDetail(r, duetfs, "sata1", i, line, sizeof(line));
        s += "\n";
        s += line;
    }
    return s;
}

bool Has(const std::string& s, const char* part)
{
    return s.find(part) != std::string::npos;
}

void TestInstalled()
{
    const std::string s = Whole(GoodReport(), false);
    std::printf("%s\n", s.c_str());
    EXPECT_TRUE(s.rfind("Installed. Remove the install media and restart.", 0) == 0);
    EXPECT_FALSE(Has(s, "NOT BOOTABLE"));
    EXPECT_FALSE(Has(s, "0000"));
    EXPECT_FALSE(Has(s, "0x"));
    EXPECT_FALSE(Has(s, "handle"));
    EXPECT_TRUE(Has(s, "sata1"));
    EXPECT_TRUE(Has(s, "512 MiB, now at /esp"));
    EXPECT_TRUE(Has(s, "507 MiB (FAT32), now at /system"));
    EXPECT_TRUE(Has(s, "4 MiB"));
    EXPECT_TRUE(Has(Whole(GoodReport(), true), "(DuetFS)"));
}

// FAT32 counts sectors in 32 bits, so past 2 TiB the volume is smaller than its
// partition; DuetFS is not cut.
void TestLargeFat32VolumeIsNotOverstated()
{
    Report r = GoodReport();
    r.system_last_lba = r.system_first_lba + 0xFFFFFFFFull - 1; // the most FAT32 holds
    EXPECT_TRUE(Has(Whole(r, false), "1.9 TiB (FAT32), now at /system"));
    r.system_last_lba = r.system_first_lba + 4 * 0x80000000ull - 1; // a 4 TiB partition
    EXPECT_TRUE(Has(Whole(r, false), "1.9 TiB (FAT32) of 4.0 TiB, now at /system"));
    EXPECT_TRUE(Has(Whole(r, true), "4.0 TiB (DuetFS), now at /system"));
}

void TestMissingPiecesAreNamed()
{
    Report r = GoodReport();
    r.staged_slot = 0;
    EXPECT_TRUE(Has(ReportHeadline(r), "will not start: it has no kernel."));
    r.efi_staged = false;
    EXPECT_TRUE(Has(ReportHeadline(r), "no boot loader and no kernel"));
    r.staged_slot = 1;
    EXPECT_TRUE(Has(ReportHeadline(r), "it has no boot loader."));
    EXPECT_FALSE(Has(Whole(r, false), "starts in UEFI mode"));
}

void TestEveryFailureHasASentence()
{
    for (u32 i = 1; i <= static_cast<u32>(Status::DetachFailed); ++i)
    {
        const char* t = FailureText(static_cast<Status>(i));
        EXPECT_TRUE(std::strcmp(t, "unknown error.") != 0);
        EXPECT_TRUE(t[std::strlen(t) - 1] == '.');
    }
    EXPECT_TRUE(StatusLeavesDiskErased(Status::EspFormatFailed));
    EXPECT_TRUE(StatusLeavesDiskErased(Status::SystemFilesFailed));
    EXPECT_FALSE(StatusLeavesDiskErased(Status::DetachFailed));
    EXPECT_FALSE(StatusLeavesDiskErased(Status::NoKernelImage));
    EXPECT_FALSE(StatusLeavesDiskErased(Status::DiskInUse));
    EXPECT_FALSE(StatusLeavesDiskErased(Status::NotAuthorized));
    EXPECT_FALSE(StatusLeavesDiskErased(Status::DiskTooLarge));
    EXPECT_FALSE(StatusLeavesDiskErased(Status::InstallMedia));
}

void TestProgressText()
{
    char line[kPlanTextMax];
    ProgressText(InstallStep::KernelA, 45, 100, line, sizeof(line));
    EXPECT_TRUE(std::strcmp(line, "[6/8] Copying the kernel (slot A), 45%") == 0);
    ProgressText(InstallStep::PartitionTable, 0, 0, line, sizeof(line));
    EXPECT_TRUE(std::strcmp(line, "[1/8] Erasing the disk and writing its partition table") == 0);
    for (u32 i = 1; i <= kInstallStepCount; ++i)
        EXPECT_TRUE(std::strcmp(StepText(static_cast<InstallStep>(i)), "Working") != 0);
    // A DuetFS system partition gets no kernel, only the install note.
    EXPECT_FALSE(Has(StepText(InstallStep::SystemFiles), "kernel"));
}

void TestPace()
{
    // 20 ms chunks for a minute: a line at least every 3 s, at most every 2 s,
    // never a second of work without a rest, and under 90% of the time worked.
    ProgressPacer p;
    u64 now = 1000;
    p.Rested(now);
    u64 worked = 0;
    u64 slept = 0;
    u64 run = 0;
    u32 lines = 0;
    while (now < 7000)
    {
        now += 2;
        worked += 2;
        run += 2;
        if (p.LineDue(InstallStep::KernelA, now))
            ++lines;
        const u64 rest = p.RestDue(now);
        if (rest != 0)
        {
            EXPECT_TRUE(run < 100);
            run = 0;
            now += rest;
            slept += rest;
            p.Rested(now);
        }
    }
    EXPECT_TRUE(lines >= 20 && lines <= 31);
    EXPECT_TRUE(worked * 100 / (worked + slept) < 90);
    // One slow chunk earns a longer rest.
    p.Rested(0);
    EXPECT_TRUE(p.RestDue(90) >= 18);
    // A new step is always announced.
    EXPECT_TRUE(p.LineDue(InstallStep::KernelB, now));
    EXPECT_FALSE(p.LineDue(InstallStep::KernelB, now + 1));
}
} // namespace

int main()
{
    TestInstalled();
    TestLargeFat32VolumeIsNotOverstated();
    TestMissingPiecesAreNamed();
    TestEveryFailureHasASentence();
    TestProgressText();
    TestPace();
    return ::duetos_host_test::finish_main("installer_report_text");
}
