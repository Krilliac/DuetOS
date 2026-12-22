// RAM accounting on machines with more RAM than the allocator can hand out
// (MEM-01). Runs the real mm/frame_allocator.cpp against the memory maps QEMU
// q35 reports. The allocator only hands out frames below the 1 GiB direct map,
// so on a 4 GiB machine:
//   - the PCI hole is not RAM and must not be counted, as total or as used;
//   - frames above 1 GiB must not be reported as free: no caller can get one;
//   - a nearly full reachable range must look nearly full.

#include "mm_host_world.h"

using namespace duetos;
using namespace mm_world;

namespace
{
void Boot(u64 mib)
{
    UseQ35Map(mib);
    mm::FrameAllocatorInit(InfoPhys());
}

// Frames in use right after init: the image, the low 1 MiB, the bitmap and
// other small reservations. Nothing else has been allocated yet.
void ExpectOnlyBootReservationsUsed(u64 mib)
{
    Boot(mib);
    const u64 used = mm::TotalFrames() - mm::FreeFramesCount();
    EXPECT_TRUE(used * kPage >= kKernelImageBytes);
    EXPECT_TRUE(used * kPage <= kKernelImageBytes + 2 * kMiB);
}

void TestHoleAndHighRamAreNotUsed()
{
    for (u64 mib : {u64{512}, u64{1024}, u64{4096}, u64{8192}})
    {
        RunIsolated("only boot reservations used", [mib] { ExpectOnlyBootReservationsUsed(mib); });
    }
}

// Every frame reported free can really be allocated, and none is left over.
void TestFreeMeansAllocatable()
{
    Boot(4096);
    const u64 reported = mm::FreeFramesCount();
    EXPECT_TRUE(reported * kPage <= kGiB);
    u64 got = 0;
    while (got <= kGiB / kPage)
    {
        auto r = mm::AllocateFrame();
        if (!r)
        {
            break;
        }
        EXPECT_TRUE(r.value() < kGiB);
        ++got;
    }
    EXPECT_EQ(got, reported);
    EXPECT_EQ(mm::FreeFramesCount(), u64{0});
}

// The memory-pressure rule is free/total < 10% (env/autonomic.cpp).
void TestPressureIsVisibleOnLargeMachines()
{
    Boot(4096);
    const u64 leave = 40 * kMiB / kPage;
    EXPECT_TRUE(mm::FreeFramesCount() > leave);
    while (true)
    {
        // Stop at 40 MiB of frames the allocator can still hand out.
        const u64 reachable = mm::FreeFramesInRange(kGiB);
        if (reachable <= leave)
        {
            break;
        }
        const u64 run = (reachable - leave > 256) ? 256 : reachable - leave;
        if (!mm::AllocateContiguousFrames(run))
        {
            break;
        }
    }
    EXPECT_TRUE((mm::FreeFramesCount() * 100) / mm::TotalFrames() < 10);
}

// What is fitted is still reported, on its own: holes left out, RAM above the
// direct map included. QEMU keeps a few hundred KiB below 1 MiB and at the top.
void ExpectFittedRamReported(u64 mib)
{
    Boot(mib);
    const u64 fitted = mm::InstalledFrames() * kPage;
    EXPECT_TRUE(fitted <= mib * kMiB);
    EXPECT_TRUE(fitted + 2 * kMiB >= mib * kMiB);
    EXPECT_TRUE(mm::TotalFrames() <= mm::InstalledFrames());
    if (mib <= 1024)
    {
        EXPECT_EQ(mm::TotalFrames(), mm::InstalledFrames());
    }
}
} // namespace

int main()
{
    TestHoleAndHighRamAreNotUsed();
    RunIsolated("free means allocatable", TestFreeMeansAllocatable);
    RunIsolated("pressure is visible on large machines", TestPressureIsVisibleOnLargeMachines);
    for (u64 mib : {u64{512}, u64{1024}, u64{4096}, u64{8192}})
    {
        RunIsolated("fitted ram reported", [mib] { ExpectFittedRamReported(mib); });
    }
    return ::duetos_host_test::finish_main("mm_ram_accounting");
}
