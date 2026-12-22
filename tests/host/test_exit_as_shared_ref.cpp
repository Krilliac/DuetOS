// SPDX-License-Identifier: MIT
//
// Process exit while somebody else holds a short reference on the address
// space. A shrinking truncate retains every address space that maps the file
// (mm/page_cache.cpp), so the exiting process can meet a second reference that
// is about to go away. The address-space step of
// TeardownProcessRuntimeResources runs here with the production
// mm/address_space.cpp.

#include "mm_as_host_world.h"

#include "proc/process.h"
#include "subsystems/win32/section.h"

using namespace duetos;
using namespace mm_world;
using namespace as_world;

namespace
{
u64 g_destroyed_at_boot = 0;
u32 g_section_releases = 0;
u32 g_memfd_drops = 0;
u32 g_early_releases = 0; // borrowed frames given up under a live page table

void NoteBorrowedRelease()
{
    if (mm::AddressSpaceStatsRead().destroyed == g_destroyed_at_boot)
    {
        ++g_early_releases;
    }
}
} // namespace

namespace duetos::subsystems::win32::section
{
void SectionRelease(SectionKey)
{
    ++g_section_releases;
    NoteBorrowedRelease();
}
} // namespace duetos::subsystems::win32::section

namespace duetos::subsystems::linux::internal
{
void MemfdDropProcessClaimsAfterAsDestroy(core::Process*)
{
    ++g_memfd_drops;
    NoteBorrowedRelease();
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::core
{
namespace
{
struct ExitingProcess
{
    mm::AddressSpace* as;
};

#undef DUETOS_HOST_TEST // the kernel's own branches, memfd claims included
void AddressSpaceStep(ExitingProcess* exiting)
{
    alignas(Process) static unsigned char process_bytes[sizeof(Process)];
    auto* p = reinterpret_cast<Process*>(process_bytes);
    p->as = exiting->as;
    const bool observable_exit = true;
    const bool memfd_torn_down = false;
    constexpr u32 deferred_view_release_count = 1;
    subsystems::win32::section::SectionKey deferred_view_releases[1]{};
#include "eas_teardown_as_step.inc"
    exiting->as = p->as;
}
} // namespace
} // namespace duetos::core

namespace
{
core::ExitingProcess Exiting()
{
    core::ExitingProcess p{BootAddressSpace()};
    g_destroyed_at_boot = mm::AddressSpaceStatsRead().destroyed;
    auto frame = mm::AllocateFrame();
    EXPECT_TRUE(mm::AddressSpaceMapUserPage(p.as, 0x50000000ULL, frame.value(), kUserRw));
    return p;
}

void ExpectGone(const core::ExitingProcess& p)
{
    EXPECT_TRUE(p.as == nullptr);
    EXPECT_EQ(mm::AddressSpaceStatsRead().destroyed, g_destroyed_at_boot + 1);
    EXPECT_EQ(g_section_releases, 1u);
    EXPECT_EQ(g_memfd_drops, 1u);
    EXPECT_EQ(g_early_releases, 0u);
}

void TestSoleOwner()
{
    core::ExitingProcess p = Exiting();
    core::AddressSpaceStep(&p); // waiting would panic: nobody else runs
    ExpectGone(p);
}

void TestExitMeetsATruncate()
{
    core::ExitingProcess p = Exiting();
    mm::AddressSpace* as = p.as;
    EXPECT_TRUE(mm::AddressSpaceTryRetain(as));
    int turns = 0;
    OnTaskWaits() = [&]
    {
        // The next truncate gets no new reference: the exit cannot be held up
        // by a program that keeps truncating.
        EXPECT_FALSE(mm::AddressSpaceTryRetain(as));
        if (++turns == 3)
        {
            mm::AddressSpaceRelease(as);
        }
    };
    core::AddressSpaceStep(&p);
    EXPECT_EQ(turns, 3);
    ExpectGone(p);
}
} // namespace

int main()
{
    RunIsolated("exit as the sole owner", TestSoleOwner);
    RunIsolated("exit while a truncate holds a reference", TestExitMeetsATruncate);
    return duetos_host_test::finish_main("test_exit_as_shared_ref");
}
