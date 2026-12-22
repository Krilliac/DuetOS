// The decisions behind duetos-vmm's software breakpoints
// (tools/vmm/src/debug/breakpoints.h). The tool itself builds only with
// MSVC on Windows; what it decides is proved here on every build machine.
#include "host_test_helper.h"

#include <cstdint>
#include <map>
#include <vector>

#include "../../tools/vmm/src/debug/breakpoints.h"

using namespace duetos::vmm::debug;

namespace
{

constexpr uint64_t kKernelMain = 0xffffffff80207120ull; // higher half
constexpr uint64_t kKernelPage = kKernelMain & ~0xfffull;
constexpr uint8_t kPushRbp = 0x55;

// 64 KiB of guest RAM behind a page table that a test fills in.
struct FakeGuest final : GuestCode
{
    std::vector<uint8_t> ram = std::vector<uint8_t>(0x10000, 0x90);
    std::map<uint64_t, uint64_t> pages; // gva page -> gpa page

    bool Translate(uint64_t gva, uint64_t& gpa) const override
    {
        auto it = pages.find(gva & ~0xfffull);
        if (it == pages.end())
        {
            return false;
        }
        gpa = it->second | (gva & 0xfff);
        return true;
    }
    uint8_t* Byte(uint64_t gpa) const override
    {
        return gpa < ram.size() ? const_cast<uint8_t*>(ram.data()) + gpa : nullptr;
    }
};

// Path B: with nobody on the gdb port, a claimed host bridge is enough to
// make #DB/#BP leave the guest.
void ExitChoice()
{
    EXPECT_TRUE(WantDebugExits(/*gdbStub=*/true, /*hostClaimed=*/false));
    EXPECT_TRUE(WantDebugExits(false, true));
    EXPECT_TRUE(WantDebugExits(true, true));
    // Nobody would answer: the guest keeps its own #DB/#BP.
    EXPECT_FALSE(WantDebugExits(false, false));
}

// A claimed bridge starts the guest without a gdb client.
void HoldForClient()
{
    EXPECT_TRUE(HoldForGdbClient(/*gdbStub=*/true, /*clientAttached=*/false, /*hostClaimed=*/false));
    EXPECT_FALSE(HoldForGdbClient(true, false, true));
    EXPECT_FALSE(HoldForGdbClient(true, true, false)); // already served
    EXPECT_FALSE(HoldForGdbClient(false, false, false));
}

// Bp("kernel_main") before the guest has paging on.
void BreakpointBeforePagingIsKept()
{
    FakeGuest g;
    g.ram[0x7120] = kPushRbp;
    BreakpointSet bps(g);

    EXPECT_TRUE(bps.Insert(kKernelMain) == BpState::Pending);
    EXPECT_EQ(int(g.ram[0x7120]), int(kPushRbp));
    EXPECT_FALSE(bps.Owns(kKernelMain)); // nothing planted, so no trap is ours

    g.pages[kKernelPage] = 0x7000; // boot.S turned paging on
    bps.Replant();
    EXPECT_EQ(int(g.ram[0x7120]), 0xCC);
    EXPECT_TRUE(bps.Owns(kKernelMain));
    EXPECT_EQ(int(bps.Original(kKernelMain, 0xCC)), int(kPushRbp));

    EXPECT_TRUE(bps.Remove(kKernelMain));
    EXPECT_EQ(int(g.ram[0x7120]), int(kPushRbp));
}

// Only our own 0xCC may move RIP back; everything else is the guest's.
void TrapsAreToldApart()
{
    EXPECT_TRUE(ClassifyDebugTrap(3, /*ownBreakpointBehindRip=*/true, /*stepArmed=*/false) == DebugTrap::OwnBreakpoint);
    EXPECT_TRUE(ClassifyDebugTrap(3, false, false) == DebugTrap::GuestInt3);
    EXPECT_TRUE(ClassifyDebugTrap(3, false, true) == DebugTrap::GuestInt3);
    EXPECT_TRUE(ClassifyDebugTrap(1, false, true) == DebugTrap::OwnStep);
    EXPECT_TRUE(ClassifyDebugTrap(1, false, false) == DebugTrap::GuestDebug);
}

} // namespace

int main()
{
    ExitChoice();
    HoldForClient();
    BreakpointBeforePagingIsKept();
    TrapsAreToldApart();
    return ::duetos_host_test::finish_main("vmm_breakpoints");
}
