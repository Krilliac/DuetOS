// The decisions behind duetos-vmm's software breakpoints
// (tools/vmm/src/debug/breakpoints.h). The tool itself builds only with
// MSVC on Windows; what it decides is proved here on every build machine.
#include "host_test_helper.h"

#include <cstdint>
#include <cstring>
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

// Everything that is neither our 0xCC nor our step is the guest's.
void TrapsAreToldApart()
{
    EXPECT_TRUE(ClassifyDebugTrap(3, /*ownBreakpoint=*/true, /*stepArmed=*/false) == DebugTrap::OwnBreakpoint);
    EXPECT_TRUE(ClassifyDebugTrap(3, false, false) == DebugTrap::GuestInt3);
    EXPECT_TRUE(ClassifyDebugTrap(3, false, true) == DebugTrap::GuestInt3);
    EXPECT_TRUE(ClassifyDebugTrap(1, false, true) == DebugTrap::OwnStep);
    EXPECT_TRUE(ClassifyDebugTrap(1, false, false) == DebugTrap::GuestDebug);
}

const std::vector<ImageSegment> kImage = {
    {0x100000, 0x100000, 0x1000},              // .text.boot, linked where it is loaded
    {0xffffffff80207000ull, 0x207000, 0x1000}, // .text
};

// The kernel's own code is found from the first stop on: boot.S is still in
// 32-bit mode then, and the first guest exit comes after paging is on, which
// is too late for whatever ran in between.
void ImageCodeIsFoundBeforePaging()
{
    auto noWalk = [](uint64_t, uint64_t&) { return false; };
    uint64_t gpa = 0;
    EXPECT_TRUE(ResolveGva(/*pagingOn=*/false, kImage, 0xffffffff80207120ull, gpa, noWalk));
    EXPECT_EQ(gpa, uint64_t(0x207120));
    EXPECT_TRUE(ResolveGva(false, kImage, 0x100010, gpa, noWalk));
    EXPECT_EQ(gpa, uint64_t(0x100010));
    // Behind the segment, and nowhere near one.
    EXPECT_FALSE(ResolveGva(false, kImage, 0xffffffff80208000ull, gpa, noWalk));
    EXPECT_FALSE(ResolveGva(false, kImage, 0xffffffffc0000000ull, gpa, noWalk));

    // A user page table that does not map the kernel must not hide it.
    EXPECT_TRUE(ResolveGva(true, kImage, 0xffffffff80207120ull, gpa, noWalk));
    EXPECT_EQ(gpa, uint64_t(0x207120));
    EXPECT_FALSE(ResolveGva(true, kImage, 0x7ff000001000ull, gpa, noWalk));
    // What the page tables say goes first.
    EXPECT_TRUE(ResolveGva(true, kImage, 0xffffffff80207120ull, gpa,
                           [](uint64_t, uint64_t& pa)
                           {
                               pa = 0x5120;
                               return true;
                           }));
    EXPECT_EQ(gpa, uint64_t(0x5120));
}

// gdb drops a breakpoint that is answered with an error and tells the user;
// OK for one that can never be set would hide it.
void AnswersToZ0()
{
    FakeGuest g;
    BreakpointSet bps(g);
    g.pages[kKernelPage] = 0x7000;
    g.pages[0xffffffff90000000ull] = 0xfee00000; // mapped, but no RAM there

    EXPECT_TRUE(std::strcmp(InsertReply(bps.Insert(kKernelMain)), "OK") == 0);
    EXPECT_TRUE(std::strcmp(InsertReply(bps.Insert(0x400000)), "OK") == 0); // pending
    EXPECT_TRUE(std::strcmp(InsertReply(bps.Insert(0xffffffff90000000ull)), "E14") == 0);
    EXPECT_TRUE(std::strcmp(InsertReply(bps.Insert(0x0123456789abcdefull)), "E14") == 0); // not canonical
}

// A pending one that turns out to have no RAM behind it is reported once and
// not kept.
void PendingOneThatCannotBeSetIsReported()
{
    FakeGuest g;
    BreakpointSet bps(g);
    EXPECT_TRUE(bps.Insert(0x400000) == BpState::Pending);
    EXPECT_TRUE(bps.Insert(0x500000) == BpState::Pending);
    g.pages[0x400000] = 0xfee00000;
    g.pages[0x500000] = 0x5000;
    std::map<uint64_t, BpState> seen;
    int calls = 0;
    const auto note = [&](uint64_t gva, BpState state)
    {
        seen[gva] = state;
        ++calls;
    };
    bps.Replant(note);
    bps.Replant(note);
    EXPECT_EQ(calls, 2);
    EXPECT_TRUE(seen[0x400000] == BpState::Refused);
    EXPECT_TRUE(seen[0x500000] == BpState::Planted);
    EXPECT_FALSE(bps.Remove(0x400000));
}

// The guest switched to another process: the byte goes back where it was
// taken from, not to wherever the address points now.
void RemovedFromThePageItWasPlantedIn()
{
    FakeGuest g;
    g.ram[0x1000] = 0x11;
    g.ram[0x2000] = 0x22;
    g.pages[0x400000] = 0x1000;
    BreakpointSet bps(g);
    EXPECT_TRUE(bps.Insert(0x400000) == BpState::Planted);
    g.pages[0x400000] = 0x2000;
    bps.Replant();
    EXPECT_EQ(int(g.ram[0x2000]), 0x22);
    g.pages.erase(0x400000);
    EXPECT_TRUE(bps.Remove(0x400000));
    EXPECT_EQ(int(g.ram[0x1000]), 0x11);
    EXPECT_EQ(int(g.ram[0x2000]), 0x22);
}

// Two addresses of one byte: neither saves the other's 0xCC as the original.
void TwoAddressesOfOneByte()
{
    FakeGuest g;
    g.ram[0x7120] = kPushRbp;
    g.pages[kKernelPage] = 0x7000;
    g.pages[0x7000] = 0x7000;
    BreakpointSet bps(g);
    EXPECT_TRUE(bps.Insert(kKernelMain) == BpState::Planted);
    EXPECT_TRUE(bps.Insert(0x7120) == BpState::Planted);
    EXPECT_TRUE(bps.Lift(0x7120));
    EXPECT_EQ(int(g.ram[0x7120]), int(kPushRbp)); // must run once
    bps.Replant();
    EXPECT_EQ(int(g.ram[0x7120]), 0xCC);
    EXPECT_TRUE(bps.Remove(kKernelMain));
    EXPECT_EQ(int(g.ram[0x7120]), 0xCC); // the other one is still set
    EXPECT_TRUE(bps.Remove(0x7120));
    EXPECT_EQ(int(g.ram[0x7120]), int(kPushRbp));
}

// The side that does not get the traps has nothing in guest memory.
void OnlyTheOwnerIsPlanted()
{
    FakeGuest g;
    g.ram[0x7120] = kPushRbp;
    g.pages[kKernelPage] = 0x7000;
    BreakpointSet bps(g, /*armed=*/false);
    EXPECT_TRUE(bps.Insert(kKernelMain) == BpState::Pending);
    bps.Replant();
    EXPECT_EQ(int(g.ram[0x7120]), int(kPushRbp));
    bps.SetArmed(true); // Claim()
    EXPECT_EQ(int(g.ram[0x7120]), 0xCC);
    bps.SetArmed(false); // Release()
    EXPECT_EQ(int(g.ram[0x7120]), int(kPushRbp));
    EXPECT_FALSE(bps.Owns(kKernelMain));
    bps.SetArmed(true);
    EXPECT_EQ(int(g.ram[0x7120]), 0xCC);
}

// While it is lifted, a trap there is an int3 of the guest.
void LiftedOneOwnsNoTrap()
{
    FakeGuest g;
    g.ram[0x7120] = 0xCC; // the guest's own int3
    g.pages[kKernelPage] = 0x7000;
    BreakpointSet bps(g);
    EXPECT_TRUE(bps.Insert(kKernelMain) == BpState::Planted);
    EXPECT_TRUE(bps.Owns(kKernelMain));
    EXPECT_TRUE(bps.Lift(kKernelMain));
    EXPECT_FALSE(bps.Owns(kKernelMain));
    bps.Replant();
    EXPECT_TRUE(bps.Owns(kKernelMain));
}

} // namespace

int main()
{
    ExitChoice();
    HoldForClient();
    BreakpointBeforePagingIsKept();
    TrapsAreToldApart();
    ImageCodeIsFoundBeforePaging();
    AnswersToZ0();
    PendingOneThatCannotBeSetIsReported();
    RemovedFromThePageItWasPlantedIn();
    TwoAddressesOfOneByte();
    OnlyTheOwnerIsPlanted();
    LiftedOneOwnsNoTrap();
    return ::duetos_host_test::finish_main("vmm_breakpoints");
}
