// The decisions behind duetos-vmm's software breakpoints
// (tools/vmm/src/debug/breakpoints.h). The tool itself builds only with
// MSVC on Windows; what it decides is proved here on every build machine.
#include "host_test_helper.h"

#include <cstdint>
#include <cstring>
#include <map>
#include <vector>

#include "../../tools/vmm/src/debug/breakpoints.h"
#include "../../tools/vmm/src/debug/gdb_watch.h"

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
    EXPECT_TRUE(WantDebugExits(/*gdbStub=*/true, /*hostClaimed=*/false, /*lateStep=*/false));
    EXPECT_TRUE(WantDebugExits(false, true, false));
    EXPECT_TRUE(WantDebugExits(true, true, false));
    // Nobody would answer: the guest keeps its own #DB/#BP.
    EXPECT_FALSE(WantDebugExits(false, false, false));
    // A debugger that has gone left a TF in the guest.
    EXPECT_TRUE(WantDebugExits(false, false, true));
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
    constexpr uint64_t kStep = 0xffff4ff0; // DR6.BS
    EXPECT_TRUE(ClassifyDebugTrap(3, 0, /*ownBreakpoint=*/true, /*stepArmed=*/false, /*lateStep=*/false) ==
                DebugTrap::OwnBreakpoint);
    EXPECT_TRUE(ClassifyDebugTrap(3, 0, false, false, false) == DebugTrap::GuestInt3);
    EXPECT_TRUE(ClassifyDebugTrap(3, 0, false, true, true) == DebugTrap::GuestInt3);
    EXPECT_TRUE(ClassifyDebugTrap(1, kStep, false, true, false) == DebugTrap::OwnStep);
    EXPECT_TRUE(ClassifyDebugTrap(1, kStep, false, true, true) == DebugTrap::OwnStep);
    EXPECT_TRUE(ClassifyDebugTrap(1, kStep, false, false, true) == DebugTrap::LateStep);
    EXPECT_TRUE(ClassifyDebugTrap(1, kStep, false, false, false) == DebugTrap::GuestDebug);
    // No cause in DR6: a step that was asked for must still end.
    EXPECT_TRUE(ClassifyDebugTrap(1, 0, false, true, false) == DebugTrap::OwnStep);
    // The guest's DR0, whatever the debugger is doing.
    EXPECT_TRUE(ClassifyDebugTrap(1, 0xffff0ff1, false, true, true) == DebugTrap::GuestDebug);
}

// A watchpoint of the guest on the very instruction that is stepped.
void GuestHitInTheSteppedInstruction()
{
    EXPECT_TRUE(GuestHitToo(/*dr6=*/0xffff4ff1, /*dr7=*/0x401)); // DR0, L0
    EXPECT_TRUE(GuestHitToo(0xffff4ff8, 0x480));                 // DR3, G3
    EXPECT_FALSE(GuestHitToo(0xffff4ff1, 0x404));                // DR0 is off
    EXPECT_FALSE(GuestHitToo(0xffff4ff0, 0x4ff));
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

// DR6 as the CPU leaves it.
constexpr uint64_t kDr6Step = 0xffff4ff0; // BS
constexpr uint64_t kDr6Hit0 = 0xffff0ff1; // B0

constexpr uint64_t kTask = 0xffffffff818b3151ull;
constexpr uint64_t kTaskSp = 0xffffffff802025a0ull;
constexpr uint64_t kHandler = 0xffffffff80527420ull;
constexpr uint64_t kHandlerSp = kTaskSp - 0x188;

constexpr DebugExit StepTrap(uint64_t rip, uint64_t rsp)
{
    return {.vector = 1, .dr6 = kDr6Step, .rip = rip, .rsp = rsp, .trapFlag = true};
}

// A step begins at `rip`; the CPU takes an interrupt first and saves TF with
// the flags, and a breakpoint in the handler is hit.
void InterruptStep(SingleStep& step, uint64_t rip, uint64_t rsp)
{
    step.Begin(rip, rsp);
    const DebugExit hit{.vector = 3, .rip = kHandler, .rsp = kHandlerSp};
    EXPECT_TRUE(step.Classify(hit, /*ownBreakpoint=*/true) == DebugTrap::OwnBreakpoint);
    step.End(hit);
}

// The debugger's TF comes back when the handler returns. A kernel that is
// handed that #DB waits in its own debugger for good.
void LateStepIsNotGivenToTheGuest()
{
    FakeGuest g;
    SingleStep step(g);
    InterruptStep(step, kTask, kTaskSp);
    // Run() gets past the breakpoint in the handler with a step of its own.
    step.Begin(kHandler, kHandlerSp);
    EXPECT_TRUE(step.Classify(StepTrap(kHandler + 1, kHandlerSp - 8), false) == DebugTrap::OwnStep);
    EXPECT_TRUE(step.End(StepTrap(kHandler + 1, kHandlerSp - 8)));

    const DebugExit late = StepTrap(kTask + 3, kTaskSp);
    EXPECT_FALSE(step.Classify(late, false) == DebugTrap::GuestDebug);
    EXPECT_TRUE(step.End(late)); // the caller clears TF
    // Once: the guest may step the same code itself.
    EXPECT_TRUE(step.Classify(late, false) == DebugTrap::GuestDebug);
}

// The interrupted instruction may be a call or a return.
void LateStepLandsElsewhere()
{
    FakeGuest g;
    SingleStep step(g);
    InterruptStep(step, kTask, kTaskSp);
    EXPECT_FALSE(step.Classify(StepTrap(0xffffffff80300000ull, kTaskSp - 8), false) == DebugTrap::GuestDebug);
    EXPECT_FALSE(step.Classify(StepTrap(0xffffffff80300000ull, kTaskSp + 8), false) == DebugTrap::GuestDebug);
}

// The kernel steps too, to put its own breakpoints back.
void GuestsOwnStepStaysItsOwn()
{
    FakeGuest g;
    SingleStep step(g);
    InterruptStep(step, kTask, kTaskSp);
    EXPECT_TRUE(step.Classify(StepTrap(0xffffffff806fd6b1ull, 0xffffffffe001f648ull), false) == DebugTrap::GuestDebug);
    EXPECT_FALSE(step.Classify(StepTrap(kTask + 3, kTaskSp), false) == DebugTrap::GuestDebug);
}

// A debug register of the guest fires in the handler that interrupted a step.
void GuestsDebugRegisterDuringAStep()
{
    FakeGuest g;
    SingleStep step(g);
    step.Begin(kTask, kTaskSp);
    EXPECT_TRUE(step.Classify({.vector = 1, .dr6 = kDr6Hit0, .rip = kHandler, .rsp = kHandlerSp}, false) ==
                DebugTrap::GuestDebug);
    EXPECT_TRUE(step.Classify(StepTrap(kTask + 3, kTaskSp), false) == DebugTrap::OwnStep);
}

// Two interrupted steps: TF of the first one ends the second one, whose own
// TF still comes back.
void SecondStepInterruptedToo()
{
    FakeGuest g;
    SingleStep step(g);
    InterruptStep(step, kTask, kTaskSp);
    constexpr uint64_t kOther = 0xffffffff81000000ull;
    constexpr uint64_t kOtherSp = 0xffffffffe0020000ull;
    step.Begin(kOther, kOtherSp);
    EXPECT_TRUE(step.End(StepTrap(kTask + 3, kTaskSp)));
    EXPECT_FALSE(step.Classify(StepTrap(kOther + 2, kOtherSp), false) == DebugTrap::GuestDebug);
}

// Stepping the handler's iretq puts the vCPU, with the first step's TF, on the
// instruction that was interrupted, or behind it: both steps are over.
void SteppedIretBringsTheTrapFlagBack()
{
    constexpr uint64_t kOwnStackOfTheHandler = 0xffffffffe0030fd8ull;
    for (const uint64_t frame : {kTaskSp - 40, kOwnStackOfTheHandler})
    {
        FakeGuest g;
        SingleStep step(g);
        InterruptStep(step, kTask, kTaskSp);
        step.Begin(kHandler + 0x80, frame);
        EXPECT_TRUE(step.Classify(StepTrap(kTask, kTaskSp), false) == DebugTrap::OwnStep);
        EXPECT_TRUE(step.End(StepTrap(kTask, kTaskSp)));
        EXPECT_FALSE(step.LateExpected());
    }
    FakeGuest g;
    SingleStep step(g);
    InterruptStep(step, kTask, kTaskSp);
    step.Begin(kHandler + 0x80, kTaskSp - 40);
    EXPECT_TRUE(step.End(StepTrap(kTask + 3, kTaskSp)));
    EXPECT_FALSE(step.LateExpected());
}

// The handler calls the function it interrupted. Stepping there does not touch
// the TF that is still saved.
void HandlerRunsTheInterruptedCode()
{
    FakeGuest g;
    SingleStep step(g);
    InterruptStep(step, kTask, kTaskSp);
    step.Begin(kTask, kHandlerSp - 0x40);
    EXPECT_TRUE(step.End(StepTrap(kTask + 3, kHandlerSp - 0x40)));
    EXPECT_TRUE(step.LateExpected());
}

// Claim() or Release() while the interrupt handler runs.
void OwnerChangesDuringAStep()
{
    FakeGuest g;
    SingleStep step(g);
    step.Begin(kTask, kTaskSp);
    step.End({.rip = kHandler + 9, .rsp = kHandlerSp});
    EXPECT_TRUE(step.LateExpected());
    EXPECT_FALSE(step.Classify(StepTrap(kTask + 3, kTaskSp), false) == DebugTrap::GuestDebug);
}

// TF is still in RFLAGS at the stop: it was not saved anywhere, and the caller
// clears it there.
void StopBeforeTheStepRan()
{
    FakeGuest g;
    SingleStep step(g);
    step.Begin(kTask, kTaskSp);
    EXPECT_TRUE(step.End({.vector = 3, .rip = kTask, .rsp = kTaskSp, .trapFlag = true}));
    EXPECT_TRUE(step.Classify(StepTrap(kTask + 3, kTaskSp), false) == DebugTrap::GuestDebug);
}

// Stepping over pushfq (each lock that disables interrupts runs one) must not
// leave TF in the pushed flags, where a popfq would find it.
void SteppedPushfSavesNoTrapFlag()
{
    FakeGuest g;
    g.pages[kKernelPage] = 0x7000;
    g.pages[0xffffffff80202000ull] = 0x2000;
    g.ram[0x7120] = 0x9C;
    SingleStep step(g);
    step.Begin(kKernelMain, kTaskSp);
    g.ram[0x2598] = 0x97; // RFLAGS 0x397: IF, TF
    g.ram[0x2599] = 0x03;
    EXPECT_TRUE(step.End(StepTrap(kKernelMain + 1, kTaskSp - 8)));
    EXPECT_EQ(int(g.ram[0x2598]), 0x97);
    EXPECT_EQ(int(g.ram[0x2599]), 0x02);
}

// The stub reports a stop under the mutex that also guards the look for ^C.
// Held during the wait and taken again right after, it kept the reporting
// thread out for minutes: std::mutex is not fair.
void LookingForCtrlCDoesNotHoldTheSocket()
{
    struct Mutex
    {
        bool held = false;
        bool try_lock() { return held ? false : (held = true); }
        void lock() { held = true; }
        void unlock() { held = false; }
    } socket;
    int looks = 0;
    const auto look = [&]
    {
        EXPECT_TRUE(socket.held);
        ++looks;
    };
    const auto wait = [&](bool readable)
    {
        return [&socket, readable]
        {
            EXPECT_FALSE(socket.held);
            return readable;
        };
    };
    EXPECT_FALSE(WatchOnce(socket, wait(false), look));
    EXPECT_EQ(looks, 0);
    EXPECT_TRUE(WatchOnce(socket, wait(true), look));
    EXPECT_EQ(looks, 1);
    EXPECT_FALSE(socket.held);
    // The other thread is at the socket: something is there, but not for us.
    socket.held = true;
    EXPECT_TRUE(WatchOnce(socket, [] { return true; }, look));
    EXPECT_EQ(looks, 1);
}

} // namespace

int main()
{
    ExitChoice();
    HoldForClient();
    BreakpointBeforePagingIsKept();
    TrapsAreToldApart();
    GuestHitInTheSteppedInstruction();
    ImageCodeIsFoundBeforePaging();
    AnswersToZ0();
    PendingOneThatCannotBeSetIsReported();
    RemovedFromThePageItWasPlantedIn();
    TwoAddressesOfOneByte();
    OnlyTheOwnerIsPlanted();
    LiftedOneOwnsNoTrap();
    LateStepIsNotGivenToTheGuest();
    LateStepLandsElsewhere();
    GuestsOwnStepStaysItsOwn();
    GuestsDebugRegisterDuringAStep();
    SecondStepInterruptedToo();
    SteppedIretBringsTheTrapFlagBack();
    HandlerRunsTheInterruptedCode();
    OwnerChangesDuringAStep();
    StopBeforeTheStepRan();
    SteppedPushfSavesNoTrapFlag();
    LookingForCtrlCDoesNotHoldTheSocket();
    return ::duetos_host_test::finish_main("vmm_breakpoints");
}
