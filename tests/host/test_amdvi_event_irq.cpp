// Host test for drivers-misc:amdvi-event-irq.
//
// The AMD-Vi event-log interrupt drains the hardware event log from IRQ
// context while the heartbeat AmdViPollEvents drains it from process
// context. AmdViDrainEventsOnMmio reads head/tail once and writes head back
// at the end, so two unserialised drains replay or skip records. These cases
// pin the serialised drain:
//   1. AmdViHandleEventIrq drains an IO_PAGE_FAULT into the fault sink and
//      advances EventHead; the next poll finds nothing.
//   2. An IRQ that preempts an in-progress drain (simulated from inside the
//      sink) neither loses nor replays the record logged mid-drain.
//   3. Non-fault events drained by the IRQ are deferred for the next poll;
//      the public raw drain with logging off (self-test, host callers) is not.
//   4. AmdViDisableOnMmio clears Control.EventIntEn.
//   5. AmdViArmEventIrq arms nothing when no unit is eligible.
//   6. IVHD blocks of several types for one IOMMU become one unit (the
//      highest type), so one register file never has two drainers.
//   7. A device that keeps faulting gets kAmdViEventIrqBurstPerPoll IRQ
//      drains per poll interval; then Control.EventIntEn is cleared and the
//      handler stops draining until AmdViPollEvents re-arms. Empty IRQs do
//      not count; a unit disabled while throttled is not re-armed.
//   8. After an overflow the next poll restarts event logging in the order of
//      AMD spec 48882 section 2.5.1 (EventLogRun=0, EventLogEn=0, W1C
//      EventOverflow, EventLogEn=1). The IRQ drain leaves EventOverflow
//      latched for that poll; a log that still reports running is left alone.
//
// Linked production kernel TU (with DUETOS_HOST_TEST=1):
//   - kernel/drivers/iommu/amdvi.cpp

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/amdvi_regs.h"
#include "drivers/iommu/ivrs_rust/include/ivrs_rust.h"

#include <array>
#include <cstdlib>

namespace duetos::core
{
void Panic(const char*, const char*)
{
    std::abort();
}
void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::drivers::iommu;
using namespace duetos::drivers::iommu::amdvi;

alignas(16) std::array<u8, kMmioWindowBytes> g_mmio{};
alignas(4096) std::array<u64, 512> g_ring{}; // 256 x 16-byte events
u64 g_cw_word = 0ULL;

void Wr64(u32 off, u64 v)
{
    *reinterpret_cast<volatile u64*>(g_mmio.data() + off) = v;
}
u64 Rd64(u32 off)
{
    return *reinterpret_cast<volatile u64*>(g_mmio.data() + off);
}

void PutEvent(u32 slot, AmdViEventCode code, u16 devid, u64 addr)
{
    g_ring[slot * 2u + 0u] = (static_cast<u64>(code) << kEventCodeShift) | devid;
    g_ring[slot * 2u + 1u] = addr;
}

struct SinkRecord
{
    u16 devid;
    u64 addr;
};
std::array<SinkRecord, 8> g_sink{};
u32 g_sink_count = 0u;
bool g_preempt_once = false;

void Sink(u16 device_id, u16, u64 addr, u16, bool)
{
    if (g_sink_count < g_sink.size())
        g_sink[g_sink_count] = SinkRecord{device_id, addr};
    ++g_sink_count;
    if (g_preempt_once)
    {
        // The device logs a second fault while the outer drain still holds
        // the unit, and the event-log MSI fires on this CPU.
        g_preempt_once = false;
        PutEvent(1u, AmdViEventCode::IoPageFault, 0x0018u, 0xBEEF000ULL);
        Wr64(kRegEventTail, 2u * kRingEntryBytes);
        AmdViHandleEventIrq();
    }
}

AmdViIommuInfo Setup()
{
    AmdViResetForHostTest();
    AmdViEventIrqResetForHostTest();
    g_mmio.fill(0u);
    g_ring.fill(0ULL);
    g_sink_count = 0u;
    g_preempt_once = false;
    AmdViSetFaultSink(&Sink);
    AmdViIommuInfo info{};
    info.register_base_phys = 0xFEB80000ULL;
    info.register_mmio = g_mmio.data();
    info.event_log_phys = 0x10500000ULL;
    info.event_log_virt = g_ring.data();
    info.completion_virt = &g_cw_word;
    info.enabled = true;
    return info;
}

void TestIrqDrainsFaultIntoSink()
{
    const AmdViIommuInfo info = Setup();
    EXPECT_TRUE(AmdViRegisterFakeIommuForHostTest(info));
    PutEvent(0u, AmdViEventCode::IoPageFault, 0x0010u, 0xDEAD000ULL);
    Wr64(kRegEventHead, 0u);
    Wr64(kRegEventTail, 1u * kRingEntryBytes);

    AmdViHandleEventIrq();

    EXPECT_EQ(Rd64(kRegEventHead), u64{kRingEntryBytes});
    EXPECT_EQ(g_sink_count, 1u);
    EXPECT_EQ(u32{g_sink[0].devid}, 0x0010u);
    EXPECT_EQ(g_sink[0].addr, 0xDEAD000ULL);
    EXPECT_EQ(AmdViEventIrqCount(), 1ULL);
    EXPECT_EQ(AmdViEventIrqFaultCount(), 1ULL); // drained by the IRQ, not a poll
    // The heartbeat poll finds the log already drained.
    EXPECT_EQ(AmdViPollEvents(), 0u);
    EXPECT_EQ(g_sink_count, 1u);
    // Drain telemetry still counts the IRQ-drained record.
    EXPECT_EQ(AmdViEventStatsSnapshot().events_drained, 1ULL);
}

void TestPreemptingIrqNeitherLosesNorReplays()
{
    const AmdViIommuInfo info = Setup();
    EXPECT_TRUE(AmdViRegisterFakeIommuForHostTest(info));
    PutEvent(0u, AmdViEventCode::IoPageFault, 0x0010u, 0xDEAD000ULL);
    Wr64(kRegEventHead, 0u);
    Wr64(kRegEventTail, 1u * kRingEntryBytes);
    g_preempt_once = true;

    const u32 drained = AmdViPollEvents();

    // Unserialised, the nested drain writes head=32 and the outer one then
    // writes its stale head=16: the second record is replayed by the next
    // poll and the sink sees 3 records.
    EXPECT_EQ(drained, 2u);
    EXPECT_EQ(Rd64(kRegEventHead), u64{2u * kRingEntryBytes});
    EXPECT_EQ(g_sink_count, 2u);
    EXPECT_EQ(u32{g_sink[1].devid}, 0x0018u);
    // Both records were drained by the poll (the nested IRQ only left
    // `pending`), so none counts as IRQ-drained.
    EXPECT_EQ(AmdViEventIrqFaultCount(), 0ULL);
    EXPECT_EQ(AmdViPollEvents(), 0u);
    EXPECT_EQ(g_sink_count, 2u);
}

void TestNonFaultDeferredOnlyFromIrq()
{
    AmdViIommuInfo info = Setup();
    EXPECT_TRUE(AmdViRegisterFakeIommuForHostTest(info));
    // Raw public drain with logging off (what AmdViSelfTest does on its
    // synthetic window): nothing is deferred for a later poll to print.
    PutEvent(0u, AmdViEventCode::IotlbInvTimeout, 0x0028u, 0xFEE00000ULL);
    Wr64(kRegEventHead, 0u);
    Wr64(kRegEventTail, 1u * kRingEntryBytes);
    EXPECT_EQ(AmdViDrainEventsOnMmio(info, nullptr, nullptr, /*log_serial=*/false), 1u);
    EXPECT_EQ(AmdViDeferredEventCountForHostTest(), 0u);

    // IRQ drain: the non-fault event is kept for the next process-context
    // poll (the IRQ path writes no serial output).
    PutEvent(1u, AmdViEventCode::IotlbInvTimeout, 0x0028u, 0xFEE00000ULL);
    Wr64(kRegEventTail, 2u * kRingEntryBytes);
    AmdViHandleEventIrq();
    EXPECT_EQ(AmdViDeferredEventCountForHostTest(), 1u);
    EXPECT_EQ(g_sink_count, 0u);
}

void TestDisableClearsEventIntEn()
{
    AmdViIommuInfo info = Setup();
    Wr64(kRegControl, kCtrlIommuEn | kCtrlEventLogEn | kCtrlEventIntEn);
    EXPECT_TRUE(AmdViDisableOnMmio(info, /*wait_hw_ready=*/false).has_value());
    EXPECT_EQ(Rd64(kRegControl) & kCtrlEventIntEn, 0ULL);
}

void TestArmWithNoEligibleUnitIsSilent()
{
    (void)Setup();
    EXPECT_EQ(AmdViArmEventIrq(), 0u);
}

// One IOMMU described by IVHD 10h and 11h (QEMU's amd-iommu): one unit, the
// 11h block. Pre-fix every block became a unit, so one register file (one
// EventHead) had two drainers and two programmed event logs.
void TestDuplicateIvhdBlocksAreOneUnit()
{
    const AmdViIvhdUnitKey qemu[] = {{0xFEB80000ULL, 0x10u}, {0xFEB80000ULL, 0x11u}};
    u32 sel[8] = {};
    EXPECT_EQ(AmdViSelectIvhdUnits(qemu, 2u, sel, 8u), 1u);
    EXPECT_EQ(sel[0], 1u);

    // Two IOMMUs, each with 10h/11h/40h blocks in mixed order: one unit per
    // base, highest type, order of first appearance.
    const AmdViIvhdUnitKey two[] = {
        {0xFD000000ULL, 0x10u}, {0xFE000000ULL, 0x40u}, {0xFD000000ULL, 0x40u},
        {0xFE000000ULL, 0x10u}, {0xFD000000ULL, 0x11u}, {0xFE000000ULL, 0x11u},
    };
    EXPECT_EQ(AmdViSelectIvhdUnits(two, 6u, sel, 8u), 2u);
    EXPECT_EQ(sel[0], 2u);
    EXPECT_EQ(sel[1], 1u);

    // Distinct bases beyond the output bound are dropped, never overrun.
    const AmdViIvhdUnitKey many[] = {{0x1000ULL, 0x10u}, {0x2000ULL, 0x10u}, {0x3000ULL, 0x10u}};
    EXPECT_EQ(AmdViSelectIvhdUnits(many, 3u, sel, 2u), 2u);
    EXPECT_EQ(AmdViSelectIvhdUnits(nullptr, 3u, sel, 2u), 0u);

    // FL-l18-ivrs-ivhd-cap: IVRS/AMD-Vi capacity holds >= 24 units (currently 32),
    // and AmdViSelectIvhdUnits handles >8 IOMMUs with 3 interleaved IVHD block
    // types (10h/11h/40h = 36 raw blocks -> 12 distinct units, each picking 40h
    // in order of first appearance).
    static_assert(ivrs::kIvrsMaxIvhds >= 24u, "IVRS IVHD capacity must hold at least 3 block types x 8 IOMMUs");
    constexpr u32 kUnits = 12u;
    AmdViIvhdUnitKey interleaved[kUnits * 3u]{};
    for (u32 i = 0u; i < kUnits; ++i)
    {
        const u64 base = 0xFEA00000ULL + static_cast<u64>(i) * 0x10000ULL;
        interleaved[i] = {base, 0x10u};
        interleaved[kUnits + (kUnits - 1u - i)] = {base, 0x40u};
        interleaved[2u * kUnits + i] = {base, 0x11u};
    }
    u32 wide_sel[ivrs::kIvrsMaxIvhds]{};
    EXPECT_EQ(AmdViSelectIvhdUnits(interleaved, kUnits * 3u, wide_sel, ivrs::kIvrsMaxIvhds), kUnits);
    for (u32 i = 0u; i < kUnits; ++i)
    {
        const u32 expected_40_idx = kUnits + (kUnits - 1u - i);
        EXPECT_EQ(wide_sel[i], expected_40_idx);
        EXPECT_EQ(interleaved[wide_sel[i]].base, 0xFEA00000ULL + static_cast<u64>(i) * 0x10000ULL);
        EXPECT_EQ(interleaved[wide_sel[i]].type, 0x40u);
    }
}

// One IO_PAGE_FAULT record, then the event-log MSI. Slot/tail follow `seq`.
void FaultThenIrq(u32 seq)
{
    const u32 slot = seq % kRing4KEntries;
    PutEvent(slot, AmdViEventCode::IoPageFault, 0x0010u, 0xDEAD000ULL);
    Wr64(kRegEventTail, static_cast<u64>((slot + 1u) % kRing4KEntries) * kRingEntryBytes);
    AmdViHandleEventIrq();
}

// FL-l18-amd-event-irq-ratelimit. Pre-fix every IRQ drained and EventIntEn
// stayed set, so a faulting device kept the MSI's CPU in the handler until
// the heartbeat suppressed the device.
void TestIrqStormIsThrottledUntilPoll()
{
    constexpr u64 kArmed = kCtrlIommuEn | kCtrlEventLogEn | kCtrlEventIntEn;
    const AmdViIommuInfo info = Setup();
    EXPECT_TRUE(AmdViRegisterFakeIommuForHostTest(info));
    Wr64(kRegControl, kArmed);
    Wr64(kRegEventHead, 0u);
    Wr64(kRegEventTail, 0u);

    // IRQs that find no record (QEMU raises the MSI per COMPLETION_WAIT)
    // never throttle.
    for (u32 i = 0u; i < 4u * kAmdViEventIrqBurstPerPoll; ++i)
        AmdViHandleEventIrq();
    EXPECT_EQ(Rd64(kRegControl), kArmed);
    EXPECT_EQ(AmdViEventIrqThrottleCount(), 0ULL);

    // The burst is served from the IRQ with the interrupt still enabled.
    u32 seq = 0u;
    for (; seq < kAmdViEventIrqBurstPerPoll; ++seq)
        FaultThenIrq(seq);
    EXPECT_EQ(g_sink_count, kAmdViEventIrqBurstPerPoll);
    EXPECT_EQ(Rd64(kRegControl), kArmed);
    EXPECT_EQ(AmdViEventIrqThrottleCount(), 0ULL);

    // One more: that record is still taken, then the unit is masked.
    FaultThenIrq(seq++);
    EXPECT_EQ(g_sink_count, kAmdViEventIrqBurstPerPoll + 1u);
    EXPECT_EQ(Rd64(kRegControl), kArmed & ~kCtrlEventIntEn);
    EXPECT_EQ(AmdViEventIrqThrottleCount(), 1ULL);

    // Further IRQs (a source that ignores EventIntEn) drain nothing.
    for (u32 i = 0u; i < 5u; ++i)
        FaultThenIrq(seq++);
    EXPECT_EQ(g_sink_count, kAmdViEventIrqBurstPerPoll + 1u);
    EXPECT_EQ(AmdViEventIrqThrottleCount(), 1ULL);
    EXPECT_EQ(Rd64(kRegControl) & kCtrlEventIntEn, 0ULL);

    // The heartbeat poll drains what the IRQ left and re-arms.
    EXPECT_EQ(AmdViPollEvents(), 5u);
    EXPECT_EQ(g_sink_count, kAmdViEventIrqBurstPerPoll + 6u);
    EXPECT_EQ(Rd64(kRegControl), kArmed);

    // A new window: the IRQ drains again, and a second storm is throttled
    // after a full burst, not at once.
    FaultThenIrq(seq++);
    EXPECT_EQ(g_sink_count, kAmdViEventIrqBurstPerPoll + 7u);
    EXPECT_EQ(Rd64(kRegControl), kArmed);
    for (u32 i = 0u; i < kAmdViEventIrqBurstPerPoll; ++i)
        FaultThenIrq(seq++);
    EXPECT_EQ(AmdViEventIrqThrottleCount(), 2ULL);
    EXPECT_EQ(Rd64(kRegControl) & kCtrlEventIntEn, 0ULL);

    // The unit is disabled while throttled: the poll must not set
    // EventIntEn on it.
    AmdViIommuInfo unit = info;
    EXPECT_TRUE(AmdViDisableOnMmio(unit, /*wait_hw_ready=*/false).has_value());
    (void)AmdViPollEvents();
    EXPECT_EQ(Rd64(kRegControl) & kCtrlEventIntEn, 0ULL);
    // ... nor a later poll once the unit runs again without being armed.
    Wr64(kRegControl, kCtrlIommuEn | kCtrlEventLogEn);
    (void)AmdViPollEvents();
    EXPECT_EQ(Rd64(kRegControl), kCtrlIommuEn | kCtrlEventLogEn);
}

// A unit whose interrupt was never armed (EventIntEn clear) but whose
// records another unit's IRQ drains: throttled all the same, and the poll
// does not arm it.
void TestThrottleDoesNotArmAnUnarmedUnit()
{
    constexpr u64 kPolled = kCtrlIommuEn | kCtrlEventLogEn;
    const AmdViIommuInfo info = Setup();
    EXPECT_TRUE(AmdViRegisterFakeIommuForHostTest(info));
    Wr64(kRegControl, kPolled);
    Wr64(kRegEventHead, 0u);
    Wr64(kRegEventTail, 0u);
    u32 seq = 0u;
    for (u32 i = 0u; i < kAmdViEventIrqBurstPerPoll + 4u; ++i)
        FaultThenIrq(seq++);
    EXPECT_EQ(g_sink_count, kAmdViEventIrqBurstPerPoll + 1u);
    EXPECT_EQ(AmdViEventIrqThrottleCount(), 1ULL);
    EXPECT_EQ(AmdViPollEvents(), 3u);
    EXPECT_EQ(Rd64(kRegControl), kPolled);
    FaultThenIrq(seq++); // window re-opened
    EXPECT_EQ(g_sink_count, kAmdViEventIrqBurstPerPoll + 5u);
}

// The register side effects the restart depends on: Status is RW1C (with a
// read-only EventLogRun), and an EventLogEn 0 -> 1 edge clears EventOverflow
// and sets EventLogRun.
struct LogWrite
{
    u32 off;
    u64 value;
};
std::array<LogWrite, 16> g_writes{};
u32 g_write_count = 0u;
u64 g_hw_status = 0ULL;
u64 g_hw_control = 0ULL;

void ModelWrite(void* base, u32 off, u64 value)
{
    if (base != g_mmio.data() || (off != kRegControl && off != kRegStatus))
        return;
    if (g_write_count < g_writes.size())
        g_writes[g_write_count] = LogWrite{off, value};
    ++g_write_count;
    if (off == kRegStatus)
    {
        g_hw_status &= ~(value & kStatusRw1cMask);
    }
    else
    {
        const bool was_on = (g_hw_control & kCtrlEventLogEn) != 0ULL;
        const bool is_on = (value & kCtrlEventLogEn) != 0ULL;
        if (!was_on && is_on)
            g_hw_status = (g_hw_status & ~kStatusEventOverflow) | kStatusEventLogRun;
        else if (was_on && !is_on)
            g_hw_status &= ~kStatusEventLogRun;
        g_hw_control = value;
    }
    Wr64(kRegStatus, g_hw_status);
}

constexpr u64 kLiveControl = kCtrlIommuEn | kCtrlEventLogEn | kCtrlEventIntEn;

// One unit whose log overflowed with one record still in the ring.
void SetupOverflowedUnit(u64 status)
{
    const AmdViIommuInfo info = Setup();
    EXPECT_TRUE(AmdViRegisterFakeIommuForHostTest(info));
    PutEvent(0u, AmdViEventCode::IoPageFault, 0x0010u, 0xDEAD000ULL);
    Wr64(kRegEventHead, 0u);
    Wr64(kRegEventTail, 1u * kRingEntryBytes);
    g_hw_control = kLiveControl;
    g_hw_status = status;
    Wr64(kRegControl, g_hw_control);
    Wr64(kRegStatus, g_hw_status);
    g_write_count = 0u;
    AmdViSetHostMmioWriteHookForHostTest(&ModelWrite);
}

u32 ControlWrites()
{
    u32 n = 0u;
    for (u32 i = 0u; i < g_write_count && i < g_writes.size(); ++i)
        n += g_writes[i].off == kRegControl ? 1u : 0u;
    return n;
}

void TestPollRestartsOverflowedEventLog()
{
    SetupOverflowedUnit(kStatusEventOverflow | kStatusEventLogInt);

    EXPECT_EQ(AmdViPollEvents(), 1u);

    // Acknowledge the interrupt, drain, then: stop, clear, start.
    EXPECT_EQ(g_write_count, 4u);
    EXPECT_EQ(g_writes[0].off, u32{kRegStatus});
    EXPECT_EQ(g_writes[0].value, u64{kStatusEventLogInt});
    EXPECT_EQ(g_writes[1].off, u32{kRegControl});
    EXPECT_EQ(g_writes[1].value, kLiveControl & ~kCtrlEventLogEn);
    EXPECT_EQ(g_writes[2].off, u32{kRegStatus});
    EXPECT_EQ(g_writes[2].value, u64{kStatusEventOverflow});
    EXPECT_EQ(g_writes[3].off, u32{kRegControl});
    EXPECT_EQ(g_writes[3].value, kLiveControl);
    EXPECT_EQ(g_hw_status, u64{kStatusEventLogRun});
    EXPECT_EQ(AmdViEventStatsSnapshot().overflows, 1ULL);

    // Logging runs again: the next poll has nothing to restart.
    EXPECT_EQ(AmdViPollEvents(), 0u);
    EXPECT_EQ(g_write_count, 4u);
    EXPECT_EQ(AmdViEventStatsSnapshot().overflows, 1ULL);
}

void TestIrqLeavesOverflowForThePoll()
{
    SetupOverflowedUnit(kStatusEventOverflow | kStatusEventLogInt);

    AmdViHandleEventIrq();

    EXPECT_EQ(g_sink_count, 1u);
    EXPECT_EQ(ControlWrites(), 0u);
    EXPECT_EQ(g_hw_status, u64{kStatusEventOverflow});

    EXPECT_EQ(AmdViPollEvents(), 0u);
    EXPECT_EQ(ControlWrites(), 2u);
    EXPECT_EQ(g_hw_status, u64{kStatusEventLogRun});
    EXPECT_EQ(AmdViEventStatsSnapshot().overflows, 1ULL);
}

void TestStillRunningLogIsNotTouched()
{
    SetupOverflowedUnit(kStatusEventOverflow | kStatusEventLogRun);

    EXPECT_EQ(AmdViPollEvents(), 1u);

    EXPECT_EQ(ControlWrites(), 0u);
    EXPECT_EQ(g_hw_status, u64{kStatusEventOverflow | kStatusEventLogRun}); // retried next poll
}

} // namespace

int main()
{
    TestIrqDrainsFaultIntoSink();
    TestPreemptingIrqNeitherLosesNorReplays();
    TestNonFaultDeferredOnlyFromIrq();
    TestDisableClearsEventIntEn();
    TestArmWithNoEligibleUnitIsSilent();
    TestDuplicateIvhdBlocksAreOneUnit();
    TestIrqStormIsThrottledUntilPoll();
    TestThrottleDoesNotArmAnUnarmedUnit();
    TestPollRestartsOverflowedEventLog();
    TestIrqLeavesOverflowForThePoll();
    TestStillRunningLogIsNotTouched();
    return ::duetos_host_test::finish_main("amdvi_event_irq");
}
