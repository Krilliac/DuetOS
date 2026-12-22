// Hosted unit tests for kernel/drivers/virtio/virtio_pci.h (virtio_irq_contract):
//   - MSI-X per-queue vector routing and graceful polling fallback
//   - Missed/coalesced MSI-X IRQ recovery on chunk wakeup (virtio_blk P0 fix)
//   - virtio-input statusq LED batch encoding and lock-key edge toggling
//   - virtio-balloon inflate/deflate reserve-floor and step-cap policy bounds

#include "drivers/virtio/virtio_pci.h"
#include "host_test_helper.h"

using namespace duetos;
using namespace duetos::drivers::virtio;
using namespace duetos::drivers::virtio::virtio_irq_contract;

namespace
{

void TestMsixBindAndPollingFallback()
{
    // Happy path: MSI-X capability bound + all queues accepted vector 0.
    const MsixBindDecision ok = EvaluateMsixBind(/*msix_cap_bound=*/true, /*bound_vector=*/0x41,
                                                 /*total_queues=*/2, /*routed_queues=*/2);
    EXPECT_EQ(ok.mode, MsixBindMode::IrqDriven);
    EXPECT_EQ(ok.active_vector, 0x41);
    EXPECT_FALSE(ok.release_idt_vector);
    EXPECT_FALSE(ok.unroute_partial_queues);

    // Normal fallback: device has no MSI-X capability (`Unsupported`).
    const MsixBindDecision no_msix = EvaluateMsixBind(/*msix_cap_bound=*/false, /*bound_vector=*/0,
                                                      /*total_queues=*/1, /*routed_queues=*/0);
    EXPECT_EQ(no_msix.mode, MsixBindMode::PollingFallback);
    EXPECT_EQ(no_msix.active_vector, 0);
    EXPECT_FALSE(no_msix.release_idt_vector);
    EXPECT_FALSE(no_msix.unroute_partial_queues);

    // Device refused queue 0 MSI-X vector (readback == kVirtioMsiNoVector):
    // must release IDT vector and fall back to polling.
    const MsixBindDecision refused_first = EvaluateMsixBind(/*msix_cap_bound=*/true, /*bound_vector=*/0x42,
                                                            /*total_queues=*/2, /*routed_queues=*/0);
    EXPECT_EQ(refused_first.mode, MsixBindMode::PollingFallback);
    EXPECT_EQ(refused_first.active_vector, 0);
    EXPECT_TRUE(refused_first.release_idt_vector);
    EXPECT_FALSE(refused_first.unroute_partial_queues);

    // Device accepted queue 0 but refused queue 1: must unroute queue 0,
    // release the IDT vector, and fall back to polling.
    const MsixBindDecision refused_second = EvaluateMsixBind(/*msix_cap_bound=*/true, /*bound_vector=*/0x43,
                                                             /*total_queues=*/2, /*routed_queues=*/1);
    EXPECT_EQ(refused_second.mode, MsixBindMode::PollingFallback);
    EXPECT_EQ(refused_second.active_vector, 0);
    EXPECT_TRUE(refused_second.release_idt_vector);
    EXPECT_TRUE(refused_second.unroute_partial_queues);
}

struct SimulatedBlkQueue
{
    static constexpr u32 kSlots = 10;
    static constexpr u32 kDescsPerSlot = 3;

    u32 used_heads[32] = {};
    u32 used_write = 0;
    u32 used_read = 0;

    u8 slot_done[kSlots] = {};
    u64 irq_completions = 0;
    u64 chunk_recoveries = 0;

    void DeviceCompleteSlot(u32 slot) { used_heads[used_write++] = slot * kDescsPerSlot; }

    u32 DrainCompletedSlots(bool from_irq)
    {
        u32 drained = 0;
        while (used_read < used_write)
        {
            const u32 head = used_heads[used_read++];
            const u32 slot = head / kDescsPerSlot;
            if (slot < kSlots)
                slot_done[slot] = 1;
            if (from_irq)
                ++irq_completions;
            else
                ++chunk_recoveries;
            ++drained;
        }
        return drained;
    }
};

void TestMissedIrqChunkWakeupRecovery()
{
    SimulatedBlkQueue sim{};

    // 3 concurrent worker lanes submit slots 0, 1, 2; the device completes all
    // 3 in the used ring, but the MSI-X interrupt edge is coalesced/lost under
    // 4-vCPU KVM load so the ISR does not fire for them.
    sim.DeviceCompleteSlot(0);
    sim.DeviceCompleteSlot(1);
    sim.DeviceCompleteSlot(2);

    // Waiter for slot 1 wakes from its 2-tick WaitQueueBlockTimeout chunk with
    // slot_done[1] == 0 and deadline not expired.
    const ChunkWakeAction first_check = EvaluateChunkWake(sim.slot_done[1] != 0, /*deadline_expired=*/false);
    EXPECT_EQ(first_check, ChunkWakeAction::SweepUsedRing);

    // WaitForSlot sweeps the used ring under vq_lock on chunk wakeup.
    EXPECT_EQ(sim.DrainCompletedSlots(/*from_irq=*/false), 3u);
    EXPECT_EQ(sim.chunk_recoveries, 3ULL);
    EXPECT_EQ(sim.slot_done[0], 1u);
    EXPECT_EQ(sim.slot_done[1], 1u);
    EXPECT_EQ(sim.slot_done[2], 1u);

    // All 3 lanes immediately observe Complete instead of waiting out the
    // 200-tick timeout budget.
    for (u32 slot = 0; slot < 3; ++slot)
    {
        EXPECT_EQ(EvaluateChunkWake(sim.slot_done[slot] != 0, /*deadline_expired=*/false), ChunkWakeAction::Complete);
    }

    // Also verify final-sweep-before-timeout when a completion lands right as
    // the deadline expires.
    sim.slot_done[4] = 0;
    sim.DeviceCompleteSlot(4);
    EXPECT_EQ(EvaluateChunkWake(sim.slot_done[4] != 0, /*deadline_expired=*/true),
              ChunkWakeAction::FinalSweepBeforeTimeout);
    EXPECT_EQ(sim.DrainCompletedSlots(/*from_irq=*/false), 1u);
    EXPECT_EQ(sim.slot_done[4], 1u);
}

void TestVirtioInputStatusqLedContract()
{
    u8 leds = 0;
    // Initial press (value == 1) toggles Caps Lock on.
    EXPECT_TRUE(ApplyLockKeyToggle(leds, kKeyCapsLock, 1, &leds));
    EXPECT_EQ(leds, kLedBitCapsLock);

    // Autorepeat (value == 2) and release (value == 0) must NOT toggle LED state.
    EXPECT_TRUE(ApplyLockKeyToggle(leds, kKeyCapsLock, 2, &leds));
    EXPECT_EQ(leds, kLedBitCapsLock);
    EXPECT_TRUE(ApplyLockKeyToggle(leds, kKeyCapsLock, 0, &leds));
    EXPECT_EQ(leds, kLedBitCapsLock);

    // Toggle Num Lock and Scroll Lock on.
    EXPECT_TRUE(ApplyLockKeyToggle(leds, kKeyNumLock, 1, &leds));
    EXPECT_TRUE(ApplyLockKeyToggle(leds, kKeyScrollLock, 1, &leds));
    EXPECT_EQ(leds, kLedBitAllMask);

    // Non-lock key returns false and preserves LED mask.
    EXPECT_FALSE(ApplyLockKeyToggle(leds, /*KEY_A=*/30, 1, &leds));
    EXPECT_EQ(leds, kLedBitAllMask);

    // Verify wire batch layout on statusq: 3 EV_LED records + 1 EV_SYN terminator.
    InputStatusEvent batch[4] = {};
    EXPECT_EQ(BuildInputLedStatusBatch(kLedBitCapsLock | kLedBitScrollLock, batch), 4u);
    EXPECT_EQ(batch[0].type, kEvLed);
    EXPECT_EQ(batch[0].code, kLedNumLock);
    EXPECT_EQ(batch[0].value, 0u);
    EXPECT_EQ(batch[1].type, kEvLed);
    EXPECT_EQ(batch[1].code, kLedCapsLock);
    EXPECT_EQ(batch[1].value, 1u);
    EXPECT_EQ(batch[2].type, kEvLed);
    EXPECT_EQ(batch[2].code, kLedScrollLock);
    EXPECT_EQ(batch[2].value, 1u);
    EXPECT_EQ(batch[3].type, kEvSyn);
    EXPECT_EQ(batch[3].code, 0u);
    EXPECT_EQ(batch[3].value, 0u);
}

void TestVirtioBalloonPolicyBounds()
{
    // 16384 total frames (64 MiB) -> reserve floor = max(4096, 4096) = 4096.
    // With 8192 free frames, host asks for 100 pages: clamped to static ledger
    // ceiling (64 pages), and first step is bounded by kBalloonMaxStepPages (32).
    const BalloonStepPlan inflate_step =
        ComputeBalloonStep(/*target_pages=*/100, /*current_pages=*/0, /*free_frames=*/8192, /*total_frames=*/16384);
    EXPECT_EQ(inflate_step.action, BalloonAction::Inflate);
    EXPECT_EQ(inflate_step.step_pages, kBalloonMaxStepPages);
    EXPECT_EQ(inflate_step.clamped_target, kBalloonMaxInflatedFrames);
    EXPECT_EQ(inflate_step.reserve_floor, 4096ULL);

    // When free frames sit at or below the reserve floor (4096), host request
    // to inflate from 16 to 48 pages is refused (BalloonAction::None) if at floor,
    // and triggers protective self-deflation if below the reserve floor!
    const BalloonStepPlan at_floor =
        ComputeBalloonStep(/*target_pages=*/48, /*current_pages=*/16, /*free_frames=*/4096, /*total_frames=*/16384);
    EXPECT_EQ(at_floor.action, BalloonAction::None);
    EXPECT_EQ(at_floor.step_pages, 0u);

    const BalloonStepPlan oom_guard =
        ComputeBalloonStep(/*target_pages=*/48, /*current_pages=*/20, /*free_frames=*/4090, /*total_frames=*/16384);
    EXPECT_EQ(oom_guard.action, BalloonAction::Deflate);
    EXPECT_EQ(oom_guard.step_pages, 6u);
    EXPECT_EQ(oom_guard.clamped_target, 14u);

    // Normal host-requested deflate from 40 pages down to 4 pages steps by 32.
    const BalloonStepPlan deflate_step =
        ComputeBalloonStep(/*target_pages=*/4, /*current_pages=*/40, /*free_frames=*/8192, /*total_frames=*/16384);
    EXPECT_EQ(deflate_step.action, BalloonAction::Deflate);
    EXPECT_EQ(deflate_step.step_pages, kBalloonMaxStepPages);
    EXPECT_EQ(deflate_step.clamped_target, 4u);
}

void TestMultiDeviceVirtioInputAndConsoleRx()
{
    InputMultiDeviceTable table{};
    const drivers::pci::DeviceAddress kbd_bdf{0, 4, 0, 0};
    const drivers::pci::DeviceAddress tab_bdf{0, 5, 0, 0};
    const drivers::pci::DeviceAddress mouse_bdf{0, 6, 0, 0};
    const drivers::pci::DeviceAddress extra_bdf{0, 7, 0, 0};
    const drivers::pci::DeviceAddress overflow_bdf{0, 8, 0, 0};

    // Simultaneous virtio-keyboard (with statusq) + virtio-tablet (eventq-only)
    // both bind cleanly into distinct slots.
    const u32 kbd_slot = AcquireInputSlot(&table, kbd_bdf, /*stsq_up=*/true);
    const u32 tab_slot = AcquireInputSlot(&table, tab_bdf, /*stsq_up=*/false);
    EXPECT_EQ(kbd_slot, 0u);
    EXPECT_EQ(tab_slot, 1u);
    EXPECT_EQ(table.count, 2u);

    // Duplicate BDF is rejected.
    EXPECT_EQ(AcquireInputSlot(&table, kbd_bdf, true), kInvalidVirtioInputSlot);

    // Up to kMaxVirtioInputDevices (4) functions attach; 5th is rejected.
    EXPECT_EQ(AcquireInputSlot(&table, mouse_bdf, true), 2u);
    EXPECT_EQ(AcquireInputSlot(&table, extra_bdf, false), 3u);
    EXPECT_EQ(AcquireInputSlot(&table, overflow_bdf, false), kInvalidVirtioInputSlot);

    // Per-device EV_ABS tablet baseline on tab_slot (slot 1) is isolated from
    // kbd_slot (slot 0).
    AccumulateInputAbs(&table.slots[tab_slot], 0x00, 500);
    AccumulateInputAbs(&table.slots[tab_slot], 0x01, 300);
    EXPECT_FALSE(table.slots[tab_slot].ptr_dirty);
    AccumulateInputAbs(&table.slots[tab_slot], 0x00, 525);
    AccumulateInputAbs(&table.slots[tab_slot], 0x01, 290);
    EXPECT_TRUE(table.slots[tab_slot].ptr_dirty);
    EXPECT_EQ(table.slots[tab_slot].ptr_dx, 25);
    EXPECT_EQ(table.slots[tab_slot].ptr_dy, -10);
    AccumulateInputAbs(&table.slots[tab_slot], 0x00, -0x7FFFFFFF - 1); // saturates, never wraps
    AccumulateInputAbs(&table.slots[tab_slot], 0x01, 0x7FFFFFFF);
    EXPECT_EQ(table.slots[tab_slot].ptr_dx, -0x7FFFFFFF - 1);
    EXPECT_EQ(table.slots[tab_slot].ptr_dy, 0x7FFFFFFF - 300);
    EXPECT_FALSE(table.slots[kbd_slot].abs_seen_x);
    EXPECT_EQ(table.slots[kbd_slot].ptr_dx, 0);

    // LED broadcast fans out to every attached device with stsq_up == true
    // (slots 0 and 2).
    EXPECT_EQ(BroadcastInputLeds(&table, kLedBitCapsLock | kLedBitNumLock), 2u);
    EXPECT_EQ(table.slots[kbd_slot].last_led_mask, static_cast<u8>(kLedBitCapsLock | kLedBitNumLock));
    EXPECT_EQ(table.slots[kbd_slot].status_batches_sent, 1u);
    EXPECT_EQ(table.slots[tab_slot].status_batches_sent, 0u);
    EXPECT_EQ(table.slots[2].status_batches_sent, 1u);

    // Virtio-console receiveq byte -> KeyEvent translation.
    u16 kc = 0;
    EXPECT_TRUE(TranslateConsoleRxByte('x', &kc));
    EXPECT_EQ(kc, static_cast<u16>('x'));
    EXPECT_TRUE(TranslateConsoleRxByte('\r', &kc));
    EXPECT_EQ(kc, 0x0Au);
    EXPECT_TRUE(TranslateConsoleRxByte(0x7F, &kc));
    EXPECT_EQ(kc, 0x08u);
    EXPECT_TRUE(TranslateConsoleRxByte(0x1B, &kc));
    EXPECT_EQ(kc, 0x1Bu);
    EXPECT_FALSE(TranslateConsoleRxByte(0x00, &kc));
}

} // namespace

int main()
{
    TestMsixBindAndPollingFallback();
    TestMissedIrqChunkWakeupRecovery();
    TestVirtioInputStatusqLedContract();
    TestVirtioBalloonPolicyBounds();
    TestMultiDeviceVirtioInputAndConsoleRx();
    return ::duetos_host_test::finish_main("virtio_irq_contract");
}
