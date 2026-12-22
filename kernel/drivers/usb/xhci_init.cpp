/*
 * DuetOS — xHCI driver: controller bring-up + per-controller poll task.
 *
 * Sibling TU. Houses everything that orchestrates the boot path:
 *
 *   internal::XhciBindMsix      — MSI-X probe + IMAN.IE arming
 *   internal::HidPollEntry      — per-controller event-ring consumer task
 *   internal::InitOne           — per-controller bring-up megafunction
 *   XhciInit                    — public, walks every PCI xHCI controller
 *   XhciShutdown                — public, halts every live controller
 *   XhciRestart                 — public, Shutdown + Init
 *
 * All of these were the last things still in xhci.cpp. With this
 * slice, xhci.cpp itself is left with just the header / namespace
 * scaffolding + the file-scope global definitions backing the
 * `namespace internal` extern decls in xhci_internal.h.
 */

#include "drivers/usb/xhci.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/cleanroom_trace.h"
#include "log/klog.h"
#include "util/result.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/iommu/iommu.h"
#include "drivers/pci/pci.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/msc_usb.h"
#include "drivers/usb/rndis.h"
#include "drivers/usb/usb.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/usb/usb_audio_isoch.h"
#include "drivers/usb/xhci_internal.h"
#include "drivers/usb/xhci_ep_recover.h"
#include "sync/adaptive_mutex.h"

namespace duetos::drivers::usb::xhci
{

using namespace internal;

namespace
{

// Byte-wise zero for arbitrary POD — the freestanding toolchain has
// no libc memset and implicit struct zeroing (`x = {}`) on a large


inline volatile u8* OpBase(const HostControllerInfo& h, u8 caplen)
{
    return static_cast<volatile u8*>(h.mmio_virt) + caplen;
}

// Serialises XhciInit / XhciShutdown / XhciRestart / XhciHotplugPoll /
// XhciPortDetach / XhciPortReattach: the fault domain, heartbeat hotplug, and
// the xhci-reset task can all touch controller/device lifecycle state.
constinit ::duetos::sync::AdaptiveMutex g_xhci_life_mutex = {};

// Controllers whose halt/poll/device drain failed stay quarantined by BOTH
// runtime slot and physical PCI BDF so InitOne never rewrites their rings/MMIO
// onto a new runtime index while stalled consumers may still touch them, while
// healthy PCI controllers continue to restart normally.
static_assert(kMaxControllers <= kXhciMaxControllersCap);
constinit XhciControllerQuarantineTable g_ctrlr_quarantine = {};

// Frames the last XhciShutdown returned to the allocator + independent
// allocator free-count delta (after draining per-CPU warm pools) and exact
// freed-frame identity proof (restart selftest). Capacity covers all
// kMaxControllers controllers simultaneously holding 5 fixed frames + 512
// scratchpad buffers each.
constexpr u32 kShutdownFreedTrackCap = kXhciShutdownFreedTrackCap;
constinit u32 g_last_shutdown_frames_freed = 0;
constinit u64 g_last_shutdown_allocator_delta = 0;
constinit u64 g_last_shutdown_freed_xor = 0;
constinit u64 g_last_shutdown_freed_sum = 0;
constinit u32 g_last_shutdown_freed_stored = 0;
constinit u64 g_last_shutdown_freed_phys[kShutdownFreedTrackCap] = {};
constinit u64 g_restart_selftest_recorded_phys[kShutdownFreedTrackCap] = {};

// Return (controller halted, poll task gone) or quarantine the
// controller-wide frames InitOne recorded on `c`, then forget them. When
// `!poll_stuck`, the ring pointers are cleared under their locks first so a
// late waiter sees an empty ring instead of a freed page; when `poll_stuck` is
// true, `rt` pointers stay intact (frames quarantined) so the stuck poller
// never dereferences nullptr or recycled memory. Returns the unique frames
// freed (when `free_frames`) or quarantined (when `!free_frames`).
u32 ReleaseControllerFrames(ControllerInfo& c, Runtime& rt, bool free_frames, bool poll_stuck)
{
    const ControllerFrames f{c.dcbaa_phys, c.cmd_ring_phys,      c.event_ring_phys,
                             c.erst_phys,  c.scratch_array_phys, c.scratch_buf_count};
    if (!poll_stuck)
    {
        {
            XhciSpinLockGuard guard(rt.evt_lock);
            rt.evt_ring = nullptr;
            rt.evt_slots = 0;
        }
        {
            XhciSpinLockGuard guard(rt.cmd_lock);
            rt.cmd_ring = nullptr;
            rt.cmd_slots = 0;
        }
        rt.dcbaa = nullptr;
    }
    const u64* scratch =
        f.scratch_array_phys != 0 ? static_cast<const u64*>(mm::PhysToVirt(f.scratch_array_phys)) : nullptr;
    u32 n = 0;
    if (free_frames)
    {
        n = XhciControllerFramesForEach(f, scratch,
                                        [](u64 phys)
                                        {
                                            mm::FreeFrame(phys);
                                            g_last_shutdown_freed_xor ^= phys;
                                            g_last_shutdown_freed_sum += phys;
                                            if (g_last_shutdown_freed_stored < kShutdownFreedTrackCap)
                                                g_last_shutdown_freed_phys[g_last_shutdown_freed_stored++] = phys;
                                        });
    }
    else
    {
        n = XhciControllerFramesForEach(f, scratch, [](u64) {});
        if (n != 0)
            KLOG_WARN_V("drivers/usb/xhci", "controller did not halt - controller-wide DMA frames quarantined, frames",
                        n);
    }
    c.dcbaa_phys = 0;
    c.cmd_ring_phys = 0;
    c.event_ring_phys = 0;
    c.erst_phys = 0;
    c.scratch_array_phys = 0;
    c.scratch_buf_count = 0;
    return n;
}

// The xhci-reset task: runs a whole-driver restart for a request a failed
// Disable Slot posted (XhciRequestControllerReset), at most
// kXhciMaxAutoResets per boot and kXhciAutoResetSpacingTicks apart. A
// request inside the spacing window stays pending; only an exhausted
// budget drops it.
void XhciResetEntry(void*)
{
    u32 resets_done = 0;
    u64 ticks_since_last = 0;
    bool pending = false;
    const char* why = nullptr;
    for (;;)
    {
        ::duetos::sched::SchedSleepTicks(kXhciResetPollTicks);
        ticks_since_last += kXhciResetPollTicks;
        const char* w = nullptr;
        if (XhciTakeControllerResetRequest(&w))
        {
            pending = true;
            why = w;
        }
        if (!pending)
            continue;
        const XhciAutoResetDecision d = XhciAutoResetDecide(resets_done, ticks_since_last);
        if (d == XhciAutoResetDecision::Defer)
            continue; // the request stays pending until the spacing elapses
        pending = false;
        if (d == XhciAutoResetDecision::Exhausted)
        {
            // GAP: past kXhciMaxAutoResets a slot whose Disable Slot failed stays
            // enabled until a manual fault-domain restart or reboot -- revisit
            // with per-slot recovery (Reset Device + Disable Slot retry).
            KLOG_WARN_V("drivers/usb/xhci", "restart budget exhausted, request dropped, resets done", resets_done);
            continue;
        }
        ++resets_done;
        ticks_since_last = 0;
        KLOG_WARN_S("drivers/usb/xhci", "restarting xHCI driver", "reason", why != nullptr ? why : "?");
        (void)XhciRestart();
    }
}


// Attempt MSI-X bring-up for one controller. On success the
// controller fires IRQs at `vector` whenever an event is posted
// to interrupter 0. On failure the caller falls back to
// tick-cadence polling.
// GAP: every re-init (XhciRestart) binds a fresh vector without
// releasing the previous one; the auto-restart budget
// (kXhciMaxAutoResets) bounds the loss -- revisit with an MSI-X unbind.
bool XhciBindMsix(Runtime& rt, const HostControllerInfo& h, u32 ctrlr_idx, u8* out_vector)
{
    using namespace duetos::drivers::pci;
    DeviceAddress addr{};
    addr.bus = h.bus;
    addr.device = h.device;
    addr.function = h.function;
    auto r = PciMsixBindSimple(addr, /*entry_index=*/0, kXhciIrqStamps[ctrlr_idx], /*out_route=*/nullptr);
    if (!r.has_value())
        return false;
    const u8 vector = r.value();

    // Enable the device's interrupt machinery:
    //   - USBCMD.INTE so the controller delivers MSI at all.
    //   - IMAN.IE on interrupter 0 so its event ring raises the
    //     vector we just bound. Clear any stale IP bit in the same
    //     write (bit 0 is RW1C).
    WriteMmio32(rt.op, kOpUsbCmd, ReadMmio32(rt.op, kOpUsbCmd) | kCmdIntrEnable);
    WriteMmio32(rt.intr0, kIntrIman, kImanIe | kImanIp);

    *out_vector = vector;
    return true;
}

// Decode ONE completed interrupt-IN report and hand it to the right
// consumer, then re-arm the endpoint. Routing is by endpoint record,
// never by a per-device kind: a composite HID device runs a keyboard
// and a gamepad behind the same slot, and each one's completions
// must land in its own injector. `residual` is the untransferred
// byte count from the Transfer Event; actual length is
// `requested - residual` per xHCI completion-code semantics.
// Caller holds HidConsumerClaim(dev) (see HidRouteCompletion).
void HidRouteCompletionClaimed(Runtime& rt, DeviceState& dev, HidEndpoint& ep, u32 completion_code, u32 residual)
{
    // Only inject and re-arm on normal data transfer completions (Success or
    // Short Packet). Error completion codes (Stall, USB Transaction Error,
    // Babble, etc.) leave the buffer stale and must not feed bogus input or
    // re-arm a dead endpoint.
    if (completion_code != kCompletionCodeSuccess && completion_code != 13 /* Short Packet */)
    {
        ep.outstanding_phys = 0;
        return;
    }
    if (XhciIsControllerGone(rt))
    {
        ep.outstanding_phys = 0;
        return;
    }
    if (ep.is_gamepad)
    {
        // Route into the drivers/input gamepad slot; the layout
        // stored there at GamepadConnect time does the per-field
        // decode. Clamp at 64 bytes — the largest interrupt-IN report
        // a HID gamepad ships (Report-ID prefix + axes + buttons).
        u32 actual = ep.ep_max_packet;
        if (residual <= actual)
            actual -= residual;
        if (actual > 64)
            actual = 64;
        duetos::drivers::input::GamepadInjectReport(ep.gamepad_slot, ep.buf_virt, actual);
    }
    else if (ep.is_mouse)
    {
        // Mice skip the diff state — each report is a standalone
        // delta + button snapshot, so we push the packet as-is.
        u32 actual = ep.ep_max_packet;
        if (residual <= actual)
            actual -= residual;
        // Layout-aware path supports 16-bit XY + Wheel + AC-Pan + 5 buttons
        // for high-DPI gaming mice; clamp at kXhciMaxHidMouseReportBytes (64)
        // so large reports flow through without truncation. Boot-protocol
        // fallback caps at 8.
        if (ep.mouse_layout_valid)
        {
            if (actual > kXhciMaxHidMouseReportBytes)
                actual = kXhciMaxHidMouseReportBytes;
            HidMouseInjectWithLayout(ep.buf_virt, actual, &ep.mouse_layout);
        }
        else
        {
            if (actual > 8u)
                actual = 8u;
            HidMouseInjectN(ep.buf_virt, actual);
        }
    }
    else
    {
        u32 actual = ep.ep_max_packet;
        if (residual <= actual)
            actual -= residual;
        if (actual > kXhciMaxHidNkroReportBytes)
            actual = kXhciMaxHidNkroReportBytes;
        HidKeyboardReportInject(ep, ep.buf_virt, actual);
    }

    // Re-queue a Normal TRB + ring this endpoint's doorbell. Store
    // outstanding_phys and fence before ringing the doorbell so the
    // controller observes the TRB cycle bit and HidPollEntry matches
    // the next completion.
    const u16 xfer_len = XhciSanitizeInterruptMaxPacket(ep.ep_max_packet);
    const u64 trb = (xfer_len != 0u) ? HidEnqueueNormalTrb(&ep, ep.buf_phys, xfer_len) : 0u;
    ep.outstanding_phys = trb;
    if (trb != 0)
    {
#if !defined(DUETOS_HOST_TEST)
        asm volatile("sfence" ::: "memory");
#endif
        RingDoorbell(rt, dev.slot_id, ep.ep_xhci_idx);
    }
}

// `device_gen` is the record's generation read when the completion was
// claimed. The whole hand-off runs under HidConsumerClaim:
// XhciPortDetach's TeardownDeviceState drains that claim before it frees
// the HID ring and report-buffer pages, so the report read and the TRB
// re-queue can never land in a recycled frame. A failed claim (the record
// is being torn down, or now belongs to a newer incarnation) drops the
// completion without touching the endpoint.
void HidRouteCompletion(Runtime& rt, DeviceState& dev, HidEndpoint& ep, u32 device_gen, u32 completion_code,
                        u32 residual)
{
    if (!HidConsumerClaim(dev, device_gen))
        return;
    HidRouteCompletionClaimed(rt, dev, ep, completion_code, residual);
    HidConsumerRelease(dev);
}

void WakeHidPollTask(Runtime& rt)
{
    if (&rt >= g_poll_rt && &rt < g_poll_rt + kMaxControllers)
    {
        const u32 idx = u32(&rt - g_poll_rt);
        duetos::sched::WaitQueueWakeOne(&g_poll_args[idx].wait);
    }
}

// EventRingPopRouted claim for the poll task: a Transfer Event whose
// TRB is the outstanding interrupt-IN TRB of a live HID endpoint on
// this controller. A composite device has several live interrupt-IN
// endpoints behind one slot, so the match is per-endpoint — matching
// on the device alone would deliver a gamepad's report to the keyboard
// injector. Runs under evt_lock. The endpoint state it reads
// (ready / outstanding_phys) is written by the poll task and bring-up,
// and also by XhciPortDetach on the hotplug thread with plain stores
// that are not ordered against this loop. Detach publishes `gone`
// (release) before clearing those fields and this loop checks `gone`
// (acquire) first, so the only window is a claim that reads the
// pre-detach values; HidRouteCompletion then fails HidConsumerClaim
// (gone / generation re-checked under hid_busy) and drops the report.
// The claim records the generation it matched so a record torn down and
// re-allocated in between is not mistaken for the claimed one.
struct HidClaim
{
    u32 ctrlr_idx;
    DeviceState* dev;
    HidEndpoint* ep;
    u32 device_gen;
};

bool ClaimHidCompletion(const Trb& e, void* raw)
{
    if (((e.control >> 10) & 0x3F) != kTrbTypeTransferEvent)
        return false;
    auto* claim = static_cast<HidClaim*>(raw);
    const u64 ptr = (u64(e.param_hi) << 32) | u64(e.param_lo);
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        DeviceState& dev = g_devices[i];
        // Generation first: a teardown advances it before it clears anything.
        const u32 device_gen = __atomic_load_n(&dev.device_gen, __ATOMIC_ACQUIRE);
        if (!__atomic_load_n(&dev.in_use, __ATOMIC_ACQUIRE) || XhciIsDeviceGone(dev) ||
            dev.ctrlr_idx != claim->ctrlr_idx)
            continue;
        for (u32 ei = 0; ei < dev.hid_ep_count; ++ei)
        {
            HidEndpoint& ep = dev.hid_eps[ei];
            if (!ep.ready || ep.outstanding_phys == 0 || ep.outstanding_phys != ptr)
                continue;
            claim->dev = &dev;
            claim->ep = &ep;
            claim->device_gen = device_gen;
            return true;
        }
    }
    return false;
}

void HidPollEntry(void* raw)
{
    auto* arg = static_cast<PollTaskArg*>(raw);
    Runtime& rt = *arg->rt;
    const u32 ctrlr_idx = (arg >= g_poll_args && arg < g_poll_args + kMaxControllers) ? u32(arg - g_poll_args) : 0u;
    const bool have_msix = (arg->irq_vector != 0);
    // Opt out of the hung-task detector — a HID poller in MSI-X
    // mode parks on the event-ring wait queue between USB events,
    // and on a QEMU smoke with no input devices there is nothing
    // to wake it. The per-block wait is capped at one tick below,
    // so this is belt-and-braces rather than load-bearing; it stays
    // because the detector measures from the block entry and a
    // future retune of that cap must not re-arm the false "blocked
    // > 30s" report the exemption was added for.
    ::duetos::sched::SchedExemptCurrentFromHungTask();
    for (;;)
    {
        if (XhciIsControllerGone(rt) || XhciCheckControllerGone(rt, "hid-poll"))
            break;
        // Drain every event currently available, then sleep. HID
        // interrupt-IN completions are claimed and routed here; every
        // other Transfer Event and every Command Completion is parked
        // in the side cache for its waiter (a runtime Configure
        // Endpoint / Disable Slot spinning in WaitCmdCompletion, a bulk
        // poller, a control transfer).
        for (;;)
        {
            Trb e{};
            HidClaim claim{ctrlr_idx, nullptr, nullptr, 0u};
            const EventRouteResult r = EventRingPopRouted(rt, ClaimHidCompletion, &claim, &e);
            if (r == EventRouteResult::Empty)
                break;
            if (r == EventRouteResult::Claimed)
                HidRouteCompletion(rt, *claim.dev, *claim.ep, claim.device_gen, (e.status >> 24) & 0xFF,
                                   e.status & 0x00FFFFFF);
        }
        // Recover any HID interrupt-IN Transfer Event (keyboard, mouse, or
        // gamepad) that a concurrent EP0 control transfer (e.g. HID SET_REPORT
        // rumble) drained from the shared event ring and stashed into the side
        // cache. Doing this here under the single HidPollEntry owner avoids
        // racing ring/buffer state or teardown from syscall threads.
        for (u32 i = 0; i < kMaxDevicesTotal; ++i)
        {
            if (XhciIsControllerGone(rt))
                break;
            DeviceState& dev = g_devices[i];
            const u32 device_gen = __atomic_load_n(&dev.device_gen, __ATOMIC_ACQUIRE);
            if (!__atomic_load_n(&dev.in_use, __ATOMIC_ACQUIRE) || XhciIsDeviceGone(dev) || dev.ctrlr_idx != ctrlr_idx)
                continue;
            for (u32 ei = 0; ei < dev.hid_ep_count; ++ei)
            {
                HidEndpoint& ep = dev.hid_eps[ei];
                if (!ep.ready || ep.outstanding_phys == 0)
                    continue;
                u32 code = 0;
                u32 residual = 0;
                u32 len_unused = 0;
                if (!TrbEventCacheTake(ep.outstanding_phys, &code, &residual, &len_unused))
                    continue;
                HidRouteCompletion(rt, dev, ep, device_gen, code, residual);
            }
        }
        if (have_msix)
        {
            // Block until the IRQ handler signals us. The block
            // requires interrupts disabled on entry; the scheduler
            // re-enables them across the context switch. Spurious
            // wakes are fine — the drain-loop above handles them.
            //
            // Re-check the event ring once under Cli: if an event
            // arrived between the drain loop above finding the
            // ring empty and our Cli, the handler's WakeOne
            // fired into an unparked task, and we skip the
            // deschedule entirely. If something's there we fall
            // through to the next iteration, Sti-free (the
            // scheduler's Schedule path re-enables on switch).
            //
            // That re-check is a fast path, NOT a lost-wakeup
            // guard: the event ISR runs on whichever CPU the MSI-X
            // vector is routed to, so Cli on this CPU excludes
            // nothing on SMP and a wake can still land in the
            // window between the re-check and the enqueue. The wait
            // is therefore TIMED — an untimed block would park this
            // poller forever on a live controller and silently kill
            // USB input, with the hung-task detector opted out
            // above. One tick of latency buys a free retry; the
            // drain-loop re-reads the ring either way, so the
            // return value carries nothing new. The idle cost is
            // exactly the no-MSI-X fallback below (SchedSleepTicks(1)),
            // and a real event still wakes us immediately.
            duetos::arch::Cli();
            if ((rt.evt_ring[rt.evt_idx].control & 1u) == (rt.evt_cycle & 1u))
            {
                duetos::arch::Sti();
                continue;
            }
            // TIMED, not untimed: an ISR-woken wait that misses its wake
            // would otherwise block the HID poll loop forever.
            duetos::sched::WaitQueueBlockTimeout(&arg->wait, /*ticks=*/1);
            // Resume IF state is the switching-out peer's, not ours — see the
            // note in virtio_blk.cpp:320-323. Without this the HID poll loop
            // continues with interrupts disabled.
            duetos::arch::Sti();
        }
        else
        {
            duetos::sched::SchedSleepTicks(1);
        }
    }
    // Past here this task never touches `rt` again: XhciShutdown may free
    // the rings and a later InitOne may rewrite *arg.
    __atomic_store_n(&arg->running, 0u, __ATOMIC_RELEASE);
}

bool InitOne(const HostControllerInfo& h, ControllerInfo& out)
{
    // Clear every field (including ports[] and counters) so a restarted
    // controller never inherits stale slot_ok/slot_id/hid_* state.
    ZeroBytes(&out, sizeof(out));
    out.bus = h.bus;
    out.device = h.device;
    out.function = h.function;
    out.vendor_id = h.vendor_id;
    out.device_id = h.device_id;

    const XhciControllerQuirks quirks = XhciClassifyControllerQuirks(h.vendor_id, h.device_id);
    out.quirks = quirks.flags;

    if (h.kind != HciKind::Xhci || h.mmio_virt == nullptr || h.mmio_size < 0x20)
        return false;

    // Inspect PCI BAR0 (supporting 64-bit BARs cleanly via PciReadBar).
    {
        using namespace duetos::drivers::pci;
        DeviceAddress pci_addr{};
        pci_addr.bus = h.bus;
        pci_addr.device = h.device;
        pci_addr.function = h.function;
        const Bar bar0 = PciReadBar(pci_addr, 0);
        out.bar0_is_64bit = (!bar0.is_io && bar0.size != 0u && bar0.is_64bit);

        // Safe Intel PCH companion port-routing readiness check: inspect
        // USB2PR/USB3_PSSEN only on known Intel PCH legacy-route devices and
        // only touch bits explicitly advertised in the routing mask.
        if ((quirks.flags & kXhciQuirkIntelPortRouting) != 0u &&
            XhciIsIntelLegacyPortRouteDevice(h.vendor_id, h.device_id))
        {
            const u32 usb2_mask = PciConfigRead32(pci_addr, kIntelRegUsb2Prm);
            const u32 usb2_cur = PciConfigRead32(pci_addr, kIntelRegUsb2Pr);
            u32 usb2_next = 0u;
            if (XhciComputeIntelPortRouteUpdate(usb2_cur, usb2_mask, &usb2_next))
                PciConfigWrite32(pci_addr, kIntelRegUsb2Pr, usb2_next);

            const u32 usb3_mask = PciConfigRead32(pci_addr, kIntelRegUsb3Prm);
            const u32 usb3_cur = PciConfigRead32(pci_addr, kIntelRegUsb3Pssen);
            u32 usb3_next = 0u;
            if (XhciComputeIntelPortRouteUpdate(usb3_cur, usb3_mask, &usb3_next))
                PciConfigWrite32(pci_addr, kIntelRegUsb3Pssen, usb3_next);
        }
    }

    const u64 mapped_bytes = XhciMappedMmioBytes(h.mmio_size);

    auto* mmio = static_cast<volatile u8*>(h.mmio_virt);
    const u32 cap_word = ReadMmio32(mmio, kCapHciVersion);
    u8 caplen = 0;
    if (!XhciCapLenValid(cap_word, mapped_bytes, &caplen))
    {
        arch::SerialWrite("[xhci] caplen below spec minimum, exceeds mapped BAR0, or MMIO gone, skipping\n");
        return false;
    }
    volatile u8* op = OpBase(h, caplen);

    // Read HCCPARAMS1 before touching USBCMD so we know AC64 and can run the
    // BIOS -> OS USBLEGSUP ownership handoff before HCRST (xHCI 1.2 §4.22.1).
    const u32 hcc1_early = ReadMmio32(mmio, kCapHccParams1);
    if (hcc1_early == kXhciMmioGone)
    {
        arch::SerialWrite("[xhci] HCCPARAMS1 MMIO gone, skipping\n");
        return false;
    }
    out.ac64 = XhciSupports64BitAddressing(hcc1_early);

    {
        const XhciLegSupOutcome handoff = XhciPerformBiosHandoff(
            hcc1_early, mapped_bytes, /*max_polls=*/1000u, [mmio](u64 off) -> u32 { return ReadMmio32(mmio, off); },
            [mmio](u64 off, u32 val) { WriteMmio32(mmio, off, val); }, []() { XhciBusyWaitMs(1u); });
        out.legsup_result = static_cast<u8>(handoff.result);
        if (handoff.result == XhciLegSupResult::MmioGone)
        {
            KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "MMIO vanished during USBLEGSUP handoff");
            return false;
        }
        if (handoff.result == XhciLegSupResult::TimedOutForced)
        {
            KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                         "BIOS did not release USBLEGSUP in time; forced SMI disable before HCRST",
                         static_cast<u64>(handoff.final_legsup));
        }
        else if (handoff.result == XhciLegSupResult::HandedOff)
        {
            arch::SerialWrite("[xhci] USBLEGSUP BIOS->OS handoff ok polls=");
            arch::SerialWriteHex(handoff.polls_used);
            arch::SerialWrite("\n");
        }
    }

    // Spec §4.2: stop the controller before reset (RUN/STOP=0 then
    // wait for HCH=1), then HCRST=1 and wait for it to clear and
    // for CNR=0.
    u32 cmd = ReadMmio32(op, kOpUsbCmd);
    if (cmd & kCmdRunStop)
    {
        WriteMmio32(op, kOpUsbCmd, cmd & ~kCmdRunStop);
        if (!PollUntil(op, kOpUsbSts, kStsHcHalted, kStsHcHalted, 1'000'000))
        {
            arch::SerialWrite("[xhci] timed out waiting for HCH=1 before reset\n");
            return false;
        }
    }
    WriteMmio32(op, kOpUsbCmd, ReadMmio32(op, kOpUsbCmd) | kCmdHcReset);
    // After reset both HCRST and CNR must be 0.
    if (!PollUntil(op, kOpUsbCmd, kCmdHcReset, 0, 1'000'000))
    {
        arch::SerialWrite("[xhci] HCRST never cleared\n");
        return false;
    }
    if (!PollUntil(op, kOpUsbSts, kStsCnr, 0, 1'000'000))
    {
        arch::SerialWrite("[xhci] CNR never cleared after reset\n");
        return false;
    }
    if (quirks.reset_settle_ms != 0u)
        XhciBusyWaitMs(quirks.reset_settle_ms);

    // Cache geometry the spec requires before allocating data structures.
    const u32 hcs1 = ReadMmio32(mmio, kCapHcsParams1);
    const u32 hcs2 = ReadMmio32(mmio, kCapHcsParams2);
    out.max_slots = u8(hcs1 & 0xFF);
    out.max_intrs = u16((hcs1 >> 8) & 0x7FF);
    out.max_ports = u8((hcs1 >> 24) & 0xFF);
    const u32 sp_lo = (hcs2 >> 27) & 0x1F;
    const u32 sp_hi = (hcs2 >> 21) & 0x1F;
    out.max_scratchpad = (sp_hi << 5) | sp_lo;

    constexpr u32 kMaxSupportedScratchpad = static_cast<u32>(mm::kPageSize / sizeof(u64));
    if (out.max_scratchpad > kMaxSupportedScratchpad)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "controller scratchpad count exceeds limit",
                     static_cast<u64>(out.max_scratchpad));
        return false;
    }
    if (out.max_slots == 0)
    {
        arch::SerialWrite("[xhci] controller reports max_slots=0, skipping\n");
        return false;
    }

    // Validate device-reported RTSOFF and DBOFF against the mapped BAR0 aperture
    // before mapping interrupter/doorbell pointers or allocating rings.
    const u32 rtsoff_raw = ReadMmio32(mmio, kCapRtsOff);
    u32 rtsoff = 0;
    if (!XhciRtsOffValid(rtsoff_raw, mapped_bytes, &rtsoff))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "RTSOFF exceeds mapped BAR0 aperture",
                     static_cast<u64>(rtsoff_raw));
        return false;
    }
    const u32 dboff = ReadMmio32(mmio, kCapDbOff) & ~0x3u;
    const u64 db_bytes = (static_cast<u64>(out.max_slots) + 1) * sizeof(u32);
    if (dboff < 0x20 || static_cast<u64>(dboff) > mapped_bytes || db_bytes > mapped_bytes - static_cast<u64>(dboff))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "DBOFF exceeds mapped BAR0 aperture",
                     static_cast<u64>(dboff));
        return false;
    }

    // Explicit trusted-driver legacy-identity opt-in under Strict IOMMU
    // (db:s13:01): self-reported PCI class no longer auto-grants identity at
    // boot. Only request it after BAR0, capability, handoff, and reset checks
    // succeed, before allocating/programming DMA rings.
    if (auto leg_r = ::duetos::drivers::iommu::IommuRequestLegacyIdentity(0u, h.bus, h.device, h.function, "xhci");
        !leg_r.has_value())
    {
        arch::SerialWrite("[xhci] IOMMU legacy-identity request refused, skipping\n");
        return false;
    }

    // Allocate DCBAA, command ring, event ring, ERST (enforcing AC64).
    // Record every frame onto `out` immediately so unwind_allocs frees every
    // already-allocated frame on any partial failure before RS=1 starts DMA.
    auto unwind_allocs = [&](bool free_frames)
    {
        const ControllerFrames f{out.dcbaa_phys, out.cmd_ring_phys,      out.event_ring_phys,
                                 out.erst_phys,  out.scratch_array_phys, out.scratch_buf_count};
        const u64* scratch =
            f.scratch_array_phys != 0 ? static_cast<const u64*>(mm::PhysToVirt(f.scratch_array_phys)) : nullptr;
        if (free_frames)
            (void)XhciControllerFramesForEach(f, scratch, [](u64 phys) { mm::FreeFrame(phys); });
        out.dcbaa_phys = 0;
        out.cmd_ring_phys = 0;
        out.event_ring_phys = 0;
        out.erst_phys = 0;
        out.scratch_array_phys = 0;
        out.scratch_buf_count = 0;
    };

    mm::PhysAddr dcbaa_phys = 0;
    void* dcbaa_virt = nullptr;
    if (!AllocZeroPageForAc64(out.ac64, &dcbaa_phys, &dcbaa_virt))
        return false;
    out.dcbaa_phys = dcbaa_phys;
    mm::PhysAddr cmd_phys = 0;
    void* cmd_virt = nullptr;
    if (!AllocZeroPageForAc64(out.ac64, &cmd_phys, &cmd_virt))
    {
        unwind_allocs(/*free_frames=*/true);
        return false;
    }
    out.cmd_ring_phys = cmd_phys;
    mm::PhysAddr evt_phys = 0;
    void* evt_virt = nullptr;
    if (!AllocZeroPageForAc64(out.ac64, &evt_phys, &evt_virt))
    {
        unwind_allocs(/*free_frames=*/true);
        return false;
    }
    out.event_ring_phys = evt_phys;
    mm::PhysAddr erst_phys = 0;
    void* erst_virt = nullptr;
    if (!AllocZeroPageForAc64(out.ac64, &erst_phys, &erst_virt))
    {
        unwind_allocs(/*free_frames=*/true);
        return false;
    }
    out.erst_phys = erst_phys;

    // Allocate xHCI scratchpad buffers when requested by real hardware
    // (xHCI 1.2 §4.20): DCBAA[0] points to the array of scratchpad page
    // physical addresses.
    if (out.max_scratchpad != 0u)
    {
        mm::PhysAddr sp_arr_phys = 0;
        void* sp_arr_virt = nullptr;
        if (!AllocZeroPageForAc64(out.ac64, &sp_arr_phys, &sp_arr_virt))
        {
            unwind_allocs(/*free_frames=*/true);
            return false;
        }
        auto* sp_arr = static_cast<u64*>(sp_arr_virt);
        out.scratch_array_phys = sp_arr_phys;
        for (u32 sp = 0u; sp < out.max_scratchpad; ++sp)
        {
            mm::PhysAddr buf_p = 0;
            void* buf_v = nullptr;
            if (!AllocZeroPageForAc64(out.ac64, &buf_p, &buf_v))
            {
                unwind_allocs(/*free_frames=*/true);
                return false;
            }
            sp_arr[sp] = buf_p;
            out.scratch_buf_count = sp + 1u;
        }
        static_cast<u64*>(dcbaa_virt)[0] = sp_arr_phys;
    }

    // Command ring: install a Link TRB at the last slot pointing
    // back to ring base, with Toggle Cycle = 1 so the controller
    // flips its own cycle bit when it wraps.
    auto* cmd_ring = static_cast<Trb*>(cmd_virt);
    constexpr u32 kRingSlots = mm::kPageSize / sizeof(Trb);
    Trb& link = cmd_ring[kRingSlots - 1];
    link.param_lo = u32(cmd_phys);
    link.param_hi = u32(cmd_phys >> 32);
    link.status = 0;
    // control = (TRB type << 10) | TC=1 (bit 1) | C=1 (bit 0).
    // We set the cycle bit so the link entry matches our initial
    // "producer cycle" state of 1.
    link.control = (kTrbTypeLink << 10) | (1u << 1) | 1u;

    // ERST entry 0 points at the event ring with size = ring slots.
    auto* erst = static_cast<ErstEntry*>(erst_virt);
    erst[0].ring_phys = evt_phys;
    erst[0].ring_size = kRingSlots;
    erst[0]._rsvd = 0;

    // Wire op-regs.
    // CONFIG.MaxSlotsEn = max_slots (cap-reported limit).
    WriteMmio32(op, kOpConfig, out.max_slots);
    // DCBAAP — physical base; alignment is 64 bytes, our page is
    // 4 KiB so safely aligned.
    WriteMmio64(op, kOpDcbaap, dcbaa_phys);
    // CRCR — command-ring base | bit 0 (Ring Cycle State = 1).
    // Other bits (Command Stop, Command Abort) start cleared.
    WriteMmio64(op, kOpCrcr, cmd_phys | 1u);
    // DNCTRL: enable bus-master notification for slot 0 only (default).
    WriteMmio32(op, kOpDnCtrl, 0x2);

    // Interrupter 0 lives in the runtime register set: rt_base =
    // mmio + RTSOFF; per-interrupter stride 32 B starting at +0x20.
    volatile u8* intr0 = mmio + rtsoff + 0x20;
    constexpr u64 kIntrErstSz = 0x08;                    // u32
    constexpr u64 kIntrErstBaLo = 0x10;                  // u32 (low half of u64)
    [[maybe_unused]] constexpr u64 kIntrErstBaHi = 0x14; // high half; paired WriteMmio64 writes both
    constexpr u64 kIntrErdpLo = 0x18;                    // u64
    WriteMmio32(intr0, kIntrErstSz, 1);
    // ERDP must be written BEFORE ERSTBA per spec §4.9.4.
    WriteMmio64(intr0, kIntrErdpLo, evt_phys);
    WriteMmio64(intr0, kIntrErstBaLo, erst_phys);

    // Start the controller. RS=1, then wait for HCH=0.
    WriteMmio32(op, kOpUsbCmd, ReadMmio32(op, kOpUsbCmd) | kCmdRunStop);
    if (!PollUntil(op, kOpUsbSts, kStsHcHalted, 0, 1'000'000))
    {
        arch::SerialWrite("[xhci] HCH never cleared after RS=1\n");
        WriteMmio32(op, kOpUsbCmd, ReadMmio32(op, kOpUsbCmd) & ~kCmdRunStop);
        const bool halted_now = PollUntil(op, kOpUsbSts, kStsHcHalted, kStsHcHalted, 100'000);
        if (halted_now)
        {
            WriteMmio64(op, kOpDcbaap, 0);
            WriteMmio64(op, kOpCrcr, 0);
            WriteMmio32(intr0, kIntrErstSz, 0);
            WriteMmio64(intr0, kIntrErdpLo, 0);
            WriteMmio64(intr0, kIntrErstBaLo, 0);
        }
        unwind_allocs(/*free_frames=*/halted_now);
        return false;
    }
    out.init_ok = true;

    // Pack the ring / doorbell / interrupter state into a Runtime
    // so helpers (SubmitCmd, WaitCmdCompletion, WaitEvent) don't
    // have to close over lambdas. Context-size bit governs whether
    // device / input contexts are 32 or 64 bytes per element.
    constexpr u32 kRingSlotsLocal = mm::kPageSize / sizeof(Trb);
    const u32 hcc1 = ReadMmio32(mmio, kCapHccParams1);

    Runtime rt{};
    rt.mmio = mmio;
    rt.op = op;
    rt.intr0 = intr0;
    rt.db_base = reinterpret_cast<volatile u32*>(mmio + dboff);
    rt.cmd_ring = cmd_ring;
    rt.cmd_phys = cmd_phys;
    rt.cmd_slots = kRingSlotsLocal;
    rt.cmd_idx = 0;
    rt.cmd_cycle = 1;
    rt.evt_ring = static_cast<Trb*>(evt_virt);
    rt.evt_phys = evt_phys;
    rt.evt_slots = kRingSlotsLocal;
    rt.evt_idx = 0;
    rt.evt_cycle = 1;
    rt.dcbaa = static_cast<u64*>(dcbaa_virt);
    rt.ctx_bytes = (hcc1 & kHccParams1Csz) ? 64 : 32;
    rt.max_slots = out.max_slots;
    rt.ac64 = out.ac64;
    rt.quirks = out.quirks;
    rt.info = &out;
    out.context_bytes = rt.ctx_bytes;

    // NoOp roundtrip — proves the submit/complete plumbing works
    // before we issue commands that allocate state on the controller.
    {
        const u64 noop_phys = SubmitCmd(rt, kTrbTypeNoOp, 0, 0, 0, 0);
        u32 status = 0;
        u8 slot = 0;
        out.noop_ok = (noop_phys != 0) && WaitCmdCompletion(rt, noop_phys, &status, &slot);
    }

    arch::SerialWrite("[xhci] init pci=");
    arch::SerialWriteHex(h.bus);
    arch::SerialWrite(":");
    arch::SerialWriteHex(h.device);
    arch::SerialWrite(".");
    arch::SerialWriteHex(h.function);
    arch::SerialWrite(" max_slots=");
    arch::SerialWriteHex(out.max_slots);
    arch::SerialWrite(" max_ports=");
    arch::SerialWriteHex(out.max_ports);
    arch::SerialWrite(" max_intrs=");
    arch::SerialWriteHex(out.max_intrs);
    arch::SerialWrite(" dcbaa=");
    arch::SerialWriteHex(out.dcbaa_phys);
    arch::SerialWrite(" cmd_ring=");
    arch::SerialWriteHex(out.cmd_ring_phys);
    arch::SerialWrite(" event_ring=");
    arch::SerialWriteHex(out.event_ring_phys);
    arch::SerialWrite("\n");
    arch::SerialWrite(out.noop_ok ? "[xhci] NoOp roundtrip PASS\n"
                                  : "[xhci] NoOp roundtrip FAIL — no Command Completion event\n");

    if (!out.noop_ok)
        return true;

    // Assert PORTSC.PP (Port Power, bit 9) on any cold bare-metal ports and
    // wait once for VBUS stabilization before scanning or resetting ports.
    out.ports_connected = 0;
    out.slots_enabled = 0;
    const u8 ports_to_scan = (out.max_ports < kMaxXhciPortsPerController) ? out.max_ports : kMaxXhciPortsPerController;
    bool powered_any_port = false;
    for (u8 i = 0; i < ports_to_scan; ++i)
    {
        const u64 portsc_off = 0x400 + u64(i) * 0x10;
        if (static_cast<u64>(caplen) + portsc_off + sizeof(u32) > mapped_bytes)
            break;
        const u32 ps = ReadMmio32(op, portsc_off);
        if (ps != kXhciMmioGone && !XhciPortIsPowered(ps))
        {
            WriteMmio32(op, portsc_off, XhciPortScAssertPowerValue(ps));
            powered_any_port = true;
        }
    }
    if (powered_any_port)
        XhciBusyWaitMs(quirks.port_power_settle_ms);

    // Walk PORTSC for every port. Per-port PORTSC starts at
    // opbase + 0x400 + (port_idx * 0x10). For each connected port (or
    // SuperSpeed port stuck in Inactive/Compliance), reset with WPR fallback,
    // wait for PED=1, then issue Enable Slot Command.
    for (u8 i = 0; i < ports_to_scan; ++i)
    {
        const u64 portsc_off = 0x400 + u64(i) * 0x10;
        if (static_cast<u64>(caplen) + portsc_off + sizeof(u32) > mapped_bytes)
        {
            KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "PORTSC offset exceeds mapped BAR0",
                         portsc_off);
            break;
        }
        u32 portsc = ReadMmio32(op, portsc_off);
        PortRecord& rec = out.ports[i];
        rec.port_num = u8(i + 1);
        rec.connected = (portsc & kPortScCcs) != 0;
        rec.portsc_at_scan = portsc;
        rec.speed = XhciPortSpeed(portsc);
        const bool initially_connected = rec.connected;
        const bool needs_recovery = XhciPortNeedsWarmReset(portsc, /*normal_reset_failed=*/false);
        if (!initially_connected && !needs_recovery)
            continue;
        if (initially_connected)
            ++out.ports_connected;

        bool used_wpr = false;
        rec.reset_ok = ResetRootPortWithWarmFallback(rt, portsc_off, &portsc, &used_wpr);
        rec.portsc_at_scan = portsc;
        rec.connected = (portsc != kXhciMmioGone) && ((portsc & kPortScCcs) != 0u);
        rec.speed = (portsc != kXhciMmioGone) ? XhciPortSpeed(portsc) : 0u;
        if (used_wpr && rec.reset_ok)
        {
            arch::SerialWrite("[xhci]   port ");
            arch::SerialWriteHex(rec.port_num);
            arch::SerialWrite(" recovered via USB3 Warm Port Reset (WPR)\n");
        }
        if (!initially_connected && rec.connected)
            ++out.ports_connected;
        if (!rec.reset_ok)
        {
            arch::SerialWrite("[xhci]   port ");
            arch::SerialWriteHex(rec.port_num);
            arch::SerialWrite(" connected but PED never set after reset\n");
            continue;
        }

        // Send Enable Slot Command. param_lo/hi/status all zero.
        const u64 cmd_p = SubmitCmd(rt, kTrbTypeEnableSlot, 0, 0, 0, 0);
        u32 cs = 0;
        u8 slot_id = 0;
        if (cmd_p != 0 && WaitCmdCompletion(rt, cmd_p, &cs, &slot_id))
        {
            const u32 code = (cs >> 24) & 0xFF;
            if (code == kCompletionCodeSuccess && slot_id != 0 && slot_id <= out.max_slots)
            {
                rec.slot_ok = true;
                rec.slot_id = slot_id;
                ++out.slots_enabled;
            }
            else
            {
                arch::SerialWrite("[xhci]   port ");
                arch::SerialWriteHex(rec.port_num);
                arch::SerialWrite(" Enable Slot completed with code=");
                arch::SerialWriteHex(code);
                arch::SerialWrite("\n");
            }
        }
        else
        {
            arch::SerialWrite("[xhci]   port ");
            arch::SerialWriteHex(rec.port_num);
            arch::SerialWrite(" Enable Slot timed out\n");
        }

        arch::SerialWrite("[xhci]   port ");
        arch::SerialWriteHex(rec.port_num);
        arch::SerialWrite(" connected speed=");
        arch::SerialWriteHex(rec.speed);
        arch::SerialWrite(rec.slot_ok ? " slot_id=" : " slot=fail");
        if (rec.slot_ok)
            arch::SerialWriteHex(rec.slot_id);
        arch::SerialWrite("\n");
    }
    arch::SerialWrite("[xhci] port scan: connected=");
    arch::SerialWriteHex(out.ports_connected);
    arch::SerialWrite(" slots_enabled=");
    arch::SerialWriteHex(out.slots_enabled);
    arch::SerialWrite("\n");

    // Enumerate every successfully-enabled slot: assign a USB
    // address, then read its 18-byte device descriptor. Each
    // success bumps the matching counter on ControllerInfo so the
    // boot log has a one-shot "devices online" signal.
    for (u8 i = 0; i < ports_to_scan; ++i)
    {
        PortRecord& rec = out.ports[i];
        if (!rec.slot_ok)
            continue;
        if (!AddressDevice(rt, rec))
            continue;
        ++out.devices_addressed;
        if (!FetchDeviceDescriptor(rt, rec))
            continue;
        ++out.descriptors_fetched;
        arch::SerialWrite("[xhci]   device port=");
        arch::SerialWriteHex(rec.port_num);
        arch::SerialWrite(" slot=");
        arch::SerialWriteHex(rec.slot_id);
        arch::SerialWrite(" vid=");
        arch::SerialWriteHex(rec.vendor_id);
        arch::SerialWrite(" pid=");
        arch::SerialWriteHex(rec.product_id);
        arch::SerialWrite(" class=");
        arch::SerialWriteHex(rec.device_class);
        arch::SerialWrite("/");
        arch::SerialWriteHex(rec.device_subclass);
        arch::SerialWrite("/");
        arch::SerialWriteHex(rec.device_protocol);
        arch::SerialWrite(" mps0=");
        arch::SerialWriteHex(rec.max_packet_size_0);
        arch::SerialWrite("\n");

        // Pull down the configuration descriptor tree and walk it
        // for a HID Boot Keyboard interface. Failure here isn't
        // fatal for the port — some devices might not respond to
        // GET_DESCRIPTOR(Config) at this point on real hardware —
        // so we log + continue.
        if (FetchAndParseConfig(rt, rec))
        {
            ++out.configs_parsed;
        }
        if (rec.msc_present)
        {
            ++out.msc_devices_found;
            arch::SerialWrite("[xhci]   USB-MSC-BBB ready port=");
            arch::SerialWriteHex(rec.port_num);
            arch::SerialWrite(" slot=");
            arch::SerialWriteHex(rec.slot_id);
            arch::SerialWrite(" in=");
            arch::SerialWriteHex(rec.msc_bulk_in_ep);
            arch::SerialWrite(" out=");
            arch::SerialWriteHex(rec.msc_bulk_out_ep);
            arch::SerialWrite("\n");
        }
        // Bounded USB Hub cascade (depth 1..2): on real AM5/Intel boards,
        // keyboards, mice, and USB sticks routinely sit behind internal or
        // external USB 2.0/3.0 hubs.
        if (rec.device_class == kIfaceClassHub)
        {
            ++out.hubs_enumerated;
            EnumerateHubDownstream(rt, out, rec, DeviceForControllerSlot(ControllerIndexOf(rt), rec.slot_id),
                                   /*depth=*/0u);
            continue;
        }
        // Bring up EVERY claimed HID interface on this port, not just
        // the first. A composite gaming keyboard enumerates its
        // consumer-control interface ahead of its boot keyboard; a
        // first-match loop would leave the keyboard dark.
        if (rec.hid_ifaces_dropped != 0)
        {
            KLOG_WARN_V("drivers/usb/xhci", "HID interfaces past the per-port cap were not bound",
                        rec.hid_ifaces_dropped);
            arch::SerialWrite("[xhci]   HID interfaces over cap dropped=");
            arch::SerialWriteHex(rec.hid_ifaces_dropped);
            arch::SerialWrite(" port=");
            arch::SerialWriteHex(rec.port_num);
            arch::SerialWrite("\n");
        }
        for (u8 f = 0; f < rec.hid_iface_count; ++f)
        {
            HidInterfaceRecord& iface = rec.hid_ifaces[f];
            const bool is_pad = (iface.kind == HidIfaceKind::GamepadCandidate);
            const char* kind_tag = is_pad                                  ? "HID-GAMEPAD-CANDIDATE"
                                   : iface.kind == HidIfaceKind::BootMouse ? "HID-BOOT-MOUSE"
                                                                           : "HID-BOOT-KEYBOARD";
            switch (iface.kind)
            {
            case HidIfaceKind::BootKeyboard:
                ++out.hid_keyboards_found;
                break;
            case HidIfaceKind::BootMouse:
                ++out.hid_mice_found;
                break;
            case HidIfaceKind::GamepadCandidate:
                ++out.hid_gamepads_found;
                break;
            case HidIfaceKind::None:
                continue;
            }
            arch::SerialWrite("[xhci]   ");
            arch::SerialWrite(kind_tag);
            arch::SerialWrite(" port=");
            arch::SerialWriteHex(rec.port_num);
            arch::SerialWrite(" iface=");
            arch::SerialWriteHex(iface.interface_num);
            arch::SerialWrite(" ep=");
            arch::SerialWriteHex(iface.ep_addr);
            arch::SerialWrite(" mps=");
            arch::SerialWriteHex(iface.ep_max_packet);
            arch::SerialWrite(" interval=");
            arch::SerialWriteHex(iface.ep_interval);
            arch::SerialWrite(" config=");
            arch::SerialWriteHex(rec.hid_config_value);
            arch::SerialWrite("\n");

            const bool bound = is_pad ? BringUpHidGamepad(rt, rec, iface) : BringUpHidKeyboard(rt, rec, iface);
            if (!bound)
                continue;
            switch (iface.kind)
            {
            case HidIfaceKind::BootKeyboard:
                ++out.hid_keyboards_bound;
                break;
            case HidIfaceKind::BootMouse:
                ++out.hid_mice_bound;
                break;
            case HidIfaceKind::GamepadCandidate:
                ++out.hid_gamepads_bound;
                break;
            case HidIfaceKind::None:
                break;
            }
            arch::SerialWrite("[xhci]   ");
            arch::SerialWrite(kind_tag);
            arch::SerialWrite(" bound; polling task will pick up slot=");
            arch::SerialWriteHex(rec.slot_id);
            arch::SerialWrite("\n");
        }
    }
    arch::SerialWrite("[xhci] enumeration: addressed=");
    arch::SerialWriteHex(out.devices_addressed);
    arch::SerialWrite(" descriptors=");
    arch::SerialWriteHex(out.descriptors_fetched);
    arch::SerialWrite(" configs=");
    arch::SerialWriteHex(out.configs_parsed);
    arch::SerialWrite(" kbd-found=");
    arch::SerialWriteHex(out.hid_keyboards_found);
    arch::SerialWrite(" kbd-bound=");
    arch::SerialWriteHex(out.hid_keyboards_bound);
    arch::SerialWrite(" mouse-found=");
    arch::SerialWriteHex(out.hid_mice_found);
    arch::SerialWrite(" mouse-bound=");
    arch::SerialWriteHex(out.hid_mice_bound);
    arch::SerialWrite(" pad-found=");
    arch::SerialWriteHex(out.hid_gamepads_found);
    arch::SerialWrite(" pad-bound=");
    arch::SerialWriteHex(out.hid_gamepads_bound);
    arch::SerialWrite("\n");

    // Always publish this controller's Runtime into g_poll_rt so
    // that public APIs (XhciControlIn / XhciBulkSubmit) can reach
    // the event + command rings even when no HID device drove a
    // task spawn. Without this, a USB-net-only board leaves
    // g_poll_rt[idx] zeroed and every user-issued transfer's
    // WaitEvent polls a nullptr ring + times out.
    {
        const u32 idx_any = u32(&out - g_controllers);
        if (idx_any < kMaxControllers)
            g_poll_rt[idx_any] = rt;
    }

    // Spawn the per-controller event-ring consumer for EVERY
    // initialised controller, not only those with a HID device at
    // boot: bulk / interrupt waiters (USB Ethernet, Bluetooth) only
    // read the side cache, so a controller without this task would
    // see their completions only while some control transfer happened
    // to drain the ring, and a HID device hot-plugged later would
    // never be serviced. The Runtime struct lives in our stack frame
    // here; it was copied into file-scope storage above so the task's
    // entry point has a stable pointer past this function's return.
    // We also try to bind MSI-X interrupter 0 here so the task can
    // block on a wait queue the IRQ handler signals instead of
    // polling at tick cadence — order matters, the task has to see
    // the final irq_vector when it first runs.
    {
        const u32 idx = u32(&out - g_controllers);
        if (idx < kMaxControllers)
        {
            // g_poll_rt[idx] is already populated by the
            // unconditional publish above — just wire the arg.
            g_poll_args[idx].rt = &g_poll_rt[idx];
            g_poll_args[idx].info = &out;
            g_poll_args[idx].wait = {};
            g_poll_args[idx].irq_vector = 0;

            u8 bound_vec = 0;
            if (XhciBindMsix(g_poll_rt[idx], h, idx, &bound_vec))
            {
                g_poll_args[idx].irq_vector = bound_vec;
                arch::SerialWrite("[xhci] MSI-X bound ctrlr=");
                arch::SerialWriteHex(idx);
                arch::SerialWrite(" vector=");
                arch::SerialWriteHex(bound_vec);
                arch::SerialWrite("\n");
            }
            else
            {
                arch::SerialWrite("[xhci] MSI-X unavailable ctrlr=");
                arch::SerialWriteHex(idx);
                arch::SerialWrite(" — falling back to tick-cadence polling\n");
            }

            g_hid_recover_fn = WakeHidPollTask;
            __atomic_store_n(&g_poll_args[idx].running, 1u, __ATOMIC_RELEASE);
            if (!duetos::sched::SchedCreate(HidPollEntry, &g_poll_args[idx], "xhci-hid-poll").created)
                __atomic_store_n(&g_poll_args[idx].running, 0u, __ATOMIC_RELEASE);
            if (UsbAudioPrimarySlot() != 0u)
                UsbAudioIsochStartDrainTask();
            XhciEnumerationFinished(idx, /*port_num=*/0u);
        }
    }

    return true;
}

// -------------------------------------------------------------------
// USB-net class-driver primitives. Exposed via xhci.h. These are the
// minimal slice of xHCI needed by a Bulk-In / Bulk-Out USB class
// driver (CDC-ECM, RTL8150, AX88xxx, ...). They thunk into the
// internal helpers above and return bool / out-params instead of
// Result<> to keep the cross-driver surface narrow.
// -------------------------------------------------------------------


} // namespace


void XhciSurpriseRemovalSelfTest()
{
    const bool ok = !XhciStatusGone(0) && !XhciStatusGone(kStsHcHalted) && XhciStatusGone(kXhciMmioGone) &&
                    XhciStatusGone(kXhciUsbStsHse) && XhciStatusGone(kXhciUsbStsHce) &&
                    !XhciPortDeviceGone(kPortScCcs | kPortScPed) && XhciPortDeviceGone(0) &&
                    XhciPortDeviceGone(kXhciMmioGone);
    if (!ok)
    {
        arch::SerialWrite("[xhci] self-test FAILED: surprise-removal predicate misclassified\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x74C1u);
    }
    else
    {
        arch::SerialWrite("[xhci-selftest] PASS (surprise-removal predicate)\n");
    }
}

void XhciHealthPoll()
{
    for (u32 i = 0; i < g_controller_count; ++i)
    {
        if (!g_controllers[i].init_ok)
            continue;
        Runtime& rt = g_poll_rt[i];
        if (XhciIsControllerGone(rt) || rt.op == nullptr)
            continue;
        if (XhciCheckControllerGone(rt, "poll"))
            continue;
        for (u32 d = 0; d < kMaxDevicesTotal; ++d)
        {
            const u32 gen = __atomic_load_n(&g_devices[d].device_gen, __ATOMIC_ACQUIRE);
            DeviceOpScope pin(DeviceOpAcquireByToken(XhciMakeDeviceToken(d, gen)));
            DeviceState* dev = pin.Get();
            if (dev == nullptr || dev->ctrlr_idx != i || dev->port_num == 0)
                continue;
            const u64 portsc_off = 0x400 + u64(dev->port_num - 1) * 0x10;
            const u32 portsc = ReadMmio32(rt.op, portsc_off);
            if (portsc == kXhciMmioGone)
            {
                XhciMarkControllerGone(rt, portsc, "poll-portsc");
                break;
            }
            if (XhciPortDeviceGone(portsc))
                XhciMarkDeviceGone(*dev, portsc, "poll");
        }
    }
}

namespace
{

void XhciInitLocked()
{
    if (g_init_done)
        return;
    g_init_done = true;
    // One xhci-reset task per boot (survives restarts): it turns a failed
    // Disable Slot into a bounded whole-driver restart.
    static bool s_reset_task_spawned = false;
    if (!s_reset_task_spawned)
        s_reset_task_spawned = duetos::sched::SchedCreate(XhciResetEntry, nullptr, "xhci-reset").created;

    const u64 n = HostControllerCount();
    u32 brought_up = 0;
    for (u64 i = 0; i < n && g_controller_count < kMaxControllers; ++i)
    {
        const HostControllerInfo& h = HostController(i);
        if (h.kind != HciKind::Xhci)
            continue;
        u32 rt_slot = kMaxControllers;
        u32 next_count = g_controller_count;
        if (!g_ctrlr_quarantine.AllocateRuntimeSlotForPci(h.bus, h.device, h.function, &next_count, &rt_slot))
            continue;
        ControllerInfo& slot = g_controllers[rt_slot];
        if (InitOne(h, slot))
        {
            g_controller_count = rt_slot + 1u;
            ++brought_up;
        }
    }
    if (brought_up == 0)
    {
        arch::SerialWrite("[xhci] no controllers brought up\n");
    }
    else
    {
        arch::SerialWrite("[xhci] controllers brought up: ");
        arch::SerialWriteHex(brought_up);
        arch::SerialWrite("\n");
    }
}

::duetos::core::Result<void> XhciShutdownLocked()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    // For each live controller: clear RUN/STOP, wait for HCH=1,
    // write CRCR / DCBAAP / ERSTBA to 0 so the hardware forgets
    // our ring addresses. Per-device pages (contexts, transfer rings,
    // class buffers) and the controller-wide frames InitOne recorded
    // (DCBAA, command ring, event ring + ERST, scratchpad array and
    // buffers) are freed below for a controller that latched HCH and
    // whose poll task exited, and quarantined otherwise.
    const u32 shut_count = g_controller_count;
    bool any_stuck = false;
    bool halted[kMaxControllers] = {};
    bool had_live_ctrlr[kMaxControllers] = {};
    for (u32 i = 0; i < shut_count && i < kMaxControllers; ++i)
    {
        if (g_ctrlr_quarantine.IsRuntimeQuarantined(i))
            continue;
        ControllerInfo& c = g_controllers[i];
        if (!c.init_ok)
            continue;
        had_live_ctrlr[i] = true;
        if (XhciIsControllerGone(g_poll_rt[i]))
        {
            had_live_ctrlr[i] = false;
            c.init_ok = false;
            c.noop_ok = false;
            continue;
        }
        const u64 pci_n = HostControllerCount();
        volatile u8* mmio = nullptr;
        u64 mmio_size = 0;
        for (u64 k = 0; k < pci_n; ++k)
        {
            const HostControllerInfo& h = HostController(k);
            if (h.bus == c.bus && h.device == c.device && h.function == c.function && h.mmio_virt != nullptr)
            {
                mmio = static_cast<volatile u8*>(h.mmio_virt);
                mmio_size = h.mmio_size;
                break;
            }
        }
        if (mmio == nullptr || mmio_size < kXhciCapHeaderBytes)
        {
            any_stuck = true;
            c.init_ok = false;
            c.noop_ok = false;
            continue;
        }
        const u64 mapped_bytes = XhciMappedMmioBytes(mmio_size);
        const u32 cap_word = ReadMmio32(mmio, kCapHciVersion);
        if (cap_word == kXhciMmioGone)
        {
            XhciMarkControllerGone(g_poll_rt[i], cap_word, "shutdown-cap");
            had_live_ctrlr[i] = false;
            c.init_ok = false;
            c.noop_ok = false;
            continue;
        }
        u8 caplen = 0;
        if (!XhciCapLenValid(cap_word, mapped_bytes, &caplen))
        {
            KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                         "shutdown: caplen invalid or exceeds mapped BAR0", static_cast<u64>(cap_word));
            any_stuck = true;
            c.init_ok = false;
            c.noop_ok = false;
            continue;
        }
        volatile u8* op = mmio + caplen;
        const u32 cmd = ReadMmio32(op, kOpUsbCmd);
        if (cmd == kXhciMmioGone)
        {
            XhciMarkControllerGone(g_poll_rt[i], cmd, "shutdown-cmd");
            any_stuck = true;
            c.init_ok = false;
            c.noop_ok = false;
            continue;
        }
        WriteMmio32(op, kOpUsbCmd, cmd & ~kCmdRunStop);
        if (!PollUntil(op, kOpUsbSts, kStsHcHalted, kStsHcHalted, 1'000'000))
        {
            arch::SerialWrite("[xhci] shutdown: HCH never set on pci=");
            arch::SerialWriteHex(c.bus);
            arch::SerialWrite(":");
            arch::SerialWriteHex(c.device);
            arch::SerialWrite(".");
            arch::SerialWriteHex(c.function);
            arch::SerialWrite("\n");
            any_stuck = true;
            continue;
        }
        WriteMmio64(op, kOpDcbaap, 0);
        WriteMmio64(op, kOpCrcr, 0);
        const u32 rtsoff_raw = ReadMmio32(mmio, kCapRtsOff);
        u32 rtsoff = 0;
        if (!XhciRtsOffValid(rtsoff_raw, mapped_bytes, &rtsoff))
        {
            if (rtsoff_raw == kXhciMmioGone)
                XhciMarkControllerGone(g_poll_rt[i], rtsoff_raw, "shutdown-rtsoff");
            KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                         "shutdown: RTSOFF invalid or MMIO gone, aborting intr0 reset", static_cast<u64>(rtsoff_raw));
            any_stuck = true;
            c.init_ok = false;
            c.noop_ok = false;
            continue;
        }
        volatile u8* intr0 = mmio + rtsoff + 0x20;
        WriteMmio32(intr0, /*kIntrErstSz=*/0x08, 0);
        WriteMmio64(intr0, /*kIntrErdp=*/0x18, 0);
        WriteMmio64(intr0, /*kIntrErstBa=*/0x10, 0);
        halted[i] = true;
        c.init_ok = false;
        c.noop_ok = false;
    }
    g_hid_recover_fn = nullptr;
    for (u32 i = 0; i < kMaxControllers; ++i)
    {
        if (g_ctrlr_quarantine.IsRuntimeQuarantined(i))
            continue;
        __atomic_store_n(&g_poll_rt[i].gone, true, __ATOMIC_RELEASE);
        duetos::sched::WaitQueueWakeOne(&g_poll_args[i].wait);
    }
    constexpr u32 kPollExitWaitTicks = 200; // 2 s
    bool poll_stuck[kMaxControllers] = {};
    for (u32 i = 0; i < kMaxControllers; ++i)
    {
        if (g_ctrlr_quarantine.IsRuntimeQuarantined(i))
            continue;
        u32 waited = 0;
        while (__atomic_load_n(&g_poll_args[i].running, __ATOMIC_ACQUIRE) != 0u && waited < kPollExitWaitTicks)
        {
            duetos::sched::WaitQueueWakeOne(&g_poll_args[i].wait);
            duetos::sched::SchedSleepTicks(1);
            ++waited;
        }
        poll_stuck[i] = __atomic_load_n(&g_poll_args[i].running, __ATOMIC_ACQUIRE) != 0u;
        if (poll_stuck[i])
        {
            KLOG_WARN_V("drivers/usb/xhci", "shutdown: event poll task did not exit, ctrlr", i);
            any_stuck = true;
        }
    }
    XhciResetHotplugPrimed();
    g_controller_count = 0;
    g_init_done = false;
    bool dev_stuck[kMaxControllers] = {};
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        DeviceState& dev = g_devices[i];
        const u8 dev_ctrlr = dev.ctrlr_idx;
        if (dev_ctrlr < kMaxControllers && g_ctrlr_quarantine.IsRuntimeQuarantined(dev_ctrlr))
            continue;
        if (IsDeviceDrainQuarantined(dev))
        {
            const bool dma_released = dev_ctrlr < kMaxControllers && halted[dev_ctrlr] && !poll_stuck[dev_ctrlr];
            u64 saved_token = 0u;
            if (!TryReclaimDrainQuarantinedDevice(dev, dma_released, /*keep_gone=*/true, &saved_token))
            {
                if (dev_ctrlr < kMaxControllers)
                    dev_stuck[dev_ctrlr] = true;
                any_stuck = true;
            }
            else if (saved_token != 0u)
            {
                // Deliver the exact pre-bump token that was quarantined at
                // detach time so class drivers can reclaim their quarantined
                // DMA slots once controller DMA release is proven.
                (void)CdcEcmDetachDevice(saved_token, dma_released);
                (void)RndisDetachDevice(saved_token, dma_released);
                (void)BtusbDetachDevice(saved_token, dma_released);
                (void)UsbAudioIsochDetachDevice(saved_token, dma_released);
                (void)::duetos::drivers::usb::msc::MscDetachDevice(saved_token, dma_released);
            }
            continue;
        }
        if (!__atomic_load_n(&dev.in_use, __ATOMIC_ACQUIRE))
        {
            if (!ResetDeviceState(dev, /*keep_gone=*/true))
            {
                if (dev_ctrlr < kMaxControllers)
                    dev_stuck[dev_ctrlr] = true;
                any_stuck = true;
            }
            continue;
        }
        for (u32 e = 0; e < dev.hid_ep_count && e < kMaxHidInterfacesPerPort; ++e)
        {
            if (dev.hid_eps[e].is_gamepad)
                duetos::drivers::input::GamepadDisconnect(dev.hid_eps[e].gamepad_slot);
        }
        const u64 device_token = XhciMakeDeviceToken(i, __atomic_load_n(&dev.device_gen, __ATOMIC_ACQUIRE));
        const bool dma_released = dev_ctrlr < kMaxControllers && halted[dev_ctrlr] && !poll_stuck[dev_ctrlr];
        __atomic_store_n(&dev.gone, true, __ATOMIC_RELEASE);
        if (dev.slot_id != 0u)
            (void)UsbAudioDetachSlot(dev.slot_id);
        (void)CdcEcmDetachDevice(device_token, dma_released);
        (void)RndisDetachDevice(device_token, dma_released);
        (void)BtusbDetachDevice(device_token, dma_released);
        (void)UsbAudioIsochDetachDevice(device_token, dma_released);
        (void)::duetos::drivers::usb::msc::MscDetachDevice(device_token, dma_released);
        if (!TeardownDeviceState(dev, dma_released, /*keep_gone=*/true))
        {
            if (dev_ctrlr < kMaxControllers)
                dev_stuck[dev_ctrlr] = true;
            any_stuck = true;
        }
    }
    g_device_count = 0;
    mm::FrameAllocatorDrainPools();
    const u64 free_before = mm::FreeFramesCount();
    g_last_shutdown_freed_xor = 0;
    g_last_shutdown_freed_sum = 0;
    g_last_shutdown_freed_stored = 0;
    u32 frames_freed = 0;
    for (u32 i = 0; i < shut_count && i < kMaxControllers; ++i)
    {
        if (g_ctrlr_quarantine.IsRuntimeQuarantined(i))
            continue;
        const bool rt_stuck = poll_stuck[i] || dev_stuck[i] || (had_live_ctrlr[i] && !halted[i]);
        if (rt_stuck)
        {
            g_controllers[i].init_ok = false;
            g_controllers[i].noop_ok = false;
            g_ctrlr_quarantine.QuarantineSlot(i, g_controllers[i].bus, g_controllers[i].device,
                                              g_controllers[i].function);
        }
        const bool free_frames = halted[i] && !rt_stuck;
        const u32 n = ReleaseControllerFrames(g_controllers[i], g_poll_rt[i], free_frames, rt_stuck);
        if (free_frames)
            frames_freed += n;
    }
    mm::FrameAllocatorDrainPools();
    const u64 free_after = mm::FreeFramesCount();
    g_last_shutdown_frames_freed = frames_freed;
    g_last_shutdown_allocator_delta = (free_after > free_before) ? (free_after - free_before) : 0u;
    arch::SerialWrite(any_stuck ? "[xhci] shutdown partial (some controllers wouldn't halt)\n"
                                : "[xhci] shutdown ok — all controllers quiesced\n");
    if (any_stuck)
        return Err{ErrorCode::BadState};
    return {};
}

} // namespace

namespace internal
{

void XhciLifeLockAcquire()
{
    ::duetos::sync::AdaptiveMutexLock(g_xhci_life_mutex);
}

void XhciLifeLockRelease()
{
    ::duetos::sync::AdaptiveMutexUnlock(g_xhci_life_mutex);
}

} // namespace internal

namespace
{

void RunBootSelfTestsOnce()
{
    static bool s_tested = false;
    if (s_tested)
        return;
    s_tested = true;
    XhciDescriptorSelfTest();
    XhciSurpriseRemovalSelfTest();
    eprecover::SelfTest();
}

} // namespace

void XhciInit()
{
    KLOG_TRACE_SCOPE("drivers/usb/xhci", "XhciInit");
    RunBootSelfTestsOnce();
    XhciLifeLock life;
    XhciInitLocked();
}

::duetos::core::Result<void> XhciShutdown()
{
    KLOG_TRACE_SCOPE("drivers/usb/xhci", "XhciShutdown");
    XhciLifeLock life;
    return XhciShutdownLocked();
}

void XhciRestartFrameSelfTest()
{
    u32 recorded = 0;
    u64 recorded_xor = 0;
    u64 recorded_sum = 0;
    u32 recorded_stored = 0;
    bool restarted = false;
    u32 freed = 0;
    u64 alloc_delta = 0;
    bool identities_match = false;
    u32 controllers_after = 0;
    {
        // Hold XhciLifeLock across the entire snapshot -> shutdown -> init ->
        // accounting check so no competing XhciRestart / xhci-reset request
        // can interleave and corrupt the recorded/freed frame sets.
        XhciLifeLock life;
        for (u32 i = 0; i < g_controller_count && i < kMaxControllers; ++i)
        {
            if (g_ctrlr_quarantine.IsRuntimeQuarantined(i))
                continue;
            const ControllerInfo& c = g_controllers[i];
            const ControllerFrames f{c.dcbaa_phys, c.cmd_ring_phys,      c.event_ring_phys,
                                     c.erst_phys,  c.scratch_array_phys, c.scratch_buf_count};
            const u64* scratch =
                f.scratch_array_phys != 0 ? static_cast<const u64*>(mm::PhysToVirt(f.scratch_array_phys)) : nullptr;
            recorded += XhciControllerFramesForEach(f, scratch,
                                                    [&](u64 phys)
                                                    {
                                                        recorded_xor ^= phys;
                                                        recorded_sum += phys;
                                                        if (recorded_stored < kShutdownFreedTrackCap)
                                                            g_restart_selftest_recorded_phys[recorded_stored++] = phys;
                                                    });
        }
        if (recorded == 0 || recorded > kShutdownFreedTrackCap)
        {
            arch::SerialLineGuard line;
            arch::SerialWrite(recorded == 0
                                  ? "[xhci-restart-selftest] FAIL (no controller-wide frames recorded)\n"
                                  : "[xhci-restart-selftest] FAIL (controller frames exceed exact track cap)\n");
            KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x74C5u);
            return;
        }
        const bool shut_ok = XhciShutdownLocked().has_value();
        XhciInitLocked();
        restarted = shut_ok;
        freed = g_last_shutdown_frames_freed;
        alloc_delta = g_last_shutdown_allocator_delta;
        controllers_after = g_controller_count;
        identities_match = (freed == recorded) && (g_last_shutdown_freed_xor == recorded_xor) &&
                           (g_last_shutdown_freed_sum == recorded_sum) &&
                           (g_last_shutdown_freed_stored == recorded_stored);
        if (identities_match)
        {
            for (u32 i = 0; i < recorded_stored; ++i)
            {
                bool found = false;
                for (u32 j = 0; j < g_last_shutdown_freed_stored; ++j)
                {
                    if (g_last_shutdown_freed_phys[j] == g_restart_selftest_recorded_phys[i])
                    {
                        found = true;
                        break;
                    }
                }
                if (!found)
                {
                    identities_match = false;
                    break;
                }
            }
        }
    }
    if (!restarted || !identities_match || alloc_delta < recorded || controllers_after == 0)
    {
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[xhci-restart-selftest] FAIL recorded=");
            arch::SerialWriteHex(recorded);
            arch::SerialWrite(" freed=");
            arch::SerialWriteHex(freed);
            arch::SerialWrite(" delta=");
            arch::SerialWriteHex(alloc_delta);
            arch::SerialWrite("\n");
        }
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x74C6u);
        return;
    }
    arch::SerialLineGuard line;
    arch::SerialWrite("[xhci-restart-selftest] PASS freed=");
    arch::SerialWriteHex(freed);
    arch::SerialWrite(" delta=");
    arch::SerialWriteHex(alloc_delta);
    arch::SerialWrite("\n");
}

::duetos::core::Result<void> XhciRestart()
{
    XhciLifeLock life;
    const auto shut = XhciShutdownLocked();
    // Always re-initialize healthy non-quarantined PCI controllers: stuck
    // controllers are quarantined by PCI BDF and runtime index by
    // XhciShutdownLocked so healthy controllers never suffer collateral
    // permanent blackout.
    XhciInitLocked();
    return shut;
}

} // namespace duetos::drivers::usb::xhci
