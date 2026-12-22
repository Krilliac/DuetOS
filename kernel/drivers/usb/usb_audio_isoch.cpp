/*
 * DuetOS -- USB Audio Class isochronous playback drain task.
 *
 * Keeps three 10 ms batches of Isoch OUT TDs queued on the primary USB Audio
 * device's playback endpoint. Only the final TD of each batch sets IOC and
 * rings the doorbell, keeping event-ring traffic at ~100 events/s while
 * maintaining 20..30 ms of queued audio ahead of the controller.
 *
 * Ownership & lifecycle:
 *   - `g_gate` (UsbClassGate) binds the drain loop to one xHCI device
 *     incarnation (`device_token`).
 *   - `g_life_mutex` serialises bind, fault-offline, and detach transitions.
 *     `UsbAudioIsochDetachDevice` checks `g_gate`, `g_bind_token`, deferred
 *     reclaim, and `g_quarantined` atomically before taking `g_life_mutex` so
 *     unrelated USB unplugs never wait behind an in-flight bind.
 *   - Batch DMA pages obey the controller's AC64 capability and are returned
 *     to the frame allocator only when both the gate has drained AND hardware
 *     DMA release is proven (endpoint drop succeeded or Disable Slot /
 *     controller halt reported `dma_released == true`); otherwise they are
 *     quarantined by `device_token` until detach/shutdown reclaims them.
 */

#include "drivers/usb/usb_audio_isoch.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/usb/usb_class_gate.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_isoch_encode.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "time/timekeeper.h"
#endif

namespace duetos::drivers::usb
{

#if !defined(DUETOS_HOST_TEST)

namespace
{

constexpr u32 kBatches = 3u;
constexpr u32 kBatchUs = 10'000u;
constexpr u32 kMaxTdsPerBatch = 80u;
constexpr u64 kOverdueNs = 100'000'000ull; // 100 ms without batch completion -> offline
constexpr u32 kProgressBatchThreshold = 4u;
constexpr u32 kMaxQuarantinedAudio = 8u;
constexpr u32 kMaxBindRetries = 5u;

struct AudioBatch
{
    mm::PhysAddr page_phys;
    u8* page_virt;
    u64 ioc_trb;
    u64 submitted_ns;
};

struct QuarantinedAudioDma
{
    u64 token; // atomically published/cleared for lock-free detach fast path
    mm::PhysAddr pages[kBatches];
};

struct AudioIsochState
{
    u8 slot_id;
    u64 device_token;
    u8 iface_num;
    u8 alt_setting;
    u8 ep_addr;
    u16 pkt_stride;
    u32 interval_us;
    u32 tds_per_batch;
    u32 head;
    u64 completed_batches;
    bool online_announced;
    bool progress_announced;
    u32 buffers_pending_reclaim;
    bool buffers_dma_released;
    AudioBatch batches[kBatches];
    QuarantinedAudioDma quarantined[kMaxQuarantinedAudio];
};

constinit AudioIsochState g_state = {};
constinit UsbClassGate g_gate = {};
constinit u32 g_task_started = 0u;
constinit u64 g_bind_token = 0u;   // atomic token currently inside TryBind
constinit u64 g_failed_token = 0u; // atomically accessed via gate_detail: avoid spin-rebinding a wedged token
constinit u64 g_retry_token = 0u;
constinit u32 g_retry_count = 0u;

void RecordBindFailureLocked(u64 token)
{
    if (token == 0u)
        return;
    if (g_retry_token != token)
    {
        g_retry_token = token;
        g_retry_count = 1u;
    }
    else
    {
        ++g_retry_count;
    }
    if (g_retry_count >= kMaxBindRetries)
        gate_detail::Store(g_failed_token, token);
}

constinit ::duetos::sched::Mutex g_life_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};

void WriteDecSerial(u64 v)
{
    char buf[24];
    u32 n = 0u;
    do
    {
        buf[n++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    } while (v != 0u && n < sizeof(buf));
    char rev[24];
    for (u32 i = 0u; i < n; ++i)
        rev[i] = buf[n - 1u - i];
    arch::SerialWriteN(rev, n);
}

void EmitDrainLine(const char* tag, u8 slot_id, u64 packets)
{
    arch::SerialLineGuard guard;
    arch::SerialWrite("[usb-audio-isoch] ");
    arch::SerialWrite(tag);
    arch::SerialWrite(" slot=");
    arch::SerialWriteHex(slot_id);
    arch::SerialWrite(" packets=");
    WriteDecSerial(packets);
    arch::SerialWrite("\n");
}

void ZeroPage(void* p)
{
    auto* b = static_cast<volatile u8*>(p);
    for (u64 i = 0u; i < mm::kPageSize; ++i)
        b[i] = 0u;
}

bool HasQuarantinedTokenLockFree(u64 token)
{
    for (u32 i = 0u; i < kMaxQuarantinedAudio; ++i)
    {
        if (gate_detail::Load(g_state.quarantined[i].token) == token)
            return true;
    }
    return false;
}

bool ReclaimQuarantinedDmaLocked(u64 token, bool dma_released)
{
    if (!dma_released || token == 0u)
        return false;
    bool reclaimed = false;
    for (u32 i = 0u; i < kMaxQuarantinedAudio; ++i)
    {
        QuarantinedAudioDma& q = g_state.quarantined[i];
        if (gate_detail::Load(q.token) != token)
            continue;
        for (u32 b = 0u; b < kBatches; ++b)
        {
            if (q.pages[b] != mm::kNullFrame)
            {
                mm::FreeFrame(q.pages[b]);
                q.pages[b] = mm::kNullFrame;
            }
        }
        gate_detail::Store(q.token, 0u);
        reclaimed = true;
    }
    return reclaimed;
}

void ForgetBatchBuffersLocked(bool free_frames, u64 owner_token)
{
    QuarantinedAudioDma* qslot = nullptr;
    if (!free_frames && owner_token != 0u)
    {
        for (u32 i = 0u; i < kMaxQuarantinedAudio; ++i)
        {
            if (gate_detail::Load(g_state.quarantined[i].token) == 0u)
            {
                qslot = &g_state.quarantined[i];
                break;
            }
        }
    }
    bool quarantined = false;
    for (u32 b = 0u; b < kBatches; ++b)
    {
        const mm::PhysAddr p = g_state.batches[b].page_phys;
        g_state.batches[b].page_phys = mm::kNullFrame;
        g_state.batches[b].page_virt = nullptr;
        g_state.batches[b].ioc_trb = 0u;
        g_state.batches[b].submitted_ns = 0u;
        if (p == mm::kNullFrame)
            continue;
        if (free_frames)
        {
            mm::FreeFrame(p);
        }
        else
        {
            if (qslot != nullptr)
                qslot->pages[b] = p;
            quarantined = true;
        }
    }
    if (quarantined)
    {
        if (qslot != nullptr)
            gate_detail::Store(qslot->token, owner_token);
        KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/audio-isoch",
                    "slot DMA not released -- audio isoch batch pages quarantined");
    }
}

void ClearBindingFieldsLocked()
{
    g_state.slot_id = 0u;
    g_state.device_token = 0u;
    g_state.iface_num = 0u;
    g_state.alt_setting = 0u;
    g_state.ep_addr = 0u;
    g_state.pkt_stride = 0u;
    g_state.interval_us = 0u;
    g_state.tds_per_batch = 0u;
    g_state.head = 0u;
    g_state.completed_batches = 0u;
    g_state.online_announced = false;
    g_state.progress_announced = false;
}

void ReapRetiredBuffersLocked()
{
    if (gate_detail::Load(g_state.buffers_pending_reclaim) == 0u)
        return;
    if (!UsbClassGateWaitIdle(g_gate, 0u))
        return;
    const bool free_frames = g_state.buffers_dma_released;
    const u64 retired_token = g_state.device_token;
    gate_detail::Store(g_state.buffers_pending_reclaim, 0u);
    g_state.buffers_dma_released = false;
    ForgetBatchBuffersLocked(free_frames, retired_token);
    ClearBindingFieldsLocked();
}

void MaybeReapDeferredOnGateExit()
{
    if (gate_detail::Load(g_state.buffers_pending_reclaim) == 0u)
        return;
    ::duetos::sched::MutexLock(&g_life_mutex);
    ReapRetiredBuffersLocked();
    ::duetos::sched::MutexUnlock(&g_life_mutex);
}

void RetireBindingLocked(bool dma_released, bool gate_drained)
{
    if (g_state.slot_id != 0u)
        UsbAudioSetIsochDrainOnline(g_state.slot_id, false);
    if (gate_drained || UsbClassGateWaitIdle(g_gate, 0u))
    {
        gate_detail::Store(g_state.buffers_pending_reclaim, 0u);
        g_state.buffers_dma_released = false;
        ForgetBatchBuffersLocked(dma_released, g_state.device_token);
        ClearBindingFieldsLocked();
        return;
    }
    g_state.buffers_dma_released = dma_released;
    gate_detail::Store(g_state.buffers_pending_reclaim, 1u);
    if (UsbClassGateWaitIdle(g_gate, 0u))
        ReapRetiredBuffersLocked();
}

bool SubmitBatch(u32 idx)
{
    AudioBatch& batch = g_state.batches[idx];
    if (batch.page_virt == nullptr || batch.page_phys == mm::kNullFrame || g_state.tds_per_batch == 0u)
        return false;

    u64 last_trb = 0u;
    u32 offset = 0u;
    for (u32 t = 0u; t < g_state.tds_per_batch; ++t)
    {
        if (offset + static_cast<u32>(g_state.pkt_stride) > mm::kPageSize)
            break;
        u8* dst = batch.page_virt + offset;
        u32 len = UsbAudioIsochFillPacket(g_state.slot_id, dst, g_state.pkt_stride, g_state.interval_us);
        if (len == 0u)
        {
            // Fallback to a minimal silent stereo frame so we never enqueue a
            // zero-length Isoch TD while the device is still attached.
            len = (g_state.pkt_stride >= 4u) ? 4u : static_cast<u32>(g_state.pkt_stride);
            for (u32 z = 0u; z < len; ++z)
                dst[z] = 0u;
        }
        const bool is_last =
            (t + 1u == g_state.tds_per_batch) || (offset + 2u * static_cast<u32>(g_state.pkt_stride) > mm::kPageSize);
        const u64 trb = xhci::XhciIsochSubmitByToken(g_state.device_token, g_state.ep_addr, batch.page_phys + offset,
                                                     len, /*ioc=*/is_last, /*ring_doorbell=*/is_last);
        if (trb == 0u)
            return false;
        last_trb = trb;
        offset += static_cast<u32>(g_state.pkt_stride);
        if (is_last)
            break;
    }
    if (last_trb == 0u)
        return false;
    batch.ioc_trb = last_trb;
    batch.submitted_ns = time::MonotonicNs();
    return true;
}

void GoOffline(u64 token, bool mark_failed)
{
    ::duetos::sched::MutexLock(&g_life_mutex);
    ReapRetiredBuffersLocked();
    if (g_state.device_token == token && token != 0u)
    {
        const u8 ep_addr = g_state.ep_addr;
        const u8 iface = g_state.iface_num;
        const UsbClassGateDrain drain = UsbClassGateCloseAndDrain(g_gate, token);
        const bool drained = (drain != UsbClassGateDrain::TimedOut);
        if (g_state.slot_id != 0u)
            UsbAudioSetIsochDrainOnline(g_state.slot_id, false);
        bool dma_released = false;
        if (ep_addr != 0u && xhci::XhciDeviceIsAlive(token))
        {
            (void)xhci::XhciSetInterfaceByToken(token, iface, /*alt=*/0u);
            dma_released = xhci::XhciDropIsochEndpointByToken(token, ep_addr);
        }
        RetireBindingLocked(dma_released, drained);
    }
    if (mark_failed && token != 0u)
        gate_detail::Store(g_failed_token, token);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
}

bool TryBind()
{
    const u8 slot = UsbAudioPrimarySlot();
    if (slot == 0u)
    {
        gate_detail::Store(g_failed_token, 0u);
        return false;
    }
    const u64 token = xhci::XhciDeviceToken(slot);
    if (token == 0u || token == gate_detail::Load(g_failed_token) || !xhci::XhciDeviceIsEnumerated(token))
        return false;

    UsbAudioIsochEndpointInfo ep{};
    if (!UsbAudioPlaybackEndpoint(slot, &ep) || !ep.s16_stereo || ep.ep_addr == 0u || (ep.ep_addr & 0x80u) != 0u ||
        ep.w_max_packet == 0u)
        return false;

    gate_detail::Store(g_bind_token, token);
    ::duetos::sched::MutexLock(&g_life_mutex);
    ReapRetiredBuffersLocked();
    if (UsbClassGateIsOpen(g_gate) || !UsbClassGateWaitIdle(g_gate, 0u))
    {
        ::duetos::sched::MutexUnlock(&g_life_mutex);
        gate_detail::Store(g_bind_token, 0u);
        return false;
    }

    if (!xhci::XhciDeviceIsAlive(token))
    {
        ::duetos::sched::MutexUnlock(&g_life_mutex);
        gate_detail::Store(g_bind_token, 0u);
        return false;
    }

    u8 xhci_interval = 3u;
    if (!xhci::XhciConfigureIsochEndpointByToken(token, ep.ep_addr, ep.w_max_packet, ep.b_interval, &xhci_interval))
    {
        RecordBindFailureLocked(token);
        ::duetos::sched::MutexUnlock(&g_life_mutex);
        gate_detail::Store(g_bind_token, 0u);
        return false;
    }

    if (!xhci::XhciSetInterfaceByToken(token, ep.as_iface, ep.alt_setting))
    {
        (void)xhci::XhciDropIsochEndpointByToken(token, ep.ep_addr);
        RecordBindFailureLocked(token);
        ::duetos::sched::MutexUnlock(&g_life_mutex);
        gate_detail::Store(g_bind_token, 0u);
        return false;
    }

    const u8 speed = xhci::XhciDeviceSlotSpeed(token);
    u32 esit = xhci::XhciIsochMaxEsitPayload(speed, ep.w_max_packet);
    if (esit == 0u)
        esit = static_cast<u32>(ep.w_max_packet & 0x7FFu);
    if (esit > mm::kPageSize)
        esit = static_cast<u32>(mm::kPageSize);

    const u32 interval_us = (xhci_interval < 16u) ? (125u << xhci_interval) : 1000u;
    u32 tds = (interval_us > 0u) ? (kBatchUs / interval_us) : 10u;
    if (tds < 1u)
        tds = 1u;
    if (tds > kMaxTdsPerBatch)
        tds = kMaxTdsPerBatch;
    const u32 max_fit = static_cast<u32>(mm::kPageSize) / esit;
    if (max_fit < tds)
        tds = (max_fit >= 1u) ? max_fit : 1u;

    const bool allow64 = xhci::XhciDeviceAllows64BitDma(token);
    const mm::PhysAddr limit = allow64 ? mm::PhysAddr{0} : mm::PhysAddr{0x100000000ULL};
    bool alloc_ok = true;
    for (u32 b = 0u; b < kBatches; ++b)
    {
        auto fr = mm::AllocateFrameInRange(limit);
        if (!fr)
        {
            alloc_ok = false;
            break;
        }
        const mm::PhysAddr phys = fr.value();
        void* virt = mm::PhysToVirt(phys);
        if (virt == nullptr)
        {
            mm::FreeFrame(phys);
            alloc_ok = false;
            break;
        }
        ZeroPage(virt);
        g_state.batches[b].page_phys = phys;
        g_state.batches[b].page_virt = static_cast<u8*>(virt);
        g_state.batches[b].ioc_trb = 0u;
        g_state.batches[b].submitted_ns = 0u;
    }
    if (!alloc_ok)
    {
        ForgetBatchBuffersLocked(/*free_frames=*/true, token);
        (void)xhci::XhciSetInterfaceByToken(token, ep.as_iface, /*alt=*/0u);
        (void)xhci::XhciDropIsochEndpointByToken(token, ep.ep_addr);
        gate_detail::Store(g_failed_token, token);
        ::duetos::sched::MutexUnlock(&g_life_mutex);
        gate_detail::Store(g_bind_token, 0u);
        return false;
    }

    g_state.slot_id = slot;
    g_state.device_token = token;
    g_state.iface_num = ep.as_iface;
    g_state.alt_setting = ep.alt_setting;
    g_state.ep_addr = ep.ep_addr;
    g_state.pkt_stride = static_cast<u16>(esit);
    g_state.interval_us = interval_us;
    g_state.tds_per_batch = tds;
    g_state.head = 0u;
    g_state.completed_batches = 0u;
    g_state.online_announced = false;
    g_state.progress_announced = false;

    // Prime all kBatches before opening the gate so hardware starts draining
    // immediately on the first doorbell.
    bool prime_ok = true;
    for (u32 b = 0u; b < kBatches; ++b)
    {
        if (!SubmitBatch(b))
        {
            prime_ok = false;
            break;
        }
    }
    if (!prime_ok)
    {
        (void)xhci::XhciSetInterfaceByToken(token, ep.as_iface, /*alt=*/0u);
        const bool dropped = xhci::XhciDropIsochEndpointByToken(token, ep.ep_addr);
        ForgetBatchBuffersLocked(/*free_frames=*/dropped, token);
        ClearBindingFieldsLocked();
        gate_detail::Store(g_failed_token, token);
        ::duetos::sched::MutexUnlock(&g_life_mutex);
        gate_detail::Store(g_bind_token, 0u);
        return false;
    }

    g_retry_token = 0u;
    g_retry_count = 0u;
    UsbClassGateOpen(g_gate, slot, token);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    gate_detail::Store(g_bind_token, 0u);
    KLOG_INFO_A2V(::duetos::core::LogArea::USB, "drivers/usb/audio-isoch", "primed playback batches", "slot",
                  static_cast<u64>(slot), "tds_per_batch", static_cast<u64>(tds));
    return true;
}

void DrainEntry(void*)
{
    ::duetos::sched::SchedExemptCurrentFromHungTask();
    for (;;)
    {
        if (!UsbClassGateIsOpen(g_gate))
        {
            if (!TryBind())
                ::duetos::sched::SchedSleepTicks(5u);
            else
                ::duetos::sched::SchedSleepTicks(1u);
            continue;
        }

        bool last_closed = false;
        if (!UsbClassGateEnterByToken(g_gate, &last_closed))
        {
            if (last_closed)
                MaybeReapDeferredOnGateExit();
            if (UsbClassGateIsOpen(g_gate))
            {
                const u64 tok = UsbClassGateToken(g_gate);
                if (tok != 0u)
                    GoOffline(tok, /*mark_failed=*/false);
            }
            ::duetos::sched::SchedSleepTicks(5u);
            continue;
        }

        const u64 token = g_state.device_token;
        bool fault = false;
        bool done[kBatches] = {};
        u32 code[kBatches] = {};
        const u32 zero_age[kBatches] = {};
        for (u32 k = 0u; k < kBatches; ++k)
        {
            const AudioBatch& b = g_state.batches[(g_state.head + k) % kBatches];
            if (b.ioc_trb == 0u)
            {
                fault = true;
                break;
            }
            u32 bytes = 0u;
            if (xhci::XhciIsochPollByToken(token, g_state.ep_addr, b.ioc_trb, &bytes, &code[k], /*timeout_us=*/0u))
                done[k] = true;
        }

        if (!fault)
        {
            for (u32 k = 0u; k < kBatches; ++k)
            {
                if (!done[k])
                    continue;
                if (code[k] != xhci::kXhciCcSuccess && code[k] != xhci::kXhciCcShortPacket &&
                    code[k] != xhci::kXhciCcMissedService && code[k] != xhci::kXhciCcRingUnderrun)
                {
                    KLOG_WARN_2V("drivers/usb/audio-isoch", "fatal isoch completion -- taking offline", "slot",
                                 static_cast<u64>(g_state.slot_id), "code", static_cast<u64>(code[k]));
                    fault = true;
                    break;
                }
            }
        }

        if (!fault)
        {
            // xHCI 4.10.3.2: a pointer-less Missed Service on head skips its
            // IOC event while batch 1 or 2 still completes normally. Retire
            // through the newest completed batch so skipped batches refill
            // immediately instead of stalling until kOverdueNs.
            const u32 retire = xhci::XhciIsochRetireCount(done, zero_age, kBatches, /*max_age=*/0u);
            if (retire == 0u)
            {
                const AudioBatch& head = g_state.batches[g_state.head];
                const u64 now = time::MonotonicNs();
                if (now > head.submitted_ns && (now - head.submitted_ns) >= kOverdueNs)
                {
                    KLOG_WARN_2V("drivers/usb/audio-isoch", "isoch playback batch overdue -- taking offline", "slot",
                                 static_cast<u64>(g_state.slot_id), "elapsed_ms",
                                 (now - head.submitted_ns) / 1'000'000ull);
                    fault = true;
                }
            }
            else
            {
                for (u32 k = 0u; k < retire; ++k)
                {
                    if (done[k] && (code[k] == xhci::kXhciCcSuccess || code[k] == xhci::kXhciCcShortPacket))
                        ++g_state.completed_batches;
                    if (!g_state.online_announced && g_state.completed_batches >= 1u)
                    {
                        g_state.online_announced = true;
                        UsbAudioSetIsochDrainOnline(g_state.slot_id, true);
                        u64 pkts = 0u;
                        u64 underruns = 0u;
                        UsbAudioIsochStats(g_state.slot_id, &pkts, &underruns);
                        EmitDrainLine("drain online", g_state.slot_id, pkts);
                        KLOG_INFO_A2V(::duetos::core::LogArea::USB, "drivers/usb/audio-isoch", "drain online", "slot",
                                      static_cast<u64>(g_state.slot_id), "packets", pkts);
                    }
                    else if (!g_state.progress_announced && g_state.completed_batches >= kProgressBatchThreshold)
                    {
                        g_state.progress_announced = true;
                        u64 pkts = 0u;
                        u64 underruns = 0u;
                        UsbAudioIsochStats(g_state.slot_id, &pkts, &underruns);
                        EmitDrainLine("drain progress", g_state.slot_id, pkts);
                        KLOG_INFO_A2V(::duetos::core::LogArea::USB, "drivers/usb/audio-isoch", "drain progress", "slot",
                                      static_cast<u64>(g_state.slot_id), "packets", pkts);
                    }

                    const u32 completed_idx = g_state.head;
                    g_state.head = (g_state.head + 1u) % kBatches;
                    if (!SubmitBatch(completed_idx))
                    {
                        fault = true;
                        break;
                    }
                }
            }
        }

        const bool exit_last_closed = UsbClassGateLeaveAndCheckLastClosed(g_gate);
        if (exit_last_closed)
            MaybeReapDeferredOnGateExit();
        if (fault)
            GoOffline(token, /*mark_failed=*/true);

        ::duetos::sched::SchedSleepTicks(1u);
    }
}

} // namespace

void UsbAudioIsochStartDrainTask()
{
    if (gate_detail::Exchange(g_task_started, 1u) != 0u)
        return;
    if (!::duetos::sched::SchedCreate(DrainEntry, nullptr, "usb-audio-isoch").created)
    {
        gate_detail::Store(g_task_started, 0u);
        KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/audio-isoch", "failed to spawn usb-audio-isoch task");
    }
}

bool UsbAudioIsochDetachDevice(u64 device_token, bool dma_released)
{
    if (device_token == 0u)
        return false;
    // Lock-free fast path so unrelated USB device unplugs never stall behind
    // an in-flight USB Audio bind or mutex wait.
    if (UsbClassGateToken(g_gate) != device_token && gate_detail::Load(g_bind_token) != device_token &&
        gate_detail::Load(g_failed_token) != device_token && gate_detail::Load(g_state.buffers_pending_reclaim) == 0u &&
        !HasQuarantinedTokenLockFree(device_token))
        return false;

    ::duetos::sched::MutexLock(&g_life_mutex);
    ReapRetiredBuffersLocked();
    const bool reclaimed = ReclaimQuarantinedDmaLocked(device_token, dma_released);
    if (gate_detail::Load(g_failed_token) == device_token)
        gate_detail::Store(g_failed_token, 0u);
    if (g_retry_token == device_token)
    {
        g_retry_token = 0u;
        g_retry_count = 0u;
    }
    if (g_state.device_token != device_token)
    {
        ::duetos::sched::MutexUnlock(&g_life_mutex);
        return reclaimed;
    }
    const UsbClassGateDrain drain = UsbClassGateCloseAndDrain(g_gate, device_token);
    if (drain == UsbClassGateDrain::NotBound)
    {
        ::duetos::sched::MutexUnlock(&g_life_mutex);
        return reclaimed;
    }
    RetireBindingLocked(dma_released, drain == UsbClassGateDrain::Drained);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    return true;
}

#else // defined(DUETOS_HOST_TEST)

void UsbAudioIsochStartDrainTask() {}

bool UsbAudioIsochDetachDevice(u64, bool)
{
    return false;
}

#endif

} // namespace duetos::drivers::usb
