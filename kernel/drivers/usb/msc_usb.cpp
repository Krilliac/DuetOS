/*
 * DuetOS - USB mass storage class driver: xHCI transport + block device.
 * See msc_usb.h. The BOT command engine is msc_bot.cpp (pure).
 *
 * Ownership: g_bind[] is file-scope state. A Binding's session, geometry
 * and staging frames are written only by the worker under g_life_mutex
 * while the binding is not registered, then read by block ops under the
 * binding's io_mutex + gate. Retire (detach / worker) closes the gate and
 * drains it before it touches any of that state.
 */

#include "drivers/usb/msc_usb.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "drivers/usb/msc_bot.h"
#include "drivers/usb/usb_class_gate.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_quirks.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "util/crc32.h"
#include "util/string.h"

namespace duetos::drivers::usb::msc
{

namespace
{

constexpr u32 kMaxBindings = 4;
constexpr u32 kPollNoCompletion = 0xFFFFFFFFu;
// Sticks stall writes for seconds while they erase. One transfer step can
// therefore hold the gate this long; the drain bound below covers it.
constexpr u64 kBulkTimeoutUs = 5'000'000;
#if defined(DUETOS_HOST_TEST)
constexpr u64 kMscDrainTicks = 5;
#else
constexpr u64 kMscDrainTicks = 700; // 7 s at 100 Hz: > one bulk timeout + the reclaim commands
#endif
// Maximum consecutive 1 Hz worker scans to wait on XhciDeviceDetachPending
// before forcing retirement if hotplug never arrives (e.g. wedged poller).
constexpr u32 kMaxDetachPendingScans = 15;
constexpr u32 kCfgBufBytes = 512;
// One BOT command's data. Separate frames, so a stick plugged into a machine
// with fragmented memory still gets them.
constexpr u32 kStagingFrames = kMscBotMaxCmdBytes / u32(mm::kPageSize);
constexpr u32 kTurAttempts = 20;
constexpr u32 kRejectedSlots = 16;
constexpr u32 kMaxQuarantinedAreas = kMaxBindings * 2u;
constexpr u32 kScanSlots = 64; // >= the xHCI device table (kMaxDevicesTotal, internal)
constexpr u8 kDescTypeConfig = 0x02;
constexpr u8 kReqTypeStandardIn = 0x80;
constexpr u8 kReqTypeStandardOut = 0x00;
constexpr u8 kReqTypeStandardIfaceOut = 0x01;
constexpr u8 kReqTypeClassIfaceOut = 0x21;
constexpr u8 kUsbReqGetDescriptor = 0x06;
constexpr u8 kUsbReqSetConfiguration = 0x09;
constexpr u8 kUsbReqSetInterface = 0x0B;
constexpr u8 kBotReqReset = 0xFF;
constexpr const char* kNames[kMaxBindings] = {"usbmsc0", "usbmsc1", "usbmsc2", "usbmsc3"};

// DMA staging of one device: CBW, data phase and CSW in turn. `count` is 0 when
// none is owned. Fewer than kStagingFrames is valid: the data phase then takes
// more transfers. Whoever holds the area owns its frames.
struct StagingArea
{
    mm::PhysAddr phys[kStagingFrames];
    u32 count;
};

struct Binding
{
    UsbClassGate gate;
    ::duetos::sched::Mutex io_mutex; // serialises commands on the session
    MscBotSession session;
    MscDiskGeometry geo;
    u64 token;      // device incarnation while bound, else 0; atomic (MscDetachDevice pre-check)
    u64 xfer_token; // device incarnation for active xHCI transfers (kept intact until gate is idle)
    StagingArea staging;
    u64 frame_owner_token; // atomic: device token for a deferred/pending-reclaim frame
    u32 epoch;             // bumped on every bind / retire; atomic (read by block ops)
    u32 block_handle;
    u32 detach_pending_scans; // consecutive scans deferred on XhciDeviceDetachPending
    u8 slot_id;
    u8 iface;
    bool bound;
    bool frame_pending_reclaim; // timed-out drain left worker inside gate (or quarantine overflow); data_* stay intact
    bool frame_dma_released;    // controller dropped slot DMA for the pending-reclaim frame
    bool frame_check_session_on_idle; // live-token timed-out drain: inspect !session.wedged only after gate is idle
};

struct QuarantinedArea
{
    u64 token; // atomic: device token that owned these frames (0 = empty)
    StagingArea area;
};

struct RetryBackoff
{
    u64 token;
    u32 scans_left;
    u32 step;
};

constexpr u32 kMaxRetryBackoffScans = 8;

constinit Binding g_bind[kMaxBindings] = {};
constinit QuarantinedArea g_quarantined[kMaxQuarantinedAreas] = {};
constinit ::duetos::sched::Mutex g_life_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};
// Worker-only (under g_life_mutex).
constinit u64 g_rejected[kRejectedSlots] = {};
constinit u32 g_rejected_next = 0;
constinit RetryBackoff g_retry[kRejectedSlots] = {};
constinit u64 g_pending[kScanSlots] = {}; // tokens seen on the previous scan, not yet bound
// Token the worker is bringing up right now (0 = none). Lets MscDetachDevice
// skip g_life_mutex for devices this driver never touched (XhciShutdown
// calls it for every device, possibly while the worker is mid bring-up).
constinit u64 g_bringup_token = 0;

u32 LoadEpoch(const Binding& b)
{
    return __atomic_load_n(&b.epoch, __ATOMIC_ACQUIRE);
}

void BumpEpoch(Binding& b)
{
    __atomic_store_n(&b.epoch, b.epoch + 1u, __ATOMIC_RELEASE);
}

void SetToken(Binding& b, u64 token)
{
    __atomic_store_n(&b.token, token, __ATOMIC_SEQ_CST);
}

void SetFrameOwnerToken(Binding& b, u64 token)
{
    __atomic_store_n(&b.frame_owner_token, token, __ATOMIC_SEQ_CST);
}

// --- transport -------------------------------------------------------------

// True while the bound device token is still live on its controller.
// Sweeps the root ports first: during early boot (one CPU, before the 1 Hz
// health ticker exists) nothing else notices a pulled stick, and Reset
// Recovery's control transfers would busy-spin out their full timeout.
bool DevicePresent(const Binding* b)
{
    xhci::XhciHealthPoll();
    const u64 token = b->xfer_token;
    return token != 0 && xhci::XhciDeviceIsAlive(token);
}

// GAP: every transfer is copied through the staging area -- revisit with DMA from the caller's buffer, as NVMe does.
MscXfer BulkStaged(Binding* b, u8 ep, u8* in_dst, const u8* out_src, u32 len, u32* actual)
{
    const u64 token = b->xfer_token;
    const StagingArea& area = b->staging;
    u32 done = 0;
    while (done < len)
    {
        xhci::XhciBulkSegment segs[kStagingFrames];
        u32 count = 0;
        for (u32 off = done; off < len && count < area.count; ++count)
        {
            const u32 part = (len - off < u32(mm::kPageSize)) ? (len - off) : u32(mm::kPageSize);
            segs[count] = {area.phys[count], part};
            if (out_src != nullptr)
                memcpy(mm::PhysToVirt(area.phys[count]), out_src + off, part);
            off += part;
        }
        // One chain, one doorbell. The ring's end may cut it short: `chunk` is
        // what was queued and the next round sends the rest.
        u32 chunk = 0;
        const u64 trb = xhci::XhciBulkSubmitChainByToken(token, ep, segs, count, &chunk);
        if (trb == 0)
        {
            *actual = done;
            return MscXfer::Error;
        }
        u32 got = kPollNoCompletion;
        const bool ok = xhci::XhciBulkPollByToken(token, ep, trb, &got, kBulkTimeoutUs);
        if (!ok && got == kPollNoCompletion)
        {
            *actual = done;
            // No completion. A vanished device wedges the session at once
            // (no Reset Recovery against an empty port); otherwise reclaim
            // the TD (Stop / Set TR Dequeue) so the controller no longer owns
            // the staging frames. Only a failed reclaim wedges the session.
            if (!DevicePresent(b))
            {
                KLOG_WARN_V("drivers/usb/msc", "bulk transfer timed out - device gone, session wedged, ep", ep);
                return MscXfer::Timeout;
            }
            if (xhci::XhciEndpointRecoverByToken(token, ep, trb, nullptr))
            {
                KLOG_WARN_V("drivers/usb/msc", "bulk transfer timed out - endpoint reclaimed, ep", ep);
                return MscXfer::Error;
            }
            KLOG_WARN_V("drivers/usb/msc", "bulk transfer timed out, reclaim failed - session wedged, ep", ep);
            return MscXfer::Timeout;
        }
        if (got > chunk)
            got = chunk;
        // A failed transfer counts only the pages before the one it failed on:
        // that page may hold babble or a torn packet, and BOT must not match
        // it against a clean CSW.
        if (!ok && got != 0)
            got = (got - 1) / u32(mm::kPageSize) * u32(mm::kPageSize);
        if (in_dst != nullptr)
        {
            for (u32 off = 0, i = 0; off < got; off += u32(mm::kPageSize), ++i)
            {
                const u32 part = (got - off < u32(mm::kPageSize)) ? (got - off) : u32(mm::kPageSize);
                memcpy(in_dst + done + off, mm::PhysToVirt(area.phys[i]), part);
            }
        }
        done += got;
        if (!ok)
        {
            *actual = done;
            return MscXfer::Stall; // any xHCI error completion halts the endpoint (xHCI 4.10.2)
        }
        if (got < chunk)
            break; // a short packet ends the phase
    }
    *actual = done;
    return MscXfer::Ok;
}

MscXfer BulkOutCb(void* ctx, const u8* buf, u32 len, u32* actual)
{
    auto* b = static_cast<Binding*>(ctx);
    return BulkStaged(b, b->session.bulk_out_ep, nullptr, buf, len, actual);
}

MscXfer BulkInCb(void* ctx, u8* buf, u32 len, u32* actual)
{
    auto* b = static_cast<Binding*>(ctx);
    return BulkStaged(b, b->session.bulk_in_ep, buf, nullptr, len, actual);
}

bool ClearHaltCb(void* ctx, u8 ep)
{
    auto* b = static_cast<Binding*>(ctx);
    xhci::XhciEndpointRecoverResult r{};
    if (!xhci::XhciEndpointRecoverByToken(b->xfer_token, ep, /*stuck_trb=*/0, &r))
        return false;
    // A Halted host endpoint was reset (toggle -> DATA0) and the primitive
    // sent CLEAR_FEATURE(ENDPOINT_HALT), so both toggles restarted together.
    if (r.was_halted)
        return r.device_halt_cleared;
    // GAP: a host endpoint that was not Halted cannot have its toggle reset in place, so no device-side
    // CLEAR_FEATURE is sent (it would reset only the device's toggle); a device-side halt the host has not
    // observed yet is cleared when the next transfer stalls -- revisit with a Configure Endpoint drop+add helper.
    return true;
}

bool BotResetCb(void* ctx)
{
    auto* b = static_cast<Binding*>(ctx);
    if (!DevicePresent(b))
        return false;
    return xhci::XhciControlOutByToken(b->xfer_token, kReqTypeClassIfaceOut, kBotReqReset, 0, b->iface, nullptr, 0);
}

void SleepBackoff(void*)
{
    ::duetos::sched::SchedSleepTicks(10); // ~100 ms
}

// --- block backend ---------------------------------------------------------

// Cookie = (index, epoch), never dereferenced: an op still in flight after
// unregister finds a stale epoch instead of a rebound device (RAID rule).
void* EncodeCookie(u32 idx, u32 epoch)
{
    return reinterpret_cast<void*>((static_cast<uptr>(epoch) << 32u) | (static_cast<uptr>(idx) << 1u) | 1u);
}

Binding* EnterOp(const void* cookie)
{
    const uptr raw = reinterpret_cast<uptr>(cookie);
    const u32 idx = static_cast<u32>((raw >> 1u) & 0x7FFFFFFFu);
    const u32 epoch = static_cast<u32>(raw >> 32u);
    if (idx >= kMaxBindings)
        return nullptr;
    Binding& b = g_bind[idx];
    ::duetos::sched::MutexLock(&b.io_mutex);
    if (UsbClassGateEnterByToken(b.gate))
    {
        // Retire bumps the epoch after closing the gate; check epoch and
        // session health inside the gate. UsbClassGateEnterByToken already
        // checked XhciDeviceIsAlive(token), so a removed device fails fast
        // without wedging the session ahead of MscDetachDevice().
        if (LoadEpoch(b) == epoch && !MscBotSessionDead(b.session))
            return &b;
        UsbClassGateLeave(b.gate);
    }
    ::duetos::sched::MutexUnlock(&b.io_mutex);
    return nullptr;
}

void LeaveOp(Binding* b)
{
    UsbClassGateLeave(b->gate);
    ::duetos::sched::MutexUnlock(&b->io_mutex);
}

i32 MscBlockRead(void* cookie, u64 lba, u32 count, void* buf)
{
    Binding* b = EnterOp(cookie);
    if (b == nullptr)
        return -1;
    const i32 rc = MscBotRead(&b->session, b->geo, lba, count, buf);
    LeaveOp(b);
    return rc;
}

i32 MscBlockWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    Binding* b = EnterOp(cookie);
    if (b == nullptr)
        return -1;
    const i32 rc = MscBotWrite(&b->session, b->geo, lba, count, buf);
    LeaveOp(b);
    return rc;
}

i32 MscBlockFlush(void* cookie)
{
    Binding* b = EnterOp(cookie);
    if (b == nullptr)
        return -1;
    const MscSyncResult r = MscBotSyncCache(&b->session);
    LeaveOp(b);
    if (r == MscSyncResult::Ok)
        return 0;
    return r == MscSyncResult::Unsupported ? storage::kBlockFlushUnsupported : -1;
}

constexpr storage::BlockOps kMscBlockOps = {
    .read = &MscBlockRead, .write = &MscBlockWrite, .flush = &MscBlockFlush, .discard = nullptr};

// --- lifecycle (g_life_mutex held) -----------------------------------------

void FreeStaging(StagingArea& area)
{
    for (u32 i = 0; i < area.count; ++i)
        mm::FreeFrame(area.phys[i]);
    area = {};
}

// Frames the controller can address, as many as there are up to
// kStagingFrames. False (and nothing held) when there is not even one.
bool AllocStaging(bool ac64, StagingArea* out)
{
    StagingArea area{};
    while (area.count < kStagingFrames)
    {
#if defined(DUETOS_HOST_TEST)
        const mm::PhysAddr phys = mm::AllocateFrame().value_or(mm::kNullFrame);
#else
        const mm::PhysAddr phys =
            mm::AllocateFrameInRange(ac64 ? mm::PhysAddr{0} : mm::PhysAddr{0x100000000ULL}).value_or(mm::kNullFrame);
#endif
        if (phys == mm::kNullFrame)
            break;
        area.phys[area.count++] = phys;
        if (!xhci::XhciPhysRangeAllowed(phys, static_cast<u32>(mm::kPageSize), ac64) || mm::PhysToVirt(phys) == nullptr)
        {
            KLOG_ERROR_V("drivers/usb/msc", "staging frame not usable for DMA, phys", phys);
            FreeStaging(area);
            return false;
        }
    }
    if (area.count == 0)
    {
        KLOG_ERROR("drivers/usb/msc", "staging frame allocation failed");
        return false;
    }
    *out = area;
    return true;
}

bool RecordQuarantinedLocked(u64 owner_token, const StagingArea& area)
{
    if (area.count == 0)
        return true;
    KLOG_WARN_V("drivers/usb/msc", "staging frames quarantined (controller may still own them), first phys",
                area.phys[0]);
    if (owner_token == 0)
        return true;
    for (QuarantinedArea& q : g_quarantined)
    {
        if (__atomic_load_n(&q.token, __ATOMIC_ACQUIRE) == 0u)
        {
            q.area = area;
            __atomic_store_n(&q.token, owner_token, __ATOMIC_SEQ_CST);
            return true;
        }
    }
    KLOG_WARN_V("drivers/usb/msc", "quarantine table full - keeping binding non-reusable until detach, token",
                owner_token);
    return false;
}

void ReleaseFrameIdleLocked(Binding& b, u64 owner_token, bool dma_released)
{
    if (b.staging.count != 0)
    {
        if (dma_released)
        {
            FreeStaging(b.staging);
        }
        else if (!RecordQuarantinedLocked(owner_token, b.staging))
        {
            // Quarantine table overflow: keep ownership published on this
            // binding and keep it non-reusable so MscDetachDevice can still
            // find and reclaim the frames once Disable Slot completes.
            SetFrameOwnerToken(b, owner_token);
            b.xfer_token = 0;
            b.frame_pending_reclaim = true;
            b.frame_dma_released = false;
            b.frame_check_session_on_idle = false;
            return;
        }
        b.staging = {};
    }
    b.xfer_token = 0;
    b.frame_pending_reclaim = false;
    b.frame_dma_released = false;
    b.frame_check_session_on_idle = false;
    // Quarantined slot (if any) was published with SEQ_CST above before we
    // clear frame_owner_token, so MscDetachDevice's lock-free check never
    // observes both as zero.
    SetFrameOwnerToken(b, 0);
}

void ReapRetiredFramesLocked()
{
    for (Binding& b : g_bind)
    {
        if (!b.frame_pending_reclaim)
            continue;
        if (!UsbClassGateWaitIdle(b.gate, 0))
            continue;
        const u64 owner_token = __atomic_load_n(&b.frame_owner_token, __ATOMIC_ACQUIRE);
        bool dma_released = b.frame_dma_released;
        if (!dma_released && b.frame_check_session_on_idle)
        {
            // Gate is now idle so no worker is mutating b.session: check
            // whether the in-flight transfer wedged or the device vanished.
            dma_released = (owner_token != 0u && xhci::XhciDeviceIsAlive(owner_token) && !b.session.wedged);
            b.frame_check_session_on_idle = false;
        }
        ReleaseFrameIdleLocked(b, owner_token, dma_released);
    }
}

void ReclaimQuarantinedForTokenLocked(u64 device_token)
{
    for (Binding& b : g_bind)
    {
        if (b.frame_pending_reclaim && __atomic_load_n(&b.frame_owner_token, __ATOMIC_ACQUIRE) == device_token)
        {
            b.frame_dma_released = true;
            b.frame_check_session_on_idle = false;
        }
    }
    for (QuarantinedArea& q : g_quarantined)
    {
        if (__atomic_load_n(&q.token, __ATOMIC_ACQUIRE) == device_token)
        {
            FreeStaging(q.area);
            __atomic_store_n(&q.token, u64(0), __ATOMIC_SEQ_CST);
        }
    }
    ReapRetiredFramesLocked();
}

// Caller closed the gate (or never opened it). When `gate_drained` is false,
// a worker is still inside `b.gate` using `b.staging`/
// `b.xfer_token`/`b.session`: logically retire the block binding and bump
// epoch, publish `frame_owner_token` BEFORE clearing `b.token` so a concurrent
// MscDetachDevice lock-free pre-check never misses ownership, and keep the
// frame and transfer state completely intact until ReapRetiredFramesLocked
// observes the gate idle.
void RetireBinding(Binding& b, bool dma_released, bool gate_drained, bool check_session_on_idle = false)
{
    if (b.block_handle != storage::kBlockHandleInvalid)
        (void)storage::BlockDeviceUnregister(b.block_handle);
    b.block_handle = storage::kBlockHandleInvalid;
    const u64 owner_token = b.token != 0 ? b.token : b.xfer_token;
    BumpEpoch(b);
    b.bound = false;
    b.detach_pending_scans = 0;
    // Publish frame_owner_token BEFORE clearing b.token (SEQ_CST) so a
    // concurrent MscDetachDevice lock-free pre-check always observes at least
    // one of b.token, b.frame_owner_token, or g_quarantined[k].token.
    SetFrameOwnerToken(b, owner_token);
    SetToken(b, 0);
    if (gate_drained || UsbClassGateWaitIdle(b.gate, 0))
    {
        const bool safe_free = dma_released || (check_session_on_idle && owner_token != 0u &&
                                                xhci::XhciDeviceIsAlive(owner_token) && !b.session.wedged);
        ReleaseFrameIdleLocked(b, owner_token, safe_free);
        return;
    }
    b.frame_pending_reclaim = true;
    b.frame_dma_released = dma_released;
    b.frame_check_session_on_idle = check_session_on_idle && !dma_released;
    KLOG_WARN_V("drivers/usb/msc", "detach drain timed out - frame kept valid until worker exits, token", owner_token);
}

void ClearRetryBackoff(u64 token)
{
    if (token == 0u)
        return;
    for (RetryBackoff& r : g_retry)
    {
        if (r.token == token)
            r = RetryBackoff{};
    }
}

void RecordRetryBackoff(u64 token)
{
    if (token == 0u)
        return;
    RetryBackoff* empty = nullptr;
    for (RetryBackoff& r : g_retry)
    {
        if (r.token == token)
        {
            const u32 next_step =
                (r.step == 0u) ? 1u : ((r.step < kMaxRetryBackoffScans) ? (r.step * 2u) : kMaxRetryBackoffScans);
            r.step = next_step;
            r.scans_left = next_step;
            return;
        }
        if (r.token == 0u && empty == nullptr)
            empty = &r;
    }
    if (empty != nullptr)
        *empty = RetryBackoff{token, 1u, 1u};
}

// Returns true when `token` is in transient media-absence backoff; sets
// `*ready_to_retry` iff its cooldown has elapsed and it should be retried now.
bool CheckRetryBackoff(u64 token, bool* ready_to_retry)
{
    if (ready_to_retry != nullptr)
        *ready_to_retry = false;
    for (RetryBackoff& r : g_retry)
    {
        if (r.token != token)
            continue;
        if (r.scans_left > 0u)
        {
            --r.scans_left;
            return true;
        }
        if (ready_to_retry != nullptr)
            *ready_to_retry = true;
        return true;
    }
    return false;
}

void PruneDeadRetryBackoff()
{
    for (RetryBackoff& r : g_retry)
    {
        if (r.token != 0u && !xhci::XhciDeviceIsAlive(r.token))
            r = RetryBackoff{};
    }
}

bool TokenKnown(u64 token)
{
    for (const Binding& b : g_bind)
    {
        if (b.bound && b.token == token)
            return true;
    }
    for (u64 r : g_rejected)
    {
        if (r == token)
            return true;
    }
    return false;
}

void RememberRejected(u64 token)
{
    g_rejected[g_rejected_next] = token;
    g_rejected_next = (g_rejected_next + 1u) % kRejectedSlots;
}

Binding* FreeBinding()
{
    ReapRetiredFramesLocked();
    for (Binding& b : g_bind)
    {
        // A holder left inside a timed-out drain must leave and be reaped first.
        if (!b.bound && !b.frame_pending_reclaim && UsbClassGateWaitIdle(b.gate, 0))
            return &b;
    }
    return nullptr;
}

bool FetchConfig(u64 token, u8* cfg, u32* out_len)
{
    const u16 w_value = static_cast<u16>(u16(kDescTypeConfig) << 8);
    if (!xhci::XhciControlInByToken(token, kReqTypeStandardIn, kUsbReqGetDescriptor, w_value, 0, cfg, 9))
        return false;
    u32 total = u32(cfg[2]) | (u32(cfg[3]) << 8);
    if (total < 9)
        return false;
    if (total > kCfgBufBytes)
        total = kCfgBufBytes;
    if (!xhci::XhciControlInByToken(token, kReqTypeStandardIn, kUsbReqGetDescriptor, w_value, 0, cfg,
                                    static_cast<u16>(total)))
        return false;
    *out_len = total;
    return true;
}

void LogOnline(const Binding& b, u32 idx)
{
    u32 crc = 0;
    auto* sector = static_cast<u8*>(mm::KMalloc(b.geo.block_size));
    const bool read_ok = sector != nullptr && storage::BlockDeviceRead(b.block_handle, 0, 1, sector) == 0;
    if (read_ok)
        crc = util::Crc32(sector, b.geo.block_size);
    mm::KFree(sector);
    arch::SerialLineGuard guard;
    arch::SerialWrite("[usb-msc] online name=");
    arch::SerialWrite(kNames[idx]);
    arch::SerialWrite(" slot=");
    arch::SerialWriteHex(b.slot_id);
    arch::SerialWrite(" handle=");
    arch::SerialWriteHex(b.block_handle);
    arch::SerialWrite(" blocks=");
    arch::SerialWriteHex(b.geo.last_lba + 1u);
    arch::SerialWrite(" bs=");
    arch::SerialWriteHex(b.geo.block_size);
    arch::SerialWrite(" vendor=");
    arch::SerialWrite(b.geo.inquiry.vendor_id);
    arch::SerialWrite(" product=");
    arch::SerialWrite(b.geo.inquiry.product_id);
    arch::SerialWrite(read_ok ? " lba0-crc32=" : " lba0-read=FAILED");
    if (read_ok)
        arch::SerialWriteHex(crc);
    arch::SerialWrite("\n");
}

// Configure the device and identify LUN 0. Runs under g_life_mutex with the
// gate closed: the detach callback waits on g_life_mutex, and every
// transfer here fails fast once XhciPortDetach marked the device gone.
bool BringUp(Binding& b, u8 slot, u64 token, bool configured, bool* out_transient_retry)
{
    if (out_transient_retry != nullptr)
        *out_transient_retry = false;
    static u8 s_cfg[kCfgBufBytes]; // worker only, under g_life_mutex
    u32 cfg_len = 0;
    MscProtocolSelection sel{};
    // GAP: UAS (protocol 0x62) is never selected: the xHCI driver has no bulk stream contexts; UAS devices keep a
    // BOT interface at alt 0 -- revisit with xHCI stream support.
    if (!FetchConfig(token, s_cfg, &cfg_len) ||
        !MscSelectTransportProtocol(s_cfg, cfg_len, MscUsbSpeed::Unknown, &sel, /*allow_uas=*/false) ||
        sel.protocol != MscTransportProtocol::Bbb || !sel.bbb_pipes.valid)
    {
        KLOG_INFO_V("drivers/usb/msc", "no usable Bulk-Only interface - not bound, slot", slot);
        return false;
    }
    const BbbPipeMap& p = sel.bbb_pipes;
    // A composite whose HID function came up is already configured; SET_CONFIGURATION again would reset it.
    if (!configured && !xhci::XhciControlOutByToken(token, kReqTypeStandardOut, kUsbReqSetConfiguration, p.config_value,
                                                    0, nullptr, 0))
        return false;
    if (p.alt_setting != 0 && !xhci::XhciControlOutByToken(token, kReqTypeStandardIfaceOut, kUsbReqSetInterface,
                                                           p.alt_setting, p.interface_num, nullptr, 0))
        return false;
    // Serialised against TeardownDeviceState: XhciPortDetach runs the
    // detach callback (which takes g_life_mutex) before it.
    if (!xhci::XhciConfigureBulkEndpointByToken(token, p.bulk_in_ep, p.bulk_in_mps) ||
        !xhci::XhciConfigureBulkEndpointByToken(token, p.bulk_out_ep, p.bulk_out_mps))
        return false;

    const bool ac64 = xhci::XhciDeviceAllows64BitDma(token);
    if (!AllocStaging(ac64, &b.staging))
        return false;
    b.slot_id = slot;
    b.xfer_token = token;
    b.iface = p.interface_num;
    b.detach_pending_scans = 0;
    b.frame_pending_reclaim = false;
    b.frame_dma_released = false;
    b.frame_check_session_on_idle = false;
    SetFrameOwnerToken(b, 0);
    b.session = MscBotSession{};
    b.session.t.ctx = &b;
    b.session.t.bulk_out = &BulkOutCb;
    b.session.t.bulk_in = &BulkInCb;
    b.session.t.clear_halt = &ClearHaltCb;
    b.session.t.bot_reset = &BotResetCb;
    // GAP: LUN 0 only (no GET MAX LUN) -- multi-slot card readers expose their first slot; revisit with per-LUN
    // bindings.
    b.session.lun = 0;
    b.session.bulk_in_ep = p.bulk_in_ep;
    b.session.bulk_out_ep = p.bulk_out_ep;
    b.session.next_tag = 1;

    bool transient_no_media = false;
    const bool identified =
        MscBotIdentify(&b.session, &b.geo, kTurAttempts, &SleepBackoff, nullptr, &transient_no_media);
    if (!identified || !xhci::XhciDeviceIsAlive(token))
    {
        if (out_transient_retry != nullptr && transient_no_media && !MscBotSessionDead(b.session) &&
            xhci::XhciDeviceIsAlive(token))
        {
            *out_transient_retry = true;
        }
        // A wedged session may leave a TD owning the frame until the slot is disabled.
        ReleaseFrameIdleLocked(b, token, /*dma_released=*/!b.session.wedged);
        return false;
    }

    const u32 idx = static_cast<u32>(&b - g_bind);
    BumpEpoch(b);
    SetToken(b, token);
    UsbClassGateOpen(b.gate, slot, token);
    storage::BlockDesc desc{};
    desc.name = kNames[idx];
    desc.ops = &kMscBlockOps;
    desc.cookie = EncodeCookie(idx, LoadEpoch(b));
    desc.sector_size = b.geo.block_size;
    desc.sector_count = b.geo.last_lba + 1u;
    desc.is_ram_backed = false;
    b.block_handle = storage::BlockDeviceRegister(desc);
    if (b.block_handle == storage::kBlockHandleInvalid)
    {
        KLOG_ERROR("drivers/usb/msc", "block registry full - device not registered");
        const UsbClassGateDrain drain = UsbClassGateCloseAndDrain(b.gate, token, kMscDrainTicks);
        RetireBinding(b, /*dma_released=*/true, drain == UsbClassGateDrain::Drained);
        return false;
    }
    b.bound = true;
    LogOnline(b, idx);
    return true;
}

// Retire a binding the worker found dead: its session was lost (Reset
// Recovery failed), wedged (an unreclaimed timeout), invalidated by medium
// change, or its device token vanished (reset without a detach callback, or
// detach-pending exceeded the bounded wait). Lost/wedged devices are not
// rebound until re-enumeration; media-changed devices re-identify fresh.
void RetireDeadLocked(Binding& b)
{
    const bool token_live = xhci::XhciDeviceIsAlive(b.token);
    const bool detach_pending = !token_live && xhci::XhciDeviceDetachPending(b.token);
    if (token_live)
    {
        b.detach_pending_scans = 0;
    }
    else if (detach_pending)
    {
        ++b.detach_pending_scans;
    }
    if (token_live || (detach_pending && b.detach_pending_scans <= kMaxDetachPendingScans))
    {
        // The session is written by block ops under io_mutex; one in
        // progress means it is not dead yet (checked again next scan).
        // When XhciHealthPoll() marked the port gone while XhciHotplugPoll()
        // has not yet run XhciPortDetach() -> Disable Slot -> MscDetachDevice(),
        // defer retirement up to kMaxDetachPendingScans unless the session is
        // already dead so the clean detach callback can free the frame.
        if (!::duetos::sched::MutexTryLock(&b.io_mutex))
            return;
        const bool dead = MscBotSessionDead(b.session);
        ::duetos::sched::MutexUnlock(&b.io_mutex);
        if (!dead)
            return;
    }
    const u64 token = b.token;
    const UsbClassGateDrain drain = UsbClassGateCloseAndDrain(b.gate, token, kMscDrainTicks);
    if (drain == UsbClassGateDrain::NotBound)
        return;
    const bool gate_drained = (drain == UsbClassGateDrain::Drained);
    // Only inspect b.session.* once the gate actually drained (no concurrent
    // worker inside b.gate mutating b.session). When drain timed out, pass
    // dma_released=false so the staging frames are never freed while an in-flight
    // transfer may still wedge; ReapRetiredFramesLocked re-evaluates once idle.
    const bool media_swap_only =
        gate_drained && token_live && b.session.media_changed && !b.session.wedged && !b.session.lost;
    const bool dma_released = gate_drained && token_live && !b.session.wedged;
    RetireBinding(b, dma_released, gate_drained, /*check_session_on_idle=*/!gate_drained && token_live);
    if (token_live && !media_swap_only)
        RememberRejected(token);
    KLOG_WARN_V("drivers/usb/msc",
                media_swap_only ? "binding retired (medium changed - will re-identify), token"
                                : "binding retired (session lost / wedged or device reset), token",
                token);
}

bool PendingTake(u64 token)
{
    for (u64& t : g_pending)
    {
        if (t == token)
        {
            t = 0;
            return true;
        }
    }
    return false;
}

void ProbeAllLocked()
{
    ReapRetiredFramesLocked();
    PruneDeadRetryBackoff();
    for (Binding& b : g_bind)
    {
        if (b.bound)
            RetireDeadLocked(b);
    }
    u64 tokens[kScanSlots];
    const u32 n = xhci::XhciEnumerateDeviceTokens(tokens, kScanSlots);
    u64 seen[kScanSlots] = {};
    u32 seen_count = 0;
    for (u32 i = 0; i < n; ++i)
    {
        const u64 token = tokens[i];
        bool configured = false;
        u8 slot = 0;
        if (token == 0 || !xhci::XhciDeviceHasMassStorage(token, &configured, &slot))
            continue;
        if (TokenKnown(token))
            continue;
        bool retry_ready = false;
        const bool in_retry = CheckRetryBackoff(token, &retry_ready);
        if (in_retry && !retry_ready)
            continue;
        // Bind on the second scan that sees a new device (>= 1 s after
        // enumeration flagged it), so the enumerator has finished any
        // composite (HID) SET_CONFIGURATION before config_set is read.
        if (!in_retry && !PendingTake(token))
        {
            seen[seen_count++] = token;
            continue;
        }
        Binding* b = FreeBinding();
        if (b == nullptr)
        {
            KLOG_ONCE_WARN("drivers/usb/msc", "binding table full - mass-storage device ignored");
            break;
        }
        bool transient_retry = false;
        __atomic_store_n(&g_bringup_token, token, __ATOMIC_SEQ_CST);
        const bool up = BringUp(*b, slot, token, configured, &transient_retry);
        __atomic_store_n(&g_bringup_token, u64(0), __ATOMIC_SEQ_CST);
        if (up)
        {
            ClearRetryBackoff(token);
        }
        else if (transient_retry)
        {
            RecordRetryBackoff(token);
            KLOG_DEBUG_V("drivers/usb/msc", "medium transiently absent/not-ready - will retry with backoff, slot",
                         slot);
        }
        else
        {
            ClearRetryBackoff(token);
            RememberRejected(token);
            KLOG_WARN_V("drivers/usb/msc", "bring-up failed - not bound until re-plugged, slot", slot);
        }
    }
    for (u32 i = 0; i < kScanSlots; ++i)
        g_pending[i] = i < seen_count ? seen[i] : 0;
}

void WorkerEntry(void*)
{
    for (;;)
    {
        ::duetos::sched::MutexLock(&g_life_mutex);
        ProbeAllLocked();
        ::duetos::sched::MutexUnlock(&g_life_mutex);
        ::duetos::sched::SchedSleepTicks(100); // 1 s; no USB traffic unless a new MSC slot appeared
    }
}

} // namespace

void MscInit()
{
    static constinit bool s_started = false;
    if (s_started)
        return;
    for (Binding& b : g_bind)
        b.block_handle = storage::kBlockHandleInvalid;
    s_started = ::duetos::sched::SchedCreate(WorkerEntry, nullptr, "usb-msc").created;
    if (!s_started)
        KLOG_ERROR("drivers/usb/msc", "worker task create failed - USB mass storage unavailable");
}

bool MscDetachDevice(u64 device_token, bool dma_released)
{
    if (device_token == 0)
        return false;
    // Lock-free pre-check: read in reverse publication order
    // (g_bringup_token -> b.token -> b.frame_owner_token -> g_quarantined)
    // with SEQ_CST matching RetireBinding/ReleaseFrameIdleLocked so ownership
    // handoffs are indivisible to a concurrent detach.
    bool ours = __atomic_load_n(&g_bringup_token, __ATOMIC_SEQ_CST) == device_token;
    for (const Binding& b : g_bind)
        ours = ours || __atomic_load_n(&b.token, __ATOMIC_SEQ_CST) == device_token;
    for (const Binding& b : g_bind)
        ours = ours || __atomic_load_n(&b.frame_owner_token, __ATOMIC_SEQ_CST) == device_token;
    for (const QuarantinedArea& q : g_quarantined)
        ours = ours || __atomic_load_n(&q.token, __ATOMIC_SEQ_CST) == device_token;
    if (!ours)
        return false;
    ::duetos::sched::MutexLock(&g_life_mutex);
    ReapRetiredFramesLocked();
    ClearRetryBackoff(device_token);
    bool any = false;
    for (Binding& b : g_bind)
    {
        if (!b.bound || b.token != device_token)
            continue;
        const UsbClassGateDrain drain = UsbClassGateCloseAndDrain(b.gate, device_token, kMscDrainTicks);
        if (drain == UsbClassGateDrain::NotBound)
            continue;
        // Disable Slot completed (dma_released): the controller dropped the
        // slot, so even a wedged session's TD no longer owns the frame. If
        // the gate drain timed out, RetireBinding keeps the frame valid for
        // the in-flight worker and frees/quarantines it once the gate is idle.
        RetireBinding(b, dma_released, drain == UsbClassGateDrain::Drained);
        arch::SerialWrite("[usb-msc] detached - block device unregistered\n");
        any = true;
    }
    if (dma_released)
        ReclaimQuarantinedForTokenLocked(device_token);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    return any;
}

#if defined(DUETOS_HOST_TEST)
void MscTestProbeOnce()
{
    ::duetos::sched::MutexLock(&g_life_mutex);
    ProbeAllLocked();
    ::duetos::sched::MutexUnlock(&g_life_mutex);
}

void MscTestResetState()
{
    ::duetos::sched::MutexLock(&g_life_mutex);
    for (Binding& b : g_bind)
    {
        b = Binding{};
        b.block_handle = storage::kBlockHandleInvalid;
    }
    for (QuarantinedArea& q : g_quarantined)
        q = QuarantinedArea{};
    for (RetryBackoff& r : g_retry)
        r = RetryBackoff{};
    for (u64& r : g_rejected)
        r = 0;
    g_rejected_next = 0;
    for (u64& p : g_pending)
        p = 0;
    __atomic_store_n(&g_bringup_token, u64(0), __ATOMIC_SEQ_CST);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
}
#endif

} // namespace duetos::drivers::usb::msc
