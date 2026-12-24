#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_pci.h"

#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

/*
 * virtio-balloon — hypervisor-controlled memory pressure.
 *
 * Spec: virtio 1.0 §5.5. The host changes its desired guest
 * memory footprint by writing `num_pages` (the target page
 * count to inflate to) into device_cfg + 0; the driver reads
 * that target, allocates the requested pages from the guest
 * pool, and posts their guest-physical PFNs through the
 * inflateq (queue 0). Pages handed back via deflateq (queue 1).
 * An optional statsq (queue 2) carries host-pollable guest
 * memory statistics.
 *
 * This file: probe + feature negotiate, inflateq + deflateq, and
 * VirtioBalloonReconcile, which reads the host's num_pages target,
 * allocates (inflate) or returns (deflate) pages in bounded steps
 * (virtio_irq_contract::ComputeBalloonStep), posts their PFNs on the
 * matching queue, and reports acknowledged pages through `actual`. No
 * statsq. Policy ("when does the kernel agree to give up memory?") stays
 * the step planner's.
 *
 * DMA (DP-20): the device reads exactly one guest buffer, the PFN array
 * page, so only that page (and the queue rings) is mapped in the device's
 * DMA domain. Ballooned frames are handed over by PFN: the device never
 * DMAs into them, so they are deliberately NOT mapped — a buggy or hostile
 * device cannot reach guest memory through the balloon.
 */

namespace duetos::drivers::virtio
{

namespace
{
// Optional feature bits — landmarks for the next slice. Marked
// maybe_unused so the v0 probe doesn't warn on the unused
// constants.
[[maybe_unused]] inline constexpr u64 kBalloonFeatureMustTellHost = 1ULL << 0;
[[maybe_unused]] inline constexpr u64 kBalloonFeatureStatsVq = 1ULL << 1;
[[maybe_unused]] inline constexpr u64 kBalloonFeatureDeflateOnOom = 1ULL << 2;

struct BalloonState
{
    bool attached;
    bool up;
    u8 irq_vector;
    volatile u8 q_done;
    u8 _pad[4];
    VirtioPciLayout layout;
    VirtioQueue inflateq; // queue 0
    VirtioQueue deflateq; // queue 1
    sync::SpinLock vq_lock;
    mm::PhysAddr pfn_buf_phys;
    u32* pfn_buf_virt;
    // DMA identity the PFN page is mapped in (captured at allocation:
    // VirtioPciParkUnclaimed clears layout.dma_device before the page is
    // freed). Non-owning.
    mm::DmaDevice* pfn_buf_dma;
    u32 held_count;
    // Pages the device has acknowledged as inflated: what `actual` reports.
    // held_count additionally includes an inflate batch still in flight.
    u32 acked_count;
    bool reset_leak_warned; // one WARN per boot for an unacknowledged reset
    // Reconcile worker (S27). `attach_gen` identifies one attach so a worker
    // from an earlier attach exits instead of touching the next; `reconcile_busy`
    // is the try-lock a worker pass holds while it uses the queues and frames,
    // which VirtioBalloonQuiesce waits on before it frees them.
    u32 attach_gen;
    volatile u32 reconcile_busy;
    u64 irq_notifications;
    mm::PhysAddr held_frames[virtio_irq_contract::kBalloonMaxInflatedFrames];
};

constinit BalloonState g_balloon = {};

void DrainBalloonQueuesLocked(bool from_irq)
{
    u32 head = 0;
    u32 used_len = 0;
    while (VirtioQueueTryPop(&g_balloon.inflateq, &head, &used_len))
    {
        __atomic_store_n(&g_balloon.q_done, 1u, __ATOMIC_RELEASE);
        if (from_irq)
            ++g_balloon.irq_notifications;
    }
    while (VirtioQueueTryPop(&g_balloon.deflateq, &head, &used_len))
    {
        __atomic_store_n(&g_balloon.q_done, 1u, __ATOMIC_RELEASE);
        if (from_irq)
            ++g_balloon.irq_notifications;
    }
}

void VirtioBalloonIrqHandler()
{
    auto flags = sync::SpinLockAcquire(g_balloon.vq_lock);
    DrainBalloonQueuesLocked(/*from_irq=*/true);
    sync::SpinLockRelease(g_balloon.vq_lock, flags);
}

// Outcome of one PFN batch. Only kNotPublished means the device never
// saw the list; after publication the device may read the PFNs (and, on
// inflate, discard those pages' contents) at any point until it returns
// the chain, so a batch that was not acknowledged is kInFlight and its
// frames must stay held.
enum class PfnSubmit : u8
{
    kAcked,
    kNotPublished,
    kInFlight,
};

PfnSubmit SubmitPfnBatch(VirtioQueue* q, u32 count)
{
    if (!g_balloon.up || q == nullptr || !q->up || count == 0 || count > virtio_irq_contract::kBalloonMaxStepPages ||
        g_balloon.pfn_buf_virt == nullptr)
        return PfnSubmit::kNotPublished;

    {
        auto flags = sync::SpinLockAcquire(g_balloon.vq_lock);
        DrainBalloonQueuesLocked(/*from_irq=*/false);
        __atomic_store_n(&g_balloon.q_done, 0u, __ATOMIC_RELEASE);

        VirtqDesc* d = const_cast<VirtqDesc*>(q->desc);
        d[0].addr = g_balloon.pfn_buf_phys;
        d[0].len = count * static_cast<u32>(sizeof(u32));
        d[0].flags = 0;
        d[0].next = 0;
        VirtioQueuePublish(&g_balloon.layout, q, /*desc_head=*/0);
        sync::SpinLockRelease(g_balloon.vq_lock, flags);
    }

    for (u32 spin = 0; spin < 1000000; ++spin)
    {
        if (__atomic_load_n(&g_balloon.q_done, __ATOMIC_ACQUIRE) != 0)
            return PfnSubmit::kAcked;
        if ((spin & 0xFFu) == 0u && VirtioPciDeviceGone(&g_balloon.layout))
        {
            g_balloon.up = false;
            return PfnSubmit::kInFlight;
        }
        {
            auto flags = sync::SpinLockAcquire(g_balloon.vq_lock);
            DrainBalloonQueuesLocked(/*from_irq=*/false);
            sync::SpinLockRelease(g_balloon.vq_lock, flags);
        }
        if (__atomic_load_n(&g_balloon.q_done, __ATOMIC_ACQUIRE) != 0)
            return PfnSubmit::kAcked;
        asm volatile("pause" ::: "memory");
    }
    // The device may still own descriptor 0, the PFN scratch page and
    // every frame it lists. Stop the balloon (no later submit reuses
    // desc 0 / pfn_buf, no reconcile runs) and leave the frames held;
    // VirtioBalloonQuiesce returns them only after it resets the device.
    g_balloon.up = false;
    KLOG_WARN("drivers/virtio/balloon", "PFN batch completion timed out; balloon stopped, frames held until reset");
    return PfnSubmit::kInFlight;
}

void WriteActualPages(u32 actual)
{
    if (g_balloon.layout.device_cfg != nullptr && VirtioDeviceCfgCovers(g_balloon.layout.device_cfg_length, 4u, 4u))
        *reinterpret_cast<volatile u32*>(g_balloon.layout.device_cfg + 4) = actual;
}

// Host target poll period for the reconcile worker (S27): 1 s at the 100 Hz
// scheduler tick. The host changes `num_pages` at any time, but reacting
// within a second is ample for a memory-pressure hint, and one wakeup per
// second is free.
inline constexpr u64 kBalloonWorkerPollTicks = 100;

bool WorkerAttachCurrent(u32 gen)
{
    return __atomic_load_n(&g_balloon.attached, __ATOMIC_SEQ_CST) &&
           __atomic_load_n(&g_balloon.attach_gen, __ATOMIC_ACQUIRE) == gen;
}

// One worker pass. The busy try-lock is taken BEFORE the attach check: a
// concurrent VirtioBalloonQuiesce clears `attached`, then waits for the lock
// to clear, so a pass either sees the detach and does nothing or finishes
// before the frames and queues are freed. This is a store-then-load (Dekker)
// handshake: each side stores its flag and then loads the other's, and
// release/acquire alone would let both read stale values. Hence seq_cst on
// all four accesses (the worker's busy exchange and attached load, Quiesce's
// attached store and busy load).
void WorkerReconcileOnce(u32 gen)
{
    if (__atomic_exchange_n(&g_balloon.reconcile_busy, 1u, __ATOMIC_SEQ_CST) != 0u)
        return;
    if (WorkerAttachCurrent(gen) && g_balloon.up)
        (void)VirtioBalloonReconcile();
    __atomic_store_n(&g_balloon.reconcile_busy, 0u, __ATOMIC_RELEASE);
}

// Task context. Reconciles the host's target outside IRQ context for as long
// as the attach it was spawned for lives. A balloon stopped by an
// unacknowledged batch (`up` false) is left alone until detach.
void VirtioBalloonWorker(void* arg)
{
    const u32 gen = static_cast<u32>(reinterpret_cast<u64>(arg));
    while (WorkerAttachCurrent(gen))
    {
        duetos::sched::SchedSleepTicks(kBalloonWorkerPollTicks);
        if (!WorkerAttachCurrent(gen))
            break;
        WorkerReconcileOnce(gen);
    }
}
} // namespace

u32 VirtioBalloonReconcile()
{
    if (!g_balloon.up || g_balloon.layout.device_cfg == nullptr ||
        !VirtioDeviceCfgCovers(g_balloon.layout.device_cfg_length, 0u, 4u))
        return g_balloon.held_count;
    if (VirtioPciDeviceGone(&g_balloon.layout))
    {
        g_balloon.up = false;
        return g_balloon.held_count;
    }

    const u32 target_pages = *reinterpret_cast<volatile u32*>(g_balloon.layout.device_cfg + 0);
    if (VirtioMmioGone32(target_pages))
    {
        g_balloon.up = false;
        return g_balloon.held_count;
    }
    const u64 free_frames = mm::FreeFramesCount();
    const u64 total_frames = mm::TotalFrames();
    const auto plan =
        virtio_irq_contract::ComputeBalloonStep(target_pages, g_balloon.held_count, free_frames, total_frames);

    if (plan.action == virtio_irq_contract::BalloonAction::Inflate && plan.step_pages > 0)
    {
        u32 allocated = 0;
        for (u32 i = 0; i < plan.step_pages && g_balloon.held_count < virtio_irq_contract::kBalloonMaxInflatedFrames;
             ++i)
        {
            // Plain frame, never mapped in the device's DMA domain: the host
            // takes it by PFN, the device does not DMA into it.
            auto frame_r = mm::AllocateUserFrame();
            if (!frame_r)
                break;
            const mm::PhysAddr phys = frame_r.value();
            const u64 pfn64 = phys >> mm::kPageSizeLog2;
            if (pfn64 > 0xFFFFFFFFULL)
            {
                mm::FreeFrame(phys);
                break;
            }
            g_balloon.held_frames[g_balloon.held_count++] = phys;
            g_balloon.pfn_buf_virt[allocated++] = static_cast<u32>(pfn64);
        }
        if (allocated > 0)
        {
            // Only a batch the device never saw goes straight back to the
            // allocator. An in-flight (timed-out) batch stays in
            // held_frames: the host may already have taken those pages.
            const PfnSubmit result = SubmitPfnBatch(&g_balloon.inflateq, allocated);
            if (result == PfnSubmit::kNotPublished)
            {
                for (u32 i = 0; i < allocated; ++i)
                {
                    const mm::PhysAddr phys = g_balloon.held_frames[--g_balloon.held_count];
                    mm::FreeFrame(phys);
                }
            }
            // `actual` tells the host how many pages the guest has given
            // up; it reports only acknowledged ones. An in-flight batch
            // stays held but is never claimed as inflated.
            if (result == PfnSubmit::kAcked)
                g_balloon.acked_count += allocated;
            WriteActualPages(g_balloon.acked_count);
        }
    }
    else if (plan.action == virtio_irq_contract::BalloonAction::Deflate && plan.step_pages > 0)
    {
        const u32 count = (plan.step_pages <= g_balloon.held_count) ? plan.step_pages : g_balloon.held_count;
        for (u32 i = 0; i < count; ++i)
        {
            const mm::PhysAddr phys = g_balloon.held_frames[g_balloon.held_count - 1 - i];
            g_balloon.pfn_buf_virt[i] = static_cast<u32>(phys >> mm::kPageSizeLog2);
        }
        // Frames return to the allocator only once the device has
        // acknowledged the deflate (virtio 1.x 5.5.6); otherwise they stay
        // held until a device reset.
        if (count > 0 && SubmitPfnBatch(&g_balloon.deflateq, count) == PfnSubmit::kAcked)
        {
            for (u32 i = 0; i < count; ++i)
            {
                const mm::PhysAddr phys = g_balloon.held_frames[--g_balloon.held_count];
                mm::FreeFrame(phys);
            }
            g_balloon.acked_count = (count <= g_balloon.acked_count) ? g_balloon.acked_count - count : 0;
            WriteActualPages(g_balloon.acked_count);
        }
    }
    else
    {
        WriteActualPages(g_balloon.acked_count);
    }
    return g_balloon.held_count;
}

bool VirtioBalloonProbe(const VirtioPciLayout& L)
{
    if (g_balloon.attached)
    {
        KLOG_WARN("drivers/virtio/balloon", "second device detected; v0 supports only one");
        return false;
    }

    VirtioPciLayout layout = L;
    if (!VirtioNegotiate(&layout, kFeatureVersion1))
    {
        KLOG_WARN("drivers/virtio/balloon", "feature negotiation failed");
        return false;
    }

    // device_cfg layout (virtio 1.0 §5.5.4):
    //   u32 num_pages    target page count to inflate to
    //   u32 actual       driver's currently-reported count
    u32 num_pages = 0;
    u32 actual = 0;
    if (layout.device_cfg != nullptr && VirtioDeviceCfgCovers(layout.device_cfg_length, 0u, 8u))
    {
        num_pages = *reinterpret_cast<volatile u32*>(layout.device_cfg + 0);
        actual = *reinterpret_cast<volatile u32*>(layout.device_cfg + 4);
    }
    if (!VirtioQueueSetup(&layout, &g_balloon.inflateq, /*queue_index=*/0, kVirtqDefaultSize))
    {
        KLOG_WARN("drivers/virtio/balloon", "inflateq setup failed");
        return false;
    }
    if (!VirtioQueueSetup(&layout, &g_balloon.deflateq, /*queue_index=*/1, kVirtqDefaultSize))
    {
        VirtioQueueTeardown(&g_balloon.inflateq);
        KLOG_WARN("drivers/virtio/balloon", "deflateq setup failed");
        return false;
    }

    // The PFN array is the one buffer the device reads: zeroed and mapped in
    // the device's DMA domain.
    u64 pfn_phys = 0;
    void* pfn_virt = nullptr;
    if (!VirtioDmaAllocPage(&layout, &pfn_phys, &pfn_virt))
    {
        VirtioQueueTeardown(&g_balloon.deflateq);
        VirtioQueueTeardown(&g_balloon.inflateq);
        KLOG_WARN("drivers/virtio/balloon", "PFN scratch page alloc failed");
        return false;
    }
    g_balloon.pfn_buf_phys = pfn_phys;
    g_balloon.pfn_buf_virt = static_cast<u32*>(pfn_virt);
    g_balloon.pfn_buf_dma = layout.dma_device;

    VirtioQueue* const queues[2] = {&g_balloon.inflateq, &g_balloon.deflateq};
    g_balloon.irq_vector = VirtioBindQueuesMsix(&layout, queues, 2, VirtioBalloonIrqHandler);
    if (g_balloon.irq_vector != 0)
    {
        KLOG_INFO_V("drivers/virtio/balloon", "MSI-X bound; vector", static_cast<u64>(g_balloon.irq_vector));
    }
    else
    {
        KLOG_INFO("drivers/virtio/balloon", "MSI-X unavailable — polling mode");
    }

    // Spec §3.1.1 step 8 — both queues are up, finalise the device.
    VirtioMarkDriverOk(&layout);
    g_balloon.layout = layout;
    g_balloon.held_count = 0;
    g_balloon.acked_count = 0;
    __atomic_store_n(&g_balloon.attach_gen, g_balloon.attach_gen + 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_balloon.attached, true, __ATOMIC_RELEASE);
    g_balloon.up = true;

    const u32 reconciled_actual = VirtioBalloonReconcile();
    KLOG_INFO_2V("drivers/virtio/balloon", "attached", "num-pages-target", static_cast<u64>(num_pages), "actual",
                 static_cast<u64>(reconciled_actual != 0 ? reconciled_actual : actual));
    // S27: keep following the host's target after boot. A failed spawn leaves
    // the balloon at its probe-time size, as before.
    if (duetos::sched::SchedCreate(&VirtioBalloonWorker,
                                   reinterpret_cast<void*>(static_cast<u64>(g_balloon.attach_gen)),
                                   "virtio-balloon") == nullptr)
    {
        KLOG_WARN("drivers/virtio/balloon", "reconcile worker spawn failed; target followed at probe only");
    }
    return true;
}

void VirtioBalloonQuiesce()
{
    {
        auto flags = sync::SpinLockAcquire(g_balloon.vq_lock);
        if (!g_balloon.attached)
        {
            sync::SpinLockRelease(g_balloon.vq_lock, flags);
            return;
        }
        g_balloon.up = false;
        __atomic_store_n(&g_balloon.attached, false, __ATOMIC_SEQ_CST);
        sync::SpinLockRelease(g_balloon.vq_lock, flags);
    }
    // A reconcile pass that started before the flags flipped still owns the
    // queues and frames: let it finish before anything is freed. Task context
    // (detach), and a pass is bounded by the PFN batch spin.
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    while (__atomic_load_n(&g_balloon.reconcile_busy, __ATOMIC_SEQ_CST) != 0u)
        duetos::sched::SchedYield();
    // Disable BME and reset device BEFORE clearing the IDT slot or freeing
    // queue/scratch DMA frames.
    // An unconfirmed stop means the device may still signal its MSI-X entry:
    // quarantine the vector (field cleared, handler stays bound and only
    // drains rings that are no longer `up`) instead of returning it to the
    // pool, where another driver could be handed it.
    const bool reset_acked = VirtioPciParkUnclaimed(&g_balloon.layout);
    if (g_balloon.irq_vector != 0)
    {
        if (reset_acked)
            duetos::arch::IrqFreeVector(g_balloon.irq_vector);
        else
            KLOG_WARN_V("drivers/virtio/balloon", "device stop unconfirmed; MSI-X vector quarantined",
                        static_cast<u64>(g_balloon.irq_vector));
        g_balloon.irq_vector = 0;
    }
    auto flags = sync::SpinLockAcquire(g_balloon.vq_lock);
    if (!reset_acked)
    {
        // The device never acknowledged the reset, so it may still act on
        // a PFN list (or ring) it already fetched: discarding a page the
        // guest has since reallocated. Keep every balloon frame, the PFN
        // scratch page and the queue rings allocated for the rest of the
        // boot (forget them, never FreeFrame). Bounded leak: at most
        // kBalloonMaxInflatedFrames + 1 scratch + the ring pages.
        if (!g_balloon.reset_leak_warned)
        {
            g_balloon.reset_leak_warned = true;
            KLOG_WARN_V("drivers/virtio/balloon", "device reset not acknowledged; frames kept allocated",
                        static_cast<u64>(g_balloon.held_count));
        }
        for (u32 i = 0; i < g_balloon.held_count; ++i)
            g_balloon.held_frames[i] = mm::kNullFrame;
        g_balloon.held_count = 0;
        g_balloon.acked_count = 0;
        g_balloon.inflateq = {};
        g_balloon.deflateq = {};
        g_balloon.pfn_buf_phys = mm::kNullFrame;
        g_balloon.pfn_buf_virt = nullptr;
        g_balloon.pfn_buf_dma = nullptr;
        g_balloon.layout = {};
        g_balloon.q_done = 0;
        sync::SpinLockRelease(g_balloon.vq_lock, flags);
        return;
    }
    for (u32 i = 0; i < g_balloon.held_count; ++i)
    {
        if (g_balloon.held_frames[i] != mm::kNullFrame)
            mm::FreeFrame(g_balloon.held_frames[i]);
        g_balloon.held_frames[i] = mm::kNullFrame;
    }
    g_balloon.held_count = 0;
    g_balloon.acked_count = 0;
    VirtioQueueTeardown(&g_balloon.inflateq);
    VirtioQueueTeardown(&g_balloon.deflateq);
    if (g_balloon.pfn_buf_phys != mm::kNullFrame)
    {
        // Unmapped from the domain first (leaked if the unmap fails).
        VirtioPciLayout owner = {};
        owner.dma_device = g_balloon.pfn_buf_dma;
        VirtioDmaFreePage(&owner, g_balloon.pfn_buf_phys);
        g_balloon.pfn_buf_phys = mm::kNullFrame;
        g_balloon.pfn_buf_virt = nullptr;
        g_balloon.pfn_buf_dma = nullptr;
    }
    g_balloon.layout = {};
    g_balloon.q_done = 0;
    sync::SpinLockRelease(g_balloon.vq_lock, flags);
}

bool VirtioBalloonDetach(pci::DeviceAddress addr)
{
    if (!g_balloon.attached || !virtio_irq_contract::SameBdf(g_balloon.layout.addr, addr))
        return false;
    VirtioBalloonQuiesce();
    return true;
}

} // namespace duetos::drivers::virtio
