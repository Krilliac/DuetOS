#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_pci.h"

#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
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
 * v0 (this file): probe + feature negotiate + read num_pages /
 * actual from device_cfg + log them. No queue setup, no
 * inflate/deflate dispatch yet. The point of v0 is twofold:
 *
 *   - Make balloon devices SHOW UP in the boot log + the
 *     fabric's `VirtioStats` instead of being silently ignored.
 *   - Lay the device_cfg-layout groundwork so the next slice
 *     just adds the queues + the inflate handler.
 *
 * Once the queues land, the inflate handler reads the current
 * num_pages, computes the delta against `actual`, allocates
 * pages via `mm::AllocateFrame`, writes their PFNs to the
 * inflateq, and bumps `actual`. The deflate handler runs the
 * reverse path on host-issued shrink. Both are spec-pure; the
 * complexity is policy ("when does the kernel agree to give up
 * memory?" / "how do we avoid OOM-induced thrash?") — that
 * lands with a real hypervisor workload, not as a bare driver.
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
    u32 held_count;
    // Pages the device has acknowledged as inflated: what `actual` reports.
    // held_count additionally includes an inflate batch still in flight.
    u32 acked_count;
    bool reset_leak_warned; // one WARN per boot for an unacknowledged reset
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
    if (g_balloon.layout.device_cfg != nullptr)
        *reinterpret_cast<volatile u32*>(g_balloon.layout.device_cfg + 4) = actual;
}
} // namespace

u32 VirtioBalloonReconcile()
{
    if (!g_balloon.up || g_balloon.layout.device_cfg == nullptr)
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
            auto frame_r = mm::AllocateFrame();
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
    if (layout.device_cfg != nullptr)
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

    auto pfn_phys_r = mm::AllocateFrame();
    if (!pfn_phys_r)
    {
        VirtioQueueTeardown(&g_balloon.deflateq);
        VirtioQueueTeardown(&g_balloon.inflateq);
        KLOG_WARN("drivers/virtio/balloon", "PFN scratch page alloc failed");
        return false;
    }
    g_balloon.pfn_buf_phys = pfn_phys_r.value();
    g_balloon.pfn_buf_virt = static_cast<u32*>(mm::PhysToVirt(g_balloon.pfn_buf_phys));
    for (u32 i = 0; i < 1024; ++i)
        g_balloon.pfn_buf_virt[i] = 0;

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
    g_balloon.attached = true;
    g_balloon.up = true;

    const u32 reconciled_actual = VirtioBalloonReconcile();
    KLOG_INFO_2V("drivers/virtio/balloon", "attached", "num-pages-target", static_cast<u64>(num_pages), "actual",
                 static_cast<u64>(reconciled_actual != 0 ? reconciled_actual : actual));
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
        g_balloon.attached = false;
        sync::SpinLockRelease(g_balloon.vq_lock, flags);
    }
    // Disable BME and reset device BEFORE clearing the IDT slot or freeing
    // queue/scratch DMA frames.
    const bool reset_acked = VirtioPciParkUnclaimed(&g_balloon.layout);
    if (g_balloon.irq_vector != 0)
    {
        duetos::arch::IrqInstall(g_balloon.irq_vector, nullptr);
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
        mm::FreeFrame(g_balloon.pfn_buf_phys);
        g_balloon.pfn_buf_phys = mm::kNullFrame;
        g_balloon.pfn_buf_virt = nullptr;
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
