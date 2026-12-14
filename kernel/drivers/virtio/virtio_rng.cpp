#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_pci.h"

#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sync/spinlock.h"
#include "util/random.h"

/*
 * virtio-rng — entropy provider.
 *
 * Real driver: one virtqueue (requestq). Driver pushes a single
 * device-writable descriptor pointing at a kernel-owned buffer;
 * device fills it with hardware/host entropy and signals via the
 * used ring. When MSI-X is available, completions are drained in
 * the MSI-X ISR with a self-healing used-ring sweep in the waiter;
 * when MSI-X is unavailable (`Unsupported`), the driver degrades
 * gracefully to polling.
 */

namespace duetos::drivers::virtio
{

namespace
{

struct RngState
{
    VirtioPciLayout layout;
    VirtioQueue q;
    sync::SpinLock vq_lock;
    mm::PhysAddr buf_phys;
    void* buf_virt;
    // DMA identity the entropy page is mapped in (captured at allocation:
    // VirtioPciParkUnclaimed clears layout.dma_device before the page is
    // freed). Non-owning.
    mm::DmaDevice* buf_dma;
    bool req_in_flight;
    u8 irq_vector;
    volatile u8 req_done;
    u32 completed_len;
    u64 irq_completions;
    bool entropy_pulled;
};

constinit RngState g_rng = {};

u32 DrainRngUsed(bool from_irq)
{
    u32 drained = 0;
    auto flags = sync::SpinLockAcquire(g_rng.vq_lock);
    u32 head = 0;
    u32 used_len = 0;
    while (VirtioQueueTryPop(&g_rng.q, &head, &used_len))
    {
        g_rng.completed_len = used_len;
        __atomic_store_n(&g_rng.req_done, 1u, __ATOMIC_RELEASE);
        if (from_irq)
            ++g_rng.irq_completions;
        ++drained;
    }
    sync::SpinLockRelease(g_rng.vq_lock, flags);
    return drained;
}

void VirtioRngIrqHandler()
{
    (void)DrainRngUsed(/*from_irq=*/true);
}

bool PullEntropy(VirtioPciLayout* L, VirtioQueue* q)
{
    constexpr u32 kBufLen = 64;

    if (g_rng.req_in_flight)
    {
        if (__atomic_load_n(&g_rng.req_done, __ATOMIC_ACQUIRE) == 0)
            (void)DrainRngUsed(/*from_irq=*/false);
        if (__atomic_load_n(&g_rng.req_done, __ATOMIC_ACQUIRE) == 0)
        {
            KLOG_WARN("drivers/virtio/rng", "previous entropy request still in flight; skipping resubmit");
            return false;
        }
        g_rng.req_in_flight = false;
        const u8* prev_buf = static_cast<const u8*>(g_rng.buf_virt);
        const u32 used_len = g_rng.completed_len;
        const u32 mix_len = (used_len < kBufLen) ? used_len : kBufLen;
        if (prev_buf != nullptr && mix_len > 0)
            ::duetos::core::RandomMix(prev_buf, mix_len);
        return true;
    }

    if (g_rng.buf_phys == 0)
    {
        // Device-writable page: registered in the device's DMA domain.
        u64 phys = 0;
        void* virt = nullptr;
        if (!VirtioDmaAllocPage(L, &phys, &virt))
        {
            KLOG_WARN("drivers/virtio/rng", "entropy buffer alloc failed");
            return false;
        }
        g_rng.buf_phys = phys;
        g_rng.buf_virt = virt;
        g_rng.buf_dma = L->dma_device;
    }

    u8* buf = static_cast<u8*>(g_rng.buf_virt);
    for (u32 i = 0; i < kBufLen; ++i)
        buf[i] = 0;

    {
        auto flags = sync::SpinLockAcquire(g_rng.vq_lock);
        __atomic_store_n(&g_rng.req_done, 0u, __ATOMIC_RELEASE);
        g_rng.completed_len = 0;
        g_rng.req_in_flight = true;
        q->desc[0].addr = g_rng.buf_phys;
        q->desc[0].len = kBufLen;
        q->desc[0].flags = kVirtqDescWrite;
        q->desc[0].next = 0;
        VirtioQueuePublish(L, q, /*desc_head=*/0);
        sync::SpinLockRelease(g_rng.vq_lock, flags);
    }

    for (u32 spin = 0; spin < 1000000; ++spin)
    {
        if ((spin & 0xFFu) == 0u && VirtioPciDeviceGone(L))
        {
            g_rng.req_in_flight = false;
            return false;
        }
        if (__atomic_load_n(&g_rng.req_done, __ATOMIC_ACQUIRE) == 0)
            (void)DrainRngUsed(/*from_irq=*/false);
        if (__atomic_load_n(&g_rng.req_done, __ATOMIC_ACQUIRE) != 0)
        {
            g_rng.req_in_flight = false;
            const u32 used_len = g_rng.completed_len;
            const u32 mix_len = (used_len < kBufLen) ? used_len : kBufLen;
            ::duetos::core::RandomMix(buf, mix_len);
            // Never log the bytes themselves: they are credited toward the
            // pool's seed (core::RandomIsSeeded).
            KLOG_INFO_V("drivers/virtio/rng", "entropy pulled + mixed; bytes", static_cast<u64>(mix_len));
            return true;
        }
        asm volatile("pause" ::: "memory");
    }
    // Leave buf_phys + desc[0] live while the device still owns the descriptor;
    // freed only in VirtioRngQuiesce after BME clear + device reset.
    KLOG_WARN("drivers/virtio/rng", "entropy poll timed out; retaining DMA frame until quiesce");
    return false;
}
} // namespace

bool VirtioRngProbe(const VirtioPciLayout& L)
{
    VirtioPciLayout layout = L;
    if (!VirtioNegotiate(&layout, kFeatureVersion1))
    {
        KLOG_WARN("drivers/virtio/rng", "feature negotiation failed");
        return false;
    }

    if (!VirtioQueueSetup(&layout, &g_rng.q, /*queue_index=*/0, kVirtqDefaultSize))
    {
        KLOG_WARN("drivers/virtio/rng", "requestq setup failed");
        return false;
    }

    VirtioQueue* const queues[1] = {&g_rng.q};
    g_rng.irq_vector = VirtioBindQueuesMsix(&layout, queues, 1, VirtioRngIrqHandler);
    if (g_rng.irq_vector != 0)
    {
        KLOG_INFO_V("drivers/virtio/rng", "MSI-X bound; vector", static_cast<u64>(g_rng.irq_vector));
    }
    else
    {
        KLOG_INFO("drivers/virtio/rng", "MSI-X unavailable — polling mode");
    }

    g_rng.layout = layout;
    VirtioMarkDriverOk(&layout);

    if (PullEntropy(&g_rng.layout, &g_rng.q))
        g_rng.entropy_pulled = true;
    KLOG_INFO_V("drivers/virtio/rng", "attached", static_cast<u64>(g_rng.entropy_pulled ? 1 : 0));
    return true;
}

void VirtioRngQuiesce()
{
    {
        auto flags = sync::SpinLockAcquire(g_rng.vq_lock);
        if (!g_rng.q.up)
        {
            sync::SpinLockRelease(g_rng.vq_lock, flags);
            return;
        }
        sync::SpinLockRelease(g_rng.vq_lock, flags);
    }
    // Disable BME and reset device BEFORE uninstalling the IDT handler or
    // releasing virtqueue ring pages.
    const bool quiescent = VirtioPciParkUnclaimed(&g_rng.layout);
    if (quiescent)
    {
        if (g_rng.irq_vector != 0)
            duetos::arch::IrqFreeVector(g_rng.irq_vector);
    }
    else
    {
        // Device may still access DMA rings or (in MSI-X mode) signal its
        // vector: quarantine any vector (field cleared, handler stays bound
        // and sees q.up == false) and log the bounded leak accurately for
        // whichever interrupt mode was active.
        if (g_rng.irq_vector != 0)
        {
            KLOG_WARN_V("drivers/virtio/rng", "device stop unconfirmed; DMA and MSI-X vector retained",
                        static_cast<u64>(g_rng.irq_vector));
        }
        else
        {
            KLOG_WARN("drivers/virtio/rng", "device stop unconfirmed; DMA retained (polling mode)");
        }
    }
    g_rng.irq_vector = 0;
    // Unpublish under the lock, release the pages after it: freeing a page
    // mapped in a per-device domain unmaps it and waits for the IOTLB flush,
    // which must not run with interrupts off under a spinlock.
    VirtioQueue dead_q = {};
    u64 dead_buf_phys = 0;
    mm::DmaDevice* dead_buf_dma = nullptr;
    auto flags = sync::SpinLockAcquire(g_rng.vq_lock);
    dead_q = g_rng.q;
    g_rng.q = {};
    dead_buf_phys = g_rng.buf_phys;
    dead_buf_dma = g_rng.buf_dma;
    g_rng.buf_phys = 0;
    g_rng.buf_virt = nullptr;
    g_rng.buf_dma = nullptr;
    g_rng.req_in_flight = false;
    g_rng.layout = {};
    g_rng.req_done = 0;
    g_rng.completed_len = 0;
    g_rng.entropy_pulled = false;
    sync::SpinLockRelease(g_rng.vq_lock, flags);

    if (!quiescent)
        return; // keep ring and entropy DMA page allocated (bounded leak)

    VirtioQueueTeardown(&dead_q);
    if (dead_buf_phys != 0)
    {
        // Unmapped from the domain first (leaked if the unmap fails).
        VirtioPciLayout owner = {};
        owner.dma_device = dead_buf_dma;
        VirtioDmaFreePage(&owner, dead_buf_phys);
    }
}

bool VirtioRngDetach(pci::DeviceAddress addr)
{
    if (!g_rng.q.up || !virtio_irq_contract::SameBdf(g_rng.layout.addr, addr))
        return false;
    VirtioRngQuiesce();
    return true;
}

} // namespace duetos::drivers::virtio
