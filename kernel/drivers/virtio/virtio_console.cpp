#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_pci.h"

#include "arch/x86_64/traps.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/net/wireless_watch.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

/*
 * virtio-console — paravirtualised serial.
 *
 * Spec: virtio 1.0 §5.3. Two-queue minimum for one port:
 *
 *   queue 0  receiveq    host → guest input (keyboard / pipe)
 *   queue 1  transmitq   guest → host output (log / stdout)
 *
 * Multi-port (`VIRTIO_CONSOLE_F_MULTIPORT`) adds two control
 * queues + per-port queue pairs. v0 stays single-port —
 * the immediate value is forwarding kernel diagnostics to
 * QEMU's `-chardev` sink and reading host-injected input bytes.
 *
 * Context: kernel. Allocation happens at probe time only; the
 * write path reuses the static TX scratch page under `vq_lock`
 * so runtime is allocation-free and SMP/IRQ-safe. MSI-X entry 0
 * is bound for receiveq + transmitq when supported, with automatic
 * fallback to polling.
 */

namespace duetos::drivers::virtio
{

namespace
{

namespace driver_lifetime = duetos::drivers::net;

[[maybe_unused]] inline constexpr u64 kConsoleFeatureMultiport = 1ULL << 1;

struct ConsoleState
{
    bool up;
    bool rx_up;
    u8 irq_vector;
    volatile u8 tx_done;
    u8 _pad[4];
    VirtioPciLayout layout;
    VirtioQueue txq;
    VirtioQueue rxq;
    sync::SpinLock vq_lock;
    duetos::sched::WaitQueue rx_wait;
    driver_lifetime::DriverWorkerLease rx_worker;
    mm::PhysAddr tx_buf_phys;
    u8* tx_buf_virt;
    mm::PhysAddr rx_buf_phys;
    u8* rx_buf_virt;
    u32 rx_consumed;
    u32 rx_avail;
    u64 irq_notifications;
};

constinit ConsoleState g_console = {};
inline constexpr u32 kTxBufLen = 256;
inline constexpr u32 kRxBufLen = 256;
inline constexpr u32 kConsoleRxPollTicks = 2;
inline constexpr u32 kConsoleJoinBudgetTicks = 200;

void DrainTxUsedLocked()
{
    u32 head = 0;
    u32 used_len = 0;
    while (VirtioQueueTryPop(&g_console.txq, &head, &used_len))
    {
        __atomic_store_n(&g_console.tx_done, 1u, __ATOMIC_RELEASE);
    }
}

void TryPopRxLocked()
{
    if (!g_console.rx_up || g_console.rx_consumed < g_console.rx_avail)
        return;
    u32 head = 0;
    u32 used_len = 0;
    if (VirtioQueueTryPop(&g_console.rxq, &head, &used_len))
    {
        g_console.rx_consumed = 0;
        g_console.rx_avail = (used_len <= kRxBufLen) ? used_len : kRxBufLen;
    }
}

void VirtioConsoleIrqHandler()
{
    {
        auto flags = sync::SpinLockAcquire(g_console.vq_lock);
        if (g_console.up)
        {
            ++g_console.irq_notifications;
            DrainTxUsedLocked();
            TryPopRxLocked();
        }
        sync::SpinLockRelease(g_console.vq_lock, flags);
    }
    duetos::sched::WaitQueueWakeAll(&g_console.rx_wait);
}

void VirtioConsoleRxEntry(void*)
{
    const u64 generation = driver_lifetime::DriverWorkerLeaseActiveGeneration(&g_console.rx_worker);
    if (generation == 0)
        return;
    const u32 my_gen = VirtioModuleGeneration();
    u8 prev_byte = 0;
    while (driver_lifetime::DriverWorkerLeaseShouldRun(&g_console.rx_worker, generation) &&
           VirtioModuleGeneration() == my_gen)
    {
        u32 drained = 0;
        u8 byte = 0;
        while (drained < kRxBufLen && VirtioConsolePollByte(&byte))
        {
            ++drained;
            // Coalesce CRLF into a single Enter key event.
            if (byte == '\n' && prev_byte == '\r')
            {
                prev_byte = byte;
                continue;
            }
            prev_byte = byte;
            u16 keycode = 0;
            if (virtio_irq_contract::TranslateConsoleRxByte(byte, &keycode))
            {
                duetos::drivers::input::KeyEvent ev{};
                ev.code = keycode;
                ev.modifiers = 0;
                ev.is_release = false;
                duetos::drivers::input::KeyboardInjectEvent(ev);
            }
        }
        if (!driver_lifetime::DriverWorkerLeaseShouldRun(&g_console.rx_worker, generation) ||
            VirtioModuleGeneration() != my_gen)
            break;
        if (g_console.irq_vector != 0)
            (void)duetos::sched::WaitQueueBlockTimeout(&g_console.rx_wait, kConsoleRxPollTicks);
        else
            duetos::sched::SchedSleepTicks(kConsoleRxPollTicks);
    }
    (void)driver_lifetime::DriverWorkerLeaseAcknowledge(&g_console.rx_worker, generation);
}

} // namespace

bool VirtioConsoleProbe(const VirtioPciLayout& L)
{
    if (g_console.up)
    {
        KLOG_WARN("drivers/virtio/console", "second device detected; v0 supports only one");
        return false;
    }

    VirtioPciLayout layout = L;
    if (!VirtioNegotiate(&layout, kFeatureVersion1))
    {
        KLOG_WARN("drivers/virtio/console", "feature negotiation failed");
        return false;
    }
    if (layout.num_queues < 2)
    {
        KLOG_WARN_V("drivers/virtio/console", "device exposes too few queues", static_cast<u64>(layout.num_queues));
        return false;
    }

    // queue_index 1 is the port-0 transmitq.
    if (!VirtioQueueSetup(&layout, &g_console.txq, /*queue_index=*/1, kVirtqDefaultSize))
    {
        KLOG_WARN("drivers/virtio/console", "transmitq setup failed");
        return false;
    }

    // queue_index 0 is the port-0 receiveq.
    if (VirtioQueueSetup(&layout, &g_console.rxq, /*queue_index=*/0, kVirtqDefaultSize))
    {
        auto rx_phys_r = mm::AllocateFrame();
        if (rx_phys_r)
        {
            const mm::PhysAddr rx_phys = rx_phys_r.value();
            g_console.rx_buf_phys = rx_phys;
            g_console.rx_buf_virt = static_cast<u8*>(mm::PhysToVirt(rx_phys));
            g_console.rx_up = true;
        }
        else
        {
            VirtioQueueTeardown(&g_console.rxq);
            KLOG_WARN("drivers/virtio/console", "rx buffer alloc failed (TX-only)");
        }
    }
    else
    {
        KLOG_WARN("drivers/virtio/console", "receiveq setup failed (TX-only)");
    }

    auto phys_r = mm::AllocateFrame();
    if (!phys_r)
    {
        if (g_console.rx_buf_phys != mm::kNullFrame)
        {
            mm::FreeFrame(g_console.rx_buf_phys);
            g_console.rx_buf_phys = mm::kNullFrame;
            g_console.rx_buf_virt = nullptr;
        }
        g_console.rx_up = false;
        VirtioQueueTeardown(&g_console.rxq);
        VirtioQueueTeardown(&g_console.txq);
        KLOG_WARN("drivers/virtio/console", "tx buffer alloc failed");
        return false;
    }
    const mm::PhysAddr phys = phys_r.value();
    g_console.tx_buf_phys = phys;
    g_console.tx_buf_virt = static_cast<u8*>(mm::PhysToVirt(phys));
    for (u32 i = 0; i < 4096; ++i)
        g_console.tx_buf_virt[i] = 0;

    VirtioQueue* queues[2] = {&g_console.txq, &g_console.rxq};
    const u32 queue_count = g_console.rx_up ? 2u : 1u;
    g_console.irq_vector = VirtioBindQueuesMsix(&layout, queues, queue_count, VirtioConsoleIrqHandler);
    if (g_console.irq_vector != 0)
    {
        KLOG_INFO_V("drivers/virtio/console", "MSI-X bound; vector", static_cast<u64>(g_console.irq_vector));
    }
    else
    {
        KLOG_INFO("drivers/virtio/console", "MSI-X unavailable — polling mode");
    }

    g_console.layout = layout;
    VirtioMarkDriverOk(&g_console.layout);

    if (g_console.rx_up)
    {
        VirtqDesc* d = const_cast<VirtqDesc*>(g_console.rxq.desc);
        d[0].addr = g_console.rx_buf_phys;
        d[0].len = kRxBufLen;
        d[0].flags = kVirtqDescWrite;
        d[0].next = 0;
        VirtioQueuePublish(&g_console.layout, &g_console.rxq, /*desc_head=*/0);
    }

    g_console.up = true;
    if (g_console.rx_up)
    {
        const u64 rx_gen = driver_lifetime::DriverWorkerLeasePrepare(&g_console.rx_worker);
        if (rx_gen == 0 || duetos::sched::SchedCreate(VirtioConsoleRxEntry, nullptr, "virtio-console-rx") == nullptr)
        {
            if (rx_gen != 0)
            {
                (void)driver_lifetime::DriverWorkerLeaseRequestRetire(&g_console.rx_worker, rx_gen);
                (void)driver_lifetime::DriverWorkerLeaseAcknowledge(&g_console.rx_worker, rx_gen);
                (void)driver_lifetime::DriverWorkerLeaseRelease(&g_console.rx_worker, rx_gen);
            }
            KLOG_WARN("drivers/virtio/console", "RX worker spawn failed (TX-only)");
        }
    }
    KLOG_INFO_V("drivers/virtio/console", "attached (port 0)", static_cast<u64>(layout.num_queues));
    static const char kHello[] = "[duetos] virtio-console online\n";
    VirtioConsoleWrite(kHello, sizeof(kHello) - 1);
    return true;
}

void VirtioConsoleQuiesce()
{
    {
        auto flags = sync::SpinLockAcquire(g_console.vq_lock);
        if (!g_console.up)
        {
            sync::SpinLockRelease(g_console.vq_lock, flags);
            return;
        }
        g_console.up = false;
        g_console.rx_up = false;
        sync::SpinLockRelease(g_console.vq_lock, flags);
    }

    const u64 rx_gen = driver_lifetime::DriverWorkerLeaseActiveGeneration(&g_console.rx_worker);
    if (rx_gen != 0)
    {
        (void)driver_lifetime::DriverWorkerLeaseRequestRetire(&g_console.rx_worker, rx_gen);
        duetos::sched::WaitQueueWakeAll(&g_console.rx_wait);
        for (u32 waited = 0; waited < kConsoleJoinBudgetTicks; ++waited)
        {
            if (driver_lifetime::DriverWorkerLeaseIsAcknowledged(&g_console.rx_worker, rx_gen))
                break;
            duetos::sched::WaitQueueWakeAll(&g_console.rx_wait);
            duetos::sched::SchedSleepTicks(1);
        }
    }

    // Stop hardware (clear BME + reset device) BEFORE removing the IDT
    // handler or freeing virtqueue / scratch pages.
    VirtioPciParkUnclaimed(&g_console.layout);
    if (g_console.irq_vector != 0)
    {
        duetos::arch::IrqInstall(g_console.irq_vector, nullptr);
        g_console.irq_vector = 0;
    }

    const bool worker_joined = (rx_gen == 0) || driver_lifetime::DriverWorkerLeaseRelease(&g_console.rx_worker, rx_gen);
    if (!worker_joined)
    {
        KLOG_ERROR("drivers/virtio/console", "RX worker join timed out; DMA retained");
        return;
    }

    auto flags = sync::SpinLockAcquire(g_console.vq_lock);
    VirtioQueueTeardown(&g_console.txq);
    VirtioQueueTeardown(&g_console.rxq);
    if (g_console.tx_buf_phys != mm::kNullFrame)
    {
        mm::FreeFrame(g_console.tx_buf_phys);
        g_console.tx_buf_phys = mm::kNullFrame;
        g_console.tx_buf_virt = nullptr;
    }
    if (g_console.rx_buf_phys != mm::kNullFrame)
    {
        mm::FreeFrame(g_console.rx_buf_phys);
        g_console.rx_buf_phys = mm::kNullFrame;
        g_console.rx_buf_virt = nullptr;
    }
    g_console.rx_consumed = 0;
    g_console.rx_avail = 0;
    g_console.tx_done = 0;
    g_console.layout = {};
    sync::SpinLockRelease(g_console.vq_lock, flags);
}

bool VirtioConsoleWrite(const char* buf, u32 len)
{
    if (!g_console.up || buf == nullptr || len == 0)
        return false;
    if (len > kTxBufLen)
        len = kTxBufLen;

    {
        auto flags = sync::SpinLockAcquire(g_console.vq_lock);
        if (!g_console.up || !g_console.txq.up || g_console.tx_buf_virt == nullptr)
        {
            sync::SpinLockRelease(g_console.vq_lock, flags);
            return false;
        }
        DrainTxUsedLocked();
        __atomic_store_n(&g_console.tx_done, 0u, __ATOMIC_RELEASE);

        for (u32 i = 0; i < len; ++i)
            g_console.tx_buf_virt[i] = static_cast<u8>(buf[i]);

        VirtqDesc* d = const_cast<VirtqDesc*>(g_console.txq.desc);
        d[0].addr = g_console.tx_buf_phys;
        d[0].len = len;
        d[0].flags = 0;
        d[0].next = 0;

        VirtioQueuePublish(&g_console.layout, &g_console.txq, /*desc_head=*/0);
        sync::SpinLockRelease(g_console.vq_lock, flags);
    }

    for (u32 spin = 0; spin < 2000000; ++spin)
    {
        if (__atomic_load_n(&g_console.tx_done, __ATOMIC_ACQUIRE) != 0)
            return true;
        {
            auto flags = sync::SpinLockAcquire(g_console.vq_lock);
            if (!g_console.up || !g_console.txq.up)
            {
                sync::SpinLockRelease(g_console.vq_lock, flags);
                return false;
            }
            DrainTxUsedLocked();
            sync::SpinLockRelease(g_console.vq_lock, flags);
        }
        if (__atomic_load_n(&g_console.tx_done, __ATOMIC_ACQUIRE) != 0)
            return true;
        asm volatile("pause" ::: "memory");
    }
    KLOG_WARN("drivers/virtio/console", "TX completion poll timed out");
    return false;
}

bool VirtioConsolePollByte(u8* out)
{
    if (!g_console.up || !g_console.rx_up || out == nullptr)
        return false;
    auto flags = sync::SpinLockAcquire(g_console.vq_lock);
    if (!g_console.up || !g_console.rx_up || !g_console.rxq.up || g_console.rx_buf_virt == nullptr)
    {
        sync::SpinLockRelease(g_console.vq_lock, flags);
        return false;
    }
    TryPopRxLocked();
    if (g_console.rx_consumed >= g_console.rx_avail)
    {
        sync::SpinLockRelease(g_console.vq_lock, flags);
        return false;
    }
    *out = g_console.rx_buf_virt[g_console.rx_consumed++];
    if (g_console.rx_consumed >= g_console.rx_avail)
    {
        VirtqDesc* d = const_cast<VirtqDesc*>(g_console.rxq.desc);
        d[0].addr = g_console.rx_buf_phys;
        d[0].len = kRxBufLen;
        d[0].flags = kVirtqDescWrite;
        d[0].next = 0;
        VirtioQueuePublish(&g_console.layout, &g_console.rxq, /*desc_head=*/0);
        g_console.rx_consumed = 0;
        g_console.rx_avail = 0;
    }
    sync::SpinLockRelease(g_console.vq_lock, flags);
    return true;
}

} // namespace duetos::drivers::virtio
