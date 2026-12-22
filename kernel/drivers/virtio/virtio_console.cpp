#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_console_contract.h"
#include "drivers/virtio/virtio_console_mirror.h"
#include "drivers/virtio/virtio_pci.h"

#include "arch/x86_64/traps.h"
#include "core/boot_cmdline.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/irq_poll_gate.h"
#include "drivers/net/wireless_watch.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/cyclic.h"

/*
 * virtio-console — paravirtualised serial with VIRTIO_CONSOLE_F_MULTIPORT
 * (virtio 1.0 §5.3).
 *
 * Single-port mode uses queue 0 (receiveq0) and queue 1 (transmitq0).
 * Multiport mode additionally binds queue 2 (control receiveq) and queue 3
 * (control transmitq) plus per-port queue pairs for up to 8 ports, handling
 * DEVICE_READY, PORT_ADD, PORT_REMOVE, PORT_READY, CONSOLE_PORT, PORT_OPEN,
 * and PORT_NAME while preserving backward-compatible port 0 defaults.
 */

namespace duetos::drivers::virtio
{

namespace
{

namespace driver_lifetime = duetos::drivers::net;
namespace contract = virtio_console_contract;

inline constexpr u32 kPortBufLen = 256u; // 8 ports * 256 = 2048 B
inline constexpr u32 kCtrlTxOffset = contract::kMaxPorts * kPortBufLen;
inline constexpr u32 kCtrlRxSlots = 8u;
inline constexpr u32 kCtrlRxSlotStride = 128u;
inline constexpr u32 kCtrlRxBaseOffset = contract::kMaxPorts * kPortBufLen;
inline constexpr u32 kMirrorPollTicks = 2u; // klog mirror pace while lines are queued, and its doorbell period
inline constexpr u32 kConsoleJoinBudgetTicks = 200u;

struct PortQueueState
{
    VirtioQueue rxq;
    VirtioQueue txq;
    bool rx_up;
    bool tx_up;
    bool rx_posted;
    volatile u8 tx_done;
    u32 rx_consumed;
    u32 rx_avail;
};

struct ConsoleState
{
    bool attached;
    bool up;
    bool multiport;
    u8 irq_vector;
    volatile u8 ctrl_tx_done;
    u8 _pad[3];
    VirtioPciLayout layout;
    contract::PortTable port_table;
    PortQueueState ports[contract::kMaxPorts];
    VirtioQueue ctrl_rxq;
    VirtioQueue ctrl_txq;
    sync::SpinLock vq_lock;
    irq_poll::Gate rx_gate; // RX worker sleep; signalled by the MSI-X handler and the mirror doorbell
    driver_lifetime::DriverWorkerLease rx_worker;
    mm::PhysAddr tx_buf_phys; // ports[0..7] TX + ctrl TX
    u8* tx_buf_virt;
    mm::PhysAddr rx_buf_phys; // ports[0..7] RX + ctrl RX slots
    u8* rx_buf_virt;
    // DMA identity both buffer pages are mapped in (captured at allocation:
    // VirtioPciParkUnclaimed clears layout.dma_device before they are
    // freed). Non-owning.
    mm::DmaDevice* buf_dma;
    u64 irq_notifications;
};

constinit ConsoleState g_console = {};

// klog mirror (virtio_console_mirror.h). klog's hook only copies a line into
// g_klog_mirror (any context, never blocks); the RX worker drains it to port
// 0 in task context. On by default once a console attaches with a worker;
// `virtcon=off` on the boot cmdline keeps it off. Not reset on re-attach: a
// producer may still be inside TryPush on another CPU, so lines queued before
// a detach are sent after the next attach (harmless; counted, never torn).
namespace mirror = virtio_console_mirror;
constinit mirror::Fifo g_klog_mirror = {};
bool g_klog_mirror_on = false;      // atomic; gates the producer hook
u32 g_klog_mirror_tx_failures = 0u; // RX worker only
// Timer callback that wakes the worker for queued lines; kInvalidCyclicId when
// it could not be registered (the worker then polls the FIFO itself).
::duetos::time::CyclicId g_klog_mirror_doorbell = ::duetos::time::kInvalidCyclicId;

// klog's LogMirror hook: any context, arbitrary locks held. Copy or drop.
void KlogMirrorPush(const char* line, u32 len)
{
    if (!__atomic_load_n(&g_klog_mirror_on, __ATOMIC_ACQUIRE))
        return;
    (void)mirror::TryPush(g_klog_mirror, line, len);
}

// Timer tick (cyclic Lock level). A producer may hold any lock, the
// scheduler's included, so it must not wake the worker; this does it instead.
void KlogMirrorDoorbell(void* /*arg*/)
{
    if (__atomic_load_n(&g_klog_mirror_on, __ATOMIC_ACQUIRE) && mirror::UsedBytes(g_klog_mirror) != 0u)
        irq_poll::GateSignal(g_console.rx_gate);
}

// Task context. Unhooks klog first, so no new line is queued.
void KlogMirrorUninstall()
{
    if (!__atomic_exchange_n(&g_klog_mirror_on, false, __ATOMIC_ACQ_REL))
        return;
    ::duetos::core::SetLogMirror(nullptr);
    ::duetos::time::CyclicRemove(
        __atomic_exchange_n(&g_klog_mirror_doorbell, ::duetos::time::kInvalidCyclicId, __ATOMIC_ACQ_REL));
}

// Longest the worker may sleep as far as the mirror is concerned: queued lines
// (a burst larger than one drain, a port not routable yet, a failed write)
// keep the old pace, and so does a mirror without a doorbell.
u32 KlogMirrorMaxSleepTicks()
{
    if (!__atomic_load_n(&g_klog_mirror_on, __ATOMIC_ACQUIRE))
        return irq_poll::kSafetyTicks;
    const bool has_doorbell =
        __atomic_load_n(&g_klog_mirror_doorbell, __ATOMIC_ACQUIRE) != ::duetos::time::kInvalidCyclicId;
    return (has_doorbell && mirror::UsedBytes(g_klog_mirror) == 0u) ? irq_poll::kSafetyTicks : kMirrorPollTicks;
}

// Task context, after the RX worker (the only drainer) is running.
void KlogMirrorInstall()
{
    if (::duetos::core::CmdlineMatches(::duetos::core::FindBootCmdline(0), "virtcon", "off"))
    {
        KLOG_INFO("drivers/virtio/console", "klog mirror off (virtcon=off)");
        return;
    }
    g_klog_mirror_tx_failures = 0u;
    __atomic_store_n(&g_klog_mirror_on, true, __ATOMIC_RELEASE);
    __atomic_store_n(&g_klog_mirror_doorbell,
                     ::duetos::time::CyclicRegister(::duetos::time::CyclicLevel::Lock, kMirrorPollTicks,
                                                    &KlogMirrorDoorbell, nullptr, "virtcon-mirror"),
                     __ATOMIC_RELEASE);
    ::duetos::core::SetLogMirror(&KlogMirrorPush);
    // Deterministic marker the virtio-console klog smoke looks for on the
    // host side of the virtconsole chardev.
    KLOG_INFO("drivers/virtio/console", "klog mirror active on port 0");
}

bool KlogMirrorPort0Routable()
{
    auto flags = sync::SpinLockAcquire(g_console.vq_lock);
    const bool ok = g_console.up && g_console.ports[0].tx_up && g_console.ports[0].txq.up &&
                    g_console.tx_buf_virt != nullptr && contract::CanRoutePortIo(g_console.port_table, 0u);
    sync::SpinLockRelease(g_console.vq_lock, flags);
    return ok;
}

bool KlogMirrorWrite(void* /*ctx*/, const char* buf, u32 len)
{
    return VirtioConsoleWritePort(/*port_id=*/0u, buf, len);
}

// RX worker only (task context, no console lock held). A port that is not
// routable yet (multiport PORT_ADD still pending) neither consumes data nor
// counts as a failure. A TX timeout warning re-enters only the FIFO.
void KlogMirrorDrain()
{
    if (!__atomic_load_n(&g_klog_mirror_on, __ATOMIC_ACQUIRE))
        return;
    const mirror::DrainResult r = mirror::DrainStep(g_klog_mirror, KlogMirrorPort0Routable(), &KlogMirrorWrite, nullptr,
                                                    &g_klog_mirror_tx_failures);
    if (r == mirror::DrainResult::KillSwitch)
    {
        KlogMirrorUninstall();
        KLOG_WARN("drivers/virtio/console", "klog mirror disabled after repeated TX failures");
    }
}

void PostPortRxLocked(u32 port_id)
{
    if (port_id >= contract::kMaxPorts || g_console.rx_buf_virt == nullptr)
        return;
    PortQueueState& pq = g_console.ports[port_id];
    if (!pq.rx_up || !pq.rxq.up)
        return;
    VirtqDesc* const d = const_cast<VirtqDesc*>(pq.rxq.desc);
    d[0].addr = g_console.rx_buf_phys + port_id * kPortBufLen;
    d[0].len = kPortBufLen;
    d[0].flags = kVirtqDescWrite;
    d[0].next = 0u;
    pq.rx_posted = true;
    VirtioQueuePublish(&g_console.layout, &pq.rxq, /*desc_head=*/0u);
}

void PostCtrlRxSlotLocked(u16 slot)
{
    if (!g_console.ctrl_rxq.up || g_console.rx_buf_virt == nullptr || slot >= kCtrlRxSlots)
        return;
    VirtqDesc* const d = const_cast<VirtqDesc*>(g_console.ctrl_rxq.desc);
    const u32 off = kCtrlRxBaseOffset + static_cast<u32>(slot) * kCtrlRxSlotStride;
    d[slot].addr = g_console.rx_buf_phys + off;
    d[slot].len = kCtrlRxSlotStride;
    d[slot].flags = kVirtqDescWrite;
    d[slot].next = 0u;
    VirtioQueuePublish(&g_console.layout, &g_console.ctrl_rxq, slot);
}

void DrainCtrlTxUsedLocked()
{
    if (!g_console.ctrl_txq.up)
        return;
    u32 head = 0u;
    u32 used_len = 0u;
    while (VirtioQueueTryPop(&g_console.ctrl_txq, &head, &used_len))
        __atomic_store_n(&g_console.ctrl_tx_done, 1u, __ATOMIC_RELEASE);
}

bool SendControlLocked(const contract::ControlMessage& msg)
{
    if (!g_console.multiport || !g_console.ctrl_txq.up || g_console.tx_buf_virt == nullptr)
        return false;
    if (VirtioPciDeviceGone(&g_console.layout))
        return false;

    DrainCtrlTxUsedLocked();
    __atomic_store_n(&g_console.ctrl_tx_done, 0u, __ATOMIC_RELEASE);
    auto* const dst = reinterpret_cast<contract::ControlMessage*>(g_console.tx_buf_virt + kCtrlTxOffset);
    *dst = msg;
    VirtqDesc* const d = const_cast<VirtqDesc*>(g_console.ctrl_txq.desc);
    d[0].addr = g_console.tx_buf_phys + kCtrlTxOffset;
    d[0].len = sizeof(contract::ControlMessage);
    d[0].flags = 0u;
    d[0].next = 0u;
    VirtioQueuePublish(&g_console.layout, &g_console.ctrl_txq, /*desc_head=*/0u);

    for (u32 spin = 0u; spin < 200000u; ++spin)
    {
        DrainCtrlTxUsedLocked();
        if (__atomic_load_n(&g_console.ctrl_tx_done, __ATOMIC_ACQUIRE) != 0u)
            return true;
        if ((spin & 0xFFu) == 0u && VirtioPciDeviceGone(&g_console.layout))
            return false;
        asm volatile("pause" ::: "memory");
    }
    return false;
}

// Returns true when the budget ran out, i.e. more messages may be waiting.
bool DrainCtrlRxLocked()
{
    if (!g_console.multiport || !g_console.ctrl_rxq.up || g_console.rx_buf_virt == nullptr)
        return false;
    u32 head = 0u;
    u32 used_len = 0u;
    // Every pop is reposted (restoring the outstanding count TryPop bounds the
    // used index by), so cap one drain at a ring's worth: a device that
    // completes each repost synchronously cannot hold the vq_lock/IRQ context.
    u32 budget = g_console.ctrl_rxq.queue_size;
    while (budget != 0u && VirtioQueueTryPop(&g_console.ctrl_rxq, &head, &used_len))
    {
        --budget;
        if (head < kCtrlRxSlots && used_len >= sizeof(contract::ControlMessage))
        {
            const u8* const slot_bytes = g_console.rx_buf_virt + kCtrlRxBaseOffset + head * kCtrlRxSlotStride;
            contract::ControlMessage msg{};
            auto* const dst = reinterpret_cast<u8*>(&msg);
            for (u32 i = 0u; i < sizeof(contract::ControlMessage); ++i)
                dst[i] = slot_bytes[i];

            const u32 payload_len = contract::ClampCtrlRxPayloadLen(used_len, kCtrlRxSlotStride);
            const u8* const payload = (payload_len > 0u) ? (slot_bytes + sizeof(contract::ControlMessage)) : nullptr;
            const contract::ControlReply reply = contract::HandleHostControl(&g_console.port_table, msg, payload,
                                                                             payload_len, g_console.layout.num_queues);

            if (reply.setup_port_queues && reply.port_id < contract::kMaxPorts)
            {
                PortQueueState& pq = g_console.ports[reply.port_id];
                if (pq.rx_up && !pq.rx_posted)
                    PostPortRxLocked(reply.port_id);
            }
            if (reply.send_port_ready)
                (void)SendControlLocked(contract::MakePortReady(reply.port_id, reply.port_ready_value != 0u));
            if (reply.send_port_open)
                (void)SendControlLocked(contract::MakePortOpen(reply.port_id, reply.port_open_value != 0u));
        }
        if (head < kCtrlRxSlots)
            PostCtrlRxSlotLocked(static_cast<u16>(head));
    }
    return budget == 0u;
}

void DrainPortTxUsedLocked(u32 port_id)
{
    if (port_id >= contract::kMaxPorts)
        return;
    PortQueueState& pq = g_console.ports[port_id];
    if (!pq.tx_up || !pq.txq.up)
        return;
    u32 head = 0u;
    u32 used_len = 0u;
    while (VirtioQueueTryPop(&pq.txq, &head, &used_len))
        __atomic_store_n(&pq.tx_done, 1u, __ATOMIC_RELEASE);
}

void TryPopPortRxLocked(u32 port_id)
{
    if (port_id >= contract::kMaxPorts)
        return;
    PortQueueState& pq = g_console.ports[port_id];
    if (!pq.rx_up || !pq.rxq.up || pq.rx_consumed < pq.rx_avail)
        return;
    u32 head = 0u;
    u32 used_len = 0u;
    if (VirtioQueueTryPop(&pq.rxq, &head, &used_len))
    {
        pq.rx_consumed = 0u;
        pq.rx_avail = (used_len <= kPortBufLen) ? used_len : kPortBufLen;
    }
}

void VirtioConsoleIrqHandler()
{
    {
        auto flags = sync::SpinLockAcquire(g_console.vq_lock);
        if (g_console.up)
        {
            ++g_console.irq_notifications;
            DrainCtrlTxUsedLocked();
            for (u32 p = 0u; p < g_console.port_table.max_nr_ports && p < contract::kMaxPorts; ++p)
            {
                DrainPortTxUsedLocked(p);
                TryPopPortRxLocked(p);
            }
        }
        sync::SpinLockRelease(g_console.vq_lock, flags);
    }
    irq_poll::GateSignalIrq(g_console.rx_gate);
}

void VirtioConsoleRxEntry(void*)
{
    const u64 generation = driver_lifetime::DriverWorkerLeaseActiveGeneration(&g_console.rx_worker);
    if (generation == 0u)
        return;
    const u32 my_gen = VirtioModuleGeneration();
    u8 prev_byte = 0u;
    irq_poll::GateOpen(g_console.rx_gate, g_console.irq_vector != 0u);
    while (driver_lifetime::DriverWorkerLeaseShouldRun(&g_console.rx_worker, generation) &&
           VirtioModuleGeneration() == my_gen)
    {
        if (g_console.up && VirtioPciDeviceGone(&g_console.layout))
        {
            auto flags = sync::SpinLockAcquire(g_console.vq_lock);
            g_console.up = false;
            sync::SpinLockRelease(g_console.vq_lock, flags);
            break;
        }
        irq_poll::GateBeginPass(g_console.rx_gate);
        bool more = false;
        if (g_console.multiport)
        {
            auto flags = sync::SpinLockAcquire(g_console.vq_lock);
            if (g_console.up)
                more = DrainCtrlRxLocked();
            sync::SpinLockRelease(g_console.vq_lock, flags);
        }

        u32 drained = 0u;
        u8 byte = 0u;
        while (drained < kPortBufLen && VirtioConsolePollByte(&byte))
        {
            ++drained;
            // Coalesce CRLF into a single Enter key event.
            if (byte == '\n' && prev_byte == '\r')
            {
                prev_byte = byte;
                continue;
            }
            prev_byte = byte;
            u16 keycode = 0u;
            if (virtio_irq_contract::TranslateConsoleRxByte(byte, &keycode))
            {
                duetos::drivers::input::KeyEvent ev{};
                ev.code = keycode;
                ev.modifiers = 0u;
                ev.is_release = false;
                // A host-side chardev (socket, virsh console) is not a local keyboard: tag it remote so
                // owner-authority prompts never count it as physical presence (owner decision 4).
                ev.source = duetos::drivers::input::kKeySourceRemote;
                duetos::drivers::input::KeyboardInjectEvent(ev);
            }
        }
        KlogMirrorDrain();
        if (!driver_lifetime::DriverWorkerLeaseShouldRun(&g_console.rx_worker, generation) ||
            VirtioModuleGeneration() != my_gen)
            break;
        // A drain that stopped at its budget may have left input behind that
        // no further interrupt announces.
        more = more || drained == kPortBufLen;
        irq_poll::GateSleep(g_console.rx_gate, drained != 0u, "drivers/virtio/console",
                            more ? irq_poll::kFallbackTicks : KlogMirrorMaxSleepTicks());
    }
    (void)driver_lifetime::DriverWorkerLeaseAcknowledge(&g_console.rx_worker, generation);
}

void TeardownAllQueuesLocked()
{
    for (u32 p = 0u; p < contract::kMaxPorts; ++p)
    {
        VirtioQueueTeardown(&g_console.ports[p].txq);
        VirtioQueueTeardown(&g_console.ports[p].rxq);
        g_console.ports[p] = {};
    }
    VirtioQueueTeardown(&g_console.ctrl_rxq);
    VirtioQueueTeardown(&g_console.ctrl_txq);
}

} // namespace

bool VirtioConsoleProbe(const VirtioPciLayout& L)
{
    if (g_console.attached)
    {
        KLOG_WARN("drivers/virtio/console", "second device detected; v0 supports only one");
        return false;
    }

    VirtioPciLayout layout = L;
    if (VirtioPciDeviceGone(&layout))
        return false;

    const u64 dev_features =
        (static_cast<u64>(layout.device_features_hi) << 32u) | static_cast<u64>(layout.device_features_lo);
    const bool want_multiport = ((dev_features & contract::kFeatureMultiport) != 0ULL) && (layout.num_queues >= 4u);
    u64 features = kFeatureVersion1;
    if (want_multiport)
        features |= contract::kFeatureMultiport;

    if (!VirtioNegotiate(&layout, features))
    {
        // Fall back cleanly to single-port if multiport negotiation was refused.
        if (!want_multiport || !VirtioNegotiate(&layout, kFeatureVersion1))
        {
            KLOG_WARN("drivers/virtio/console", "feature negotiation failed");
            return false;
        }
        features = kFeatureVersion1;
    }
    if (layout.num_queues < 2u)
    {
        KLOG_WARN_V("drivers/virtio/console", "device exposes too few queues", static_cast<u64>(layout.num_queues));
        return false;
    }

    const bool multiport = (features & contract::kFeatureMultiport) != 0ULL;
    u32 max_nr_ports = 1u;
    if (multiport && layout.device_cfg != nullptr && layout.device_cfg_length >= 8u)
    {
        const u32 dev_max_ports = *reinterpret_cast<volatile u32*>(layout.device_cfg + 4u);
        if (!VirtioMmioGone32(dev_max_ports) && dev_max_ports > 0u)
            max_nr_ports = (dev_max_ports > contract::kMaxPorts) ? contract::kMaxPorts : dev_max_ports;
    }

    contract::InitPortTable(&g_console.port_table, multiport, max_nr_ports);
    g_console.multiport = multiport;

    // Set up port 0 TX/RX queues (indices 1 and 0).
    if (!VirtioQueueSetup(&layout, &g_console.ports[0].txq, contract::kQueuePort0Tx, kVirtqDefaultSize))
    {
        KLOG_WARN("drivers/virtio/console", "port 0 transmitq setup failed");
        return false;
    }
    g_console.ports[0].tx_up = true;
    if (VirtioQueueSetup(&layout, &g_console.ports[0].rxq, contract::kQueuePort0Rx, kVirtqDefaultSize))
        g_console.ports[0].rx_up = true;

    // Set up control queues (indices 2 and 3) + extra port queues before DRIVER_OK.
    if (multiport)
    {
        if (!VirtioQueueSetup(&layout, &g_console.ctrl_rxq, contract::kQueueCtrlRx, kVirtqDefaultSize) ||
            !VirtioQueueSetup(&layout, &g_console.ctrl_txq, contract::kQueueCtrlTx, kVirtqDefaultSize))
        {
            TeardownAllQueuesLocked();
            KLOG_WARN("drivers/virtio/console", "controlq setup failed");
            return false;
        }
        for (u32 p = 1u; p < g_console.port_table.max_nr_ports; ++p)
        {
            if (!contract::PortQueuesFit(p, layout.num_queues))
                break;
            if (VirtioQueueSetup(&layout, &g_console.ports[p].rxq, contract::PortRxQueueIndex(p), kVirtqDefaultSize))
                g_console.ports[p].rx_up = true;
            if (VirtioQueueSetup(&layout, &g_console.ports[p].txq, contract::PortTxQueueIndex(p), kVirtqDefaultSize))
                g_console.ports[p].tx_up = true;
        }
    }

    // TX / RX buffer pages: zeroed and mapped in the device's DMA domain.
    u64 tx_phys = 0u;
    u64 rx_phys = 0u;
    void* tx_virt = nullptr;
    void* rx_virt = nullptr;
    const bool tx_ok = VirtioDmaAllocPage(&layout, &tx_phys, &tx_virt);
    const bool rx_ok = tx_ok && VirtioDmaAllocPage(&layout, &rx_phys, &rx_virt);
    if (!tx_ok || !rx_ok)
    {
        if (tx_ok)
            VirtioDmaFreePage(&layout, tx_phys);
        TeardownAllQueuesLocked();
        KLOG_WARN("drivers/virtio/console", "TX/RX DMA buffer alloc failed");
        return false;
    }

    g_console.tx_buf_phys = tx_phys;
    g_console.tx_buf_virt = static_cast<u8*>(tx_virt);
    g_console.rx_buf_phys = rx_phys;
    g_console.rx_buf_virt = static_cast<u8*>(rx_virt);
    g_console.buf_dma = layout.dma_device;

    VirtioQueue* irq_queues[2u * contract::kMaxPorts + 2u] = {};
    u32 irq_qcount = 0u;
    if (multiport)
    {
        irq_queues[irq_qcount++] = &g_console.ctrl_rxq;
        irq_queues[irq_qcount++] = &g_console.ctrl_txq;
    }
    for (u32 p = 0u; p < g_console.port_table.max_nr_ports; ++p)
    {
        if (g_console.ports[p].tx_up)
            irq_queues[irq_qcount++] = &g_console.ports[p].txq;
        if (g_console.ports[p].rx_up)
            irq_queues[irq_qcount++] = &g_console.ports[p].rxq;
    }

    g_console.irq_vector = VirtioBindQueuesMsix(&layout, irq_queues, irq_qcount, VirtioConsoleIrqHandler);
    if (g_console.irq_vector != 0u)
        KLOG_INFO_V("drivers/virtio/console", "MSI-X bound; vector", static_cast<u64>(g_console.irq_vector));
    else
        KLOG_INFO("drivers/virtio/console", "MSI-X unavailable — polling mode");

    g_console.layout = layout;
    VirtioMarkDriverOk(&g_console.layout);

    {
        auto flags = sync::SpinLockAcquire(g_console.vq_lock);
        g_console.attached = true;
        g_console.up = true;
        if (multiport)
        {
            const u16 slots = (g_console.ctrl_rxq.queue_size < kCtrlRxSlots) ? g_console.ctrl_rxq.queue_size
                                                                             : static_cast<u16>(kCtrlRxSlots);
            for (u16 s = 0u; s < slots; ++s)
                PostCtrlRxSlotLocked(s);
            (void)SendControlLocked(contract::MakeDeviceReady(true));
            (void)DrainCtrlRxLocked();
            // Ensure port 0 stays usable even if the host delays PORT_ADD.
            if (!g_console.port_table.ports[0].present)
            {
                g_console.port_table.ports[0].present = true;
                g_console.port_table.ports[0].ready = true;
                g_console.port_table.ports[0].is_console = true;
                g_console.port_table.ports[0].guest_open = true;
                g_console.port_table.ports[0].rx_queue_idx = contract::kQueuePort0Rx;
                g_console.port_table.ports[0].tx_queue_idx = contract::kQueuePort0Tx;
                ++g_console.port_table.active_count;
            }
            if (g_console.ports[0].rx_up && !g_console.ports[0].rx_posted)
                PostPortRxLocked(0u);
        }
        else if (g_console.ports[0].rx_up)
        {
            PostPortRxLocked(0u);
        }
        sync::SpinLockRelease(g_console.vq_lock, flags);
    }

    bool worker_running = false;
    if (g_console.ports[0].rx_up || multiport)
    {
        const u64 rx_gen = driver_lifetime::DriverWorkerLeasePrepare(&g_console.rx_worker);
        worker_running =
            rx_gen != 0u && duetos::sched::SchedCreate(VirtioConsoleRxEntry, nullptr, "virtio-console-rx") != nullptr;
        if (!worker_running)
        {
            if (rx_gen != 0u)
            {
                (void)driver_lifetime::DriverWorkerLeaseRequestRetire(&g_console.rx_worker, rx_gen);
                (void)driver_lifetime::DriverWorkerLeaseAcknowledge(&g_console.rx_worker, rx_gen);
                (void)driver_lifetime::DriverWorkerLeaseRelease(&g_console.rx_worker, rx_gen);
            }
            KLOG_WARN("drivers/virtio/console", "RX worker spawn failed (TX-only)");
        }
    }

    KLOG_INFO_2V("drivers/virtio/console", multiport ? "attached (multiport)" : "attached (port 0)", "queues",
                 static_cast<u64>(layout.num_queues), "ports", static_cast<u64>(g_console.port_table.active_count));
    static const char kHello[] = "[duetos] virtio-console online\n";
    VirtioConsoleWrite(kHello, sizeof(kHello) - 1u);
    // The worker is the mirror's only drainer: without it the mirror stays off.
    if (worker_running)
        KlogMirrorInstall();
    return true;
}

void VirtioConsoleQuiesce()
{
    // Unhook klog before anything is torn down; the FIFO itself is static.
    KlogMirrorUninstall();
    {
        auto flags = sync::SpinLockAcquire(g_console.vq_lock);
        if (!g_console.attached)
        {
            sync::SpinLockRelease(g_console.vq_lock, flags);
            return;
        }
        g_console.up = false;
        g_console.attached = false;
        sync::SpinLockRelease(g_console.vq_lock, flags);
    }

    const u64 rx_gen = driver_lifetime::DriverWorkerLeaseActiveGeneration(&g_console.rx_worker);
    if (rx_gen != 0u)
    {
        (void)driver_lifetime::DriverWorkerLeaseRequestRetire(&g_console.rx_worker, rx_gen);
        irq_poll::GateSignal(g_console.rx_gate);
        for (u32 waited = 0u; waited < kConsoleJoinBudgetTicks; ++waited)
        {
            if (driver_lifetime::DriverWorkerLeaseIsAcknowledged(&g_console.rx_worker, rx_gen))
                break;
            irq_poll::GateSignal(g_console.rx_gate);
            duetos::sched::SchedSleepTicks(1u);
        }
    }

    // Stop hardware (clear BME + reset device) BEFORE removing the IDT
    // handler or freeing virtqueue / scratch pages.
    // An unconfirmed stop (BME still set or no reset ack) means the device
    // may still write an RX buffer or signal the vector: keep both.
    const bool quiescent = VirtioPciParkUnclaimed(&g_console.layout);
    if (g_console.irq_vector != 0u)
    {
        if (quiescent)
            duetos::arch::IrqFreeVector(g_console.irq_vector);
        else
            KLOG_WARN_V("drivers/virtio/console", "device stop unconfirmed; MSI-X vector quarantined",
                        static_cast<u64>(g_console.irq_vector));
        g_console.irq_vector = 0u;
    }

    const bool worker_joined =
        (rx_gen == 0u) || driver_lifetime::DriverWorkerLeaseRelease(&g_console.rx_worker, rx_gen);
    if (!worker_joined)
    {
        KLOG_ERROR("drivers/virtio/console", "RX worker join timed out; DMA retained");
        return;
    }
    if (!quiescent)
    {
        KLOG_WARN("drivers/virtio/console", "device stop unconfirmed; DMA retained");
        return;
    }

    auto flags = sync::SpinLockAcquire(g_console.vq_lock);
    TeardownAllQueuesLocked();
    // Unmapped from the domain first (leaked if the unmap fails).
    VirtioPciLayout buf_owner = {};
    buf_owner.dma_device = g_console.buf_dma;
    if (g_console.tx_buf_phys != mm::kNullFrame)
    {
        VirtioDmaFreePage(&buf_owner, g_console.tx_buf_phys);
        g_console.tx_buf_phys = mm::kNullFrame;
        g_console.tx_buf_virt = nullptr;
    }
    if (g_console.rx_buf_phys != mm::kNullFrame)
    {
        VirtioDmaFreePage(&buf_owner, g_console.rx_buf_phys);
        g_console.rx_buf_phys = mm::kNullFrame;
        g_console.rx_buf_virt = nullptr;
    }
    g_console.buf_dma = nullptr;
    g_console.multiport = false;
    g_console.ctrl_tx_done = 0u;
    g_console.port_table = {};
    g_console.layout = {};
    sync::SpinLockRelease(g_console.vq_lock, flags);
}

bool VirtioConsoleDetach(pci::DeviceAddress addr)
{
    if (!g_console.attached || !virtio_irq_contract::SameBdf(g_console.layout.addr, addr))
        return false;
    VirtioConsoleQuiesce();
    return true;
}

bool VirtioConsoleWritePort(u32 port_id, const char* buf, u32 len)
{
    if (!g_console.up || buf == nullptr || len == 0u || port_id >= contract::kMaxPorts)
        return false;
    if (VirtioPciDeviceGone(&g_console.layout))
    {
        g_console.up = false;
        return false;
    }
    if (len > kPortBufLen)
        len = kPortBufLen;

    {
        auto flags = sync::SpinLockAcquire(g_console.vq_lock);
        if (!g_console.up || !contract::CanRoutePortIo(g_console.port_table, port_id))
        {
            sync::SpinLockRelease(g_console.vq_lock, flags);
            return false;
        }
        PortQueueState& pq = g_console.ports[port_id];
        if (!pq.tx_up || !pq.txq.up || g_console.tx_buf_virt == nullptr)
        {
            sync::SpinLockRelease(g_console.vq_lock, flags);
            return false;
        }
        DrainPortTxUsedLocked(port_id);
        __atomic_store_n(&pq.tx_done, 0u, __ATOMIC_RELEASE);

        u8* const slot_virt = g_console.tx_buf_virt + port_id * kPortBufLen;
        for (u32 i = 0u; i < len; ++i)
            slot_virt[i] = static_cast<u8>(buf[i]);

        VirtqDesc* const d = const_cast<VirtqDesc*>(pq.txq.desc);
        d[0].addr = g_console.tx_buf_phys + port_id * kPortBufLen;
        d[0].len = len;
        d[0].flags = 0u;
        d[0].next = 0u;
        VirtioQueuePublish(&g_console.layout, &pq.txq, /*desc_head=*/0u);
        sync::SpinLockRelease(g_console.vq_lock, flags);
    }

    PortQueueState& pq = g_console.ports[port_id];
    for (u32 spin = 0u; spin < 2000000u; ++spin)
    {
        if (__atomic_load_n(&pq.tx_done, __ATOMIC_ACQUIRE) != 0u)
            return true;
        if ((spin & 0xFFu) == 0u && VirtioPciDeviceGone(&g_console.layout))
        {
            g_console.up = false;
            return false;
        }
        {
            auto flags = sync::SpinLockAcquire(g_console.vq_lock);
            if (!g_console.up || !pq.txq.up)
            {
                sync::SpinLockRelease(g_console.vq_lock, flags);
                return false;
            }
            DrainPortTxUsedLocked(port_id);
            sync::SpinLockRelease(g_console.vq_lock, flags);
        }
        if (__atomic_load_n(&pq.tx_done, __ATOMIC_ACQUIRE) != 0u)
            return true;
        asm volatile("pause" ::: "memory");
    }
    KLOG_WARN("drivers/virtio/console", "TX completion poll timed out");
    return false;
}

bool VirtioConsolePollBytePort(u32 port_id, u8* out)
{
    if (!g_console.up || out == nullptr || port_id >= contract::kMaxPorts)
        return false;
    if (VirtioPciDeviceGone(&g_console.layout))
    {
        g_console.up = false;
        return false;
    }
    auto flags = sync::SpinLockAcquire(g_console.vq_lock);
    if (!g_console.up || !contract::CanRoutePortIo(g_console.port_table, port_id))
    {
        sync::SpinLockRelease(g_console.vq_lock, flags);
        return false;
    }
    PortQueueState& pq = g_console.ports[port_id];
    if (!pq.rx_up || !pq.rxq.up || g_console.rx_buf_virt == nullptr)
    {
        sync::SpinLockRelease(g_console.vq_lock, flags);
        return false;
    }
    TryPopPortRxLocked(port_id);
    if (pq.rx_consumed >= pq.rx_avail)
    {
        sync::SpinLockRelease(g_console.vq_lock, flags);
        return false;
    }
    const u8* const slot_virt = g_console.rx_buf_virt + port_id * kPortBufLen;
    *out = slot_virt[pq.rx_consumed++];
    if (pq.rx_consumed >= pq.rx_avail)
    {
        PostPortRxLocked(port_id);
        pq.rx_consumed = 0u;
        pq.rx_avail = 0u;
    }
    sync::SpinLockRelease(g_console.vq_lock, flags);
    return true;
}

// Port 0 output: the attach banner, and klog through the mirror (klog's hook
// queues each line into g_klog_mirror; the RX worker drains it here).
// GAP: lines logged before attach, and panic output (the worker never runs
// again after a panic), are not mirrored; no ConsoleMux session is routed to
// the paravirtual console yet.
bool VirtioConsoleWrite(const char* buf, u32 len)
{
    return VirtioConsoleWritePort(/*port_id=*/0u, buf, len);
}

bool VirtioConsolePollByte(u8* out)
{
    return VirtioConsolePollBytePort(/*port_id=*/0u, out);
}

u32 VirtioConsolePortCount()
{
    if (!g_console.up)
        return 0u;
    return g_console.port_table.active_count;
}

bool VirtioConsolePortOpen(u32 port_id)
{
    if (!g_console.up || !g_console.multiport || port_id >= contract::kMaxPorts)
        return false;
    auto flags = sync::SpinLockAcquire(g_console.vq_lock);
    if (!g_console.up || !contract::CanRoutePortIo(g_console.port_table, port_id))
    {
        sync::SpinLockRelease(g_console.vq_lock, flags);
        return false;
    }
    g_console.port_table.ports[port_id].guest_open = true;
    const bool ok = SendControlLocked(contract::MakePortOpen(port_id, true));
    sync::SpinLockRelease(g_console.vq_lock, flags);
    return ok;
}

} // namespace duetos::drivers::virtio
