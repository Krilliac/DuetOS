#include "arch/aarch64/hw/virtio.h"

#include "arch/aarch64/cache.h"
#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/gic.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/timer.h"
#include "arch/arch_serial.h"
#include "mm/frame_allocator.h"
#include "util/crc32.h"

/*
 * DuetOS - AArch64 virtio-mmio (see virtio.h).
 *
 * Register map and ring layout: Virtual I/O Device (VIRTIO) Version 1.2,
 * section 4.2.2 (MMIO device register layout), 4.2.4 (legacy interface),
 * 2.7 (split virtqueues), 5.2 (block device), 5.1 (network device).
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

namespace reg
{
constexpr u32 kMagic = 0x000;
constexpr u32 kVersion = 0x004;
constexpr u32 kDeviceId = 0x008;
constexpr u32 kVendorId = 0x00C;
constexpr u32 kDeviceFeatures = 0x010;
constexpr u32 kDeviceFeaturesSel = 0x014;
constexpr u32 kDriverFeatures = 0x020;
constexpr u32 kDriverFeaturesSel = 0x024;
constexpr u32 kGuestPageSize = 0x028; // legacy
constexpr u32 kQueueSel = 0x030;
constexpr u32 kQueueNumMax = 0x034;
constexpr u32 kQueueNum = 0x038;
constexpr u32 kQueueAlign = 0x03C; // legacy
constexpr u32 kQueuePfn = 0x040;   // legacy
constexpr u32 kQueueReady = 0x044;
constexpr u32 kQueueNotify = 0x050;
constexpr u32 kInterruptStatus = 0x060;
constexpr u32 kInterruptAck = 0x064;
constexpr u32 kStatus = 0x070;
constexpr u32 kQueueDescLow = 0x080;
constexpr u32 kQueueDescHigh = 0x084;
constexpr u32 kQueueDriverLow = 0x090;
constexpr u32 kQueueDriverHigh = 0x094;
constexpr u32 kQueueDeviceLow = 0x0A0;
constexpr u32 kQueueDeviceHigh = 0x0A4;
constexpr u32 kConfig = 0x100;
} // namespace reg

constexpr u32 kMagicValue = 0x74726976u; // "virt"
constexpr u32 kDevNet = 1;
constexpr u32 kDevBlk = 2;

constexpr u32 kStAcknowledge = 1;
constexpr u32 kStDriver = 2;
constexpr u32 kStDriverOk = 4;
constexpr u32 kStFeaturesOk = 8;

constexpr u32 kFeatureVersion1Hi = 1u << 0; // feature bit 32 (VIRTIO_F_VERSION_1)
constexpr u32 kBlkFeatureRo = 1u << 5;      // VIRTIO_BLK_F_RO (read-only block device)
constexpr u32 kNetFeatureMac = 1u << 5;     // VIRTIO_NET_F_MAC

constexpr u16 kDescNext = 1;
constexpr u16 kDescWrite = 2;

constexpr u16 kQueueSize = 32;
constexpr u64 kUsedRingOffset = 4096; // also the legacy QueueAlign boundary
constexpr u32 kBlkTypeIn = 0;
constexpr u32 kBlkTypeOut = 1;
constexpr u8 kBlkStatusOk = 0;
constexpr u64 kSectorBytes = 512;
constexpr u32 kBlkMaxSectors = 8; // one frame of data per request
constexpr u64 kIoTimeoutTicks = 200;
constexpr u64 kNetRxBufBytes = 2048;
constexpr u64 kArpTimeoutTicks = 300;

struct VirtqDesc
{
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
};
static_assert(sizeof(VirtqDesc) == 16, "virtq descriptor is 16 bytes");

struct VirtqUsedElem
{
    u32 id;
    u32 len;
};

struct BlkReqHeader
{
    u32 type;
    u32 reserved;
    u64 sector;
};
static_assert(sizeof(BlkReqHeader) == 16, "virtio-blk request header is 16 bytes");

struct Transport
{
    u64 va;
    u64 pa;
    u32 version;
    u32 device_id;
    u32 intid;
    bool edge;
};

struct Virtq
{
    u16 index;
    u64 pa; // two frames
    VirtqDesc* desc;
    volatile u16* avail; // flags, idx, ring[kQueueSize]
    volatile u8* used;   // flags, idx, then VirtqUsedElem[kQueueSize]
    u16 last_used;
};

// One driver instance. The IRQ handler (any CPU the SPI is routed to)
// acknowledges, counts, wakes `waiter`, and (for virtio-blk) snapshots
// q[0]'s read-only device used->idx before acking; all ring writes and
// descriptor/avail ownership stay on the waiting thread alone.
struct Device
{
    Transport t;
    Virtq q[2];
    Thread* waiter;
    u64 irqs;
    u32 irq_cpu_mask;
    u32 timeouts;
    u16 irq_used_idx;   // q[0] used->idx observed by the last blk used-buffer IRQ
    bool ring_poisoned; // set if a timed-out request left descriptors owned by the device
};

u32 R32(const Transport& t, u32 off)
{
    return MmioRead32(t.va + off);
}

void W32(const Transport& t, u32 off, u32 v)
{
    MmioWrite32(t.va + off, v);
}

u8 R8(const Transport& t, u32 off)
{
    return *reinterpret_cast<volatile const u8*>(t.va + off);
}

const char* DeviceName(u32 id)
{
    switch (id)
    {
    case kDevNet:
        return "net";
    case kDevBlk:
        return "blk";
    case 3:
        return "console";
    case 4:
        return "rng";
    default:
        return "other";
    }
}

void OnVirtioIrq(void* ctx, u32 /*intid*/)
{
    auto* d = static_cast<Device*>(ctx);
    const u32 st = R32(d->t, reg::kInterruptStatus);
    // VIRTIO 1.2 §4.2.2: bit 0 is Used Buffer Notification; bit 1 is
    // Configuration Change Notification. Only used-buffer interrupts count as
    // completion IRQs (config-change interrupts must not satisfy completion
    // waits). For virtio-blk, sample q[0]'s used->idx BEFORE writing
    // InterruptAck (the device published used->idx before asserting bit 0):
    // if a late write-batch ISR then stalls after InterruptAck while a
    // subsequent read batch submits and completes on a dropped read IRQ,
    // publishing the pre-ack snapshot cannot attribute the old IRQ to the new
    // batch.
    u16 seen = 0;
    const bool sample_blk_used = (st & 1u) != 0u && d->t.device_id == kDevBlk && d->q[0].used != nullptr;
    if (sample_blk_used)
    {
        DcacheInvalidateRange(d->q[0].used, 4);
        seen = *reinterpret_cast<const volatile u16*>(d->q[0].used + 2);
        DsbSy();
    }
    W32(d->t, reg::kInterruptAck, st);
    if ((st & 1u) != 0u)
    {
        __atomic_fetch_or(&d->irq_cpu_mask, 1u << ThisCpu()->index, __ATOMIC_RELAXED);
        if (sample_blk_used)
        {
            __atomic_store_n(&d->irq_used_idx, seen, __ATOMIC_RELEASE);
        }
        __atomic_fetch_add(&d->irqs, 1u, __ATOMIC_RELEASE);
        Thread* w = __atomic_load_n(&d->waiter, __ATOMIC_ACQUIRE);
        if (w != nullptr)
        {
            Wake(w);
        }
    }
}

// Steer a transport's SPI to `target` and print the readback.
void RouteIrq(const Transport& t, const char* what, u32 target)
{
    const bool set = GicSetSpiTarget(t.intid, target);
    const u32 back = GicSpiTarget(t.intid);
    {
        arch::SerialLineGuard line;
        ConsoleWrite(set && back == target ? "[gic] SPI " : "[gic] SPI routing FAILED: SPI ");
        ConsoleWriteDec(t.intid);
        ConsoleWrite(" (");
        ConsoleWrite(what);
        ConsoleWrite(") routed to CPU ");
        ConsoleWriteDec(target);
        ConsoleWrite(GicActiveVersion() == GicVersion::kV3 ? " via GICD_IROUTER" : " via GICD_ITARGETSR");
        ConsoleWrite(", readback CPU ");
        ConsoleWriteDec(back);
        ConsoleWrite("\n");
    }
}

// Reset, ACKNOWLEDGE, DRIVER, negotiate `want_lo` (bits 0..31) plus
// VERSION_1 on modern transports. Returns false (and leaves the device
// reset) if the device rejects the features.
bool Negotiate(const Transport& t, u32 want_lo, u32* out_offered_lo)
{
    W32(t, reg::kStatus, 0);
    for (u32 spins = 0; R32(t, reg::kStatus) != 0; ++spins)
    {
        if (spins > 1000000u)
        {
            return false; // reset never completed
        }
        asm volatile("yield" ::: "memory");
    }
    W32(t, reg::kStatus, kStAcknowledge);
    W32(t, reg::kStatus, kStAcknowledge | kStDriver);
    W32(t, reg::kDeviceFeaturesSel, 0);
    const u32 lo = R32(t, reg::kDeviceFeatures);
    W32(t, reg::kDeviceFeaturesSel, 1);
    const u32 hi = R32(t, reg::kDeviceFeatures);
    *out_offered_lo = lo;
    W32(t, reg::kDriverFeaturesSel, 0);
    W32(t, reg::kDriverFeatures, lo & want_lo);
    W32(t, reg::kDriverFeaturesSel, 1);
    W32(t, reg::kDriverFeatures, (t.version >= 2) ? (hi & kFeatureVersion1Hi) : 0);
    if (t.version < 2)
    {
        return true; // legacy: no FEATURES_OK handshake
    }
    if ((hi & kFeatureVersion1Hi) == 0)
    {
        return false; // a modern transport must offer VERSION_1
    }
    W32(t, reg::kStatus, kStAcknowledge | kStDriver | kStFeaturesOk);
    return (R32(t, reg::kStatus) & kStFeaturesOk) != 0;
}

void DriverOk(const Transport& t)
{
    W32(t, reg::kStatus, kStAcknowledge | kStDriver | (t.version >= 2 ? kStFeaturesOk : 0) | kStDriverOk);
}

bool SetupQueue(const Transport& t, u16 index, Virtq* q)
{
    W32(t, reg::kQueueSel, index);
    const u32 max = R32(t, reg::kQueueNumMax);
    if (max < kQueueSize)
    {
        return false;
    }
    auto run = mm::AllocateContiguousFrames(2);
    if (!run.has_value())
    {
        return false;
    }
    q->index = index;
    q->pa = run.value();
    auto* base = static_cast<u8*>(PhysToVirt(q->pa));
    for (u64 i = 0; i < 2 * kPageSize; ++i)
    {
        base[i] = 0;
    }
    q->desc = reinterpret_cast<VirtqDesc*>(base);
    q->avail = reinterpret_cast<volatile u16*>(base + kQueueSize * sizeof(VirtqDesc));
    q->used = base + kUsedRingOffset;
    q->last_used = 0;
    DcacheCleanRange(base, 2 * kPageSize);

    W32(t, reg::kQueueNum, kQueueSize);
    if (t.version < 2)
    {
        W32(t, reg::kGuestPageSize, static_cast<u32>(kPageSize));
        W32(t, reg::kQueueAlign, static_cast<u32>(kUsedRingOffset));
        W32(t, reg::kQueuePfn, static_cast<u32>(q->pa / kPageSize));
    }
    else
    {
        const u64 avail_pa = q->pa + kQueueSize * sizeof(VirtqDesc);
        const u64 used_pa = q->pa + kUsedRingOffset;
        W32(t, reg::kQueueDescLow, static_cast<u32>(q->pa));
        W32(t, reg::kQueueDescHigh, static_cast<u32>(q->pa >> 32));
        W32(t, reg::kQueueDriverLow, static_cast<u32>(avail_pa));
        W32(t, reg::kQueueDriverHigh, static_cast<u32>(avail_pa >> 32));
        W32(t, reg::kQueueDeviceLow, static_cast<u32>(used_pa));
        W32(t, reg::kQueueDeviceHigh, static_cast<u32>(used_pa >> 32));
        W32(t, reg::kQueueReady, 1);
    }
    return true;
}

// Publish descriptor chain `head` in the avail ring (no notify).
void Publish(Virtq* q, u16 head)
{
    DcacheCleanRange(q->desc, kQueueSize * sizeof(VirtqDesc) + 4 + 2 * kQueueSize);
    DsbSy();
    const u16 aidx = q->avail[1];
    q->avail[2 + (aidx % kQueueSize)] = head;
    DsbSy();
    q->avail[1] = static_cast<u16>(aidx + 1);
    DcacheCleanRange(q->avail, 4 + 2 * kQueueSize);
    DsbSy();
}

void Notify(const Device& d, const Virtq& q)
{
    W32(d.t, reg::kQueueNotify, q.index);
}

inline void VirtioDmaReadBarrier()
{
#if defined(__aarch64__)
    // Full-system DMA read barrier (stronger than dma_rmb / dmb oshld):
    // order observing used->idx before invalidating/loading UsedElem entries.
    asm volatile("dmb ld" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
#endif
}

u16 UsedIdx(const Virtq& q)
{
    // Invalidate only the 4-byte used-ring header before reading used->idx;
    // UsedElem lines are invalidated strictly AFTER observing used->idx and
    // issuing VirtioDmaReadBarrier() (in UsedElem) so a speculative fill of a
    // UsedElem cache line before device publication cannot survive on
    // non-coherent DMA hardware.
    DcacheInvalidateRange(q.used, 4);
    const u16 idx = *reinterpret_cast<const volatile u16*>(q.used + 2);
    VirtioDmaReadBarrier();
    return idx;
}

VirtqUsedElem UsedElem(const Virtq& q, u16 slot)
{
    const auto* e = reinterpret_cast<const volatile VirtqUsedElem*>(q.used + 4) + (slot % kQueueSize);
    DcacheInvalidateRange(e, sizeof(VirtqUsedElem));
    return VirtqUsedElem{e->id, e->len};
}

// Sleep until `q` has a used entry we have not consumed, or `ticks` pass.
// Interrupt-driven: the device IRQ wakes us; the deadline only bounds a
// lost interrupt.
bool WaitUsed(Device* d, const Virtq& q, u64 ticks)
{
    const u64 deadline = TimerTicks() + ticks;
    for (;;)
    {
        if (UsedIdx(q) != q.last_used)
        {
            return true;
        }
        const u64 now = TimerTicks();
        if (now >= deadline)
        {
            ++d->timeouts;
            return false;
        }
        (void)BlockTimeout(deadline - now);
    }
}

// ---- virtio-blk -----------------------------------------------------------

constexpr u32 kBlkDescsPerReq = 3; // header, data, status
constexpr u32 kBlkMaxInFlight = kQueueSize / kBlkDescsPerReq;

// One block request of a batch. `io` holds nsect * 512 bytes: the source
// of a write (kBlkTypeOut) or the destination of a read (kBlkTypeIn).
struct BlkIo
{
    u32 type;
    u64 sector;
    u32 nsect; // 1..kBlkMaxSectors
    u8* io;
    u8 status; // device status after BlkBatch; 0xFF = not completed
};

struct BlkBatchStats
{
    u32 completed;
    u32 harvests;     // passes over the used ring that found new entries
    u32 max_per_pass; // most completions found in one pass
    bool irq_seen;    // at least one used-buffer IRQ observed for this batch
};

Device g_blk{};
u32 g_blk_requests = 0;
bool g_blk_ro_bootarg = false;

bool BlkBootargsHas(const char* args, const char* word)
{
    if (args == nullptr || word == nullptr)
    {
        return false;
    }
    for (const char* p = args; *p != '\0'; ++p)
    {
        if (p != args && p[-1] != ' ')
        {
            continue;
        }
        u32 i = 0;
        while (word[i] != '\0' && p[i] == word[i])
        {
            ++i;
        }
        if (word[i] == '\0' && (p[i] == '\0' || p[i] == ' '))
        {
            return true;
        }
    }
    return false;
}

bool BlkBatchIrqObserved(u64 irqs0, u16 start_used)
{
    const u64 cur_irqs = __atomic_load_n(&g_blk.irqs, __ATOMIC_ACQUIRE);
    const u16 cur_used = __atomic_load_n(&g_blk.irq_used_idx, __ATOMIC_ACQUIRE);
    return cur_irqs > irqs0 && static_cast<i16>(static_cast<u16>(cur_used - start_used)) > 0;
}

// Submit `n` requests (n <= kBlkMaxInFlight) together: request i owns
// descriptors 3i..3i+2 (header / data / status), all n chains are
// published before a single notify, then the used ring is harvested until
// every request completed or kIoTimeoutTicks passed. The used-ring id (the
// chain head) names the request, so completions may arrive in any order.
// A request that timed out keeps its frames (the device may still write
// them); everything else is freed.
BlkBatchStats BlkBatch(BlkIo* ios, u32 n)
{
    BlkBatchStats st{};
    mm::PhysAddr ctl[kBlkMaxInFlight] = {};
    mm::PhysAddr dat[kBlkMaxInFlight] = {};
    bool done[kBlkMaxInFlight] = {};
    if (n == 0 || n > kBlkMaxInFlight || g_blk.ring_poisoned)
    {
        return st;
    }
    for (u32 i = 0; i < n; ++i)
    {
        ios[i].status = 0xFF;
        if (ios[i].nsect == 0 || ios[i].nsect > kBlkMaxSectors)
        {
            return st;
        }
    }
    for (u32 i = 0; i < n; ++i)
    {
        auto c = mm::AllocateFrame();
        auto d = mm::AllocateFrame();
        if (!c.has_value() || !d.has_value())
        {
            if (c.has_value())
            {
                mm::FreeFrame(c.value());
            }
            if (d.has_value())
            {
                mm::FreeFrame(d.value());
            }
            for (u32 j = 0; j < i; ++j)
            {
                mm::FreeFrame(ctl[j]);
                mm::FreeFrame(dat[j]);
            }
            return st;
        }
        ctl[i] = c.value();
        dat[i] = d.value();
    }

    Virtq& q = g_blk.q[0];
    for (u32 i = 0; i < n; ++i)
    {
        const BlkIo& r = ios[i];
        const u64 bytes = r.nsect * kSectorBytes;
        auto* page = static_cast<u8*>(PhysToVirt(ctl[i]));
        auto* data = static_cast<u8*>(PhysToVirt(dat[i]));
        *reinterpret_cast<BlkReqHeader*>(page) = BlkReqHeader{r.type, 0, r.sector};
        page[512] = 0xFF; // status byte, overwritten by the device
        for (u64 b = 0; b < bytes; ++b)
        {
            data[b] = (r.type == kBlkTypeOut) ? r.io[b] : 0xEE;
        }
        DcacheCleanRange(page, kPageSize);
        DcacheCleanRange(data, kPageSize);
        const u16 h = static_cast<u16>(i * kBlkDescsPerReq);
        const u16 data_flags = static_cast<u16>(kDescNext | (r.type == kBlkTypeIn ? kDescWrite : 0));
        q.desc[h] = VirtqDesc{ctl[i], sizeof(BlkReqHeader), kDescNext, static_cast<u16>(h + 1)};
        q.desc[h + 1] = VirtqDesc{dat[i], static_cast<u32>(bytes), data_flags, static_cast<u16>(h + 2)};
        q.desc[h + 2] = VirtqDesc{ctl[i] + 512, 1, kDescWrite, 0};
    }
    const u16 start_used = q.last_used;
    const u64 irqs0 = __atomic_load_n(&g_blk.irqs, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_blk.waiter, CurrentThread(), __ATOMIC_RELEASE);
    for (u32 i = 0; i < n; ++i)
    {
        Publish(&q, static_cast<u16>(i * kBlkDescsPerReq));
    }
    Notify(g_blk, q);
    g_blk_requests += n;

    const u64 deadline = TimerTicks() + kIoTimeoutTicks;
    while (st.completed < n)
    {
        const u64 now = TimerTicks();
        if (!WaitUsed(&g_blk, q, deadline > now ? deadline - now : 0))
        {
            break;
        }
        u32 found = 0;
        const u16 used = UsedIdx(q);
        while (q.last_used != used)
        {
            const VirtqUsedElem e = UsedElem(q, q.last_used);
            ++q.last_used;
            const u32 i = e.id / kBlkDescsPerReq;
            if (e.id % kBlkDescsPerReq == 0 && i < n && !done[i])
            {
                done[i] = true;
                ++st.completed;
                ++found;
            }
        }
        ++st.harvests;
        st.max_per_pass = found > st.max_per_pass ? found : st.max_per_pass;
    }
    if (st.completed == n)
    {
        // Complete = all n used entries harvested AND at least one used-buffer
        // completion IRQ observed after the ring advanced past start_used
        // (mirrors pci.cpp RngVirtqueueTest: under TCG the used ring can become
        // visible on CPU 0 before CPU N-1's SPI handler runs and publishes
        // irq_cpu_mask/irqs, while pre-ack irq_used_idx prevents a delayed IRQ
        // from an earlier batch from satisfying this one).
        bool irq_observed = false;
        for (;;)
        {
            if (BlkBatchIrqObserved(irqs0, start_used))
            {
                irq_observed = true;
                break;
            }
            const u64 now = TimerTicks();
            if (now >= deadline)
            {
                ++g_blk.timeouts;
                break;
            }
            (void)BlockTimeout(deadline - now);
        }
        st.irq_seen = irq_observed;
    }
    else
    {
        // VIRTIO 1.2 §3.3: timed-out descriptors remain device-owned until a
        // full device reset; poison the ring so no subsequent call reuses them.
        g_blk.ring_poisoned = true;
    }
    __atomic_store_n(&g_blk.waiter, static_cast<Thread*>(nullptr), __ATOMIC_RELEASE);

    for (u32 i = 0; i < n; ++i)
    {
        if (!done[i])
        {
            continue; // timed out: the device may still DMA into these frames
        }
        BlkIo& r = ios[i];
        auto* page = static_cast<u8*>(PhysToVirt(ctl[i]));
        auto* data = static_cast<u8*>(PhysToVirt(dat[i]));
        DcacheInvalidateRange(page, kPageSize);
        DcacheInvalidateRange(data, kPageSize);
        r.status = *static_cast<volatile u8*>(page + 512);
        if (r.type == kBlkTypeIn)
        {
            for (u64 b = 0; b < r.nsect * kSectorBytes; ++b)
            {
                r.io[b] = data[b];
            }
        }
        mm::FreeFrame(ctl[i]);
        mm::FreeFrame(dat[i]);
    }
    return st;
}

// One request of `nsect` sectors at `sector` (a batch of one). Returns the
// device status (0 = OK), 0xFF on a timeout or OOM.
u8 BlkRequest(u32 type, u64 sector, u32 nsect, u8* io)
{
    BlkIo r{type, sector, nsect, io, 0xFF};
    const BlkBatchStats st = BlkBatch(&r, 1);
    return (st.completed == 1u && st.irq_seen) ? r.status : 0xFFu;
}

// Queue-depth pattern: sector `lba`, byte `i`. The smoke script checks the
// first bytes of LBA 16 and LBA 79 in the host disk image.
u8 QdPattern(u64 lba, u64 i)
{
    return static_cast<u8>(lba * 131u + i * 13u + 0x5Au);
}

constexpr char kSector0Magic[] = "DUETOS-AARCH64-VIRTIO-BLK-SECTOR0";

bool Sector0Ok(const u8* s)
{
    for (u32 i = 0; i + 1 < sizeof(kSector0Magic); ++i)
    {
        if (s[i] != static_cast<u8>(kSector0Magic[i]))
        {
            return false;
        }
    }
    // Require zero padding across the rest of the 512-byte sector (including
    // the MBR partition table region 446..509) so no real MBR/GPT/BPB volume
    // can ever be misidentified as the disposable QEMU smoke-test disk.
    for (u32 i = static_cast<u32>(sizeof(kSector0Magic) - 1); i < 510u; ++i)
    {
        if (s[i] != 0u)
        {
            return false;
        }
    }
    return s[510] == 0x55 && s[511] == 0xAA;
}

bool BlkWriteSelfTestAllowed(bool ok0, u32 offered_features, u64 capacity_sectors, bool bootargs_ro)
{
    constexpr u64 kMinWriteTestSectors = 16u + 8u * kBlkMaxSectors; // LBA 16..79 -> 80 sectors
    return ok0 && (offered_features & kBlkFeatureRo) == 0u && capacity_sectors >= kMinWriteTestSectors && !bootargs_ro;
}

bool ProbeBlk(const Transport& t)
{
    g_blk = Device{};
    g_blk.t = t;
    u32 offered = 0;
    if (!Negotiate(g_blk.t, 0, &offered) || !SetupQueue(g_blk.t, 0, &g_blk.q[0]))
    {
        ConsoleWrite("[virtio-blk] negotiation or queue setup failed\n");
        return false;
    }
    if (!GicEnableIrq(g_blk.t.intid, g_blk.t.edge, &OnVirtioIrq, &g_blk))
    {
        ConsoleWrite("[virtio-blk] transport IRQ could not be enabled\n");
        return false;
    }
    RouteIrq(g_blk.t, "virtio-blk", CpuCountOnline() - 1);
    DriverOk(g_blk.t);
    const u64 capacity =
        static_cast<u64>(R32(g_blk.t, reg::kConfig)) | (static_cast<u64>(R32(g_blk.t, reg::kConfig + 4)) << 32);

    // 1. Sector 0 (one-sector read).
    static u8 sector[kSectorBytes];
    const u8 st = BlkRequest(kBlkTypeIn, 0, 1, sector);
    const u64 irqs1 = __atomic_load_n(&g_blk.irqs, __ATOMIC_ACQUIRE);
    const bool ok0 = st == kBlkStatusOk && Sector0Ok(sector);
    const u32 sector_crc32 = util::Crc32(sector, kSectorBytes);
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok0 ? "[virtio-blk] sector 0 read OK: \"" : "[virtio-blk] sector 0 read FAILED: \"");
        for (u32 i = 0; i + 1 < sizeof(kSector0Magic); ++i)
        {
            const char c = static_cast<char>(sector[i]);
            ConsolePutc((c >= 0x20 && c < 0x7F) ? c : '.');
        }
        ConsoleWrite("\" sig=");
        ConsoleWriteHex(static_cast<u64>(sector[510]) << 8 | sector[511]);
        ConsoleWrite(" crc32=");
        ConsoleWriteHex(sector_crc32);
        ConsoleWrite(" status=");
        ConsoleWriteDec(st);
        ConsoleWrite(" capacity=");
        ConsoleWriteDec(capacity);
        ConsoleWrite(" sectors, completion IRQs=");
        ConsoleWriteDec(irqs1);
        ConsoleWrite(" (taken on CPU mask ");
        ConsoleWriteHex(__atomic_load_n(&g_blk.irq_cpu_mask, __ATOMIC_RELAXED));
        ConsoleWrite(")\n");
    }
    if (g_blk.ring_poisoned || g_blk.timeouts != 0)
    {
        // Bail early on timeout rather than reusing descriptors the device may
        // still own (VIRTIO 1.2 §3.3); reset the device to quiesce DMA.
        W32(g_blk.t, reg::kStatus, 0);
        return false;
    }

    // Never issue destructive LBA 8-79 writes unless sector 0 matches the full
    // 512-byte disposable smoke disk identity, the device is writable
    // (VIRTIO_BLK_F_RO clear), capacity covers LBAs 0..79, and bootargs do not
    // request read-only probing (duetos.blk_ro).
    if (!BlkWriteSelfTestAllowed(ok0, offered, capacity, g_blk_ro_bootarg))
    {
        {
            arch::SerialLineGuard line;
            ConsoleWrite("[virtio-blk] read-only probe: skipping destructive LBA 8-79 writes (ok0=");
            ConsoleWriteDec(ok0 ? 1u : 0u);
            ConsoleWrite(", ro=");
            ConsoleWriteDec((offered & kBlkFeatureRo) != 0u ? 1u : 0u);
            ConsoleWrite(", capacity=");
            ConsoleWriteDec(capacity);
            ConsoleWrite(", bootarg_ro=");
            ConsoleWriteDec(g_blk_ro_bootarg ? 1u : 0u);
            ConsoleWrite(")\n");
        }
        return st == kBlkStatusOk && g_blk.timeouts == 0 && !g_blk.ring_poisoned && ok0;
    }

    // 2. Write 8 sectors at LBA 8, read them back; 3. read LBA 0-7 in one
    // request.
    constexpr u64 kLba = 8;
    static u8 wbuf[kBlkMaxSectors * kSectorBytes];
    static u8 rbuf[kBlkMaxSectors * kSectorBytes];
    for (u64 i = 0; i < sizeof(wbuf); ++i)
    {
        wbuf[i] = static_cast<u8>((i / kSectorBytes + kLba) * 31u + i * 7u);
    }
    const u8 wst = BlkRequest(kBlkTypeOut, kLba, kBlkMaxSectors, wbuf);
    const u8 rst =
        (g_blk.ring_poisoned || g_blk.timeouts != 0) ? 0xFFu : BlkRequest(kBlkTypeIn, kLba, kBlkMaxSectors, rbuf);
    bool match = wst == kBlkStatusOk && rst == kBlkStatusOk;
    for (u64 i = 0; match && i < sizeof(wbuf); ++i)
    {
        match = rbuf[i] == wbuf[i];
    }
    const u32 crc = util::Crc32(rbuf, sizeof(rbuf));
    const u8 mst =
        (g_blk.ring_poisoned || g_blk.timeouts != 0) ? 0xFFu : BlkRequest(kBlkTypeIn, 0, kBlkMaxSectors, rbuf);
    const bool multi_ok = mst == kBlkStatusOk && Sector0Ok(rbuf);
    const u64 irqs = __atomic_load_n(&g_blk.irqs, __ATOMIC_ACQUIRE);
    const bool ok = ok0 && match && multi_ok && g_blk.timeouts == 0 && !g_blk.ring_poisoned && irqs >= g_blk_requests;
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[virtio-blk] IRQ-driven multi-sector PASS: "
                        : "[virtio-blk] IRQ-driven multi-sector FAIL: ");
        ConsoleWrite("wrote LBA 8-15 (4096 B, status ");
        ConsoleWriteDec(wst);
        ConsoleWrite("), read back ");
        ConsoleWrite(match ? "identical" : "DIFFERENT");
        ConsoleWrite(" (crc32=");
        ConsoleWriteHex(crc);
        ConsoleWrite("); LBA 0-7 in one request: sector 0 magic ");
        ConsoleWrite(multi_ok ? "OK" : "BAD");
        ConsoleWrite("; ");
        ConsoleWriteDec(g_blk_requests);
        ConsoleWrite(" requests, ");
        ConsoleWriteDec(irqs);
        ConsoleWrite(" completion IRQs on CPU mask ");
        ConsoleWriteHex(__atomic_load_n(&g_blk.irq_cpu_mask, __ATOMIC_RELAXED));
        ConsoleWrite(", ");
        ConsoleWriteDec(g_blk.timeouts);
        ConsoleWrite(" timeouts\n");
    }
    if (g_blk.ring_poisoned || g_blk.timeouts != 0)
    {
        W32(g_blk.t, reg::kStatus, 0);
        return false;
    }

    // 4. Queue depth: kQd 8-sector writes in flight together (published
    // before one notify), then the same LBAs read back as kQd reads in
    // flight together.
    constexpr u32 kQd = 8;
    constexpr u64 kQdLba = 16;
    static_assert(kQd <= kBlkMaxInFlight, "queue-depth test exceeds the ring");
    static u8 qw[kQd][kBlkMaxSectors * kSectorBytes];
    static u8 qr[kQd][kBlkMaxSectors * kSectorBytes];
    BlkIo ios[kQd] = {};
    for (u32 k = 0; k < kQd; ++k)
    {
        const u64 lba = kQdLba + k * kBlkMaxSectors;
        for (u64 i = 0; i < sizeof(qw[k]); ++i)
        {
            qw[k][i] = QdPattern(lba + i / kSectorBytes, i % kSectorBytes);
            qr[k][i] = 0;
        }
        ios[k] = BlkIo{kBlkTypeOut, lba, kBlkMaxSectors, qw[k], 0xFF};
    }
    const BlkBatchStats ws = BlkBatch(ios, kQd);
    bool qd_ok = ws.completed == kQd && ws.irq_seen && !g_blk.ring_poisoned && g_blk.timeouts == 0;
    BlkBatchStats rs{};
    if (qd_ok)
    {
        for (u32 k = 0; k < kQd; ++k)
        {
            qd_ok = qd_ok && ios[k].status == kBlkStatusOk;
            ios[k] = BlkIo{kBlkTypeIn, kQdLba + k * kBlkMaxSectors, kBlkMaxSectors, qr[k], 0xFF};
        }
        rs = BlkBatch(ios, kQd);
        qd_ok = qd_ok && rs.completed == kQd && rs.irq_seen && !g_blk.ring_poisoned && g_blk.timeouts == 0;
    }
    if (g_blk.ring_poisoned)
    {
        W32(g_blk.t, reg::kStatus, 0);
    }
    for (u32 k = 0; k < kQd; ++k)
    {
        qd_ok = qd_ok && ios[k].status == kBlkStatusOk;
        for (u64 i = 0; qd_ok && i < sizeof(qr[k]); ++i)
        {
            qd_ok = qr[k][i] == qw[k][i];
        }
    }
    {
        arch::SerialLineGuard line;
        ConsoleWrite(qd_ok ? "[virtio-blk] queue depth 8 PASS: " : "[virtio-blk] queue depth 8 FAIL: ");
        ConsoleWrite("8 x 4 KiB writes (LBA 16-79) in flight together on one notify, then 8 reads in flight; data ");
        ConsoleWrite(qd_ok ? "identical" : "DIFFERENT or incomplete");
        ConsoleWrite(" (writes: ");
        ConsoleWriteDec(ws.completed);
        ConsoleWrite(" done over ");
        ConsoleWriteDec(ws.harvests);
        ConsoleWrite(" used-ring pass(es), max ");
        ConsoleWriteDec(ws.max_per_pass);
        ConsoleWrite(" per pass; reads: ");
        ConsoleWriteDec(rs.completed);
        ConsoleWrite(" done over ");
        ConsoleWriteDec(rs.harvests);
        ConsoleWrite(" pass(es), max ");
        ConsoleWriteDec(rs.max_per_pass);
        ConsoleWrite(" per pass; ring of ");
        ConsoleWriteDec(kQueueSize);
        ConsoleWrite(" descriptors = ");
        ConsoleWriteDec(kBlkMaxInFlight);
        ConsoleWrite(" requests max)\n");
    }
    return ok && qd_ok;
}

// ---- virtio-net -----------------------------------------------------------

Device g_net{};
u8 g_mac[6] = {};
u8* g_rx_base = nullptr; // kQueueSize RX buffers of kNetRxBufBytes
u8* g_txb = nullptr;     // one TX frame (virtio_net_hdr + Ethernet frame)
u64 g_tx_pa = 0;
u32 g_hdr_len = 0;
bool g_tx_busy = false;
u32 g_rx_frames = 0;
u32 g_tx_frames = 0;

constexpr u8 kGuestIp[4] = {10, 0, 2, 15};
constexpr u8 kGatewayIp[4] = {10, 0, 2, 2};
constexpr u8 kBroadcastIp[4] = {255, 255, 255, 255};
constexpr u8 kZeroIp[4] = {0, 0, 0, 0};
constexpr u32 kMaxFrame = 1514;
constexpr u64 kTxTimeoutTicks = 100;
constexpr u64 kDhcpTimeoutTicks = 300;
constexpr u16 kEtherIpv4 = 0x0800;
constexpr u16 kEtherArp = 0x0806;
constexpr u8 kIpProtoIcmp = 1;
constexpr u8 kIpProtoUdp = 17;
constexpr u16 kDhcpServerPort = 67;
constexpr u16 kDhcpClientPort = 68;
constexpr u32 kEthLen = 14;
constexpr u32 kIpLen = 20; // no options on the frames we build
constexpr u32 kUdpLen = 8;
constexpr u32 kBootpFixed = 236; // op .. file, RFC 2131 section 2
constexpr u32 kBootpMin = 300;   // RFC 951 minimum BOOTP payload
constexpr u8 kDhcpCookie[4] = {99, 130, 83, 99};
constexpr u8 kDhcpDiscover = 1;
constexpr u8 kDhcpOffer = 2;
constexpr u8 kDhcpRequest = 3;
constexpr u8 kDhcpAck = 5;

void PutBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v >> 8);
    p[1] = static_cast<u8>(v);
}

u16 GetBe16(const u8* p)
{
    return static_cast<u16>((p[0] << 8) | p[1]);
}

u32 GetBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) | p[3];
}

void Copy(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        dst[i] = src[i];
    }
}

bool Equal(const u8* a, const u8* b, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

// RFC 1071 one's-complement sum over big-endian 16-bit words (an odd
// trailing byte is padded with zero), accumulated into `sum`.
u32 SumBe16(const u8* p, u32 len, u32 sum)
{
    for (u32 i = 0; i + 1 < len; i += 2)
    {
        sum += GetBe16(p + i);
    }
    if ((len & 1u) != 0)
    {
        sum += static_cast<u32>(p[len - 1]) << 8;
    }
    return sum;
}

u16 FoldChecksum(u32 sum)
{
    while ((sum >> 16) != 0)
    {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<u16>(~sum);
}

// UDP checksum over the IPv4 pseudo-header + `udp` (header with the
// checksum field as stored + payload). Building: store 0 first, then the
// result (0 is sent as 0xFFFF). Verifying: a correct datagram folds to 0.
u16 UdpChecksum(const u8* src_ip, const u8* dst_ip, const u8* udp, u32 udp_len)
{
    u32 sum = SumBe16(src_ip, 4, 0);
    sum = SumBe16(dst_ip, 4, sum);
    sum += kIpProtoUdp;
    sum += udp_len;
    return FoldChecksum(SumBe16(udp, udp_len, sum));
}

void WriteMac(const u8* mac)
{
    static constexpr char kHex[] = "0123456789abcdef";
    for (u32 i = 0; i < 6; ++i)
    {
        ConsolePutc(kHex[mac[i] >> 4]);
        ConsolePutc(kHex[mac[i] & 0xF]);
        if (i != 5)
        {
            ConsolePutc(':');
        }
    }
}

void WriteIp(const u8* ip)
{
    for (u32 i = 0; i < 4; ++i)
    {
        ConsoleWriteDec(ip[i]);
        if (i != 3)
        {
            ConsolePutc('.');
        }
    }
}

// Ethernet header: dst, our MAC, ethertype.
void BuildEth(u8* f, const u8* dst_mac, u16 type)
{
    Copy(f, dst_mac, 6);
    Copy(f + 6, g_mac, 6);
    PutBe16(f + 12, type);
}

// 20-byte IPv4 header (no options, DF clear, TTL 64) with its checksum.
void BuildIpv4(u8* ip, u8 proto, const u8* src, const u8* dst, u32 payload_len, u16 id)
{
    ip[0] = 0x45;
    ip[1] = 0;
    PutBe16(ip + 2, static_cast<u16>(kIpLen + payload_len));
    PutBe16(ip + 4, id);
    PutBe16(ip + 6, 0);
    ip[8] = 64;
    ip[9] = proto;
    PutBe16(ip + 10, 0);
    Copy(ip + 12, src, 4);
    Copy(ip + 16, dst, 4);
    PutBe16(ip + 10, FoldChecksum(SumBe16(ip, kIpLen, 0)));
}

// Wait for the previous TX frame to be consumed (one TX descriptor), then
// send `len` bytes of Ethernet frame from `frame` (zero virtio_net_hdr: no
// offloads). Frames shorter than 60 bytes are zero-padded.
bool NetSend(const u8* frame, u32 len)
{
    Virtq& tx = g_net.q[1];
    if (len > kMaxFrame)
    {
        return false;
    }
    if (g_tx_busy)
    {
        if (!WaitUsed(&g_net, tx, kTxTimeoutTicks))
        {
            return false;
        }
        tx.last_used = UsedIdx(tx);
        g_tx_busy = false;
    }
    for (u32 i = 0; i < g_hdr_len; ++i)
    {
        g_txb[i] = 0;
    }
    const u32 wire = len < 60 ? 60 : len;
    for (u32 i = 0; i < wire; ++i)
    {
        g_txb[g_hdr_len + i] = i < len ? frame[i] : 0;
    }
    DcacheCleanRange(g_txb, g_hdr_len + wire);
    tx.desc[0] = VirtqDesc{g_tx_pa, g_hdr_len + wire, 0, 0};
    Publish(&tx, 0);
    Notify(g_net, tx);
    g_tx_busy = true;
    ++g_tx_frames;
    return true;
}

// Receive until `want(frame, len, ctx)` accepts a frame or `ticks` pass.
// Every RX buffer is handed straight back to the device.
using FrameFilter = bool (*)(const u8* f, u32 len, void* ctx);

bool NetReceive(FrameFilter want, void* ctx, u64 ticks)
{
    Virtq& rx = g_net.q[0];
    const u64 deadline = TimerTicks() + ticks;
    bool got = false;
    while (!got)
    {
        const u64 now = TimerTicks();
        if (now >= deadline || !WaitUsed(&g_net, rx, deadline - now))
        {
            break;
        }
        const u16 used = UsedIdx(rx);
        while (rx.last_used != used)
        {
            const VirtqUsedElem e = UsedElem(rx, rx.last_used);
            ++rx.last_used;
            ++g_rx_frames;
            if (e.id < kQueueSize && e.len > g_hdr_len && e.len <= kNetRxBufBytes)
            {
                const u8* buf = g_rx_base + e.id * kNetRxBufBytes;
                DcacheInvalidateRange(buf, kNetRxBufBytes);
                got = got || want(buf + g_hdr_len, e.len - g_hdr_len, ctx);
                Publish(&rx, static_cast<u16>(e.id)); // recycle the buffer
            }
        }
        Notify(g_net, rx);
    }
    return got;
}

// 42-byte ARP request "who-has 10.0.2.2 tell 10.0.2.15".
u32 BuildArpRequest(u8* f)
{
    static constexpr u8 kBroadcastMac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    BuildEth(f, kBroadcastMac, kEtherArp);
    PutBe16(f + 14, 1);          // Ethernet
    PutBe16(f + 16, kEtherIpv4); // IPv4
    f[18] = 6;
    f[19] = 4;
    PutBe16(f + 20, 1); // request
    Copy(f + 22, g_mac, 6);
    Copy(f + 28, kGuestIp, 4);
    for (u32 i = 0; i < 6; ++i)
    {
        f[32 + i] = 0;
    }
    Copy(f + 38, kGatewayIp, 4);
    return 42;
}

bool IsArpReplyFromGateway(const u8* f, u32 len, void* ctx)
{
    if (len < 42 || GetBe16(f + 12) != kEtherArp || GetBe16(f + 20) != 2)
    {
        return false;
    }
    if (!Equal(f + 28, kGatewayIp, 4) || !Equal(f + 38, kGuestIp, 4))
    {
        return false;
    }
    Copy(static_cast<u8*>(ctx), f + 22, 6);
    return true;
}

// Locate the UDP datagram for `port` in an IPv4 frame, verifying the IPv4
// header checksum and (if non-zero) the UDP checksum. Returns the UDP
// payload and its length, or nullptr.
const u8* UdpPayload(const u8* f, u32 len, u16 port, u32* out_len, const u8** out_ip)
{
    if (len < kEthLen + kIpLen + kUdpLen || GetBe16(f + 12) != kEtherIpv4)
    {
        return nullptr;
    }
    const u8* ip = f + kEthLen;
    const u32 ihl = (ip[0] & 0xFu) * 4u;
    const u32 total = GetBe16(ip + 2);
    if ((ip[0] >> 4) != 4 || ihl < kIpLen || total < ihl + kUdpLen || kEthLen + total > len || ip[9] != kIpProtoUdp ||
        (GetBe16(ip + 6) & 0x3FFFu) != 0 /* fragment */)
    {
        return nullptr;
    }
    if (FoldChecksum(SumBe16(ip, ihl, 0)) != 0)
    {
        return nullptr; // corrupt IPv4 header
    }
    const u8* udp = ip + ihl;
    const u32 ulen = GetBe16(udp + 4);
    if (GetBe16(udp + 2) != port || ulen < kUdpLen || ulen > total - ihl)
    {
        return nullptr;
    }
    if (GetBe16(udp + 6) != 0 && UdpChecksum(ip + 12, ip + 16, udp, ulen) != 0)
    {
        return nullptr; // corrupt UDP datagram
    }
    *out_len = ulen - kUdpLen;
    *out_ip = ip;
    return udp + kUdpLen;
}

struct DhcpReply
{
    u32 xid;
    u8 want_type; // kDhcpOffer or kDhcpAck
    u8 yiaddr[4];
    u8 server[4];
    u8 mask[4];
    u8 router[4];
    u8 dns[4];
    u32 lease_s;
    bool udp_csum_present;
};

// DHCP client message: Ethernet broadcast, 0.0.0.0:68 -> 255.255.255.255:67,
// BOOTP with the broadcast flag, options 53 (type), 50 + 54 (REQUEST
// only), 55 (subnet, router, DNS, lease), end, zero-padded to 300 bytes.
u32 BuildDhcp(u8* f, u8 type, u32 xid, const DhcpReply* offer)
{
    static constexpr u8 kBroadcastMac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    const u32 total = kEthLen + kIpLen + kUdpLen + kBootpMin;
    for (u32 i = 0; i < total; ++i)
    {
        f[i] = 0;
    }
    BuildEth(f, kBroadcastMac, kEtherIpv4);
    u8* udp = f + kEthLen + kIpLen;
    u8* b = udp + kUdpLen;
    b[0] = 1; // BOOTREQUEST
    b[1] = 1; // Ethernet
    b[2] = 6;
    b[4] = static_cast<u8>(xid >> 24);
    b[5] = static_cast<u8>(xid >> 16);
    b[6] = static_cast<u8>(xid >> 8);
    b[7] = static_cast<u8>(xid);
    PutBe16(b + 10, 0x8000); // broadcast reply: we have no address yet
    Copy(b + 28, g_mac, 6);  // chaddr
    u8* o = b + kBootpFixed;
    Copy(o, kDhcpCookie, 4);
    o += 4;
    *o++ = 53;
    *o++ = 1;
    *o++ = type;
    if (type == kDhcpRequest && offer != nullptr)
    {
        *o++ = 50; // requested IP address
        *o++ = 4;
        Copy(o, offer->yiaddr, 4);
        o += 4;
        *o++ = 54; // server identifier
        *o++ = 4;
        Copy(o, offer->server, 4);
        o += 4;
    }
    *o++ = 55; // parameter request list
    *o++ = 4;
    *o++ = 1;  // subnet mask
    *o++ = 3;  // router
    *o++ = 6;  // DNS
    *o++ = 51; // lease time
    *o++ = 255;
    PutBe16(udp, kDhcpClientPort);
    PutBe16(udp + 2, kDhcpServerPort);
    PutBe16(udp + 4, static_cast<u16>(kUdpLen + kBootpMin));
    BuildIpv4(f + kEthLen, kIpProtoUdp, kZeroIp, kBroadcastIp, kUdpLen + kBootpMin, static_cast<u16>(xid));
    const u16 cs = UdpChecksum(kZeroIp, kBroadcastIp, udp, kUdpLen + kBootpMin);
    PutBe16(udp + 6, cs == 0 ? 0xFFFF : cs);
    return total;
}

bool IsDhcpReply(const u8* f, u32 len, void* ctx)
{
    auto* r = static_cast<DhcpReply*>(ctx);
    u32 plen = 0;
    const u8* ip = nullptr;
    const u8* b = UdpPayload(f, len, kDhcpClientPort, &plen, &ip);
    if (b == nullptr || plen < kBootpFixed + 4 || b[0] != 2 /* BOOTREPLY */ || GetBe32(b + 4) != r->xid ||
        !Equal(b + 28, g_mac, 6) || !Equal(b + kBootpFixed, kDhcpCookie, 4))
    {
        return false;
    }
    u8 type = 0;
    DhcpReply got = *r;
    Copy(got.yiaddr, b + 16, 4);
    for (u32 i = kBootpFixed + 4; i < plen;)
    {
        const u8 code = b[i];
        if (code == 0)
        {
            ++i; // pad
            continue;
        }
        if (code == 255 || i + 1 >= plen)
        {
            break;
        }
        const u32 olen = b[i + 1];
        const u8* v = b + i + 2;
        if (i + 2 + olen > plen)
        {
            return false; // option runs past the datagram
        }
        if (code == 53 && olen == 1)
        {
            type = v[0];
        }
        else if (code == 54 && olen == 4)
        {
            Copy(got.server, v, 4);
        }
        else if (code == 1 && olen == 4)
        {
            Copy(got.mask, v, 4);
        }
        else if (code == 3 && olen >= 4)
        {
            Copy(got.router, v, 4);
        }
        else if (code == 6 && olen >= 4)
        {
            Copy(got.dns, v, 4);
        }
        else if (code == 51 && olen == 4)
        {
            got.lease_s = GetBe32(v);
        }
        i += 2 + olen;
    }
    if (type != r->want_type)
    {
        return false;
    }
    got.udp_csum_present = GetBe16(ip + (ip[0] & 0xFu) * 4u + 6) != 0;
    *r = got;
    return true;
}

// ICMP echo to the gateway from the leased address; QEMU user networking
// answers echo requests addressed to its virtual host.
struct EchoCtx
{
    u16 id;
    u16 seq;
    const u8* payload;
    u32 payload_len;
};

constexpr u32 kEchoPayload = 32;

u32 BuildEcho(u8* f, const u8* gw_mac, const u8* src_ip, const EchoCtx& e)
{
    BuildEth(f, gw_mac, kEtherIpv4);
    u8* icmp = f + kEthLen + kIpLen;
    icmp[0] = 8; // echo request
    icmp[1] = 0;
    PutBe16(icmp + 2, 0);
    PutBe16(icmp + 4, e.id);
    PutBe16(icmp + 6, e.seq);
    Copy(icmp + 8, e.payload, e.payload_len);
    PutBe16(icmp + 2, FoldChecksum(SumBe16(icmp, 8 + e.payload_len, 0)));
    BuildIpv4(f + kEthLen, kIpProtoIcmp, src_ip, kGatewayIp, 8 + e.payload_len, e.id);
    return kEthLen + kIpLen + 8 + e.payload_len;
}

bool IsEchoReply(const u8* f, u32 len, void* ctx)
{
    const auto* e = static_cast<const EchoCtx*>(ctx);
    if (len < kEthLen + kIpLen + 8 || GetBe16(f + 12) != kEtherIpv4)
    {
        return false;
    }
    const u8* ip = f + kEthLen;
    const u32 ihl = (ip[0] & 0xFu) * 4u;
    const u32 total = GetBe16(ip + 2);
    if ((ip[0] >> 4) != 4 || ihl < kIpLen || total < ihl + 8 || kEthLen + total > len || ip[9] != kIpProtoIcmp ||
        !Equal(ip + 12, kGatewayIp, 4) || FoldChecksum(SumBe16(ip, ihl, 0)) != 0)
    {
        return false;
    }
    const u8* icmp = ip + ihl;
    const u32 icmp_len = total - ihl;
    return icmp[0] == 0 /* echo reply */ && icmp[1] == 0 && FoldChecksum(SumBe16(icmp, icmp_len, 0)) == 0 &&
           GetBe16(icmp + 4) == e->id && GetBe16(icmp + 6) == e->seq && icmp_len == 8 + e->payload_len &&
           Equal(icmp + 8, e->payload, e->payload_len);
}

// DISCOVER -> OFFER -> REQUEST -> ACK against QEMU's user-network DHCP
// server. Prints the lease line; returns true on an ACK.
bool RunDhcp(DhcpReply* ack, u64* out_ms)
{
    static u8 frame[kMaxFrame];
    const u64 t0 = TimerNowNs();
    const u32 xid = 0xD0E7A640u ^ static_cast<u32>(DUETOS_A64_READ_SYSREG(cntvct_el0));
    DhcpReply offer{};
    offer.xid = xid;
    offer.want_type = kDhcpOffer;
    if (!NetSend(frame, BuildDhcp(frame, kDhcpDiscover, xid, nullptr)) ||
        !NetReceive(&IsDhcpReply, &offer, kDhcpTimeoutTicks))
    {
        ConsoleWrite("[virtio-net] DHCP FAILED: no OFFER for DISCOVER\n");
        return false;
    }
    *ack = DhcpReply{};
    ack->xid = xid;
    ack->want_type = kDhcpAck;
    if (!NetSend(frame, BuildDhcp(frame, kDhcpRequest, xid, &offer)) ||
        !NetReceive(&IsDhcpReply, ack, kDhcpTimeoutTicks))
    {
        ConsoleWrite("[virtio-net] DHCP FAILED: no ACK for REQUEST of ");
        WriteIp(offer.yiaddr);
        ConsoleWrite("\n");
        return false;
    }
    *out_ms = (TimerNowNs() - t0) / 1000000ULL;
    return Equal(ack->yiaddr, offer.yiaddr, 4);
}

bool ProbeNet(const Transport& t)
{
    g_net = Device{};
    g_net.t = t;
    g_tx_busy = false;
    g_rx_frames = 0;
    g_tx_frames = 0;
    u32 offered = 0;
    const bool negotiated = Negotiate(t, kNetFeatureMac, &offered);
    const bool has_mac = (offered & kNetFeatureMac) != 0;
    for (u32 i = 0; i < 6; ++i)
    {
        g_mac[i] = R8(t, reg::kConfig + i);
    }
    {
        arch::SerialLineGuard line;
        ConsoleWrite(negotiated && has_mac ? "[virtio-net] MAC " : "[virtio-net] probe FAILED, MAC ");
        WriteMac(g_mac);
        ConsoleWrite(" (device features[31:0]=");
        ConsoleWriteHex(offered);
        ConsoleWrite(", transport v");
        ConsoleWriteDec(t.version);
        ConsoleWrite(")\n");
    }
    if (!negotiated || !has_mac)
    {
        W32(t, reg::kStatus, 0);
        return false;
    }

    // virtio_net_hdr: 10 bytes legacy (no MRG_RXBUF), 12 with VERSION_1.
    g_hdr_len = (t.version >= 2) ? 12 : 10;
    Virtq& rx = g_net.q[0];
    Virtq& tx = g_net.q[1];
    auto rx_run = mm::AllocateContiguousFrames(kQueueSize * kNetRxBufBytes / kPageSize);
    auto tx_frame = mm::AllocateFrame();
    if (!SetupQueue(t, 0, &rx) || !SetupQueue(t, 1, &tx) || !rx_run.has_value() || !tx_frame.has_value())
    {
        ConsoleWrite("[virtio-net] RX/TX queue setup failed\n");
        W32(t, reg::kStatus, 0);
        return false;
    }
    const u32 net_cpu = (CpuCountOnline() > 2) ? CpuCountOnline() - 2 : 0;
    if (!GicEnableIrq(t.intid, t.edge, &OnVirtioIrq, &g_net))
    {
        ConsoleWrite("[virtio-net] transport IRQ could not be enabled\n");
        W32(t, reg::kStatus, 0);
        return false;
    }
    RouteIrq(t, "virtio-net", net_cpu);

    // RX: every descriptor one device-writable 2 KiB buffer.
    g_rx_base = static_cast<u8*>(PhysToVirt(rx_run.value()));
    g_txb = static_cast<u8*>(PhysToVirt(tx_frame.value()));
    g_tx_pa = tx_frame.value();
    DcacheCleanInvalidateRange(g_rx_base, kQueueSize * kNetRxBufBytes);
    for (u16 i = 0; i < kQueueSize; ++i)
    {
        rx.desc[i] = VirtqDesc{rx_run.value() + i * kNetRxBufBytes, static_cast<u32>(kNetRxBufBytes), kDescWrite, 0};
    }
    __atomic_store_n(&g_net.waiter, CurrentThread(), __ATOMIC_RELEASE);
    for (u16 i = 0; i < kQueueSize; ++i)
    {
        Publish(&rx, i);
    }
    DriverOk(t);
    Notify(g_net, rx);

    // 1. ARP: resolve the gateway.
    static u8 frame[kMaxFrame];
    u8 gw_mac[6] = {};
    const u64 t0 = TimerNowNs();
    const bool sent = NetSend(frame, BuildArpRequest(frame));
    const bool got = sent && NetReceive(&IsArpReplyFromGateway, gw_mac, kArpTimeoutTicks);
    const u64 ms = (TimerNowNs() - t0) / 1000000ULL;
    const bool tx_done = UsedIdx(tx) != tx.last_used;
    {
        arch::SerialLineGuard line;
        ConsoleWrite(got ? "[virtio-net] ARP reply: 10.0.2.2 is-at "
                         : "[virtio-net] ARP FAILED: no reply from 10.0.2.2 ");
        WriteMac(gw_mac);
        ConsoleWrite(" (request from 10.0.2.15 sent on TX queue 1, ");
        ConsoleWrite(tx_done ? "TX completed" : "TX pending");
        ConsoleWrite("; reply after ");
        ConsoleWriteDec(ms);
        ConsoleWrite(" ms, ");
        ConsoleWriteDec(g_rx_frames);
        ConsoleWrite(" RX frame(s), ");
        ConsoleWriteDec(__atomic_load_n(&g_net.irqs, __ATOMIC_RELAXED));
        ConsoleWrite(" IRQs on CPU mask ");
        ConsoleWriteHex(__atomic_load_n(&g_net.irq_cpu_mask, __ATOMIC_RELAXED));
        ConsoleWrite(")\n");
    }

    // 2. DHCP over IPv4/UDP: lease an address from the user-network server.
    DhcpReply ack{};
    u64 dhcp_ms = 0;
    const bool dhcp_ok = got && RunDhcp(&ack, &dhcp_ms);
    if (dhcp_ok)
    {
        {
            arch::SerialLineGuard line;
            ConsoleWrite("[virtio-net] DHCP ACK: leased ");
            WriteIp(ack.yiaddr);
            ConsoleWrite(" from server ");
            WriteIp(ack.server);
            ConsoleWrite(" (mask ");
            WriteIp(ack.mask);
            ConsoleWrite(", router ");
            WriteIp(ack.router);
            ConsoleWrite(", dns ");
            WriteIp(ack.dns);
            ConsoleWrite(", lease ");
            ConsoleWriteDec(ack.lease_s);
            ConsoleWrite(" s); DISCOVER/OFFER/REQUEST/ACK in ");
            ConsoleWriteDec(dhcp_ms);
            ConsoleWrite(" ms, IPv4 header checksum verified");
            ConsoleWrite(ack.udp_csum_present ? ", UDP checksum verified\n" : ", UDP checksum absent (0)\n");
        }
    }

    // 3. ICMP echo to the gateway from the leased address.
    bool echo_ok = false;
    if (dhcp_ok)
    {
        u8 payload[kEchoPayload];
        for (u32 i = 0; i < kEchoPayload; ++i)
        {
            payload[i] = static_cast<u8>('a' + i % 26);
        }
        EchoCtx e{0xD0E7, 1, payload, kEchoPayload};
        const u64 e0 = TimerNowNs();
        echo_ok =
            NetSend(frame, BuildEcho(frame, gw_mac, ack.yiaddr, e)) && NetReceive(&IsEchoReply, &e, kArpTimeoutTicks);
        const u64 echo_ms = (TimerNowNs() - e0) / 1000000ULL;
        {
            arch::SerialLineGuard line;
            ConsoleWrite(echo_ok ? "[virtio-net] ICMP echo reply from 10.0.2.2: "
                                 : "[virtio-net] ICMP echo FAILED: no reply from 10.0.2.2 ");
            ConsoleWriteDec(kEchoPayload);
            ConsoleWrite("-byte payload intact (id 0xd0e7 seq 1, ");
            ConsoleWriteDec(echo_ms);
            ConsoleWrite(" ms; ");
            ConsoleWriteDec(g_tx_frames);
            ConsoleWrite(" TX / ");
            ConsoleWriteDec(g_rx_frames);
            ConsoleWrite(" RX frames total)\n");
        }
    }
    if (got && dhcp_ok && echo_ok)
    {
        // Wait boundedly for at least one used-buffer IRQ to be observed
        // before detaching `waiter` (guards against a TCG race where rings
        // become visible on CPU 0 before `net_cpu`'s SPI handler finishes,
        // while still failing if virtio-net IRQs were dropped and WaitUsed
        // only succeeded via polling timeout).
        const u64 irq_deadline = TimerTicks() + kArpTimeoutTicks;
        while (__atomic_load_n(&g_net.irqs, __ATOMIC_ACQUIRE) == 0)
        {
            const u64 now = TimerTicks();
            if (now >= irq_deadline)
            {
                ++g_net.timeouts;
                break;
            }
            (void)BlockTimeout(irq_deadline - now);
        }
    }
    __atomic_store_n(&g_net.waiter, static_cast<Thread*>(nullptr), __ATOMIC_RELEASE);
    const u64 net_irqs = __atomic_load_n(&g_net.irqs, __ATOMIC_ACQUIRE);
    const u32 net_irq_mask = __atomic_load_n(&g_net.irq_cpu_mask, __ATOMIC_RELAXED);
    const bool net_ok =
        got && dhcp_ok && echo_ok && net_irqs > 0 && g_net.timeouts == 0 && (net_irq_mask & (1u << net_cpu)) != 0u;
    {
        arch::SerialLineGuard line;
        ConsoleWrite(net_ok ? "[virtio-net] IRQ-driven traffic PASS: " : "[virtio-net] IRQ-driven traffic FAIL: ");
        ConsoleWriteDec(net_irqs);
        ConsoleWrite(" IRQs on CPU mask ");
        ConsoleWriteHex(net_irq_mask);
        ConsoleWrite(", ");
        ConsoleWriteDec(g_net.timeouts);
        ConsoleWrite(" timeouts\n");
    }
    return net_ok;
}

} // namespace

VirtioReport VirtioProbeAll(const PlatformInfo& info)
{
    VirtioReport r{};
    Transport blk{};
    Transport net{};
    for (u32 i = 0; i < info.virtio_count; ++i)
    {
        Transport t{};
        t.pa = info.virtio[i].pa;
        t.va = reinterpret_cast<u64>(PhysToVirt(t.pa));
        t.intid = info.virtio[i].intid;
        t.edge = info.virtio[i].edge;
        if (R32(t, reg::kMagic) != kMagicValue)
        {
            continue;
        }
        ++r.transports;
        t.version = R32(t, reg::kVersion);
        t.device_id = R32(t, reg::kDeviceId);
        if (t.device_id == 0 || (t.version != 1 && t.version != 2))
        {
            continue; // empty slot or unknown transport revision
        }
        ConsoleWrite("[virtio] slot ");
        ConsoleWriteDec(i);
        ConsoleWrite(" at ");
        ConsoleWriteHex(t.pa);
        ConsoleWrite(": ");
        ConsoleWrite(DeviceName(t.device_id));
        ConsoleWrite(" (device id ");
        ConsoleWriteDec(t.device_id);
        ConsoleWrite(", ");
        ConsoleWrite(t.version == 1 ? "legacy" : "modern");
        ConsoleWrite(" transport, vendor ");
        ConsoleWriteHex(R32(t, reg::kVendorId));
        ConsoleWrite(", INTID ");
        ConsoleWriteDec(t.intid);
        ConsoleWrite(")\n");
        if (t.device_id == kDevBlk && r.blk_found++ == 0)
        {
            blk = t;
        }
        if (t.device_id == kDevNet && r.net_found++ == 0)
        {
            net = t;
        }
    }
    ConsoleWrite("[virtio] ");
    ConsoleWriteDec(r.transports);
    ConsoleWrite(" virtio-mmio transports from the DTB; blk=");
    ConsoleWriteDec(r.blk_found);
    ConsoleWrite(" net=");
    ConsoleWriteDec(r.net_found);
    ConsoleWrite("\n");
    g_blk_ro_bootarg = BlkBootargsHas(info.bootargs, "duetos.blk_ro");
    r.blk_ok = r.blk_found != 0 && ProbeBlk(blk);
    r.net_ok = r.net_found != 0 && ProbeNet(net);
    return r;
}

} // namespace duetos::arch::aarch64::hw
