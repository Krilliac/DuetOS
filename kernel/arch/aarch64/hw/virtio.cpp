#include "arch/aarch64/hw/virtio.h"

#include "arch/aarch64/cache.h"
#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/gic.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/timer.h"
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
constexpr u32 kNetFeatureMac = 1u << 5;     // VIRTIO_NET_F_MAC

constexpr u16 kDescNext = 1;
constexpr u16 kDescWrite = 2;

constexpr u16 kQueueSize = 8;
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
// only acknowledges, counts and wakes `waiter`; ring state is touched by
// the waiting thread alone.
struct Device
{
    Transport t;
    Virtq q[2];
    Thread* waiter;
    u64 irqs;
    u32 irq_cpu_mask;
    u32 timeouts;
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
    W32(d->t, reg::kInterruptAck, st);
    __atomic_fetch_or(&d->irq_cpu_mask, 1u << ThisCpu()->index, __ATOMIC_RELAXED);
    __atomic_fetch_add(&d->irqs, 1u, __ATOMIC_RELAXED);
    Thread* w = __atomic_load_n(&d->waiter, __ATOMIC_ACQUIRE);
    if (w != nullptr)
    {
        Wake(w);
    }
}

// Steer a transport's SPI to `target` and print the readback.
void RouteIrq(const Transport& t, const char* what, u32 target)
{
    const bool set = GicSetSpiTarget(t.intid, target);
    const u32 back = GicSpiTarget(t.intid);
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

u16 UsedIdx(const Virtq& q)
{
    DcacheInvalidateRange(q.used, 4 + sizeof(VirtqUsedElem) * kQueueSize);
    return *reinterpret_cast<const volatile u16*>(q.used + 2);
}

VirtqUsedElem UsedElem(const Virtq& q, u16 slot)
{
    const auto* e = reinterpret_cast<const volatile VirtqUsedElem*>(q.used + 4) + (slot % kQueueSize);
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

Device g_blk{};
u32 g_blk_requests = 0;

// One request of `nsect` sectors at `sector`. kBlkTypeIn fills `io`,
// kBlkTypeOut sends it. Returns the device status (0 = OK), 0xFF on a
// timeout or OOM.
u8 BlkRequest(u32 type, u64 sector, u32 nsect, u8* io)
{
    if (nsect == 0 || nsect > kBlkMaxSectors)
    {
        return 0xFF;
    }
    auto ctl = mm::AllocateFrame();
    auto dat = mm::AllocateFrame();
    if (!ctl.has_value() || !dat.has_value())
    {
        if (ctl.has_value())
        {
            mm::FreeFrame(ctl.value());
        }
        if (dat.has_value())
        {
            mm::FreeFrame(dat.value());
        }
        return 0xFF;
    }
    const u64 bytes = nsect * kSectorBytes;
    auto* page = static_cast<u8*>(PhysToVirt(ctl.value()));
    auto* data = static_cast<u8*>(PhysToVirt(dat.value()));
    auto* hdr = reinterpret_cast<BlkReqHeader*>(page);
    volatile u8* status = page + 512;
    *hdr = BlkReqHeader{type, 0, sector};
    *status = 0xFF;
    for (u64 i = 0; i < bytes; ++i)
    {
        data[i] = (type == kBlkTypeOut) ? io[i] : 0xEE;
    }
    DcacheCleanRange(page, kPageSize);
    DcacheCleanRange(data, kPageSize);

    Virtq& q = g_blk.q[0];
    const u16 data_flags = static_cast<u16>(kDescNext | (type == kBlkTypeIn ? kDescWrite : 0));
    q.desc[0] = VirtqDesc{ctl.value(), sizeof(BlkReqHeader), kDescNext, 1};
    q.desc[1] = VirtqDesc{dat.value(), static_cast<u32>(bytes), data_flags, 2};
    q.desc[2] = VirtqDesc{ctl.value() + 512, 1, kDescWrite, 0};
    __atomic_store_n(&g_blk.waiter, CurrentThread(), __ATOMIC_RELEASE);
    Publish(&q, 0);
    Notify(g_blk, q);
    ++g_blk_requests;
    const bool done = WaitUsed(&g_blk, q, kIoTimeoutTicks);
    __atomic_store_n(&g_blk.waiter, static_cast<Thread*>(nullptr), __ATOMIC_RELEASE);
    if (!done)
    {
        return 0xFF; // the device may still write the buffers: do not reuse them
    }
    q.last_used = UsedIdx(q);
    DcacheInvalidateRange(page, kPageSize);
    DcacheInvalidateRange(data, kPageSize);
    const u8 st = *status;
    if (type == kBlkTypeIn)
    {
        for (u64 i = 0; i < bytes; ++i)
        {
            io[i] = data[i];
        }
    }
    mm::FreeFrame(ctl.value());
    mm::FreeFrame(dat.value());
    return st;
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
    return s[510] == 0x55 && s[511] == 0xAA;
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
    const u64 irqs1 = __atomic_load_n(&g_blk.irqs, __ATOMIC_RELAXED);
    const bool ok0 = st == kBlkStatusOk && Sector0Ok(sector);
    ConsoleWrite(ok0 ? "[virtio-blk] sector 0 read OK: \"" : "[virtio-blk] sector 0 read FAILED: \"");
    for (u32 i = 0; i + 1 < sizeof(kSector0Magic); ++i)
    {
        const char c = static_cast<char>(sector[i]);
        ConsolePutc((c >= 0x20 && c < 0x7F) ? c : '.');
    }
    ConsoleWrite("\" sig=");
    ConsoleWriteHex(static_cast<u64>(sector[510]) << 8 | sector[511]);
    ConsoleWrite(" crc32=");
    ConsoleWriteHex(util::Crc32(sector, kSectorBytes));
    ConsoleWrite(" status=");
    ConsoleWriteDec(st);
    ConsoleWrite(" capacity=");
    ConsoleWriteDec(capacity);
    ConsoleWrite(" sectors, completion IRQs=");
    ConsoleWriteDec(irqs1);
    ConsoleWrite(" (taken on CPU mask ");
    ConsoleWriteHex(__atomic_load_n(&g_blk.irq_cpu_mask, __ATOMIC_RELAXED));
    ConsoleWrite(")\n");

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
    const u8 rst = BlkRequest(kBlkTypeIn, kLba, kBlkMaxSectors, rbuf);
    bool match = wst == kBlkStatusOk && rst == kBlkStatusOk;
    for (u64 i = 0; match && i < sizeof(wbuf); ++i)
    {
        match = rbuf[i] == wbuf[i];
    }
    const u32 crc = util::Crc32(rbuf, sizeof(rbuf));
    const u8 mst = BlkRequest(kBlkTypeIn, 0, kBlkMaxSectors, rbuf);
    const bool multi_ok = mst == kBlkStatusOk && Sector0Ok(rbuf);
    const u64 irqs = __atomic_load_n(&g_blk.irqs, __ATOMIC_RELAXED);
    const bool ok = ok0 && match && multi_ok && g_blk.timeouts == 0 && irqs >= g_blk_requests;
    ConsoleWrite(ok ? "[virtio-blk] IRQ-driven multi-sector PASS: " : "[virtio-blk] IRQ-driven multi-sector FAIL: ");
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
    return ok;
}

// ---- virtio-net -----------------------------------------------------------

Device g_net{};
u8 g_mac[6] = {};

constexpr u8 kGuestIp[4] = {10, 0, 2, 15};
constexpr u8 kGatewayIp[4] = {10, 0, 2, 2};

void PutBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v >> 8);
    p[1] = static_cast<u8>(v);
}

u16 GetBe16(const u8* p)
{
    return static_cast<u16>((p[0] << 8) | p[1]);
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

// 42-byte ARP request "who-has 10.0.2.2 tell 10.0.2.15", padded to 60.
u32 BuildArpRequest(u8* f)
{
    for (u32 i = 0; i < 60; ++i)
    {
        f[i] = 0;
    }
    for (u32 i = 0; i < 6; ++i)
    {
        f[i] = 0xFF; // broadcast
        f[6 + i] = g_mac[i];
        f[22 + i] = g_mac[i]; // sender hardware address
    }
    PutBe16(f + 12, 0x0806); // ARP
    PutBe16(f + 14, 1);      // Ethernet
    PutBe16(f + 16, 0x0800); // IPv4
    f[18] = 6;
    f[19] = 4;
    PutBe16(f + 20, 1); // request
    for (u32 i = 0; i < 4; ++i)
    {
        f[28 + i] = kGuestIp[i];
        f[38 + i] = kGatewayIp[i];
    }
    return 60;
}

bool IsArpReplyFromGateway(const u8* f, u32 len, u8* out_mac)
{
    if (len < 42 || GetBe16(f + 12) != 0x0806 || GetBe16(f + 20) != 2)
    {
        return false;
    }
    for (u32 i = 0; i < 4; ++i)
    {
        if (f[28 + i] != kGatewayIp[i] || f[38 + i] != kGuestIp[i])
        {
            return false;
        }
    }
    for (u32 i = 0; i < 6; ++i)
    {
        out_mac[i] = f[22 + i];
    }
    return true;
}

bool ProbeNet(const Transport& t)
{
    g_net = Device{};
    g_net.t = t;
    u32 offered = 0;
    const bool negotiated = Negotiate(t, kNetFeatureMac, &offered);
    const bool has_mac = (offered & kNetFeatureMac) != 0;
    for (u32 i = 0; i < 6; ++i)
    {
        g_mac[i] = R8(t, reg::kConfig + i);
    }
    ConsoleWrite(negotiated && has_mac ? "[virtio-net] MAC " : "[virtio-net] probe FAILED, MAC ");
    WriteMac(g_mac);
    ConsoleWrite(" (device features[31:0]=");
    ConsoleWriteHex(offered);
    ConsoleWrite(", transport v");
    ConsoleWriteDec(t.version);
    ConsoleWrite(")\n");
    if (!negotiated || !has_mac)
    {
        W32(t, reg::kStatus, 0);
        return false;
    }

    // virtio_net_hdr: 10 bytes legacy (no MRG_RXBUF), 12 with VERSION_1.
    const u32 hdr_len = (t.version >= 2) ? 12 : 10;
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
    auto* rx_base = static_cast<u8*>(PhysToVirt(rx_run.value()));
    DcacheCleanInvalidateRange(rx_base, kQueueSize * kNetRxBufBytes);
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

    // TX: header (all zero: no offloads) + the ARP request.
    auto* txb = static_cast<u8*>(PhysToVirt(tx_frame.value()));
    for (u32 i = 0; i < hdr_len; ++i)
    {
        txb[i] = 0;
    }
    const u32 flen = BuildArpRequest(txb + hdr_len);
    DcacheCleanRange(txb, hdr_len + flen);
    tx.desc[0] = VirtqDesc{tx_frame.value(), hdr_len + flen, 0, 0};
    const u64 t0 = TimerNowNs();
    Publish(&tx, 0);
    Notify(g_net, tx);

    // RX until the gateway's ARP reply (other frames are recycled).
    bool got = false;
    u8 gw_mac[6] = {};
    u32 rx_frames = 0;
    const u64 deadline = TimerTicks() + kArpTimeoutTicks;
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
            ++rx_frames;
            if (e.id < kQueueSize && e.len > hdr_len)
            {
                const u8* buf = rx_base + e.id * kNetRxBufBytes;
                DcacheInvalidateRange(buf, kNetRxBufBytes);
                got = got || IsArpReplyFromGateway(buf + hdr_len, e.len - hdr_len, gw_mac);
                Publish(&rx, static_cast<u16>(e.id)); // recycle the buffer
            }
        }
        Notify(g_net, rx);
    }
    const u64 ms = (TimerNowNs() - t0) / 1000000ULL;
    __atomic_store_n(&g_net.waiter, static_cast<Thread*>(nullptr), __ATOMIC_RELEASE);
    const bool tx_done = UsedIdx(tx) != tx.last_used;
    ConsoleWrite(got ? "[virtio-net] ARP reply: 10.0.2.2 is-at " : "[virtio-net] ARP FAILED: no reply from 10.0.2.2 ");
    WriteMac(gw_mac);
    ConsoleWrite(" (request from 10.0.2.15 sent on TX queue 1, ");
    ConsoleWrite(tx_done ? "TX completed" : "TX pending");
    ConsoleWrite("; reply after ");
    ConsoleWriteDec(ms);
    ConsoleWrite(" ms, ");
    ConsoleWriteDec(rx_frames);
    ConsoleWrite(" RX frame(s), ");
    ConsoleWriteDec(__atomic_load_n(&g_net.irqs, __ATOMIC_RELAXED));
    ConsoleWrite(" IRQs on CPU mask ");
    ConsoleWriteHex(__atomic_load_n(&g_net.irq_cpu_mask, __ATOMIC_RELAXED));
    ConsoleWrite(")\n");
    return got;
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
    r.blk_ok = r.blk_found != 0 && ProbeBlk(blk);
    r.net_ok = r.net_found != 0 && ProbeNet(net);
    return r;
}

} // namespace duetos::arch::aarch64::hw
