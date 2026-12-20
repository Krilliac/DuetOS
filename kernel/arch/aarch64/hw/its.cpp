#include "arch/aarch64/hw/its.h"

#include "arch/aarch64/cache.h"
#include "arch/aarch64/gicv3.h"
#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/spinlock.h"
#include "arch/arch_serial.h"
#include "mm/frame_allocator.h"

/*
 * GICv3 ITS + LPIs. References: ARM IHI 0069 (GICv3/v4 architecture
 * specification) sections 5.1 (LPIs: configuration and pending tables),
 * 6 (the ITS: tables, command queue, commands MAPD/MAPC/MAPTI/INV/SYNC)
 * and 12.19 / 12.11 (GITS_* / GICR_* register layouts).
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

// ITS control frame (GITS_*).
constexpr u64 kGitsCtlr = 0x0000;
constexpr u64 kGitsTyper = 0x0008;
constexpr u64 kGitsCbaser = 0x0080;
constexpr u64 kGitsCwriter = 0x0088;
constexpr u64 kGitsCreadr = 0x0090;
constexpr u64 kGitsBaser0 = 0x0100;
constexpr u64 kGitsTranslater = 0x10040; // translation frame (second 64 KiB)

constexpr u32 kGitsCtlrEnabled = 1u << 0;
constexpr u64 kCreadrStalled = 1u << 0;

// GITS_BASER<n> / GITS_CBASER / GICR_PROPBASER / GICR_PENDBASER fields.
constexpr u64 kBaserValid = 1ULL << 63;
constexpr u64 kBaserIndirect = 1ULL << 62;
constexpr u64 kBaserInnerRaWaWb = 7ULL << 59; // GITS_BASER/CBASER InnerCache [61:59]
constexpr u64 kBaserTypeShift = 56;           // [58:56]
constexpr u64 kBaserEntrySizeShift = 48;      // [52:48], entry bytes - 1
constexpr u64 kBaserPageSizeMask = 3ULL << 8; // [9:8], 0 = 4 KiB
constexpr u64 kBaserSizeMask = 0xFFULL;       // [7:0], pages - 1
constexpr u64 kShareInner = 1ULL << 10;       // Shareability [11:10] = Inner Shareable
constexpr u64 kPa4kMask = 0x0000FFFFFFFFF000ULL;
constexpr u64 kBaserTypeDevices = 1;
constexpr u64 kBaserTypeCollections = 4;
constexpr u64 kRedistInnerRaWaWb = 7ULL << 7; // GICR_PROPBASER/PENDBASER InnerCache [9:7]
constexpr u64 kPendbaserPtz = 1ULL << 62;
constexpr u64 kPa64kMask = 0x000FFFFFFFFF0000ULL;

// GICR_* (RD_base frame).
constexpr u64 kGicrCtlr = 0x0000;
constexpr u64 kGicrTyper = 0x0008;
constexpr u64 kGicrPropbaser = 0x0070;
constexpr u64 kGicrPendbaser = 0x0078;
constexpr u32 kGicrCtlrEnableLpis = 1u << 0;
constexpr u64 kGicrTyperPlpis = 1u << 0;

// GICD_TYPER.
constexpr u32 kGicdTyperLpis = 1u << 17;

// Commands (32 bytes each).
constexpr u64 kCmdSync = 0x05;
constexpr u64 kCmdMapd = 0x08;
constexpr u64 kCmdMapc = 0x09;
constexpr u64 kCmdMapti = 0x0A;
constexpr u64 kCmdInv = 0x0C;
constexpr u32 kCmdBytes = 32;
constexpr u32 kCmdQueueEntries = static_cast<u32>(kPageSize / kCmdBytes);
constexpr u32 kCmdSpinLimit = 10000000;

// LPI configuration: INTIDs 8192 .. 2^(kLpiIdBits) - 1.
constexpr u32 kLpiIdBits = 14;
constexpr u64 kLpiConfigBytes = (1ULL << kLpiIdBits) - kGicLpiBase; // 8 KiB
constexpr u64 kLpiConfigFrames = kLpiConfigBytes / kPageSize;
constexpr u64 kPendAlignFrames = 16; // 64 KiB
constexpr u8 kLpiConfigEnable = 1u << 0;
constexpr u8 kLpiConfigRes1 = 1u << 1;

constexpr u32 kMaxDevices = 8;

struct ItsDevice
{
    u32 device_id;
    u64 itt_pa;
};

struct ItsState
{
    IrqSpinLock lock;
    ItsInfo info;
    u64 base_va;
    u64 cmdq_pa;
    u8* cmdq;
    u32 cwriter; // byte offset of the next free command slot
    u8* lpi_config;
    u64 device_table_entries;
    u32 itt_event_bits;      // EventID bits per device ITT
    u32 cpu_count;           // collections 0 .. cpu_count - 1
    u32 collections_mapped;  // bit n: MAPC + SYNC of collection n (-> CPU n) completed
    u64 rd_target[kMaxCpus]; // MAPC/SYNC RDbase field, per collection
    ItsDevice devices[kMaxDevices];
    u32 device_count;
    u32 next_lpi;
};

ItsState g_its{};

u64 Gits64(u64 off)
{
    return MmioRead64(g_its.base_va + off);
}

void WGits64(u64 off, u64 v)
{
    MmioWrite64(g_its.base_va + off, v);
}

u64 AllocZeroedFrame()
{
    auto f = mm::AllocateFrame();
    if (!f.has_value())
    {
        return 0;
    }
    auto* p = static_cast<u8*>(PhysToVirt(f.value()));
    for (u64 i = 0; i < kPageSize; ++i)
    {
        p[i] = 0;
    }
    DcacheCleanRange(p, kPageSize);
    return f.value();
}

// Queue one command and wait until the ITS has consumed it. Caller holds
// g_its.lock. False when the ITS stalled on it (command error) or did not
// advance GITS_CREADR within the spin limit; the ITS is then marked down.
bool ItsCommand(u64 dw0, u64 dw1, u64 dw2)
{
    auto* slot = reinterpret_cast<volatile u64*>(g_its.cmdq + g_its.cwriter);
    slot[0] = dw0;
    slot[1] = dw1;
    slot[2] = dw2;
    slot[3] = 0;
    DcacheCleanRange(g_its.cmdq + g_its.cwriter, kCmdBytes);
    DsbSy();
    g_its.cwriter = (g_its.cwriter + kCmdBytes) % (kCmdQueueEntries * kCmdBytes);
    WGits64(kGitsCwriter, g_its.cwriter);
    for (u32 spins = 0; spins < kCmdSpinLimit; ++spins)
    {
        const u64 creadr = Gits64(kGitsCreadr);
        if ((creadr & kCreadrStalled) != 0)
        {
            break;
        }
        if ((creadr & 0xFFFE0ULL) == g_its.cwriter)
        {
            ++g_its.info.commands;
            return true;
        }
        asm volatile("yield" ::: "memory");
    }
    g_its.info.up = false;
    ConsoleWrite("[its] command ");
    ConsoleWriteDec(dw0 & 0xFFu);
    ConsoleWrite(" not consumed: GITS_CREADR=");
    ConsoleWriteHex(Gits64(kGitsCreadr));
    ConsoleWrite(" (ITS marked down)\n");
    return false;
}

bool ItsSync(u32 collection)
{
    return ItsCommand(kCmdSync, 0, g_its.rd_target[collection]);
}

// Program GITS_BASER<n> for a flat one-page table of `type`. False if the
// register does not hold that type or rejected the 4 KiB page size.
bool SetupBaser(u32 n, u64 table_pa)
{
    const u64 reg = kGitsBaser0 + 8u * n;
    const u64 cur = Gits64(reg);
    const u64 want = kBaserValid | kBaserInnerRaWaWb | (cur & (7ULL << kBaserTypeShift)) |
                     (cur & (0x1FULL << kBaserEntrySizeShift)) | (table_pa & kPa4kMask) | kShareInner;
    WGits64(reg, want);
    const u64 got = Gits64(reg);
    return (got & kBaserValid) != 0 && (got & kBaserIndirect) == 0 && (got & kBaserPageSizeMask) == 0 &&
           (got & kBaserSizeMask) == 0 && (got & kPa4kMask) == (table_pa & kPa4kMask);
}

void FreeIfSet(u64 pa)
{
    if (pa != 0)
    {
        mm::FreeFrame(pa);
    }
}

} // namespace

bool ItsInit(const PlatformInfo& info)
{
    if (!info.gic_its_found || info.gic_its_size < 0x20000u)
    {
        ConsoleWrite("[its] no GICv3 ITS in the DTB\n");
        return false;
    }
    const u64 gicd_va = reinterpret_cast<u64>(PhysToVirt(info.gicd_pa));
    const u32 gicd_typer = MmioRead32(gicd_va + gicd::kTyper);
    const u32 gicd_idbits = ((gicd_typer >> 19) & 0x1Fu) + 1u;
    if ((gicd_typer & kGicdTyperLpis) == 0 || gicd_idbits < kLpiIdBits)
    {
        ConsoleWrite("[its] GICD_TYPER: no LPI support (LPIS clear or IDbits < 14)\n");
        return false;
    }
    g_its.base_va = reinterpret_cast<u64>(PhysToVirt(info.gic_its_pa));
    const u64 typer = Gits64(kGitsTyper);
    if ((typer & 1u) == 0 || (MmioRead32(g_its.base_va + kGitsCtlr) & kGitsCtlrEnabled) != 0)
    {
        ConsoleWrite("[its] ITS without physical LPIs, or already enabled by firmware\n");
        return false;
    }
    ItsInfo& inf = g_its.info;
    inf = ItsInfo{};
    inf.its_pa = info.gic_its_pa;
    inf.itt_entry_bytes = static_cast<u32>((typer >> 4) & 0xFu) + 1u;
    inf.eventid_bits = static_cast<u32>((typer >> 8) & 0x1Fu) + 1u;
    inf.devbits = static_cast<u32>((typer >> 13) & 0x1Fu) + 1u;
    inf.pta = ((typer >> 19) & 1u) != 0;
    // One-page ITT per device: as many EventID bits as fit (<= 8).
    u32 ev_bits = inf.eventid_bits < 8u ? inf.eventid_bits : 8u;
    while (ev_bits > 1u && (static_cast<u64>(inf.itt_entry_bytes) << ev_bits) > kPageSize)
    {
        --ev_bits;
    }
    g_its.itt_event_bits = ev_bits;

    // Redistributors of the online CPUs, all able to take LPIs, none
    // with LPIs already on (PROPBASER/PENDBASER are fixed once they are).
    // Every registered CPU must be online already: collections (MAPC) and
    // LPI tables are set up here only, so a CPU coming up later would have
    // neither. SmpBootSecondaries (main.cpp, before this) waits for each
    // CPU it starts or panics, and there is no later CPU_ON path; a future
    // one must give the CPU's redistributor its LPI tables and MAPC + SYNC
    // a collection for it before ItsMapMsi may target it (ItsMapMsi only
    // accepts CPUs whose collection is in collections_mapped).
    if (CpuCountOnline() != CpuCountConfigured())
    {
        ConsoleWrite("[its] a registered CPU is not online yet: it would get no collection\n");
        return false;
    }
    const u32 ncpu = CpuCountOnline() < kMaxCpus ? CpuCountOnline() : kMaxCpus;
    for (u32 i = 0; i < ncpu; ++i)
    {
        const CpuLocal* c = CpuByIndex(i);
        if (c == nullptr || c->gicr_va == 0 || (MmioRead64(c->gicr_va + kGicrTyper) & kGicrTyperPlpis) == 0 ||
            (MmioRead32(c->gicr_va + kGicrCtlr) & kGicrCtlrEnableLpis) != 0)
        {
            ConsoleWrite("[its] a redistributor is missing, lacks LPIs or already has them on\n");
            return false;
        }
    }

    // Memory: configuration table, per-CPU 64 KiB-aligned pending tables,
    // device + collection tables, command queue. All before any register
    // write, so a shortage leaves the GIC untouched.
    auto cfg = mm::AllocateContiguousFrames(kLpiConfigFrames);
    auto pend_run = mm::AllocateContiguousFrames(kPendAlignFrames * ncpu + (kPendAlignFrames - 1));
    const u64 dt_pa = AllocZeroedFrame();
    const u64 ct_pa = AllocZeroedFrame();
    const u64 cq_pa = AllocZeroedFrame();
    if (!cfg.has_value() || !pend_run.has_value() || dt_pa == 0 || ct_pa == 0 || cq_pa == 0)
    {
        if (cfg.has_value())
        {
            mm::FreeContiguousFrames(cfg.value(), kLpiConfigFrames);
        }
        if (pend_run.has_value())
        {
            mm::FreeContiguousFrames(pend_run.value(), kPendAlignFrames * ncpu + (kPendAlignFrames - 1));
        }
        FreeIfSet(dt_pa);
        FreeIfSet(ct_pa);
        FreeIfSet(cq_pa);
        ConsoleWrite("[its] out of frames for the LPI / ITS tables\n");
        return false;
    }
    // Keep frame 0 of each 64 KiB-aligned slot (a 14-bit pending table is
    // 2 KiB); every other frame of the run goes back.
    const u64 run_pa = pend_run.value();
    const u64 run_frames = kPendAlignFrames * ncpu + (kPendAlignFrames - 1);
    const u64 pend0 = (run_pa + (kPendAlignFrames * kPageSize - 1)) & ~(kPendAlignFrames * kPageSize - 1);
    for (u64 f = 0; f < run_frames; ++f)
    {
        const u64 pa = run_pa + f * kPageSize;
        const bool keep = pa >= pend0 && ((pa - pend0) % (kPendAlignFrames * kPageSize)) == 0 &&
                          (pa - pend0) / (kPendAlignFrames * kPageSize) < ncpu;
        if (keep)
        {
            auto* p = static_cast<u8*>(PhysToVirt(pa));
            for (u64 i = 0; i < kPageSize; ++i)
            {
                p[i] = 0;
            }
            DcacheCleanRange(p, kPageSize);
        }
        else
        {
            mm::FreeFrame(pa);
        }
    }
    g_its.lpi_config = static_cast<u8*>(PhysToVirt(cfg.value()));
    for (u64 i = 0; i < kLpiConfigBytes; ++i)
    {
        g_its.lpi_config[i] = static_cast<u8>((kGicDefaultPriority & 0xFCu) | kLpiConfigRes1); // disabled
    }
    DcacheCleanRange(g_its.lpi_config, kLpiConfigBytes);

    // ITS tables: device table and collection table, flat, one page each.
    bool have_dt = false;
    bool have_ct = false;
    bool baser_ok = true;
    for (u32 n = 0; n < 8u && baser_ok; ++n)
    {
        const u64 cur = Gits64(kGitsBaser0 + 8u * n);
        const u64 type = (cur >> kBaserTypeShift) & 7u;
        const u32 esz = static_cast<u32>((cur >> kBaserEntrySizeShift) & 0x1Fu) + 1u;
        if (type == kBaserTypeDevices && !have_dt)
        {
            baser_ok = SetupBaser(n, dt_pa);
            have_dt = baser_ok;
            inf.device_entry_bytes = esz;
            g_its.device_table_entries = kPageSize / esz;
        }
        else if (type == kBaserTypeCollections && !have_ct)
        {
            baser_ok = SetupBaser(n, ct_pa);
            have_ct = baser_ok;
            inf.collection_entry_bytes = esz;
        }
    }
    const u64 cbaser = kBaserValid | kBaserInnerRaWaWb | (cq_pa & kPa4kMask) | kShareInner; // Size 0: 1 page
    WGits64(kGitsCbaser, cbaser);
    const bool cq_ok =
        (Gits64(kGitsCbaser) & (kBaserValid | kPa4kMask | 0xFFu)) == (cbaser & (kBaserValid | kPa4kMask | 0xFFu));
    if (!baser_ok || !have_dt || !have_ct || !cq_ok)
    {
        for (u32 n = 0; n < 8u; ++n)
        {
            const u64 cur = Gits64(kGitsBaser0 + 8u * n);
            WGits64(kGitsBaser0 + 8u * n, cur & ~kBaserValid);
        }
        WGits64(kGitsCbaser, 0);
        mm::FreeContiguousFrames(cfg.value(), kLpiConfigFrames);
        for (u32 i = 0; i < ncpu; ++i)
        {
            mm::FreeFrame(pend0 + i * kPendAlignFrames * kPageSize);
        }
        mm::FreeFrame(dt_pa);
        mm::FreeFrame(ct_pa);
        mm::FreeFrame(cq_pa);
        ConsoleWrite("[its] GITS_BASER/CBASER rejected a flat 4 KiB table (device table ");
        ConsoleWrite(have_dt ? "ok" : "missing");
        ConsoleWrite(", collection table ");
        ConsoleWrite(have_ct ? "ok" : "missing");
        ConsoleWrite(", command queue ");
        ConsoleWrite(cq_ok ? "ok)\n" : "rejected)\n");
        return false;
    }
    g_its.cmdq_pa = cq_pa;
    g_its.cmdq = static_cast<u8*>(PhysToVirt(cq_pa));
    g_its.cwriter = 0;
    WGits64(kGitsCwriter, 0);

    // Redistributors: shared configuration table, own pending table, LPIs on.
    for (u32 i = 0; i < ncpu; ++i)
    {
        const CpuLocal* c = CpuByIndex(i);
        const u64 rd = c->gicr_va;
        const u64 pend_pa = pend0 + i * kPendAlignFrames * kPageSize;
        MmioWrite64(rd + kGicrPropbaser,
                    (cfg.value() & kPa4kMask) | kShareInner | kRedistInnerRaWaWb | (kLpiIdBits - 1u));
        MmioWrite64(rd + kGicrPendbaser, kPendbaserPtz | (pend_pa & kPa64kMask) | kShareInner | kRedistInnerRaWaWb);
        DsbSy();
        MmioWrite32(rd + kGicrCtlr, MmioRead32(rd + kGicrCtlr) | kGicrCtlrEnableLpis);
        DsbSy();
        const u64 rd_typer = MmioRead64(rd + kGicrTyper);
        // MAPC/SYNC target: RD_base PA (GITS_TYPER.PTA = 1) or processor number.
        g_its.rd_target[i] = inf.pta ? ((rd - kPhysMapBase) & kPa64kMask) : (((rd_typer >> 8) & 0xFFFFu) << 16);
        ++inf.lpi_cpus;
    }

    // ITS on, then one collection per online CPU.
    MmioWrite32(g_its.base_va + kGitsCtlr, MmioRead32(g_its.base_va + kGitsCtlr) | kGitsCtlrEnabled);
    DsbSy();
    if ((MmioRead32(g_its.base_va + kGitsCtlr) & kGitsCtlrEnabled) == 0)
    {
        ConsoleWrite("[its] GITS_CTLR.Enabled did not stick\n");
        return false; // tables stay: the redistributors already point at them
    }
    inf.up = true;
    g_its.cpu_count = ncpu;
    g_its.next_lpi = kGicLpiBase;
    {
        IrqSpinGuard guard(g_its.lock);
        for (u32 i = 0; i < ncpu && inf.up; ++i)
        {
            if (ItsCommand(kCmdMapc, 0, kBaserValid | g_its.rd_target[i] | i) && ItsSync(i))
            {
                g_its.collections_mapped |= 1u << i;
            }
        }
    }
    if (!inf.up)
    {
        return false;
    }
    {
        arch::SerialLineGuard line;
        ConsoleWrite("[its] GICv3 ITS up: device table ");
        ConsoleWriteDec(g_its.device_table_entries);
        ConsoleWrite(" x ");
        ConsoleWriteDec(inf.device_entry_bytes);
        ConsoleWrite(" B (DeviceID bits ");
        ConsoleWriteDec(inf.devbits);
        ConsoleWrite("), collection table ");
        ConsoleWriteDec(kPageSize / inf.collection_entry_bytes);
        ConsoleWrite(" x ");
        ConsoleWriteDec(inf.collection_entry_bytes);
        ConsoleWrite(" B, ITT ");
        ConsoleWriteDec(1u << g_its.itt_event_bits);
        ConsoleWrite(" x ");
        ConsoleWriteDec(inf.itt_entry_bytes);
        ConsoleWrite(" B per device, command queue ");
        ConsoleWriteDec(kCmdQueueEntries);
        ConsoleWrite("; LPIs 8192-16383 on ");
        ConsoleWriteDec(inf.lpi_cpus);
        ConsoleWrite(" redistributor(s) (8 KiB config table, 64 KiB-aligned pending tables); MAPC+SYNC collections 0-");
        ConsoleWriteDec(ncpu - 1u);
        ConsoleWrite(inf.pta ? " -> CPUs by RD_base address, " : " -> CPUs by processor number, ");
        ConsoleWriteDec(inf.commands);
        ConsoleWrite(" commands consumed\n");
    }
    return true;
}

u32 ItsMapMsi(u32 device_id, u32 event_id, u32 cpu, IrqHandler fn, void* ctx, u64* out_doorbell_pa)
{
    IrqSpinGuard guard(g_its.lock);
    ItsInfo& inf = g_its.info;
    // DeviceID: inside the flat device table and below 2^GITS_TYPER.Devbits
    // (a wider one is out of range for the ITS: its MAPD would stall the
    // queue with a command error, which marks this ITS down). The target
    // CPU must have a mapped collection.
    if (!inf.up || cpu >= g_its.cpu_count || (g_its.collections_mapped & (1u << cpu)) == 0 ||
        device_id >= g_its.device_table_entries || static_cast<u64>(device_id) >= (1ULL << inf.devbits) ||
        event_id >= (1u << g_its.itt_event_bits) || g_its.next_lpi >= kGicLpiBase + kGicMaxLpis)
    {
        return 0;
    }
    ItsDevice* dev = nullptr;
    for (u32 i = 0; i < g_its.device_count; ++i)
    {
        if (g_its.devices[i].device_id == device_id)
        {
            dev = &g_its.devices[i];
        }
    }
    if (dev == nullptr)
    {
        if (g_its.device_count >= kMaxDevices)
        {
            return 0;
        }
        const u64 itt = AllocZeroedFrame(); // page-aligned, so 256-byte aligned
        if (itt == 0)
        {
            return 0;
        }
        // MAPD: DeviceID -> ITT, Size = EventID bits - 1, V = 1.
        if (!ItsCommand(kCmdMapd | (static_cast<u64>(device_id) << 32), g_its.itt_event_bits - 1u,
                        kBaserValid | (itt & 0x000FFFFFFFFFFF00ULL)))
        {
            return 0; // ITS stalled: the ITT frame stays (it may be referenced)
        }
        dev = &g_its.devices[g_its.device_count++];
        dev->device_id = device_id;
        dev->itt_pa = itt;
    }
    const u32 lpi = g_its.next_lpi;
    if (!GicSetLpiHandler(lpi, fn, ctx))
    {
        return 0;
    }
    u8& cfg = g_its.lpi_config[lpi - kGicLpiBase];
    cfg = static_cast<u8>((kGicDefaultPriority & 0xFCu) | kLpiConfigRes1 | kLpiConfigEnable);
    DcacheCleanRange(&cfg, 1);
    DsbSy();
    // MAPTI (DeviceID, EventID) -> (pINTID, collection = cpu), INV to load
    // the enabled configuration byte, SYNC to the target redistributor.
    if (!ItsCommand(kCmdMapti | (static_cast<u64>(device_id) << 32), event_id | (static_cast<u64>(lpi) << 32), cpu) ||
        !ItsCommand(kCmdInv | (static_cast<u64>(device_id) << 32), event_id, 0) || !ItsSync(cpu))
    {
        return 0;
    }
    ++g_its.next_lpi;
    ++inf.lpis_mapped;
    *out_doorbell_pa = inf.its_pa + kGitsTranslater;
    return lpi;
}

ItsInfo ItsGetInfo()
{
    IrqSpinGuard guard(g_its.lock);
    return g_its.info;
}

} // namespace duetos::arch::aarch64::hw
