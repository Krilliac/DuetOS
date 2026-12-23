#include "drivers/storage/sdhci_pci.h"

#include "core/boot_safety_policy.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/pci/pci.h"
#include "drivers/storage/block.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/paging.h"
#include "mm/zone.h"
#include "sched/sched.h"
#include "time/timekeeper.h"
#endif

namespace duetos::drivers::storage::sdhci
{

namespace
{

void CopyBytes(u8* dst, const u8* src, u64 count)
{
    for (u64 i = 0; i < count; ++i)
    {
        dst[i] = src[i];
    }
}

} // namespace

// ---------------------------------------------------------------------------
// Pure part (host-tested): bounce translation and the bounce copy loops.
// ---------------------------------------------------------------------------

bool SdhciPciVirtToPhys(void* ctx, const void* virt, u64 bytes, u64* out_phys)
{
    auto* w = static_cast<SdhciPciDmaWindow*>(ctx);
    if (w == nullptr || virt == nullptr || out_phys == nullptr || bytes == 0)
    {
        return false;
    }
    const uptr v = reinterpret_cast<uptr>(virt);
    if (w->bounce_virt != nullptr)
    {
        const uptr b = reinterpret_cast<uptr>(w->bounce_virt);
        if (v >= b && v - b < kSdhciPciBounceBytes && bytes <= static_cast<u64>(kSdhciPciBounceBytes) - (v - b))
        {
            *out_phys = w->bounce_phys + static_cast<u64>(v - b);
            return true;
        }
    }
    if (w->dev != nullptr && w->table_virt != nullptr)
    {
        const void* const tables[3] = {w->dev->adma32, w->dev->adma64_v3, w->dev->adma64};
        const u64 sizes[3] = {sizeof(w->dev->adma32), sizeof(w->dev->adma64_v3), sizeof(w->dev->adma64)};
        for (u32 i = 0; i < 3u; ++i)
        {
            if (virt == tables[i] && bytes <= sizes[i])
            {
                // sdhci_blk built this table just before asking for its address
                // and programs the address only after: publish the copy first.
                CopyBytes(w->table_virt, static_cast<const u8*>(virt), bytes);
                __atomic_thread_fence(__ATOMIC_RELEASE);
                ++w->table_copies;
                *out_phys = w->table_phys;
                return true;
            }
        }
    }
    ++w->refusals;
    return false;
}

i32 SdhciPciBounceRead(SdhciBlockDevice* dev, SdhciPciDmaWindow* win, u64 lba, u32 count, void* buf)
{
    if (dev == nullptr || win == nullptr || win->bounce_virt == nullptr || buf == nullptr || count == 0u)
    {
        return -1;
    }
    // Refuse before touching the shared DMA bounce window if a prior transfer
    // failed to confirm ADMA2 quiescence or the device is already detached.
    if (!dev->mounted || dev->detached || dev->dma_unquiesced)
    {
        dev->last_blk_status = dev->dma_unquiesced
                                   ? SdhciBlkStatus::DmaError
                                   : (dev->detached ? SdhciBlkStatus::CardEjected : SdhciBlkStatus::NotMounted);
        return -1;
    }
    u8* out = static_cast<u8*>(buf);
    while (count > 0u)
    {
        const u32 n = (count > kSdhciPciBounceSectors) ? kSdhciPciBounceSectors : count;
        if (ReadSectors(dev, lba, n, win->bounce_virt) != SdhciBlkStatus::Ok)
        {
            return -1;
        }
        // The transfer-complete poll returned: the device's writes are done.
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        const u64 bytes = static_cast<u64>(n) * kSdhciSectorSize;
        CopyBytes(out, win->bounce_virt, bytes);
        out += bytes;
        lba += n;
        count -= n;
    }
    return 0;
}

i32 SdhciPciBounceWrite(SdhciBlockDevice* dev, SdhciPciDmaWindow* win, u64 lba, u32 count, const void* buf)
{
    if (dev == nullptr || win == nullptr || win->bounce_virt == nullptr || buf == nullptr || count == 0u)
    {
        return -1;
    }
    // Refuse before touching the bounce buffer or the controller.
    if (duetos::core::BootNoDiskWrite())
    {
        ++dev->wp_refusal_count;
        dev->last_blk_status = SdhciBlkStatus::WriteProtected;
        return -1;
    }
    if (!dev->mounted || dev->detached || dev->dma_unquiesced)
    {
        dev->last_blk_status = dev->dma_unquiesced
                                   ? SdhciBlkStatus::DmaError
                                   : (dev->detached ? SdhciBlkStatus::CardEjected : SdhciBlkStatus::NotMounted);
        return -1;
    }
    const u8* in = static_cast<const u8*>(buf);
    while (count > 0u)
    {
        const u32 n = (count > kSdhciPciBounceSectors) ? kSdhciPciBounceSectors : count;
        const u64 bytes = static_cast<u64>(n) * kSdhciSectorSize;
        CopyBytes(win->bounce_virt, in, bytes);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        if (WriteSectors(dev, lba, n, win->bounce_virt) != SdhciBlkStatus::Ok)
        {
            return -1;
        }
        in += bytes;
        lba += n;
        count -= n;
    }
    return 0;
}

#if !defined(DUETOS_HOST_TEST)

// ---------------------------------------------------------------------------
// Kernel glue: PCI match, BAR map, DMA identity, block registration.
// ---------------------------------------------------------------------------

namespace
{

constexpr const char* kLog = "drivers/sdhci-pci";
constexpr u8 kPciCommandOffset = 0x04u;
constexpr u16 kPciCmdMem = 1u << 1;
constexpr u16 kPciCmdBusMaster = 1u << 2;
// SRST_ALL self-clears within a few controller clocks; 100 ms is generous.
constexpr u64 kResetTimeoutNs = 100ULL * 1000ULL * 1000ULL;
constexpr u32 kMaxFunctions = kSdhciPciMaxSlots;

// One PCI function (an SD host controller). Its DMA identity is shared by
// all of its slots.
struct Func
{
    bool in_use;
    bool dma_created; // this driver claimed the identity (and must release it)
    pci::DeviceAddress addr;
    mm::DmaDevice* dma;
    u32 slots_bound;
};

// One bound (or binding) slot. Lives in .bss; only `window` is device-visible.
struct Slot
{
    bool in_use; // registered with the block layer
    u32 func;    // index into g_funcs
    volatile u8* regs;
    mm::DmaBuffer window;
    bool window_live;
    SdhciRegOps reg_ops;
    SdhciDmaOps dma_ops;
    SdhciPciDmaWindow win;
    SdhciBlockDevice dev;
    sched::Mutex io_lock; // one command / bounce use in flight per slot
    char name[8];
};

constinit Func g_funcs[kMaxFunctions] = {};
constinit Slot g_slots[kSdhciPciMaxSlots] = {};
constinit sched::Mutex g_life_lock = {}; // Init / Teardown
constinit bool g_init_done = false;      // guarded by g_life_lock
constinit u32 g_bound = 0;               // guarded by g_life_lock; atomic reads
constinit u32 g_next_name = 0;           // guarded by g_life_lock
alignas(16) constinit u8 g_lba0[kSdhciSectorSize] = {};

// Register accessors over a slot's 256-byte window. An offset outside the
// window reads as absent (all-ones) and writes are dropped.
volatile u8* SlotReg(void* ctx, u32 off, u32 width)
{
    auto* s = static_cast<Slot*>(ctx);
    if (s == nullptr || s->regs == nullptr || off > kSdhciPciSlotRegBytes - width)
    {
        return nullptr;
    }
    return s->regs + off;
}

u8 RegRead8(void* ctx, u32 off)
{
    volatile u8* p = SlotReg(ctx, off, 1u);
    return p == nullptr ? 0xFFu : *p;
}

u16 RegRead16(void* ctx, u32 off)
{
    volatile u8* p = SlotReg(ctx, off, 2u);
    return p == nullptr ? 0xFFFFu : *reinterpret_cast<volatile u16*>(p);
}

u32 RegRead32(void* ctx, u32 off)
{
    volatile u8* p = SlotReg(ctx, off, 4u);
    return p == nullptr ? 0xFFFFFFFFu : *reinterpret_cast<volatile u32*>(p);
}

void RegWrite8(void* ctx, u32 off, u8 v)
{
    volatile u8* p = SlotReg(ctx, off, 1u);
    if (p != nullptr)
    {
        *p = v;
    }
}

void RegWrite16(void* ctx, u32 off, u16 v)
{
    volatile u8* p = SlotReg(ctx, off, 2u);
    if (p != nullptr)
    {
        *reinterpret_cast<volatile u16*>(p) = v;
    }
}

void RegWrite32(void* ctx, u32 off, u32 v)
{
    volatile u8* p = SlotReg(ctx, off, 4u);
    if (p != nullptr)
    {
        *reinterpret_cast<volatile u32*>(p) = v;
    }
}

// PCI Command write that never echoes Status (upper word written as 0, so no
// RW1C bit is cleared). Returns the value read back (0xFFFF = gone).
u16 WriteCommand(pci::DeviceAddress addr, u16 cmd)
{
    pci::PciConfigWrite32(addr, kPciCommandOffset, static_cast<u32>(cmd));
    return pci::PciConfigRead16(addr, kPciCommandOffset);
}

bool EnableMemDecode(pci::DeviceAddress addr)
{
    const u16 cmd = pci::PciConfigRead16(addr, kPciCommandOffset);
    if (cmd == 0xFFFFu)
    {
        return false;
    }
    if ((cmd & kPciCmdMem) != 0u)
    {
        return true;
    }
    const u16 after = WriteCommand(addr, static_cast<u16>(cmd | kPciCmdMem));
    return after != 0xFFFFu && (after & kPciCmdMem) != 0u;
}

bool EnableBusMaster(pci::DeviceAddress addr)
{
    const u16 cmd = pci::PciConfigRead16(addr, kPciCommandOffset);
    if (cmd == 0xFFFFu)
    {
        return false;
    }
    if ((cmd & kPciCmdBusMaster) != 0u)
    {
        return true;
    }
    const u16 after = WriteCommand(addr, static_cast<u16>(cmd | kPciCmdMem | kPciCmdBusMaster));
    return after != 0xFFFFu && (after & kPciCmdBusMaster) != 0u;
}

// Clear Bus Master Enable and prove it by readback. False when the function
// reads as gone or BME still reads set: the device may still DMA.
bool ClearBusMaster(pci::DeviceAddress addr)
{
    const u16 cmd = pci::PciConfigRead16(addr, kPciCommandOffset);
    if (cmd == 0xFFFFu)
    {
        return false;
    }
    const u16 after = WriteCommand(addr, static_cast<u16>(cmd & ~kPciCmdBusMaster));
    return after != 0xFFFFu && (after & kPciCmdBusMaster) == 0u;
}

// SRST_ALL on the slot (aborts any armed ADMA2 transfer). True only when the
// bit self-cleared within the deadline and the window did not read as gone.
bool ResetSlot(Slot& s)
{
    if (s.regs == nullptr)
    {
        return false;
    }
    volatile u8* srst = s.regs + reg::kSoftwareReset;
    *srst = sw_reset::kResetAll;
    const auto deadline = duetos::time::SpinDeadlineAfterNs(kResetTimeoutNs);
    for (;;)
    {
        const u8 v = *srst;
        if (v == 0xFFu)
        {
            return false;
        }
        if ((v & sw_reset::kResetAll) == 0u)
        {
            return true;
        }
        if (duetos::time::SpinDeadlineExpired(deadline))
        {
            return false;
        }
        asm volatile("pause" ::: "memory");
    }
}

// Stop a slot that is not (or no longer) registered and release its window.
// The caller already dropped it from f.slots_bound. When no other slot of
// the function is bound, bus mastering is cleared too. The window is freed
// (unmapped from the domain first, see FreeDmaCoherent) only when the reset
// completed or BME is confirmed off; otherwise it is retained on purpose.
void StopSlot(Slot& s, Func& f)
{
    const bool reset_ok = ResetSlot(s);
    const bool bme_off = (f.slots_bound == 0u) && ClearBusMaster(f.addr);
    if (s.window_live)
    {
        if (reset_ok || bme_off)
        {
            mm::FreeDmaCoherent(s.window);
        }
        else
        {
            KLOG_WARN(kLog, "slot DMA stop unconfirmed (reset timed out, BME still on); DMA window retained");
        }
    }
    s.window_live = false;
    s.window = {};
    s.win = {};
    s.regs = nullptr;
    s.in_use = false;
}

// Release a function with no bound slot: clear BME (verified) and destroy
// the DMA domain fail-closed if this driver created it.
void ReleaseFunction(Func& f)
{
    if (!f.in_use)
    {
        return;
    }
    if (!ClearBusMaster(f.addr))
    {
        KLOG_WARN(kLog, "BME clear unconfirmed on release; domain destroyed fail-closed");
    }
    if (f.dma != nullptr && f.dma_created)
    {
        mm::DmaDeviceDetach(f.dma);
    }
    f = {};
}

i32 OpRead(void* cookie, u64 lba, u32 count, void* buf)
{
    auto* s = static_cast<Slot*>(cookie);
    if (s == nullptr)
    {
        return -1;
    }
    sched::MutexLock(&s->io_lock);
    const i32 rc = (s->in_use && !s->dev.dma_unquiesced) ? SdhciPciBounceRead(&s->dev, &s->win, lba, count, buf) : -1;
    sched::MutexUnlock(&s->io_lock);
    return rc;
}

i32 OpWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    auto* s = static_cast<Slot*>(cookie);
    if (s == nullptr)
    {
        return -1;
    }
    sched::MutexLock(&s->io_lock);
    const i32 rc = (s->in_use && !s->dev.dma_unquiesced) ? SdhciPciBounceWrite(&s->dev, &s->win, lba, count, buf) : -1;
    sched::MutexUnlock(&s->io_lock);
    return rc;
}

i32 OpFlush(void* cookie)
{
    auto* s = static_cast<Slot*>(cookie);
    if (s == nullptr)
    {
        return -1;
    }
    sched::MutexLock(&s->io_lock);
    const i32 rc = (s->in_use && !s->dev.dma_unquiesced && FlushDevice(&s->dev) == SdhciBlkStatus::Ok) ? 0 : -1;
    sched::MutexUnlock(&s->io_lock);
    return rc;
}

constinit const BlockOps kSdhciPciBlockOps = {
    &OpRead, &OpWrite, &OpFlush,
    nullptr, // no discard (ERASE) through this adapter
};

void FormatName(char (&out)[8], u32 n)
{
    out[0] = 's';
    out[1] = 'd';
    u32 i = 2;
    char digits[4];
    u32 nd = 0;
    do
    {
        digits[nd++] = static_cast<char>('0' + (n % 10u));
        n /= 10u;
    } while (n != 0u && nd < 4u);
    while (nd > 0u && i < 7u)
    {
        out[i++] = digits[--nd];
    }
    out[i] = '\0';
}

// Read LBA 0 through the registered block device into a poisoned buffer and
// print the first 8 bytes. A command that completes without moving data
// leaves 0xA5 bytes, which no stamped image matches.
void Lba0Sentinel(const Slot& s)
{
    for (u32 i = 0; i < kSdhciSectorSize; ++i)
    {
        g_lba0[i] = 0xA5u;
    }
    const bool ok = BlockDeviceRead(s.dev.block_handle, 0, 1u, g_lba0) == 0;
    constexpr char kHex[] = "0123456789abcdef";
    char head[17];
    for (u32 i = 0; i < 8u; ++i)
    {
        head[i * 2u] = kHex[g_lba0[i] >> 4u];
        head[i * 2u + 1u] = kHex[g_lba0[i] & 0xFu];
    }
    head[16] = '\0';
    {
        // One line: a log line of another CPU must not land in the middle.
        arch::SerialLineGuard line;
        arch::SerialWrite(ok ? "[sdhci-pci] PASS name=" : "[sdhci-pci] FAIL name=");
        arch::SerialWrite(s.name);
        arch::SerialWrite(" lba0-read head=");
        arch::SerialWrite(head);
        arch::SerialWrite("\n");
    }
    if (!ok)
    {
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x53440000u /* 'SD' */);
    }
}

Slot* FreeSlot()
{
    for (Slot& s : g_slots)
    {
        if (!s.in_use && !s.window_live && s.regs == nullptr)
        {
            return &s;
        }
    }
    return nullptr;
}

// Bring up one slot of function `fi`. Returns true when it is registered.
bool BringUpSlot(u32 fi, const pci::Device& d, u8 bar_index)
{
    Func& f = g_funcs[fi];
    Slot* sp = FreeSlot();
    if (sp == nullptr)
    {
        KLOG_WARN(kLog, "slot table full; remaining SD slots not bound");
        return false;
    }
    Slot& s = *sp;
    s.func = fi;

    const pci::Bar bar = pci::PciReadBar(d.addr, bar_index);
    if (bar.is_io || bar.address == 0u || bar.size < kSdhciPciSlotRegBytes)
    {
        KLOG_WARN_V(kLog, "slot BAR missing, I/O or smaller than 256 bytes; not bound, bar", bar_index);
        return false;
    }
    // Shared mapping: a fault-domain restart re-maps the same window without
    // burning MMIO arena.
    void* regs = mm::MapMmioShared(bar.address, kSdhciPciSlotRegBytes);
    if (regs == nullptr)
    {
        KLOG_WARN(kLog, "MapMmioShared failed for slot window; not bound");
        return false;
    }
    s.regs = static_cast<volatile u8*>(regs);

    // sdhci_blk moves data only by ADMA2; a slot without it is refused
    // before anything is armed.
    const u32 caps0 = *reinterpret_cast<volatile u32*>(s.regs + reg::kCapabilities0);
    if (!SdhciPciSlotUsable(caps0))
    {
        KLOG_WARN_V(kLog, "slot lacks ADMA2 (or reads absent); not bound, caps0", caps0);
        s.regs = nullptr;
        return false;
    }

    auto r = mm::AllocDmaCoherent(*f.dma, kSdhciPciWindowBytes, mm::Zone::Dma32);
    if (!r.has_value())
    {
        KLOG_WARN_V(kLog, "DMA window allocation failed; slot not bound, error", static_cast<u64>(r.error()));
        s.regs = nullptr;
        return false;
    }
    s.window = r.value();
    s.window_live = true;
    auto* const base = static_cast<u8*>(s.window.virt);
    s.win = SdhciPciDmaWindow{
        base, s.window.phys, base + kSdhciPciBounceBytes, s.window.phys + kSdhciPciBounceBytes, &s.dev, 0u, 0u};
    s.reg_ops = SdhciRegOps{&s, &RegRead8, &RegRead16, &RegRead32, &RegWrite8, &RegWrite16, &RegWrite32};
    s.dma_ops = SdhciDmaOps{&s.win, &SdhciPciVirtToPhys, nullptr, nullptr};

    // The domain exists and the only device-visible memory is the window:
    // bus mastering may go on now.
    if (!EnableBusMaster(f.addr))
    {
        KLOG_WARN(kLog, "bus master enable did not stick; slot not bound");
        StopSlot(s, f);
        return false;
    }

    const SdhciBlkStatus st = MountBlockDevice(&s.dev, &s.reg_ops, &s.dma_ops, false);
    if (st != SdhciBlkStatus::Ok)
    {
        core::LogWith2Values(core::LogLevel::Warn, kLog, "card mount failed; slot not bound", "blk_status",
                             static_cast<u64>(st), "sdhci_status", static_cast<u64>(s.dev.last_sdhci_status));
        StopSlot(s, f);
        return false;
    }

    FormatName(s.name, g_next_name);
    BlockDesc desc{};
    desc.name = s.name;
    desc.ops = &kSdhciPciBlockOps;
    desc.cookie = &s;
    desc.sector_size = s.dev.sector_size;
    desc.sector_count = s.dev.sector_count;
    // Bounces internally: the layer may hand any kernel VA.
    desc.requires_direct_map_buffer = false;
    const u32 handle = BlockDeviceRegister(desc);
    if (handle == kBlockHandleInvalid)
    {
        KLOG_WARN(kLog, "block registry full; slot not bound");
        StopSlot(s, f);
        return false;
    }
    // sdhci_blk's eject / fault path unregisters through these fields.
    s.dev.block_handle = handle;
    s.dev.last_block_handle = handle;
    s.dev.registered = true;
    s.dev.detached = false;
    s.in_use = true;
    ++f.slots_bound;
    ++g_next_name;
    __atomic_store_n(&g_bound, g_bound + 1u, __ATOMIC_RELEASE);
    core::LogWith2Values(core::LogLevel::Info, kLog, "slot online", "sectors", s.dev.sector_count, "read_only",
                         s.dev.read_only ? 1u : 0u);
    core::LogWithString(core::LogLevel::Info, kLog, "  registered", "name", s.name);
    Lba0Sentinel(s);
    return true;
}

void BringUpFunction(const pci::Device& d)
{
    u32 fi = kMaxFunctions;
    for (u32 i = 0; i < kMaxFunctions; ++i)
    {
        if (!g_funcs[i].in_use)
        {
            fi = i;
            break;
        }
    }
    if (fi == kMaxFunctions)
    {
        KLOG_WARN(kLog, "function table full; SD host not bound");
        return;
    }
    const SdhciPciSlotInfo info = SdhciPciDecodeSlotInfo(pci::PciConfigRead8(d.addr, kSdhciPciSlotInfoOffset));
    if (!info.valid)
    {
        KLOG_WARN(kLog, "Slot Information register names BARs past BAR5; SD host not bound");
        return;
    }
    if (!EnableMemDecode(d.addr))
    {
        KLOG_WARN(kLog, "memory decode enable did not stick; SD host not bound");
        return;
    }
    // DP-20: claim the DMA identity before bus mastering is ever enabled.
    bool created = false;
    auto r = mm::DmaDeviceAttach(0, d.addr.bus, d.addr.device, d.addr.function, "sdhci", &created);
    if (!r.has_value())
    {
        KLOG_WARN_V(kLog, "DMA domain attach failed; SD host not bound, error", static_cast<u64>(r.error()));
        return;
    }
    Func& f = g_funcs[fi];
    f.in_use = true;
    f.dma_created = created;
    f.addr = d.addr;
    f.dma = r.value();
    f.slots_bound = 0;

    for (u32 slot = 0; slot < info.slot_count; ++slot)
    {
        (void)BringUpSlot(fi, d, static_cast<u8>(info.first_bar + slot));
    }
    if (f.slots_bound == 0u)
    {
        ReleaseFunction(f);
    }
}

} // namespace

void SdhciPciInit()
{
    KLOG_TRACE_SCOPE(kLog, "SdhciPciInit");
    sched::MutexLock(&g_life_lock);
    if (g_init_done)
    {
        sched::MutexUnlock(&g_life_lock);
        return;
    }
    g_init_done = true;
    u32 found = 0;
    // GAP: polling completion only (sdhci_blk's bounded register polls), no
    // card-detect hot-plug sweep and no MSI -- revisit with an MSI handler
    // plus a heartbeat calling PollMediaPresence / HotReattach.
    for (u64 i = 0; i < pci::PciDeviceCount(); ++i)
    {
        pci::Device d{};
        if (!pci::PciDeviceSnapshot(i, &d))
        {
            continue;
        }
        if (!SdhciPciClassMatches(d.class_code, d.subclass, d.prog_if))
        {
            continue;
        }
        ++found;
        BringUpFunction(d);
    }
    if (found == 0u)
    {
        KLOG_INFO(kLog, "no SD host controller on any PCI bus");
    }
    else
    {
        core::LogWith2Values(core::LogLevel::Info, kLog, "summary", "controllers", found, "slots_bound",
                             __atomic_load_n(&g_bound, __ATOMIC_ACQUIRE));
    }
    sched::MutexUnlock(&g_life_lock);
}

void SdhciPciTeardown()
{
    KLOG_TRACE_SCOPE(kLog, "SdhciPciTeardown");
    sched::MutexLock(&g_life_lock);
    for (Slot& s : g_slots)
    {
        if (!s.in_use && !s.window_live)
        {
            continue;
        }
        sched::MutexLock(&s.io_lock);
        Func& f = g_funcs[s.func];
        if (s.dev.registered)
        {
            (void)UnregisterBlockDevice(&s.dev);
        }
        s.in_use = false;
        if (f.slots_bound > 0u)
        {
            --f.slots_bound;
        }
        StopSlot(s, f);
        sched::MutexUnlock(&s.io_lock);
    }
    for (Func& f : g_funcs)
    {
        ReleaseFunction(f);
    }
    __atomic_store_n(&g_bound, 0u, __ATOMIC_RELEASE);
    g_next_name = 0;
    g_init_done = false;
    sched::MutexUnlock(&g_life_lock);
}

u32 SdhciPciBoundCount()
{
    return __atomic_load_n(&g_bound, __ATOMIC_ACQUIRE);
}

#endif // !DUETOS_HOST_TEST

} // namespace duetos::drivers::storage::sdhci
