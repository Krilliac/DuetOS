// SPDX-License-Identifier: MIT
//
// One SATA drive whose command engine will not stop (PxCMD.CR stays set even
// after a COMRESET) must not cost the other drives of the same HBA, and must
// never write into memory that went back to a caller.
//
// The whole kernel/drivers/storage/ahci.cpp is compiled here. storage_io.cmake
// swaps only the body of its register accessor Reg() for the proxy below,
// which gives the registers their hardware write semantics. A model HBA with
// three ports steps on every HPET read, that is on every poll of a driver wait
// loop: it runs slot-0 commands by DMA through the PRDT, wedges a port on
// request, and obeys PCI bus mastering and GHC.HR. After a reset (GHC.HR or a
// COMRESET) PxSIG reads all ones and PxTFD busy until the drive's first FIS
// can be received, as in QEMU's hw/ide/ahci.c: PxFB set, PxCMD.FRE on. The link
// itself takes a few ticks to train, and as AHCI 1.3.1 sec 10.4.3 has it, an HBA
// with staggered spin-up (CAP.SSS) or cold presence detection does not even start
// that until the driver sets PxCMD.SUD and POD again.

#include "host_test_helper.h"

#include "drivers/storage/ahci.h"
#include "drivers/storage/block.h"
#include "util/types.h"

#include <cstring>
#include <vector>

void HbaWrite(volatile duetos::u8* base, duetos::u64 off, duetos::u32 v);

struct AhciRegProxy
{
    volatile duetos::u8* base;
    duetos::u64 off;
    operator duetos::u32() const { return *reinterpret_cast<volatile duetos::u32*>(base + off); }
    AhciRegProxy& operator=(duetos::u32 v)
    {
        HbaWrite(base, off, v);
        return *this;
    }
    AhciRegProxy& operator|=(duetos::u32 v) { return *this = static_cast<duetos::u32>(*this) | v; }
    AhciRegProxy& operator&=(duetos::u32 v) { return *this = static_cast<duetos::u32>(*this) & v; }
};

#include "storage_io_ahci_driver.inc"

using namespace duetos;
using namespace duetos::drivers::storage;
namespace pci = duetos::drivers::pci;

// ---- model HBA --------------------------------------------------------------
constexpr u32 kPorts = 3;
constexpr u32 kSectors = 4096;
constexpr u32 kHr = 1u << 0;
constexpr u8 kNoCommand = 0;
constexpr int kLinkTicks = 12; // a reset port trains its link this long
constexpr u32 kSpunUp = kCmdSud | kCmdPod;

struct ModelPort
{
    bool present = true;
    u8 wedge_on = kNoCommand; // ATA command that hangs with PxCMD.CR stuck on
    bool wedged = false;
    u8 hang_on = kNoCommand;  // ATA command that never ends, but the engine still stops
    bool fis_pending = false; // reset done, first FIS (signature) not received yet
    bool mute = false;        // the drive does not send that FIS
    int link_in = 0;          // ticks until the link is up, 0 = not training
    std::vector<u8> media = std::vector<u8>(kSectors * 512u);
};

struct ModelHba
{
    ModelPort ports[kPorts];
    bool hr_works = true;
    int resets = 0;
    int resets_while_bus_master = 0;
    int hr_writes = 0;
    bool staggered = false;     // CAP.SSS: PxCMD.SUD is writable, 0 after a reset
    bool cold_presence = false; // PxCMD.CPD: the same for PxCMD.POD
    int illegal_writes = 0;     // SUD/POD moved with ST set, COMRESET with SUD clear
};

ModelHba g_hba;
alignas(4096) u8 g_mmio[0x1000];
u32 g_config[64];
u64 g_now = 0;

volatile u32& Raw(u64 off)
{
    return *reinterpret_cast<volatile u32*>(g_mmio + off);
}
u64 PortBase(u32 port)
{
    return 0x100u + port * 0x80u;
}
bool BusMaster()
{
    return (g_config[1] & 0x4u) != 0u;
}

void LinkUp(u32 port)
{
    const bool up = g_hba.ports[port].present;
    Raw(PortBase(port) + kPortRegSsts) = up ? 0x133u : 0u;
    Raw(PortBase(port) + kPortRegSig) = up ? kAhciSigSata : 0xFFFFFFFFu;
    Raw(PortBase(port) + kPortRegTfd) = up ? 0x50u : 0x7Fu;
}

// A port reset, or a drive plugged in: the link is down. It starts to train if
// the port is spun up, and the drive reports after that.
void LinkReset(u32 port)
{
    const bool starts = g_hba.ports[port].present && (Raw(PortBase(port) + kPortRegCmd) & kSpunUp) == kSpunUp;
    Raw(PortBase(port) + kPortRegSsts) = 0u;
    Raw(PortBase(port) + kPortRegSig) = 0xFFFFFFFFu;
    Raw(PortBase(port) + kPortRegTfd) = 0x7Fu;
    Raw(PortBase(port) + kPortRegCi) = 0u;
    g_hba.ports[port].link_in = starts ? kLinkTicks : 0;
    g_hba.ports[port].fis_pending = starts;
}

// The state the firmware hands over: every drive has reported.
void HbaPowerOn()
{
    std::memset(g_mmio, 0, sizeof(g_mmio));
    Raw(kHbaRegCap) = kAhciCapS64a | (g_hba.staggered ? kAhciCapSss : 0u) | (kPorts - 1u);
    Raw(kHbaRegPi) = (1u << kPorts) - 1u;
    Raw(kHbaRegVs) = 0x00010301u;
    for (u32 i = 0; i < kPorts; ++i)
    {
        Raw(PortBase(i) + kPortRegCmd) = kSpunUp;
        LinkUp(i);
    }
}

// The state after GHC.HR or a power loss: no drive has reported.
void HbaReset()
{
    HbaPowerOn();
    for (u32 i = 0; i < kPorts; ++i)
    {
        g_hba.ports[i].wedged = false;
        Raw(PortBase(i) + kPortRegCmd) = (g_hba.staggered ? 0u : kCmdSud) | (g_hba.cold_presence ? 0u : kCmdPod);
        LinkReset(i);
    }
}

void RunSlot0(u32 port)
{
    ModelPort& m = g_hba.ports[port];
    const u64 base = PortBase(port);
    if (!BusMaster())
        return; // cannot fetch the command list: the command just sits there
    const u64 clb = Raw(base + kPortRegClb) | (static_cast<u64>(Raw(base + kPortRegClbu)) << 32u);
    const auto* hdr = reinterpret_cast<const CmdHeader*>(clb);
    const u64 tbl_addr = hdr->ctba | (static_cast<u64>(hdr->ctbau) << 32u);
    const auto* tbl = reinterpret_cast<const CmdTable*>(tbl_addr);
    const u64 buf_addr = tbl->prdt[0].dba | (static_cast<u64>(tbl->prdt[0].dbau) << 32u);
    auto* buf = reinterpret_cast<u8*>(buf_addr);
    const u32 bytes = (tbl->prdt[0].dbc & 0x3FFFFFu) + 1u;
    const u8 cmd = tbl->cfis.command;
    if (m.wedged || cmd == m.wedge_on)
    {
        // Hung for good, and still moving data into the buffer it was given.
        m.wedged = true;
        Raw(base + kPortRegTfd) = kTfdBsy;
        if (hdr->prdtl != 0u && (hdr->flags & (1u << 6)) == 0u)
            buf[0] = static_cast<u8>(buf[0] + 1u);
        return;
    }
    if (cmd == m.hang_on)
    {
        Raw(base + kPortRegTfd) = kTfdBsy;
        return;
    }
    const u64 lba = tbl->cfis.lba0 | (static_cast<u64>(tbl->cfis.lba1) << 8u);
    if (cmd == kAtaCmdIdentify)
    {
        auto* words = reinterpret_cast<u16*>(buf);
        std::memset(buf, 0, bytes);
        words[83] = 1u << 10;
        words[100] = static_cast<u16>(kSectors);
    }
    else if (cmd == kAtaCmdReadDmaExt)
    {
        std::memcpy(buf, m.media.data() + lba * 512u, bytes);
    }
    else if (cmd == kAtaCmdWriteDmaExt)
    {
        std::memcpy(m.media.data() + lba * 512u, buf, bytes);
    }
    Raw(base + kPortRegCi) = 0u;
}

void HbaTick()
{
    for (u32 i = 0; i < kPorts; ++i)
    {
        const u64 base = PortBase(i);
        u32 cmd = Raw(base + kPortRegCmd);
        const bool st = (cmd & kCmdSt) != 0u;
        if (st)
            cmd |= kCmdCr;
        else if (!g_hba.ports[i].wedged)
            cmd &= ~kCmdCr;
        cmd = (cmd & kCmdFre) != 0u ? (cmd | kCmdFr) : (cmd & ~kCmdFr);
        Raw(base + kPortRegCmd) = cmd;
        ModelPort& m = g_hba.ports[i];
        if (m.link_in > 0 && --m.link_in == 0)
        {
            Raw(base + kPortRegSsts) = 0x133u;
            Raw(base + kPortRegSerr) = Raw(base + kPortRegSerr) | kAhciSerrDiagExchanged;
        }
        const bool linked = Raw(base + kPortRegSsts) == 0x133u;
        const bool noticed = (Raw(base + kPortRegSerr) & kAhciSerrDiagExchanged) == 0u; // sec 10.1.2
        if (m.fis_pending && linked && noticed && !m.mute && !m.wedged && (cmd & kCmdFre) != 0u && BusMaster() &&
            Raw(base + kPortRegFb) != 0u)
        {
            m.fis_pending = false;
            LinkUp(i);
        }
        if (!st && !g_hba.ports[i].wedged)
            Raw(base + kPortRegCi) = 0u;
        if ((cmd & kCmdCr) != 0u && (Raw(base + kPortRegCi) & 1u) != 0u)
            RunSlot0(i);
    }
}

void WriteCmd(u32 port, u32 v)
{
    volatile u32& r = Raw(PortBase(port) + kPortRegCmd);
    const u32 old = r;
    const u32 fixed = kCmdCr | kCmdFr | (g_hba.staggered ? 0u : kCmdSud) | (g_hba.cold_presence ? 0u : kCmdPod);
    r = (v & ~fixed) | (old & fixed);
    if (((r ^ old) & kSpunUp) != 0u)
    {
        if ((old & kCmdSt) != 0u)
            ++g_hba.illegal_writes; // sec 5.3.2.3
        LinkReset(port);
    }
}

void HbaWrite(volatile u8* reg_base, u64 off, u32 v)
{
    const uptr at = reinterpret_cast<uptr>(reg_base) - reinterpret_cast<uptr>(g_mmio);
    if (at >= sizeof(g_mmio))
    {
        *reinterpret_cast<volatile u32*>(reg_base + off) = v; // not the HBA (self-test page)
        return;
    }
    volatile u32& r = Raw(at + off);
    if (at == 0u)
    {
        if (off == kHbaRegIs)
        {
            r = r & ~v;
        }
        else if (off == kHbaRegGhc && (v & kHr) != 0u)
        {
            ++g_hba.hr_writes;
            r = v;
            if (!g_hba.hr_works)
                return; // GHC.HR stays set: the HBA is hung
            ++g_hba.resets;
            g_hba.resets_while_bus_master += BusMaster() ? 1 : 0;
            HbaReset();
        }
        else
        {
            r = v;
        }
        return;
    }
    if (off == kPortRegIs || off == kPortRegSerr)
        r = r & ~v;
    else if (off == kPortRegCi)
        r = r | v;
    else if (off == kPortRegCmd)
        WriteCmd(static_cast<u32>((at - 0x100u) / 0x80u), v);
    else
        r = v;
    if (off == kPortRegSctl && at >= 0x100u)
    {
        const u32 port = static_cast<u32>((at - 0x100u) / 0x80u);
        if ((v & 0xFu) != 0u && (Raw(PortBase(port) + kPortRegCmd) & kCmdSud) == 0u)
            ++g_hba.illegal_writes; // sec 10.10.1
        if ((v & 0xFu) == 0u && !g_hba.ports[port].wedged)
            LinkReset(port); // end of a COMRESET
    }
}

// ---- kernel services --------------------------------------------------------
namespace
{
const sched::Mutex* g_held_elsewhere = nullptr;
int g_mutex_depth = 0;

struct Disk
{
    BlockDesc desc;
    bool live;
};
std::vector<Disk> g_disks;

pci::Device g_device{};
alignas(4096) u8 g_dma_pages[64][4096];
bool g_dma_used[64];
mm::DmaDevice g_dma_device{};
} // namespace

namespace duetos::arch
{
u64 HpetReadCounter()
{
    HbaTick();
    g_now += 250u; // 1 ms at the period below
    return g_now;
}
u32 HpetPeriodFemtoseconds()
{
    return 4'000'000'000u;
}
u64 TimerTscFrequencyHz()
{
    return 1'000'000'000u;
}
u32 LapicCurrentId()
{
    return 0u;
}
bool PanicInProgress()
{
    return false;
}
void IrqInstall(u8, IrqHandler) {}
u8 IrqAllocVector()
{
    return 0x60u;
}
void IrqFreeVector(u8) {}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
bool DbgIsEnabled(DbgChannel)
{
    return false;
}
void DbgEmit(DbgChannel, const char*, const char*) {}
void DbgEmit2V(DbgChannel, const char*, const char*, const char*, u64, const char*, u64) {}
void DebugPanicOrWarn(const char*, const char*) {}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::diag::fma
{
void EreportPost(EreportClass, EreportSeverity, u64, u64, u64, const char*) {}
} // namespace duetos::diag::fma

namespace duetos::fs::gpt
{
bool GptFindCrashDumpRegion(u32, u64*, u64*)
{
    return false;
}
bool GptCrashDumpRegionSane(u64, u64, u64, u64)
{
    return false;
}
} // namespace duetos::fs::gpt

namespace duetos::drivers::iommu
{
IommuVendor IommuDetectedVendor()
{
    return IommuVendor::None;
}
u32 IommuFaultPoll()
{
    return 0u;
}
bool IommuLastFaultFor(u16, IommuFaultInfo*)
{
    return false;
}
} // namespace duetos::drivers::iommu

namespace duetos::mm
{
PhysAddr VirtToPhys(const void* v)
{
    return reinterpret_cast<PhysAddr>(v);
}
bool TryVirtToPhys(uptr v, PhysAddr* out)
{
    *out = v;
    return true;
}
void* PhysToVirt(PhysAddr p)
{
    return reinterpret_cast<void*>(p);
}
core::Result<PhysAddr> AllocateFrame()
{
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeFrame(PhysAddr) {}
void* MapMmioShared(PhysAddr, u64)
{
    return g_mmio;
}
core::Result<DmaDevice*> DmaDeviceAttach(u16, u8, u8, u8, const char*, bool*)
{
    return &g_dma_device;
}
void DmaDeviceDetach(DmaDevice*) {}
core::Result<void> DmaMapRange(DmaDevice&, PhysAddr, u64, bool)
{
    return {};
}
core::Result<void> DmaUnmapRange(DmaDevice&, PhysAddr, u64)
{
    return {};
}
bool DmaRangeIsMapped(const DmaDevice&, PhysAddr, u64)
{
    return true;
}
bool DmaDeviceIsolated(const DmaDevice&)
{
    return false;
}
core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice& dev, u64 bytes, Zone zone)
{
    for (u32 i = 0; i < 64u; ++i)
    {
        if (g_dma_used[i])
            continue;
        g_dma_used[i] = true;
        std::memset(g_dma_pages[i], 0, sizeof(g_dma_pages[i]));
        return DmaBuffer{VirtToPhys(g_dma_pages[i]), g_dma_pages[i], bytes, zone, &dev};
    }
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeDmaCoherent(const DmaBuffer& b)
{
    for (u32 i = 0; i < 64u; ++i)
        if (b.virt == g_dma_pages[i])
            g_dma_used[i] = false;
}
} // namespace duetos::mm

namespace duetos::sched
{
void MutexLock(Mutex* m)
{
    if (m == g_held_elsewhere)
    {
        std::fprintf(stderr, "blocked on a mutex another task holds\n");
        std::abort();
    }
    ++g_mutex_depth;
}
bool MutexTryLock(Mutex* m)
{
    if (m == g_held_elsewhere)
        return false;
    ++g_mutex_depth;
    return true;
}
void MutexUnlock(Mutex*)
{
    --g_mutex_depth;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeout(WaitQueue*, const u64*, u64, u64)
{
    HbaTick();
    return WaitQueueBlockResult::TimedOut;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0u;
}
void SchedSleepTicks(u64) {}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::drivers::pci
{
u64 PciDeviceCount()
{
    return 1u;
}
const Device& PciDevice(u64)
{
    return g_device;
}
Bar PciReadBar(DeviceAddress, u8)
{
    Bar b{};
    b.address = 0xFEB00000u;
    b.size = sizeof(g_mmio);
    return b;
}
u32 PciConfigRead32(DeviceAddress, u8 off)
{
    return g_config[off / 4u];
}
u16 PciConfigRead16(DeviceAddress, u8 off)
{
    return static_cast<u16>(g_config[off / 4u] >> ((off & 2u) * 8u));
}
void PciConfigWrite32(DeviceAddress, u8 off, u32 v)
{
    g_config[off / 4u] = v;
}
u8 PciFindCapability(DeviceAddress, u8)
{
    return 0x50u; // single-message MSI
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::storage
{
bool BlockBufferIsDmaDirect(const void*, u64)
{
    return true;
}
u32 BlockDeviceRegister(const BlockDesc& desc)
{
    g_disks.push_back({desc, true});
    return static_cast<u32>(g_disks.size() - 1u);
}
bool BlockDeviceUnregister(u32 h)
{
    const bool was = h < g_disks.size() && g_disks[h].live;
    if (was)
        g_disks[h].live = false;
    return was;
}
u32 BlockDeviceReattach(u32 prev, const BlockDesc& desc)
{
    if (prev < g_disks.size() && !g_disks[prev].live)
    {
        g_disks[prev] = {desc, true};
        return prev;
    }
    return BlockDeviceRegister(desc);
}
i32 BlockDeviceRead(u32 h, u64 lba, u32 count, void* buf)
{
    if (h >= g_disks.size() || !g_disks[h].live)
        return -1;
    return g_disks[h].desc.ops->read(g_disks[h].desc.cookie, lba, count, buf);
}
} // namespace duetos::drivers::storage

// ---- tests ------------------------------------------------------------------
namespace
{
alignas(4096) u8 g_caller[4096];

void PowerOnMachine(bool staggered = false, bool cold_presence = false)
{
    AhciTeardown();
    // Forget the old HBA: every test starts on a fresh machine.
    for (CachedCtrl& c : g_ctrls)
        c = CachedCtrl{};
    g_hba = ModelHba{};
    g_hba.staggered = staggered;
    g_hba.cold_presence = cold_presence;
    for (u32 i = 0; i < kPorts; ++i)
        std::memset(g_hba.ports[i].media.data(), 0x10 + static_cast<int>(i), g_hba.ports[i].media.size());
    std::memset(g_config, 0, sizeof(g_config));
    g_config[1] = 0x2u;     // memory decode on, bus mastering off
    g_config[0x50 / 4] = 5; // MSI capability
    g_disks.clear();
    std::memset(g_dma_used, 0, sizeof(g_dma_used));
    g_held_elsewhere = nullptr;
    g_device = pci::Device{};
    g_device.class_code = kPciClassMassStorage;
    g_device.subclass = kPciSubclassSata;
    g_device.prog_if = kPciProgIfAhci;
    HbaPowerOn();
}

// The tracked port for HBA port `port`, or nullptr.
Port* Tracked(u32 port)
{
    for (u32 i = 0; i < g_port_count; ++i)
        if (g_ports[i].port_idx == port)
            return &g_ports[i];
    return nullptr;
}

u32 LiveHandles(u32 port)
{
    const Port* p = Tracked(port);
    if (p == nullptr)
        return 0u;
    u32 n = 0;
    for (const Disk& d : g_disks)
        n += (d.live && std::strcmp(d.desc.name, p->name) == 0) ? 1u : 0u;
    return n;
}

// Online, exactly one block handle, and a read returns that drive's data.
bool Works(u32 port)
{
    Port* p = Tracked(port);
    if (p == nullptr || !p->online || LiveHandles(port) != 1u)
        return false;
    static u8 buf[512];
    std::memset(buf, 0, sizeof(buf));
    return BlockDeviceRead(p->block_handle, 7u, 1u, buf) == 0 && buf[0] == 0x10u + port && buf[511] == 0x10u + port;
}

i32 ReadIntoCaller(u32 port)
{
    std::memset(g_caller, 0x77, sizeof(g_caller));
    return BlockDeviceRead(Tracked(port)->block_handle, 0u, 1u, g_caller);
}

// Did the device write to the caller's page after the request had returned?
bool WrittenAfterReturn()
{
    const u8 before = g_caller[0];
    for (int i = 0; i < 20; ++i)
        HbaTick();
    return g_caller[0] != before;
}

// Time in which any link that trains comes up.
void LinksTrain()
{
    for (int i = 0; i < 2 * kLinkTicks; ++i)
        HbaTick();
}

// The poll after the one that reset the HBA. No link is up any earlier.
void NextPoll()
{
    LinksTrain();
    AhciHotplugPoll();
}

void PlugIn(u32 port)
{
    g_hba.ports[port].present = true;
    LinkReset(port);
    LinksTrain();
}

// The engine stops by itself; the drive went through the driver's COMRESET.
void Unwedge(u32 port)
{
    g_hba.ports[port].wedged = false;
    g_hba.ports[port].wedge_on = kNoCommand;
    LinkReset(port);
    LinksTrain();
}

// All three drives up, then the drive on port 0 wedges in a read.
void WedgeInARead(bool staggered = false, bool cold_presence = false)
{
    PowerOnMachine(staggered, cold_presence);
    AhciInit();
    EXPECT_TRUE(Works(0) && Works(1) && Works(2));
    g_hba.ports[0].wedge_on = kAtaCmdReadDmaExt;
    EXPECT_EQ(ReadIntoCaller(0), -1);
    EXPECT_FALSE(WrittenAfterReturn());
    EXPECT_FALSE(BusMaster());
}

// A dead first drive (IDENTIFY hangs, engine stuck) at boot.
void TestDeadDriveAtBoot()
{
    PowerOnMachine();
    g_hba.ports[0].wedge_on = kAtaCmdIdentify;
    AhciInit();
    EXPECT_TRUE(Tracked(0) == nullptr);
    EXPECT_TRUE(BusMaster());
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(Works(2));
    AhciHotplugPoll(); // retries port 0
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(Works(2));
}

// The same drive plugged in while the others are in use.
void TestDeadDriveHotplugged()
{
    PowerOnMachine();
    g_hba.ports[0].present = false;
    HbaPowerOn();
    AhciInit();
    EXPECT_TRUE(Works(1) && Works(2));
    const u32 handle = Tracked(1)->block_handle;
    g_hba.ports[0].wedge_on = kAtaCmdIdentify;
    PlugIn(0);
    AhciHotplugPoll();
    EXPECT_TRUE(g_hba.ports[0].wedged);
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(Works(2));
    EXPECT_EQ(Tracked(1)->block_handle, handle);
    EXPECT_EQ(g_hba.resets, 0);
}

// Commands that only name driver memory never go back to a caller: a wedged
// flush or TRIM takes its own drive offline and nothing else.
void TestStuckFlushCostsOneDrive(bool discard)
{
    PowerOnMachine();
    AhciInit();
    g_hba.ports[0].wedge_on = discard ? kAtaCmdDataSetManagement : kAtaCmdFlushCacheExt;
    const BlockDesc d = g_disks[Tracked(0)->block_handle].desc;
    EXPECT_EQ(discard ? d.ops->discard(d.cookie, 0u, 8u) : d.ops->flush(d.cookie), -1);
    EXPECT_TRUE(g_hba.ports[0].wedged);
    EXPECT_FALSE(Tracked(0)->online);
    EXPECT_TRUE(BusMaster());
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(Works(2));
    AhciHotplugPoll();
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(Works(2));
    EXPECT_EQ(g_hba.resets, 0);
}

// A wedged read costs the HBA its bus mastering; the next poll resets the HBA,
// and with the poll after that every drive is back with one handle and its
// interrupts on.
void TestPollResetsTheHba()
{
    WedgeInARead();
    static u8 buf[512];
    const u64 t0 = g_now;
    EXPECT_EQ(BlockDeviceRead(Tracked(1)->block_handle, 0u, 1u, buf), -1);
    EXPECT_TRUE(g_now - t0 < 250u * 1000u); // refused at once, not after 30 s
    AhciHotplugPoll();
    EXPECT_EQ(g_hba.resets, 1);
    EXPECT_EQ(g_hba.resets_while_bus_master, 0);
    EXPECT_TRUE(BusMaster());
    g_hba.ports[0].wedge_on = kNoCommand;
    NextPoll();
    for (u32 i = 0; i < kPorts; ++i)
    {
        EXPECT_TRUE(Works(i));
        EXPECT_EQ(static_cast<u32>(Raw(PortBase(i) + kPortRegIe)), kPortIeMask);
    }
    EXPECT_EQ(Raw(kHbaRegGhc) & (kGhcAe | kGhcIe), kGhcAe | kGhcIe);
    EXPECT_FALSE(WrittenAfterReturn());
    AhciHotplugPoll();
    EXPECT_EQ(g_hba.resets, 1); // once
}

// Another drive's command is still running: reset later, not under it.
void TestResetWaitsForABusyPort()
{
    WedgeInARead();
    g_held_elsewhere = &Tracked(1)->lock;
    EXPECT_FALSE(BusMaster());
    AhciHotplugPoll();
    EXPECT_EQ(g_hba.resets, 0);
    g_held_elsewhere = nullptr;
    AhciHotplugPoll();
    EXPECT_EQ(g_hba.resets, 1);
    NextPoll();
    EXPECT_TRUE(Works(1));
}

// The HBA does not finish the reset: DMA stays off, whatever PxCMD reads
// meanwhile, and later polls do not wait for it again. It finishes late, and
// the drives return.
void TestResetThatFails()
{
    WedgeInARead();
    g_hba.hr_works = false;
    AhciHotplugPoll();
    EXPECT_EQ(g_hba.hr_writes, 1);
    const u64 t0 = g_now;
    for (int i = 0; i < 10; ++i)
        AhciHotplugPoll();
    EXPECT_EQ(g_hba.hr_writes, 1);
    EXPECT_EQ(g_now, t0);
    EXPECT_FALSE(BusMaster());
    EXPECT_FALSE(WrittenAfterReturn());
    EXPECT_FALSE(Tracked(1)->online);
    Unwedge(0);
    EXPECT_FALSE(ReattachPortLocked(*Tracked(0)));
    EXPECT_FALSE(BusMaster());
    g_hba.hr_works = true;
    HbaReset();
    AhciHotplugPoll();
    EXPECT_TRUE(BusMaster());
    NextPoll();
    EXPECT_TRUE(Works(0));
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(Works(2));
}

// A driver restart must not switch DMA back on under the stuck engine.
void TestRestartWithAStuckEngine()
{
    WedgeInARead();
    AhciTeardown();
    AhciInit();
    EXPECT_EQ(g_hba.resets, 1);
    EXPECT_EQ(g_hba.resets_while_bus_master, 0);
    EXPECT_FALSE(WrittenAfterReturn());
    NextPoll();
    EXPECT_TRUE(Works(1));

    WedgeInARead();
    g_hba.hr_works = false;
    AhciTeardown();
    AhciInit();
    EXPECT_FALSE(BusMaster());
    EXPECT_FALSE(WrittenAfterReturn());
    EXPECT_EQ(g_port_count, 0u);
}

// The gate itself, on the real ReattachPortLocked.
void TestReattachGate()
{
    WedgeInARead();
    // (a) a drive cannot return while the other one's engine is stuck
    EXPECT_FALSE(ReattachPortLocked(*Tracked(1)));
    EXPECT_FALSE(BusMaster());
    EXPECT_FALSE(Tracked(1)->online);
    EXPECT_FALSE(WrittenAfterReturn());
    // the stuck one cannot either
    EXPECT_FALSE(ReattachPortLocked(*Tracked(0)));
    EXPECT_FALSE(BusMaster());
    // (b) its engine stops: the healthy drive comes back
    Unwedge(0);
    EXPECT_TRUE(ReattachPortLocked(*Tracked(1)));
    EXPECT_TRUE(BusMaster());
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(ReattachPortLocked(*Tracked(0)));
    EXPECT_TRUE(Works(0));
}

// (c) offline but still registered (as StopStuckHbaDma leaves a drive): the
// reattach retires the old handle first, so one handle is live, not two.
void TestReattachRetiresTheOldHandle()
{
    WedgeInARead();
    Port* p = Tracked(2);
    EXPECT_FALSE(p->online);
    EXPECT_EQ(LiveHandles(2), 1u);
    const u32 gen = p->cookie_gen;
    Unwedge(0);
    EXPECT_TRUE(ReattachPortLocked(*p));
    EXPECT_EQ(LiveHandles(2), 1u);
    EXPECT_NE(p->cookie_gen, gen);
    EXPECT_TRUE(Works(2));
}

// A command that runs out its budget while the engine still stops: the port
// gets a COMRESET, goes offline and returns with the next poll.
void TestComresetAfterATimeout()
{
    PowerOnMachine();
    AhciInit();
    g_hba.ports[0].hang_on = kAtaCmdReadDmaExt;
    EXPECT_EQ(ReadIntoCaller(0), -1);
    EXPECT_FALSE(Tracked(0)->online);
    EXPECT_TRUE(BusMaster());
    EXPECT_TRUE(Works(1));
    g_hba.ports[0].hang_on = kNoCommand;
    AhciHotplugPoll();
    EXPECT_TRUE(Works(0));
    EXPECT_EQ(g_hba.resets, 0);
}

// PxSERR says the drive was exchanged: detach, COMRESET, reattach at once.
void TestComresetAfterAnExchange()
{
    PowerOnMachine();
    AhciInit();
    const u32 gen = Tracked(1)->cookie_gen;
    Raw(PortBase(1) + kPortRegSerr) = kAhciSerrDiagExchanged;
    AhciHotplugPoll();
    EXPECT_NE(Tracked(1)->cookie_gen, gen);
    EXPECT_TRUE(Works(1));
}

// S3 takes the HBA's power: all registers lost, no drive has reported. The
// firmware's part of the wake-up is time enough for a link that trains by itself.
void SleepAndWake()
{
    EXPECT_EQ(static_cast<int>(AhciSuspendPrepare()), static_cast<int>(::duetos::power::SuspendVerdict::Ready));
    HbaReset();
    LinksTrain();
    AhciSuspendResume();
}

void TestResumeAfterPowerLoss()
{
    PowerOnMachine();
    AhciInit();
    SleepAndWake();
    for (u32 i = 0; i < kPorts; ++i)
        EXPECT_TRUE(Works(i));
}

// A drive that never reports after the reset costs one bounded wait, not one
// per poll, and none of its siblings. It returns when it does report.
void TestDriveThatStaysSilent()
{
    WedgeInARead();
    g_hba.ports[0].wedge_on = kNoCommand;
    g_hba.ports[0].mute = true;
    AhciHotplugPoll();
    NextPoll();
    EXPECT_EQ(g_hba.resets, 1);
    EXPECT_FALSE(Tracked(0)->online);
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(Works(2));
    const u64 t0 = g_now;
    AhciHotplugPoll();
    EXPECT_TRUE(g_now - t0 < 250u * 100u); // under 100 ms
    g_hba.ports[0].mute = false;
    HbaTick();
    AhciHotplugPoll();
    EXPECT_TRUE(Works(0));

    // S3 gives a silent drive a new start: it woke up with the machine and
    // reports as soon as the driver lets it (FRE).
    WedgeInARead();
    g_hba.ports[0].wedge_on = kNoCommand;
    g_hba.ports[0].mute = true;
    AhciHotplugPoll();
    NextPoll();
    EXPECT_FALSE(Tracked(0)->online);
    g_hba.ports[0].mute = false;
    SleepAndWake();
    AhciHotplugPoll();
    EXPECT_TRUE(Works(0));
}

// An HBA whose ports stay without a link until the driver spins them up: a reset
// or a power loss must not cost it a drive, nor the hotplug of an empty port.
void TestPortsThatNeedASpinUp(bool staggered, bool cold_presence)
{
    // the HBA reset after a stuck engine
    WedgeInARead(staggered, cold_presence);
    g_hba.ports[0].wedge_on = kNoCommand;
    AhciHotplugPoll();
    EXPECT_EQ(g_hba.resets, 1);
    NextPoll();
    EXPECT_TRUE(Works(0));
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(Works(2));
    EXPECT_EQ(g_hba.resets, 1);
    EXPECT_EQ(g_hba.illegal_writes, 0);

    // the same with a driver restart in place of the poll
    WedgeInARead(staggered, cold_presence);
    g_hba.ports[0].wedge_on = kNoCommand;
    AhciTeardown();
    AhciInit();
    EXPECT_EQ(g_hba.resets, 1);
    AhciHotplugPoll();
    NextPoll();
    EXPECT_TRUE(Works(0));
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(Works(2));
    EXPECT_EQ(g_hba.illegal_writes, 0);

    // S3 before a poll got to that reset: every drive was offline by then
    WedgeInARead(staggered, cold_presence);
    g_hba.ports[0].wedge_on = kNoCommand;
    SleepAndWake();
    AhciHotplugPoll();
    NextPoll();
    EXPECT_TRUE(Works(0));
    EXPECT_TRUE(Works(1));
    EXPECT_TRUE(Works(2));
    EXPECT_EQ(g_hba.illegal_writes, 0);

    // an empty port costs the poll no wait, and takes a drive later
    for (const bool sleep : {false, true})
    {
        PowerOnMachine(staggered, cold_presence);
        g_hba.ports[2].present = false;
        HbaPowerOn();
        AhciInit();
        EXPECT_TRUE(Works(0) && Works(1));
        if (sleep)
        {
            SleepAndWake();
        }
        else
        {
            g_hba.ports[0].wedge_on = kAtaCmdReadDmaExt;
            EXPECT_EQ(ReadIntoCaller(0), -1);
            g_hba.ports[0].wedge_on = kNoCommand;
        }
        AhciHotplugPoll();
        NextPoll();
        EXPECT_TRUE(Works(0));
        EXPECT_TRUE(Works(1));
        const u64 t0 = g_now;
        AhciHotplugPoll();
        EXPECT_TRUE(g_now - t0 < 250u * 100u); // under 100 ms
        PlugIn(2);
        AhciHotplugPoll();
        EXPECT_TRUE(Works(2));
        EXPECT_EQ(g_hba.illegal_writes, 0);
    }
}
} // namespace

int main()
{
    TestDeadDriveAtBoot();
    TestDeadDriveHotplugged();
    TestStuckFlushCostsOneDrive(/*discard=*/false);
    TestStuckFlushCostsOneDrive(/*discard=*/true);
    TestPollResetsTheHba();
    TestResetWaitsForABusyPort();
    TestResetThatFails();
    TestRestartWithAStuckEngine();
    TestReattachGate();
    TestReattachRetiresTheOldHandle();
    TestComresetAfterATimeout();
    TestComresetAfterAnExchange();
    TestResumeAfterPowerLoss();
    TestDriveThatStaysSilent();
    TestPortsThatNeedASpinUp(/*staggered=*/true, /*cold_presence=*/false);
    TestPortsThatNeedASpinUp(/*staggered=*/false, /*cold_presence=*/true);
    TestPortsThatNeedASpinUp(/*staggered=*/true, /*cold_presence=*/true);
    EXPECT_EQ(g_mutex_depth, 0);
    return ::duetos_host_test::finish_main("storage_ahci_stuck_engine");
}
