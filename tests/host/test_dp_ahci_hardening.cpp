// SPDX-License-Identifier: MIT
//
// Hosted regression tests for FIX-dp-storage-virtio AHCI findings:
//   - db:s16:00: AhciParseIdentifyGeometry must reject sector_count > 2^48,
//     and AhciBlockRead / AhciBlockWrite / AhciBlockDiscard / AhciTransferChunked
//     must reject LBAs >= 2^48 so 48-bit FIS truncation cannot alias LBA 0.
//   - db:s16:02 + gm:s16:01: PortStop must report stop status; AhciTeardown
//     must verify PCI BME clear by readback, retain scratch_dma whenever
//     (!port_stopped || hba_owns_slot0) && !bme_off, quarantine the MSI vector
//     when neither MSI disable nor BME-off is verified, and reset hba_owns_slot0.
//   - gm:s16:02: AhciHealthPoll and AhciHotplugPoll must serialize with
//     AhciTeardown via non-blocking lifecycle try-lock and port lock so they
//     never dereference p.regs or g_ctrls[c].mmio mid-teardown (ASan + TSan).
//   - gm:s16:05: BringUpController / BringUpPort / AhciHotplugPoll must enforce
//     BAR5 minimum header size, reject CAP == 0xFFFFFFFF before writing GHC,
//     and skip any port whose register window exceeds BAR5 size.
//   - FL-block-raw-cookie-ahci: AHCI block ops must validate value-encoded
//     (slot, generation) cookies under p.lock so stale cookies from before
//     detach/teardown are rejected after port re-bringup.
//
// Production functions compiled verbatim from kernel/drivers/storage/ahci.cpp
// via host_kernel_function / host_kernel_function_optional.

#include "host_test_helper.h"

#include "diag/kdbg.h"
#include "drivers/pci/pci.h"
#include "drivers/storage/ahci.h"
#include "drivers/storage/block.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace
{
std::mutex g_mu_map_lock;
std::unordered_map<const duetos::sched::Mutex*, std::unique_ptr<std::mutex>> g_mu_map;

std::mutex& HostMutexFor(const duetos::sched::Mutex* m)
{
    std::lock_guard<std::mutex> lk(g_mu_map_lock);
    auto& ptr = g_mu_map[m];
    if (!ptr)
        ptr = std::make_unique<std::mutex>();
    return *ptr;
}

std::vector<duetos::u8> g_bar5_buf;
duetos::u64 g_bar5_size = 0x1000u;
duetos::u32 g_pci_cmd = 0x0006u;
duetos::u32 g_msi_ctrl_reg = 0x00010005u; // cap_id=0x05, MSI Enable bit (bit 16) = 1
bool g_bme_sticky = false;
bool g_msi_sticky = false;
bool g_cr_fr_stuck = false;
std::atomic<duetos::u32> g_dma_frees{0};
std::atomic<duetos::u32> g_freed_vectors{0};
std::atomic<duetos::u32> g_cmds_issued{0};
std::atomic<duetos::u32> g_unregister_calls{0};
void* g_last_registered_cookie = nullptr;
std::function<void()> g_on_unregister;
duetos::mm::DmaDevice* g_fake_dma_dev = reinterpret_cast<duetos::mm::DmaDevice*>(0x5A5A0000ULL);
alignas(4096) duetos::u8 g_scratch_page[4096] = {};
} // namespace

namespace duetos::mm
{
bool TryVirtToPhys(uptr virt, PhysAddr* out_phys)
{
    *out_phys = virt;
    return true;
}
void* MapMmioShared(PhysAddr, u64)
{
    return g_bar5_buf.data();
}
core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice&, u64 bytes, Zone)
{
    DmaBuffer b{};
    b.virt = g_scratch_page;
    b.phys = reinterpret_cast<PhysAddr>(g_scratch_page);
    b.bytes = bytes;
    return b;
}
void FreeDmaCoherent(const DmaBuffer& buf)
{
    if (buf.virt != nullptr)
        g_dma_frees.fetch_add(1u, std::memory_order_relaxed);
}
} // namespace duetos::mm

namespace duetos::sched
{
void MutexLock(Mutex* m)
{
    HostMutexFor(m).lock();
}
bool MutexTryLock(Mutex* m)
{
    return HostMutexFor(m).try_lock();
}
void MutexUnlock(Mutex* m)
{
    HostMutexFor(m).unlock();
}
} // namespace duetos::sched

namespace duetos::arch
{
void SerialWrite(const char*) {}
void IrqFreeVector(u8)
{
    g_freed_vectors.fetch_add(1u, std::memory_order_relaxed);
}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void DebugPanicOrWarn(const char*, const char*) {}
bool DbgIsEnabled(DbgChannel)
{
    return false;
}
void DbgEmit2V(DbgChannel, const char*, const char*, const char*, u64, const char*, u64) {}
} // namespace duetos::core

namespace duetos::drivers::pci
{
u32 PciConfigRead32(DeviceAddress, u8 offset)
{
    if (offset == 0x04u)
        return g_pci_cmd;
    if (offset == 0x50u)
        return g_msi_ctrl_reg;
    return 0u;
}
void PciConfigWrite32(DeviceAddress, u8 offset, u32 value)
{
    if (offset == 0x04u)
    {
        if (g_bme_sticky)
            g_pci_cmd = (value & 0xFFFFu) | 0x0004u;
        else
            g_pci_cmd = value & 0xFFFFu;
    }
    else if (offset == 0x50u)
    {
        if (g_msi_sticky)
            g_msi_ctrl_reg = value | (1u << 16u);
        else
            g_msi_ctrl_reg = value;
    }
}
Bar PciReadBar(DeviceAddress, u8)
{
    Bar b{};
    b.address = 0xFD000000u;
    b.size = g_bar5_size;
    b.is_64bit = false;
    b.is_io = false;
    return b;
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::storage
{
bool BlockBufferIsDmaDirect(const void*, u64)
{
    return true;
}
bool AhciNoDiskWriteEnabled()
{
    return false;
}
u32 BlockDeviceRegister(const BlockDesc& desc)
{
    g_last_registered_cookie = desc.cookie;
    return 1u;
}
bool BlockDeviceUnregister(u32)
{
    g_unregister_calls.fetch_add(1u, std::memory_order_relaxed);
    if (g_on_unregister)
        g_on_unregister();
    return true;
}

namespace
{
constexpr u64 kHbaRegCap = 0x00;
constexpr u64 kHbaRegGhc = 0x04;
constexpr u64 kHbaRegPi = 0x0C;
constexpr u64 kHbaRegVs = 0x10;
constexpr u64 kHbaPortsBase = 0x100;
constexpr u64 kHbaPortStride = 0x80;
constexpr u32 kGhcIe = 1u << 1;
constexpr u32 kGhcAe = 1u << 31;

constexpr u64 kPortRegClb = 0x00;
constexpr u64 kPortRegClbu = 0x04;
constexpr u64 kPortRegFb = 0x08;
constexpr u64 kPortRegFbu = 0x0C;
constexpr u64 kPortRegIs = 0x10;
constexpr u64 kPortRegIe = 0x14;
constexpr u64 kPortRegCmd = 0x18;
constexpr u64 kPortRegSig = 0x24;
constexpr u64 kPortRegSsts = 0x28;
constexpr u64 kPortRegSerr = 0x30;
constexpr u64 kPortRegSact = 0x34;
constexpr u64 kPortRegCi = 0x38;

constexpr u32 kCmdSt = 1u << 0;
constexpr u32 kCmdFre = 1u << 4;
constexpr u32 kCmdFr = 1u << 14;
constexpr u32 kCmdCr = 1u << 15;
constexpr u32 kPortIeMask = (1u << 0) | (1u << 2) | (1u << 5) | (1u << 30);
constexpr u32 kAhciSigSata = 0x00000101u;
constexpr u32 kSstsDetReady = 0x3u;
constexpr u8 kFisH2dRegister = 0x27;
constexpr u8 kAtaCmdReadDmaExt = 0x25;
constexpr u8 kAtaCmdWriteDmaExt = 0x35;
constexpr u8 kAtaCmdDataSetManagement = 0x06;
constexpr u8 kAtaDsmFeatureTrim = 0x01;
constexpr u16 kAtaDsmRangeBytes = 8;
constexpr u32 kAtaDsmSectorBytes = 512u;
constexpr u32 kPrdtIocBit = 1u << 31;
constexpr u64 kCmdListOffset = 0;
constexpr u64 kFisOffset = 1024;
constexpr u64 kCmdTableOffset = 1280;
constexpr u64 kIdentOffset = 1536;
constexpr u64 kMaxPorts = 32;
constexpr u64 kMaxControllers = 4;
constexpr u32 kMmioGone = 0xFFFFFFFFu;

struct [[gnu::packed]] CmdHeader
{
    u16 flags;
    u16 prdtl;
    u32 prdbc;
    u32 ctba;
    u32 ctbau;
    u32 reserved[4];
};
struct [[gnu::packed]] PrdtEntry
{
    u32 dba;
    u32 dbau;
    u32 reserved;
    u32 dbc;
};
struct [[gnu::packed]] FisH2dReg
{
    u8 fis_type;
    u8 pmport_c;
    u8 command;
    u8 featurel;
    u8 lba0;
    u8 lba1;
    u8 lba2;
    u8 device;
    u8 lba3;
    u8 lba4;
    u8 lba5;
    u8 featureh;
    u8 countl;
    u8 counth;
    u8 icc;
    u8 control;
    u32 reserved;
};
struct [[gnu::packed]] CmdTable
{
    FisH2dReg cfis;
    u8 cfis_pad[64 - sizeof(FisH2dReg)];
    u8 acmd[16];
    u8 reserved[48];
    PrdtEntry prdt[1];
};

struct Port
{
    volatile u8* regs;
    u32 port_idx;
    u32 ctrl_idx;
    mm::DmaBuffer scratch_dma;
    mm::PhysAddr scratch_phys;
    u8* scratch_virt;
    u64 sector_count;
    u32 sector_size;
    u32 physical_sector_size;
    u32 block_handle;
    u32 last_block_handle;
    u32 cookie_gen;
    char name[12];
    bool online;
    bool detached;
    bool suspended_online;
    bool hba_owns_slot0;
    sched::Mutex lock;
    sync::SpinLock irq_lock;
    u64 irq_seq;
    u32 irq_status_latched;
    sched::WaitQueue io_wait;
};

struct CachedCtrl
{
    pci::DeviceAddress addr;
    u64 bar5_phys;
    u64 bar5_size;
    bool bar5_is_64bit;
    bool supports_64bit_dma;
    u32 cap;
    volatile u8* mmio;
    u32 pi;
    u32 num_ports;
    u8 msi_cap_offset;
    u8 msi_vector;
    bool msi_64bit;
    bool active;
    mm::DmaDevice* dma;
    bool panic_bounce_mapped;
    bool dma_cut;
    u32 silent_ports;
};

Port g_ports[kMaxPorts];
u32 g_port_count = 0;
bool g_init_done = false;
bool g_ahci_suspended = false;
u32 g_ahci_in_flight = 0;
[[maybe_unused]] u32 g_ahci_cookie_gen = 0;
CachedCtrl g_ctrls[kMaxControllers] = {};
[[maybe_unused]] sched::Mutex g_ahci_lifecycle_lock = {};

struct AhciIoFlightScope
{
    AhciIoFlightScope() { __atomic_fetch_add(&g_ahci_in_flight, 1u, __ATOMIC_SEQ_CST); }
    ~AhciIoFlightScope() { __atomic_fetch_sub(&g_ahci_in_flight, 1u, __ATOMIC_ACQ_REL); }
};

struct PortLockScope
{
    sched::Mutex* m;
    explicit PortLockScope(sched::Mutex& mu) : m(&mu) { sched::MutexLock(m); }
    ~PortLockScope() { sched::MutexUnlock(m); }
};

struct [[maybe_unused]] PortTryLockScope
{
    sched::Mutex* m;
    bool locked;
    explicit PortTryLockScope(sched::Mutex& mu) : m(&mu), locked(sched::MutexTryLock(&mu)) {}
    ~PortTryLockScope()
    {
        if (locked)
            sched::MutexUnlock(m);
    }
    bool Acquired() const { return locked; }
};

struct [[maybe_unused]] AhciLifecycleLockScope
{
    AhciLifecycleLockScope() { sched::MutexLock(&g_ahci_lifecycle_lock); }
    ~AhciLifecycleLockScope() { sched::MutexUnlock(&g_ahci_lifecycle_lock); }
};

struct [[maybe_unused]] AhciLifecycleTryLockScope
{
    bool locked;
    AhciLifecycleTryLockScope() : locked(sched::MutexTryLock(&g_ahci_lifecycle_lock)) {}
    ~AhciLifecycleTryLockScope()
    {
        if (locked)
            sched::MutexUnlock(&g_ahci_lifecycle_lock);
    }
    bool Acquired() const { return locked; }
};

std::atomic<bool> g_in_teardown_hook{false};
std::atomic<u32> g_mmio_reads_during_teardown{0};

inline volatile u32& Reg(volatile u8* base, u64 off)
{
    if (g_in_teardown_hook.load(std::memory_order_acquire))
        g_mmio_reads_during_teardown.fetch_add(1u, std::memory_order_relaxed);
    return *reinterpret_cast<volatile u32*>(base + off);
}

bool AhciPollMmio(volatile u8* port, u64 reg_off, u32 mask, u32 match, u64, u32)
{
    if (reg_off == kPortRegCmd && match == 0u && (mask == kCmdCr || mask == kCmdFr))
    {
        if (g_cr_fr_stuck)
            return false;
        Reg(port, kPortRegCmd) &= ~mask;
        return true;
    }
    return (Reg(port, reg_off) & mask) == match;
}

void VolatileZero(void* p, u64 n)
{
    std::memset(p, 0, static_cast<std::size_t>(n));
}

void ClearPortSerrRw1c(volatile u8* port)
{
    Reg(port, kPortRegSerr) = 0u;
}

bool AhciPortVanished(volatile u8* port)
{
    return Reg(port, kPortRegSsts) == kMmioGone;
}

void AhciMarkGone(Port& p, const char*)
{
    __atomic_store_n(&p.online, false, __ATOMIC_RELEASE);
}

bool ControllerSupports64BitDma(u32)
{
    return true;
}
bool ControllerUsesMsi(u32)
{
    return false;
}
bool AhciDmaReachable(const Port&, mm::PhysAddr, u64)
{
    return true;
}
void SpinUpPortIfNeeded(volatile u8*, u32) {}
void SpinUpOfflinePort(volatile u8*) {}
const char* SignatureName(u32)
{
    return "other";
}
bool StartSataPort(const Port&)
{
    return true;
}
bool SignatureWorthWaiting(u32, u32, u32, u32 sig)
{
    return AhciSigIsSata(sig);
}
bool IdentifyDevice(Port& p)
{
    p.sector_size = 512u;
    p.sector_count = 2048u;
    p.physical_sector_size = 512u;
    return true;
}
void NamePort(Port& p, u32 idx)
{
    p.name[0] = 's';
    p.name[1] = static_cast<char>('0' + (idx % 10u));
    p.name[2] = '\0';
}
void EnableMmioAndBusMaster(pci::DeviceAddress) {}
// No engine is stuck here: test_storage_ahci_stuck_engine covers the reset.
bool HbaDmaCut(u32 ctrl_idx)
{
    return g_ctrls[ctrl_idx].dma_cut;
}
bool ResetHba(CachedCtrl&)
{
    return false;
}
void RecoverCutHba(u32) {}
bool AhciDmaAttach(CachedCtrl& cc, pci::DeviceAddress)
{
    cc.dma = g_fake_dma_dev;
    return true;
}
void AhciDmaDetach(CachedCtrl& cc)
{
    cc.dma = nullptr;
}
void TryBindControllerMsi(CachedCtrl&, u32) {}
void BuildCmd(Port&, u8, u64, u16, mm::PhysAddr, u32, bool, bool) {}
bool IssueSlot0(Port&, bool)
{
    g_cmds_issued.fetch_add(1u, std::memory_order_relaxed);
    return true;
}
bool DetachPortLocked(Port& p, const char*)
{
    __atomic_store_n(&p.online, false, __ATOMIC_RELEASE);
    return true;
}
bool DetachPortSlot(u32, const char*)
{
    return false;
}
bool ReattachPortSlot(u32)
{
    return false;
}
bool RecoverPortSlot(u32)
{
    return false;
}

// Pre-fix fallbacks (overridden by non-template verbatim definitions post-fix).
template <int = 0> void PortStop(volatile u8* port)
{
    Reg(port, kPortRegCmd) &= ~kCmdSt;
    (void)AhciPollMmio(port, kPortRegCmd, kCmdCr, 0, 500, 10000);
    Reg(port, kPortRegCmd) &= ~kCmdFre;
    (void)AhciPollMmio(port, kPortRegCmd, kCmdFr, 0, 500, 10000);
}

template <int = 0> void DisableControllerMsi(CachedCtrl& cc)
{
    if (cc.mmio != nullptr && Reg(cc.mmio, kHbaRegCap) != kMmioGone)
        Reg(cc.mmio, kHbaRegGhc) &= ~kGhcIe;
    if (cc.msi_cap_offset != 0u)
    {
        const u32 hdr = pci::PciConfigRead32(cc.addr, cc.msi_cap_offset);
        if (hdr != 0xFFFFFFFFu && (hdr & 0xFFu) == pci::kPciCapMsi)
        {
            const u16 msg_ctrl = static_cast<u16>(((hdr >> 16u) & 0xFFFFu) & ~0x1u);
            pci::PciConfigWrite32(cc.addr, cc.msi_cap_offset,
                                  (hdr & 0x0000FFFFu) | (static_cast<u32>(msg_ctrl) << 16u));
        }
    }
}

// clang-format off
#include "dpa_port_stop_new.inc"
#include "dpa_disable_msi_new.inc"
#include "dpa_disable_bme_verified.inc"
#include "dpa_next_cookie_gen.inc"
#include "dpa_ahci_chunked.inc"
#include "dpa_ahci_read.inc"
#include "dpa_ahci_write.inc"
#include "dpa_ahci_discard.inc"
// clang-format on

constexpr BlockOps kAhciOps = {
    &AhciBlockRead,
    &AhciBlockWrite,
    nullptr,
    &AhciBlockDiscard,
};

// clang-format off
#include "dpa_bringup_port.inc"
#include "dpa_bringup_controller.inc"
// clang-format on

} // namespace

// clang-format off
#include "dpa_ahci_teardown.inc"
#include "dpa_ahci_health_poll.inc"
#include "dpa_ahci_hotplug_poll.inc"
// clang-format on

} // namespace duetos::drivers::storage

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

void ResetAhciHarness(u64 bar5_size)
{
    g_bar5_size = bar5_size;
    g_bar5_buf.assign(static_cast<std::size_t>(bar5_size), 0u);
    g_pci_cmd = 0x0006u;
    g_msi_ctrl_reg = 0x00010005u;
    g_bme_sticky = false;
    g_msi_sticky = false;
    g_cr_fr_stuck = false;
    g_dma_frees.store(0u);
    g_freed_vectors.store(0u);
    g_cmds_issued.store(0u);
    g_unregister_calls.store(0u);
    g_last_registered_cookie = nullptr;
    g_on_unregister = nullptr;
    g_in_teardown_hook.store(false);
    g_mmio_reads_during_teardown.store(0u);
    for (u32 i = 0u; i < kMaxPorts; ++i)
        g_ports[i] = Port{};
    for (u32 c = 0u; c < kMaxControllers; ++c)
        g_ctrls[c] = CachedCtrl{};
    g_port_count = 0u;
    g_init_done = false;
    g_ahci_suspended = false;
}

void SeedValidHba(u32 num_ports_minus_1, u32 pi)
{
    const u32 cap = (1u << 31u) | (num_ports_minus_1 & 0x1Fu);
    const u32 vs = 0x00010301u;
    if (g_bar5_buf.size() >= 0x14u)
    {
        std::memcpy(g_bar5_buf.data() + 0x00u, &cap, 4u);
        std::memcpy(g_bar5_buf.data() + 0x0Cu, &pi, 4u);
        std::memcpy(g_bar5_buf.data() + 0x10u, &vs, 4u);
    }
    for (u32 p = 0u; p < 32u; ++p)
    {
        if ((pi & (1u << p)) == 0u)
            continue;
        const u64 base = 0x100u + static_cast<u64>(p) * 0x80u;
        if (base + 0x80u <= g_bar5_buf.size())
        {
            const u32 sig = kAhciSigSata;
            const u32 ssts = 0x103u;
            std::memcpy(g_bar5_buf.data() + base + kPortRegSig, &sig, 4u);
            std::memcpy(g_bar5_buf.data() + base + kPortRegSsts, &ssts, 4u);
        }
    }
}

// db:s16:00: IDENTIFY capacity > 2^48 must be rejected, and write/discard at
// LBA >= 2^48 must be rejected rather than truncating to LBA 0.
void TestLba48CapacityAndBoundsRejected()
{
    u16 words[kAhciIdentifyWords] = {};
    words[83] = 1u << 10u; // LBA48 supported
    // Set 64-bit sector count = (1ULL << 48) + 64ULL.
    words[100] = 64u;
    words[101] = 0u;
    words[102] = 0u;
    words[103] = 1u; // bit 48 set -> exceeds 48-bit command address space!
    AhciIdentifyGeometry geo{};
    EXPECT_FALSE(AhciParseIdentifyGeometry(words, &geo));
    EXPECT_FALSE(geo.valid);

    // Exact 2^48 limit is the maximum valid 48-bit sector count (LBAs 0..2^48-1).
    words[100] = 0u;
    words[103] = 1u;
    EXPECT_TRUE(AhciParseIdentifyGeometry(words, &geo));
    EXPECT_EQ(geo.sector_count, kAhciLba48Limit);

    // Runtime defense-in-depth in AhciBlockWrite / AhciBlockDiscard: even if a
    // port has sector_count > 2^48, an I/O at LBA 2^48 must be refused with 0
    // commands issued.
    ResetAhciHarness(0x400u);
    SeedValidHba(0u, 1u);
    duetos::drivers::pci::Device dev{};
    BringUpController(dev, 0u);
    EXPECT_EQ(g_port_count, 1u);
    void* const cookie = g_last_registered_cookie;
    g_ports[0].sector_count = kAhciLba48Limit + 64ULL;

    u8 buf[512] = {};
    g_cmds_issued.store(0u);
    EXPECT_EQ(AhciBlockWrite(cookie, kAhciLba48Limit, 1u, buf), -1);
    EXPECT_EQ(AhciBlockRead(cookie, kAhciLba48Limit, 1u, buf), -1);
    EXPECT_EQ(AhciBlockDiscard(cookie, kAhciLba48Limit, 1u), -1);
    EXPECT_EQ(g_cmds_issued.load(), 0u);
}

// db:s16:02 + gm:s16:01: AhciTeardown must NOT free scratch_dma when PortStop
// fails / hba_owns_slot0 is true and BME readback stays 1; must quarantine the
// MSI vector if neither MSI disable nor BME-off verified; must reset
// hba_owns_slot0.
void TestTeardownRetainsScratchWhenUnquiesced()
{
    ResetAhciHarness(0x400u);
    SeedValidHba(0u, 1u);
    duetos::drivers::pci::Device dev{};
    BringUpController(dev, 0u);
    g_init_done = true;
    EXPECT_EQ(g_port_count, 1u);

    g_ports[0].hba_owns_slot0 = true;
    Reg(g_ports[0].regs, kPortRegCmd) = kCmdSt | kCmdCr | kCmdFre | kCmdFr;
    g_ctrls[0].msi_cap_offset = 0x50u;
    g_ctrls[0].msi_vector = 0x51u;
    g_cr_fr_stuck = true;
    g_bme_sticky = true;
    g_msi_sticky = true;

    AhciTeardown();
    EXPECT_EQ(g_dma_frees.load(), 0u);
    EXPECT_EQ(g_freed_vectors.load(), 0u);
    EXPECT_FALSE(g_ports[0].hba_owns_slot0);

    // Single-sided failure A: PortStop stuck / hba_owns_slot0=true even though
    // BME clears -> scratch_dma MUST still be retained (two-proof rule).
    ResetAhciHarness(0x400u);
    SeedValidHba(0u, 1u);
    BringUpController(dev, 0u);
    g_init_done = true;
    g_ports[0].hba_owns_slot0 = true;
    Reg(g_ports[0].regs, kPortRegCmd) = kCmdSt | kCmdCr | kCmdFre | kCmdFr;
    g_cr_fr_stuck = true;
    AhciTeardown();
    EXPECT_EQ(g_dma_frees.load(), 0u);
    EXPECT_FALSE(g_ports[0].hba_owns_slot0);

    // Single-sided failure B: PortStop succeeds, MSI clears, but BME stays
    // stuck at 1 -> both scratch_dma and msi_vector MUST be retained.
    ResetAhciHarness(0x400u);
    SeedValidHba(0u, 1u);
    BringUpController(dev, 0u);
    g_init_done = true;
    g_ctrls[0].msi_cap_offset = 0x50u;
    g_ctrls[0].msi_vector = 0x53u;
    g_bme_sticky = true;
    AhciTeardown();
    EXPECT_EQ(g_dma_frees.load(), 0u);
    EXPECT_EQ(g_freed_vectors.load(), 0u);

    // Positive control: clean stop + verified BME clear frees both scratch_dma
    // and the MSI vector.
    ResetAhciHarness(0x400u);
    SeedValidHba(0u, 1u);
    BringUpController(dev, 0u);
    g_init_done = true;
    g_ctrls[0].msi_cap_offset = 0x50u;
    g_ctrls[0].msi_vector = 0x52u;
    AhciTeardown();
    EXPECT_EQ(g_dma_frees.load(), 1u);
    EXPECT_EQ(g_freed_vectors.load(), 1u);
}

// gm:s16:02: AhciHealthPoll and AhciHotplugPoll must skip cleanly while
// AhciTeardown holds g_ahci_lifecycle_lock, with zero mid-teardown MMIO reads
// and zero TSan races / null dereferences.
void TestPollsSerializeAgainstTeardown()
{
    ResetAhciHarness(0x400u);
    SeedValidHba(0u, 1u);
    duetos::drivers::pci::Device dev{};
    BringUpController(dev, 0u);
    g_init_done = true;

    // Deterministic mid-teardown check: pause inside BlockDeviceUnregister
    // (called during AhciTeardown Pass 2) and invoke both polls from a peer
    // thread. With g_ahci_lifecycle_lock, both try-lock and return immediately
    // with 0 MMIO reads.
    g_on_unregister = []()
    {
        g_in_teardown_hook.store(true, std::memory_order_release);
        std::thread poller(
            []()
            {
                AhciHealthPoll();
                AhciHotplugPoll();
            });
        poller.join();
        g_in_teardown_hook.store(false, std::memory_order_release);
    };

    AhciTeardown();
    EXPECT_EQ(g_unregister_calls.load(), 1u);
    EXPECT_EQ(g_mmio_reads_during_teardown.load(), 0u);
}

// gm:s16:05: undersized BAR5 (< header) rejected; CAP==0xFFFFFFFF rejected
// before writing GHC; port windows past bar5.size skipped with zero OOB MMIO.
void TestBar5BoundsAndMmioGoneBeforeGhcWrite()
{
    duetos::drivers::pci::Device dev{};

    // Case 1: BAR5 smaller than HBA header (0x10 bytes). ASan catches any OOB.
    ResetAhciHarness(0x10u);
    BringUpController(dev, 0u);
    EXPECT_FALSE(g_ctrls[0].active);
    EXPECT_EQ(g_port_count, 0u);

    // Case 2: CAP reads 0xFFFFFFFF (absent device) -> must NOT write GHC!
    ResetAhciHarness(0x200u);
    std::memset(g_bar5_buf.data(), 0xFF, g_bar5_buf.size());
    BringUpController(dev, 0u);
    u32 ghc_after = 0u;
    std::memcpy(&ghc_after, g_bar5_buf.data() + kHbaRegGhc, 4u);
    EXPECT_EQ(ghc_after, 0xFFFFFFFFu);
    EXPECT_FALSE(g_ctrls[0].active);

    // Case 3: BAR5 covers port 0 (0x100..0x17F) ONLY (size = 0x180), while CAP
    // and PI advertise 2 ports (bits 0 and 1). Port 0 comes up, port 1 MUST be
    // skipped without reading past 0x180 (ASan catches any OOB read!).
    ResetAhciHarness(0x180u);
    SeedValidHba(1u, 0x3u);
    BringUpController(dev, 0u);
    EXPECT_EQ(g_port_count, 1u);
    EXPECT_EQ(g_ports[0].port_idx, 0u);
}

// FL-block-raw-cookie-ahci: AHCI cookies must be value-encoded (slot, gen) so
// a cookie captured before teardown/detach is rejected after port re-bringup.
void TestStalePortCookieRejectedAfterRebringup()
{
    ResetAhciHarness(0x400u);
    SeedValidHba(0u, 1u);
    duetos::drivers::pci::Device dev{};
    BringUpController(dev, 0u);
    g_init_done = true;
    EXPECT_EQ(g_port_count, 1u);

    void* const cookie_first = g_last_registered_cookie;
    u8 buf[512] = {};
    EXPECT_EQ(AhciBlockRead(cookie_first, 0u, 1u, buf), 0);

    // Tear down and bring up a new disk in the same port slot 0.
    AhciTeardown();
    BringUpController(dev, 0u);
    g_init_done = true;
    EXPECT_EQ(g_port_count, 1u);
    void* const cookie_second = g_last_registered_cookie;

    EXPECT_NE(cookie_first, cookie_second);
    g_cmds_issued.store(0u);
    EXPECT_EQ(AhciBlockRead(cookie_first, 0u, 1u, buf), -1);
    EXPECT_EQ(AhciBlockWrite(cookie_first, 0u, 1u, buf), -1);
    EXPECT_EQ(AhciBlockDiscard(cookie_first, 0u, 1u), -1);
    EXPECT_EQ(g_cmds_issued.load(), 0u);

    // Fresh cookie still works cleanly.
    EXPECT_EQ(AhciBlockRead(cookie_second, 0u, 1u, buf), 0);
    EXPECT_EQ(g_cmds_issued.load(), 1u);
}

} // namespace

int main()
{
    TestLba48CapacityAndBoundsRejected();
    TestTeardownRetainsScratchWhenUnquiesced();
    TestPollsSerializeAgainstTeardown();
    TestStalePortCookieRejectedAfterRebringup();
    TestBar5BoundsAndMmioGoneBeforeGhcWrite();
    return ::duetos_host_test::finish_main("dp_ahci_hardening");
}
