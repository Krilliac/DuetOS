// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass findings C-S3 and C-S8 (AHCI part):
//
//   S3  After a slot-0 timeout or task-file error (PxIS.TFES), IssueSlot0 must
//       run the AHCI 1.3.1 sec 6.2.2.1 recovery before returning: clear
//       PxCMD.ST, wait for PxCMD.CR=0 (which also clears PxCI), clear
//       PxSERR/PxIS, COMRESET when BSY/DRQ stay set or CR will not clear,
//       and only then restart the port or take it offline. Before the fix the
//       port stayed online with ST=1 and PxCI bit 0 still set, so the next
//       command rewrote slot 0 while the HBA could still run the old one.
//   S8  The panic writer must DMA from a zeroed, sector-sized bounce buffer:
//       never bytes past the caller's payload.
//   Review r1: a ring-3 crash dump runs the panic writer in trap context with
//       IF=0. It only try-locks the port lock and skips the persist when the
//       lock is held: it must never block on it.
//   B21 (AHCI half): the panic writer is owned by its CPU. While it writes,
//       another CPU's IssueSlot0 on an MSI controller still sleeps on the
//       port IRQ, and in a real kernel panic (before the NMI halt) only the
//       writer's CPU skips p.irq_lock and the panic-only offline branch.
//       Before the fix one global flag switched every CPU to polling and, in
//       the panic window, to the lock bypass.
//
// IssueSlot0, the recovery helpers, BuildCmd, PortStart, AhciPollMmio,
// AhciPortVanished, ClearPortSerrRw1c, VolatileZero, PanicWriteChunked and the
// panic-writer owner functions (AhciPanicWriteBegin/End/OnThisCpu) are
// compiled verbatim from kernel/drivers/storage/ahci.cpp (host_kernel_function).
// PortComreset and DetachPortLocked are recording fakes. A fake HBA runs on
// every CpuPause: it tracks PxCMD.ST/CR/FRE/FR, executes the slot-0 command
// (DMA through the PRDT, identity-mapped), hangs it, or fails it with TFES.

#include "host_test_helper.h"

#include "drivers/pci/pci.h"
#include "drivers/storage/ahci.h"
#include "drivers/storage/block.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <cstring>
#include <vector>

namespace duetos::mm
{
using PhysAddr = u64;
constexpr u64 kPageSize = 4096;
PhysAddr VirtToPhys(const void* v)
{
    return reinterpret_cast<PhysAddr>(v);
}
} // namespace duetos::mm

namespace
{
int g_mutex_depth = 0;
int g_mutex_acquires = 0;
int g_irq_lock_acquires = 0;
bool g_panic_in_progress = false;
// A mutex another task holds: MutexLock on it would sleep in the kernel
// (counted in g_blocked_on_held); MutexTryLock fails.
const duetos::sched::Mutex* g_held_elsewhere = nullptr;
int g_blocked_on_held = 0;
// Sleeps on the port IRQ wait queue (IssueSlot0's MSI path).
int g_wait_blocks = 0;
} // namespace

namespace duetos::drivers::storage
{
void HbaTick(); // fake HBA step (defined below)
} // namespace duetos::drivers::storage

namespace duetos::sched
{
void MutexLock(Mutex* m)
{
    if (m == g_held_elsewhere)
        ++g_blocked_on_held;
    ++g_mutex_depth;
    ++g_mutex_acquires;
}
bool MutexTryLock(Mutex* m)
{
    if (m == g_held_elsewhere)
        return false;
    ++g_mutex_depth;
    ++g_mutex_acquires;
    return true;
}
void MutexUnlock(Mutex*)
{
    --g_mutex_depth;
}
// The MSI wait: time passes (the fake HBA steps) while the task sleeps.
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeout(WaitQueue*, const u64* sequence, u64 observed, u64)
{
    if (*sequence != observed)
        return WaitQueueBlockResult::SequenceChanged;
    ++g_wait_blocks;
    drivers::storage::HbaTick();
    return WaitQueueBlockResult::TimedOut;
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_irq_lock_acquires;
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::arch
{
void Cli() {}
void Sti() {}
// B21: the CPU the test pretends to run on (production: arch/x86_64/lapic.cpp).
duetos::u32 g_fake_apic_id = 0;
u32 LapicCurrentId()
{
    return g_fake_apic_id;
}
// Production: arch/x86_64/traps.cpp, set by core::Panic / the trap panic path
// before the NMI broadcast; never set by the ring-3 crash minidump path.
bool PanicInProgress()
{
    return g_panic_in_progress;
}
} // namespace duetos::arch

namespace duetos::drivers::storage
{
bool AhciNoDiskWriteEnabled()
{
    return false;
}

namespace
{
// ---- mirrored constants / types from ahci.cpp -----------------------------
constexpr u64 kPortRegIs = 0x10;
constexpr u64 kPortRegIe = 0x14;
constexpr u64 kPortRegCmd = 0x18;
constexpr u64 kPortRegTfd = 0x20;
constexpr u64 kPortRegSsts = 0x28;
constexpr u64 kPortRegSerr = 0x30;
constexpr u64 kPortRegCi = 0x38;
constexpr u32 kCmdSt = 1u << 0;
constexpr u32 kCmdFre = 1u << 4;
constexpr u32 kCmdFr = 1u << 14;
constexpr u32 kCmdCr = 1u << 15;
constexpr u32 kTfdBsy = 1u << 7;
constexpr u32 kTfdDrq = 1u << 3;
constexpr u32 kIsTfes = 1u << 30;
constexpr u32 kSstsDetReady = 0x3u;
constexpr u8 kFisH2dRegister = 0x27;
constexpr u8 kAtaCmdReadDmaExt = 0x25;
constexpr u8 kAtaCmdWriteDmaExt = 0x35;
constexpr u32 kPrdtIocBit = 1u << 31;
constexpr u64 kCmdListOffset = 0;
constexpr u64 kCmdTableOffset = 1280;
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
static_assert(sizeof(CmdHeader) == 32);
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
static_assert(sizeof(CmdTable) == 128 + sizeof(PrdtEntry));

struct Port
{
    volatile u8* regs;
    u32 port_idx;
    u32 ctrl_idx;
    mm::PhysAddr scratch_phys;
    u8* scratch_virt;
    u64 sector_count;
    u32 sector_size;
    u32 block_handle;
    bool online;
    bool detached;
    bool hba_owns_slot0;
    sched::Mutex lock;
    sync::SpinLock irq_lock;
    u64 irq_seq;
    u64 irq_backstop_hits;
    u32 irq_status_latched;
    sched::WaitQueue io_wait;
};

constinit bool g_panic_last_ok = false;
constinit u64 g_panic_last_bytes = 0;
[[maybe_unused]] constinit bool g_panic_last_busy = false; // DP-12 (production ahci.cpp)
constexpr u32 kPanicBounceBytes = 4096u;
static_assert(kPanicBounceBytes == mm::kPageSize, "panic bounce buffer is one page");
alignas(4096) constinit u8 g_panic_bounce[kPanicBounceBytes] = {};

// B21: production ahci.cpp keys the panic writer on its CPU's LAPIC id.
constexpr u32 kNoAhciPanicWriteCpu = 0xFFFFFFFFu;
constinit u32 g_ahci_panic_write_apic = kNoAhciPanicWriteCpu;
#include "asr_panic_write_on_cpu.inc"
#include "asr_panic_write_begin.inc"
#include "asr_panic_write_end.inc"
// Mirror of the production AhciPanicWriteScope (a struct cannot be extracted);
// both halves are the production functions.
struct AhciPanicWriteScope
{
    AhciPanicWriteScope() { AhciPanicWriteBegin(); }
    ~AhciPanicWriteScope() { AhciPanicWriteEnd(); }
};

// Pre-fix lock-bypass rule (HEAD: irq_lock skipped while any panic writer
// runs), used only when the production AhciPanicBypassLocks is absent from the
// source: a non-template function of the same name always wins overload
// resolution.
template <int = 0> bool AhciPanicBypassLocks()
{
    return g_ahci_panic_write_apic != kNoAhciPanicWriteCpu;
}
#include "asr_panic_bypass.inc"

// Mirror of the production PanicPortLockScope (review r1); the acquire
// decision itself is the production AhciPanicTakePortLock.
enum class PanicPortLock : u8
{
    Bypassed,
    Held,
    Busy,
};
// Pre-r1 rule (sleep on p.lock unless bypassed), used only when the
// production AhciPanicTakePortLock is absent from the source.
template <int = 0> PanicPortLock AhciPanicTakePortLock(sched::Mutex* m)
{
    if (AhciPanicBypassLocks())
        return PanicPortLock::Bypassed;
    sched::MutexLock(m);
    return PanicPortLock::Held;
}
#include "asr_panic_take_port_lock.inc"
struct PanicPortLockScope
{
    sched::Mutex* m;
    PanicPortLock take;
    explicit PanicPortLockScope(sched::Mutex& mu) : m(&mu), take(AhciPanicTakePortLock(&mu)) {}
    ~PanicPortLockScope()
    {
        if (take == PanicPortLock::Held)
            sched::MutexUnlock(m);
    }
    bool Acquired() const { return take != PanicPortLock::Busy; }
};

// Mirror of the pre-r1 production OptionalPortLockScope.
struct OptionalPortLockScope
{
    sched::Mutex* m;
    bool held;
    OptionalPortLockScope(sched::Mutex& mu, bool take) : m(&mu), held(take)
    {
        if (held)
            sched::MutexLock(m);
    }
    ~OptionalPortLockScope()
    {
        if (held)
            sched::MutexUnlock(m);
    }
};

// Register access with AHCI write semantics (the production `Reg` returns a
// plain volatile reference; this proxy supports the same expressions):
// PxIS / PxSERR are RW1C, PxCI is write-1-to-set, PxCMD.CR/FR are read-only.
volatile u32& Raw(volatile u8* base, u64 off)
{
    return *reinterpret_cast<volatile u32*>(base + off);
}
void HwWrite(volatile u8* base, u64 off, u32 v)
{
    volatile u32& r = Raw(base, off);
    if (off == kPortRegIs || off == kPortRegSerr)
        r = r & ~v;
    else if (off == kPortRegCi)
        r = r | v;
    else if (off == kPortRegCmd)
        r = (v & ~(kCmdCr | kCmdFr)) | (r & (kCmdCr | kCmdFr));
    else
        r = v;
}
struct RegRef
{
    volatile u8* base;
    u64 off;
    operator u32() const { return Raw(base, off); }
    RegRef& operator=(u32 v)
    {
        HwWrite(base, off, v);
        return *this;
    }
    RegRef& operator&=(u32 v)
    {
        HwWrite(base, off, static_cast<u32>(*this) & v);
        return *this;
    }
    RegRef& operator|=(u32 v)
    {
        HwWrite(base, off, static_cast<u32>(*this) | v);
        return *this;
    }
};
RegRef Reg(volatile u8* base, u64 off)
{
    return RegRef{base, off};
}
void CpuPause()
{
    HbaTick();
}
bool ControllerSupports64BitDma(u32)
{
    return true;
}
bool g_msi = false; // B21 case: the controller has single-MSI active
bool ControllerUsesMsi(u32)
{
    return g_msi;
}
bool AhciHpetOnline()
{
    return false;
}
u64 AhciHpetDeadlineMs(u64)
{
    return 0;
}
bool AhciHpetDeadlinePassed(u64)
{
    return true;
}

// ---- recording fakes --------------------------------------------------------
int g_comresets = 0;
int g_detaches = 0;
bool g_comreset_frees_engine = true;
bool PortComreset(volatile u8* port);
bool DetachPortLocked(Port& p, const char*)
{
    ++g_detaches;
    __atomic_store_n(&p.online, false, __ATOMIC_SEQ_CST);
    p.block_handle = kBlockHandleInvalid;
    p.detached = true;
    return true;
}

// Clearing PCI bus mastering is the last way to stop an HBA whose engine will
// not halt from writing into a buffer the caller is about to reuse.
struct CachedCtrl
{
    pci::DeviceAddress addr;
    volatile u8* mmio;
    bool dma_cut;
};
CachedCtrl g_ctrls[4] = {};
constexpr u64 kHbaRegGhc = 0x04;
constexpr u32 kGhcHr = 1u << 0;
Port g_ports[3] = {};
u32 g_port_count = 0;
sync::SpinLock g_ahci_bme_lock = {};
int g_bus_master_offs = 0;
bool DisableControllerBusMasterVerified(pci::DeviceAddress)
{
    ++g_bus_master_offs;
    return true;
}

#include "asr_poll_mmio.inc"
#include "asr_clear_serr.inc"
#include "asr_port_vanished.inc"
#include "asr_volatile_zero.inc"
#include "asr_port_start.inc"
enum class Slot0Recovery : u8
{
    Restarted,
    Stopped,
    Stuck,
};
#include "asr_slot0_recover.inc"
int g_bus_master_ons = 0;
void EnableMmioAndBusMaster(pci::DeviceAddress)
{
    ++g_bus_master_ons;
}
#include "storage_io_slot0_names_caller.inc"
#include "storage_io_stop_stuck_hba.inc"
#include "storage_io_hba_dma_cut.inc"
#include "storage_io_enable_bme.inc"
#include "asr_slot0_failed.inc"
#include "asr_issue_slot0.inc"
#include "asr_build_cmd.inc"
// DP-20: production PanicWriteChunked refuses a bounce page the HBA's DMA
// domain does not map. This fixture models no IOMMU: every page is reachable.
bool AhciDmaReachable(const Port&, mm::PhysAddr, u64)
{
    return true;
}
#include "asr_panic_write_chunked.inc"
} // namespace

// ---- fake HBA ---------------------------------------------------------------
enum class HbaMode
{
    Normal,    // execute the slot-0 command
    Hang,      // never complete; device BSY
    TfesClean, // fail with TFES, device idle afterwards (e.g. media error)
    TfesBusy,  // fail with TFES, device stays BSY
};

struct Hba
{
    HbaMode mode = HbaMode::Normal;
    bool cr_stops = true; // ST=0 -> CR=0 (and PxCI cleared)
    bool fr_stops = true;
    int st_clears_with_ci = 0; // ST observed cleared while PxCI bit 0 was set
    bool ci_seen_set_prev = false;
    bool st_prev = true;
    int executed = 0;
    std::vector<u8> media;
    u32 ss = 512;
    std::vector<u32> prdt_bytes;
    std::vector<u64> prdt_addrs;
};

Hba g_hba;
// B21: the panic-writer owner the HBA saw while it executed a command.
u32 g_owner_seen_by_hba = kNoAhciPanicWriteCpu;
alignas(4096) u8 g_regs[0x80];
alignas(4096) u8 g_scratch[4096];
Port g_port;

namespace
{
bool PortComreset(volatile u8* port)
{
    ++g_comresets;
    // Real PortComreset: PortStop (ST=0, FRE=0) then DET cycling.
    Reg(port, kPortRegCmd) &= ~(kCmdSt | kCmdFre);
    HbaTick();
    if (g_comreset_frees_engine)
    {
        Raw(port, kPortRegCmd) = Raw(port, kPortRegCmd) & ~(kCmdCr | kCmdFr);
        Raw(port, kPortRegCi) = 0u;
        Raw(port, kPortRegTfd) = 0x50u; // DRDY|DSC, not busy
        g_hba.mode = HbaMode::Normal;
    }
    Raw(port, kPortRegSsts) = kSstsDetReady | (1u << 8);
    return true;
}
} // namespace

void Execute()
{
    auto* hdr = reinterpret_cast<CmdHeader*>(g_scratch + kCmdListOffset);
    const u64 tbl_addr = hdr[0].ctba | (static_cast<u64>(hdr[0].ctbau) << 32u);
    auto* tbl = reinterpret_cast<CmdTable*>(tbl_addr);
    const u64 buf = tbl->prdt[0].dba | (static_cast<u64>(tbl->prdt[0].dbau) << 32u);
    const u32 bytes = (tbl->prdt[0].dbc & 0x3FFFFFu) + 1u;
    const u64 lba = static_cast<u64>(tbl->cfis.lba0) | (static_cast<u64>(tbl->cfis.lba1) << 8u) |
                    (static_cast<u64>(tbl->cfis.lba2) << 16u) | (static_cast<u64>(tbl->cfis.lba3) << 24u) |
                    (static_cast<u64>(tbl->cfis.lba4) << 32u) | (static_cast<u64>(tbl->cfis.lba5) << 40u);
    if (hdr[0].prdtl == 1u)
    {
        g_hba.prdt_bytes.push_back(bytes);
        g_hba.prdt_addrs.push_back(buf);
        if (lba * g_hba.ss + bytes <= g_hba.media.size())
        {
            if (tbl->cfis.command == kAtaCmdWriteDmaExt)
                std::memcpy(g_hba.media.data() + lba * g_hba.ss, reinterpret_cast<const void*>(buf), bytes);
            else if (tbl->cfis.command == kAtaCmdReadDmaExt)
                std::memcpy(reinterpret_cast<void*>(buf), g_hba.media.data() + lba * g_hba.ss, bytes);
        }
    }
    ++g_hba.executed;
}

void HbaTick()
{
    if (g_ahci_panic_write_apic != kNoAhciPanicWriteCpu)
        g_owner_seen_by_hba = g_ahci_panic_write_apic;
    volatile u8* port = g_regs;
    u32 cmd = Raw(port, kPortRegCmd);
    const bool st = (cmd & kCmdSt) != 0u;
    const bool ci_set = (Raw(port, kPortRegCi) & 1u) != 0u;
    if (g_hba.st_prev && !st && g_hba.ci_seen_set_prev)
        ++g_hba.st_clears_with_ci;
    g_hba.st_prev = st;
    if (st)
        cmd |= kCmdCr;
    else if (g_hba.cr_stops)
    {
        cmd &= ~kCmdCr;
        Raw(port, kPortRegCi) = 0u; // AHCI 1.3.1 sec 3.3.14: ST 1->0 clears PxCI
    }
    if ((cmd & kCmdFre) != 0u)
        cmd |= kCmdFr;
    else if (g_hba.fr_stops)
        cmd &= ~kCmdFr;
    Raw(port, kPortRegCmd) = cmd;

    if (st && (Raw(port, kPortRegCi) & 1u) != 0u)
    {
        switch (g_hba.mode)
        {
        case HbaMode::Normal:
            Execute();
            Raw(port, kPortRegCi) = 0u;
            break;
        case HbaMode::Hang:
            Raw(port, kPortRegTfd) = kTfdBsy;
            break;
        case HbaMode::TfesClean:
            Raw(port, kPortRegTfd) = 0x41u; // ERR|DRDY, not busy
            Raw(port, kPortRegIs) = Raw(port, kPortRegIs) | kIsTfes;
            Raw(port, kPortRegSerr) = 1u << 1; // a recovered error bit
            break;
        case HbaMode::TfesBusy:
            Raw(port, kPortRegTfd) = kTfdBsy | 0x01u;
            Raw(port, kPortRegIs) = Raw(port, kPortRegIs) | kIsTfes;
            break;
        }
    }
    g_hba.ci_seen_set_prev = (Raw(port, kPortRegCi) & 1u) != 0u || ci_set;
}

// The pre-fix IssueSlot0 calls none of the recovery callees; reference them so
// the test also compiles (and fails behaviourally) against the pre-fix source.
[[maybe_unused]] void ReferenceRecoveryCallees()
{
    (void)&PortStart;
    (void)&AhciPortVanished;
    (void)&PortComreset;
    (void)&DetachPortLocked;
    (void)g_panic_bounce[0];
}

bool TIssue(Port& p)
{
    return IssueSlot0(p, /*allow_irq=*/true);
}
void TBuildWrite(Port& p, u64 lba, u16 sectors, void* buf, u32 bytes)
{
    BuildCmd(p, kAtaCmdWriteDmaExt, lba, sectors, mm::VirtToPhys(buf), bytes, /*dir_write=*/true);
}
u64 TPanic(Port& p, u64 base, const u8* bytes, u64 len)
{
    return PanicWriteChunked(p, base, bytes, len, base, base + 4096u);
}
} // namespace duetos::drivers::storage

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

alignas(4096) u8 g_data[4096];

void Setup(u32 ss, HbaMode mode)
{
    std::memset(g_regs, 0, sizeof(g_regs));
    std::memset(g_scratch, 0, sizeof(g_scratch));
    g_hba = Hba{};
    g_hba.mode = mode;
    g_hba.ss = ss;
    g_hba.media.assign(static_cast<size_t>(512u) * ss, 0);
    g_comresets = 0;
    g_detaches = 0;
    g_comreset_frees_engine = true;
    g_ahci_panic_write_apic = kNoAhciPanicWriteCpu;
    g_owner_seen_by_hba = kNoAhciPanicWriteCpu;
    arch::g_fake_apic_id = 0;
    g_msi = false;
    g_wait_blocks = 0;
    g_held_elsewhere = nullptr;
    g_blocked_on_held = 0;
    std::memset(static_cast<void*>(&g_port), 0, sizeof(g_port));
    g_port.regs = g_regs;
    g_port.scratch_virt = g_scratch;
    g_port.scratch_phys = mm::VirtToPhys(g_scratch);
    g_port.sector_size = ss;
    g_port.sector_count = 1u << 20;
    g_port.block_handle = 1;
    g_port.online = true;
    Raw(g_regs, kPortRegSsts) = kSstsDetReady | (1u << 8);
    Raw(g_regs, kPortRegTfd) = 0x50u;
    Raw(g_regs, kPortRegIe) = 0x40000025u;
    Raw(g_regs, kPortRegCmd) = kCmdSt | kCmdFre | kCmdCr | kCmdFr;
    for (u32 i = 0; i < sizeof(g_data); ++i)
        g_data[i] = static_cast<u8>(i * 3u + 1u);
}

u32 CmdReg()
{
    return Raw(g_regs, kPortRegCmd);
}

// S3: timeout with the device hung BSY. Recovery stops the engine (ST=0,
// CR=0, PxCI cleared), COMRESETs the busy device and closes admission.
void TestTimeoutStopsEngineAndClosesAdmission()
{
    Setup(512, HbaMode::Hang);
    TBuildWrite(g_port, 10, 1, g_data, 512);
    EXPECT_FALSE(TIssue(g_port));
    EXPECT_EQ(g_hba.st_clears_with_ci, 1);       // ST cleared while slot 0 was outstanding
    EXPECT_EQ(Raw(g_regs, kPortRegCi) & 1u, 0u); // HBA no longer owns slot 0
    EXPECT_EQ(CmdReg() & kCmdCr, 0u);            // engine idle
    EXPECT_EQ(g_comresets, 1);                   // BSY stuck -> COMRESET
    EXPECT_EQ(g_detaches, 1);                    // admission closed
    EXPECT_FALSE(__atomic_load_n(&g_port.online, __ATOMIC_ACQUIRE));
    EXPECT_FALSE(g_port.hba_owns_slot0);
    EXPECT_EQ(g_hba.executed, 0);
}

// S3: TFES with the device idle (a media error). In-place recovery: ST
// cycled, PxSERR/PxIS cleared, port restarted and still online; the next
// command on slot 0 runs normally.
void TestTfesRecoversInPlace()
{
    Setup(512, HbaMode::TfesClean);
    TBuildWrite(g_port, 10, 1, g_data, 512);
    EXPECT_FALSE(TIssue(g_port));
    EXPECT_EQ(g_hba.st_clears_with_ci, 1);
    EXPECT_EQ(Raw(g_regs, kPortRegCi) & 1u, 0u);
    EXPECT_EQ(Raw(g_regs, kPortRegIs) & kIsTfes, 0u);
    EXPECT_EQ(Raw(g_regs, kPortRegSerr), 0u);
    EXPECT_NE(CmdReg() & kCmdSt, 0u); // restarted
    EXPECT_EQ(Raw(g_regs, kPortRegIe), 0x40000025u);
    EXPECT_EQ(g_comresets, 0);
    EXPECT_EQ(g_detaches, 0);
    EXPECT_EQ(g_bus_master_offs, 0); // the other ports of the HBA keep working
    EXPECT_TRUE(__atomic_load_n(&g_port.online, __ATOMIC_ACQUIRE));

    g_hba.mode = HbaMode::Normal;
    TBuildWrite(g_port, 11, 1, g_data, 512);
    EXPECT_TRUE(TIssue(g_port));
    EXPECT_EQ(std::memcmp(g_hba.media.data() + 11u * 512u, g_data, 512), 0);
}

// S3: TFES with the device left BSY: COMRESET, then the port goes offline
// for re-enumeration (the reset device needs a fresh IDENTIFY).
void TestTfesBusyComresetsAndDetaches()
{
    Setup(512, HbaMode::TfesBusy);
    TBuildWrite(g_port, 10, 1, g_data, 512);
    EXPECT_FALSE(TIssue(g_port));
    EXPECT_EQ(g_hba.st_clears_with_ci, 1);
    EXPECT_EQ(Raw(g_regs, kPortRegCi) & 1u, 0u);
    EXPECT_EQ(g_comresets, 1);
    EXPECT_EQ(g_detaches, 1);
    EXPECT_FALSE(__atomic_load_n(&g_port.online, __ATOMIC_ACQUIRE));
}

// S3: the engine never stops (CR stays set even after COMRESET): the port is
// taken offline and slot 0 / the scratch page are marked HBA-owned.
void TestStuckEngineMarksSlotOwned()
{
    Setup(512, HbaMode::Hang);
    g_hba.cr_stops = false;
    g_comreset_frees_engine = false;
    TBuildWrite(g_port, 10, 1, g_data, 512);
    g_bus_master_offs = 0;
    // Two other ports: one on the same HBA, one on another.
    g_ports[0] = Port{};
    g_ports[0].ctrl_idx = g_port.ctrl_idx;
    g_ports[0].online = true;
    g_ports[1] = Port{};
    g_ports[1].ctrl_idx = g_port.ctrl_idx + 1u;
    g_ports[1].online = true;
    g_port_count = 2u;
    EXPECT_FALSE(TIssue(g_port));
    EXPECT_FALSE(g_ports[0].online); // cannot DMA any more: fail its requests at once
    EXPECT_TRUE(g_ports[1].online);
    g_port_count = 0u;
    EXPECT_EQ(g_comresets, 1);
    EXPECT_TRUE(g_port.hba_owns_slot0);
    // Bus mastering is off before the caller gets its buffer back.
    EXPECT_EQ(g_bus_master_offs, 1);
    EXPECT_FALSE(__atomic_load_n(&g_port.online, __ATOMIC_ACQUIRE));
    EXPECT_EQ(g_detaches, 1);
}

// Bus mastering comes back only once the stuck engine is seen stopped.
void TestBusMasterStaysOffWhileStuck()
{
    Setup(512, HbaMode::Hang);
    g_ports[0] = Port{};
    g_ports[0].regs = g_regs;
    g_ports[0].hba_owns_slot0 = true;
    g_port_count = 1u;
    alignas(4) static u8 hba[0x40] = {};
    g_ctrls[0].mmio = hba;
    g_ctrls[0].dma_cut = true;
    g_bus_master_ons = 0;
    Raw(g_regs, kPortRegCmd) = Raw(g_regs, kPortRegCmd) | kCmdCr;
    g_hba.cr_stops = false;
    EXPECT_FALSE(EnableBusMasterUnlessStuck(0u));
    EXPECT_EQ(g_bus_master_ons, 0);
    EXPECT_TRUE(EnableBusMasterUnlessStuck(1u)); // another HBA is not affected
    EXPECT_EQ(g_bus_master_ons, 1);
    g_hba.cr_stops = true;
    Raw(g_regs, kPortRegCmd) = Raw(g_regs, kPortRegCmd) & ~(kCmdCr | kCmdSt);
    EXPECT_TRUE(EnableBusMasterUnlessStuck(0u));
    EXPECT_EQ(g_bus_master_ons, 2);
    g_port_count = 0u;
}

// S8: the panic writer persists exactly `len` payload bytes and zero-fills
// the rest of the last sector; every DMA goes through one page-aligned page.
void PanicCase(u32 ss)
{
    Setup(ss, HbaMode::Normal);
    constexpr u64 kLen = 16u + 1024u * 128u;  // full fix journal: 131,088 B
    std::vector<u8> src(kLen + 8192u, 0xA5u); // guard bytes after the payload
    for (u64 i = 0; i < kLen; ++i)
        src[i] = static_cast<u8>(((i * 13u + 5u) & 0xFFu) | 1u);
    const u64 base = 100u;
    g_hba.media.assign(static_cast<size_t>(base + 300u) * ss, 0);
    const u64 written = TPanic(g_port, base, src.data(), kLen);
    EXPECT_EQ(written, kLen);
    EXPECT_TRUE(g_panic_last_ok);
    const u64 sectors = (kLen + ss - 1u) / ss;
    const u8* media = g_hba.media.data() + base * ss;
    EXPECT_EQ(std::memcmp(media, src.data(), kLen), 0);
    u64 leaked = 0;
    for (u64 i = kLen; i < sectors * ss; ++i)
        if (media[i] != 0u)
            ++leaked;
    EXPECT_EQ(leaked, 0u);
    bool page_bounded = !g_hba.prdt_bytes.empty();
    for (size_t i = 0; i < g_hba.prdt_bytes.size(); ++i)
    {
        if (g_hba.prdt_bytes[i] > 4096u || (g_hba.prdt_addrs[i] & 0xFFFu) != 0u)
            page_bounded = false;
    }
    EXPECT_TRUE(page_bounded);
}

void TestPanicWriterNoOverread512()
{
    PanicCase(512);
}
void TestPanicWriterNoOverread4096()
{
    PanicCase(4096);
}

// B21: a ring-3 crash minidump runs the panic writer on a live system. It must
// serialise on the port lock (slot 0 / command table are shared with live
// I/O) and keep taking p.irq_lock in IssueSlot0.
void TestRing3MinidumpWriteTakesPortLock()
{
    Setup(512, HbaMode::Normal);
    g_panic_in_progress = false;
    std::vector<u8> src(1024u, 0x5Au); // whole sectors: independent of S8
    g_mutex_acquires = 0;
    g_irq_lock_acquires = 0;
    EXPECT_EQ(TPanic(g_port, 100u, src.data(), src.size()), 1024u);
    EXPECT_EQ(g_mutex_acquires, 1);
    EXPECT_TRUE(g_irq_lock_acquires >= 1);
    EXPECT_EQ(g_mutex_depth, 0);
}

// A real kernel panic keeps the bypass: no port lock, no irq_lock.
void TestRealPanicWriteBypassesPortLock()
{
    Setup(512, HbaMode::Normal);
    g_panic_in_progress = true;
    std::vector<u8> src(1024u, 0x5Au); // whole sectors: independent of S8
    g_mutex_acquires = 0;
    g_irq_lock_acquires = 0;
    EXPECT_EQ(TPanic(g_port, 100u, src.data(), src.size()), 1024u);
    EXPECT_EQ(g_mutex_acquires, 0);
    EXPECT_EQ(g_irq_lock_acquires, 0);
    g_panic_in_progress = false;
}

// Review r1: the port lock is held by live I/O when a ring-3 crash dump runs
// (trap context, IF=0). The writer skips the persist without blocking on the
// lock and without touching slot 0.
void TestRing3DumpSkipsPersistWhenPortBusy()
{
    Setup(512, HbaMode::Normal);
    g_panic_in_progress = false;
    g_held_elsewhere = &g_port.lock;
    std::vector<u8> src(1024u, 0x5Au);
    g_mutex_acquires = 0;
    EXPECT_EQ(TPanic(g_port, 100u, src.data(), src.size()), 0u);
    EXPECT_FALSE(g_panic_last_ok);
    EXPECT_EQ(g_blocked_on_held, 0);
    EXPECT_EQ(g_mutex_acquires, 0);
    EXPECT_EQ(Raw(g_regs, kPortRegCi), 0u);
    EXPECT_TRUE(g_hba.prdt_bytes.empty());
    EXPECT_EQ(g_mutex_depth, 0);
    EXPECT_TRUE(g_port.online);
}

// B21 (AHCI half): a ring-3 crash dump writing on CPU 0 must not change how
// CPU 1's live I/O waits (MSI sleep, not a busy poll) or, in the real-panic
// window before the NMI halt, locks and recovers (only the writer's CPU skips
// p.irq_lock and takes the panic-only offline branch of Slot0FailedLocked).
void TestB21AhciPanicWriterIsPerCpu()
{
    Setup(512, HbaMode::Normal);
    g_msi = true;
    g_panic_in_progress = false;
    arch::g_fake_apic_id = 0u;
    AhciPanicWriteBegin(); // CPU 0 owns the panic writer
    EXPECT_EQ(g_ahci_panic_write_apic, 0u);

    arch::g_fake_apic_id = 1u;
    g_wait_blocks = 0;
    TBuildWrite(g_port, 10, 1, g_data, 512);
    EXPECT_TRUE(TIssue(g_port));
    EXPECT_TRUE(g_wait_blocks > 0); // CPU 1 still sleeps on the port IRQ

    // The writer's own CPU polls: it runs in trap context and must not sleep.
    arch::g_fake_apic_id = 0u;
    g_wait_blocks = 0;
    TBuildWrite(g_port, 11, 1, g_data, 512);
    EXPECT_TRUE(TIssue(g_port));
    EXPECT_EQ(g_wait_blocks, 0);

    // Real panic window (peers not halted yet): CPU 1 still takes irq_lock...
    g_panic_in_progress = true;
    arch::g_fake_apic_id = 1u;
    g_irq_lock_acquires = 0;
    TBuildWrite(g_port, 12, 1, g_data, 512);
    EXPECT_TRUE(TIssue(g_port));
    EXPECT_TRUE(g_irq_lock_acquires >= 1);
    // ...and a slot-0 failure on CPU 1 is detached through the normal path,
    // not the panic-only "offline, no detach" branch.
    g_hba.mode = HbaMode::TfesBusy;
    TBuildWrite(g_port, 13, 1, g_data, 512);
    EXPECT_FALSE(TIssue(g_port));
    EXPECT_EQ(g_detaches, 1);
    EXPECT_FALSE(__atomic_load_n(&g_port.online, __ATOMIC_ACQUIRE));

    // ...while the writer's CPU bypasses irq_lock.
    Setup(512, HbaMode::Normal);
    g_msi = true;
    g_panic_in_progress = true;
    arch::g_fake_apic_id = 0u;
    AhciPanicWriteBegin();
    g_irq_lock_acquires = 0;
    TBuildWrite(g_port, 14, 1, g_data, 512);
    EXPECT_TRUE(TIssue(g_port));
    EXPECT_EQ(g_irq_lock_acquires, 0);

    AhciPanicWriteEnd();
    EXPECT_EQ(g_ahci_panic_write_apic, kNoAhciPanicWriteCpu);
    g_panic_in_progress = false;
    EXPECT_EQ(g_mutex_depth, 0);
}

// B21: the production PanicWriteChunked publishes the writing CPU as owner for
// the whole write and clears it on return (no stale owner keeps polling or
// refusing anything afterwards).
void TestB21PanicWriteScopeOwnsWriterCpu()
{
    Setup(512, HbaMode::Normal);
    g_panic_in_progress = false;
    arch::g_fake_apic_id = 3u;
    std::vector<u8> src(1024u, 0x5Au);
    EXPECT_EQ(TPanic(g_port, 100u, src.data(), src.size()), 1024u);
    EXPECT_EQ(g_owner_seen_by_hba, 3u);
    EXPECT_EQ(g_ahci_panic_write_apic, kNoAhciPanicWriteCpu);

    // The busy-port skip path clears it too.
    Setup(512, HbaMode::Normal);
    arch::g_fake_apic_id = 2u;
    g_held_elsewhere = &g_port.lock;
    EXPECT_EQ(TPanic(g_port, 100u, src.data(), src.size()), 0u);
    EXPECT_EQ(g_ahci_panic_write_apic, kNoAhciPanicWriteCpu);
}
} // namespace

int main()
{
    TestTimeoutStopsEngineAndClosesAdmission();
    TestTfesRecoversInPlace();
    TestTfesBusyComresetsAndDetaches();
    TestStuckEngineMarksSlotOwned();
    TestBusMasterStaysOffWhileStuck();
    TestPanicWriterNoOverread512();
    TestPanicWriterNoOverread4096();
    TestRing3MinidumpWriteTakesPortLock();
    TestRealPanicWriteBypassesPortLock();
    TestRing3DumpSkipsPersistWhenPortBusy();
    TestB21AhciPanicWriterIsPerCpu();
    TestB21PanicWriteScopeOwnsWriterCpu();
    return ::duetos_host_test::finish_main("storage_ahci_slot0_recovery_deep");
}
