/*
 * DuetOS — AHCI / SATA storage driver: implementation.
 *
 * Companion to ahci.h — real-hardware AHCI 1.3.1 / ACS-4 support:
 *   - Multi-HBA discovery (up to 4 controllers, 32 ports total)
 *   - 64-bit ABAR (BAR5) + CAP.S64A DMA address enforcement
 *   - Staggered spin-up (CAP.SSS + PxCMD.SUD / PxCMD.POD + ICC=Active)
 *   - PxSERR RW1C error clearing across spin-up, bring-up, I/O, and TFES
 *   - ATA IDENTIFY 512n / 512e / 4Kn native 4 KiB logical sector support
 *   - Optional single-MSI interrupt completion path alongside polling fallback
 *   - Fail-closed `no-disk-write=1` write/discard/panic-dump protection
 */

#include "drivers/storage/ahci.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "arch/x86_64/traps.h"
#include "core/boot_safety_policy.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "diag/fma/ereport.h"
#include "diag/kdbg.h"
#include "drivers/iommu/iommu.h"
#include "drivers/pci/pci.h"
#include "drivers/storage/block.h"
#include "fs/gpt.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/zone.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/wrap_arith.h"

namespace duetos::drivers::storage
{

namespace
{

// ---------------------------------------------------------------
// AHCI spec constants (Serial ATA AHCI 1.3.1 §3, ACS-4).
// ---------------------------------------------------------------

constexpr u64 kHbaRegCap = 0x00;
constexpr u64 kHbaRegGhc = 0x04;
constexpr u64 kHbaRegIs = 0x08;
constexpr u64 kHbaRegPi = 0x0C;
constexpr u64 kHbaRegVs = 0x10;
constexpr u64 kHbaPortsBase = 0x100;
constexpr u64 kHbaPortStride = 0x80;

constexpr u32 kGhcHr = 1u << 0;  // HBA Reset (reads 1 until the reset is done)
constexpr u32 kGhcIe = 1u << 1;  // Global Interrupt Enable
constexpr u32 kGhcAe = 1u << 31; // AHCI Enable

constexpr u64 kPortRegClb = 0x00;
constexpr u64 kPortRegClbu = 0x04;
constexpr u64 kPortRegFb = 0x08;
constexpr u64 kPortRegFbu = 0x0C;
constexpr u64 kPortRegIs = 0x10;
constexpr u64 kPortRegIe = 0x14;
constexpr u64 kPortRegCmd = 0x18;
constexpr u64 kPortRegTfd = 0x20;
constexpr u64 kPortRegSig = 0x24;
constexpr u64 kPortRegSsts = 0x28;
constexpr u64 kPortRegSctl = 0x2C;
constexpr u64 kPortRegSerr = 0x30;
constexpr u64 kPortRegSact = 0x34;
constexpr u64 kPortRegCi = 0x38;

constexpr u32 kCmdSt = 1u << 0;         // Start
constexpr u32 kCmdSud = 1u << 1;        // Spin-Up Device
constexpr u32 kCmdPod = 1u << 2;        // Power On Device
constexpr u32 kCmdFre = 1u << 4;        // FIS Receive Enable
constexpr u32 kCmdFr = 1u << 14;        // FIS Receive Running
constexpr u32 kCmdCr = 1u << 15;        // Command List Running
constexpr u32 kCmdIccMask = 0xFu << 28; // Interface Communication Control
constexpr u32 kCmdIccActive = 1u << 28; // Active state

constexpr u32 kTfdBsy = 1u << 7;
constexpr u32 kTfdDrq = 1u << 3;

constexpr u32 kIsTfes = 1u << 30; // Task File Error Status

// Port Interrupt Enable mask for single-MSI completion wakeups.
constexpr u32 kPortIeDhr = 1u << 0;   // Device to Host Register FIS
constexpr u32 kPortIeDs = 1u << 2;    // DMA Setup FIS
constexpr u32 kPortIeDps = 1u << 5;   // Descriptor Processed
constexpr u32 kPortIeTfee = 1u << 30; // Task File Error Enable
constexpr u32 kPortIeMask = kPortIeDhr | kPortIeDs | kPortIeDps | kPortIeTfee;

constexpr u32 kAhciSigSata = 0x00000101u;
constexpr u32 kAhciSigAtapi = 0xEB140101u;
constexpr u32 kSstsDetPresentNoPhy = 0x1u;
constexpr u32 kSstsDetReady = 0x3u;

constexpr u8 kPciClassMassStorage = 0x01;
constexpr u8 kPciSubclassSata = 0x06;
constexpr u8 kPciProgIfAhci = 0x01;

constexpr u8 kFisH2dRegister = 0x27;

constexpr u8 kAtaCmdIdentify = 0xEC;
constexpr u8 kAtaCmdReadDmaExt = 0x25;
constexpr u8 kAtaCmdWriteDmaExt = 0x35;
constexpr u8 kAtaCmdFlushCacheExt = 0xEA;
constexpr u8 kAtaCmdDataSetManagement = 0x06;
// ACS STANDBY IMMEDIATE: the drive commits its write cache, parks the
// heads and spins down. Not a media write, so it is allowed under
// no-disk-write.
constexpr u8 kAtaCmdStandbyImmediate = 0xE0;
constexpr u8 kAtaDsmFeatureTrim = 0x01;
constexpr u16 kAtaDsmRangeBytes = 8;

constexpr u32 kAtaIdentifyBytes = 512u;  // IDENTIFY payload is always 512 B
constexpr u32 kAtaDsmSectorBytes = 512u; // DSM TRIM range block is always 512 B
constexpr u32 kPrdtMaxBytes = 0x400000u; // 4 MiB AHCI PRDT single-entry limit
// Every command AhciTransferChunked issues fits one PRDT entry.
static_assert(kAhciMaxXferBytes <= kPrdtMaxBytes, "AHCI chunk exceeds one PRDT entry");
static_assert(AhciMaxSectorsPerXfer(kAhciMaxSectorBytes) != 0u, "AHCI byte cap is below one sector");
constexpr u32 kPrdtIocBit = 1u << 31;

constexpr u64 kCmdListOffset = 0;     // bytes 0..1023   (1 KiB)
constexpr u64 kFisOffset = 1024;      // bytes 1024..1279 (256 B, 256-aligned)
constexpr u64 kCmdTableOffset = 1280; // bytes 1280..1535 (256 B, 128-aligned)
constexpr u64 kIdentOffset = 1536;    // bytes 1536..2047 (512 B IDENTIFY / TRIM scratch)

constexpr u64 kMaxPorts = 32;
constexpr u64 kMaxControllers = 4;

// ---------------------------------------------------------------
// On-wire structures. Packed / fixed-size.
// ---------------------------------------------------------------

struct [[gnu::packed]] CmdHeader
{
    u16 flags; // CFL[4:0] | A | W | P | R | B | C | RSV | PMP[3:0]
    u16 prdtl; // PRD entries
    u32 prdbc; // byte count (HBA writes on completion)
    u32 ctba;  // command table base, low
    u32 ctbau; // command table base, high
    u32 reserved[4];
};
static_assert(sizeof(CmdHeader) == 32);

struct [[gnu::packed]] PrdtEntry
{
    u32 dba;  // data base, low
    u32 dbau; // data base, high
    u32 reserved;
    u32 dbc; // bits 0..21: byte count - 1. bit 31: interrupt-on-complete.
};
static_assert(sizeof(PrdtEntry) == 16);

struct [[gnu::packed]] FisH2dReg
{
    u8 fis_type; // 0x27
    u8 pmport_c; // bit 7 = C (command), bits 0..3 = PM port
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
static_assert(sizeof(FisH2dReg) == 20);

struct [[gnu::packed]] CmdTable
{
    FisH2dReg cfis;
    u8 cfis_pad[64 - sizeof(FisH2dReg)];
    u8 acmd[16];
    u8 reserved[48];
    PrdtEntry prdt[1];
};
static_assert(sizeof(CmdTable) == 128 + sizeof(PrdtEntry));

// ---------------------------------------------------------------
// Per-port and per-controller driver state.
// ---------------------------------------------------------------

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
    // Monotonic non-zero incarnation stamp embedded in the block-layer value
    // cookie (`AhciPortCookieEncode`). Bumped on bringup, detach, reattach,
    // and teardown under p.lock so stale cookies always fail closed.
    u32 cookie_gen;
    char name[12];
    bool online;
    bool detached;
    bool suspended_online;
    // Set by Slot0FailedLocked when the command engine would not stop
    // (PxCMD.CR stayed set even after COMRESET): the HBA may still own slot 0,
    // the command table and the scratch page, so the scratch page is never
    // freed and the port is not re-programmed until CR/FR read 0.
    bool hba_owns_slot0;
    sched::Mutex lock; // Serialises slot-0 + scratch_dma across SMP callers.
    // Leaf IRQ synchronization for optional single-MSI completion path.
    sync::SpinLock irq_lock;
    u64 irq_seq;
    // Completions found by the wait's timeout with no interrupt taken since the
    // waiter went to sleep (relaxed atomic). 0 on a healthy interrupt path.
    u64 irq_backstop_hits;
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
    // DP-20: the HBA's DMA identity (mm::DmaDeviceAttach before bus
    // mastering). Every address the driver programs into PxCLB, PxFB, a
    // command-table base or a PRD entry must lie in a range registered here
    // (AhciDmaReachable). Non-owning; detached by AhciTeardown.
    mm::DmaDevice* dma;
    // g_panic_bounce is registered (read-only) in `dma`.
    bool panic_bounce_mapped;
    // StopStuckHbaDma cleared bus mastering: a stuck engine may still hold the
    // address of memory that went back to its caller. Set under
    // g_ahci_bme_lock, atomic access; outlives AhciTeardown.
    bool dma_cut;
    // Ports (bit = port index) whose drive did not send its signature within
    // StartSataPort's wait. The poll does not repeat that wait. Lifecycle lock.
    u32 silent_ports;
};

Port g_ports[kMaxPorts];
u32 g_port_count = 0;
bool g_init_done = false;
constinit bool g_ahci_suspended = false;
constinit bool g_ahci_no_disk_write = false;
constinit u32 g_ahci_in_flight = 0;
constinit u32 g_ahci_cookie_gen = 0;
constinit CachedCtrl g_ctrls[kMaxControllers] = {};
// Makes "mark a port's engine stuck, clear bus mastering" and "no engine is
// stuck, set bus mastering" exclude each other. Leaf lock.
constinit sync::SpinLock g_ahci_bme_lock = {};
// Global AHCI lifecycle mutex serializing Init / Teardown / Hotplug / Health /
// Suspend / Shutdown against concurrent MMIO dereferences. Lock order:
// g_ahci_lifecycle_lock -> p.lock -> g_slots_lock. Heartbeat polls use
// non-blocking try-lock so the watchdog never stalls.
constinit sched::Mutex g_ahci_lifecycle_lock = {};

u32 NextAhciCookieGen()
{
    u32 next = __atomic_add_fetch(&g_ahci_cookie_gen, 1u, __ATOMIC_ACQ_REL);
    if (next == 0u)
        next = __atomic_add_fetch(&g_ahci_cookie_gen, 1u, __ATOMIC_ACQ_REL);
    return next;
}

struct AhciLifecycleLockScope
{
    AhciLifecycleLockScope() { sched::MutexLock(&g_ahci_lifecycle_lock); }
    ~AhciLifecycleLockScope() { sched::MutexUnlock(&g_ahci_lifecycle_lock); }
    AhciLifecycleLockScope(const AhciLifecycleLockScope&) = delete;
    AhciLifecycleLockScope& operator=(const AhciLifecycleLockScope&) = delete;
};

struct AhciLifecycleTryLockScope
{
    bool locked;
    AhciLifecycleTryLockScope() : locked(sched::MutexTryLock(&g_ahci_lifecycle_lock)) {}
    ~AhciLifecycleTryLockScope()
    {
        if (locked)
            sched::MutexUnlock(&g_ahci_lifecycle_lock);
    }
    bool Acquired() const { return locked; }
    AhciLifecycleTryLockScope(const AhciLifecycleTryLockScope&) = delete;
    AhciLifecycleTryLockScope& operator=(const AhciLifecycleTryLockScope&) = delete;
};

struct PortTryLockScope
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
    PortTryLockScope(const PortTryLockScope&) = delete;
    PortTryLockScope& operator=(const PortTryLockScope&) = delete;
};

// Panic-write bounce page. The payload is copied in (exactly the bytes the
// caller owns, zero-filled up to the sector boundary) so the HBA never reads
// past the caller's object, and every PRDT entry describes one page-aligned,
// physically contiguous page whatever the payload's own layout. Static BSS:
// the panic path must not allocate, and VirtToPhys covers the kernel image.
// DP-20: registered read-only in every bound HBA's DMA domain at bring-up.
constexpr u32 kPanicBounceBytes = 4096u;
static_assert(kPanicBounceBytes == mm::kPageSize, "panic bounce buffer is one page");
alignas(4096) constinit u8 g_panic_bounce[kPanicBounceBytes] = {};

struct AhciIoFlightScope
{
    AhciIoFlightScope() { __atomic_fetch_add(&g_ahci_in_flight, 1u, __ATOMIC_SEQ_CST); }
    ~AhciIoFlightScope() { __atomic_fetch_sub(&g_ahci_in_flight, 1u, __ATOMIC_ACQ_REL); }
    AhciIoFlightScope(const AhciIoFlightScope&) = delete;
    AhciIoFlightScope& operator=(const AhciIoFlightScope&) = delete;
};

// The CPU running the panic writer (AhciPanicWriteScope), or
// kNoAhciPanicWriteCpu (B21, as nvme.cpp's g_panic_write_apic). Only that CPU
// polls for slot-0 completion and, inside a real kernel panic, bypasses
// p.lock / p.irq_lock: a ring-3 crash dump runs the writer while every other
// CPU keeps doing normal (MSI-sleeping, lock-taking) I/O on every port. The
// callers serialise the writers (minidump emit claim / real panic), and a
// writer never migrates (trap context with IF=0, or the panic CPU).
constexpr u32 kNoAhciPanicWriteCpu = 0xFFFFFFFFu;
constinit u32 g_ahci_panic_write_apic = kNoAhciPanicWriteCpu;

bool AhciPanicWriteOnThisCpu()
{
    const u32 owner = __atomic_load_n(&g_ahci_panic_write_apic, __ATOMIC_ACQUIRE);
    return owner != kNoAhciPanicWriteCpu && owner == arch::LapicCurrentId();
}

// AhciPanicWriteScope's two halves, kept as functions so the host test
// compiles the production owner-word updates instead of a copy.
void AhciPanicWriteBegin()
{
    __atomic_store_n(&g_ahci_panic_write_apic, arch::LapicCurrentId(), __ATOMIC_RELEASE);
}

void AhciPanicWriteEnd()
{
    __atomic_store_n(&g_ahci_panic_write_apic, kNoAhciPanicWriteCpu, __ATOMIC_RELEASE);
}

struct AhciPanicWriteScope
{
    AhciPanicWriteScope() { AhciPanicWriteBegin(); }
    ~AhciPanicWriteScope() { AhciPanicWriteEnd(); }
    AhciPanicWriteScope(const AhciPanicWriteScope&) = delete;
    AhciPanicWriteScope& operator=(const AhciPanicWriteScope&) = delete;
};

// True only on the panic writer's own CPU while it runs inside a real kernel
// panic (arch::PanicInProgress(): the panic CPU NMI-halts the others, which
// may have died holding p.lock or p.irq_lock). Peer CPUs still running before
// the NMI halt keep taking the locks and never take the panic-only offline
// branch of Slot0FailedLocked. A ring-3 crash minidump runs the same writer on
// a live system, so every other CPU keeps taking the locks and the writer
// itself only try-locks p.lock (trap context, IF=0: it must not sleep).
bool AhciPanicBypassLocks()
{
    return AhciPanicWriteOnThisCpu() && arch::PanicInProgress();
}

enum class PanicPortLock : u8
{
    Bypassed, // real kernel panic: proceed without p.lock
    Held,     // writer owns p.lock and must unlock it
    Busy,     // p.lock is held elsewhere: skip the persist
};

// Panic writer's port lock: skipped inside a real kernel panic (see
// AhciPanicBypassLocks), otherwise try-locked only, never slept on.
PanicPortLock AhciPanicTakePortLock(sched::Mutex* m)
{
    if (AhciPanicBypassLocks())
    {
        return PanicPortLock::Bypassed;
    }
    return sched::MutexTryLock(m) ? PanicPortLock::Held : PanicPortLock::Busy;
}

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
    PanicPortLockScope(const PanicPortLockScope&) = delete;
    PanicPortLockScope& operator=(const PanicPortLockScope&) = delete;
};

struct PortLockScope
{
    sched::Mutex* m;

    explicit PortLockScope(sched::Mutex& mu) : m(&mu) { sched::MutexLock(m); }
    ~PortLockScope() { sched::MutexUnlock(m); }
    PortLockScope(const PortLockScope&) = delete;
    PortLockScope& operator=(const PortLockScope&) = delete;
};

volatile u32& Reg(volatile u8* base, u64 off)
{
    return *reinterpret_cast<volatile u32*>(base + off);
}

void CpuPause()
{
    asm volatile("pause" ::: "memory");
}

constexpr u32 kMmioGone = 0xFFFFFFFFu;

bool ControllerSupports64BitDma(u32 ctrl_idx)
{
    return ctrl_idx < kMaxControllers && g_ctrls[ctrl_idx].supports_64bit_dma;
}

// DP-20: true iff the port's HBA may reach every byte of [phys, phys+bytes)
// through its DMA domain. Checked wherever the driver writes an address into
// PxCLB/PxFB or a PRD entry. An unbound HBA (no DmaDevice) reaches nothing.
// Lock-free (mm::DmaRangeIsMapped), so the panic writer may call it.
bool AhciDmaReachable(const Port& p, mm::PhysAddr phys, u64 bytes)
{
    if (p.ctrl_idx >= kMaxControllers)
        return false;
    const mm::DmaDevice* dev = g_ctrls[p.ctrl_idx].dma;
    return dev != nullptr && mm::DmaRangeIsMapped(*dev, phys, bytes);
}

bool ControllerUsesMsi(u32 ctrl_idx)
{
    return ctrl_idx < kMaxControllers && g_ctrls[ctrl_idx].msi_vector != 0u;
}

bool AhciPortVanished(volatile u8* port)
{
    const u32 ssts = Reg(port, kPortRegSsts);
    if (ssts == kMmioGone)
        return true;
    return (ssts & 0xFu) != kSstsDetReady;
}

[[nodiscard]] bool PortStop(volatile u8* port);

void ClearPortSerrRw1c(volatile u8* port)
{
    const u32 serr = Reg(port, kPortRegSerr);
    if (serr != 0u && serr != kMmioGone)
    {
        Reg(port, kPortRegSerr) = serr;
    }
}

bool DetachPortLocked(Port& p, const char* where)
{
    const bool was_online = __atomic_exchange_n(&p.online, false, __ATOMIC_SEQ_CST);
    const bool had_handle = (p.block_handle != kBlockHandleInvalid);
    if (!was_online && !had_handle && p.detached)
        return false;

    const u32 ssts = (p.regs != nullptr) ? Reg(p.regs, kPortRegSsts) : kMmioGone;
    if (p.regs != nullptr && ssts != kMmioGone)
    {
        Reg(p.regs, kPortRegIe) = 0u;
        if (!PortStop(p.regs))
            p.hba_owns_slot0 = true;
        ClearPortSerrRw1c(p.regs);
    }

    p.cookie_gen = NextAhciCookieGen();

    if (p.block_handle != kBlockHandleInvalid)
    {
        p.last_block_handle = p.block_handle;
        (void)BlockDeviceUnregister(p.block_handle);
        p.block_handle = kBlockHandleInvalid;
    }

    p.sector_count = 0;
    p.sector_size = 0;
    p.physical_sector_size = 0;
    p.detached = true;

    KLOG_WARN_2V("drivers/ahci", "port detached — marking offline (surprise-removal / link loss)", "port_idx",
                 p.port_idx, "PxSSTS", ssts);
    KLOG_DEBUG_S("drivers/ahci", "port detach triggered at", "where", where);
    KBP_PROBE_V(::duetos::debug::ProbeId::kStorageDeviceGone, p.port_idx);
    ::duetos::diag::fma::EreportPost(::duetos::diag::fma::EreportClass::StorageError,
                                     ::duetos::diag::fma::EreportSeverity::Critical, p.port_idx, ssts, 0, "drv.ahci");
    return true;
}

void AhciMarkGone(Port& p, const char* where)
{
    (void)DetachPortLocked(p, where);
}

bool AhciHpetOnline()
{
    return arch::HpetPeriodFemtoseconds() != 0;
}

u64 AhciHpetDeadlineMs(u64 ms)
{
    const u64 period_fs = arch::HpetPeriodFemtoseconds();
    if (period_fs == 0)
        return 0;
    const u64 ticks = (ms * 1'000'000'000'000ULL) / period_fs;
    return arch::HpetReadCounter() + ticks;
}

bool AhciHpetDeadlinePassed(u64 deadline)
{
    return util::CounterReached(arch::HpetReadCounter(), deadline);
}

bool AhciPollMmio(volatile u8* port, u64 reg_off, u32 mask, u32 match, u64 budget_ms, u64 max_pause_iters)
{
    const bool have_hpet = AhciHpetOnline();
    const u64 deadline = have_hpet ? AhciHpetDeadlineMs(budget_ms) : 0;
    u64 iters = 0;
    for (;;)
    {
        if ((Reg(port, reg_off) & mask) == match)
            return true;
        if (have_hpet)
        {
            if (AhciHpetDeadlinePassed(deadline))
            {
                return (Reg(port, reg_off) & mask) == match;
            }
        }
        else if (++iters >= max_pause_iters)
        {
            return (Reg(port, reg_off) & mask) == match;
        }
        CpuPause();
    }
}

void VolatileZero(void* p, u64 n)
{
    auto* b = reinterpret_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

bool PortStop(volatile u8* port)
{
    if (port == nullptr)
        return false;
    const u32 init_cmd = Reg(port, kPortRegCmd);
    if (init_cmd == kMmioGone)
        return false;
    Reg(port, kPortRegCmd) = init_cmd & ~kCmdSt;
    const bool cr_off = AhciPollMmio(port, kPortRegCmd, kCmdCr, 0, /*budget_ms=*/500, /*max_pause_iters=*/10000);
    const u32 mid_cmd = Reg(port, kPortRegCmd);
    if (mid_cmd == kMmioGone)
        return false;
    Reg(port, kPortRegCmd) = mid_cmd & ~kCmdFre;
    const bool fr_off = AhciPollMmio(port, kPortRegCmd, kCmdFr, 0, /*budget_ms=*/500, /*max_pause_iters=*/10000);
    const u32 final_cmd = Reg(port, kPortRegCmd);
    return cr_off && fr_off && final_cmd != kMmioGone && (final_cmd & (kCmdCr | kCmdFr)) == 0u;
}

bool DisableControllerBusMasterVerified(pci::DeviceAddress addr)
{
    const u32 cmd_status = pci::PciConfigRead32(addr, 0x04);
    if (cmd_status == 0xFFFFFFFFu)
        return false;
    const u16 cmd = static_cast<u16>(cmd_status & 0xFFFFu);
    if ((cmd & 0x4u) != 0u)
    {
        const u16 new_cmd = static_cast<u16>(cmd & ~0x4u);
        pci::PciConfigWrite32(addr, 0x04, static_cast<u32>(new_cmd));
    }
    const u32 rb = pci::PciConfigRead32(addr, 0x04);
    return rb != 0xFFFFFFFFu && (rb & 0x4u) == 0u;
}

// Busy-wait for AT LEAST `us` microseconds (a lower bound, never an
// estimate). Prefers the HPET when it is online; otherwise counts TSC cycles
// at the calibrated TSC rate, or -- before calibration -- at the highest
// plausible TSC rate (20 GHz), which over-waits on any real part but can never
// under-wait. Spins with PAUSE; no allocation, no locks, safe pre-scheduler.
// Only for short (<= a few ms) waits on rare paths such as COMRESET.
void AhciDelayAtLeastUs(u64 us)
{
    if (us == 0u)
    {
        return;
    }
    const u64 period_fs = arch::HpetPeriodFemtoseconds();
    if (period_fs != 0u)
    {
        // ceil(us * 1e9 fs / period_fs) HPET ticks.
        const u64 fs_total = us * 1'000'000'000ULL;
        const u64 ticks = (fs_total + period_fs - 1u) / period_fs;
        const u64 deadline = arch::HpetReadCounter() + ticks;
        while (!AhciHpetDeadlinePassed(deadline))
        {
            CpuPause();
        }
        return;
    }
    constexpr u64 kMaxPlausibleTscHz = 20'000'000'000ULL;
    u64 tsc_hz = arch::TimerTscFrequencyHz();
    if (tsc_hz == 0u || tsc_hz > kMaxPlausibleTscHz)
    {
        tsc_hz = kMaxPlausibleTscHz;
    }
    const u64 cycles = (us * tsc_hz + 999'999ULL) / 1'000'000ULL;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const u64 start = arch::TscRead();
    while (arch::TscRead() - start < cycles)
    {
        CpuPause();
    }
}

// AHCI 1.3.1 §10.4.2: Port COMRESET (PxSCTL.DET=1 for >=1 ms, then DET=0,
// wait for PxSSTS.DET==3, and RW1C-clear PxSERR).
bool PortComreset(volatile u8* port)
{
    if (port == nullptr || Reg(port, kPortRegSsts) == kMmioGone)
    {
        return false;
    }
    (void)PortStop(port);
    const u32 sctl = Reg(port, kPortRegSctl);
    Reg(port, kPortRegSctl) = (sctl & ~0x0Fu) | 0x01u;
    // Hold DET=1 for 2 ms (spec minimum is 1 ms) on a guaranteed lower-bound
    // delay; a bare PAUSE count has no wall-clock floor.
    AhciDelayAtLeastUs(2'000u);
    Reg(port, kPortRegSctl) = (sctl & ~0x0Fu);
    const bool link_ok =
        AhciPollMmio(port, kPortRegSsts, 0xFu, kSstsDetReady, /*budget_ms=*/500, /*max_pause_iters=*/100000);
    ClearPortSerrRw1c(port);
    return link_ok;
}

// AHCI 1.3.1 §10.1.1: handle Staggered Spin-Up (CAP.SSS) + cold power-on.
// Sets PxCMD.SUD | PxCMD.POD and transitions ICC to Active, clears transient
// PxSERR bits (RW1C), and waits boundedly only when a device is detected.
void SpinUpPortIfNeeded(volatile u8* port, u32 hba_cap)
{
    const u32 cmd = Reg(port, kPortRegCmd);
    const u32 ssts = Reg(port, kPortRegSsts);
    if (cmd == kMmioGone || ssts == kMmioGone)
    {
        return;
    }
    if (!AhciNeedsStaggeredSpinup(hba_cap, cmd, ssts))
    {
        return;
    }

    u32 next_cmd = (cmd | kCmdSud | kCmdPod);
    next_cmd = (next_cmd & ~kCmdIccMask) | kCmdIccActive;
    Reg(port, kPortRegCmd) = next_cmd;
    ClearPortSerrRw1c(port);

    if (AhciSstsLinkUp(Reg(port, kPortRegSsts)))
    {
        return;
    }

    // Brief 15 ms window for DET != 0 so empty ports don't stall boot; if a
    // cold-spinning drive reports DET=1 (present, negotiating PHY), extend to
    // 1000 ms for COMINIT / link training.
    const bool have_hpet = AhciHpetOnline();
    const u64 detect_deadline = have_hpet ? AhciHpetDeadlineMs(15) : 0;
    u64 detect_iters = 0;
    bool present = false;
    for (;;)
    {
        const u32 cur = Reg(port, kPortRegSsts);
        if (cur == kMmioGone)
            return;
        const u32 det = cur & 0xFu;
        if (det == kSstsDetReady)
        {
            ClearPortSerrRw1c(port);
            return;
        }
        if (det == kSstsDetPresentNoPhy)
        {
            present = true;
            break;
        }
        if (have_hpet)
        {
            if (AhciHpetDeadlinePassed(detect_deadline))
                break;
        }
        else if (++detect_iters >= 10000ULL)
        {
            break;
        }
        CpuPause();
    }

    if (present)
    {
        (void)AhciPollMmio(port, kPortRegSsts, 0xFu, kSstsDetReady, /*budget_ms=*/1000, /*max_pause_iters=*/200000);
        ClearPortSerrRw1c(port);
    }
}

// Hotplug-poll half of the spin-up: an HBA reset and a power loss clear
// PxCMD.SUD on an HBA with staggered spin-up and PxCMD.POD on a port with cold
// presence detection (AHCI 1.3.1 sec 10.4.3), and without them no drive ever
// raises the link the poll looks for. Both bits read 1 everywhere else. Does not
// wait: the link comes up by a later poll. The port must be offline; the bits
// may only change while PxCMD.ST and PxCMD.CR are clear (sec 10.3.1).
void SpinUpOfflinePort(volatile u8* port)
{
    constexpr u32 kSpunUp = kCmdSud | kCmdPod;
    const u32 cmd = Reg(port, kPortRegCmd);
    if (cmd == kMmioGone || (cmd & (kCmdSt | kCmdCr)) != 0u || (cmd & kSpunUp) == kSpunUp)
    {
        return;
    }
    Reg(port, kPortRegCmd) = (cmd & ~kCmdIccMask) | kCmdIccActive | kSpunUp;
}

// PxCLB/PxFB must be programmed and PxCMD.CR/FR clear. FRE goes on before the
// wait: after a reset PxTFD reads busy until the drive's first register FIS
// arrives, and QEMU's HBA takes no FIS while FRE is off. On failure FRE stays
// on, so the received-FIS area must stay mapped until PortStop.
bool PortStart(volatile u8* port)
{
    ClearPortSerrRw1c(port);
    Reg(port, kPortRegCmd) |= kCmdFre;
    if (!AhciPollMmio(port, kPortRegTfd, kTfdBsy | kTfdDrq, 0, /*budget_ms=*/1000, /*max_pause_iters=*/10000))
    {
        return false;
    }
    Reg(port, kPortRegCmd) |= kCmdSt;
    return true;
}

// AHCI 1.3.1 sec 6.2.2.1 / 6.2.2.2 in-place port error recovery, used so a
// transient PxSERR.ERR.C/P/E does not tear the block device down:
//   1. PxCMD.ST=0 and wait for PxCMD.CR=0 (PortStop also cycles FRE/FR).
//   2. RW1C-clear PxSERR, then PxIS (and the IRQ-latched copy).
//   3. If PxTFD.STS.BSY or DRQ is still set the device needs a COMRESET,
//      which resets device state and requires re-IDENTIFY: report failure so
//      the caller takes the detach + COMRESET + re-enumerate path instead.
//   4. PxCMD.FRE|ST=1 (PortStart), restore PxIE, re-check PxSERR.
// Returns true iff the port is running again with the link established and
// no fatal PxSERR bit latched. Caller MUST hold p.lock: every driver command
// path issues and completes under that lock, so no command is in flight on
// this port while the engine is cycled. Runs in thread context (polls MMIO,
// may spin up to the PortStop/PortStart budgets).
bool PortErrorRecoverLocked(Port& p)
{
    volatile u8* port = p.regs;
    if (port == nullptr)
    {
        return false;
    }
    const u32 ie = Reg(port, kPortRegIe);
    if (ie == kMmioGone)
    {
        return false;
    }
    Reg(port, kPortRegIe) = 0u;
    if (!PortStop(port))
    {
        // Engine refused to stop within budget: only a port/HBA reset helps.
        return false;
    }
    ClearPortSerrRw1c(port);
    Reg(port, kPortRegIs) = 0xFFFFFFFFu;
    {
        sync::SpinLockGuard irq_guard(p.irq_lock);
        p.irq_status_latched = 0u;
    }
    const u32 tfd = Reg(port, kPortRegTfd);
    if (tfd == kMmioGone || (tfd & (kTfdBsy | kTfdDrq)) != 0u)
    {
        return false;
    }
    const u32 ssts = Reg(port, kPortRegSsts);
    if (ssts == kMmioGone || (ssts & 0xFu) != kSstsDetReady)
    {
        return false;
    }
    if (!PortStart(port))
    {
        return false;
    }
    Reg(port, kPortRegIs) = 0xFFFFFFFFu;
    Reg(port, kPortRegIe) = ie;
    const u32 serr_after = Reg(port, kPortRegSerr);
    return serr_after != kMmioGone && (serr_after & kAhciSerrFatalMask) == 0u;
}

// Per-controller single-MSI IRQ handler. Drains HBA.IS + per-port PxIS
// under each port's leaf irq_lock (never calling KLOG under spinlock), then
// wakes waiting tasks outside all spinlocks via WaitQueueWakeAll.
void AhciIrqHandlerFor(u32 ctrl_idx)
{
    if (ctrl_idx >= kMaxControllers)
    {
        return;
    }
    CachedCtrl& cc = g_ctrls[ctrl_idx];
    if (!cc.active || cc.mmio == nullptr)
    {
        return;
    }
    const u32 hba_is = Reg(cc.mmio, kHbaRegIs);
    if (hba_is == 0u || hba_is == kMmioGone)
    {
        return;
    }

    u32 wake_slots[kMaxPorts] = {};
    u32 wake_count = 0u;

    for (u32 port_idx = 0u; port_idx < 32u; ++port_idx)
    {
        if ((hba_is & (1u << port_idx)) == 0u)
        {
            continue;
        }
        volatile u8* port_regs = cc.mmio + kHbaPortsBase + static_cast<u64>(port_idx) * kHbaPortStride;
        const u32 port_is = Reg(port_regs, kPortRegIs);
        if (port_is == kMmioGone)
        {
            continue;
        }
        if (port_is != 0u)
        {
            // RW1C clear port interrupt status before acknowledging HBA.IS.
            Reg(port_regs, kPortRegIs) = port_is;
        }

        // Match tracked port slot for this (ctrl_idx, port_idx).
        const u32 tracked = __atomic_load_n(&g_port_count, __ATOMIC_ACQUIRE);
        for (u32 s = 0u; s < tracked && s < kMaxPorts; ++s)
        {
            Port& p = g_ports[s];
            if (p.ctrl_idx == ctrl_idx && p.port_idx == port_idx)
            {
                {
                    sync::SpinLockGuard irq_guard(p.irq_lock);
                    p.irq_status_latched |= port_is;
                    __atomic_fetch_add(&p.irq_seq, 1u, __ATOMIC_SEQ_CST);
                }
                if (wake_count < kMaxPorts)
                {
                    wake_slots[wake_count++] = s;
                }
                break;
            }
        }
    }

    // RW1C clear HBA global interrupt status.
    Reg(cc.mmio, kHbaRegIs) = hba_is;

    for (u32 i = 0u; i < wake_count; ++i)
    {
        sched::WaitQueueWakeAll(&g_ports[wake_slots[i]].io_wait);
    }
}

void AhciIrqHandler0()
{
    AhciIrqHandlerFor(0u);
}

void AhciIrqHandler1()
{
    AhciIrqHandlerFor(1u);
}

void AhciIrqHandler2()
{
    AhciIrqHandlerFor(2u);
}

void AhciIrqHandler3()
{
    AhciIrqHandlerFor(3u);
}

constexpr arch::IrqHandler kAhciIrqHandlers[kMaxControllers] = {
    &AhciIrqHandler0,
    &AhciIrqHandler1,
    &AhciIrqHandler2,
    &AhciIrqHandler3,
};

bool ProgramControllerMsi(CachedCtrl& cc, u8 vector)
{
    const u8 cap = cc.msi_cap_offset;
    if (cap == 0u || vector == 0u)
    {
        return false;
    }
    const u32 hdr = pci::PciConfigRead32(cc.addr, cap);
    if (hdr == 0xFFFFFFFFu || (hdr & 0xFFu) != pci::kPciCapMsi)
    {
        return false;
    }
    u16 msg_ctrl = static_cast<u16>((hdr >> 16u) & 0xFFFFu);
    const bool is_64 = (msg_ctrl & (1u << 7u)) != 0u;
    cc.msi_64bit = is_64;

    // xAPIC-format MSI address carries an 8-bit destination; LapicCurrentId()
    // is x2APIC-correct and an ID above 0xFF is refused, never truncated.
    u8 bsp_id = 0;
    if (!arch::ApicIdToDestination8(arch::LapicCurrentId(), &bsp_id))
    {
        return false;
    }
    const u32 msg_addr_lo = 0xFEE00000u | (static_cast<u32>(bsp_id) << 12u);
    pci::PciConfigWrite32(cc.addr, static_cast<u8>(cap + 0x04u), msg_addr_lo);
    if (is_64)
    {
        pci::PciConfigWrite32(cc.addr, static_cast<u8>(cap + 0x08u), 0u);
        const u32 data_dw = pci::PciConfigRead32(cc.addr, static_cast<u8>(cap + 0x0Cu));
        pci::PciConfigWrite32(cc.addr, static_cast<u8>(cap + 0x0Cu),
                              (data_dw & 0xFFFF0000u) | static_cast<u32>(vector));
    }
    else
    {
        const u32 data_dw = pci::PciConfigRead32(cc.addr, static_cast<u8>(cap + 0x08u));
        pci::PciConfigWrite32(cc.addr, static_cast<u8>(cap + 0x08u),
                              (data_dw & 0xFFFF0000u) | static_cast<u32>(vector));
    }

    // Set PCI Command Interrupt Disable (bit 10) while MSI is active.
    const u32 cmd_status = pci::PciConfigRead32(cc.addr, 0x04);
    if (cmd_status != 0xFFFFFFFFu)
    {
        const u16 new_cmd = static_cast<u16>((cmd_status & 0xFFFFu) | (1u << 10u));
        pci::PciConfigWrite32(cc.addr, 0x04, (cmd_status & 0xFFFF0000u) | new_cmd);
    }

    // Multiple Message Enable = 000b (single MSI message), MSI Enable = 1.
    msg_ctrl = static_cast<u16>((msg_ctrl & ~(0x7u << 4u)) | 0x1u);
    pci::PciConfigWrite32(cc.addr, cap, (hdr & 0x0000FFFFu) | (static_cast<u32>(msg_ctrl) << 16u));
    return true;
}

bool DisableControllerMsi(CachedCtrl& cc)
{
    if (cc.mmio != nullptr && Reg(cc.mmio, kHbaRegCap) != kMmioGone)
    {
        Reg(cc.mmio, kHbaRegGhc) &= ~kGhcIe;
    }
    if (cc.msi_cap_offset == 0u)
    {
        return cc.msi_vector == 0u;
    }
    const u32 hdr = pci::PciConfigRead32(cc.addr, cc.msi_cap_offset);
    if (hdr == 0xFFFFFFFFu || (hdr & 0xFFu) != pci::kPciCapMsi)
    {
        return false;
    }
    const u16 msg_ctrl = static_cast<u16>(((hdr >> 16u) & 0xFFFFu) & ~0x1u);
    pci::PciConfigWrite32(cc.addr, cc.msi_cap_offset, (hdr & 0x0000FFFFu) | (static_cast<u32>(msg_ctrl) << 16u));
    const u32 rb = pci::PciConfigRead32(cc.addr, cc.msi_cap_offset);
    return rb != 0xFFFFFFFFu && (rb & 0xFFu) == pci::kPciCapMsi && (((rb >> 16u) & 0x1u) == 0u);
}

void TryBindControllerMsi(CachedCtrl& cc, u32 ctrl_idx)
{
    if (ctrl_idx >= kMaxControllers || cc.mmio == nullptr)
    {
        return;
    }
    const u8 msi_cap = pci::PciFindCapability(cc.addr, pci::kPciCapMsi);
    if (msi_cap == 0u)
    {
        core::LogWithValue(core::LogLevel::Info, "drivers/ahci", "MSI unavailable — polling completion; ctrl",
                           ctrl_idx);
        return;
    }
    const u8 vector = arch::IrqAllocVector();
    if (vector == 0u)
    {
        core::LogWithValue(core::LogLevel::Info, "drivers/ahci", "IRQ vector pool full — polling completion; ctrl",
                           ctrl_idx);
        return;
    }

    cc.msi_cap_offset = msi_cap;
    arch::IrqInstall(vector, kAhciIrqHandlers[ctrl_idx]);
    if (!ProgramControllerMsi(cc, vector))
    {
        // ProgramControllerMsi fails only before it writes the MSI
        // address/data, so the HBA cannot signal `vector`: return it to the
        // pool (clears the handler) rather than leak it.
        arch::IrqFreeVector(vector);
        cc.msi_cap_offset = 0u;
        return;
    }

    cc.msi_vector = vector;
    // Clear any stale HBA / port interrupt status before enabling GHC.IE + PxIE.
    Reg(cc.mmio, kHbaRegIs) = 0xFFFFFFFFu;
    for (u32 i = 0u; i < g_port_count; ++i)
    {
        Port& p = g_ports[i];
        if (p.ctrl_idx == ctrl_idx && p.online && p.regs != nullptr)
        {
            Reg(p.regs, kPortRegIs) = 0xFFFFFFFFu;
            Reg(p.regs, kPortRegIe) = kPortIeMask;
        }
    }
    Reg(cc.mmio, kHbaRegGhc) |= kGhcIe;
    core::LogWith2Values(core::LogLevel::Info, "drivers/ahci", "single-MSI bound", "ctrl", ctrl_idx, "vector", vector);
}

enum class Slot0Recovery : u8
{
    Restarted, // engine stopped and restarted: slot 0 and the port are usable again
    Stopped,   // engine idle (HBA owns nothing) but the port needs re-enumeration
    Stuck,     // PxCMD.CR never cleared: the HBA may still own slot 0 and its buffers
};

// AHCI 1.3.1 sec 6.2.2.1 (non-queued error recovery) and sec 10.4.2 (port
// reset), run after PxIS.TFES or a command timeout on slot 0, before slot 0,
// its command table or the caller's PRDT buffer can be reused:
//   1. PxCMD.ST=0 and wait up to 500 ms for PxCMD.CR=0. Clearing ST also
//      clears PxCI, so once CR=0 the HBA owns neither slot 0 nor the buffer.
//   2. CR still set: COMRESET (sec 10.4.2), then CR must read 0.
//   3. RW1C-clear PxSERR and PxIS (and the IRQ-latched copy).
//   4. PxTFD.STS.BSY or DRQ still set: COMRESET. The device was reset, so it
//      must be re-identified before use (Stopped).
//   5. PxCMD.FRE|ST=1 (PortStart) and restore PxIE.
// Caller holds p.lock, or runs inside a real kernel panic (p.irq_lock is then skipped).
// Thread context; polls MMIO for up to the PortStop/COMRESET budgets.
Slot0Recovery Slot0RecoverLocked(Port& p)
{
    volatile u8* port = p.regs;
    const u32 ie = Reg(port, kPortRegIe);
    if (ie == kMmioGone || Reg(port, kPortRegCmd) == kMmioGone)
    {
        // The HBA no longer decodes MMIO (surprise removal): nothing to stop.
        return Slot0Recovery::Stopped;
    }
    Reg(port, kPortRegIe) = 0u;
    Reg(port, kPortRegCmd) &= ~kCmdSt;
    bool reset_done = false;
    if (!AhciPollMmio(port, kPortRegCmd, kCmdCr, 0u, /*budget_ms=*/500, /*max_pause_iters=*/10000))
    {
        (void)PortComreset(port);
        reset_done = true;
        if ((Reg(port, kPortRegCmd) & kCmdCr) != 0u)
        {
            return Slot0Recovery::Stuck;
        }
    }
    ClearPortSerrRw1c(port);
    Reg(port, kPortRegIs) = 0xFFFFFFFFu;
    if (!AhciPanicBypassLocks())
    {
        sync::SpinLockGuard irq_guard(p.irq_lock);
        p.irq_status_latched = 0u;
    }
    else
    {
        p.irq_status_latched = 0u;
    }
    if (AhciPortVanished(port))
    {
        return Slot0Recovery::Stopped;
    }
    if ((Reg(port, kPortRegTfd) & (kTfdBsy | kTfdDrq)) != 0u)
    {
        if (!reset_done)
        {
            (void)PortComreset(port);
        }
        return Slot0Recovery::Stopped;
    }
    if (reset_done || !PortStart(port))
    {
        return Slot0Recovery::Stopped;
    }
    Reg(port, kPortRegIs) = 0xFFFFFFFFu;
    Reg(port, kPortRegIe) = ie;
    return Slot0Recovery::Restarted;
}

// Does slot 0's command describe memory that goes back to a caller? IDENTIFY
// and TRIM use the scratch page, which is kept while the engine is stuck, flush
// and standby have no data, and the panic writer's page is static.
bool Slot0NamesCallerMemory(const Port& p)
{
    const auto* hdr = reinterpret_cast<const CmdHeader*>(p.scratch_virt + kCmdListOffset);
    const auto* tbl = reinterpret_cast<const CmdTable*>(p.scratch_virt + kCmdTableOffset);
    if (hdr[0].prdtl == 0u)
    {
        return false;
    }
    const mm::PhysAddr page =
        ((static_cast<u64>(tbl->prdt[0].dbau) << 32u) | tbl->prdt[0].dba) & ~static_cast<u64>(mm::kPageSize - 1u);
    return page != p.scratch_phys && page != mm::VirtToPhys(g_panic_bounce);
}

// Slot 0's command engine will not halt, so the HBA may still write into the
// caller's buffer after IssueSlot0 returns. Clear PCI bus mastering, which
// stops all DMA of the HBA, before the caller gets that buffer back. The HBA's
// other ports cannot transfer either: they go offline so new requests fail at
// once instead of after the 30 s command budget. The next hotplug poll resets
// the HBA and brings them back (RecoverCutHba). Caller holds p.lock; takes the
// leaf g_ahci_bme_lock. Not for the panic writer, whose only buffer is static.
void StopStuckHbaDma(Port& p)
{
    bool stopped = false;
    {
        sync::SpinLockGuard bme_guard(g_ahci_bme_lock);
        p.hba_owns_slot0 = true;
        __atomic_store_n(&g_ctrls[p.ctrl_idx].dma_cut, true, __ATOMIC_SEQ_CST);
        stopped = DisableControllerBusMasterVerified(g_ctrls[p.ctrl_idx].addr);
    }
    for (u32 i = 0u; i < g_port_count; ++i)
    {
        if (g_ports[i].ctrl_idx == p.ctrl_idx && &g_ports[i] != &p)
        {
            __atomic_store_n(&g_ports[i].online, false, __ATOMIC_SEQ_CST);
        }
    }
    if (!stopped)
    {
        // A vanished HBA also reads back wrong, and cannot DMA; one that still
        // answers config cycles but keeps bus mastering on cannot be stopped.
        core::LogWithValue(core::LogLevel::Error, "drivers/ahci",
                           "HBA engine stuck and bus mastering not confirmed off; port", p.port_idx);
    }
}

// Slot 0 failed (TFES or timeout). Recover the port before IssueSlot0 returns
// so no later command reuses slot 0 while the HBA may still run the old one.
// If the engine could not simply be restarted, close admission: the port goes
// offline (detached unless in a real kernel panic) and the hotplug poll re-enumerates it
// with a fresh IDENTIFY. Caller holds p.lock (or runs inside a real kernel panic).
void Slot0FailedLocked(Port& p)
{
    const Slot0Recovery r = Slot0RecoverLocked(p);
    if (r == Slot0Recovery::Restarted)
    {
        return;
    }
    if (r == Slot0Recovery::Stuck)
    {
        p.hba_owns_slot0 = true;
    }
    if (AhciPanicBypassLocks())
    {
        __atomic_store_n(&p.online, false, __ATOMIC_SEQ_CST);
        return;
    }
    if (r == Slot0Recovery::Stuck && Slot0NamesCallerMemory(p))
    {
        StopStuckHbaDma(p);
    }
    core::LogWith2Values(core::LogLevel::Error, "drivers/ahci", "slot0 recovery failed; port offline", "port_idx",
                         p.port_idx, "engine_stuck", (r == Slot0Recovery::Stuck) ? 1u : 0u);
    if (__atomic_load_n(&p.online, __ATOMIC_ACQUIRE) || p.block_handle != kBlockHandleInvalid)
    {
        (void)DetachPortLocked(p, "slot0-recovery");
    }
}

// Issue command on slot 0 and wait for completion via optional single-MSI
// interrupt path (`allow_irq == true` and controller MSI active) or polling
// fallback. Clears PxSERR RW1C before issue. On TFES or timeout the port is
// recovered (Slot0FailedLocked) before returning false, so a false return
// means the HBA no longer owns slot 0 or the PRDT buffer -- or, when
// p.hba_owns_slot0 is set, that the port is offline until its engine is seen
// stopped and, if the buffer was a caller's, that bus mastering was cleared.
bool IssueSlot0(Port& p, bool allow_irq)
{
    volatile u8* port = p.regs;
    if (port == nullptr)
    {
        return false;
    }

    // Clear stale interrupt status, latched ISR error bits, and RW1C PxSERR.
    // Skip irq_lock only during a real kernel panic write in case a peer CPU panicked while holding it.
    if (!AhciPanicBypassLocks())
    {
        sync::SpinLockGuard irq_guard(p.irq_lock);
        p.irq_status_latched = 0u;
    }
    else
    {
        p.irq_status_latched = 0u;
    }
    Reg(port, kPortRegIs) = 0xFFFFFFFFu;
    ClearPortSerrRw1c(port);

    // Full fence before ringing PxCI so CmdHeader + CmdTable + PRDT are visible.
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    asm volatile("sfence" ::: "memory");
    Reg(port, kPortRegCi) = 1u << 0u;

    const bool use_irq = allow_irq && !AhciPanicWriteOnThisCpu() && ControllerUsesMsi(p.ctrl_idx);
    const bool have_hpet = AhciHpetOnline();
    constexpr u64 kCommandBudgetMs = 30'000;
    const u64 deadline = have_hpet ? AhciHpetDeadlineMs(kCommandBudgetMs) : 0;
    u64 iters = 0;

    for (;;)
    {
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        const u32 is = Reg(port, kPortRegIs);
        if (is == kMmioGone)
        {
            return false;
        }
        u32 latched = 0u;
        if (use_irq)
        {
            sync::SpinLockGuard irq_guard(p.irq_lock);
            latched = p.irq_status_latched;
        }
        if (((is | latched) & kIsTfes) != 0u)
        {
            const u32 tfd = Reg(port, kPortRegTfd);
            const u32 serr = Reg(port, kPortRegSerr);
            core::LogWith2Values(core::LogLevel::Error, "drivers/ahci", "slot0 task-file error (PxIS.TFES)", "PxTFD",
                                 tfd, "PxSERR", serr);
            Slot0FailedLocked(p);
            return false;
        }
        const u32 ci = Reg(port, kPortRegCi);
        if ((ci & 1u) == 0u)
        {
            return true;
        }

        bool expired = false;
        if (have_hpet)
        {
            expired = AhciHpetDeadlinePassed(deadline);
        }
        else if (++iters >= 4'000'000ULL)
        {
            expired = true;
        }
        if (expired)
        {
            // One final fenced recheck before reporting timeout.
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            const u32 final_is = Reg(port, kPortRegIs);
            u32 final_latched = 0u;
            if (use_irq)
            {
                sync::SpinLockGuard irq_guard(p.irq_lock);
                final_latched = p.irq_status_latched;
            }
            const u32 final_ci = Reg(port, kPortRegCi);
            if (final_is != kMmioGone && ((final_is | final_latched) & kIsTfes) == 0u && (final_ci & 1u) == 0u)
            {
                return true;
            }
            core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "slot0 command timed out; PxCI", final_ci);
            if (final_is != kMmioGone)
            {
                Slot0FailedLocked(p);
            }
            return false;
        }

        if (use_irq)
        {
            u64 observed_seq = 0u;
            bool done_now = false;
            {
                sync::SpinLockGuard irq_guard(p.irq_lock);
                observed_seq = __atomic_load_n(&p.irq_seq, __ATOMIC_ACQUIRE);
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
                if ((Reg(port, kPortRegCi) & 1u) == 0u || (p.irq_status_latched & kIsTfes) != 0u)
                {
                    done_now = true;
                }
            }
            if (done_now)
            {
                continue;
            }
            // The handler bumps irq_seq before it wakes io_wait, and the
            // sequence was sampled before the PxCI read above, so an interrupt
            // taken on another CPU in between is never slept through. The
            // timeout is only a backstop for a missed interrupt and for the
            // vanish / deadline checks at the top of the loop.
            if (sched::WaitQueueBlockIfSequenceUnchangedTimeout(&p.io_wait, &p.irq_seq, observed_seq, /*ticks=*/1) ==
                    sched::WaitQueueBlockResult::TimedOut &&
                __atomic_load_n(&p.irq_seq, __ATOMIC_ACQUIRE) == observed_seq && (Reg(port, kPortRegCi) & 1u) == 0u)
            {
                // Completed, but no interrupt was taken for it.
                __atomic_fetch_add(&p.irq_backstop_hits, 1u, __ATOMIC_RELAXED);
            }
        }
        else
        {
            CpuPause();
        }
    }
}

void BuildCmd(Port& p, u8 ata_cmd, u64 lba, u16 sectors, mm::PhysAddr buf_phys, u32 buf_bytes, bool dir_write,
              bool ioc = false)
{
    auto* hdr = reinterpret_cast<CmdHeader*>(p.scratch_virt + kCmdListOffset);
    auto* tbl = reinterpret_cast<CmdTable*>(p.scratch_virt + kCmdTableOffset);
    const mm::PhysAddr tbl_phys = p.scratch_phys + kCmdTableOffset;
    const bool s64a = ControllerSupports64BitDma(p.ctrl_idx);

    VolatileZero(hdr, sizeof(CmdHeader) * 32);

    hdr[0].flags = static_cast<u16>(sizeof(FisH2dReg) / 4);
    if (dir_write)
    {
        hdr[0].flags |= 1u << 6; // W bit
    }
    hdr[0].prdtl = 1;
    hdr[0].prdbc = 0;
    hdr[0].ctba = static_cast<u32>(tbl_phys & 0xFFFFFFFFu);
    hdr[0].ctbau = s64a ? static_cast<u32>(tbl_phys >> 32u) : 0u;

    VolatileZero(tbl, sizeof(CmdTable));

    tbl->cfis.fis_type = kFisH2dRegister;
    tbl->cfis.pmport_c = 1u << 7;
    tbl->cfis.command = ata_cmd;
    tbl->cfis.device = 1u << 6; // LBA mode
    tbl->cfis.lba0 = static_cast<u8>(lba & 0xFFu);
    tbl->cfis.lba1 = static_cast<u8>((lba >> 8u) & 0xFFu);
    tbl->cfis.lba2 = static_cast<u8>((lba >> 16u) & 0xFFu);
    tbl->cfis.lba3 = static_cast<u8>((lba >> 24u) & 0xFFu);
    tbl->cfis.lba4 = static_cast<u8>((lba >> 32u) & 0xFFu);
    tbl->cfis.lba5 = static_cast<u8>((lba >> 40u) & 0xFFu);
    tbl->cfis.countl = static_cast<u8>(sectors & 0xFFu);
    tbl->cfis.counth = static_cast<u8>((sectors >> 8u) & 0xFFu);

    tbl->prdt[0].dba = static_cast<u32>(buf_phys & 0xFFFFFFFFu);
    tbl->prdt[0].dbau = s64a ? static_cast<u32>(buf_phys >> 32u) : 0u;
    tbl->prdt[0].dbc = (buf_bytes - 1u) | (ioc ? kPrdtIocBit : 0u);
}

// Run IDENTIFY DEVICE on the port (polled). Decodes LBA48/LBA28 + 512n/512e/4Kn
// logical & physical sector geometry via `AhciParseIdentifyGeometry`.
bool IdentifyDevice(Port& p)
{
    const mm::PhysAddr ident_phys = p.scratch_phys + kIdentOffset;
    BuildCmd(p, kAtaCmdIdentify, 0, 1, ident_phys, kAtaIdentifyBytes, /*dir_write=*/false, /*ioc=*/false);

    if (!IssueSlot0(p, /*allow_irq=*/false))
    {
        return false;
    }

    const auto* words = reinterpret_cast<const u16*>(p.scratch_virt + kIdentOffset);
    AhciIdentifyGeometry geom{};
    if (!AhciParseIdentifyGeometry(words, &geom))
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "IDENTIFY geometry invalid/unsupported; port",
                           p.port_idx);
        return false;
    }
    p.sector_count = geom.sector_count;
    p.sector_size = geom.logical_sector_size;
    p.physical_sector_size = geom.physical_sector_size;
    if (geom.is_4kn)
    {
        core::LogWith2Values(core::LogLevel::Info, "drivers/ahci", "  4Kn native sector drive", "logical_B",
                             p.sector_size, "physical_B", p.physical_sector_size);
    }
    else if (geom.is_512e)
    {
        core::LogWith2Values(core::LogLevel::Info, "drivers/ahci", "  512e emulated sector drive", "logical_B",
                             p.sector_size, "physical_B", p.physical_sector_size);
    }
    return true;
}

bool HbaDmaCut(u32 ctrl_idx)
{
    return __atomic_load_n(&g_ctrls[ctrl_idx].dma_cut, __ATOMIC_SEQ_CST);
}

const char* SignatureName(u32 sig)
{
    switch (sig)
    {
    case kAhciSigSata:
        return "SATA";
    case kAhciSigAtapi:
        return "SATA-ATAPI";
    case 0xC33C0101u:
        return "SEMB";
    case 0x96690101u:
        return "port-multiplier";
    case 0xFFFFFFFFu:
        return "empty";
    default:
        return "unknown";
    }
}

// PortStart for a port that may only now get its signature (COMRESET, HBA
// reset, power loss): the FIS that ends PxTFD.BSY carries it. False if the
// drive stays busy or is no SATA disk. Caller holds the lifecycle lock, and
// has programmed PxCLB/PxFB with bus mastering on.
bool StartSataPort(const Port& p)
{
    u32& silent = g_ctrls[p.ctrl_idx].silent_ports;
    const bool started = PortStart(p.regs);
    const u32 sig = Reg(p.regs, kPortRegSig);
    if (AhciSigPending(sig))
    {
        silent |= 1u << p.port_idx;
    }
    else
    {
        silent &= ~(1u << p.port_idx);
    }
    if (!started)
    {
        core::LogWith2Values(core::LogLevel::Error, "drivers/ahci", "port start: drive stays busy", "port_idx",
                             p.port_idx, "PxTFD", Reg(p.regs, kPortRegTfd));
        return false;
    }
    if (!AhciSigIsSata(sig))
    {
        core::LogWithString(core::LogLevel::Info, "drivers/ahci", "  skipping non-SATA port", "kind",
                            SignatureName(sig));
        (void)PortStop(p.regs);
        return false;
    }
    return true;
}

// Should the poll start an offline port? Yes for a SATA signature, and once
// for a missing one: the wait in StartSataPort would otherwise cost the
// heartbeat up to 1 s per pass for a dead drive. A real HBA takes the first FIS
// even with FRE off (AHCI 1.3.1 sec 3.3.7), so a late drive still shows up in
// PxSIG. Link loss or an HBA reset allows the next wait. Lifecycle lock held.
bool SignatureWorthWaiting(u32 ctrl_idx, u32 port_idx, u32 ssts, u32 sig)
{
    u32& silent = g_ctrls[ctrl_idx].silent_ports;
    if (!AhciSstsLinkUp(ssts) || !AhciSigPending(sig))
    {
        silent &= ~(1u << port_idx);
        return AhciSstsLinkUp(ssts) && AhciSigIsSata(sig);
    }
    return (silent & (1u << port_idx)) == 0u;
}

// Issue a validated transfer as READ/WRITE DMA EXT commands of at most
// AhciMaxSectorsPerXfer sectors (1 MiB) on slot 0 (C-B18): the per-command cap
// is a driver limit the block layer does not know, so a longer request must
// not fail on it. `buf_phys` covers count * sector_size
// contiguous bytes (direct map, already range-checked by the caller). Stops
// at the first failed command; a failed write may have written the earlier
// chunks, as any failed multi-sector write may. Caller holds p.lock.
i32 AhciTransferChunked(Port& p, bool write, u64 lba, u32 count, mm::PhysAddr buf_phys)
{
    if (!AhciLba48RangeValid(lba, count, p.sector_count))
        return -1;
    const u8 ata_cmd = write ? kAtaCmdWriteDmaExt : kAtaCmdReadDmaExt;
    const bool ioc = ControllerUsesMsi(p.ctrl_idx);
    const u32 max_chunk = AhciMaxSectorsPerXfer(p.sector_size);
    if (max_chunk == 0u)
        return -1;
    u32 done = 0u;
    while (done < count)
    {
        const u32 chunk = (count - done < max_chunk) ? (count - done) : max_chunk;
        const u64 offset = static_cast<u64>(done) * p.sector_size;
        const u32 chunk_bytes = chunk * p.sector_size;
        BuildCmd(p, ata_cmd, lba + done, static_cast<u16>(chunk), buf_phys + offset, chunk_bytes, write, ioc);
        if (!IssueSlot0(p, /*allow_irq=*/true))
        {
            if (AhciPortVanished(p.regs))
                AhciMarkGone(p, write ? "write" : "read");
            else
                core::LogWithValue(core::LogLevel::Error, "drivers/ahci",
                                   write ? "write: slot0 failed lba=" : "read: slot0 failed lba=", lba + done);
            return -1;
        }
        done += chunk;
    }
    return 0;
}

i32 AhciBlockRead(void* cookie, u64 lba, u32 count, void* buf)
{
    KDBG_2V(Storage, "drivers/ahci", "AhciBlockRead", "lba", lba, "count", count);
    u32 slot_idx = 0u;
    u32 expected_gen = 0u;
    if (!AhciPortCookieDecode(static_cast<u64>(reinterpret_cast<uptr>(cookie)), &slot_idx, &expected_gen) ||
        slot_idx >= kMaxPorts)
        return -1;
    AhciIoFlightScope flight;
    Port* p = &g_ports[slot_idx];
    PortLockScope guard(p->lock);
    if (p->cookie_gen != expected_gen || !__atomic_load_n(&p->online, __ATOMIC_SEQ_CST))
        return -1;
    if (count == 0u || p->sector_size == 0u || buf == nullptr)
        return -1;
    if (!AhciLba48RangeValid(lba, count, p->sector_count))
        return -1;

    const u64 total_bytes_64 = static_cast<u64>(count) * static_cast<u64>(p->sector_size);
    if (total_bytes_64 == 0u)
        return -1;

    // The block layer bounces non-direct-map buffers (block.h contract);
    // refuse rather than panic if a caller ever bypasses it.
    mm::PhysAddr buf_phys = 0;
    if (!BlockBufferIsDmaDirect(buf, total_bytes_64) || !mm::TryVirtToPhys(reinterpret_cast<uptr>(buf), &buf_phys))
    {
        core::Log(core::LogLevel::Error, "drivers/ahci", "read: buffer outside the kernel direct map");
        return -1;
    }
    if (!AhciDmaAddrSupported(buf_phys, total_bytes_64, ControllerSupports64BitDma(p->ctrl_idx)))
    {
        core::Log(core::LogLevel::Error, "drivers/ahci", "read: DMA buffer address invalid or above 32-bit HBA limit");
        return -1;
    }
    // DP-20: the block layer bounces buffers outside the HBA's domain
    // (BlockDesc::dma_device); refuse one that still is not reachable.
    if (!AhciDmaReachable(*p, buf_phys, total_bytes_64))
    {
        core::Log(core::LogLevel::Error, "drivers/ahci", "read: buffer not registered in the HBA's DMA domain");
        return -1;
    }
    return AhciTransferChunked(*p, /*write=*/false, lba, count, buf_phys);
}

i32 AhciBlockWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    KDBG_2V(Storage, "drivers/ahci", "AhciBlockWrite", "lba", lba, "count", count);
    if (!AhciWriteMutationAllowed(AhciNoDiskWriteEnabled()))
    {
        return -1;
    }
    u32 slot_idx = 0u;
    u32 expected_gen = 0u;
    if (!AhciPortCookieDecode(static_cast<u64>(reinterpret_cast<uptr>(cookie)), &slot_idx, &expected_gen) ||
        slot_idx >= kMaxPorts)
        return -1;
    AhciIoFlightScope flight;
    Port* p = &g_ports[slot_idx];
    PortLockScope guard(p->lock);
    if (p->cookie_gen != expected_gen || !__atomic_load_n(&p->online, __ATOMIC_SEQ_CST))
        return -1;
    if (count == 0u || p->sector_size == 0u || buf == nullptr)
        return -1;
    if (!AhciLba48RangeValid(lba, count, p->sector_count))
        return -1;

    const u64 total_bytes_64 = static_cast<u64>(count) * static_cast<u64>(p->sector_size);
    if (total_bytes_64 == 0u)
        return -1;

    mm::PhysAddr buf_phys = 0;
    if (!BlockBufferIsDmaDirect(buf, total_bytes_64) || !mm::TryVirtToPhys(reinterpret_cast<uptr>(buf), &buf_phys))
    {
        core::Log(core::LogLevel::Error, "drivers/ahci", "write: buffer outside the kernel direct map");
        return -1;
    }
    if (!AhciDmaAddrSupported(buf_phys, total_bytes_64, ControllerSupports64BitDma(p->ctrl_idx)))
    {
        core::Log(core::LogLevel::Error, "drivers/ahci", "write: DMA buffer address invalid or above 32-bit HBA limit");
        return -1;
    }
    // DP-20: the block layer bounces buffers outside the HBA's domain
    // (BlockDesc::dma_device); refuse one that still is not reachable.
    if (!AhciDmaReachable(*p, buf_phys, total_bytes_64))
    {
        core::Log(core::LogLevel::Error, "drivers/ahci", "write: buffer not registered in the HBA's DMA domain");
        return -1;
    }
    return AhciTransferChunked(*p, /*write=*/true, lba, count, buf_phys);
}

void BuildNonDataCmd(Port& p, u8 ata_cmd)
{
    auto* hdr = reinterpret_cast<CmdHeader*>(p.scratch_virt + kCmdListOffset);
    auto* tbl = reinterpret_cast<CmdTable*>(p.scratch_virt + kCmdTableOffset);
    const mm::PhysAddr tbl_phys = p.scratch_phys + kCmdTableOffset;
    const bool s64a = ControllerSupports64BitDma(p.ctrl_idx);

    VolatileZero(hdr, sizeof(CmdHeader) * 32);
    hdr[0].flags = static_cast<u16>(sizeof(FisH2dReg) / 4);
    hdr[0].prdtl = 0;
    hdr[0].prdbc = 0;
    hdr[0].ctba = static_cast<u32>(tbl_phys & 0xFFFFFFFFu);
    hdr[0].ctbau = s64a ? static_cast<u32>(tbl_phys >> 32u) : 0u;

    VolatileZero(tbl, sizeof(CmdTable));
    tbl->cfis.fis_type = kFisH2dRegister;
    tbl->cfis.pmport_c = 1u << 7;
    tbl->cfis.command = ata_cmd;
    tbl->cfis.device = 1u << 6;
}

// FLUSH CACHE EXT on slot 0. Caller holds p.lock and owns slot 0 (the
// port is online or admission is closed with nothing in flight). Uses the
// IRQ-aware wait while controller MSI / PxIE are armed, so a TFES the ISR
// already RW1C-cleared (latched in irq_status_latched) is still seen;
// IssueSlot0 falls back to polling without MSI.
bool PortFlushCacheLocked(Port& p)
{
    BuildNonDataCmd(p, kAtaCmdFlushCacheExt);
    return IssueSlot0(p, /*allow_irq=*/true);
}

i32 AhciBlockFlush(void* cookie)
{
    KDBG(Storage, "drivers/ahci", "AhciBlockFlush");
    if (!AhciWriteMutationAllowed(AhciNoDiskWriteEnabled()))
    {
        return 0;
    }
    u32 slot_idx = 0u;
    u32 expected_gen = 0u;
    if (!AhciPortCookieDecode(static_cast<u64>(reinterpret_cast<uptr>(cookie)), &slot_idx, &expected_gen) ||
        slot_idx >= kMaxPorts)
        return -1;
    AhciIoFlightScope flight;
    Port* p = &g_ports[slot_idx];
    PortLockScope guard(p->lock);
    if (p->cookie_gen != expected_gen || !__atomic_load_n(&p->online, __ATOMIC_SEQ_CST))
        return -1;
    if (!PortFlushCacheLocked(*p))
    {
        if (AhciPortVanished(p->regs))
            AhciMarkGone(*p, "flush");
        else
            core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "flush: slot0 failed port_idx=", p->port_idx);
        return -1;
    }
    return 0;
}

i32 AhciBlockDiscard(void* cookie, u64 lba, u32 count)
{
    KDBG_2V(Storage, "drivers/ahci", "AhciBlockDiscard", "lba", lba, "count", count);
    if (!AhciWriteMutationAllowed(AhciNoDiskWriteEnabled()))
    {
        return -1;
    }
    u32 slot_idx = 0u;
    u32 expected_gen = 0u;
    if (!AhciPortCookieDecode(static_cast<u64>(reinterpret_cast<uptr>(cookie)), &slot_idx, &expected_gen) ||
        slot_idx >= kMaxPorts)
        return -1;
    AhciIoFlightScope flight;
    Port* p = &g_ports[slot_idx];
    PortLockScope guard(p->lock);
    if (p->cookie_gen != expected_gen || !__atomic_load_n(&p->online, __ATOMIC_SEQ_CST))
        return -1;
    if (count == 0u)
        return -1;
    if (!AhciLba48RangeValid(lba, count, p->sector_count))
        return -1;

    u8* payload = p->scratch_virt + kIdentOffset;
    for (u32 i = 0u; i < kAtaDsmSectorBytes; ++i)
        payload[i] = 0;

    constexpr u32 kMaxRangesPerSector = kAtaDsmSectorBytes / kAtaDsmRangeBytes; // 64
    u32 desc_count = 0;
    u64 cur_lba = lba;
    u32 remaining = count;
    while (remaining > 0 && desc_count < kMaxRangesPerSector)
    {
        const u16 chunk = (remaining > 0xFFFFu) ? 0xFFFFu : static_cast<u16>(remaining);
        u8* d = payload + desc_count * kAtaDsmRangeBytes;
        d[0] = static_cast<u8>(cur_lba & 0xFFu);
        d[1] = static_cast<u8>((cur_lba >> 8u) & 0xFFu);
        d[2] = static_cast<u8>((cur_lba >> 16u) & 0xFFu);
        d[3] = static_cast<u8>((cur_lba >> 24u) & 0xFFu);
        d[4] = static_cast<u8>((cur_lba >> 32u) & 0xFFu);
        d[5] = static_cast<u8>((cur_lba >> 40u) & 0xFFu);
        d[6] = static_cast<u8>(chunk & 0xFFu);
        d[7] = static_cast<u8>((chunk >> 8u) & 0xFFu);
        cur_lba += chunk;
        remaining -= chunk;
        ++desc_count;
    }
    if (remaining > 0)
    {
        core::LogWithValue(core::LogLevel::Warn, "drivers/ahci", "discard: oversized request, tail dropped, remaining",
                           remaining);
        return -1;
    }

    auto* hdr = reinterpret_cast<CmdHeader*>(p->scratch_virt + kCmdListOffset);
    auto* tbl = reinterpret_cast<CmdTable*>(p->scratch_virt + kCmdTableOffset);
    const mm::PhysAddr tbl_phys = p->scratch_phys + kCmdTableOffset;
    const mm::PhysAddr payload_phys = p->scratch_phys + kIdentOffset;
    const bool s64a = ControllerSupports64BitDma(p->ctrl_idx);
    const bool ioc = ControllerUsesMsi(p->ctrl_idx);

    VolatileZero(hdr, sizeof(CmdHeader) * 32);
    hdr[0].flags = static_cast<u16>(sizeof(FisH2dReg) / 4);
    hdr[0].flags |= 1u << 6;
    hdr[0].prdtl = 1;
    hdr[0].prdbc = 0;
    hdr[0].ctba = static_cast<u32>(tbl_phys & 0xFFFFFFFFu);
    hdr[0].ctbau = s64a ? static_cast<u32>(tbl_phys >> 32u) : 0u;

    VolatileZero(tbl, sizeof(CmdTable));
    tbl->cfis.fis_type = kFisH2dRegister;
    tbl->cfis.pmport_c = 1u << 7;
    tbl->cfis.command = kAtaCmdDataSetManagement;
    tbl->cfis.featurel = kAtaDsmFeatureTrim;
    tbl->cfis.device = 1u << 6;
    tbl->cfis.countl = 1;
    tbl->cfis.counth = 0;

    tbl->prdt[0].dba = static_cast<u32>(payload_phys & 0xFFFFFFFFu);
    tbl->prdt[0].dbau = s64a ? static_cast<u32>(payload_phys >> 32u) : 0u;
    tbl->prdt[0].dbc = (kAtaDsmSectorBytes - 1u) | (ioc ? kPrdtIocBit : 0u);

    if (!IssueSlot0(*p, /*allow_irq=*/true))
    {
        if (AhciPortVanished(p->regs))
            AhciMarkGone(*p, "discard");
        else
            core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "discard: slot0 failed lba=", lba);
        return -1;
    }
    return 0;
}

constexpr BlockOps kAhciOps{
    .read = AhciBlockRead,
    .write = AhciBlockWrite,
    .flush = AhciBlockFlush,
    .discard = AhciBlockDiscard,
};

void NamePort(Port& p, u32 idx)
{
    const char* prefix = "sata";
    u32 w = 0;
    while (prefix[w] != 0)
    {
        p.name[w] = prefix[w];
        ++w;
    }
    if (idx >= 10)
    {
        p.name[w++] = static_cast<char>('0' + idx / 10);
    }
    p.name[w++] = static_cast<char>('0' + idx % 10);
    p.name[w] = 0;
}

bool BringUpPort(volatile u8* hba_base, u32 port_idx, u32 ctrl_idx)
{
    if (g_port_count >= kMaxPorts || ctrl_idx >= kMaxControllers || HbaDmaCut(ctrl_idx))
    {
        return false; // without DMA an IDENTIFY only runs out its 30 s budget
    }
    if (!AhciBar5PortInRange(g_ctrls[ctrl_idx].bar5_size, port_idx))
    {
        core::LogWith2Values(core::LogLevel::Warn, "drivers/ahci", "port window exceeds BAR5 size; skipping",
                             "port_idx", port_idx, "bar5_size", g_ctrls[ctrl_idx].bar5_size);
        return false;
    }
    volatile u8* port_regs = hba_base + kHbaPortsBase + static_cast<u64>(port_idx) * kHbaPortStride;

    // AHCI 1.3.1 §10.1.1: perform staggered spin-up when CAP.SSS is advertised.
    SpinUpPortIfNeeded(port_regs, g_ctrls[ctrl_idx].cap);

    const u32 sig = Reg(port_regs, kPortRegSig);
    const u32 ssts = Reg(port_regs, kPortRegSsts);
    if ((ssts & 0xFu) != kSstsDetReady)
    {
        return false;
    }
    if (!AhciSigIsSata(sig) && !AhciSigPending(sig))
    {
        core::LogWithString(core::LogLevel::Info, "drivers/ahci", "  skipping non-SATA port", "kind",
                            SignatureName(sig));
        return false;
    }

    const u32 slot_idx = g_port_count;
    Port& p = g_ports[slot_idx];
    p.regs = port_regs;
    p.port_idx = port_idx;
    p.ctrl_idx = ctrl_idx;
    p.scratch_dma = {};
    p.scratch_phys = 0;
    p.scratch_virt = nullptr;
    p.sector_count = 0;
    p.sector_size = 0;
    p.physical_sector_size = 0;
    p.block_handle = kBlockHandleInvalid;
    p.last_block_handle = kBlockHandleInvalid;
    p.cookie_gen = NextAhciCookieGen();
    p.online = false;
    p.detached = false;
    p.suspended_online = false;
    p.hba_owns_slot0 = false;
    p.irq_seq = 0;
    p.irq_status_latched = 0;
    p.io_wait = {};
    NamePort(p, g_port_count);

    {
        // DP-20: the scratch page (command list, received FIS, command table,
        // IDENTIFY/TRIM payload) is allocated mapped in the HBA's domain.
        mm::DmaDevice* dma = g_ctrls[ctrl_idx].dma;
        if (dma == nullptr)
        {
            core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "port skipped: HBA has no DMA domain; idx",
                               port_idx);
            return false;
        }
        auto r = mm::AllocDmaCoherent(*dma, mm::kPageSize, mm::Zone::Dma32);
        if (!r.has_value())
        {
            core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "port OOM: AllocDmaCoherent failed",
                               static_cast<u64>(r.error()));
            return false;
        }
        p.scratch_dma = r.value();
        p.scratch_phys = p.scratch_dma.phys;
        p.scratch_virt = static_cast<u8*>(p.scratch_dma.virt);
    }
    if (!AhciDmaReachable(p, p.scratch_phys, mm::kPageSize))
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "scratch page not in the HBA's DMA domain; idx",
                           port_idx);
        mm::FreeDmaCoherent(p.scratch_dma);
        p.scratch_dma = {};
        return false;
    }

    if (!PortStop(port_regs))
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "port stop before CLB/FB failed idx", port_idx);
        mm::FreeDmaCoherent(p.scratch_dma);
        p.scratch_dma = {};
        p.scratch_phys = 0;
        p.scratch_virt = nullptr;
        return false;
    }

    const bool s64a = ControllerSupports64BitDma(ctrl_idx);
    const mm::PhysAddr clb_phys = p.scratch_phys + kCmdListOffset;
    const mm::PhysAddr fb_phys = p.scratch_phys + kFisOffset;
    Reg(port_regs, kPortRegClb) = static_cast<u32>(clb_phys & 0xFFFFFFFFu);
    Reg(port_regs, kPortRegClbu) = s64a ? static_cast<u32>(clb_phys >> 32u) : 0u;
    Reg(port_regs, kPortRegFb) = static_cast<u32>(fb_phys & 0xFFFFFFFFu);
    Reg(port_regs, kPortRegFbu) = s64a ? static_cast<u32>(fb_phys >> 32u) : 0u;
    Reg(port_regs, kPortRegIe) = 0u;
    Reg(port_regs, kPortRegSerr) = 0xFFFFFFFFu;
    Reg(port_regs, kPortRegIs) = 0xFFFFFFFFu;

    if (!StartSataPort(p))
    {
        if (PortStop(port_regs))
            mm::FreeDmaCoherent(p.scratch_dma);
        p.scratch_dma = {};
        p.scratch_phys = 0;
        p.scratch_virt = nullptr;
        return false;
    }

    if (!IdentifyDevice(p))
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "IDENTIFY DEVICE failed idx", port_idx);
        const bool stopped = PortStop(port_regs);
        if (!stopped || p.hba_owns_slot0)
        {
            // The engine never stopped: the HBA may still write the IDENTIFY
            // buffer or received-FIS area. Leak the page rather than recycle it.
            core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "scratch page leaked (engine stuck) idx",
                               port_idx);
        }
        else
        {
            mm::FreeDmaCoherent(p.scratch_dma);
        }
        p.scratch_dma = {};
        p.scratch_phys = 0;
        p.scratch_virt = nullptr;
        p.hba_owns_slot0 = false;
        return false;
    }

    BlockDesc desc{};
    desc.name = p.name;
    desc.ops = &kAhciOps;
    desc.cookie = reinterpret_cast<void*>(static_cast<uptr>(AhciPortCookieEncode(slot_idx, p.cookie_gen)));
    desc.sector_size = p.sector_size;
    desc.sector_count = p.sector_count;
    desc.requires_direct_map_buffer = true;  // single PRD from VirtToPhys(buf)
    desc.dma_device = g_ctrls[ctrl_idx].dma; // bounce buffers outside the HBA's domain
    p.block_handle = BlockDeviceRegister(desc);
    if (p.block_handle == kBlockHandleInvalid)
    {
        core::Log(core::LogLevel::Error, "drivers/ahci", "block registry full");
        const bool stopped = PortStop(port_regs);
        if (stopped && !p.hba_owns_slot0)
            mm::FreeDmaCoherent(p.scratch_dma);
        else
            core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "scratch page leaked on register fail idx",
                               port_idx);
        p.scratch_dma = {};
        p.scratch_phys = 0;
        p.scratch_virt = nullptr;
        p.hba_owns_slot0 = false;
        return false;
    }
    p.last_block_handle = p.block_handle;
    p.online = true;
    p.detached = false;
    __atomic_fetch_add(&g_port_count, 1u, __ATOMIC_RELEASE);

    if (ControllerUsesMsi(ctrl_idx))
    {
        Reg(port_regs, kPortRegIs) = 0xFFFFFFFFu;
        Reg(port_regs, kPortRegIe) = kPortIeMask;
    }

    core::LogWith2Values(core::LogLevel::Info, "drivers/ahci", "  online", "port_idx", port_idx, "sectors",
                         p.sector_count);
    core::LogWithString(core::LogLevel::Info, "drivers/ahci", "  registered", "name", p.name);
    return true;
}

void EnableMmioAndBusMaster(pci::DeviceAddress addr)
{
    const u16 cmd = pci::PciConfigRead16(addr, 0x04);
    const u16 new_cmd = static_cast<u16>(cmd | 0x4u /*BM*/ | 0x2u /*MEM*/);
    if (new_cmd != cmd)
    {
        const u32 dword = pci::PciConfigRead32(addr, 0x04);
        const u32 new_dword = (dword & 0xFFFF0000u) | new_cmd;
        pci::PciConfigWrite32(addr, 0x04, new_dword);
    }
}

// EnableMmioAndBusMaster for an HBA that was already in use. After
// StopStuckHbaDma it is refused while an engine that would not stop is still
// running, because its last command may still point at memory that was handed
// back, and while a reset is unfinished (GHC.HR), when no register tells.
bool EnableBusMasterUnlessStuck(u32 ctrl_idx)
{
    sync::SpinLockGuard bme_guard(g_ahci_bme_lock);
    CachedCtrl& cc = g_ctrls[ctrl_idx];
    const bool cut = HbaDmaCut(ctrl_idx);
    if (cut && (Reg(cc.mmio, kHbaRegGhc) & kGhcHr) != 0u)
    {
        return false;
    }
    for (u32 i = 0u; cut && i < g_port_count; ++i)
    {
        const Port& p = g_ports[i];
        if (p.ctrl_idx == ctrl_idx && p.hba_owns_slot0 && p.regs != nullptr &&
            (Reg(p.regs, kPortRegCmd) & kCmdCr) != 0u)
        {
            return false;
        }
    }
    __atomic_store_n(&cc.dma_cut, false, __ATOMIC_SEQ_CST);
    EnableMmioAndBusMaster(cc.addr);
    return true;
}

// HBA reset (AHCI 1.3.1 sec 10.4.3), the step left when a port reset does not
// stop an engine. It drops every port's outstanding command and leaves all
// engines stopped with interrupts off, so every port of the HBA must be
// offline and idle. False if GHC.HR does not clear within the 1 s the spec
// allows: then nothing is known about the engines. Polls MMIO for up to 1 s.
// PxSIG reads all ones afterwards, until StartSataPort receives the signature.
// The links are down, and with staggered spin-up they stay down until the caller
// spins the ports up (BringUpPort, SpinUpOfflinePort).
bool ResetHba(CachedCtrl& cc)
{
    volatile u8* hba = cc.mmio;
    if (hba == nullptr || Reg(hba, kHbaRegGhc) == kMmioGone)
    {
        return false;
    }
    Reg(hba, kHbaRegGhc) |= kGhcAe; // GHC.HR is only defined with GHC.AE set
    Reg(hba, kHbaRegGhc) |= kGhcHr;
    if (!AhciPollMmio(hba, kHbaRegGhc, kGhcHr, 0u, /*budget_ms=*/1000, /*max_pause_iters=*/200000))
    {
        return false;
    }
    Reg(hba, kHbaRegGhc) = (Reg(hba, kHbaRegGhc) | kGhcAe) & ~kGhcIe;
    // Some HBAs lose the firmware's write-once capability bits in a reset.
    if (Reg(hba, kHbaRegCap) != cc.cap)
    {
        Reg(hba, kHbaRegCap) = cc.cap;
    }
    if (Reg(hba, kHbaRegPi) != cc.pi)
    {
        Reg(hba, kHbaRegPi) = cc.pi;
    }
    Reg(hba, kHbaRegIs) = 0xFFFFFFFFu;
    cc.silent_ports = 0u;
    return true;
}

// DP-20: claim the HBA's DMA identity before bus mastering is enabled and
// register the static panic bounce page in it (read-only: the HBA only reads
// it for WRITE DMA). A failed attach means the driver must not bind this HBA.
// A failed bounce map only disables panic dumps to this HBA. Process context.
bool AhciDmaAttach(CachedCtrl& cc, pci::DeviceAddress addr)
{
    auto r = mm::DmaDeviceAttach(0, addr.bus, addr.device, addr.function, "ahci");
    if (!r.has_value())
    {
        KLOG_WARN_V("drivers/ahci", "DMA domain attach failed; HBA not bound, error", static_cast<u64>(r.error()));
        cc.dma = nullptr;
        cc.panic_bounce_mapped = false;
        return false;
    }
    cc.dma = r.value();
    cc.panic_bounce_mapped =
        mm::DmaMapRange(*cc.dma, mm::VirtToPhys(g_panic_bounce), kPanicBounceBytes, /*write=*/false).has_value();
    if (!cc.panic_bounce_mapped)
        KLOG_WARN("drivers/ahci", "panic bounce page not mapped in the HBA's DMA domain; panic dumps refused");
    return true;
}

// Release the HBA's DMA identity once every port's scratch page was freed (or
// deliberately leaked). Detach unmaps whatever is still registered and
// destroys the domain fail-closed.
void AhciDmaDetach(CachedCtrl& cc)
{
    if (cc.dma == nullptr)
        return;
    if (cc.panic_bounce_mapped)
    {
        auto r = mm::DmaUnmapRange(*cc.dma, mm::VirtToPhys(g_panic_bounce), kPanicBounceBytes);
        if (!r.has_value())
            KLOG_WARN("drivers/ahci", "panic bounce unmap failed; DmaDeviceDetach destroys the domain anyway");
        cc.panic_bounce_mapped = false;
    }
    mm::DmaDeviceDetach(cc.dma);
    cc.dma = nullptr;
}

void BringUpController(const pci::Device& dev, u32 ctrl_idx)
{
    if (ctrl_idx >= kMaxControllers)
    {
        return;
    }
    const pci::Bar bar5 = pci::PciReadBar(dev.addr, 5);
    if (bar5.size == 0 || bar5.is_io || !AhciBar5HeaderSizeValid(bar5.size))
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "BAR5 missing, I/O, or undersized; bytes", bar5.size);
        return;
    }
    CachedCtrl& cc = g_ctrls[ctrl_idx];
    if (HbaDmaCut(ctrl_idx))
    {
        // A driver restart: the engine that cost this slot's HBA its bus
        // mastering may still be running.
        if (!ResetHba(cc))
        {
            KLOG_ERROR_V("drivers/ahci", "stuck HBA does not reset; not bound, ctrl", ctrl_idx);
            return;
        }
        __atomic_store_n(&cc.dma_cut, false, __ATOMIC_SEQ_CST);
    }
    if (!AhciDmaAttach(cc, dev.addr))
    {
        return;
    }
    EnableMmioAndBusMaster(dev.addr);

    volatile u8* hba = nullptr;
    if (cc.mmio != nullptr && cc.addr.bus == dev.addr.bus && cc.addr.device == dev.addr.device &&
        cc.addr.function == dev.addr.function && cc.bar5_phys == bar5.address && cc.bar5_size == bar5.size)
    {
        hba = cc.mmio;
    }
    else
    {
        // Shared arena window: a re-bind whose cached slot no longer matches
        // (controller order changed by a rescan) costs no new arena.
        void* mapped = mm::MapMmioShared(bar5.address, bar5.size);
        if (mapped == nullptr)
        {
            core::DebugPanicOrWarn("drivers/ahci", "MapMmio failed for HBA window");
            AhciDmaDetach(cc);
            return;
        }
        hba = static_cast<volatile u8*>(mapped);
        cc.addr = dev.addr;
        cc.bar5_phys = bar5.address;
        cc.bar5_size = bar5.size;
        cc.bar5_is_64bit = bar5.is_64bit;
        cc.mmio = hba;
    }
    cc.active = true;
    cc.msi_cap_offset = 0u;
    cc.msi_vector = 0u;
    cc.msi_64bit = false;

    const u32 init_cap = Reg(hba, kHbaRegCap);
    const u32 init_ghc = Reg(hba, kHbaRegGhc);
    if (init_cap == kMmioGone || init_ghc == kMmioGone)
    {
        core::Log(core::LogLevel::Error, "drivers/ahci", "HBA MMIO reads all-ones before GHC enable; aborting");
        cc.active = false;
        (void)DisableControllerBusMasterVerified(dev.addr);
        AhciDmaDetach(cc);
        return;
    }

    // Force AHCI-mode operation (GHC.AE=1); keep GHC.IE disabled until ports are up.
    Reg(hba, kHbaRegGhc) = (init_ghc | kGhcAe) & ~kGhcIe;

    const u32 cap = Reg(hba, kHbaRegCap);
    const u32 vs = Reg(hba, kHbaRegVs);
    const u32 pi = Reg(hba, kHbaRegPi);
    const u32 ghc = Reg(hba, kHbaRegGhc);
    const u32 num_ports = (cap & 0x1Fu) + 1u;
    cc.cap = cap;
    cc.pi = pi;
    cc.num_ports = num_ports;
    cc.silent_ports = 0u;
    cc.supports_64bit_dma = (cap & kAhciCapS64a) != 0u;

    core::LogWith2Values(core::LogLevel::Info, "drivers/ahci", "controller", "bar5_phys",
                         static_cast<u64>(bar5.address), "abar_mmio", reinterpret_cast<u64>(hba));
    core::LogWith2Values(core::LogLevel::Info, "drivers/ahci", "  caps", "cap", cap, "vs", vs);
    core::LogWith2Values(core::LogLevel::Info, "drivers/ahci", "  state", "ghc", ghc, "pi", pi);

    arch::SerialWrite("[I] drivers/ahci :   cap [");
    bool first = true;
    auto cap_bit = [&](u32 b, const char* n)
    {
        if ((cap & (1U << b)) == 0)
            return;
        if (!first)
            arch::SerialWrite("|");
        arch::SerialWrite(n);
        first = false;
    };
    cap_bit(13, "PMD");
    cap_bit(17, "PSC");
    cap_bit(18, "SSC");
    cap_bit(19, "PMP");
    cap_bit(20, "FBSS");
    cap_bit(24, "SCLO");
    cap_bit(25, "SAL");
    cap_bit(26, "SALP");
    cap_bit(27, "SSS");
    cap_bit(28, "SMPS");
    cap_bit(29, "SSNTF");
    cap_bit(30, "SNCQ");
    cap_bit(31, "S64A");
    if (!first)
        arch::SerialWrite("|");
    arch::SerialWrite("NP=");
    {
        char d[3] = {0, 0, 0};
        u32 n = (cap & 0x1Fu) + 1u;
        if (n >= 10)
        {
            d[0] = static_cast<char>('0' + (n / 10));
            d[1] = static_cast<char>('0' + (n % 10));
        }
        else
        {
            d[0] = static_cast<char>('0' + n);
        }
        arch::SerialWrite(d);
    }
    arch::SerialWrite("]\n");

    arch::SerialWrite("[I] drivers/ahci :   vs ");
    {
        const u32 maj = (vs >> 16) & 0xFFFF;
        const u32 min = (vs >> 8) & 0xFF;
        const u32 sub = vs & 0xFF;
        char buf[6] = {0, 0, 0, 0, 0, 0};
        buf[0] = static_cast<char>('0' + (maj % 10));
        buf[1] = '.';
        buf[2] = static_cast<char>('0' + ((min >> 4) & 0xF));
        buf[3] = static_cast<char>('0' + (min & 0xF));
        buf[4] = '.';
        buf[5] = 0;
        arch::SerialWrite(buf);
        char tail[3] = {static_cast<char>('0' + ((sub >> 4) & 0xF)), static_cast<char>('0' + (sub & 0xF)), 0};
        arch::SerialWrite(tail);
    }
    arch::SerialWrite("\n");

    arch::SerialWrite("[I] drivers/ahci :   ghc [");
    bool gfirst = true;
    auto gbit = [&](u32 b, const char* n)
    {
        if ((ghc & (1U << b)) == 0)
            return;
        if (!gfirst)
            arch::SerialWrite("|");
        arch::SerialWrite(n);
        gfirst = false;
    };
    gbit(31, "AE");
    gbit(2, "MRSM");
    gbit(1, "IE");
    gbit(0, "HR");
    if (gfirst)
        arch::SerialWrite("none");
    arch::SerialWrite("]\n");

    core::LogWithValue(core::LogLevel::Info, "drivers/ahci", "  num_ports", num_ports);

    for (u32 i = 0; i < num_ports && i < 32; ++i)
    {
        if ((pi & (1U << i)) == 0)
        {
            continue;
        }
        if (!AhciBar5PortInRange(bar5.size, i))
        {
            core::LogWith2Values(core::LogLevel::Warn, "drivers/ahci", "port outside BAR5; skipping", "port_idx", i,
                                 "bar5_size", bar5.size);
            continue;
        }
        BringUpPort(hba, i, ctrl_idx);
    }

    // Bind optional single-MSI after initial polled IDENTIFY bring-up completes.
    TryBindControllerMsi(cc, ctrl_idx);
}

void SerialWriteProbeBdf(u16 bdf)
{
    constexpr char kHex[] = "0123456789abcdef";
    const u8 bus = static_cast<u8>(bdf >> 8u);
    const u8 dev = static_cast<u8>((bdf >> 3u) & 0x1Fu);
    const char buf[8] = {kHex[bus >> 4u],
                         kHex[bus & 0xFu],
                         ':',
                         kHex[dev >> 4u],
                         kHex[dev & 0xFu],
                         '.',
                         static_cast<char>('0' + (bdf & 0x7u)),
                         '\0'};
    arch::SerialWrite(buf);
}

// Out-of-domain DMA proof for the QEMU IOMMU smoke (`iommu-fault-probe=1`,
// never on a production command line). Issues one IDENTIFY on the first online
// port whose PRD points at a freshly allocated, pattern-filled frame that is NOT
// registered in the HBA's DMA domain, then a normal IDENTIFY into the scratch
// page. Verdicts (one `[dma-fault-probe]` line, a CI sentinel):
//   PASS    isolated domain AND the IOMMU recorded a fault from this BDF at the
//           frame AND the frame is unchanged AND the follow-up IDENTIFY worked.
//   BLOCKED isolated domain, the IDENTIFY completed, the frame is unchanged
//           and the follow-up worked, but no fault was recorded: the write was
//           stopped, the fault report is missing. QEMU's amd-iommu before
//           v10.2.0 logs no event for an all-zero PTE (hw/i386/amd_iommu.c
//           amdvi_page_walk returns before amdvi_page_fault), so the smoke
//           accepts this verdict only there; everywhere else it is a failure.
//   NOFAULT no isolated domain (iommu=passthrough/off), no fault recorded and
//           the frame WAS written: the negative control proving both the
//           fault leg and the unchanged leg can fail.
//   SKIP    no IOMMU in the firmware tables, or no online SATA port.
//   FAIL    anything else (the flags say which leg tripped).
// Process context (takes the port mutex, allocates a frame, may sleep).
constexpr u32 kDmaFaultProbePollAttempts = 20u;

void AhciDmaFaultProbe()
{
    Port* p = nullptr;
    for (u32 i = 0; i < g_port_count; ++i)
    {
        if (g_ports[i].online && g_ports[i].scratch_virt != nullptr && g_ports[i].ctrl_idx < kMaxControllers &&
            g_ctrls[g_ports[i].ctrl_idx].dma != nullptr)
        {
            p = &g_ports[i];
            break;
        }
    }
    const bool no_iommu = iommu::IommuDetectedVendor() == iommu::IommuVendor::None;
    if (no_iommu || p == nullptr)
    {
        // No IOMMU is the more fundamental reason: report it first.
        arch::SerialWrite(no_iommu ? "[dma-fault-probe] SKIP reason=no-iommu\n"
                                   : "[dma-fault-probe] SKIP reason=no-online-sata-port\n");
        return;
    }
    const CachedCtrl& cc = g_ctrls[p->ctrl_idx];
    const u16 bdf = static_cast<u16>((static_cast<u16>(cc.addr.bus) << 8u) |
                                     static_cast<u16>((cc.addr.device & 0x1Fu) << 3u) | (cc.addr.function & 0x7u));
    const bool isolated = mm::DmaDeviceIsolated(*cc.dma);

    auto frame_r = mm::AllocateFrame(); // deliberately NOT mapped in the domain
    if (!frame_r)
    {
        arch::SerialWrite("[dma-fault-probe] FAIL reason=oom\n");
        return;
    }
    const mm::PhysAddr frame = frame_r.value();
    auto* bytes = static_cast<u8*>(mm::PhysToVirt(frame));
    for (u64 i = 0; i < mm::kPageSize; ++i)
        bytes[i] = static_cast<u8>(0xA5u ^ (i & 0xFFu));

    bool issued = false;
    bool followup = false;
    bool engine_stuck = false;
    iommu::IommuFaultInfo info{};
    bool faulted = false;
    {
        PortLockScope guard(p->lock);
        BuildCmd(*p, kAtaCmdIdentify, 0, 1, frame, kAtaIdentifyBytes, /*dir_write=*/false, /*ioc=*/false);
        issued = IssueSlot0(*p, /*allow_irq=*/false);
        engine_stuck = p->hba_owns_slot0;
    }
    // Drain the fault ring with the port lock dropped: IommuFaultPoll may
    // wait for a fault-suppression flush. It is single-consumer, so when the
    // heartbeat holds it this call returns 0 and the heartbeat records the
    // fault instead; retry briefly until the per-source record shows up.
    for (u32 attempt = 0; attempt < kDmaFaultProbePollAttempts && !faulted; ++attempt)
    {
        if (attempt != 0)
            sched::SchedSleepTicks(1);
        (void)iommu::IommuFaultPoll();
        faulted = iommu::IommuLastFaultFor(bdf, &info) && (info.addr & ~(mm::kPageSize - 1u)) == frame;
    }
    if (!engine_stuck)
    {
        PortLockScope guard(p->lock);
        followup = IdentifyDevice(*p);
    }
    bool unchanged = true;
    for (u64 i = 0; i < kAtaIdentifyBytes; ++i)
        unchanged = unchanged && bytes[i] == static_cast<u8>(0xA5u ^ (i & 0xFFu));
    // A stuck engine may still write the frame later: leak it, never recycle.
    if (!engine_stuck)
        mm::FreeFrame(frame);

    const bool pass = isolated && faulted && unchanged && followup;
    const bool blocked = isolated && !faulted && issued && unchanged && followup;
    const bool nofault = !isolated && !faulted && !unchanged && followup;
    const char* verdict = "[dma-fault-probe] FAIL bdf=";
    if (pass)
        verdict = "[dma-fault-probe] PASS bdf=";
    else if (blocked)
        verdict = "[dma-fault-probe] BLOCKED bdf=";
    else if (nofault)
        verdict = "[dma-fault-probe] NOFAULT bdf=";
    {
        arch::SerialLineGuard line;
        arch::SerialWrite(verdict);
        SerialWriteProbeBdf(bdf);
        arch::SerialWrite(" addr=");
        arch::SerialWriteHex(faulted ? info.addr : frame);
        arch::SerialWrite(isolated ? " isolated=1" : " isolated=0");
        arch::SerialWrite(faulted ? " fault=1" : " fault=0");
        arch::SerialWrite(unchanged ? " unchanged=1" : " unchanged=0");
        arch::SerialWrite(issued ? " issued=1" : " issued=0");
        arch::SerialWrite(followup ? " followup=1\n" : " followup=0\n");
    }
    if (!pass && !blocked && !nofault)
        KLOG_WARN_V("drivers/ahci", "DMA fault probe FAIL; frame", frame);
}

} // namespace

void AhciSetNoDiskWrite(bool enable)
{
    __atomic_store_n(&g_ahci_no_disk_write, enable, __ATOMIC_SEQ_CST);
    if (enable)
    {
        KLOG_WARN("drivers/ahci", "no-disk-write=1 active — all AHCI writes/discards/panic-dumps refused fail-closed");
    }
}

bool AhciNoDiskWriteEnabled()
{
    return __atomic_load_n(&g_ahci_no_disk_write, __ATOMIC_ACQUIRE) || ::duetos::core::BootNoDiskWrite();
}

void AhciInit()
{
    KLOG_TRACE_SCOPE("drivers/ahci", "AhciInit");
    AhciLifecycleLockScope life_guard;
    if (g_init_done)
    {
        return;
    }
    g_init_done = true;
    g_port_count = 0;

    u32 ctrl_idx = 0;
    u32 found = 0;
    for (u64 i = 0; i < pci::PciDeviceCount() && ctrl_idx < kMaxControllers; ++i)
    {
        const pci::Device& d = pci::PciDevice(i);
        if (d.class_code != kPciClassMassStorage || d.subclass != kPciSubclassSata || d.prog_if != kPciProgIfAhci)
        {
            continue;
        }
        ++found;
        BringUpController(d, ctrl_idx++);
    }
    if (found == 0)
    {
        core::Log(core::LogLevel::Warn, "drivers/ahci", "no AHCI controller on any PCI bus");
        if (core::BootIommuFaultProbeRequested())
            arch::SerialWrite("[dma-fault-probe] SKIP reason=no-ahci-controller\n");
        return;
    }
    core::LogWith2Values(core::LogLevel::Info, "drivers/ahci", "summary", "controllers", found, "sata_ports_online",
                         g_port_count);
    if (core::BootIommuFaultProbeRequested())
    {
        AhciDmaFaultProbe();
    }
}

void AhciTeardown()
{
    KLOG_TRACE_SCOPE("drivers/ahci", "AhciTeardown");
    AhciLifecycleLockScope life_guard;
    if (!g_init_done)
    {
        return;
    }
    bool ctrl_msi_disabled[kMaxControllers] = {};
    bool ctrl_bme_off[kMaxControllers] = {};
    bool port_stopped[kMaxPorts] = {};

    // Pass 1: disable controller MSI + GHC.IE first so no IRQ fires during teardown.
    for (u32 c = 0; c < kMaxControllers; ++c)
    {
        if (g_ctrls[c].active)
        {
            ctrl_msi_disabled[c] = DisableControllerMsi(g_ctrls[c]);
        }
    }
    // Pass 2: per port under p.lock, mark offline, bump cookie_gen, and stop port DMA.
    const u32 count = g_port_count;
    for (u32 i = 0; i < count; ++i)
    {
        Port& p = g_ports[i];
        PortLockScope guard(p.lock);
        __atomic_store_n(&p.online, false, __ATOMIC_RELEASE);
        p.cookie_gen = NextAhciCookieGen();
        if (p.regs == nullptr)
        {
            port_stopped[i] = !p.hba_owns_slot0;
        }
        else if (Reg(p.regs, kPortRegSsts) == kMmioGone)
        {
            // Absent/all-ones MMIO cannot confirm the command engine stopped;
            // require verified controller BME-off before freeing scratch_dma.
            port_stopped[i] = false;
        }
        else
        {
            Reg(p.regs, kPortRegIe) = 0u;
            const bool stopped = PortStop(p.regs);
            ClearPortSerrRw1c(p.regs);
            if (!stopped)
                p.hba_owns_slot0 = true;
            port_stopped[i] = stopped && !p.hba_owns_slot0;
        }
        if (p.block_handle != kBlockHandleInvalid)
        {
            (void)BlockDeviceUnregister(p.block_handle);
            p.block_handle = kBlockHandleInvalid;
        }
        p.regs = nullptr;
    }
    // Pass 3: disable PCI Bus Master Enable across active controllers with readback.
    for (u32 c = 0; c < kMaxControllers; ++c)
    {
        if (!g_ctrls[c].active)
        {
            continue;
        }
        ctrl_bme_off[c] = DisableControllerBusMasterVerified(g_ctrls[c].addr);
        if (g_ctrls[c].msi_vector != 0u)
        {
            if (ctrl_bme_off[c] && ctrl_msi_disabled[c])
                arch::IrqFreeVector(g_ctrls[c].msi_vector);
            else
                core::LogWithValue(core::LogLevel::Error, "drivers/ahci",
                                   "teardown: MSI/BME disable unverified; quarantining vector", g_ctrls[c].msi_vector);
        }
        g_ctrls[c].msi_vector = 0u;
        g_ctrls[c].msi_cap_offset = 0u;
        g_ctrls[c].active = false;
    }
    // Pass 4: per port under p.lock, free scratch_dma only when both port stop
    // (!hba_owns_slot0) and controller BME-off are verified, and reset all
    // non-lock fields.
    for (u32 i = 0; i < count; ++i)
    {
        Port& p = g_ports[i];
        PortLockScope guard(p.lock);
        const bool can_free =
            (port_stopped[i] && !p.hba_owns_slot0) && (p.ctrl_idx < kMaxControllers && ctrl_bme_off[p.ctrl_idx]);
        if (p.scratch_dma.virt != nullptr)
        {
            if (can_free)
            {
                mm::FreeDmaCoherent(p.scratch_dma);
            }
            else
            {
                core::LogWithValue(core::LogLevel::Error, "drivers/ahci",
                                   "teardown: DMA stop unverified; retaining scratch page idx", p.port_idx);
            }
        }
        p.port_idx = 0;
        p.ctrl_idx = 0;
        p.scratch_dma = {};
        p.scratch_phys = 0;
        p.scratch_virt = nullptr;
        p.sector_count = 0;
        p.sector_size = 0;
        p.physical_sector_size = 0;
        p.block_handle = kBlockHandleInvalid;
        p.last_block_handle = kBlockHandleInvalid;
        p.name[0] = '\0';
        p.online = false;
        p.detached = false;
        p.hba_owns_slot0 = false;
        p.irq_seq = 0;
        p.irq_status_latched = 0;
    }
    // Pass 5: every scratch page is unmapped (or leaked); release each HBA's
    // DMA identity (domain destroyed fail-closed).
    for (u32 c = 0; c < kMaxControllers; ++c)
    {
        AhciDmaDetach(g_ctrls[c]);
    }
    g_port_count = 0;
    g_init_done = false;
    g_ahci_suspended = false;
    KLOG_INFO("drivers/ahci", "teardown — all SATA ports offline");
}

namespace
{

struct SentinelField
{
    const char* key;
    u32 value;
};

// Structural power-path sentinel, `<head> k1=v1 k2=v2 ...`, written with
// ONE serial call so peer CPUs' klog cannot split it (the shutdown and S3
// smokes grep it).
void AhciPowerSentinel(const char* head, const SentinelField* fields, u32 count)
{
    char line[80];
    u32 len = 0;
    auto put = [&](const char* s)
    {
        for (u32 k = 0; s[k] != '\0' && len + 2u < sizeof(line); ++k)
            line[len++] = s[k];
    };
    auto put_dec = [&](u32 v)
    {
        char digits[10];
        u32 n = 0;
        do
        {
            digits[n++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        } while (v != 0u && n < sizeof(digits));
        while (n > 0u && len + 2u < sizeof(line))
            line[len++] = digits[--n];
    };
    put(head);
    for (u32 i = 0; i < count; ++i)
    {
        put(" ");
        put(fields[i].key);
        put("=");
        put_dec(fields[i].value);
    }
    line[len++] = '\n';
    line[len] = '\0';
    arch::SerialWrite(line);
}

} // namespace

::duetos::power::SuspendVerdict AhciSuspendPrepare()
{
    AhciLifecycleLockScope life_guard;
    if (!g_init_done || g_port_count == 0u)
        return ::duetos::power::SuspendVerdict::Ready;
    if (__atomic_load_n(&g_ahci_in_flight, __ATOMIC_ACQUIRE) != 0u)
        return ::duetos::power::SuspendVerdict::Refuse;

    for (u32 i = 0u; i < g_port_count; ++i)
    {
        g_ports[i].suspended_online = __atomic_load_n(&g_ports[i].online, __ATOMIC_ACQUIRE);
        __atomic_store_n(&g_ports[i].online, false, __ATOMIC_SEQ_CST);
    }
    if (__atomic_load_n(&g_ahci_in_flight, __ATOMIC_SEQ_CST) != 0u)
    {
        for (u32 i = 0u; i < g_port_count; ++i)
        {
            if (g_ports[i].suspended_online)
                __atomic_store_n(&g_ports[i].online, true, __ATOMIC_RELEASE);
            g_ports[i].suspended_online = false;
        }
        return ::duetos::power::SuspendVerdict::Refuse;
    }

    // S3 removes drive power: commit each drive's volatile write cache
    // first. Admission is closed and nothing is in flight, so slot 0 is
    // ours; MSI / PxIE are still armed, hence the IRQ-aware wait. A failed
    // flush refuses the suspend and reopens every port recovery did not
    // detach.
    if (AhciWriteMutationAllowed(AhciNoDiskWriteEnabled()))
    {
        bool flush_failed = false;
        u32 flush_ports = 0u;
        u32 flushed = 0u;
        for (u32 i = 0u; i < g_port_count && !flush_failed; ++i)
        {
            Port& p = g_ports[i];
            if (!p.suspended_online || p.regs == nullptr || p.scratch_virt == nullptr || p.hba_owns_slot0)
                continue;
            ++flush_ports;
            PortLockScope guard(p.lock);
            if (PortFlushCacheLocked(p))
            {
                ++flushed;
            }
            else
            {
                KLOG_WARN_V("drivers/ahci", "suspend refused: FLUSH CACHE EXT failed; port", p.port_idx);
                flush_failed = true;
            }
        }
        const SentinelField flush_fields[] = {{"ports", flush_ports}, {"flushed", flushed}};
        AhciPowerSentinel("[ahci] suspend-flush", flush_fields, 2u);
        if (flush_failed)
        {
            for (u32 i = 0u; i < g_port_count; ++i)
            {
                if (g_ports[i].suspended_online && !g_ports[i].detached && !g_ports[i].hba_owns_slot0)
                    __atomic_store_n(&g_ports[i].online, true, __ATOMIC_RELEASE);
                g_ports[i].suspended_online = false;
            }
            return ::duetos::power::SuspendVerdict::Refuse;
        }
    }

    for (u32 c = 0u; c < kMaxControllers; ++c)
    {
        if (g_ctrls[c].active)
        {
            (void)DisableControllerMsi(g_ctrls[c]);
        }
    }
    for (u32 i = 0u; i < g_port_count; ++i)
    {
        Port& p = g_ports[i];
        if (p.suspended_online && p.regs != nullptr && Reg(p.regs, kPortRegSsts) != kMmioGone)
        {
            Reg(p.regs, kPortRegIe) = 0u;
            if (!PortStop(p.regs))
                p.hba_owns_slot0 = true;
        }
    }
    for (u32 c = 0u; c < kMaxControllers; ++c)
    {
        if (!g_ctrls[c].active)
            continue;
        (void)DisableControllerBusMasterVerified(g_ctrls[c].addr);
    }
    g_ahci_suspended = true;
    return ::duetos::power::SuspendVerdict::Ready;
}

void AhciSuspendResume()
{
    AhciLifecycleLockScope life_guard;
    if (!g_ahci_suspended)
        return;
    g_ahci_suspended = false;

    for (u32 c = 0u; c < kMaxControllers; ++c)
    {
        CachedCtrl& cc = g_ctrls[c];
        if (!cc.active || cc.mmio == nullptr)
            continue;
        // Restore ABAR (BAR5) if S3 platform reset cleared it (zero MapMmio).
        if (cc.bar5_phys != 0u)
        {
            const u32 cur_lo = pci::PciConfigRead32(cc.addr, 0x24);
            if (cur_lo != 0xFFFFFFFFu && (cur_lo & ~0xFu) == 0u)
            {
                const u32 lo = static_cast<u32>(cc.bar5_phys & 0xFFFFFFF0ULL) | (cur_lo & 0xFu);
                pci::PciConfigWrite32(cc.addr, 0x24, lo);
            }
        }
        if (!EnableBusMasterUnlessStuck(c))
        {
            // Its ports stay offline; the hotplug poll resets the HBA.
            KLOG_WARN_V("drivers/ahci", "resume: port engine still stuck, HBA stays without bus mastering; ctrl", c);
            for (u32 i = 0u; i < g_port_count; ++i)
            {
                if (g_ports[i].ctrl_idx == c)
                    g_ports[i].suspended_online = false;
            }
            continue;
        }
        if (Reg(cc.mmio, kHbaRegCap) != kMmioGone)
        {
            Reg(cc.mmio, kHbaRegGhc) = (Reg(cc.mmio, kHbaRegGhc) | kGhcAe) & ~kGhcIe;
            Reg(cc.mmio, kHbaRegIs) = 0xFFFFFFFFu;
        }
        cc.silent_ports = 0u;
    }

    for (u32 i = 0u; i < g_port_count; ++i)
    {
        Port& p = g_ports[i];
        if (!p.suspended_online)
            continue;
        p.suspended_online = false;
        if (p.regs == nullptr || p.scratch_phys == 0)
            continue;
        if (p.ctrl_idx < kMaxControllers)
        {
            SpinUpPortIfNeeded(p.regs, g_ctrls[p.ctrl_idx].cap);
        }
        if (AhciPortVanished(p.regs))
            continue;
        if (!PortStop(p.regs))
            continue;
        const bool s64a = ControllerSupports64BitDma(p.ctrl_idx);
        const mm::PhysAddr clb_phys = p.scratch_phys + kCmdListOffset;
        const mm::PhysAddr fb_phys = p.scratch_phys + kFisOffset;
        Reg(p.regs, kPortRegClb) = static_cast<u32>(clb_phys & 0xFFFFFFFFu);
        Reg(p.regs, kPortRegClbu) = s64a ? static_cast<u32>(clb_phys >> 32u) : 0u;
        Reg(p.regs, kPortRegFb) = static_cast<u32>(fb_phys & 0xFFFFFFFFu);
        Reg(p.regs, kPortRegFbu) = s64a ? static_cast<u32>(fb_phys >> 32u) : 0u;
        Reg(p.regs, kPortRegSerr) = 0xFFFFFFFFu;
        Reg(p.regs, kPortRegIs) = 0xFFFFFFFFu;
        if (PortStart(p.regs))
        {
            if (ControllerUsesMsi(p.ctrl_idx))
            {
                Reg(p.regs, kPortRegIe) = kPortIeMask;
            }
            __atomic_store_n(&p.online, true, __ATOMIC_RELEASE);
        }
    }

    for (u32 c = 0u; c < kMaxControllers; ++c)
    {
        CachedCtrl& cc = g_ctrls[c];
        if (cc.active && cc.mmio != nullptr && cc.msi_vector != 0u && Reg(cc.mmio, kHbaRegCap) != kMmioGone)
        {
            if (ProgramControllerMsi(cc, cc.msi_vector))
            {
                Reg(cc.mmio, kHbaRegGhc) |= kGhcIe;
            }
        }
    }
    KLOG_INFO("drivers/ahci", "S3 resume complete (existing MMIO + DMA buffers restored)");
}

namespace
{

// Shutdown never sleeps on a port mutex: the caller may hold other locks
// (the compositor mutex on the menu path), and a holder of p.lock is an
// in-flight command that finishes within IssueSlot0's bounded budget.
// Spin a try-lock against a 2 s deadline instead.
bool AhciShutdownTryLock(sched::Mutex& m)
{
    const bool have_hpet = AhciHpetOnline();
    const u64 deadline = have_hpet ? AhciHpetDeadlineMs(2000) : 0;
    u64 iters = 0;
    while (!sched::MutexTryLock(&m))
    {
        if (have_hpet ? AhciHpetDeadlinePassed(deadline) : (++iters >= 20'000'000ULL))
            return false;
        CpuPause();
    }
    return true;
}

} // namespace

void AhciShutdownPrepare(::duetos::power::ShutdownKind kind)
{
    if (!AhciShutdownTryLock(g_ahci_lifecycle_lock))
    {
        KLOG_WARN("drivers/ahci", "shutdown: lifecycle lock busy past budget; skipping quiesce");
        return;
    }
    struct UnlockLife
    {
        ~UnlockLife() { sched::MutexUnlock(&g_ahci_lifecycle_lock); }
    } unlock_life;
    if (!g_init_done || g_ahci_suspended)
        return;
    const bool allow_flush = AhciWriteMutationAllowed(AhciNoDiskWriteEnabled());
    const bool power_off = (kind == ::duetos::power::ShutdownKind::PowerOff);
    u32 ports = 0;
    u32 flushed = 0;
    u32 parked = 0;
    for (u32 i = 0; i < g_port_count; ++i)
    {
        Port& p = g_ports[i];
        if (!__atomic_load_n(&p.online, __ATOMIC_ACQUIRE))
            continue;
        if (!AhciShutdownTryLock(p.lock))
        {
            KLOG_WARN_V("drivers/ahci", "shutdown: port busy past budget; cache not flushed, port", p.port_idx);
            continue;
        }
        // Close admission first: a writer queued on p.lock sees offline.
        const bool was_online = __atomic_exchange_n(&p.online, false, __ATOMIC_SEQ_CST);
        if (was_online && p.regs != nullptr && p.scratch_virt != nullptr && !p.hba_owns_slot0)
        {
            ++ports;
            if (allow_flush)
            {
                if (PortFlushCacheLocked(p))
                    ++flushed;
                else
                    KLOG_WARN_V("drivers/ahci", "shutdown: FLUSH CACHE EXT failed; port", p.port_idx);
            }
            // Reboot keeps media powered: spinning a disk down only to spin
            // it up again is wasted wear (Linux sd_shutdown parity).
            // Slot0FailedLocked may have taken the port away above.
            if (power_off && !p.hba_owns_slot0 && !AhciPortVanished(p.regs))
            {
                BuildNonDataCmd(p, kAtaCmdStandbyImmediate);
                if (IssueSlot0(p, /*allow_irq=*/true))
                    ++parked;
                else
                    KLOG_WARN_V("drivers/ahci", "shutdown: STANDBY IMMEDIATE failed; port", p.port_idx);
            }
            if (!p.hba_owns_slot0 && Reg(p.regs, kPortRegSsts) != kMmioGone)
            {
                Reg(p.regs, kPortRegIe) = 0u;
                (void)PortStop(p.regs);
            }
        }
        sched::MutexUnlock(&p.lock);
    }

    // Structural sentinel, one write (the shutdown smoke greps it).
    const SentinelField fields[] = {{"ports", ports}, {"flushed", flushed}, {"standby", parked}};
    AhciPowerSentinel("[ahci] shutdown quiesce", fields, 3u);
}

void AhciSelfTest()
{
    KLOG_TRACE_SCOPE("drivers/ahci", "AhciSelfTest");
    using arch::SerialWrite;

    {
        static volatile u32 fake_port[0x40 / 4];
        for (u32 i = 0; i < 0x40 / 4; ++i)
            fake_port[i] = 0;
        auto* fp = reinterpret_cast<volatile u8*>(fake_port);
        bool ok = true;
        Reg(fp, kPortRegSsts) = 0x00000133u;
        ok = ok && !AhciPortVanished(fp);
        Reg(fp, kPortRegSsts) = kMmioGone;
        ok = ok && AhciPortVanished(fp);
        Reg(fp, kPortRegSsts) = 0x00000000u;
        ok = ok && AhciPortVanished(fp);
        Reg(fp, kPortRegSsts) = 0x00000131u;
        ok = ok && AhciPortVanished(fp);
        if (!ok)
        {
            SerialWrite("[ahci] self-test FAILED: surprise-removal predicate misclassified\n");
            KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0xA4C1u);
        }
        else
        {
            SerialWrite("[ahci-selftest] PASS (surprise-removal predicate)\n");
        }
    }

    if (g_port_count == 0)
    {
        SerialWrite("[ahci] self-test skipped (no SATA drives online)\n");
        return;
    }

    Port& p = g_ports[0];
    if (!p.online || p.block_handle == kBlockHandleInvalid)
    {
        SerialWrite("[ahci] self-test FAILED: port 0 not online\n");
        return;
    }

    static u8 scratch[kAhciMaxSectorBytes];
    if (p.sector_size == 0u || p.sector_size > sizeof(scratch))
    {
        SerialWrite("[ahci] self-test FAILED: sector size exceeds scratch\n");
        return;
    }
    VolatileZero(scratch, p.sector_size);

    const i32 rc = BlockDeviceRead(p.block_handle, 0, 1, scratch);
    if (rc != 0)
    {
        SerialWrite("[ahci] self-test FAILED: LBA 0 read returned error\n");
        return;
    }
    if (scratch[510] != 0x55 || scratch[511] != 0xAA)
    {
        SerialWrite("[ahci] self-test WARN: LBA 0 missing 0x55AA (backing not GPT?)\n");
        return;
    }
    SerialWrite("[ahci] self-test OK (LBA 0 read + 0x55AA signature present)\n");
}

void AhciHealthPoll()
{
    AhciLifecycleTryLockScope life_guard;
    if (!life_guard.Acquired() || g_ahci_suspended || !g_init_done)
        return;
    for (u32 i = 0; i < g_port_count; ++i)
    {
        Port& p = g_ports[i];
        PortTryLockScope port_guard(p.lock);
        if (!port_guard.Acquired())
            continue;
        if (__atomic_load_n(&p.online, __ATOMIC_ACQUIRE) && p.regs != nullptr && AhciPortVanished(p.regs))
        {
            (void)DetachPortLocked(p, "poll");
        }
    }
}

namespace
{

bool DetachPortSlot(u32 slot_idx, const char* reason)
{
    if (slot_idx >= g_port_count)
        return false;
    PortLockScope guard(g_ports[slot_idx].lock);
    return DetachPortLocked(g_ports[slot_idx], reason);
}

// Re-enumerate a detached port. Caller MUST hold p.lock (and have checked
// g_ahci_suspended / g_init_done); the lock is never dropped inside.
bool ReattachPortLocked(Port& p)
{
    const u32 port_idx = p.port_idx;
    if (__atomic_load_n(&p.online, __ATOMIC_ACQUIRE))
    {
        if (p.regs != nullptr && !AhciPortVanished(p.regs))
            return true;
        (void)DetachPortLocked(p, "reattach-stale");
    }
    else if (p.block_handle != kBlockHandleInvalid)
    {
        // Taken offline without a detach (StopStuckHbaDma, a failed resume):
        // retire the old handle, or the reattach below would register a second.
        (void)DetachPortLocked(p, "reattach-offline");
    }
    if (p.regs == nullptr)
    {
        if (p.ctrl_idx < kMaxControllers && g_ctrls[p.ctrl_idx].active && g_ctrls[p.ctrl_idx].mmio != nullptr &&
            AhciBar5PortInRange(g_ctrls[p.ctrl_idx].bar5_size, p.port_idx))
            p.regs = g_ctrls[p.ctrl_idx].mmio + kHbaPortsBase + static_cast<u64>(p.port_idx) * kHbaPortStride;
        else
            return false;
    }
    if (p.ctrl_idx < kMaxControllers)
    {
        SpinUpPortIfNeeded(p.regs, g_ctrls[p.ctrl_idx].cap);
    }
    const u32 ssts = Reg(p.regs, kPortRegSsts);
    const u32 sig = Reg(p.regs, kPortRegSig);
    if (!AhciSstsLinkUp(ssts) || (!AhciSigIsSata(sig) && !AhciSigPending(sig)))
        return false;

    mm::DmaDevice* const dma = (p.ctrl_idx < kMaxControllers) ? g_ctrls[p.ctrl_idx].dma : nullptr;
    if (dma == nullptr)
        return false; // HBA lost its DMA identity (teardown): never re-program the port
    if (p.scratch_virt == nullptr || p.scratch_phys == 0)
    {
        auto r = mm::AllocDmaCoherent(*dma, mm::kPageSize, mm::Zone::Dma32);
        if (!r.has_value())
        {
            core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "reattach OOM: AllocDmaCoherent failed",
                               static_cast<u64>(r.error()));
            return false;
        }
        p.scratch_dma = r.value();
        p.scratch_phys = p.scratch_dma.phys;
        p.scratch_virt = static_cast<u8*>(p.scratch_dma.virt);
    }
    // AHCI 1.3.1 sec 3.3.1/3.3.3: PxCLB/PxFB may only be re-programmed (and
    // the command list rewritten) once PxCMD.CR and FR read 0.
    if (!PortStop(p.regs))
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "reattach: command engine still running idx",
                           port_idx);
        return false;
    }
    p.hba_owns_slot0 = false;
    if (!EnableBusMasterUnlessStuck(p.ctrl_idx))
    {
        return false; // another port of this HBA is still stuck: no DMA yet
    }
    if (!AhciDmaReachable(p, p.scratch_phys, mm::kPageSize))
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "reattach: scratch page not in the DMA domain idx",
                           port_idx);
        return false;
    }
    VolatileZero(p.scratch_virt, mm::kPageSize);

    const bool s64a = ControllerSupports64BitDma(p.ctrl_idx);
    const mm::PhysAddr clb_phys = p.scratch_phys + kCmdListOffset;
    const mm::PhysAddr fb_phys = p.scratch_phys + kFisOffset;
    Reg(p.regs, kPortRegClb) = static_cast<u32>(clb_phys & 0xFFFFFFFFu);
    Reg(p.regs, kPortRegClbu) = s64a ? static_cast<u32>(clb_phys >> 32u) : 0u;
    Reg(p.regs, kPortRegFb) = static_cast<u32>(fb_phys & 0xFFFFFFFFu);
    Reg(p.regs, kPortRegFbu) = s64a ? static_cast<u32>(fb_phys >> 32u) : 0u;
    Reg(p.regs, kPortRegIe) = 0u;
    Reg(p.regs, kPortRegSerr) = 0xFFFFFFFFu;
    Reg(p.regs, kPortRegIs) = 0xFFFFFFFFu;

    if (!StartSataPort(p))
    {
        return false;
    }
    if (!IdentifyDevice(p))
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/ahci", "reattach: IDENTIFY failed idx", port_idx);
        if (!PortStop(p.regs))
            p.hba_owns_slot0 = true;
        return false;
    }

    const u32 slot_idx = static_cast<u32>(&p - g_ports);
    p.cookie_gen = NextAhciCookieGen();
    BlockDesc desc{};
    desc.name = p.name;
    desc.ops = &kAhciOps;
    desc.cookie = reinterpret_cast<void*>(static_cast<uptr>(AhciPortCookieEncode(slot_idx, p.cookie_gen)));
    desc.sector_size = p.sector_size;
    desc.sector_count = p.sector_count;
    desc.requires_direct_map_buffer = true; // single PRD from VirtToPhys(buf)
    desc.dma_device = dma;                  // bounce buffers outside the HBA's domain
    const u32 h = BlockDeviceReattach(p.last_block_handle, desc);
    if (h == kBlockHandleInvalid)
    {
        core::Log(core::LogLevel::Error, "drivers/ahci", "reattach: block registry full");
        if (!PortStop(p.regs))
            p.hba_owns_slot0 = true;
        return false;
    }
    p.block_handle = h;
    p.last_block_handle = h;
    p.detached = false;
    if (ControllerUsesMsi(p.ctrl_idx))
    {
        Reg(p.regs, kPortRegIs) = 0xFFFFFFFFu;
        Reg(p.regs, kPortRegIe) = kPortIeMask;
    }
    __atomic_store_n(&p.online, true, __ATOMIC_RELEASE);
    core::LogWith2Values(core::LogLevel::Info, "drivers/ahci", "port re-attached online", "port_idx", port_idx,
                         "sectors", p.sector_count);
    return true;
}

// Hotplug-poll half of StopStuckHbaDma: the HBA lost its bus mastering to an
// engine that no port reset stops, so reset the HBA. The poll then spins up and
// reattaches the ports as it does any offline port. Every port is detached
// first; a busy port lock means a command is still running out its budget, and
// the next poll tries again. The caller holds the lifecycle lock, so no port can
// come online in between. An HBA that does not finish the reset costs the 1 s
// wait once: later polls only look whether GHC.HR has cleared.
// GAP: a drive that wedges its engine again on every read costs its HBA a reset
// each time; nothing locks it out -- revisit with a per-port strike count.
void RecoverCutHba(u32 ctrl_idx)
{
    CachedCtrl& cc = g_ctrls[ctrl_idx];
    if (!cc.active || !HbaDmaCut(ctrl_idx) || (Reg(cc.mmio, kHbaRegGhc) & kGhcHr) != 0u)
    {
        return;
    }
    for (u32 i = 0u; i < g_port_count; ++i)
    {
        if (g_ports[i].ctrl_idx != ctrl_idx)
        {
            continue;
        }
        PortTryLockScope port_guard(g_ports[i].lock);
        if (!port_guard.Acquired())
        {
            return;
        }
        (void)DetachPortLocked(g_ports[i], "hba-reset");
    }
    if (!ResetHba(cc) || !EnableBusMasterUnlessStuck(ctrl_idx))
    {
        KLOG_ONCE_WARN("drivers/ahci", "HBA with a stuck engine does not reset; its drives stay offline");
        return;
    }
    if (cc.msi_vector != 0u)
    {
        Reg(cc.mmio, kHbaRegGhc) |= kGhcIe;
    }
    KLOG_WARN_V("drivers/ahci", "HBA reset after a stuck engine; reattaching its drives, ctrl", ctrl_idx);
}

bool ReattachPortSlot(u32 slot_idx)
{
    if (g_ahci_suspended || !g_init_done || slot_idx >= g_port_count)
        return false;
    Port& p = g_ports[slot_idx];
    PortLockScope guard(p.lock);
    return ReattachPortLocked(p);
}

// Hotplug-poll response to a fatal PxSERR / PHY-not-ready event. The whole
// sequence runs under the port lock so no I/O path can issue a command
// between the decision and the COMRESET, and the port state cannot change
// under us between detach and re-enumerate:
//   - Link still established (PxSSTS.DET == 3), device not exchanged
//     (PxSERR.DIAG.X clear) and the port was online: in-place error recovery
//     (PortErrorRecoverLocked). The block device stays registered.
//   - Otherwise (real link loss, device exchange, MMIO gone, or in-place
//     recovery failed): detach, COMRESET, and re-enumerate.
// Returns true iff the port ends up online.
bool RecoverPortSlot(u32 slot_idx)
{
    if (g_ahci_suspended || !g_init_done || slot_idx >= g_port_count)
        return false;
    Port& p = g_ports[slot_idx];
    PortLockScope guard(p.lock);
    if (p.regs == nullptr)
        return false;

    // Re-sample under the lock: the poll's unlocked sample may be stale.
    const u32 ssts = Reg(p.regs, kPortRegSsts);
    if (ssts == kMmioGone)
    {
        (void)DetachPortLocked(p, "phy-mmio-gone");
        return false;
    }
    const u32 serr = Reg(p.regs, kPortRegSerr);
    const bool exchanged = (serr != kMmioGone) && ((serr & kAhciSerrDiagExchanged) != 0u);
    const bool was_online = __atomic_load_n(&p.online, __ATOMIC_ACQUIRE);
    if (was_online && (ssts & 0xFu) == kSstsDetReady && !exchanged)
    {
        if (PortErrorRecoverLocked(p))
        {
            core::LogWith2Values(core::LogLevel::Warn, "drivers/ahci", "port error recovered in place", "port_idx",
                                 p.port_idx, "PxSERR", serr);
            return true;
        }
        core::LogWithValue(core::LogLevel::Warn, "drivers/ahci", "in-place port recovery failed; COMRESET idx",
                           p.port_idx);
    }

    (void)DetachPortLocked(p, "phy-comreset");
    if (!PortComreset(p.regs))
        return false;
    return ReattachPortLocked(p);
}

} // namespace

bool AhciHandlePortDetach(u32 port_idx)
{
    AhciLifecycleLockScope life_guard;
    for (u32 i = 0; i < g_port_count; ++i)
    {
        if (g_ports[i].port_idx != port_idx)
            continue;
        return DetachPortSlot(i, "hot-unplug");
    }
    return false;
}

bool AhciReattachPort(u32 port_idx)
{
    AhciLifecycleLockScope life_guard;
    if (g_ahci_suspended || !g_init_done)
        return false;

    for (u32 i = 0; i < g_port_count; ++i)
    {
        if (g_ports[i].port_idx != port_idx)
            continue;
        return ReattachPortSlot(i);
    }

    for (u32 c = 0; c < kMaxControllers; ++c)
    {
        if (!g_ctrls[c].active || g_ctrls[c].mmio == nullptr)
            continue;
        if (port_idx >= g_ctrls[c].num_ports || port_idx >= 32u)
            continue;
        if ((g_ctrls[c].pi & (1u << port_idx)) == 0u)
            continue;
        if (!AhciBar5PortInRange(g_ctrls[c].bar5_size, port_idx))
            continue;
        if (Reg(g_ctrls[c].mmio, kHbaRegCap) == kMmioGone)
            continue;
        return BringUpPort(g_ctrls[c].mmio, port_idx, c);
    }
    return false;
}

void AhciHotplugPoll()
{
    AhciLifecycleTryLockScope life_guard;
    if (!life_guard.Acquired() || g_ahci_suspended || !g_init_done)
        return;

    for (u32 c = 0; c < kMaxControllers; ++c)
        RecoverCutHba(c);

    for (u32 i = 0; i < g_port_count; ++i)
    {
        Port& p = g_ports[i];
        if (HbaDmaCut(p.ctrl_idx))
            continue; // offline until the HBA has been reset
        bool need_recover = false;
        AhciHotplugAction action = AhciHotplugAction::None;
        {
            PortTryLockScope port_guard(p.lock);
            if (!port_guard.Acquired() || p.regs == nullptr)
                continue;
            const bool was_online = __atomic_load_n(&p.online, __ATOMIC_ACQUIRE);
            if (!was_online)
            {
                SpinUpOfflinePort(p.regs);
            }
            const u32 ssts = Reg(p.regs, kPortRegSsts);
            const u32 serr = (ssts == kMmioGone) ? kMmioGone : Reg(p.regs, kPortRegSerr);
            const u32 in_flight = (ssts == kMmioGone) ? 0u : (Reg(p.regs, kPortRegCi) | Reg(p.regs, kPortRegSact));
            const AhciPortLinkEvent link_ev = AhciEvaluatePortLinkEvent(was_online, ssts, serr, in_flight);
            if (link_ev.action == AhciPortRecoveryAction::AbortAndComreset)
            {
                need_recover = true;
            }
            else
            {
                const u32 sig = (ssts == kMmioGone) ? kMmioGone : Reg(p.regs, kPortRegSig);
                action = AhciEvaluateHotplugTransition(was_online, ssts, sig);
                if (!was_online && !SignatureWorthWaiting(p.ctrl_idx, p.port_idx, ssts, sig))
                {
                    action = AhciHotplugAction::None;
                }
            }
        }
        if (need_recover)
        {
            (void)RecoverPortSlot(i);
            continue;
        }
        if (action == AhciHotplugAction::Detach)
        {
            (void)DetachPortSlot(i, "hot-unplug");
        }
        else if (action == AhciHotplugAction::Reattach)
        {
            (void)ReattachPortSlot(i);
        }
    }

    for (u32 c = 0; c < kMaxControllers; ++c)
    {
        if (!g_ctrls[c].active || g_ctrls[c].mmio == nullptr || HbaDmaCut(c))
            continue;
        if (Reg(g_ctrls[c].mmio, kHbaRegCap) == kMmioGone)
            continue;
        const u32 limit = (g_ctrls[c].num_ports < 32u) ? g_ctrls[c].num_ports : 32u;
        for (u32 pi_idx = 0; pi_idx < limit; ++pi_idx)
        {
            if ((g_ctrls[c].pi & (1u << pi_idx)) == 0u)
                continue;
            if (!AhciBar5PortInRange(g_ctrls[c].bar5_size, pi_idx))
                continue;
            bool tracked = false;
            for (u32 k = 0; k < g_port_count; ++k)
            {
                if (g_ports[k].ctrl_idx == c && g_ports[k].port_idx == pi_idx)
                {
                    tracked = true;
                    break;
                }
            }
            if (tracked)
                continue;
            volatile u8* port_regs = g_ctrls[c].mmio + kHbaPortsBase + static_cast<u64>(pi_idx) * kHbaPortStride;
            SpinUpOfflinePort(port_regs);
            const u32 ssts = Reg(port_regs, kPortRegSsts);
            if (SignatureWorthWaiting(c, pi_idx, ssts, Reg(port_regs, kPortRegSig)))
                (void)BringUpPort(g_ctrls[c].mmio, pi_idx, c);
        }
    }
}

// ---------------------------------------------------------------
// Panic-time surface — mirrors NVMe's contract.
// ---------------------------------------------------------------

namespace
{

constinit bool g_panic_last_ok = false;
constinit u64 g_panic_last_bytes = 0;
// Set when the last panic write skipped because p.lock was busy (DP-12).
constinit bool g_panic_last_busy = false;

Port* PanicPrimaryPort()
{
    for (u32 i = 0; i < g_port_count; ++i)
    {
        if (g_ports[i].online && g_ports[i].block_handle != kBlockHandleInvalid && g_ports[i].sector_size != 0u)
        {
            return &g_ports[i];
        }
    }
    return nullptr;
}

u64 PanicWriteChunked(Port& p, u64 base_lba, const u8* bytes, u64 len, u64 reserved_first, u64 reserved_last)
{
    AhciPanicWriteScope panic_scope;
    g_panic_last_ok = false;
    g_panic_last_bytes = 0;
    g_panic_last_busy = false;
    if (!AhciWriteMutationAllowed(AhciNoDiskWriteEnabled()))
    {
        return 0;
    }
    // Slot 0, the command table and the bounce page are shared with live I/O
    // unless this is a real kernel panic (ring-3 crash minidumps run here on a
    // live system): serialise on the port lock like every other command path.
    // A ring-3 dump runs in trap context with IF=0, so it only try-locks and
    // skips the persist when the port is busy.
    PanicPortLockScope port_guard(p.lock);
    if (!port_guard.Acquired())
    {
        g_panic_last_busy = true;
        core::LogWithValue(core::LogLevel::Warn, "drivers/ahci", "dump persist skipped: device busy; port", p.port_idx);
        return 0;
    }
    if (!__atomic_load_n(&p.online, __ATOMIC_ACQUIRE))
    {
        return 0;
    }
    if (bytes == nullptr || len == 0 || p.sector_size == 0u || p.sector_size > kPanicBounceBytes)
    {
        return 0;
    }
    if (base_lba < reserved_first || base_lba >= reserved_last)
    {
        return 0;
    }
    const u32 ss = p.sector_size;
    const u32 max_chunk_bytes = (kPanicBounceBytes / ss) * ss;
    const mm::PhysAddr bounce_phys = mm::VirtToPhys(g_panic_bounce);
    if (!AhciDmaAddrSupported(bounce_phys, kPanicBounceBytes, ControllerSupports64BitDma(p.ctrl_idx)) ||
        !AhciDmaReachable(p, bounce_phys, kPanicBounceBytes))
    {
        return 0;
    }
    u64 written = 0;
    u64 cur_lba = base_lba;
    while (written < len)
    {
        const u64 chunk_bytes_raw = len - written;
        const u32 chunk_bytes = chunk_bytes_raw > max_chunk_bytes ? max_chunk_bytes : static_cast<u32>(chunk_bytes_raw);
        const u32 sectors = (chunk_bytes + ss - 1u) / ss;
        if (sectors == 0u)
        {
            break;
        }
        if (cur_lba + sectors > reserved_last || !AhciLba48RangeValid(cur_lba, sectors, p.sector_count))
        {
            break;
        }
        const u32 xfer_bytes = sectors * ss;
        for (u32 i = 0u; i < chunk_bytes; ++i)
        {
            g_panic_bounce[i] = bytes[written + i];
        }
        for (u32 i = chunk_bytes; i < xfer_bytes; ++i)
        {
            g_panic_bounce[i] = 0;
        }
        BuildCmd(p, kAtaCmdWriteDmaExt, cur_lba, static_cast<u16>(sectors), bounce_phys, xfer_bytes,
                 /*dir_write=*/true, /*ioc=*/false);
        if (!IssueSlot0(p, /*allow_irq=*/false))
        {
            g_panic_last_bytes = written;
            return written;
        }
        written += chunk_bytes;
        cur_lba += sectors;
    }
    g_panic_last_ok = (written == len);
    g_panic_last_bytes = written;
    return written;
}

} // namespace

u64 AhciMissedIrqCompletions()
{
    u64 total = 0;
    for (Port& p : g_ports)
    {
        total += __atomic_load_n(&p.irq_backstop_hits, __ATOMIC_RELAXED);
    }
    return total;
}

bool AhciAvailable()
{
    return PanicPrimaryPort() != nullptr;
}

u32 AhciNamespaceSectorSize()
{
    Port* p = PanicPrimaryPort();
    return (p != nullptr) ? p->sector_size : 0u;
}

u64 AhciNamespaceSectorCount()
{
    Port* p = PanicPrimaryPort();
    return (p != nullptr) ? p->sector_count : 0ULL;
}

u64 AhciDumpReservedLba()
{
    Port* p = PanicPrimaryPort();
    if (p == nullptr)
    {
        return 0;
    }
    u64 gpt_first = 0;
    u64 gpt_count = 0;
    if (!fs::gpt::GptFindCrashDumpRegion(p->block_handle, &gpt_first, &gpt_count))
    {
        return 0;
    }
    if (!fs::gpt::GptCrashDumpRegionSane(gpt_first, gpt_count, p->sector_count, kAhciDumpReservedSectors))
    {
        return 0;
    }
    return gpt_first;
}

bool AhciPanicWriteDump(const u8* bytes, u64 len)
{
    g_panic_last_busy = false;
    if (!AhciWriteMutationAllowed(AhciNoDiskWriteEnabled()))
    {
        g_panic_last_ok = false;
        g_panic_last_bytes = 0;
        return false;
    }
    Port* p = PanicPrimaryPort();
    if (p == nullptr)
    {
        g_panic_last_ok = false;
        g_panic_last_bytes = 0;
        return false;
    }
    const u64 base_lba = AhciDumpReservedLba();
    if (base_lba == 0)
    {
        g_panic_last_ok = false;
        g_panic_last_bytes = 0;
        return false;
    }
    u64 reserved_count = kAhciDumpReservedSectors;
    {
        u64 gpt_first = 0;
        u64 gpt_count = 0;
        if (fs::gpt::GptFindCrashDumpRegion(p->block_handle, &gpt_first, &gpt_count) && gpt_first == base_lba)
        {
            reserved_count = gpt_count;
        }
    }
    const u64 reserved_last = base_lba + reserved_count;
    const u64 reserved_bytes = reserved_count * static_cast<u64>(p->sector_size);
    const u64 capped_len = (len > reserved_bytes) ? reserved_bytes : len;
    const u64 written = PanicWriteChunked(*p, base_lba, bytes, capped_len, base_lba, reserved_last);
    return written == capped_len;
}

bool AhciPanicWriteSucceededLast()
{
    return g_panic_last_ok;
}

u64 AhciPanicLastWriteBytes()
{
    return g_panic_last_bytes;
}

bool AhciPanicLastWriteDeviceBusy()
{
    return g_panic_last_busy;
}

} // namespace duetos::drivers::storage
