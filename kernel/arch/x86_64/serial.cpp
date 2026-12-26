#include "arch/x86_64/serial.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/idt.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial_rx_ring.h"
#include "arch/x86_64/traps.h"
#include "cpu/percpu.h"
#include "sched/task_irq_window.h"
#include "sync/spinlock.h"

// IDT stub of vector 0x24 (ISA IRQ 4), arch/x86_64/exceptions.S.
extern "C" void isr_36();

namespace duetos::arch
{

namespace
{

/* 16550 register offsets from the base port. */
constexpr u16 kRegData = 0;         // DLAB=0: RBR/THR
constexpr u16 kRegInterruptEn = 1;  // DLAB=0: IER
constexpr u16 kRegFifoControl = 2;  // FCR (write-only)
constexpr u16 kRegLineControl = 3;  // LCR
constexpr u16 kRegModemControl = 4; // MCR
constexpr u16 kRegLineStatus = 5;   // LSR
constexpr u16 kRegScratch = 7;      // SCR, plain storage

constexpr u8 kLsrTransmitEmpty = 1u << 5;
constexpr u8 kLcrDlab = 1u << 7;
constexpr u8 kLcr8N1 = 0b00000011;

// Per-port lock. SpinLockAcquire saves+disables IRQs so no IRQ
// handler can preempt a SerialWrite on this CPU and self-deadlock.
// Cross-CPU contention falls through to busy-wait.
duetos::sync::SpinLock g_serial_lock{};

// Set by SerialEnterPanicMode; checked at every Write* entry. Once
// flipped, every subsequent Write* skips the lock entirely. The kernel
// halts before clearing it. Volatile because we read it from arbitrary
// contexts (NMI handler may race with the setter on another CPU).
volatile u32 g_serial_panic_mode = 0;

// Re-entry guard. The serial spinlock disables IRQs on acquire, but
// TRAPS (#PF, #GP, NMI, #DB, ...) still fire while it's held. If the
// trap handler logs anything via SerialWrite, the recursive
// SpinLockAcquire would spin forever waiting for itself. To avoid
// that, every Write* entry checks this flag first; if set, it bypasses
// the lock and writes the bytes raw. The set must happen BEFORE the
// SpinLockAcquire call so a trap that fires mid-acquire still sees
// the flag set and bypasses cleanly.
//
// PER-CPU (2026-05-22). The original shape was a single global
// volatile u32 with the comment "graduates to a per-CPU array
// when multi-CPU boots land." That moment came and the comment
// got stale: CPU A's SerialWrite would set the flag to 1, take
// `g_serial_lock`, and start writing bytes. CPU B's SerialWrite
// would observe `g_serial_in_progress=1` from A and take the
// bypass path — emitting RAW bytes (no lock!) that interleaved
// with A's lock-protected bytes at the UART. Observed 2026-05-22
// on `tools/test/smp-stress-sweep.sh 8 8 5` (SMP=8 release) as
// 3-of-5 repeats showing torn `[stress] pre  heap_used_KiB=` lines
// with interleaved `flight (last X)` syscall-trail entries from a
// peer's proc-release diagnostic. Per-CPU storage closes the
// cross-CPU bypass: each CPU's slot is touched only by that CPU
// (cli during the critical section keeps IRQs out), and a peer
// CPU's flag has no effect on this CPU's decision to take the
// lock. The flag still serves its original purpose — guarding
// THIS CPU against its own recursive entry from a trap handler.
//
// Pre-BSP-install gating: CurrentCpuIdOrBsp() returns 0 before
// BSP install completes; per-CPU storage at slot 0 is the BSP
// slot post-install too, so the early-boot path sees the same
// slot before and after install. Safe.
constinit volatile u32 g_serial_in_progress_per_cpu[::duetos::acpi::kMaxCpus] = {};

inline volatile u32* SerialInProgressSlot()
{
    const u32 id = ::duetos::cpu::CurrentCpuIdOrBsp();
    return &g_serial_in_progress_per_cpu[(id < ::duetos::acpi::kMaxCpus) ? id : 0u];
}

// "Is THIS CPU currently inside a SerialWrite critical section?" —
// the cross-CPU-safe replacement for the old `g_serial_in_progress`
// global read. Reads only this CPU's slot.
inline bool SerialInProgressOnThisCpu()
{
    return *SerialInProgressSlot() != 0;
}

// Monotonically-increasing byte counter, bumped on every byte that
// reaches the UART. Used by the init-wedge watchdog in
// `arch/x86_64/timer.cpp` to detect "nothing has been logged in N
// seconds while the timer was still firing", which catches a
// non-progressing driver bring-up (xHCI reset deadlock, locked
// mutex, busy-spin) before it eats the boot timeout. Read via
// `SerialBytesWritten()` below — non-atomic on 8-byte aligned u64
// loads is fine on x86_64 single-CPU.
constinit u64 g_serial_bytes_written = 0;

// Dropped-byte accounting + a sticky "transmitter degraded" hint for the
// bounded TX-drain spin in WriteByteRaw. See the WriteByteRaw comment for
// the full rationale (the intermittent `kboot ticks_in_run=101` CI wedge).
// Both are plain globals updated only under the serial path's existing
// serialization (g_serial_lock / panic serializer) or from the lock-free
// raw path; the degraded flag is a best-effort hint whose worst race is a
// single byte using the wrong spin budget once — never a correctness bug.
constinit u64 g_serial_bytes_dropped = 0;
constinit bool g_serial_tx_degraded = false;

// Per-byte spin budget waiting for the UART transmit-holding register to
// empty. A healthy 16550 at 115200 baud clears THRE within ~one byte-time
// (~87 us), i.e. at most a few thousand `inb` reads — so a budget this
// large is NEVER reached in normal operation and no byte is dropped. It
// exists purely to convert a *stuck* backend (THRE never clears) from an
// unbounded kernel-wide hang into a bounded byte drop. Once a drop occurs
// the degraded hint shrinks the budget so a persistently-stuck backend
// can't burn the full budget on every subsequent byte; it self-clears the
// instant the UART drains again.
constexpr u32 kTxDrainSpinBudget = 2'000'000u;
constexpr u32 kTxDrainSpinDegraded = 4'096u;

// Panic-emit serializer (2026-05-26). The `g_serial_panic_mode`
// bypass above keeps a panic dump alive when the lock holder is
// wedged, but its cost is byte-level interleaving between any two
// concurrent panic-mode emitters. The canonical case is SMP=8
// debug AP-bringup: the BSP enters core::Panic, sets panic_mode,
// broadcasts NMI, then begins its dump. A peer that took its own
// trap before its NMI handler ran lands in HaltOnRecursiveFault
// and ALSO writes to the wire in panic-mode bypass. Both
// write byte-by-byte through WriteByteRaw; UART bytes interleave;
// the recursive-fault line emerges as `vec=0x   __  rip=0x   __`
// with the BSP's hex digits scrambled in.
//
// This single-u32 owner CAS provides a lightweight critical
// section for panic-mode writers. It is intentionally NOT the
// regular spinlock primitive — that would drag lockdep, the
// per-CPU held-locks stack, and owner tracking into the
// recursive-fault path, all of which run on a possibly-corrupt
// per-CPU area and would themselves re-fault. Just a single
// atomic CAS with a bounded spin.
//
// The bounded spin preserves the original wedged-holder escape:
// if the CAS doesn't clear within ~kPanicEmitSpinBudget pause
// iterations, the writer falls through to raw bytes (current
// behavior). One CPU might still corrupt another's output, but
// only when a panic-emit owner is genuinely stuck — the only
// scenario where the bypass was always going to fire anyway.
//
// `0xFFFFFFFFu` means "free." Any other value is a CPU id.
// Re-entry on the same CPU returns claim-success without
// touching the atomic (so SerialLineGuard nesting under panic
// mode still works).
constexpr u32 kPanicEmitOwnerFree = 0xFFFFFFFFu;
constinit volatile u32 g_panic_emit_owner_cpuid = kPanicEmitOwnerFree;
// ~2k pause iterations ≈ a few µs on TCG, < 1µs on real silicon.
// Long enough for a peer's short emit burst (one SerialWrite call
// per byte stream) to retire; short enough that a wedged holder
// doesn't trap the recursive-fault dumper forever.
constexpr u32 kPanicEmitSpinBudget = 2048;

// Try to claim the panic-emit owner for `cpuid`. Returns
// `kClaimAcquired` on first claim, `kClaimReentrant` if this CPU
// already owns it (nested panic-mode emit on same CPU — e.g. the
// recursive-fault line built from multiple SerialWrite calls),
// or `kClaimFailed` if the bounded spin elapsed without the
// owner clearing. Callers should treat reentrant the same as
// acquired for the in-band emit, but must NOT release on
// reentrant claims (the outer owner will release).
enum PanicClaimResult : u8
{
    kClaimAcquired = 0,
    kClaimReentrant = 1,
    kClaimFailed = 2,
};

PanicClaimResult PanicEmitTryClaim(u32 cpuid)
{
    for (u32 spin = 0; spin < kPanicEmitSpinBudget; ++spin)
    {
        const u32 cur = __atomic_load_n(&g_panic_emit_owner_cpuid, __ATOMIC_ACQUIRE);
        if (cur == cpuid)
        {
            return kClaimReentrant;
        }
        if (cur == kPanicEmitOwnerFree)
        {
            u32 expected = kPanicEmitOwnerFree;
            if (__atomic_compare_exchange_n(&g_panic_emit_owner_cpuid, &expected, cpuid, false, __ATOMIC_ACQ_REL,
                                            __ATOMIC_ACQUIRE))
            {
                return kClaimAcquired;
            }
        }
        asm volatile("pause" ::: "memory");
    }
    return kClaimFailed;
}

void PanicEmitRelease(u32 cpuid)
{
    // Release only if we own it. A reentrant claim (no acquire)
    // never reaches this — callers use the claim-result to gate
    // the release.
    u32 expected = cpuid;
    __atomic_compare_exchange_n(&g_panic_emit_owner_cpuid, &expected, kPanicEmitOwnerFree, false, __ATOMIC_ACQ_REL,
                                __ATOMIC_ACQUIRE);
}

// Drive the UART directly. No locking, no panic-mode check — the
// callers above have already decided whether they hold the lock or
// have bypassed it. Each byte spins on the LSR transmit-empty bit
// until the previous byte has cleared the THR.
void WriteByteRaw(u8 byte)
{
    // BOUNDED wait for the transmit-holding register to empty. An
    // UNBOUNDED spin here is a kernel-wide hang hazard: under a slow or
    // back-pressured host serial backend (e.g. a loaded CI runner whose
    // QEMU 16550 drains at the 115200 baud cap while a debug build floods
    // hundreds of KB of log during ring3 DLL preload), the THRE bit stays
    // clear long enough that the heavy-logging task (kboot preloading ~21
    // DLLs at DEBUG level) spins here >1 s with IRQs on -> soft-lockup
    // (`kboot ticks_in_run=101`) -> the guest makes no further progress ->
    // host watchdog kills the VM. This was the intermittent CI PE-smoke /
    // bringup-tail wedge (boot_bringup.cpp:2582; ~50% of bringup smokes
    // since PR #336 un-skipped CI), which never reproduced at idle because
    // it needs a slow/loaded host. Diagnostic output must NEVER be able to
    // wedge the kernel: cap the wait and DROP the byte if the transmitter
    // won't drain.
    const u32 budget = g_serial_tx_degraded ? kTxDrainSpinDegraded : kTxDrainSpinBudget;
    for (u32 spin = 0; spin < budget; ++spin)
    {
        if ((Inb(kCom1Port + kRegLineStatus) & kLsrTransmitEmpty) != 0)
        {
            Outb(kCom1Port + kRegData, byte);
            ++g_serial_bytes_written;
            g_serial_tx_degraded = false; // UART drained — restore the generous budget
            return;
        }
    }
    // Transmitter did not drain within budget — drop the byte rather than
    // hang the kernel, and mark degraded so subsequent bytes fast-fail
    // (a stuck backend can't burn the full budget on every byte).
    g_serial_tx_degraded = true;
    ++g_serial_bytes_dropped;
}

void WriteCharRaw(char c)
{
    if (c == '\0')
    {
        return;
    }
    if (c == '\n')
    {
        WriteByteRaw('\r');
    }
    WriteByteRaw(static_cast<u8>(c));
}

inline void WriteBytesRaw(const char* data, u64 len)
{
    for (u64 i = 0; i < len; ++i)
    {
        WriteCharRaw(data[i]);
    }
}

inline void WriteStrRaw(const char* str)
{
    for (const char* p = str; *p != '\0'; ++p)
    {
        WriteCharRaw(*p);
    }
}

inline void WriteHexRaw(u64 value)
{
    static constexpr char kDigits[] = "0123456789abcdef";
    WriteByteRaw('0');
    WriteByteRaw('x');
    for (int shift = 60; shift >= 0; shift -= 4)
    {
        WriteByteRaw(static_cast<u8>(kDigits[(value >> shift) & 0xF]));
    }
}

constexpr u64 kSerialRflagsIfBit = 1ULL << 9;

struct SerialLockScope
{
    volatile u32* slot;
    duetos::sync::IrqFlags irq;
    bool bypass;
};

// Save RFLAGS and mask interrupts BEFORE consulting or mutating
// `g_serial_in_progress_per_cpu`. Previously `*SerialInProgressSlot() = 1`
// ran with IF=1 right before SpinLockAcquire's internal `Cli()`; any timer
// preemption + CPU migration in that window left `slot[old_cpu] = 1` and
// `slot[new_cpu] = 0` while `new_cpu` acquired `g_serial_lock`, causing an
// immediate SELF-DEADLOCK panic on the first nested `SerialWrite`.
inline SerialLockScope EnterSerialCritical()
{
    const u64 saved_flags = ReadRflags();
    Cli();
    if (g_serial_panic_mode || SerialInProgressOnThisCpu())
    {
        if ((saved_flags & kSerialRflagsIfBit) != 0)
        {
            Sti();
        }
        return {nullptr, {saved_flags}, true};
    }
    volatile u32* slot = SerialInProgressSlot();
    *slot = 1;
    (void)duetos::sync::SpinLockAcquire(g_serial_lock);
    return {slot, {saved_flags}, false};
}

inline void LeaveSerialCritical(const SerialLockScope& s)
{
    if (s.bypass)
    {
        return;
    }
    // Clear the slot BEFORE releasing the lock / restoring IF so no peer CPU
    // or post-Sti IRQ on this CPU sees slot==1 without the lock held.
    *s.slot = 0;
    duetos::sync::SpinLockRelease(g_serial_lock, s.irq);
}

// --- COM1 receive -------------------------------------------------
//
// One path from boot on: UART FIFO -> g_rx_ring -> one reader, all under
// g_rx_lock, which also makes the LSR + RBR pair atomic. The interrupt handler
// fills the ring, and so does a reader that finds it empty (no interrupt yet,
// or a lost one). The reader is the serial-input pump, except while a kernel
// prompt has captured COM1; then only the prompt gets bytes.
constexpr u8 kSerialIsaIrq = 4;
constexpr u8 kSerialVector = 0x24;
constexpr u8 kIerRxAvailable = 1u << 0;
// More than a FIFO's worth, so a burst drains in one go; bounded, so a UART
// stuck at "data ready" cannot hold the interrupt handler.
constexpr u32 kRxPumpBudget = 64;

duetos::sync::SpinLock g_rx_lock{};
constinit SerialRxRing g_rx_ring{};
void (*g_rx_notify)() = nullptr;
bool g_rx_irq_wanted = false; // atomic; set once, re-armed by SerialInit after S3
bool g_rx_captured = false;   // under g_rx_lock

// Caller holds g_rx_lock. With no UART the LSR reads 0xFF and nothing is taken,
// so no reader ever sees phantom 0xFF bytes.
void RxFill()
{
    for (u32 i = 0; i < kRxPumpBudget && SerialLsrRxReady(Inb(kCom1Port + kRegLineStatus)); ++i)
        SerialRxRingPush(g_rx_ring, Inb(kCom1Port + kRegData));
}

// Caller holds g_rx_lock. The oldest byte, or -1.
i32 RxNext()
{
    const i32 byte = SerialRxRingPop(g_rx_ring);
    if (byte >= 0)
        return byte;
    RxFill();
    return SerialRxRingPop(g_rx_ring);
}

void RxPump()
{
    const duetos::sync::IrqFlags flags = duetos::sync::SpinLockAcquire(g_rx_lock);
    RxFill();
    duetos::sync::SpinLockRelease(g_rx_lock, flags);
}

void RxIrqHandler()
{
    RxPump();
    g_rx_notify();
}

// Route ISA IRQ 4 to the BSP and let the UART raise it. False when the BSP's
// APIC ID does not fit an IOAPIC destination (the pin then stays masked).
bool RxIrqArm()
{
    u8 bsp_id = 0;
    if (!ApicIdToDestination8(::duetos::cpu::BspPercpu()->lapic_id, &bsp_id))
        return false;
    IdtSetGate(kSerialVector, reinterpret_cast<u64>(&isr_36));
    IrqInstall(kSerialVector, &RxIrqHandler);
    IoApicRoute(::duetos::acpi::IsaIrqToGsi(kSerialIsaIrq), kSerialVector, bsp_id, kSerialIsaIrq);
    Outb(kCom1Port + kRegInterruptEn, kIerRxAvailable);
    return true;
}

} // namespace

void SerialInit()
{
    // Interrupts off while the UART is reprogrammed.
    Outb(kCom1Port + kRegInterruptEn, 0x00);

    // Enable DLAB so the next two writes set the divisor.
    Outb(kCom1Port + kRegLineControl, kLcrDlab);

    // 115200 baud: divisor = 115200 / 115200 = 1.
    Outb(kCom1Port + kRegData, 0x01);
    Outb(kCom1Port + kRegInterruptEn, 0x00);

    // 8 data bits, no parity, 1 stop bit. Clears DLAB in the same write.
    Outb(kCom1Port + kRegLineControl, kLcr8N1);

    // Enable + clear FIFOs, 14-byte trigger level.
    Outb(kCom1Port + kRegFifoControl, 0xC7);

    // Assert RTS and DTR, enable auxiliary output 2 (required for IRQ routing
    // on real hardware).
    Outb(kCom1Port + kRegModemControl, 0x0B);

    // First boot: too early for interrupts, SerialRxStart turns them on.
    // S3 resume: the UART and the IOAPIC pin both lost their setup.
    if (__atomic_load_n(&g_rx_irq_wanted, __ATOMIC_ACQUIRE))
        (void)RxIrqArm();
}

bool SerialUartPresent()
{
    if (Inb(kCom1Port + kRegLineStatus) != 0xFF)
        return true;
    // All ones is a floating bus or, rarely, a UART reporting every line error
    // at once. Only a real one remembers what is written to its scratch byte.
    constexpr u8 kPatterns[] = {0x5A, 0xA5};
    for (const u8 pattern : kPatterns)
    {
        Outb(kCom1Port + kRegScratch, pattern);
        if (Inb(kCom1Port + kRegScratch) != pattern)
            return false;
    }
    return true;
}

bool SerialRxStart(void (*notify)())
{
    g_rx_notify = notify;
    __atomic_store_n(&g_rx_irq_wanted, true, __ATOMIC_RELEASE);
    return RxIrqArm();
}

i32 SerialRxTake()
{
    const duetos::sync::IrqFlags flags = duetos::sync::SpinLockAcquire(g_rx_lock);
    const i32 byte = g_rx_captured ? -1 : RxNext();
    duetos::sync::SpinLockRelease(g_rx_lock, flags);
    return byte;
}

void SerialRxCaptureBegin()
{
    const duetos::sync::IrqFlags flags = duetos::sync::SpinLockAcquire(g_rx_lock);
    RxFill();
    SerialRxRingClear(g_rx_ring);
    g_rx_captured = true;
    duetos::sync::SpinLockRelease(g_rx_lock, flags);
}

void SerialRxCaptureEnd()
{
    // Discard and hand back in one lock hold: the pump never sees a byte that
    // was typed at the prompt.
    const duetos::sync::IrqFlags flags = duetos::sync::SpinLockAcquire(g_rx_lock);
    RxFill();
    SerialRxRingClear(g_rx_ring);
    g_rx_captured = false;
    duetos::sync::SpinLockRelease(g_rx_lock, flags);
}

u64 SerialRxDropped()
{
    return __atomic_load_n(&g_rx_ring.dropped, __ATOMIC_RELAXED);
}

i32 SerialReadByteNonblocking()
{
    const duetos::sync::IrqFlags flags = duetos::sync::SpinLockAcquire(g_rx_lock);
    const i32 byte = RxNext();
    duetos::sync::SpinLockRelease(g_rx_lock, flags);
    return byte;
}

void SerialEnterPanicMode()
{
    g_serial_panic_mode = 1;
}

void SerialWriteNRecursiveFault(const char* data, u64 len)
{
    if (data == nullptr || len == 0)
    {
        return;
    }

    // Snapshot the arguments into locals before any locking attempt so
    // a concurrent fault on the same CPU can't mutate them mid-print.
    // (In practice the caller already passes stack-local values, but
    // an explicit local copy makes the guarantee visible at this level.)
    const char* const buf = data;
    const u64 n = len;

    // Level 1: try to acquire g_serial_lock with a single non-blocking
    // attempt. If the BSP's panic dump already finished and released the
    // lock this will succeed and we emit a fully serialized, contiguous
    // burst — indistinguishable from a normal SerialWriteN call.
    //
    // SpinLockTryAcquire returns Err{Deadlock} when this CPU already
    // holds the lock (self-held) and Err{Busy} when another CPU holds
    // it. Either failure falls through to level 2.
    auto try_result = duetos::sync::SpinLockTryAcquire(g_serial_lock);
    if (try_result.has_value())
    {
        // Acquired. Emit under the lock exactly as SerialWriteN would,
        // then release. Set the in-progress slot so any re-entrant trap
        // during the write bypasses the lock instead of self-deadlocking.
        volatile u32* slot = SerialInProgressSlot();
        *slot = 1;
        for (u64 i = 0; i < n; ++i)
        {
            WriteCharRaw(buf[i]);
        }
        *slot = 0;
        duetos::sync::SpinLockRelease(g_serial_lock, try_result.value());
        return;
    }

    // Level 2: lock is held (BSP mid-dump in panic mode, or this CPU
    // already owns it via a nested fault). Use the PanicEmitTryClaim
    // bounded-spin serializer so concurrent panic-mode writers don't
    // byte-interleave. This mirrors the panic-mode bypass in SerialWriteN
    // but is called here explicitly to avoid the panic-mode flag check
    // that would otherwise gate entry.
    //
    // GAP: recursive-fault root cause — the true first-fault site (the
    // kernel state corruption that triggered the cascade) has not been
    // identified; see Roadmap §"SMP recursive-fault serial corruption".
    // This fix serializes the diagnostic output so the real fault vector
    // and RIP are readable; the root cause chase requires re-running
    // tools/test/smp-stress-sweep.sh with this fix in tree and grepping
    // the first-fault line. Revisit once the harness produces a clean
    // log with this serialization in place.
    const u32 cpuid = ::duetos::cpu::CurrentCpuIdOrBsp();
    const PanicClaimResult c = PanicEmitTryClaim(cpuid);
    for (u64 i = 0; i < n; ++i)
    {
        WriteCharRaw(buf[i]);
    }
    if (c == kClaimAcquired)
    {
        PanicEmitRelease(cpuid);
    }
}

SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false)
{
    // Acquire the lock and mark in-progress so nested SerialWrite*
    // calls inside the guarded scope bypass their own per-call
    // acquire and write directly under our held lock. Without this
    // multi-call sequences (a la SpawnRing3Task's
    // `[ring3] queued task name=...` chain of 9 SerialWrite calls)
    // can have another task's output interleaved at every call
    // boundary, splitting one logical line into garbage that
    // signature-grep CI tests can't match.
    //
    // Re-entrancy: if serial output is ALREADY in progress on this
    // CPU (an outer SerialLineGuard, or a SerialWrite* critical
    // section that called into code which opens a guard — e.g. the
    // nat-sysinfo structured report), this CPU already holds
    // g_serial_lock. Entering again self-deadlocks; become a no-op so
    // nested SerialWrite* keep writing raw under the outer lock.
    // EnterSerialCritical disables IRQs before touching the per-CPU slot
    // so task migration cannot split the slot write and lock acquire across CPUs.
    const SerialLockScope s = EnterSerialCritical();
    if (s.bypass)
    {
        return;
    }
    m_flags = s.irq.rflags;
    m_owned = true;
}

SerialLineGuard::~SerialLineGuard()
{
    // Only the guard that actually acquired releases. A panic-mode
    // or re-entrant no-op guard leaves the outer holder untouched.
    if (!m_owned)
    {
        return;
    }
    LeaveSerialCritical({SerialInProgressSlot(), {m_flags}, false});
}

void SerialWriteByte(u8 byte)
{
    const SerialLockScope s = EnterSerialCritical();
    if (s.bypass)
    {
        const u32 cpuid = ::duetos::cpu::CurrentCpuIdOrBsp();
        const PanicClaimResult c = PanicEmitTryClaim(cpuid);
        WriteByteRaw(byte);
        if (c == kClaimAcquired)
        {
            PanicEmitRelease(cpuid);
        }
        return;
    }
    WriteByteRaw(byte);
    LeaveSerialCritical(s);
}

void SerialWrite(const char* str)
{
    if (str == nullptr)
    {
        return;
    }

    const SerialLockScope s = EnterSerialCritical();
    if (s.bypass)
    {
        const u32 cpuid = ::duetos::cpu::CurrentCpuIdOrBsp();
        const PanicClaimResult c = PanicEmitTryClaim(cpuid);
        WriteStrRaw(str);
        if (c == kClaimAcquired)
        {
            PanicEmitRelease(cpuid);
        }
        return;
    }

    WriteStrRaw(str);
    LeaveSerialCritical(s);
}

namespace
{
// How much of a long write goes out under one lock hold: at most 256 bytes on
// the wire (22 ms at 115200 baud), where a newline is CR+LF and counts twice.
// Cut after the last newline that fits, so a line of up to 254 characters
// stays whole.
u64 SerialSliceLength(const char* data, u64 len)
{
    constexpr u64 kSliceWireBytes = 256;
    u64 wire = 0;
    u64 after_newline = 0;
    for (u64 n = 0; n < len; ++n)
    {
        const bool newline = data[n] == '\n';
        wire += newline ? 2 : 1;
        if (wire > kSliceWireBytes)
        {
            return after_newline != 0 ? after_newline : n;
        }
        if (newline)
        {
            after_newline = n + 1;
        }
    }
    return len;
}
} // namespace

void SerialWriteN(const char* data, u64 len)
{
    if (data == nullptr)
    {
        return;
    }

    while (len != 0)
    {
        const SerialLockScope s = EnterSerialCritical();
        if (s.bypass)
        {
            const u32 cpuid = ::duetos::cpu::CurrentCpuIdOrBsp();
            const PanicClaimResult c = PanicEmitTryClaim(cpuid);
            WriteBytesRaw(data, len);
            if (c == kClaimAcquired)
            {
                PanicEmitRelease(cpuid);
            }
            return;
        }

        const u64 slice = SerialSliceLength(data, len);
        WriteBytesRaw(data, slice);
        LeaveSerialCritical(s);
        data += slice;
        len -= slice;
    }
}

void SerialWriteFromTask(const char* data, u64 len)
{
    const ::duetos::sched::TaskIrqWindow irqs_on;
    SerialWriteN(data, len);
}

void SerialWriteHex(u64 value)
{
    const SerialLockScope s = EnterSerialCritical();
    if (s.bypass)
    {
        const u32 cpuid = ::duetos::cpu::CurrentCpuIdOrBsp();
        const PanicClaimResult c = PanicEmitTryClaim(cpuid);
        WriteHexRaw(value);
        if (c == kClaimAcquired)
        {
            PanicEmitRelease(cpuid);
        }
        return;
    }

    WriteHexRaw(value);
    LeaveSerialCritical(s);
}

// ---------------------------------------------------------------------------
// COM2 — dedicated to the GDB stub. No locking: the stop loop has
// exclusive ownership when GDB is attached, and the rest of the
// kernel never writes to this port.
// ---------------------------------------------------------------------------
void SerialCom2Init()
{
    Outb(kCom2Port + kRegInterruptEn, 0x00); // poll, no IRQ
    Outb(kCom2Port + kRegLineControl, kLcrDlab);
    Outb(kCom2Port + kRegData, 0x01); // divisor low — 115200 baud
    Outb(kCom2Port + kRegInterruptEn, 0x00);
    Outb(kCom2Port + kRegLineControl, kLcr8N1);
    Outb(kCom2Port + kRegFifoControl, 0xC7);
    Outb(kCom2Port + kRegModemControl, 0x0B);
}

void SerialCom2WriteByte(u8 byte)
{
    // Same bounded-spin discipline as WriteByteRaw (COM1): never let a
    // stuck secondary UART hang the kernel. Drop the byte if it won't
    // drain within the generous budget.
    for (u32 spin = 0; spin < kTxDrainSpinBudget; ++spin)
    {
        if ((Inb(kCom2Port + kRegLineStatus) & kLsrTransmitEmpty) != 0)
        {
            Outb(kCom2Port + kRegData, byte);
            return;
        }
    }
    ++g_serial_bytes_dropped;
}

u8 SerialCom2ReadByteBlocking(void (*on_wait)())
{
    // SerialLsrRxReady, as on COM1: with no COM2 the LSR floats to 0xFF,
    // and a bare data-ready test would hand the GDB stub 0xFF junk bytes.
    u32 polls = 0;
    while (!SerialLsrRxReady(Inb(kCom2Port + kRegLineStatus)))
    {
        if (on_wait != nullptr && (++polls & 0xFFFFFu) == 0u)
            on_wait();
    }
    return Inb(kCom2Port + kRegData);
}

duetos::i32 SerialCom2ReadByteNonblocking()
{
    if (!SerialLsrRxReady(Inb(kCom2Port + kRegLineStatus)))
    {
        return -1;
    }
    return static_cast<duetos::i32>(Inb(kCom2Port + kRegData));
}

u64 SerialBytesWritten()
{
    return g_serial_bytes_written;
}

// Count of bytes the bounded TX-drain spin gave up on (a stuck/saturated
// UART backend). MUST be 0 on a healthy boot — a non-zero value means the
// serial transmitter back-pressured hard enough to hit kTxDrainSpinBudget,
// which is the condition that used to wedge the kernel (see WriteByteRaw).
u64 SerialBytesDropped()
{
    return g_serial_bytes_dropped;
}

} // namespace duetos::arch
