#pragma once

#include "util/types.h"

/*
 * 16550-compatible UART for early kernel output. This is the only output
 * path available before the real console/log subsystem is initialized,
 * and the single path used by QEMU's `-serial stdio` for boot diagnostics.
 *
 * Concurrency: the public Write* entry points serialise on a per-port
 * spinlock so concurrent CPUs / preempting tasks can't byte-interleave
 * mid-string. Each call to SerialWrite/N/Hex/Byte is atomic at the
 * function level — the bytes a single call emits land contiguously in
 * the serial output. Composed log lines built from multiple calls
 * (e.g. SerialWrite + SerialWriteHex + SerialWrite("\n")) can still
 * interleave at the call boundary; that's the same boundary as before
 * the lock was added and is the right granularity for boot-log
 * readability.
 *
 * Panic re-entrancy: SerialEnterPanicMode (called by core::Panic before
 * the first banner SerialWrite) flips a bypass that suppresses the lock
 * so a panic on a CPU that was already holding the lock — or a panic
 * fired from within SerialWrite — still gets its banner out instead of
 * self-deadlocking.
 *
 * Panic SMP serialization: while the bypass above keeps a panic dump
 * alive past a wedged lock holder, byte-level interleaving between two
 * concurrent panic-mode emitters (canonical case: BSP panic dump + an
 * AP-side `HaltOnRecursiveFault` after the AP took its own trap before
 * the panic-broadcast NMI drained) corrupts the second writer's output.
 * Inside the bypass path each panic-mode SerialWrite* try-claims a
 * single-u32 panic-emit owner with a bounded spin; on success it holds
 * the claim across its own byte writes and releases on the way out, so
 * two panic-mode emitters serialize their bursts at the call boundary.
 * On claim timeout (genuinely wedged peer) the writer falls through to
 * raw bytes — original wedged-holder escape preserved. Independent of
 * `g_serial_lock` so the recursive-fault path doesn't drag the heavy
 * spinlock + lockdep machinery into a possibly-corrupt-stack context.
 *
 * Context: kernel. Safe to call from task context, IRQ context, and
 * panic / trap context.
 */

namespace duetos::arch
{

/// COM1 I/O base port on standard PC hardware.
inline constexpr u16 kCom1Port = 0x3F8;

/// COM2 I/O base port — used by the GDB remote-serial-protocol stub
/// (see `kernel/diag/gdb_server.{h,cpp}`). Kept off the human log
/// stream on COM1 so kernel printf and a live GDB session don't
/// fight for the same wire.
inline constexpr u16 kCom2Port = 0x2F8;

/// Initialize COM1 to 115200 baud, 8N1, FIFO enabled, interrupts disabled.
/// Safe to call before any other subsystem.
void SerialInit();

/// Same shape as `SerialInit` but for COM2. Idempotent. Wired
/// from `kernel_main` only when DUETOS_GDB_SERVER is enabled —
/// otherwise the port stays untouched (and the GDB stub stays
/// dormant).
void SerialCom2Init();

/// Write one byte to COM2, polling LSR until the THR is empty.
/// No locking — the GDB stub is single-flight by construction
/// (one CPU is paused in the stop loop while peers are NMI-halted
/// or simply not driving the stub).
void SerialCom2WriteByte(u8 byte);

/// Block until a byte arrives on COM2's RBR, then return it.
/// Used by the GDB stub's stop loop to pump bytes from the
/// remote debugger. Readiness is SerialLsrRxReady, so with no
/// COM2 (LSR reads 0xFF) this keeps waiting instead of
/// returning 0xFF junk. `on_wait`, if given, runs once per 2^20 empty
/// polls (about once a second or slower) while the wait lasts.
u8 SerialCom2ReadByteBlocking(void (*on_wait)() = nullptr);

/// Non-blocking COM2 read. Returns the byte in the low 8 bits,
/// or -1 if the RBR is empty or no UART answers (see
/// SerialLsrRxReady). Lets the stub poll for "is there
/// a control packet waiting?" without committing to a blocking
/// wait.
duetos::i32 SerialCom2ReadByteNonblocking();

/// Write a single byte to COM1 (polling — blocks until THR is empty).
/// Acquires the serial spinlock for the duration of one byte.
void SerialWriteByte(u8 byte);

/// Write a NUL-terminated string to COM1. Atomic at the function level —
/// no other writer interleaves between this call's bytes.
void SerialWrite(const char* str);

/// Write exactly `len` bytes to COM1 from `data`. Up to 256 bytes on the wire
/// go out under one lock hold; a longer write is sent in slices of at most
/// that much, cut at a newline where there is one, and other writers may get
/// in between slices. Between slices the caller's own IF is back in force, so
/// a caller with interrupts off keeps them off for the whole write.
/// Mirrors SerialWrite's LF->CRLF behavior and ignores embedded NUL bytes.
void SerialWriteN(const char* data, u64 len);

/// How a byte of text that a program chose appears in a kernel log line: bytes
/// outside printable ASCII become '?' and a double quote becomes a single one.
constexpr char SerialUntrustedChar(char c)
{
    if (c == '"')
        return '\'';
    return (c >= 0x20 && c <= 0x7E) ? c : '?';
}

/// Write text a program chose (a title, a path, an object name) into a quoted
/// field of a kernel log line. Every byte goes through SerialUntrustedChar, so
/// the text can neither end its line or its field nor carry a terminal escape.
/// Takes a kernel copy, never a user pointer. Hold a SerialLineGuard when the
/// whole line has to stay together.
inline void SerialWriteUntrusted(const char* text)
{
    char chunk[64];
    u32 used = 0;
    for (; *text != '\0'; ++text)
    {
        chunk[used++] = SerialUntrustedChar(*text);
        if (used == sizeof(chunk) - 1u)
        {
            chunk[used] = '\0';
            SerialWrite(chunk);
            used = 0;
        }
    }
    chunk[used] = '\0';
    if (used != 0)
        SerialWrite(chunk);
}

/// SerialWriteN for bytes a program asked to print. A syscall handler runs
/// with IF=0; this turns interrupts on between slices (sched::TaskIrqWindow),
/// so they are off for one slice at most (22 ms at 115200 baud), not for the
/// whole write (355 ms for 4 KiB). Task context only.
void SerialWriteFromTask(const char* data, u64 len);

/// Write a 64-bit value as "0x" + 16 hex digits, no newline. Atomic at
/// the function level.
void SerialWriteHex(u64 value);

/// Monotonically-increasing count of bytes that have reached the
/// UART since boot. Sampled by the init-wedge watchdog in the
/// timer IRQ to detect "no progress has been logged in N seconds
/// while the timer kept firing" — the canonical signature of a
/// driver bring-up deadlock (xHCI reset wait, locked mutex,
/// non-responding MMIO poll). Reads are unsynchronised; an 8-byte
/// load is atomic on x86_64 and the writer is the single boot CPU.
u64 SerialBytesWritten();

/// Count of serial bytes dropped by the bounded TX-drain spin (a UART
/// backend that back-pressured past kTxDrainSpinBudget). 0 on a healthy
/// boot; non-zero indicates the once-kernel-wedging stuck-transmitter
/// condition was hit and safely absorbed (byte dropped, kernel survived).
u64 SerialBytesDropped();

/// True when a 16550 line-status (LSR) value (COM1 or COM2) says a
/// received byte is waiting. An LSR of 0xFF means no UART decodes the
/// port: the floating
/// ISA bus reads all ones, so "data ready" would look set forever and
/// every read would return a phantom 0xFF byte. A real 16550 reports
/// all ones only during a sustained line error, and loses nothing by
/// being skipped: reading the LSR clears the error bits, so the byte is
/// taken on the next poll.
[[nodiscard]] constexpr bool SerialLsrRxReady(duetos::u8 lsr) noexcept
{
    return lsr != 0xFF && (lsr & 0x01) != 0;
}

/// Non-blocking read of one byte from COM1. Returns the received byte
/// in the low 8 bits, or -1 if the receive buffer is empty or no UART
/// answers (see SerialLsrRxReady). For the kernel's own prompts (image guard,
/// sealing console), before and after SerialRxStart. Once the serial-input
/// pump may run, hold a capture around the prompt, or the two share the bytes.
/// Takes the receive lock with interrupts off; an empty poll costs one INB.
duetos::i32 SerialReadByteNonblocking();

/// Take COM1 away from the shell for a kernel prompt: from here until
/// SerialRxCaptureEnd, SerialRxTake returns -1 and only
/// SerialReadByteNonblocking gets bytes. Both calls discard what was received
/// and not read, so nothing typed before the prompt answers it and nothing
/// typed at it reaches the shell. One capture at a time (the guard prompt's
/// exclusive flag); any task, whichever one the pump is.
void SerialRxCaptureBegin();
void SerialRxCaptureEnd();

/// False when nothing decodes COM1 (the line status floats to 0xFF and the
/// scratch byte does not hold a value). Call before SerialRxStart.
bool SerialUartPresent();

/// Turn on the COM1 receive interrupt (ISA IRQ 4). `notify` runs in interrupt
/// context after received bytes were buffered; it must only wake the reader.
/// Needs the IOAPIC, so not before it is up. Returns false when the interrupt
/// could not be routed: the reader must then poll. Survives an S3 resume.
bool SerialRxStart(void (*notify)());

/// The shell pump's read: next received byte, or -1 when there is none or a
/// prompt has captured COM1. Also collects bytes whose interrupt was lost.
duetos::i32 SerialRxTake();

/// Bytes lost because the reader fell a full buffer behind.
u64 SerialRxDropped();

/// Bypass the serial spinlock from this point on. Called by core::Panic
/// before the panic banner so a panic that fires while another CPU was
/// already mid-SerialWrite still gets its output. Once set, never
/// cleared — the kernel halts anyway.
void SerialEnterPanicMode();

/// Write exactly `len` bytes from a pre-built buffer in recursive-fault
/// context. Safe to call while g_serial_lock may be held by another CPU,
/// with broken page-tables, and with a possibly-corrupt stack.
///
/// Strategy (two-level serialization):
///   1. Try-acquire g_serial_lock with a single non-blocking attempt. If
///      acquired, emit under the lock and release — same atomicity as a
///      normal SerialWriteN call. This is the common case: the BSP's
///      first panic line has finished before any AP reaches here.
///   2. If the lock is busy or self-held — the BSP is mid-dump and has
///      already set panic mode — fall through to the PanicEmitTryClaim
///      bounded-spin serializer so concurrent panic-mode writers don't
///      byte-interleave.
///
/// Never blocks. Never panics. Never allocates. The caller must
/// pre-format the entire line into a stack buffer and pass it here as a
/// single contiguous region; that makes the emit atomic at the call
/// boundary under either serialization path.
void SerialWriteNRecursiveFault(const char* data, u64 len);

/// RAII guard that holds the per-port serial spinlock for an entire
/// scope. Use it to make a sequence of SerialWrite/SerialWriteHex
/// calls atomic at the *line* level (or any granularity larger than
/// one call). Inside the guard's scope, every Write* function sees
/// the in-progress flag set and bypasses the per-call lock acquire,
/// so nested calls don't try to re-lock — they write under the
/// already-held lock.
///
///   {
///       arch::SerialLineGuard guard;
///       arch::SerialWrite("[foo] thing=");
///       arch::SerialWriteHex(value);
///       arch::SerialWrite(" pid=");
///       arch::SerialWriteHex(pid);
///       arch::SerialWrite("\n");
///   }
///
/// Without the guard, those five calls each take + release the lock
/// independently. With ANOTHER task printing concurrently, the second
/// task's output can interleave at the call boundaries — splitting
/// one logical line across two physical lines and breaking
/// signature-grep CI tests that look for the line as a single
/// substring.
///
/// Cost: one SpinLockAcquire on construct + one SpinLockRelease on
/// destroy. IRQs are disabled for the duration of the scope; keep
/// the body short and avoid blocking calls.
class SerialLineGuard
{
  public:
    SerialLineGuard();
    ~SerialLineGuard();

    SerialLineGuard(const SerialLineGuard&) = delete;
    SerialLineGuard& operator=(const SerialLineGuard&) = delete;
    SerialLineGuard(SerialLineGuard&&) = delete;
    SerialLineGuard& operator=(SerialLineGuard&&) = delete;

  private:
    duetos::u64 m_flags;
    // True only when THIS guard actually acquired g_serial_lock. A
    // guard constructed while serial output is already in progress on
    // this CPU (outer SerialLineGuard / SerialWrite* critical section,
    // or panic raw-mode) is a re-entrant no-op — it must NOT acquire
    // (self-deadlock) and its destructor must NOT release/clear.
    bool m_owned;
};

} // namespace duetos::arch
