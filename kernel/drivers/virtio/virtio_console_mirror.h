#pragma once

#include "util/types.h"

/*
 * DuetOS - virtio-console klog mirror FIFO (pure, host-testable).
 *
 * klog hands every emitted line to core::SetLogMirror's hook from any
 * context (task, IRQ, NMI, panic) with arbitrary locks held. The hook may
 * only copy bytes into a bounded buffer; the console worker later drains
 * that buffer to port 0 in task context. This header is that buffer plus
 * the drain policy, kept free of driver state so the host test covers it.
 *
 * Ownership:
 *   - `tail` is producer-owned: written (release) only by the producer that
 *     holds `push_busy`; read (acquire) by the consumer.
 *   - `head` is consumer-owned: written (release) only by the single
 *     consumer; read (acquire) by producers.
 *   - `push_busy` excludes producers from each other. The consumer never
 *     takes it, so a drain never makes a producer drop a line and a
 *     producer never stalls a drain.
 *   - `reported_dropped_lines` and `mid_line` are consumer-only.
 * A producer that finds the flag held or the FIFO full drops the whole line
 * and counts it: it never spins and never blocks, so it is safe from IRQ /
 * NMI / panic paths.
 *
 * Consumption is peek/commit: bytes leave the FIFO only after the write
 * callback returns true, so a failed TX loses nothing. "Port not routable
 * yet" (a multiport handshake still in progress) is neither a failure nor a
 * consumption.
 *
 * Zero-initialisation (`Fifo f{}`) is complete. Not copyable in practice
 * (8 KiB); use one static instance.
 */

namespace duetos::drivers::virtio::virtio_console_mirror
{

inline constexpr u32 kFifoBytes = 8192u;
inline constexpr u32 kChunkBytes = 256u; // == virtio_console.cpp kPortBufLen
inline constexpr u32 kMaxChunksPerDrain = 4u;
inline constexpr u32 kMaxConsecutiveTxFailures = 3u;
static_assert((kFifoBytes & (kFifoBytes - 1u)) == 0u, "kFifoBytes must be a power of two");

struct Fifo
{
    u8 buf[kFifoBytes];
    u32 head; // consumer-owned
    u32 tail; // producer-owned (under push_busy)
    u64 dropped_lines;
    u64 dropped_bytes;
    u64 reported_dropped_lines; // consumer only
    bool mid_line;              // consumer only: last byte sent was not '\n'
    bool push_busy;             // producer-vs-producer only
};

inline void CountDrop(Fifo& f, u32 len)
{
    __atomic_add_fetch(&f.dropped_lines, 1ULL, __ATOMIC_RELAXED);
    __atomic_add_fetch(&f.dropped_bytes, static_cast<u64>(len), __ATOMIC_RELAXED);
}

/// Bytes queued and not yet consumed. Any context (a snapshot).
inline u32 UsedBytes(const Fifo& f)
{
    const u32 head = __atomic_load_n(&f.head, __ATOMIC_ACQUIRE);
    const u32 tail = __atomic_load_n(&f.tail, __ATOMIC_ACQUIRE);
    return tail - head;
}

/// Producer, any context. Queues the whole line or nothing; never spins.
/// Returns false when the line was dropped (and counted).
inline bool TryPush(Fifo& f, const char* line, u32 len)
{
    if (line == nullptr || len == 0u)
        return true;
    if (__atomic_exchange_n(&f.push_busy, true, __ATOMIC_ACQUIRE))
    {
        CountDrop(f, len);
        return false;
    }
    const u32 head = __atomic_load_n(&f.head, __ATOMIC_ACQUIRE);
    const u32 tail = __atomic_load_n(&f.tail, __ATOMIC_RELAXED);
    if (len > kFifoBytes - (tail - head))
    {
        __atomic_store_n(&f.push_busy, false, __ATOMIC_RELEASE);
        CountDrop(f, len);
        return false;
    }
    for (u32 i = 0u; i < len; ++i)
        f.buf[(tail + i) & (kFifoBytes - 1u)] = static_cast<u8>(line[i]);
    __atomic_store_n(&f.tail, tail + len, __ATOMIC_RELEASE);
    __atomic_store_n(&f.push_busy, false, __ATOMIC_RELEASE);
    return true;
}

/// Consumer only: copy up to `cap` queued bytes without consuming them.
inline u32 Peek(const Fifo& f, u8* out, u32 cap)
{
    if (out == nullptr || cap == 0u)
        return 0u;
    const u32 tail = __atomic_load_n(&f.tail, __ATOMIC_ACQUIRE);
    const u32 head = __atomic_load_n(&f.head, __ATOMIC_RELAXED);
    const u32 used = tail - head;
    const u32 n = (used < cap) ? used : cap;
    for (u32 i = 0u; i < n; ++i)
        out[i] = f.buf[(head + i) & (kFifoBytes - 1u)];
    return n;
}

/// Consumer only: release `n` bytes previously returned by Peek.
inline void Consume(Fifo& f, u32 n)
{
    const u32 head = __atomic_load_n(&f.head, __ATOMIC_RELAXED);
    __atomic_store_n(&f.head, head + n, __ATOMIC_RELEASE);
}

/// Consumer only: format "[virtcon] klog mirror dropped N lines\n" for the
/// drops not yet reported. Returns the length (0 when there is nothing new or
/// `cap` is too small) and the drop count to commit once the notice is sent.
inline u32 FormatDropNotice(const Fifo& f, char* out, u32 cap, u64* commit_value)
{
    if (out == nullptr || commit_value == nullptr)
        return 0u;
    const u64 dropped = __atomic_load_n(&f.dropped_lines, __ATOMIC_RELAXED);
    if (dropped == f.reported_dropped_lines)
        return 0u;
    u64 v = dropped - f.reported_dropped_lines;
    static constexpr char kPre[] = "[virtcon] klog mirror dropped ";
    static constexpr char kPost[] = " lines\n";
    char digits[20];
    u32 nd = 0u;
    do
    {
        digits[nd++] = static_cast<char>('0' + static_cast<char>(v % 10u));
        v /= 10u;
    } while (v != 0u);
    const u32 total = static_cast<u32>(sizeof(kPre) - 1u) + nd + static_cast<u32>(sizeof(kPost) - 1u);
    if (total > cap)
        return 0u;
    u32 o = 0u;
    for (u32 i = 0u; i + 1u < sizeof(kPre); ++i)
        out[o++] = kPre[i];
    while (nd != 0u)
        out[o++] = digits[--nd];
    for (u32 i = 0u; i + 1u < sizeof(kPost); ++i)
        out[o++] = kPost[i];
    *commit_value = dropped;
    return o;
}

enum class DrainResult : u8
{
    Idle,      // nothing to send, or the port is not routable yet (not a failure)
    Sent,      // at least one chunk (or a drop notice) went out
    TxFailed,  // a write failed; nothing was consumed
    KillSwitch // kMaxConsecutiveTxFailures in a row: the caller must uninstall
};

/// Write callback: true only when the device took all `len` bytes.
using WriteFn = bool (*)(void* ctx, const char* buf, u32 len);

/// Consumer policy, pure. Sends a pending drop notice first (only at a line
/// boundary, so it never splits a queued line on the wire), then up to
/// kMaxChunksPerDrain chunks of kChunkBytes. Data is consumed only after
/// write() returns true; a success resets `*consecutive_failures`.
inline DrainResult DrainStep(Fifo& f, bool port_ready, WriteFn write, void* ctx, u32* consecutive_failures)
{
    if (!port_ready || write == nullptr || consecutive_failures == nullptr)
        return DrainResult::Idle;
    auto fail = [&]() -> DrainResult {
        return (++*consecutive_failures >= kMaxConsecutiveTxFailures) ? DrainResult::KillSwitch : DrainResult::TxFailed;
    };
    DrainResult r = DrainResult::Idle;
    char notice[64];
    u64 commit = 0u;
    const u32 nl = f.mid_line ? 0u : FormatDropNotice(f, notice, sizeof(notice), &commit);
    if (nl != 0u)
    {
        if (!write(ctx, notice, nl))
            return fail();
        f.reported_dropped_lines = commit;
        *consecutive_failures = 0u;
        r = DrainResult::Sent;
    }
    u8 chunk[kChunkBytes];
    for (u32 c = 0u; c < kMaxChunksPerDrain; ++c)
    {
        const u32 n = Peek(f, chunk, kChunkBytes);
        if (n == 0u)
            break;
        if (!write(ctx, reinterpret_cast<const char*>(chunk), n))
            return fail();
        Consume(f, n);
        f.mid_line = chunk[n - 1u] != static_cast<u8>('\n');
        *consecutive_failures = 0u;
        r = DrainResult::Sent;
    }
    return r;
}

} // namespace duetos::drivers::virtio::virtio_console_mirror
