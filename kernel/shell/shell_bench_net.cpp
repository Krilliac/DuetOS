/*
 * DuetOS - kernel shell: network-path rows of the `bench` command.
 *
 *   bench tcp IP PORT [PATH]  - HTTP GET over one plain TCP connection, body
 *                               discarded. Reports bytes, time, KiB/s and the
 *                               number of reads, so the receive path can be
 *                               compared before and after a change. Ends after
 *                               30 s or 256 MiB, whatever the server does.
 *   bench aesgcm [KIB]        - AES-128-GCM encryption of 16 KiB records (the
 *                               TLS record size), MB/s.
 *
 * Context: shell task (process context, may block). A command typed at the
 * desktop runs in the keyboard reader itself, one typed on COM1 in the reader
 * of COM1: until it returns, that console takes no keys, and no Ctrl+C either.
 * ShellInterruptRequested() only sees one from the other console, so every run
 * needs a limit of its own. Rig: start any HTTP server on the QEMU host and use
 * 10.0.2.2; adding
 *   -object filter-buffer,id=f0,netdev=net0,queue=rx,interval=25000
 * to QEMU delays delivery to the guest and so models a longer round trip.
 */

#include "shell/shell.h"
#include "shell/shell_internal.h"

#include "crypto/aes_gcm.h"
#include "drivers/video/console.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "net/socket.h"
#include "net/stack.h"
#include "time/tick.h"
#include "time/timekeeper.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteln;

constexpr u32 kTcpReadBytes = 16u * 1024u;
constexpr u64 kTcpSilenceTicks = 1000; // 10 s of silence ends the run
constexpr u64 kTcpRunTicks = 3000;     // so do 30 s in all, the connect included
constexpr u64 kTcpMaxBytes = 256ull * 1024u * 1024u;
constexpr u64 kTcpPollTicks = 50; // a single wait: how late a Ctrl+C is seen
constexpr i64 kTimedOut = -110;   // SocketRecvStream after its receive timeout
constexpr u32 kGcmRecordBytes = 16u * 1024u;
constexpr u64 kDefaultGcmKib = 16u * 1024u;
constexpr u64 kMaxGcmKib = 64u * 1024u;

struct HeapBytes
{
    u8* p;
    explicit HeapBytes(u32 bytes) : p(static_cast<u8*>(::duetos::mm::KMalloc(bytes))) {}
    ~HeapBytes()
    {
        if (p != nullptr)
            ::duetos::mm::KFree(p);
    }
    HeapBytes(const HeapBytes&) = delete;
    HeapBytes& operator=(const HeapBytes&) = delete;
};

struct SocketRef
{
    u32 idx;
    ~SocketRef() { ::duetos::net::SocketRelease(idx); }
};

void ReportRow(const char* label, u64 value)
{
    ConsoleWrite("  ");
    ConsoleWrite(label);
    ConsoleWrite(" ");
    WriteU64Dec(value);
    ConsoleWriteln("");
    KLOG_INFO_V("shell/bench", label, value);
}

// Append a NUL-terminated string; false when it does not fit.
bool Append(char* out, u32 cap, u32* off, const char* s)
{
    while (*s != '\0')
    {
        if (*off >= cap)
            return false;
        out[(*off)++] = *s++;
    }
    return true;
}

// Ticks left of a run that began at `start`; 0 = over.
u64 RunTicksLeft(u64 start)
{
    const u64 used = ::duetos::time::TickCount() - start;
    return used < kTcpRunTicks ? kTcpRunTicks - used : 0;
}

bool SendAll(u32 sock, const char* data, u32 len, u64 start)
{
    u32 sent = 0;
    while (sent < len)
    {
        const u64 left = RunTicksLeft(start);
        if (left == 0)
            return false;
        ::duetos::net::SocketSetSendTimeout(sock, left);
        const i64 n = ::duetos::net::SocketSendStream(sock, reinterpret_cast<const u8*>(data) + sent, len - sent);
        if (n <= 0)
            return false;
        sent += static_cast<u32>(n);
    }
    return true;
}

} // namespace

void CmdBenchTcp(u32 argc, char** argv)
{
    ::duetos::net::Ipv4Address ip{};
    u64 port = 0;
    if (argc < 4 || !ParseIpv4(argv[2], &ip) || !ParseU64Str(argv[3], &port) || port == 0 || port > 65535)
    {
        ConsoleWriteln("BENCH: usage: bench tcp IP PORT [PATH]");
        return;
    }
    char request[512];
    u32 request_len = 0;
    if (!Append(request, sizeof(request), &request_len, "GET ") ||
        !Append(request, sizeof(request), &request_len, argc >= 5 ? argv[4] : "/") ||
        !Append(request, sizeof(request), &request_len, " HTTP/1.0\r\nHost: ") ||
        !Append(request, sizeof(request), &request_len, argv[2]) ||
        !Append(request, sizeof(request), &request_len, "\r\n\r\n"))
    {
        ConsoleWriteln("BENCH: path too long");
        return;
    }
    const HeapBytes buf(kTcpReadBytes);
    const i32 sock = ::duetos::net::SocketAlloc(::duetos::net::kSocketDomainInet, ::duetos::net::kSocketTypeStream);
    if (buf.p == nullptr || sock < 0)
    {
        if (sock >= 0)
            ::duetos::net::SocketRelease(static_cast<u32>(sock));
        ConsoleWriteln("BENCH: out of memory or sockets");
        return;
    }
    const SocketRef ref{static_cast<u32>(sock)};
    const u64 t_open = ::duetos::time::MonotonicNs();
    const u64 start = ::duetos::time::TickCount();
    if (!::duetos::net::SocketConnect(ref.idx, ip, static_cast<u16>(port)) ||
        !SendAll(ref.idx, request, request_len, start))
    {
        ConsoleWriteln("BENCH: connect failed");
        return;
    }
    u64 bytes = 0;
    u64 reads = 0;
    u64 t_first = 0;
    u64 last_data = ::duetos::time::TickCount();
    const char* stopped = nullptr;
    for (;;)
    {
        const u64 left = RunTicksLeft(start);
        if (left == 0)
            stopped = "BENCH: stopped at the 30 s limit; the figures cover what arrived";
        else if (bytes >= kTcpMaxBytes)
            stopped = "BENCH: stopped at the 256 MiB limit; the figures cover what arrived";
        else if (ShellInterruptRequested())
            stopped = "BENCH: interrupted; the figures cover what arrived";
        if (stopped != nullptr)
            break;
        ::duetos::net::SocketSetRecvTimeout(ref.idx, left < kTcpPollTicks ? left : kTcpPollTicks);
        const i64 n = ::duetos::net::SocketRecvStream(ref.idx, buf.p, kTcpReadBytes);
        if (n == kTimedOut && ::duetos::time::TickCount() - last_data < kTcpSilenceTicks)
            continue;
        if (n < 0)
            stopped = "BENCH: receive ended with an error; the figures cover what arrived";
        if (n <= 0)
            break;
        last_data = ::duetos::time::TickCount();
        if (reads == 0)
            t_first = ::duetos::time::MonotonicNs();
        bytes += static_cast<u64>(n);
        ++reads;
    }
    const u64 t_end = ::duetos::time::MonotonicNs();
    const u64 body_us = (reads != 0 && t_end > t_first) ? (t_end - t_first) / 1000u : 0;
    if (stopped != nullptr)
        ConsoleWriteln(stopped);
    ReportRow("tcp-rx bytes", bytes);
    ReportRow("tcp-rx first-byte us", t_first > t_open ? (t_first - t_open) / 1000u : 0);
    ReportRow("tcp-rx body us", body_us);
    ReportRow("tcp-rx reads", reads);
    ReportRow("tcp-rx KiB/s", body_us != 0 ? bytes * 1000000u / 1024u / body_us : 0);
}

void CmdBenchAesGcm(u32 argc, char** argv)
{
    u64 kib = kDefaultGcmKib;
    if (argc >= 3 && (!ParseU64Str(argv[2], &kib) || kib < kGcmRecordBytes / 1024u || kib > kMaxGcmKib))
    {
        ConsoleWrite("BENCH: aesgcm size must be 16..");
        WriteU64Dec(kMaxGcmKib);
        ConsoleWriteln(" KiB");
        return;
    }
    const HeapBytes pt(kGcmRecordBytes);
    const HeapBytes ct(kGcmRecordBytes);
    if (pt.p == nullptr || ct.p == nullptr)
    {
        ConsoleWriteln("BENCH: out of memory");
        return;
    }
    for (u32 i = 0; i < kGcmRecordBytes; ++i)
        pt.p[i] = static_cast<u8>(i * 31u);
    u8 key[::duetos::crypto::kAes128KeyBytes] = {};
    u8 iv[::duetos::crypto::kGcmIvBytes] = {};
    u8 tag[::duetos::crypto::kGcmTagBytes] = {};
    key[0] = 0x5A;
    u64 records = kib * 1024u / kGcmRecordBytes;
    const u64 t0 = ::duetos::time::MonotonicNs();
    for (u64 r = 0; r < records; ++r)
    {
        if (ShellInterruptRequested())
        {
            ConsoleWriteln("BENCH: interrupted; the figures cover what ran");
            records = r;
            break;
        }
        iv[0] = static_cast<u8>(r);
        iv[1] = static_cast<u8>(r >> 8);
        if (!::duetos::crypto::AesGcm128Encrypt(key, iv, nullptr, 0, pt.p, kGcmRecordBytes, ct.p, tag))
        {
            ConsoleWriteln("BENCH: aesgcm failed");
            return;
        }
    }
    const u64 us = (::duetos::time::MonotonicNs() - t0) / 1000u;
    ReportRow("aesgcm KiB", records * kGcmRecordBytes / 1024u);
    ReportRow("aesgcm us", us);
    ReportRow("aesgcm KiB/s", us != 0 ? records * kGcmRecordBytes * 1000000u / 1024u / us : 0);
}

} // namespace duetos::core::shell::internal
