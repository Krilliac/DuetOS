// n-dns-bounds: every `bench` run ends by itself. A command typed at the desktop runs in the keyboard reader, so a run
// that does not end takes the keyboard with it, and Ctrl+C too.
//   - `bench tcp` against a server that trickles, streams forever, stays silent or takes no request: bounded in time
//     and bytes, whatever the server does (kernel/shell/shell_bench_net.cpp, compiled as it is);
//   - `bench aesgcm` and every ITERS row of `bench` (CmdBench, compiled verbatim) refuse sizes that run for minutes.

#include "host_test_helper.h"

#include "crypto/aes_gcm.h"
#include "log/klog.h"
#include "net/socket.h"
#include "net/stack.h"
#include "shell/shell.h"
#include "shell/shell_internal.h"
#include "time/tick.h"

#include <cstdlib>
#include <string>
#include <utility>

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

constexpr u64 kHour = 3600 * 100; // ticks

enum class Server
{
    Trickle, // one byte every 9 s
    Stream,  // as fast as the reader reads
    Silent,
    NoWindow, // accepts the connection, never takes the request
    Short,    // three reads, then EOF
};

struct World
{
    Server server = Server::Short;
    double now = 0; // ticks
    double next_byte = 0;
    u64 recv_timeout = 0;
    u64 send_timeout = 0;
    u64 bytes = 0;
    u64 reads = 0;
    u64 records = 0;
    u64 iters = 0; // the most any row ran
    bool interrupt = false;
    bool ran_away = false;
    int sockets = 0;
    std::string out;
};
World g;

// A blocking call that would last `ticks`: false when the timeout ends it first.
bool Block(u64 ticks, u64 timeout)
{
    const u64 slept = (timeout != 0 && timeout < ticks) ? timeout : ticks;
    g.now += double(slept);
    if (g.now > double(kHour))
        g.ran_away = true;
    return slept == ticks;
}

} // namespace

namespace duetos::time
{
u64 TickCount()
{
    return u64(g.now);
}
u64 MonotonicNs()
{
    return u64(g.now * 1e7);
}
} // namespace duetos::time

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(bytes);
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::drivers::video
{
void ConsoleWrite(const char* s)
{
    g.out += s;
}
void ConsoleWriteln(const char* s)
{
    g.out += s;
    g.out += '\n';
}
} // namespace duetos::drivers::video

namespace duetos::crypto
{
bool AesGcm128Encrypt(const u8*, const u8*, const u8*, u32, const u8*, u32 pt_len, u8* ct, u8*)
{
    ct[0] = ct[pt_len - 1] = 1;
    ++g.records;
    return true;
}
} // namespace duetos::crypto

namespace duetos::net
{
i32 SocketAlloc(u16, u16)
{
    ++g.sockets;
    return 3;
}
void SocketRelease(u32)
{
    --g.sockets;
}
bool SocketConnect(u32, Ipv4Address, u16)
{
    return true;
}
void SocketSetRecvTimeout(u32, u64 ticks)
{
    g.recv_timeout = ticks;
}
void SocketSetSendTimeout(u32, u64 ticks)
{
    g.send_timeout = ticks;
}
i64 SocketSendStream(u32, const u8*, u32 len)
{
    if (g.server != Server::NoWindow)
        return len;
    (void)Block(kHour + 1, g.send_timeout);
    return -110;
}
i64 SocketRecvStream(u32, u8* out, u32 cap)
{
    if (g.ran_away || (g.server == Server::Short && g.reads == 3))
        return 0;
    i64 n = cap;
    if (g.server == Server::Trickle)
    {
        if (g.next_byte <= g.now)
            g.next_byte = g.now + 900;
        if (!Block(u64(g.next_byte - g.now), g.recv_timeout))
            return -110;
        n = 1;
    }
    else if (g.server == Server::Silent)
    {
        return Block(kHour + 1, g.recv_timeout) ? 0 : -110;
    }
    else
    {
        g.now += 0.0001;
        g.ran_away = g.bytes > (u64(64) << 30);
    }
    out[0] = out[n - 1] = 1;
    g.bytes += u64(n);
    ++g.reads;
    return n;
}
} // namespace duetos::net

namespace duetos::core
{
bool ShellInterruptRequested()
{
    return std::exchange(g.interrupt, false); // a latch: seen once, like the real one
}
} // namespace duetos::core

namespace duetos::core::shell::internal
{
void WriteU64Dec(u64 v)
{
    g.out += std::to_string(v);
}
bool ParseIpv4(const char* s, duetos::net::Ipv4Address*)
{
    return std::string(s) == "10.0.2.2";
}
bool ParseU64Str(const char* s, u64* out)
{
    *out = 0;
    for (; *s != '\0'; ++s)
    {
        if (*s < '0' || *s > '9')
            return false;
        *out = *out * 10 + u64(*s - '0');
    }
    return true;
}
bool RequireAdmin(const char*)
{
    return true;
}

namespace
{
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteln;

#include "sbl_iters.inc"

struct BenchResult
{
    const char* name;
    u64 ns_per_op;
};
BenchResult Row(u64 iters)
{
    g.iters = iters > g.iters ? iters : g.iters;
    return {"row", 1};
}
BenchResult RunKmalloc(u64 iters)
{
    return Row(iters);
}
BenchResult RunKmallocScan(u64 iters)
{
    return Row(iters);
}
BenchResult RunMutex(u64 iters)
{
    return Row(iters);
}
BenchResult RunSyscall(u64 iters)
{
    return Row(iters);
}
u64 g_wakeups = 0;
BenchResult RunWakeup(u64 iters)
{
    g_wakeups = iters;
    return Row(iters);
}
BenchResult RunRand(const char*, u64 iters, u64)
{
    return Row(iters);
}
u64 g_blends = 0;
void RunBlend(u64 iters)
{
    g_blends = iters;
}
void PrintHeader() {}
void PrintRow(const BenchResult&) {}
void EmitSummary(const BenchResult&) {}
void PrintUsage() {}
} // namespace
} // namespace duetos::core::shell::internal

namespace duetos::core::diag
{
u32 g_sched_secs = 0;
bool SchedBenchRun(u32 secs, void (*)(const char*))
{
    g_sched_secs = secs;
    return true;
}
} // namespace duetos::core::diag

namespace duetos::core::shell::internal
{
void BenchDisk(u32, char**) {} // has its own limit
#include "sbl_cmd_bench.inc"
} // namespace duetos::core::shell::internal

namespace
{

using namespace duetos::core::shell::internal;

template <typename... A> void Bench(A... args)
{
    std::string storage[] = {"bench", args...};
    char* argv[8] = {};
    u32 argc = 0;
    for (std::string& s : storage)
        argv[argc++] = s.data();
    CmdBench(argc, argv);
}

void Tcp(Server server)
{
    g = World{};
    g.server = server;
    Bench("tcp", "10.0.2.2", "80");
    EXPECT_FALSE(g.ran_away);
    EXPECT_EQ(g.sockets, 0);
}

bool Has(const char* needle)
{
    return g.out.find(needle) != std::string::npos;
}

constexpr double kMinute = 60 * 100;

void TestTcpEndsWhateverTheServerDoes()
{
    for (const Server server : {Server::Trickle, Server::Stream, Server::Silent, Server::NoWindow})
    {
        Tcp(server);
        EXPECT_TRUE(g.now <= kMinute);
        EXPECT_TRUE(g.bytes <= (u64(1) << 30));
    }
    // What arrived until then is reported, and why the run ended.
    Tcp(Server::Trickle);
    EXPECT_TRUE(g.reads >= 2);
    EXPECT_TRUE(Has(("tcp-rx bytes " + std::to_string(g.bytes)).c_str()));
    EXPECT_TRUE(Has("limit"));
    Tcp(Server::Stream);
    EXPECT_TRUE(Has("limit"));
    EXPECT_TRUE(Has("tcp-rx KiB/s"));
}

void TestTcpNormalRun()
{
    Tcp(Server::Short);
    EXPECT_EQ(g.reads, 3u);
    EXPECT_FALSE(Has("limit"));
    EXPECT_TRUE(Has("tcp-rx bytes 49152"));
}

void TestTcpStopsOnInterrupt()
{
    g = World{};
    g.server = Server::Stream;
    g.interrupt = true;
    Bench("tcp", "10.0.2.2", "80");
    EXPECT_TRUE(g.reads <= 1);
}

void TestSizesThatRunForMinutesAreRefused()
{
    g = World{};
    Bench("aesgcm", "1048576");
    EXPECT_EQ(g.records, 0u);
    Bench("aesgcm", "18446744073709551615");
    EXPECT_EQ(g.records, 0u);
    g.records = 0;
    Bench("aesgcm");
    EXPECT_EQ(g.records, 1024u);
    g.records = 0;
    g.interrupt = true;
    Bench("aesgcm");
    EXPECT_TRUE(g.records <= 1);
    g.records = 0;
    Bench("aesgcm"); // used up by the run that it stopped
    EXPECT_EQ(g.records, 1024u);

    g_blends = 0;
    Bench("blend", "1000000");
    EXPECT_EQ(g_blends, 0u);
    Bench("blend", "2000");
    EXPECT_EQ(g_blends, 2000u);
    for (const char* row : {"kmalloc", "kmalloc-scan", "mutex", "syscall", "wakeup", "all"})
    {
        for (const char* size : {"18446744073709551615", "10000000000"})
        {
            g.iters = 0;
            g_blends = 0;
            Bench(row, size);
            EXPECT_EQ(g.iters, 0u);
            EXPECT_EQ(g_blends, 0u);
        }
        Bench(row, "200000");
        EXPECT_EQ(g.iters, 200000u);
    }
    // The largest `all` stays within each row's own limit.
    Bench("all", "2000000");
    EXPECT_EQ(g.iters, 2000000u);
    EXPECT_TRUE(g_wakeups <= 200001u);
    EXPECT_TRUE(g_blends <= 20000u && g_blends != 0);
    // Both ends of each range.
    struct Edge
    {
        const char* kib;
        u32 records;
    };
    for (const Edge& e :
         {Edge{"0", 0}, Edge{"15", 0}, Edge{"16", 1}, Edge{"17", 1}, Edge{"65536", 4096}, Edge{"65537", 0}})
    {
        g.records = 0;
        Bench("aesgcm", e.kib);
        EXPECT_EQ(g.records, e.records);
    }
    for (const Edge& e : {Edge{"0", 0}, Edge{"1", 1}, Edge{"20000", 20000}, Edge{"20001", 0}})
    {
        g_blends = 0;
        Bench("blend", e.kib);
        EXPECT_EQ(g_blends, e.records);
    }
    for (const Edge& e : {Edge{"40000", 40000}, Edge{"40001", 0}})
    {
        g.iters = 0;
        Bench("rand", e.kib);
        EXPECT_EQ(g.iters, e.records);
    }
    Bench("sched", "61");
    EXPECT_EQ(duetos::core::diag::g_sched_secs, 0u);
    Bench("sched", "60");
    EXPECT_EQ(duetos::core::diag::g_sched_secs, 60u);
}

} // namespace

int main()
{
    TestTcpNormalRun();
    TestTcpEndsWhateverTheServerDoes();
    TestTcpStopsOnInterrupt();
    TestSizesThatRunForMinutesAreRefused();
    return ::duetos_host_test::finish_main("shell_bench_limits");
}
