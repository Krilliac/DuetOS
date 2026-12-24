// Link stubs for kernel symbols the network-stack TUs reference
// (NIC registry, Wi-Fi init, scheduler wait-queues, the kernel
// IPC pipe pool pulled in transitively by socket.cpp) but that the
// L2/L3 ingest fuzzer does not exercise: NetStackInjectRx parses
// the frame and dispatches to the ARP / IPv4 / ICMP / UDP / TCP
// byte walkers; the socket/pipe/scheduler machinery is the
// syscall side, never reached from a raw RX frame. Real headers
// are included for exact signatures (they compile in the
// stack.cpp TU already).

#include "core/boot_cmdline.h"
#include "debug/probes.h"
#include "drivers/net/net.h"
#include "drivers/video/notify.h"
#include "ipc/pipe_pool.h"
#include "net/wifi.h"
#include "sched/sched.h"

namespace duetos::drivers::net
{
u64 NicCount()
{
    return 0;
}
bool NicSnapshot(u64, NicInfo*)
{
    return false;
}
} // namespace duetos::drivers::net

namespace duetos::net
{
void WifiInit() {}
} // namespace duetos::net

namespace duetos::sched
{
// A host test that drives a kernel worker itself (e.g. the WireGuard UDP
// transport rig, tests/host/wg_host_rig.h) defines
// DUETOS_NET_STUBS_EXTERNAL_SCHED and supplies SchedCreate / SchedSleepTicks.
#if !defined(DUETOS_NET_STUBS_EXTERNAL_SCHED)
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{false, 0};
}
void SchedSleepTicks(u64) {}
#endif // !DUETOS_NET_STUBS_EXTERNAL_SCHED
void WaitQueueBlock(WaitQueue*) {}
// Nobody wakes a queue here, so a timed wait runs out. Its time has to pass on the clock of a test that has one:
// a caller that loops until its own deadline would otherwise never return.
bool WaitQueueBlockTimeout(WaitQueue*, u64 ticks)
{
    SchedSleepTicks(ticks);
    return false;
}
// Sequence-checked park (tcp.cpp / socket.cpp stream waits). A test that models the check-to-park window
// (test_tcp_stream_wait) defines DUETOS_NET_STUBS_EXTERNAL_WAIT and supplies its own.
#if !defined(DUETOS_NET_STUBS_EXTERNAL_WAIT)
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* sequence, u64 observed,
                                                                         u64 ticks)
{
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
        return WaitQueueBlockResult::SequenceChanged;
    SchedSleepTicks(ticks);
    return WaitQueueBlockResult::TimedOut;
}
#endif // !DUETOS_NET_STUBS_EXTERNAL_WAIT
Task* WaitQueueWakeOne(WaitQueue*)
{
    return nullptr;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
} // namespace duetos::sched

// A host test that models the loopback pipes itself (e.g. a competitor in the
// readiness-probe window, test_net_loopback_pipe_try) defines
// DUETOS_NET_STUBS_EXTERNAL_PIPES and supplies this whole ipc surface.
#if !defined(DUETOS_NET_STUBS_EXTERNAL_PIPES)
namespace duetos::ipc
{
i32 PipeAlloc()
{
    return -1;
}
i64 PipeRead(u32, u64, u64)
{
    return -1;
}
i64 PipeWrite(u32, u64, u64)
{
    return -1;
}
// Kernel-buffer pipe I/O — socket.cpp's stream send/recv funnel
// through these. The frame fuzzer drives the RX parse path, not the
// loopback stream, so a no-op (no bytes moved) satisfies the link.
i64 PipeReadKernel(u32, u8*, u64)
{
    return -1;
}
i64 PipeWriteKernel(u32, const u8*, u64)
{
    return -1;
}
// Non-blocking loopback stream send/recv: an idle mock ring would block.
i64 PipeTryReadKernel(u32, u8*, u64)
{
    return kPipeErrWouldBlock;
}
i64 PipeTryPeekKernel(u32, u64, u8*, u64)
{
    return kPipeErrWouldBlock;
}
i64 PipeTryWriteKernel(u32, const u8*, u64)
{
    return kPipeErrWouldBlock;
}
void PipeReleaseRead(u32) {}
void PipeReleaseWrite(u32) {}
bool PipeReadReady(u32)
{
    return false;
}
bool PipeWriteReady(u32)
{
    return false;
}
void PipePollTokens(u32, u64* readable, u64* writable)
{
    *readable = 0;
    *writable = 0;
}
bool PipeWritersGone(u32)
{
    return true;
}
} // namespace duetos::ipc
#endif // !DUETOS_NET_STUBS_EXTERNAL_PIPES

namespace duetos::debug
{
// ipv6.cpp's Ipv6SelfTest() fires KBP_PROBE on a failed sub-check; the
// frame fuzzer never runs the self-test, so a no-op satisfies the link.
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::core
{
// Kernel CSPRNG. tcp_timer.cpp seeds the ISN secret and stack.cpp's DNS
// query draws the transaction id / ephemeral source port from this
// (security hardening ML-02 / ML-03). The fuzzer drives the RX parse path,
// where randomness quality is irrelevant — a deterministic LCG keeps fuzz
// crashes reproducible while satisfying the link.
// Not static: fuzz_net_flow puts it back after every input.
u64 g_stub_random = 0x9E3779B97F4A7C15ull;
u64 RandomU64()
{
    u64 seen = __atomic_load_n(&g_stub_random, __ATOMIC_RELAXED);
    u64 next = 0;
    do
    {
        next = seen * 6364136223846793005ull + 1442695040888963407ull;
    } while (!__atomic_compare_exchange_n(&g_stub_random, &seen, next, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    return next;
}

// firewall.cpp's FwInit seeds operator exceptions from the
// `fw-allow=` boot cmdline. There is no Multiboot info page under the
// fuzzer, so nullptr means "no cmdline": FwSeedExceptionsFromCmdline
// installs nothing and the fuzzer drives the RX parse path against the
// default (empty) rule table, which is the state it should cover.
const char* FindBootCmdline(duetos::uptr)
{
    return nullptr;
}
} // namespace duetos::core

namespace duetos::drivers::video
{
// A firewall denial raises a desktop toast naming the blocked packet —
// the asynchronous stand-in for the image guard's synchronous modal.
// The fuzzer has no framebuffer and no compositor, so swallowing the
// toast keeps the denial path in scope while satisfying the link. The
// denial ring, which is what the fuzzer can actually observe, is
// written before this is reached.
void NotifyShowKind(const char*, NotifyKind) {}
} // namespace duetos::drivers::video
