/*
 * DuetOS — kernel shell: bench command.
 *
 * Sibling TU of shell_loadtest.cpp. Where loadtest STRESSES the kernel
 * (sustained CPU + memory pressure to surface scheduler fairness, OOM
 * recovery, ^C responsiveness), bench MEASURES specific hot paths
 * under fixed workloads — cycles/op, ns/op, ops/sec — so an operator
 * can spot performance regressions or compare configurations.
 *
 * Modes:
 *   bench                     — usage
 *   bench kmalloc [ITERS]     — KMalloc(64) + KFree round-trip
 *   bench kmalloc-scan [ITERS] — KMalloc(256) after 64 too-small
 *                               freelist holes; measures pointer-chasing
 *   bench mutex   [ITERS]     — uncontended sched::Mutex acquire/release
 *   bench syscall [ITERS]     — SyscallDispatch(SYS_GETPID) — measures
 *                               the dispatcher path minus trap entry/exit
 *                               (kernel-thread caller, no privilege
 *                               transition). Useful for catching
 *                               regressions in the dispatcher prologue
 *                               itself; the absolute number is lower
 *                               than a real ring-3 syscall would cost.
 *   bench wakeup  [ITERS]     — KEvent set/wait round-trip with the
 *                               worker pinned before publication to
 *                               the next online CPU. On a single-CPU
 *                               box the worker stays here; the result
 *                               row is labelled `wakeup-same-cpu` so
 *                               the operator reads the number
 *                               correctly.
 *   bench blend   [ITERS]     — compositor row loops over a 256x64 heap
 *                               surface, scalar reference against the
 *                               version the compositor uses; ns per 1000
 *                               pixels and Mpix/s.
 *   bench rand    [ITERS]     — RandomFillBytes(4096), and
 *                               RandomFillBytes(32), the longest time a
 *                               request holds the RNG lock
 *   bench sched   [SECS]      — scheduler benchmark for SECS-second windows
 *                               (diag/sched_bench.h).
 *   bench disk [HANDLE [MIB]] — read-only disk throughput and latency
 *                               (shell_bench_disk.cpp).
 *   bench all     [ITERS]     — kmalloc, kmalloc-scan, mutex, syscall,
 *                               wakeup, rand and blend, as tables. Leaves out
 *                               sched (loads the machine for seconds), and
 *                               disk, tcp and aesgcm, which report MiB/s
 *                               or KiB/s.
 *   bench tcp IP PORT [PATH]  — HTTP download over one TCP connection
 *   bench aesgcm [KIB]        — AES-128-GCM throughput; both live in
 *                               shell_bench_net.cpp
 *
 * Defaults are tuned so each microbench completes in well under one
 * second on a modern CPU. Numbers come from `time::ReadTsc()` deltas
 * converted via `time::TscToNanos`. If TSC calibration didn't run
 * (no HPET at boot, or no invariant-TSC), `ns/op` is reported as 0
 * and a one-line WARN sentinel prints in the header.
 *
 * Admin-gated, same as loadtest — a tight CPU-bound loop spawning
 * worker tasks is a soft DoS on a busy box.
 *
 * Diagnostic discipline (see CLAUDE.md "Diagnostic Logging"):
 * - Each bench fires KLOG_INFO_V("shell/bench", "<name>", ns_per_op)
 *   on completion so a grep of the boot log surfaces every run with
 *   structured numbers — useful for CI smoke once a CI lane runs
 *   `bench all`.
 * - No per-iteration logging — that would dwarf the measurement.
 */

#include "shell/shell.h"
#include "shell/shell_internal.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "drivers/video/blend_bench.h"
#include "drivers/video/console.h"
#include "ipc/kevent.h"
#include "diag/sched_bench.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "syscall/syscall.h"
#include "time/timekeeper.h"
#include "util/random.h"
#include "util/result.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

// ------------------------------------------------------------------
// Per-bench iteration defaults. Tuned so a "well under one second"
// run completes on a modern x86_64 box. The wakeup bench is the
// outlier — every iteration crosses two ContextSwitches plus a
// reschedule-IPI on multi-CPU boxes — so its default is 100x lower.
// ------------------------------------------------------------------
constexpr u64 kDefaultKmallocIters = 100'000;
constexpr u64 kDefaultKmallocScanIters = 50'000;
constexpr u64 kDefaultMutexIters = 100'000;
constexpr u64 kDefaultSyscallIters = 100'000;
constexpr u64 kDefaultWakeupIters = 10'000;
constexpr u64 kDefaultBlendIters = 1'000;
constexpr u64 kDefaultRandIters = 2'000;
// Nothing can stop these loops, and one typed at the desktop holds the keyboard reader until it ends.
constexpr u64 kMaxItersFactor = 20; // times the default
constexpr u64 kMaxBlendIters = kMaxItersFactor * kDefaultBlendIters;
constexpr u64 kKmallocSize = 64;
constexpr u64 kKmallocScanLiveSlots = 128;
constexpr u64 kKmallocScanSize = 256;

struct BenchResult
{
    const char* name;
    u64 iters;
    u64 total_cycles;
    u64 ns_per_op;
    bool stopped = false; // by Ctrl+C: no result
};

// Asked in every loop: the iteration count is the user's. Seldom enough not to
// show in the result.
bool StopLoop(u64 i, BenchResult& r)
{
    if (i % 256 == 0 && ShellStopRequested())
        r.stopped = true;
    return r.stopped;
}

// ------------------------------------------------------------------
// Local formatting helpers. The shell already exposes WriteU64Dec
// in shell_internal.h, but it doesn't pad — we want right-aligned
// columns for the bench table.
// ------------------------------------------------------------------
void WriteDecPadded(u64 value, u32 min_width)
{
    char buf[24];
    u32 len = 0;
    if (value == 0)
    {
        buf[len++] = '0';
    }
    else
    {
        u64 v = value;
        char rev[24];
        u32 rlen = 0;
        while (v > 0 && rlen < sizeof(rev))
        {
            rev[rlen++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
        for (u32 i = 0; i < rlen; ++i)
        {
            buf[len++] = rev[rlen - 1 - i];
        }
    }
    for (u32 i = len; i < min_width; ++i)
    {
        ConsoleWriteChar(' ');
    }
    for (u32 i = 0; i < len; ++i)
    {
        ConsoleWriteChar(buf[i]);
    }
}

void WriteNamePadded(const char* s, u32 min_width)
{
    u32 len = 0;
    while (s[len] != '\0')
    {
        ConsoleWriteChar(s[len++]);
    }
    for (u32 i = len; i < min_width; ++i)
    {
        ConsoleWriteChar(' ');
    }
}

// ------------------------------------------------------------------
// Header. Prints column titles and (if relevant) a one-line WARN
// when TSC calibration is missing — ns columns will read 0 in that
// case but cycles columns are still meaningful as relative numbers.
// ------------------------------------------------------------------
void PrintHeader()
{
    if (!::duetos::time::TscCalibrated())
    {
        ConsoleWriteln("BENCH: WARN — TSC not calibrated; ns/op + ops/sec will read 0");
    }
    ConsoleWrite("benchmark           iters       cycles/op       ns/op        ops/sec\n");
}

void PrintRow(const BenchResult& r)
{
    WriteNamePadded(r.name, 20);
    WriteDecPadded(r.iters, 10);
    const u64 cycles_per_op = (r.iters > 0) ? (r.total_cycles / r.iters) : 0;
    WriteDecPadded(cycles_per_op, 16);
    WriteDecPadded(r.ns_per_op, 12);
    const u64 ops_per_sec = (r.ns_per_op > 0) ? (1'000'000'000ULL / r.ns_per_op) : 0;
    WriteDecPadded(ops_per_sec, 15);
    ConsoleWriteChar('\n');
}

// ------------------------------------------------------------------
// kmalloc bench — KMalloc(64) + KFree round-trip. The pointer goes
// into a volatile sink so the optimiser can't elide either call.
// ------------------------------------------------------------------
volatile void* g_sink = nullptr;

BenchResult RunKmalloc(u64 iters)
{
    BenchResult r{"kmalloc-64", iters, 0, 0};
    if (iters == 0)
    {
        return r;
    }
    const u64 t0 = ::duetos::time::ReadTsc();
    for (u64 i = 0; i < iters; ++i)
    {
        if (StopLoop(i, r))
            return r;
        void* p = ::duetos::mm::KMalloc(kKmallocSize);
        g_sink = p;
        ::duetos::mm::KFree(p);
    }
    const u64 t1 = ::duetos::time::ReadTsc();
    r.total_cycles = t1 - t0;
    if (iters > 0)
    {
        r.ns_per_op = ::duetos::time::TscToNanos(r.total_cycles) / iters;
    }
    return r;
}


// ------------------------------------------------------------------
// fragmented kmalloc scan bench — keep 64 live 64-byte allocations as
// separators and 64 freed 64-byte holes in front of the large tail run.
// Each KMalloc(256) must reject every too-small hole before landing in
// the tail. This is the benchmark that exercises kheap's freelist
// pointer-chasing path and makes cache/prefetch changes measurable;
// the normal kmalloc-64 row mostly measures the first freelist node.
// ------------------------------------------------------------------
BenchResult RunKmallocScan(u64 iters)
{
    BenchResult r{"kmalloc-scan64", iters, 0, 0};
    if (iters == 0)
    {
        return r;
    }

    void* slots[kKmallocScanLiveSlots] = {};
    for (u64 i = 0; i < kKmallocScanLiveSlots; ++i)
    {
        slots[i] = ::duetos::mm::KMalloc(kKmallocSize);
        if (slots[i] == nullptr)
        {
            ConsoleWriteln("BENCH: kmalloc-scan setup failed — heap exhausted");
            for (u64 j = 0; j < i; ++j)
            {
                ::duetos::mm::KFree(slots[j]);
            }
            return r;
        }
    }
    for (u64 i = 0; i < kKmallocScanLiveSlots; i += 2)
    {
        ::duetos::mm::KFree(slots[i]);
        slots[i] = nullptr;
    }

    u64 completed = 0;
    const u64 t0 = ::duetos::time::ReadTsc();
    for (; completed < iters; ++completed)
    {
        if (StopLoop(completed, r))
            break;
        void* p = ::duetos::mm::KMalloc(kKmallocScanSize);
        if (p == nullptr)
        {
            ConsoleWriteln("BENCH: kmalloc-scan iteration failed — heap exhausted");
            break;
        }
        g_sink = p;
        ::duetos::mm::KFree(p);
    }
    const u64 t1 = ::duetos::time::ReadTsc();

    for (u64 i = 1; i < kKmallocScanLiveSlots; i += 2)
    {
        ::duetos::mm::KFree(slots[i]);
    }

    r.iters = completed;
    r.total_cycles = t1 - t0;
    if (completed > 0)
    {
        r.ns_per_op = ::duetos::time::TscToNanos(r.total_cycles) / completed;
    }
    return r;
}

// ------------------------------------------------------------------
// mutex bench — uncontended sched::Mutex Lock/Unlock on a TU-static
// mutex. Measures the fast path: empty wait queue, immediate owner
// claim. The optimiser can't elide because MutexLock writes to the
// owner field which is read by every Mutex* op in the kernel.
// ------------------------------------------------------------------
::duetos::sched::Mutex g_bench_mutex{};

BenchResult RunMutex(u64 iters)
{
    BenchResult r{"mutex-uncontended", iters, 0, 0};
    if (iters == 0)
    {
        return r;
    }
    const u64 t0 = ::duetos::time::ReadTsc();
    for (u64 i = 0; i < iters; ++i)
    {
        if (StopLoop(i, r))
            return r;
        ::duetos::sched::MutexLock(&g_bench_mutex);
        ::duetos::sched::MutexUnlock(&g_bench_mutex);
    }
    const u64 t1 = ::duetos::time::ReadTsc();
    r.total_cycles = t1 - t0;
    r.ns_per_op = ::duetos::time::TscToNanos(r.total_cycles) / iters;
    return r;
}

// ------------------------------------------------------------------
// rand bench — one request of `bytes` (at most 4096) per operation.
// ------------------------------------------------------------------
BenchResult RunRand(const char* name, u64 iters, u64 bytes)
{
    BenchResult r{name, iters, 0, 0};
    static u8 s_buf[4096];
    if (iters == 0 || bytes > sizeof(s_buf))
    {
        return r;
    }
    const u64 t0 = ::duetos::time::ReadTsc();
    for (u64 i = 0; i < iters; ++i)
    {
        if (StopLoop(i, r))
            return r;
        ::duetos::core::RandomFillBytes(s_buf, bytes);
    }
    const u64 t1 = ::duetos::time::ReadTsc();
    r.total_cycles = t1 - t0;
    r.ns_per_op = ::duetos::time::TscToNanos(r.total_cycles) / iters;
    return r;
}

// ------------------------------------------------------------------
// syscall bench — call core::SyscallDispatch with a synthetic
// TrapFrame holding rax=SYS_GETPID. This measures the dispatcher's
// prologue (trail guard, log/trace stubs, cap gate, switch arm)
// PLUS the SYS_GETPID handler body (one CurrentTaskId() call). It
// does NOT include the trap entry/exit, GS swap, CR3 swap, or
// privilege transition that a real ring-3 syscall pays — those
// only have meaning when a userland process issues int 0x80.
// Useful for catching regressions in the dispatcher itself.
// ------------------------------------------------------------------
BenchResult RunSyscall(u64 iters)
{
    BenchResult r{"syscall-dispatch", iters, 0, 0};
    if (iters == 0)
    {
        return r;
    }
    ::duetos::arch::TrapFrame frame{};
    frame.rax = ::duetos::core::SYS_GETPID;
    const u64 t0 = ::duetos::time::ReadTsc();
    for (u64 i = 0; i < iters; ++i)
    {
        if (StopLoop(i, r))
            return r;
        frame.rax = ::duetos::core::SYS_GETPID;
        ::duetos::core::SyscallDispatch(&frame);
        // frame.rax now holds CurrentTaskId(); read it through the
        // sink so the dispatcher call can't be DCE'd.
        g_sink = reinterpret_cast<void*>(frame.rax);
    }
    const u64 t1 = ::duetos::time::ReadTsc();
    r.total_cycles = t1 - t0;
    r.ns_per_op = ::duetos::time::TscToNanos(r.total_cycles) / iters;
    return r;
}

// ------------------------------------------------------------------
// wakeup bench — measures KEvent set/wait round-trip latency, with
// the worker thread (typically) on a peer CPU so each wakeup goes
// through TargetPerCpuFor + reschedule-IPI rather than the same-
// CPU fast path.
//
// Protocol per iteration:
//   shell:   KEventSet(go)            // wakes worker
//   worker:  KEventWait(go)           // wakes
//            KEventSet(done)          // wakes shell
//            (loops)
//   shell:   KEventWait(done)         // wakes
//
// Both events are auto-reset so each iteration consumes exactly
// one signal. The worker reads its iteration count from a shared
// volatile so it knows when to exit.
// ------------------------------------------------------------------
struct WakeupCtx
{
    ::duetos::ipc::KEvent* go;
    ::duetos::ipc::KEvent* done;
    volatile u64 remaining;
    volatile bool worker_exited;
};

struct WakeupAffinity
{
    u32 cpu_id;
    bool applied;
};

void PrepareWakeupAffinity(::duetos::sched::Task* task, void* context)
{
    auto* affinity = static_cast<WakeupAffinity*>(context);
    affinity->applied = ::duetos::sched::SchedSetAffinity(task, affinity->cpu_id);
}

void WakeupWorkerEntry(void* arg)
{
    auto* c = static_cast<WakeupCtx*>(arg);
    while (true)
    {
        KASSERT(::duetos::ipc::KEventWait(c->go) == ::duetos::ipc::KEventWaitResult::Signaled, "shell/bench",
                "wakeup worker wait did not signal");
        if (c->remaining == 0)
        {
            break;
        }
        c->remaining = c->remaining - 1;
        ::duetos::ipc::KEventSet(c->done);
    }
    c->worker_exited = true;
    ::duetos::ipc::KEventSet(c->done); // unblock final shell wait
    ::duetos::sched::SchedExit();
}

BenchResult RunWakeup(u64 iters)
{
    const u32 online = static_cast<u32>(::duetos::arch::SmpCpusOnline());
    // A hint only (IF=1: the shell task may migrate after the read). It
    // picks a peer id for the cross-CPU wakeup; no per-CPU slot is written.
    const u32 self_cpu = ::duetos::cpu::CurrentCpu()->cpu_id;
    bool cross_cpu = false;
    u32 peer_cpu = self_cpu;
    if (online > 1)
    {
        // Pick the next online CPU id, wrapping past self.
        peer_cpu = (self_cpu + 1) % online;
        cross_cpu = true;
    }
    BenchResult r{cross_cpu ? "wakeup-cross-cpu" : "wakeup-same-cpu", iters, 0, 0};
    if (iters == 0)
    {
        return r;
    }
    auto go_r = ::duetos::ipc::KEventCreate(/*manual_reset=*/false, /*initially_signaled=*/false);
    if (!go_r.has_value())
    {
        ConsoleWriteln("BENCH: KEventCreate(go) failed — heap exhausted");
        return r;
    }
    auto done_r = ::duetos::ipc::KEventCreate(/*manual_reset=*/false, /*initially_signaled=*/false);
    if (!done_r.has_value())
    {
        ConsoleWriteln("BENCH: KEventCreate(done) failed — heap exhausted");
        return r;
    }
    WakeupCtx ctx{};
    ctx.go = go_r.value();
    ctx.done = done_r.value();
    ctx.remaining = iters;
    ctx.worker_exited = false;

    WakeupAffinity affinity{peer_cpu, false};
    const bool worker_created =
        (cross_cpu ? ::duetos::sched::SchedCreatePrepared(WakeupWorkerEntry, &ctx, "bench-wake", &PrepareWakeupAffinity,
                                                          &affinity)
                   : ::duetos::sched::SchedCreate(WakeupWorkerEntry, &ctx, "bench-wake")) != nullptr;
    if (!worker_created)
    {
        ConsoleWriteln("BENCH: SchedCreate(worker) failed — kstack/heap exhausted");
        return r;
    }
    if (cross_cpu && !affinity.applied)
    {
        // Keep the measurement alive and drain the worker normally,
        // but do not mislabel an unrestricted run as cross-CPU.
        r.name = "wakeup-unpinned";
        KLOG_WARN_V("shell/bench", "worker initial affinity rejected", peer_cpu);
    }

    const u64 t0 = ::duetos::time::ReadTsc();
    for (u64 i = 0; i < iters; ++i)
    {
        if (StopLoop(i, r))
            break;
        ::duetos::ipc::KEventSet(ctx.go);
        KASSERT(::duetos::ipc::KEventWait(ctx.done) == ::duetos::ipc::KEventWaitResult::Signaled, "shell/bench",
                "wakeup completion wait did not signal");
    }
    const u64 t1 = ::duetos::time::ReadTsc();
    // Drain the worker. It waits in KEventWait(go) here; ctx.remaining is
    // already 0 unless Ctrl+C ended the loop. One more Set tips it past the
    // loop guard, the worker exits and signals done one last time so we don't
    // block here on a dead worker.
    ctx.remaining = 0;
    ::duetos::ipc::KEventSet(ctx.go);
    KASSERT(::duetos::ipc::KEventWait(ctx.done) == ::duetos::ipc::KEventWaitResult::Signaled, "shell/bench",
            "wakeup drain wait did not signal");

    r.total_cycles = t1 - t0;
    r.ns_per_op = ::duetos::time::TscToNanos(r.total_cycles) / iters;

    // KEvents are KObjects — release the references we hold from
    // KEventCreate so the kernel heap reclaims them.
    ::duetos::ipc::KObjectRelease(&ctx.go->base);
    ::duetos::ipc::KObjectRelease(&ctx.done->base);
    return r;
}

// ------------------------------------------------------------------
// blend bench — the compositor's row loops on heap memory (see
// drivers/video/blend_bench.h). The narrow rows show what entering a
// vector section costs on a small area.
// ------------------------------------------------------------------
void RunBlend(u64 iters)
{
    namespace video = ::duetos::drivers::video;
    video::BlendBenchRow rows[video::kBlendBenchRows] = {};
    if (!video::BlendBenchRun(iters, rows, &ShellStopRequested))
    {
        ConsoleWriteln("BENCH: blend setup failed — heap exhausted");
        return;
    }
    ConsoleWrite("benchmark              pixels     ns/1000px       Mpix/s\n");
    for (const video::BlendBenchRow& row : rows)
    {
        if (row.name == nullptr)
            break; // Ctrl+C ended the run here
        WriteNamePadded(row.name, 18);
        WriteDecPadded(row.pixels, 11);
        WriteDecPadded(video::BlendBenchNsPer1000Px(row), 14);
        WriteDecPadded(video::BlendBenchMpixPerSec(row), 13);
        ConsoleWriteChar('\n');
        KLOG_INFO_V("shell/bench", row.name, video::BlendBenchMpixPerSec(row));
    }
}

// ------------------------------------------------------------------
// Summary emit — one boot-log greppable line per bench. Uses
// KLOG_INFO_V so default log levels surface it; CI smoke can grep
// for "shell/bench" to confirm the harness ran.
// ------------------------------------------------------------------
void EmitSummary(const BenchResult& r)
{
    KLOG_INFO_V("shell/bench", r.name, r.ns_per_op);
}

void PrintUsage()
{
    ConsoleWriteln("BENCH: kernel hot-path microbenchmarks (admin)");
    ConsoleWriteln("  bench                       — this help");
    ConsoleWriteln("  bench kmalloc [ITERS]       — KMalloc(64) + KFree round-trip");
    ConsoleWriteln("  bench kmalloc-scan [ITERS]  — KMalloc(256) after 64 small holes");
    ConsoleWriteln("  bench mutex   [ITERS]       — uncontended sched::Mutex acq/rel");
    ConsoleWriteln("  bench syscall [ITERS]       — SyscallDispatch(SYS_GETPID)");
    ConsoleWriteln("  bench wakeup  [ITERS]       — KEvent set/wait, worker on peer CPU");
    ConsoleWriteln("  bench sched   [SECS]        — idle switches/s, wake latency, 4-task load");
    ConsoleWriteln("  bench blend   [ITERS]       — compositor blend + copy, Mpix/s");
    ConsoleWriteln("  bench rand    [ITERS]       — RandomFillBytes, 4096 and 32 bytes");
    ConsoleWriteln("  bench all     [ITERS]       — all of the above except sched, as tables");
    ConsoleWriteln("  bench disk [HANDLE [MIB]]   — read-only disk MiB/s and 4 KiB latency");
    ConsoleWriteln("  bench tcp IP PORT [PATH]    — HTTP download over one connection, KiB/s");
    ConsoleWriteln("  bench aesgcm [KIB]          — AES-128-GCM, 16 KiB records, KiB/s");
    ConsoleWrite("  defaults: kmalloc/mutex/syscall=");
    WriteDecPadded(kDefaultKmallocIters, 0);
    ConsoleWrite(", wakeup=");
    WriteDecPadded(kDefaultWakeupIters, 0);
    ConsoleWriteChar('\n');
    ConsoleWriteln("  reports cycles/op, ns/op, ops/sec; ^C ends a run (not sched)");
    ConsoleWriteln("  every run ends by itself: ITERS at most 20x the default, sched 60 s,");
    ConsoleWriteln("  disk 65536 MiB, tcp 30 s or 256 MiB, aesgcm 65536 KiB");
}

} // namespace

void CmdBench(u32 argc, char** argv)
{
    if (!RequireAdmin("BENCH"))
    {
        return;
    }
    if (argc < 2)
    {
        PrintUsage();
        return;
    }
    const char* sub = argv[1];

    if (StrEq(sub, "help") || StrEq(sub, "-h") || StrEq(sub, "--help"))
    {
        PrintUsage();
        return;
    }

    auto resolve_iters = [&](u64 fallback) -> u64
    {
        if (argc < 3)
        {
            return fallback;
        }
        u64 v = 0;
        if (!ParseU64Str(argv[2], &v) || v == 0)
        {
            ConsoleWriteln("BENCH: bad ITERS");
            return 0;
        }
        if (v > fallback * kMaxItersFactor)
        {
            ConsoleWrite("BENCH: too many, the most is ");
            WriteU64Dec(fallback * kMaxItersFactor);
            ConsoleWriteln("");
            return 0;
        }
        return v;
    };

    if (StrEq(sub, "kmalloc"))
    {
        const u64 iters = resolve_iters(kDefaultKmallocIters);
        if (iters == 0)
        {
            return;
        }
        PrintHeader();
        const auto r = RunKmalloc(iters);
        if (r.stopped)
        {
            return;
        }
        PrintRow(r);
        EmitSummary(r);
        return;
    }
    if (StrEq(sub, "kmalloc-scan"))
    {
        const u64 iters = resolve_iters(kDefaultKmallocScanIters);
        if (iters == 0)
        {
            return;
        }
        PrintHeader();
        const auto r = RunKmallocScan(iters);
        if (r.stopped)
        {
            return;
        }
        PrintRow(r);
        EmitSummary(r);
        return;
    }
    if (StrEq(sub, "mutex"))
    {
        const u64 iters = resolve_iters(kDefaultMutexIters);
        if (iters == 0)
        {
            return;
        }
        PrintHeader();
        const auto r = RunMutex(iters);
        if (r.stopped)
        {
            return;
        }
        PrintRow(r);
        EmitSummary(r);
        return;
    }
    if (StrEq(sub, "syscall"))
    {
        const u64 iters = resolve_iters(kDefaultSyscallIters);
        if (iters == 0)
        {
            return;
        }
        PrintHeader();
        const auto r = RunSyscall(iters);
        if (r.stopped)
        {
            return;
        }
        PrintRow(r);
        EmitSummary(r);
        return;
    }
    if (StrEq(sub, "wakeup"))
    {
        const u64 iters = resolve_iters(kDefaultWakeupIters);
        if (iters == 0)
        {
            return;
        }
        PrintHeader();
        const auto r = RunWakeup(iters);
        if (r.stopped)
        {
            return;
        }
        PrintRow(r);
        EmitSummary(r);
        return;
    }
    if (StrEq(sub, "sched"))
    {
        const u64 secs = resolve_iters(3);
        if (secs == 0)
        {
            return;
        }
        const u32 window = (secs > 60) ? 60u : static_cast<u32>(secs);
        if (!::duetos::core::diag::SchedBenchRun(window, &ConsoleWrite))
        {
            ConsoleWriteln("BENCH: sched benchmark did not complete");
        }
        return;
    }
    if (StrEq(sub, "tcp"))
    {
        CmdBenchTcp(argc, argv);
        return;
    }
    if (StrEq(sub, "aesgcm"))
    {
        CmdBenchAesGcm(argc, argv);
        return;
    }
    if (StrEq(sub, "blend"))
    {
        const u64 iters = resolve_iters(kDefaultBlendIters);
        if (iters == 0)
        {
            return;
        }
        RunBlend(iters);
        return;
    }
    if (StrEq(sub, "disk"))
    {
        BenchDisk(argc, argv);
        return;
    }
    if (StrEq(sub, "rand"))
    {
        const u64 iters = resolve_iters(kDefaultRandIters);
        if (iters == 0)
        {
            return;
        }
        PrintHeader();
        const BenchResult rows[2] = {RunRand("rand-4096", iters, 4096), RunRand("rand-32", iters, 32)};
        for (const auto& r : rows)
        {
            if (r.stopped)
            {
                return;
            }
            PrintRow(r);
            EmitSummary(r);
        }
        return;
    }
    if (StrEq(sub, "all"))
    {
        const u64 iters_short = resolve_iters(kDefaultKmallocIters);
        if (iters_short == 0)
        {
            return;
        }
        // The wakeup bench costs ~100x per op vs the others; if the
        // operator passed an explicit ITERS, scale it down for the
        // wakeup row so the total run still completes promptly.
        const u64 iters_long = (argc >= 3) ? (iters_short / 10 + 1) : kDefaultWakeupIters;

        PrintHeader();
        BenchResult rows[7];
        rows[0] = RunKmalloc(iters_short);
        if (rows[0].stopped)
        {
            return;
        }
        PrintRow(rows[0]);
        rows[1] = RunKmallocScan((argc >= 3) ? (iters_short / 2 + 1) : kDefaultKmallocScanIters);
        if (rows[1].stopped)
        {
            return;
        }
        PrintRow(rows[1]);
        rows[2] = RunMutex(iters_short);
        if (rows[2].stopped)
        {
            return;
        }
        PrintRow(rows[2]);
        rows[3] = RunSyscall(iters_short);
        if (rows[3].stopped)
        {
            return;
        }
        PrintRow(rows[3]);
        rows[4] = RunWakeup(iters_long);
        if (rows[4].stopped)
        {
            return;
        }
        PrintRow(rows[4]);
        const u64 iters_rand = (argc >= 3) ? (iters_short / 50 + 1) : kDefaultRandIters;
        rows[5] = RunRand("rand-4096", iters_rand, 4096);
        if (rows[5].stopped)
        {
            return;
        }
        PrintRow(rows[5]);
        rows[6] = RunRand("rand-32", iters_rand, 32);
        if (rows[6].stopped)
        {
            return;
        }
        PrintRow(rows[6]);
        for (const auto& r : rows)
        {
            EmitSummary(r);
        }
        // Scaled like the defaults: one blend iteration (eight times 16384
        // pixels) per 100 KMalloc round-trips.
        const u64 iters_blend = (argc >= 3) ? (iters_short / 100 + 1) : kDefaultBlendIters;
        RunBlend((iters_blend > kMaxBlendIters) ? kMaxBlendIters : iters_blend);
        KLOG_INFO("shell/bench", "all complete");
        return;
    }

    ConsoleWrite("BENCH: unknown subcommand: ");
    ConsoleWriteln(sub);
    PrintUsage();
}

} // namespace duetos::core::shell::internal
