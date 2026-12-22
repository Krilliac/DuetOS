/*
 * DuetOS — kernel shell: loadtest command.
 *
 * Sibling TU of shell.cpp. Synthesises CPU and/or memory pressure
 * so an operator can watch how the kernel behaves under sustained
 * load: scheduler fairness, preemption, heap fragmentation, OOM
 * recovery, ^C responsiveness during a hot loop.
 *
 * Modes:
 *   loadtest                       — usage + live status
 *   loadtest status                — running workers + held bytes
 *   loadtest spin   [SECS]         — busy-loop the shell task
 *                                    (single-thread CPU saturation)
 *   loadtest cpu    [SECS] [N]     — spawn N kernel workers each
 *                                    running an integer hot loop;
 *                                    main shell waits SECS then
 *                                    flags them to exit
 *   loadtest mem    [MIB] [SECS]   — KMalloc + touch every page of
 *                                    MIB MiB through the kernel heap;
 *                                    hold for SECS, then KFree
 *   loadtest mix    [SECS] [N] [MIB] — cpu + mem at the same time
 *
 * No artificial caps in v1. The natural ceiling is the kernel
 * itself — the worker bookkeeping table, every kernel stack, and
 * every memory chunk are KMalloc'd, so the test stops the moment
 * any allocation fails. The handler reports what it actually
 * achieved instead of "I refused because the number was big."
 *
 * One cpu/mix run at a time: the shell's `loadtest cpu|mix` and the
 * boot stress driver (StressDriverCpu/Mix) share RunCpuLoad, and a
 * second run that starts while one is in flight is refused.
 *
 * Admin-gated. Sustained CPU saturation by an unprivileged user
 * is a soft DoS against every other task on a single-CPU box, and
 * deliberate OOM through the kernel heap could starve drivers
 * mid-allocation.
 *
 * Diagnostic discipline (see CLAUDE.md "Diagnostic Logging"):
 * - The summary line at completion uses KLOG_INFO so a grep of
 *   the boot log shows that loadtest ran and how it ended.
 * - Per-iteration counters stay in TU-static state and are emitted
 *   only when a mode finishes — no per-tick spam.
 *
 * Single-CPU note: v0 scheduler is single-CPU, so N CPU workers
 * compete for one core via round-robin. The signal is "did the
 * scheduler stay fair / did the shell stay responsive while N
 * busy loops fought for slots", not "wall-clock parallel work".
 */

#include "shell/shell.h"
#include "shell/shell_internal.h"

#include "arch/x86_64/serial.h"
#include "drivers/video/console.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "util/compiler.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

// ------------------------------------------------------------------
// Knobs.
// ------------------------------------------------------------------
constexpr u32 kDefaultSecs = 5;
constexpr u32 kDefaultCpuWorkers = 2;
constexpr u32 kDefaultMemMiB = 4;
// Per-iteration inner loop. Tuned so each pass is a few microseconds
// on a modern CPU — the worker checks the stop flag often enough
// that ^C / deadline shutdown is responsive without flooding the
// scheduler with reschedule requests.
constexpr u64 kCpuInnerLoop = 4096;
// Memory chunk size: 64 KiB chunks let us touch every 4 KiB page
// without splaying the heap into thousands of tiny chunks.
constexpr u64 kMemChunkBytes = 64ULL * 1024;

// ------------------------------------------------------------------
// Worker bookkeeping.
//
// Each cpu/mix run owns one CpuRun block: a header followed by
// `count` CpuWorker records, KMalloc'd as a single allocation whose
// size is set by the caller (the only ceiling is "what KMalloc can
// hand back"). The block is reference-counted: the owning RunCpuLoad
// call holds one reference and every spawned worker holds one until
// it exits. Whoever drops the last reference frees the block, so a
// worker that is still running when the owner's bounded cleanup wait
// expires keeps its run alive and frees it itself on exit; the owner
// never frees memory a worker can still touch (B4). A worker reaches
// its run only through the pointer it was spawned with, never through
// a global, so another run cannot redirect it (U6).
//
// Workers run on any CPU, so Cli/Sti on the owner's CPU is not mutual
// exclusion: every field shared between the owner and a worker is
// accessed with __atomic builtins. Field ownership:
//   CpuRun::refs      atomic; owner + workers
//   CpuRun::stop      atomic; written by the owner, polled by workers
//   CpuRun::count / workers, CpuWorker::run   immutable after alloc
//   CpuWorker::active atomic; owner sets it before spawn, the worker
//                     clears it when it stops touching the record
//   CpuWorker::iterations  atomic (relaxed); worker writes, owner reads
//   CpuWorker::sink   worker-private
// ------------------------------------------------------------------
struct CpuRun;

struct CpuWorker
{
    CpuRun* run;
    bool active;
    u64 iterations;
    u64 sink; // dependency sink so the optimiser cannot DCE the loop
};

struct CpuRun
{
    u32 refs;
    u32 count;
    bool stop;
    CpuWorker* workers; // `count` records directly after this header
};
static_assert(sizeof(CpuRun) % alignof(CpuWorker) == 0, "CpuWorker array must start aligned after the header");

// Live CPU workers across all runs (status display only). Atomic.
u32 g_active_workers = 0;
// True while a RunCpuLoad call owns the cpu/mix driver. Atomic.
bool g_cpu_run_busy = false;
// Bytes held by the mem/mix chunk tables (status display only). Atomic.
u64 g_mem_held_bytes = 0;

// Drop one reference; the last holder frees the block.
void CpuRunRelease(CpuRun* run)
{
    if (__atomic_sub_fetch(&run->refs, 1u, __ATOMIC_ACQ_REL) == 0)
    {
        duetos::mm::KFree(run);
    }
}

DUETOS_NO_SANITIZE_WRAP void CpuBurnerEntry(void* arg)
{
    auto* self = static_cast<CpuWorker*>(arg);
    CpuRun* run = self->run;
    u64 acc = 0xCAFEBABE12345678ULL;
    while (!__atomic_load_n(&run->stop, __ATOMIC_ACQUIRE))
    {
        // Cheap mixing loop. xorshift + multiply keeps the ALU busy
        // and produces a value the compiler cannot fold away because
        // we feed it back into the sink each pass.
        for (u64 j = 0; j < kCpuInnerLoop; ++j)
        {
            acc ^= acc << 13;
            acc ^= acc >> 7;
            acc ^= acc << 17;
            acc = acc * 6364136223846793005ULL + 1442695040888963407ULL;
        }
        const u64 done = __atomic_load_n(&self->iterations, __ATOMIC_RELAXED) + 1;
        __atomic_store_n(&self->iterations, done, __ATOMIC_RELAXED);
        self->sink ^= acc;
    }
    __atomic_store_n(&self->active, false, __ATOMIC_RELEASE);
    __atomic_sub_fetch(&g_active_workers, 1u, __ATOMIC_RELAXED);
    // Last touch of the run: after this the block may already be gone.
    CpuRunRelease(run);
    duetos::sched::SchedExit();
}

// ------------------------------------------------------------------
// Argument parsing helpers.
// ------------------------------------------------------------------
bool ParseU32(const char* s, u32* out)
{
    if (s == nullptr || s[0] == '\0')
    {
        return false;
    }
    u64 v = 0;
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        if (s[i] < '0' || s[i] > '9' || !AccumulateDigit(&v, 10, static_cast<u64>(s[i] - '0'), 0xFFFFFFFFull))
        {
            return false;
        }
    }
    *out = static_cast<u32>(v);
    return true;
}

// secs == 0 is treated as a typo — bumped to 1 so the test runs
// at least one tick. There is no upper bound: the operator can
// schedule a million-second test if they want; ^C still aborts.
u32 NormaliseSecs(u32 v)
{
    return (v == 0) ? 1u : v;
}

// ------------------------------------------------------------------
// Allocate one run block (header + `n` worker records). Size is
// whatever the caller asked for; if KMalloc can't deliver, the test
// reports it and gives up. The caller owns the single reference the
// block starts with.
// ------------------------------------------------------------------
CpuRun* AllocCpuRun(u32 n)
{
    if (n == 0)
    {
        return nullptr;
    }
    // n <= 2^32-1 and sizeof(CpuWorker) is 32, so this cannot wrap u64.
    const u64 bytes = sizeof(CpuRun) + static_cast<u64>(n) * sizeof(CpuWorker);
    auto* run = static_cast<CpuRun*>(duetos::mm::KMalloc(bytes));
    if (run == nullptr)
    {
        ConsoleWrite("LOADTEST: worker table KMalloc failed (need ");
        WriteU64Dec(bytes / 1024);
        ConsoleWriteln(" KiB) — try a smaller N");
        return nullptr;
    }
    run->refs = 1;
    run->count = n;
    run->stop = false;
    run->workers = reinterpret_cast<CpuWorker*>(reinterpret_cast<u8*>(run) + sizeof(CpuRun));
    for (u32 i = 0; i < n; ++i)
    {
        run->workers[i].run = run;
        run->workers[i].active = false;
        run->workers[i].iterations = 0;
        run->workers[i].sink = 0;
    }
    return run;
}

// ------------------------------------------------------------------
// Allocate the chunk-pointer table for memory-mode runs. One u64
// per held chunk; sized once at the top of the run since the
// chunk count is known up front.
// ------------------------------------------------------------------
void** AllocChunkTable(u64 want_chunks)
{
    if (want_chunks == 0)
    {
        return nullptr;
    }
    const u64 bytes = want_chunks * sizeof(void*);
    void** table = static_cast<void**>(duetos::mm::KMalloc(bytes));
    if (table == nullptr)
    {
        ConsoleWrite("LOADTEST: chunk table KMalloc failed (need ");
        WriteU64Dec(bytes / 1024);
        ConsoleWriteln(" KiB) — request too large for the heap");
        return nullptr;
    }
    for (u64 i = 0; i < want_chunks; ++i)
    {
        table[i] = nullptr;
    }
    return table;
}

// ------------------------------------------------------------------
// CPU mode shared driver.
//
// Spawns up to `workers` CPU-burner workers (whatever the heap
// can deliver — both the bookkeeping table and every kernel stack
// the scheduler allocates). Waits `secs` seconds, polling ^C every
// 100 ms so the operator can abort. Cleans up by setting the run's
// stop flag; workers self-exit on their next loop iteration.
//
// Refuses (returns at once) while another cpu/mix run is in flight.
// ------------------------------------------------------------------
void RunCpuLoadOwned(u32 secs, u32 workers, bool also_mem, u32 mib);

void RunCpuLoad(u32 secs, u32 workers, bool also_mem, u32 mib)
{
    if (__atomic_exchange_n(&g_cpu_run_busy, true, __ATOMIC_ACQ_REL))
    {
        ShellSetExit(1);
        ConsoleWriteln("LOADTEST: a cpu/mix run is already in progress; wait for it to finish");
        KLOG_WARN("loadtest", "cpu/mix run refused: another run is in progress");
        return;
    }
    RunCpuLoadOwned(secs, workers, also_mem, mib);
    __atomic_store_n(&g_cpu_run_busy, false, __ATOMIC_RELEASE);
}

void RunCpuLoadOwned(u32 secs, u32 workers, bool also_mem, u32 mib)
{
    if (workers == 0)
    {
        workers = 1;
    }
    secs = NormaliseSecs(secs);

    CpuRun* run = AllocCpuRun(workers);
    if (run == nullptr)
    {
        return;
    }

    // SerialLineGuard so the LOADTEST status line emits atomically
    // on COM1 — without it, peer CPUs spawning workers / sched-demo
    // workers running concurrently split this line across multiple
    // physical lines (observed 2026-05-22 under SMP=8 stress as
    // `LOADTEST: requesting 8 CPU worker(s) for [sched] 8C i=0x...`).
    // ConsoleWrite's framebuffer/capture/mirror paths run inside
    // WriteCharImpl per-byte and aren't held to the guard — that's
    // fine, those targets don't have a cross-CPU racy reader. Only
    // the serial path does.
    {
        duetos::arch::SerialLineGuard guard;
        ConsoleWrite("LOADTEST: requesting ");
        WriteU64Dec(workers);
        ConsoleWrite(" CPU worker(s) for ");
        WriteU64Dec(secs);
        ConsoleWriteln(" s");
    }

    // Spawn workers one by one. Each SchedCreate allocates a kernel
    // stack — at some N the kstack allocator returns null and we
    // stop, recording how many actually launched. The worker's
    // reference and active=true are taken before the spawn (the
    // worker may run and exit before SchedCreate returns) and handed
    // back if the spawn fails, so the cleanup-wait loop never waits on
    // a slot that never spawned.
    u32 spawned = 0;
    for (u32 i = 0; i < workers; ++i)
    {
        CpuWorker* w = &run->workers[i];
        __atomic_add_fetch(&run->refs, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&w->active, true, __ATOMIC_RELAXED);
        __atomic_add_fetch(&g_active_workers, 1u, __ATOMIC_RELAXED);
        const duetos::sched::TaskCreateResult result =
            duetos::sched::SchedCreate(CpuBurnerEntry, static_cast<void*>(w), "loadtest-cpu");
        if (!result.created)
        {
            __atomic_store_n(&w->active, false, __ATOMIC_RELAXED);
            __atomic_sub_fetch(&g_active_workers, 1u, __ATOMIC_RELAXED);
            // Cannot reach 0: the owner still holds its reference.
            __atomic_sub_fetch(&run->refs, 1u, __ATOMIC_RELAXED);
            ConsoleWrite("LOADTEST: SchedCreate failed at worker ");
            WriteU64Dec(i);
            ConsoleWriteln(" — kstack/heap exhausted");
            break;
        }
        ++spawned;
    }
    {
        duetos::arch::SerialLineGuard guard;
        ConsoleWrite("LOADTEST: spawned ");
        WriteU64Dec(spawned);
        ConsoleWrite(" / ");
        WriteU64Dec(workers);
        ConsoleWriteln(" worker(s)");
    }

    // Optional concurrent memory load. No soft cap — KMalloc OOM is
    // the natural ceiling. The chunk-pointer table itself goes through
    // KMalloc, so a request that's too large to even index will fail
    // up-front before any chunk is touched.
    void** mem_chunks = nullptr;
    u64 chunks_held = 0;
    if (also_mem && mib > 0)
    {
        const u64 want_bytes = static_cast<u64>(mib) * 1024ULL * 1024ULL;
        const u64 want_chunks = want_bytes / kMemChunkBytes;
        mem_chunks = AllocChunkTable(want_chunks);
        if (mem_chunks != nullptr)
        {
            for (u64 c = 0; c < want_chunks; ++c)
            {
                void* p = duetos::mm::KMalloc(kMemChunkBytes);
                if (p == nullptr)
                {
                    ConsoleWrite("LOADTEST: mix mem KMalloc returned null at chunk ");
                    WriteU64Dec(c);
                    ConsoleWriteln(" — heap exhausted");
                    break;
                }
                char* bytes = static_cast<char*>(p);
                for (u64 off = 0; off < kMemChunkBytes; off += duetos::mm::kPageSize)
                {
                    bytes[off] = static_cast<char>((c + off) & 0xFF);
                }
                mem_chunks[chunks_held++] = p;
            }
            __atomic_store_n(&g_mem_held_bytes, chunks_held * kMemChunkBytes, __ATOMIC_RELAXED);
            ConsoleWrite("LOADTEST: holding ");
            WriteU64Dec(chunks_held * kMemChunkBytes / 1024);
            ConsoleWriteln(" KiB across the test window");
        }
    }

    // Snapshot scheduler stats so we can show the delta at exit.
    const auto before = duetos::sched::SchedStatsRead();
    const u64 t_start = duetos::sched::SchedNowTicks();

    // Wait window. 100 Hz scheduler tick → 100 ticks per second.
    // Use a u64 to allow huge SECS without overflow.
    const u64 total_ticks_to_wait = static_cast<u64>(secs) * 100ULL;
    bool aborted = false;
    for (u64 ticks = 0; ticks < total_ticks_to_wait; ++ticks)
    {
        if (ShellInterruptRequested())
        {
            aborted = true;
            break;
        }
        duetos::sched::SchedSleepTicks(1);
    }

    // Tear down CPU workers.
    __atomic_store_n(&run->stop, true, __ATOMIC_RELEASE);
    // Wait for every worker to flip active=false. Cap the wait at one
    // extra second per spawned worker so a hung (or never-scheduled)
    // worker can't pin the shell forever. A worker still running past
    // the budget holds its own reference to the run, sees the stop
    // flag on its next iteration and frees the run itself if it is the
    // last holder.
    const u64 cleanup_budget = 100ULL + static_cast<u64>(spawned) * 10ULL;
    u32 still_active = 0;
    for (u64 ticks = 0; ticks <= cleanup_budget; ++ticks)
    {
        still_active = 0;
        for (u32 i = 0; i < run->count; ++i)
        {
            if (__atomic_load_n(&run->workers[i].active, __ATOMIC_ACQUIRE))
            {
                ++still_active;
            }
        }
        if (still_active == 0 || ticks == cleanup_budget)
        {
            break;
        }
        duetos::sched::SchedSleepTicks(1);
    }

    const u64 t_end = duetos::sched::SchedNowTicks();
    const auto after = duetos::sched::SchedStatsRead();

    // Summary while the owner still holds its reference (the run
    // block stays mapped until CpuRunRelease below).
    u64 total_iters = 0;
    for (u32 i = 0; i < run->count; ++i)
    {
        total_iters += __atomic_load_n(&run->workers[i].iterations, __ATOMIC_RELAXED);
    }
    // Atomic summary block — `boot-log-analyze.sh`'s STRESS section
    // greps each "workers spawned: N" / "iterations: N" / etc. line
    // as a structural sentinel, so splitting any of them under
    // peer-CPU contention breaks the analyzer's pattern match.
    {
        duetos::arch::SerialLineGuard guard;
        ConsoleWriteln(aborted ? "LOADTEST: ^C — stopped early" : "LOADTEST: window complete");
        ConsoleWrite("  workers spawned: ");
        WriteU64Dec(spawned);
        ConsoleWriteChar('\n');
        ConsoleWrite("  elapsed ticks:   ");
        WriteU64Dec(t_end - t_start);
        ConsoleWriteChar('\n');
        ConsoleWrite("  iterations:      ");
        WriteU64Dec(total_iters);
        ConsoleWrite(" (each = ");
        WriteU64Dec(kCpuInnerLoop);
        ConsoleWriteln(" inner ops)");
        ConsoleWrite("  ctx switches:    ");
        WriteU64Dec(after.context_switches - before.context_switches);
        ConsoleWriteChar('\n');
        ConsoleWrite("  idle ticks:      ");
        WriteU64Dec(after.idle_ticks - before.idle_ticks);
        ConsoleWriteChar('\n');
        if (also_mem)
        {
            ConsoleWrite("  mem held:        ");
            WriteU64Dec(chunks_held * kMemChunkBytes / 1024);
            ConsoleWriteln(" KiB");
        }
        if (still_active != 0)
        {
            ConsoleWrite("  still stopping:  ");
            WriteU64Dec(still_active);
            ConsoleWriteln(" worker(s) past the cleanup budget; each frees its run on exit");
        }
    }

    // Free held memory + the chunk table.
    if (mem_chunks != nullptr)
    {
        for (u64 i = 0; i < chunks_held; ++i)
        {
            duetos::mm::KFree(mem_chunks[i]);
            mem_chunks[i] = nullptr;
        }
        duetos::mm::KFree(mem_chunks);
        __atomic_store_n(&g_mem_held_bytes, 0, __ATOMIC_RELAXED);
    }

    if (still_active != 0)
    {
        KLOG_WARN_V("loadtest", "workers still active past the cleanup budget", still_active);
    }
    // The owner's reference. Frees the run now unless a worker is
    // still running, in which case the last worker to exit frees it.
    CpuRunRelease(run);
    KLOG_INFO_V("loadtest", "cpu mode complete; spawned=", spawned);
}

// ------------------------------------------------------------------
// Memory mode — dedicated path that does NOT spawn CPU workers.
// Allocates `mib` MiB through KMalloc in 64 KiB chunks, touches
// every page, holds for `secs` seconds, then frees. No artificial
// cap; the heap's own OOM stops the fill. Reports peak heap usage
// + free-frame delta so the operator can confirm the allocation
// landed and was returned cleanly.
// ------------------------------------------------------------------
void RunMemLoad(u32 mib, u32 secs)
{
    if (mib == 0)
    {
        ConsoleWriteln("LOADTEST: mem MiB must be > 0");
        return;
    }
    secs = NormaliseSecs(secs);

    const auto pre_heap = duetos::mm::KernelHeapStatsRead();
    const u64 want_bytes = static_cast<u64>(mib) * 1024ULL * 1024ULL;
    const u64 want_chunks = want_bytes / kMemChunkBytes;

    void** mem_chunks = AllocChunkTable(want_chunks);
    if (mem_chunks == nullptr)
    {
        return;
    }

    u64 chunks_held = 0;
    const u64 free_frames_before = duetos::mm::FreeFramesCount();

    ConsoleWrite("LOADTEST: allocating ");
    WriteU64Dec(want_chunks);
    ConsoleWrite(" x 64 KiB chunks (");
    WriteU64Dec(want_bytes / 1024);
    ConsoleWriteln(" KiB target)");

    for (u64 c = 0; c < want_chunks; ++c)
    {
        void* p = duetos::mm::KMalloc(kMemChunkBytes);
        if (p == nullptr)
        {
            ConsoleWrite("LOADTEST: KMalloc returned null at chunk ");
            WriteU64Dec(c);
            ConsoleWriteln(" — heap exhausted");
            break;
        }
        char* bytes = static_cast<char*>(p);
        for (u64 off = 0; off < kMemChunkBytes; off += duetos::mm::kPageSize)
        {
            bytes[off] = static_cast<char>((c + off) & 0xFF);
        }
        mem_chunks[chunks_held++] = p;
        if (ShellInterruptRequested())
        {
            ConsoleWriteln("LOADTEST: ^C during alloc — stopping fill, freeing now");
            break;
        }
    }
    __atomic_store_n(&g_mem_held_bytes, chunks_held * kMemChunkBytes, __ATOMIC_RELAXED);

    const auto mid_heap = duetos::mm::KernelHeapStatsRead();
    ConsoleWrite("LOADTEST: held ");
    WriteU64Dec(chunks_held * kMemChunkBytes / 1024);
    ConsoleWrite(" KiB; heap used now ");
    WriteU64Dec(mid_heap.used_bytes / 1024);
    ConsoleWriteln(" KiB");

    // Hold window with ^C polling. u64 tick counter so a million-
    // second hold doesn't wrap.
    const u64 total_ticks_to_wait = static_cast<u64>(secs) * 100ULL;
    for (u64 ticks = 0; ticks < total_ticks_to_wait; ++ticks)
    {
        if (ShellInterruptRequested())
        {
            ConsoleWriteln("LOADTEST: ^C during hold — releasing");
            break;
        }
        duetos::sched::SchedSleepTicks(1);
    }

    // Free in reverse order — exercises the coalescing path more
    // visibly than forward order.
    for (u64 i = chunks_held; i > 0; --i)
    {
        duetos::mm::KFree(mem_chunks[i - 1]);
        mem_chunks[i - 1] = nullptr;
    }
    duetos::mm::KFree(mem_chunks);
    __atomic_store_n(&g_mem_held_bytes, 0, __ATOMIC_RELAXED);

    const auto post_heap = duetos::mm::KernelHeapStatsRead();
    const u64 free_frames_after = duetos::mm::FreeFramesCount();

    ConsoleWriteln("LOADTEST: mem complete");
    ConsoleWrite("  chunks held:      ");
    WriteU64Dec(chunks_held);
    ConsoleWriteChar('\n');
    ConsoleWrite("  heap used pre:    ");
    WriteU64Dec(pre_heap.used_bytes / 1024);
    ConsoleWriteln(" KiB");
    ConsoleWrite("  heap used peak:   ");
    WriteU64Dec(mid_heap.used_bytes / 1024);
    ConsoleWriteln(" KiB");
    ConsoleWrite("  heap used post:   ");
    WriteU64Dec(post_heap.used_bytes / 1024);
    ConsoleWriteln(" KiB");
    ConsoleWrite("  largest free run: ");
    WriteU64Dec(post_heap.largest_free_run / 1024);
    ConsoleWriteln(" KiB");
    if (free_frames_after != free_frames_before)
    {
        ConsoleWrite("  frame delta:      ");
        WriteI64Dec(static_cast<i64>(free_frames_after) - static_cast<i64>(free_frames_before));
        ConsoleWriteChar('\n');
    }
    KLOG_INFO_V("loadtest", "mem mode complete; chunks=", chunks_held);
}

// ------------------------------------------------------------------
// Spin mode — busy-loop the shell task itself for `secs` seconds,
// polling ^C every iteration.
// ------------------------------------------------------------------
DUETOS_NO_SANITIZE_WRAP void RunSpin(u32 secs)
{
    secs = NormaliseSecs(secs);
    const u64 t_start = duetos::sched::SchedNowTicks();
    const u64 deadline = t_start + static_cast<u64>(secs) * 100ULL;
    ConsoleWrite("LOADTEST: spinning shell task for ");
    WriteU64Dec(secs);
    ConsoleWriteln(" s (^C aborts)");
    u64 acc = 0xDEADBEEFCAFEBABEULL;
    u64 passes = 0;
    while (duetos::sched::SchedNowTicks() < deadline)
    {
        if (ShellInterruptRequested())
        {
            ConsoleWriteln("LOADTEST: ^C — spin aborted");
            break;
        }
        for (u64 j = 0; j < kCpuInnerLoop; ++j)
        {
            acc ^= acc << 13;
            acc ^= acc >> 7;
            acc ^= acc << 17;
        }
        ++passes;
        // Yield once per outer pass so the timer tick still gets
        // a chance to drive scheduler bookkeeping.
        duetos::sched::SchedYield();
    }
    ConsoleWrite("LOADTEST: spin done; passes=");
    WriteU64Dec(passes);
    ConsoleWrite(" sink=");
    WriteU64Hex(acc);
    ConsoleWriteChar('\n');
    KLOG_INFO_V("loadtest", "spin mode complete; passes=", passes);
}

void PrintStatus()
{
    const u32 active = __atomic_load_n(&g_active_workers, __ATOMIC_RELAXED);
    const u64 held = __atomic_load_n(&g_mem_held_bytes, __ATOMIC_RELAXED);
    ConsoleWrite("LOADTEST status:  workers=");
    WriteU64Dec(active);
    ConsoleWrite("  mem_held=");
    WriteU64Dec(held / 1024);
    ConsoleWriteln(" KiB");
}

void PrintUsage()
{
    ConsoleWriteln("LOADTEST: stress the box for stability testing (uncapped)");
    ConsoleWriteln("  loadtest                       — this help");
    ConsoleWriteln("  loadtest status                — live workers + held bytes");
    ConsoleWriteln("  loadtest spin   [SECS]         — busy-loop shell task");
    ConsoleWriteln("  loadtest cpu    [SECS] [N]     — N CPU workers (heap-bounded)");
    ConsoleWriteln("  loadtest mem    [MIB] [SECS]   — KMalloc + touch MIB MiB (heap-bounded)");
    ConsoleWriteln("  loadtest mix    [SECS] [N] [MIB] — cpu + mem combined");
    ConsoleWriteln("  defaults: SECS=5, N=2, MIB=4");
    ConsoleWriteln("  no artificial caps — KMalloc OOM and SchedCreate failure are the ceiling");
    ConsoleWriteln("  ^C aborts any mode mid-run");
}

} // namespace

void CmdLoadTest(u32 argc, char** argv)
{
    if (!RequireAdmin("LOADTEST"))
    {
        return;
    }
    if (argc < 2)
    {
        PrintUsage();
        return;
    }
    const char* sub = argv[1];

    if (StrEq(sub, "status"))
    {
        PrintStatus();
        return;
    }
    if (StrEq(sub, "help") || StrEq(sub, "-h") || StrEq(sub, "--help"))
    {
        PrintUsage();
        return;
    }

    if (StrEq(sub, "spin"))
    {
        u32 secs = kDefaultSecs;
        if (argc >= 3 && !ParseU32(argv[2], &secs))
        {
            ConsoleWriteln("LOADTEST: bad SECS");
            return;
        }
        RunSpin(secs);
        return;
    }

    if (StrEq(sub, "cpu"))
    {
        u32 secs = kDefaultSecs;
        u32 n = kDefaultCpuWorkers;
        if (argc >= 3 && !ParseU32(argv[2], &secs))
        {
            ConsoleWriteln("LOADTEST: bad SECS");
            return;
        }
        if (argc >= 4 && !ParseU32(argv[3], &n))
        {
            ConsoleWriteln("LOADTEST: bad N");
            return;
        }
        RunCpuLoad(secs, n, false, 0);
        return;
    }

    if (StrEq(sub, "mem"))
    {
        u32 mib = kDefaultMemMiB;
        u32 secs = kDefaultSecs;
        if (argc >= 3 && !ParseU32(argv[2], &mib))
        {
            ConsoleWriteln("LOADTEST: bad MIB");
            return;
        }
        if (argc >= 4 && !ParseU32(argv[3], &secs))
        {
            ConsoleWriteln("LOADTEST: bad SECS");
            return;
        }
        RunMemLoad(mib, secs);
        return;
    }

    if (StrEq(sub, "mix"))
    {
        u32 secs = kDefaultSecs;
        u32 n = kDefaultCpuWorkers;
        u32 mib = kDefaultMemMiB;
        if (argc >= 3 && !ParseU32(argv[2], &secs))
        {
            ConsoleWriteln("LOADTEST: bad SECS");
            return;
        }
        if (argc >= 4 && !ParseU32(argv[3], &n))
        {
            ConsoleWriteln("LOADTEST: bad N");
            return;
        }
        if (argc >= 5 && !ParseU32(argv[4], &mib))
        {
            ConsoleWriteln("LOADTEST: bad MIB");
            return;
        }
        RunCpuLoad(secs, n, true, mib);
        return;
    }

    ConsoleWrite("LOADTEST: unknown subcommand: ");
    ConsoleWriteln(sub);
    PrintUsage();
}

// Boot-time stress driver entry points. Used by kernel/diag/stress_driver.cpp
// to drive the same code paths the shell's `loadtest` command exercises,
// without going through the interactive shell or the admin gate (which has
// no user logged in this early). Functions in the anon namespace above are
// visible here because they share the TU; this layer just renames them for
// callers that aren't shell-internal. The serial tee carries every
// ConsoleWrite line, so a headless boot leaves a full transcript behind.
void StressDriverCpu(u32 secs, u32 workers)
{
    RunCpuLoad(secs, workers, false, 0);
}

void StressDriverMem(u32 mib, u32 secs)
{
    RunMemLoad(mib, secs);
}

void StressDriverMix(u32 secs, u32 workers, u32 mib)
{
    RunCpuLoad(secs, workers, true, mib);
}

void StressDriverSpin(u32 secs)
{
    RunSpin(secs);
}

} // namespace duetos::core::shell::internal
