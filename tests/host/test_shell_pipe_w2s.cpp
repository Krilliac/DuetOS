/*
 * Hosted test for the kernel shell's builtin pipe stage
 * (kernel/shell/shell_pipe.cpp), wave-2 lane w2s. Real shell_pipe.cpp,
 * shell_depth.cpp and console_capture.cpp; tmpfs is a locked fake.
 *
 * Dispatch runs concurrently on several tasks (console input tasks, drsh,
 * scripts). The pipe stage captured the left half into ONE function-static
 * buffer and published it under ONE tmpfs name ("__pipe__"), so two tasks
 * piping at once overwrote each other's capture and the right half of one
 * pipeline read the other pipeline's output. It also ran the left half
 * uncaptured when no capture level was free.
 *
 * Threads here run pipelines concurrently, each on its own DispatchChain,
 * and each right half must read exactly its own left half's output. Build
 * under TSan as well as ASan.
 *
 * thread_local state stays trivially destructible (static_assert below):
 * see the comment on t_expected for the mingw-w64 emutls hazard.
 */

#include "drivers/video/console_capture.h"
#include "fs/tmpfs.h"
#include "mm/kheap.h"
#include "shell/shell_depth.h"
#include "shell/shell_pipe.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

namespace
{

thread_local duetos::u64 t_key = 0;
std::atomic<duetos::u64> g_next_key{500};

duetos::u64 Key()
{
    if (t_key == 0)
        t_key = g_next_key.fetch_add(1);
    return t_key;
}

std::mutex g_fs_lock;
std::map<std::string, std::string> g_fs;

std::atomic<int> g_failures{0};
std::atomic<int> g_checks{0};

constexpr size_t kPipeMax = 256u * 1024u;

// The heap fake behind the stage's capture buffer: counts live blocks, can
// fail, and checks that a block holding text is freed wiped.
std::mutex g_heap_lock;
std::map<void*, size_t> g_heap;
std::atomic<bool> g_fail_alloc{false};
std::atomic<int> g_unwiped_frees{0};

size_t LiveBlocks()
{
    std::lock_guard<std::mutex> g(g_heap_lock);
    return g_heap.size();
}

void Check(bool cond, const char* name)
{
    g_checks.fetch_add(1);
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s\n", name);
        g_failures.fetch_add(1);
    }
}

} // namespace

namespace duetos::core::shell::internal
{
u64 ShellChainKey()
{
    return Key();
}
// Nobody presses Ctrl+C here (test_shell_pipeline_interrupt does).
bool ShellStopRequested()
{
    return false;
}
} // namespace duetos::core::shell::internal

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (g_fail_alloc.load())
        return nullptr;
    void* p = std::calloc(1, static_cast<size_t>(bytes));
    std::lock_guard<std::mutex> g(g_heap_lock);
    g_heap[p] = static_cast<size_t>(bytes);
    return p;
}
void KFree(void* p)
{
    if (p == nullptr)
        return;
    {
        std::lock_guard<std::mutex> g(g_heap_lock);
        const size_t n = g_heap.at(p);
        const char* b = static_cast<const char*>(p);
        for (size_t i = 0; i < n; ++i)
        {
            if (b[i] != '\0')
            {
                g_unwiped_frees.fetch_add(1);
                break;
            }
        }
        g_heap.erase(p);
    }
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::drivers::video
{
namespace capture
{
u64 CaptureTaskKey()
{
    return Key();
}
bool CaptureTaskAlive(u64)
{
    return true;
}
} // namespace capture
bool ConsoleBeginCapture(char* buf, u32 cap, u32* len_out)
{
    return capture::Begin(buf, cap, len_out);
}
void ConsoleEndCapture()
{
    capture::End();
}
} // namespace duetos::drivers::video

namespace duetos::fs
{
std::atomic<bool> g_fail_publish{false};
bool TmpFsWritePrivate(const char* name, const char* bytes, u32 len)
{
    if (g_fail_publish.load())
        return false;
    std::lock_guard<std::mutex> g(g_fs_lock);
    if (len > kPipeMax)
        return false;
    g_fs[name] = std::string(bytes, len);
    return true;
}
bool TmpFsUnlink(const char* name)
{
    std::lock_guard<std::mutex> g(g_fs_lock);
    return g_fs.erase(name) != 0;
}
} // namespace duetos::fs

namespace
{

using namespace duetos;
using namespace duetos::core::shell::internal;
namespace cap = duetos::drivers::video::capture;

// Per-thread view of the pipeline under test. Every thread_local in this
// file must be trivially destructible: with mingw-w64 (emutls +
// winpthreads) a thread_local destructor runs at thread exit in an order
// that is not tied to the release of the thread's TLS block, and the
// std::string thread_locals that used to live here made the test abort
// with STATUS_HEAP_CORRUPTION (0xc0000374) in 46 of 50 runs. No
// destructor, no exit callback, no ordering hazard. The static_assert
// after the last thread_local below pins every one of them.
thread_local char t_expected[64] = {};
thread_local int t_mismatches = 0;
thread_local int t_left_runs = 0;
thread_local int t_right_runs = 0;
thread_local int t_uncaptured = 0;

// Fake command runner. "emit X": prints X (console writes go to the
// capture, as Dispatch's handlers' do). Anything else is the right half:
// read the file named by its last word and compare with t_expected.
void Run(char* line)
{
    if (std::strncmp(line, "emit ", 5) == 0)
    {
        ++t_left_runs;
        for (const char* p = line + 5; *p != '\0'; ++p)
        {
            if (!cap::CaptureChar(*p))
                ++t_uncaptured;
        }
        return;
    }
    ++t_right_runs;
    std::this_thread::yield(); // widen the window for a cross-chain overwrite
    const char* last = std::strrchr(line, ' ');
    if (last == nullptr || std::strncmp(last + 1, "/tmp/", 5) != 0)
    {
        ++t_mismatches;
        return;
    }
    std::string got;
    {
        std::lock_guard<std::mutex> g(g_fs_lock);
        auto it = g_fs.find(last + 6);
        if (it != g_fs.end())
            got = it->second;
    }
    if (got != t_expected)
        ++t_mismatches;
}

void TestConcurrentPipelinesStayApart()
{
    constexpr int kThreads = 4;
    constexpr int kIters = 400;
    std::atomic<int> mismatches{0};
    std::atomic<int> uncaptured{0};
    std::atomic<int> runs{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [&, t]
            {
                for (int i = 0; i < kIters; ++i)
                {
                    DispatchChain chain;
                    if (!chain.Ok())
                    {
                        mismatches.fetch_add(1);
                        continue;
                    }
                    std::snprintf(t_expected, sizeof(t_expected), "T%d-%d-output", t, i);
                    char left[256];
                    std::snprintf(left, sizeof(left), "emit %s", t_expected);
                    const PipeStageResult r = RunBuiltinPipeStage(left, "cat", chain.Index(), &Run);
                    if (r != PipeStageResult::Ran)
                        mismatches.fetch_add(1);
                }
                mismatches.fetch_add(t_mismatches);
                uncaptured.fetch_add(t_uncaptured);
                runs.fetch_add(t_right_runs);
            });
    }
    for (auto& th : threads)
        th.join();
    Check(mismatches.load() == 0, "each-right-half-reads-its-own-left-output");
    Check(uncaptured.load() == 0, "left-half-fully-captured");
    Check(runs.load() == kThreads * kIters, "every-right-half-ran");
    std::lock_guard<std::mutex> g(g_fs_lock);
    Check(g_fs.empty(), "pipe-files-unlinked");
}

void TestPipeFileNamesPerChain()
{
    char seen[kDispatchChainSlots][kPipeFileNameMax] = {};
    for (u32 i = 0; i < kDispatchChainSlots; ++i)
    {
        PipeFileName(i, seen[i]);
        const size_t n = std::strlen(seen[i]);
        Check(n > 0 && n < kPipeFileNameMax && n < duetos::fs::kTmpFsNameMax, "pipe-name-fits");
        for (u32 j = 0; j < i; ++j)
            Check(std::strcmp(seen[i], seen[j]) != 0, "pipe-names-distinct");
    }
}

void TestCaptureBusyRunsNothing()
{
    std::thread th(
        []
        {
            DispatchChain chain;
            Check(chain.Ok(), "busy-chain-ok");
            // Fill every nesting level of this task's capture.
            static char bufs[cap::kCaptureDepth][8];
            u32 lens[cap::kCaptureDepth] = {};
            u32 begun = 0;
            while (begun < cap::kCaptureDepth && cap::Begin(bufs[begun], sizeof(bufs[begun]), &lens[begun]))
                ++begun;
            char left[] = "emit leaked";
            t_left_runs = 0;
            t_right_runs = 0;
            const PipeStageResult r = RunBuiltinPipeStage(left, "cat", chain.Index(), &Run);
            Check(r == PipeStageResult::CaptureBusy, "capture-busy-reported");
            Check(t_left_runs == 0 && t_right_runs == 0, "capture-busy-runs-nothing");
            for (u32 k = 0; k < begun; ++k)
                cap::End();
        });
    th.join();
}

void TestLongRightHalfRefused()
{
    std::thread th(
        []
        {
            DispatchChain chain;
            Check(chain.Ok(), "long-chain-ok");
            std::string right = "cat ";
            right.append(240, 'x'); // 244 + " /tmp/__pipeNN__" > 255
            char left[] = "emit x";
            t_left_runs = 0;
            t_right_runs = 0;
            const PipeStageResult r = RunBuiltinPipeStage(left, right.c_str(), chain.Index(), &Run);
            Check(r == PipeStageResult::LineTooLong, "long-line-refused");
            Check(t_left_runs == 0 && t_right_runs == 0, "long-line-runs-nothing");
        });
    th.join();
}

// The left half ran but its output could not be stored: the right half
// must not run (it would read nothing, or a stale file).
void TestPublishFailedSkipsRightHalf()
{
    std::thread th(
        []
        {
            DispatchChain chain;
            Check(chain.Ok(), "publish-chain-ok");
            char left[] = "emit lost";
            t_left_runs = 0;
            t_right_runs = 0;
            duetos::fs::g_fail_publish.store(true);
            const PipeStageResult r = RunBuiltinPipeStage(left, "cat", chain.Index(), &Run);
            duetos::fs::g_fail_publish.store(false);
            Check(r == PipeStageResult::PublishFailed, "publish-failed-reported");
            Check(t_left_runs == 1 && t_right_runs == 0, "publish-failed-skips-right");
            std::lock_guard<std::mutex> g(g_fs_lock);
            Check(g_fs.empty(), "publish-failed-leaves-no-file");
        });
    th.join();
}

// Dispatch caps a chain at kMaxDispatchNesting frames: Nesting() counts
// this task's live DispatchChain frames.
void TestNestingCountsFrames()
{
    std::thread th(
        []
        {
            DispatchChain outer;
            Check(outer.Ok() && outer.Nesting() == 1u, "nesting-outer");
            {
                DispatchChain inner;
                Check(inner.Nesting() == 2u && outer.Nesting() == 2u, "nesting-inner");
            }
            Check(outer.Nesting() == 1u, "nesting-unwound");
        });
    th.join();
}

thread_local char t_last_line[256] = {};
static_assert(std::is_trivially_destructible_v<decltype(t_key)> &&
                  std::is_trivially_destructible_v<decltype(t_expected)> &&
                  std::is_trivially_destructible_v<decltype(t_mismatches)> &&
                  std::is_trivially_destructible_v<decltype(t_left_runs)> &&
                  std::is_trivially_destructible_v<decltype(t_right_runs)> &&
                  std::is_trivially_destructible_v<decltype(t_uncaptured)> &&
                  std::is_trivially_destructible_v<decltype(t_last_line)>,
              "host-test thread_local must be trivially destructible (mingw emutls heap corruption)");

void Record(char* line)
{
    if (std::strncmp(line, "emit ", 5) == 0)
    {
        ++t_left_runs;
        for (const char* p = line + 5; *p != '\0'; ++p)
            (void)cap::CaptureChar(*p);
    }
    else
        std::snprintf(t_last_line, sizeof(t_last_line), "%s", line);
}

// `a | b | c`: the path goes to b (the right half's first command), so
// b's own stage hands b's output on to c instead of b running without
// a's output and c getting the file twice.
void TestMultiStagePathGoesToFirstCommand()
{
    std::thread th(
        []
        {
            DispatchChain chain;
            Check(chain.Ok(), "multi-chain-ok");
            char name[kPipeFileNameMax];
            PipeFileName(chain.Index(), name);
            char left[] = "emit x";
            Check(RunBuiltinPipeStage(left, "grep y  | wc", chain.Index(), &Record) == PipeStageResult::Ran,
                  "multi-ran");
            Check(std::string("grep y /tmp/") + name + " | wc" == t_last_line, "multi-path-before-next-pipe");
            char left2[] = "emit x";
            Check(RunBuiltinPipeStage(left2, "cat", chain.Index(), &Record) == PipeStageResult::Ran, "single-ran");
            Check(std::string("cat /tmp/") + name == t_last_line, "single-path-last");
        });
    th.join();
}

// The pipe path is one more argument; a first command that already has
// kMaxArgs tokens is refused before anything runs, never run without it.
void TestStageWithMaxArgsRefused()
{
    Check(CountShellTokens("  a\tb  c ", 64) == 3u && CountShellTokens("", 0) == 0u, "count-tokens");
    Check(CountShellTokens("a b c", 3) == 2u, "count-tokens-len-bound");
    std::thread th(
        []
        {
            DispatchChain chain;
            Check(chain.Ok(), "args-chain-ok");
            char name[kPipeFileNameMax];
            PipeFileName(chain.Index(), name);
            char left[] = "emit x";
            t_left_runs = 0;
            t_last_line[0] = '\0';
            Check(RunBuiltinPipeStage(left, "grep a b c d e f g", chain.Index(), &Record) ==
                      PipeStageResult::TooManyArgs,
                  "eight-token-stage-refused");
            Check(t_left_runs == 0 && t_last_line[0] == '\0', "eight-token-stage-runs-nothing");
            char left2[] = "emit x";
            Check(RunBuiltinPipeStage(left2, "grep a b c d e f g h | wc", chain.Index(), &Record) ==
                      PipeStageResult::TooManyArgs,
                  "eight-token-first-of-multi-refused");
            char left3[] = "emit x";
            Check(RunBuiltinPipeStage(left3, "grep a b c d e f", chain.Index(), &Record) == PipeStageResult::Ran,
                  "seven-token-stage-runs");
            Check(std::string("grep a b c d e f /tmp/") + name == t_last_line, "seven-token-stage-gets-path");
            std::lock_guard<std::mutex> g(g_fs_lock);
            Check(g_fs.empty(), "args-no-file-left");
        });
    th.join();
}

// Thread churn: short-lived tasks each run one pipeline, then exit. Every
// exit tears down this file's thread_locals (the mingw-w64 emutls
// 0xc0000374 abort fired at thread exit), and every chain / capture slot
// must be free again once its task is gone.
void TestThreadChurnReleasesSlots()
{
    constexpr int kRounds = 64;
    constexpr int kBatch = 4; // same concurrency as TestConcurrentPipelinesStayApart
    std::atomic<int> bad{0};
    for (int round = 0; round < kRounds; ++round)
    {
        std::vector<std::thread> batch;
        for (int t = 0; t < kBatch; ++t)
        {
            batch.emplace_back(
                [&bad, round, t]
                {
                    DispatchChain chain;
                    if (!chain.Ok())
                    {
                        bad.fetch_add(1);
                        return;
                    }
                    std::snprintf(t_expected, sizeof(t_expected), "C%d-%d", round, t);
                    char left[96];
                    std::snprintf(left, sizeof(left), "emit %s", t_expected);
                    t_mismatches = 0;
                    const PipeStageResult r = RunBuiltinPipeStage(left, "cat", chain.Index(), &Run);
                    if (r != PipeStageResult::Ran || t_mismatches != 0)
                        bad.fetch_add(1);
                });
        }
        for (auto& th : batch)
            th.join();
    }
    Check(bad.load() == 0, "churn-pipelines-ran");
    Check(DispatchChainSlotsInUse() == 0u, "churn-chain-slots-released");
    Check(cap::ActiveCaptures() == 0u, "churn-capture-slots-released");
    std::lock_guard<std::mutex> g(g_fs_lock);
    Check(g_fs.empty(), "churn-pipe-files-unlinked");
}

// Large-output runner. "big N c": prints N bytes of a pattern seeded by c.
// "a | b" lines are piped again, as Dispatch does. "relay FILE" copies the
// pipe file to the output; "sink FILE" keeps what it read.
thread_local u32 t_chain = 0;
thread_local int t_bad_stages = 0;
thread_local size_t t_heap_in_right = 0;
std::mutex g_sink_lock;
std::string g_sink;

std::string Big(size_t n, unsigned seed)
{
    std::string s(n, '\0');
    for (size_t i = 0; i < n; ++i)
        s[i] = static_cast<char>('a' + (i * 7 + i / 512 + seed) % 26);
    return s;
}

std::string ReadArg(const char* line)
{
    const char* last = std::strrchr(line, ' ');
    if (last == nullptr || std::strncmp(last + 1, "/tmp/", 5) != 0)
        return "<no pipe path>";
    std::lock_guard<std::mutex> g(g_fs_lock);
    auto it = g_fs.find(last + 6);
    return it == g_fs.end() ? std::string("<no file>") : it->second;
}

void Chain(char* line)
{
    if (const char* bar = std::strchr(line, '|'); bar != nullptr)
    {
        std::string left(line, static_cast<size_t>(bar - line));
        const std::string right(bar + 2);
        while (!left.empty() && left.back() == ' ')
            left.pop_back();
        if (RunBuiltinPipeStage(left.data(), right.c_str(), t_chain, &Chain) != PipeStageResult::Ran)
            ++t_bad_stages;
        return;
    }
    if (std::strncmp(line, "big ", 4) == 0)
    {
        unsigned long n = 0;
        unsigned seed = 0;
        std::sscanf(line + 4, "%lu %u", &n, &seed);
        for (char c : Big(n, seed))
            (void)cap::CaptureChar(c);
        return;
    }
    if (std::strncmp(line, "relay ", 6) == 0)
    {
        for (char c : ReadArg(line))
            (void)cap::CaptureChar(c);
        return;
    }
    // The last stage: the capture buffers of the stages before it are gone.
    t_heap_in_right = LiveBlocks();
    const std::string got = ReadArg(line);
    std::lock_guard<std::mutex> g(g_sink_lock);
    g_sink = got;
}

PipeStageResult BigPipe(size_t n, unsigned seed, const char* right, u32 chain_index)
{
    char left[64];
    std::snprintf(left, sizeof(left), "big %lu %u", static_cast<unsigned long>(n), seed);
    t_chain = chain_index;
    return RunBuiltinPipeStage(left, right, chain_index, &Chain);
}

// More than 512 bytes, and exactly 256 KiB, reach the right half whole; one
// byte more is refused. The capture buffer is heap, wiped and freed before
// the right half runs.
void TestLargeOutputReachesRightHalfWhole()
{
    std::thread th(
        []
        {
            DispatchChain chain;
            Check(chain.Ok(), "big-chain-ok");
            for (const size_t n : {size_t{600}, size_t{70000}, kPipeMax})
            {
                g_sink.clear();
                t_heap_in_right = 99;
                Check(BigPipe(n, 1, "sink", chain.Index()) == PipeStageResult::Ran, "big-ran");
                Check(g_sink == Big(n, 1), "big-arrived-whole");
                Check(t_heap_in_right == 0, "buffer-freed-before-right-half");
            }
            g_sink = "untouched";
            Check(BigPipe(kPipeMax + 1, 1, "sink", chain.Index()) == PipeStageResult::OutputTooLarge,
                  "over-limit-refused");
            Check(g_sink == "untouched", "over-limit-not-handed-on");
            Check(LiveBlocks() == 0, "big-no-block-left");
            Check(g_unwiped_frees.load() == 0, "big-freed-wiped");
            std::lock_guard<std::mutex> g(g_fs_lock);
            Check(g_fs.empty(), "big-no-file-left");
        });
    th.join();
}

void TestThreeStageChainKeepsOneBuffer()
{
    std::thread th(
        []
        {
            DispatchChain chain;
            Check(chain.Ok(), "three-chain-ok");
            g_sink.clear();
            t_bad_stages = 0;
            t_heap_in_right = 99;
            Check(BigPipe(100000, 2, "relay | sink", chain.Index()) == PipeStageResult::Ran, "three-ran");
            Check(t_bad_stages == 0 && g_sink == Big(100000, 2), "three-arrived-whole");
            Check(t_heap_in_right == 0, "three-no-buffer-per-stage");
            Check(LiveBlocks() == 0, "three-no-block-left");
            std::lock_guard<std::mutex> g(g_fs_lock);
            Check(g_fs.empty(), "three-no-file-left");
        });
    th.join();
}

void TestTwoLargeChainsAtOnce()
{
    std::atomic<int> bad{0};
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < 2; ++t)
    {
        threads.emplace_back(
            [&bad, t]
            {
                DispatchChain chain;
                if (!chain.Ok())
                {
                    bad.fetch_add(1);
                    return;
                }
                for (unsigned i = 0; i < 8; ++i)
                {
                    char name[kPipeFileNameMax];
                    PipeFileName(chain.Index(), name);
                    const unsigned seed = t * 100 + i;
                    char left[64];
                    std::snprintf(left, sizeof(left), "big 50000 %u", seed);
                    t_chain = chain.Index();
                    static thread_local bool t_ok = false;
                    static thread_local unsigned t_seed = 0;
                    t_seed = seed;
                    t_ok = false;
                    const auto run = [](char* line)
                    {
                        if (std::strncmp(line, "big ", 4) == 0)
                            Chain(line);
                        else
                            t_ok = ReadArg(line) == Big(50000, t_seed);
                    };
                    if (RunBuiltinPipeStage(left, "cat", chain.Index(), run) != PipeStageResult::Ran || !t_ok)
                        bad.fetch_add(1);
                }
            });
    }
    for (auto& th : threads)
        th.join();
    Check(bad.load() == 0, "two-large-chains-stay-apart");
    Check(LiveBlocks() == 0, "two-large-no-block-left");
}

void TestNoMemoryRunsNothing()
{
    std::thread th(
        []
        {
            DispatchChain chain;
            Check(chain.Ok(), "oom-chain-ok");
            char left[] = "emit x";
            t_left_runs = 0;
            t_last_line[0] = '\0';
            g_fail_alloc.store(true);
            const PipeStageResult r = RunBuiltinPipeStage(left, "cat", chain.Index(), &Record);
            g_fail_alloc.store(false);
            Check(r == PipeStageResult::OutOfMemory, "oom-reported");
            Check(t_left_runs == 0 && t_last_line[0] == '\0', "oom-runs-nothing");
            std::lock_guard<std::mutex> g(g_fs_lock);
            Check(g_fs.empty(), "oom-no-file-left");
        });
    th.join();
}

// A '|' or blank inside quotes is part of its argument (shell_tokenize.h):
// the pipe path goes after the whole first command, and a quoted multi-word
// argument counts as one token toward kMaxArgs (L04).
void TestQuotedPipeAndBlanksStayInTheirArgument()
{
    Check(CountShellTokens("grep \"a b\" 'c|d' e", 64) == 4u, "count-quoted-span-one-token");
    Check(CountShellTokens("x\"y z\"w ''", 64) == 2u, "count-adjacent-spans-and-empty");
    std::thread th(
        []
        {
            DispatchChain chain;
            Check(chain.Ok(), "quoted-chain-ok");
            char name[kPipeFileNameMax];
            PipeFileName(chain.Index(), name);
            char left[] = "emit x";
            t_last_line[0] = '\0';
            Check(RunBuiltinPipeStage(left, "grep 'a|b'", chain.Index(), &Record) == PipeStageResult::Ran,
                  "quoted-bar-ran");
            Check(std::string("grep 'a|b' /tmp/") + name == t_last_line, "quoted-bar-path-after-pattern");
            char left2[] = "emit x";
            Check(RunBuiltinPipeStage(left2, "grep \"a|b\" | wc", chain.Index(), &Record) == PipeStageResult::Ran,
                  "quoted-bar-multi-ran");
            Check(std::string("grep \"a|b\" /tmp/") + name + " | wc" == t_last_line, "quoted-bar-multi-path");
            // Seven tokens, one of them a quoted three-word argument: runs.
            char left3[] = "emit x";
            Check(RunBuiltinPipeStage(left3, "grep 'a b c' d e f g h", chain.Index(), &Record) == PipeStageResult::Ran,
                  "quoted-words-count-once");
            std::lock_guard<std::mutex> g(g_fs_lock);
            Check(g_fs.empty(), "quoted-no-file-left");
        });
    th.join();
}

} // namespace

int main()
{
    TestPipeFileNamesPerChain();
    TestConcurrentPipelinesStayApart();
    TestCaptureBusyRunsNothing();
    TestLongRightHalfRefused();
    TestPublishFailedSkipsRightHalf();
    TestNestingCountsFrames();
    TestMultiStagePathGoesToFirstCommand();
    TestStageWithMaxArgsRefused();
    TestThreadChurnReleasesSlots();
    TestQuotedPipeAndBlanksStayInTheirArgument();
    TestLargeOutputReachesRightHalfWhole();
    TestThreeStageChainKeepsOneBuffer();
    TestTwoLargeChainsAtOnce();
    TestNoMemoryRunsNothing();
    if (g_failures.load() != 0)
    {
        std::fprintf(stderr, "shell_pipe_w2s: %d of %d checks failed\n", g_failures.load(), g_checks.load());
        return 1;
    }
    std::printf("shell_pipe_w2s: all %d checks passed\n", g_checks.load());
    return 0;
}
