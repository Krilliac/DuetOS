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
#include "shell/shell_depth.h"
#include "shell/shell_pipe.h"

#include <atomic>
#include <cstdio>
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
    if (len > kTmpFsContentMax)
        len = kTmpFsContentMax;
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

// A pipe file holds kTmpFsContentMax bytes. Output of exactly that much
// arrives whole; one byte more and the right half must not run on a part of it.
void TestOutputOverPipeFileRefused()
{
    std::thread th(
        []
        {
            DispatchChain chain;
            Check(chain.Ok(), "big-chain-ok");
            const std::string fits(duetos::fs::kTmpFsContentMax, 'f');
            std::string left = "emit " + fits;
            std::snprintf(t_expected, sizeof(t_expected), "%s", "unused");
            t_right_runs = 0;
            t_last_line[0] = '\0';
            Check(RunBuiltinPipeStage(left.data(), "cat", chain.Index(), &Record) == PipeStageResult::Ran,
                  "full-pipe-file-runs");
            std::string over = "emit " + fits + "g";
            t_last_line[0] = '\0';
            const PipeStageResult r = RunBuiltinPipeStage(over.data(), "cat", chain.Index(), &Record);
            Check(r != PipeStageResult::Ran, "cut-output-reported");
            Check(t_last_line[0] == '\0', "cut-output-not-handed-on");
            std::lock_guard<std::mutex> g(g_fs_lock);
            Check(g_fs.empty(), "big-no-file-left");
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
    TestOutputOverPipeFileRefused();
    if (g_failures.load() != 0)
    {
        std::fprintf(stderr, "shell_pipe_w2s: %d of %d checks failed\n", g_failures.load(), g_checks.load());
        return 1;
    }
    std::printf("shell_pipe_w2s: all %d checks passed\n", g_checks.load());
    return 0;
}
