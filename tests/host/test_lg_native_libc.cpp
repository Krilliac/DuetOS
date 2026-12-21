// tests/host/test_lg_native_libc.cpp
//
// Regression tests for Wave 9 LG-native-libc:
//   - B36 / U18: kernel ProcessExitTimeSnapshot + SYS_PROCESS_QUERY_INFO
//     ProcessTimes (class 4) distinguish Running from Exited even when a child
//     exits with code 259 (Win32 STILL_ACTIVE).
//   - B39 / U16 / U17: native ELF initial stack builder
//     (`ElfBuildNativeInitialStack`), budget-scaled stack pages
//     (`ComputeNativeStackPagesForBudget`), cmdline tokenization for native
//     ELFs (`SpawnDetectedExecutable` + `TokenizeCmdlineForElf`), native
//     `SYS_EXECVE` initial stack setup, and `userland/shell/shell.c`
//     `main(argc, argv, envp)` + `DUET_PTS` env extraction and live PTY ops.
//
// Covers: kernel/proc/process.{h,cpp}, kernel/loader/elf_loader.h,
//         kernel/proc/spawn.{h,cpp}, kernel/subsystems/win32/spawn_syscall.cpp,
//         kernel/syscall/syscall.cpp, userland/shell/shell.c.

#include "host_test_helper.h"

#include "loader/elf_loader.h"
#include "proc/process.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// Minimal kernel stubs + verbatim kernel helpers extracted via
// host_kernel_function / host_kernel_function_optional.
// ---------------------------------------------------------------------------
namespace duetos::core
{

void Panic(const char* mod, const char* msg)
{
    std::fprintf(stderr, "HOST PANIC [%s]: %s\n", mod ? mod : "?", msg ? msg : "?");
    std::abort();
}

namespace
{

constexpr u32 kWin32StillActive = 259u;
constexpr u64 kWin32ExitStatusPublished = 1ULL << 32;

inline u64 EncodeWin32ProcessExitStatus(u32 exit_code)
{
    return kWin32ExitStatusPublished | static_cast<u64>(exit_code);
}

} // namespace

ProcessLifecycleState ProcessLifecycleLoad(const Process* process)
{
    ProcessLifecycleState observed = ProcessLifecycleState::Private;
    __atomic_load(&process->lifecycle_state, &observed, __ATOMIC_ACQUIRE);
    return observed;
}

// Fallback template when ProcessExitTimeSnapshot is absent (RED state).
// The non-template extracted definition wins overload resolution when present.
template <typename ProcT> inline i64 ProcessExitTimeSnapshot(const ProcT*)
{
    return 0;
}

template <typename BudgetT> inline u64 ComputeNativeStackPagesForBudget(BudgetT)
{
    return 1;
}

#include "lg_win32_exit_code.inc"
#include "lg_exit_time_snapshot.inc"
#include "lg_native_stack_pages.inc"

} // namespace duetos::core

namespace duetos::subsystems::win32
{

namespace
{

#include "lg_tokenize_cmdline.inc"

} // namespace

} // namespace duetos::subsystems::win32

// ---------------------------------------------------------------------------
// Isolated host compilation of real userland/shell/shell.c to test
// duet_shell_find_env_value + duet_shell_parse_pty_args integration.
// ---------------------------------------------------------------------------
namespace lg_shell_under_test
{

#define STDIN_FILENO 0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2

using ssize_t = long;

struct duet_spawn_stdio_t
{
    unsigned long stdin_handle;
    unsigned long stdout_handle;
    unsigned long stderr_handle;
};

constexpr unsigned long DUET_SPAWN_FLAG_LEAST_PRIV = (1UL << 5);
constexpr unsigned long DUET_SPAWN_FLAG_LINUX_ABI = (1UL << 6);

unsigned long duet_get_inherited_std(int)
{
    return 0UL;
}
int duet_pipe_create(unsigned long*, unsigned long*)
{
    return -1;
}
long duet_handle_read(unsigned long, void*, size_t)
{
    return -1L;
}
long duet_handle_write(unsigned long, const void*, size_t)
{
    return -1L;
}
int duet_handle_close(unsigned long)
{
    return 0;
}
long duet_spawn_ex(const char*, unsigned long, const duet_spawn_stdio_t*, const char*, unsigned long*)
{
    return -1L;
}
int duet_process_wait(unsigned long, unsigned int*)
{
    return -1;
}
ssize_t read(int, void*, size_t)
{
    return 0L;
}
ssize_t write(int, const void*, size_t len)
{
    return static_cast<ssize_t>(len);
}
int getpid(void)
{
    return 77;
}

template <typename EnvpT, typename KeyT> inline const char* duet_shell_find_env_value(EnvpT, KeyT)
{
    return nullptr;
}

#define DUET_SHELL_HOST_TEST 1
#include "../../userland/shell/shell.c"
#undef DUET_SHELL_HOST_TEST

} // namespace lg_shell_under_test

namespace
{

using duetos::i64;
using duetos::u64;
using duetos::u8;

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream in(full, std::ios::binary);
    EXPECT_TRUE(in.is_open());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

u64 ReadLe64(const u8* p)
{
    u64 v = 0;
    for (u64 i = 0; i < 8; ++i)
        v |= static_cast<u64>(p[i]) << (i * 8);
    return v;
}

std::string ReadStackCstr(const u8* buf, u64 cap, u64 stack_top, u64 va)
{
    EXPECT_TRUE(va < stack_top);
    const u64 delta = stack_top - va;
    EXPECT_TRUE(delta <= cap);
    const u64 off = cap - delta;
    std::string out;
    for (u64 i = off; i < cap && buf[i] != 0; ++i)
        out.push_back(static_cast<char>(buf[i]));
    return out;
}

// ---------------------------------------------------------------------------
// B36 / U18: ProcessExitTimeSnapshot distinguishes Exited(259) from Running.
// ---------------------------------------------------------------------------
void TestProcessExitTimeDistinguishesStillActive259()
{
    using namespace duetos::core;

    Process proc{};
    proc.lifecycle_state = ProcessLifecycleState::Private;
    proc.win32_exit_status = 0;
    proc.win32_exit_time_100ns = 0;

    EXPECT_EQ(ProcessExitTimeSnapshot(&proc), static_cast<i64>(0));
    EXPECT_EQ(ProcessWin32ExitCodeSnapshot(&proc), 259u);

    proc.lifecycle_state = ProcessLifecycleState::Published;
    EXPECT_EQ(ProcessExitTimeSnapshot(&proc), static_cast<i64>(0));
    EXPECT_EQ(ProcessWin32ExitCodeSnapshot(&proc), 259u);

    // Still Exiting: exit code and exit time may already be staged, but
    // readers must not treat the process as Exited until Exited is published.
    proc.win32_exit_status = EncodeWin32ProcessExitStatus(259u);
    proc.win32_exit_time_100ns = 12'300'000;
    proc.lifecycle_state = ProcessLifecycleState::Exiting;
    EXPECT_EQ(ProcessExitTimeSnapshot(&proc), static_cast<i64>(0));
    EXPECT_EQ(ProcessWin32ExitCodeSnapshot(&proc), 259u);

    // Terminal Exited with exit code 259 (STILL_ACTIVE): exit_time is strictly
    // positive while exit_status faithfully reports 259.
    proc.lifecycle_state = ProcessLifecycleState::Exited;
    EXPECT_EQ(ProcessExitTimeSnapshot(&proc), static_cast<i64>(12'300'000));
    EXPECT_EQ(ProcessWin32ExitCodeSnapshot(&proc), 259u);

    // Even if a synthetic Exited process had win32_exit_time_100ns == 0,
    // ProcessExitTimeSnapshot clamps to >= 1 so waiters never spin forever.
    proc.win32_exit_time_100ns = 0;
    proc.win32_exit_status = EncodeWin32ProcessExitStatus(0u);
    EXPECT_TRUE(ProcessExitTimeSnapshot(&proc) > 0);
    EXPECT_EQ(ProcessWin32ExitCodeSnapshot(&proc), 0u);

    // Kernel SYS_PROCESS_QUERY_INFO(kProcessTimes) wires ProcessExitTimeSnapshot.
    const std::string syscall_src = ReadRepoFile("kernel/syscall/syscall.cpp");
    EXPECT_TRUE(syscall_src.find("info.exit_time = core::ProcessExitTimeSnapshot(target);") != std::string::npos);
}

// ---------------------------------------------------------------------------
// B39 / U16 / U17: Native ELF initial stack layout & bounds checks.
// ---------------------------------------------------------------------------
void TestNativeInitialStackLayout()
{
    using namespace duetos::core;

    constexpr u64 kStackTop = kElfStackTopVa;
    constexpr u64 kStackVa = kStackTop - 4096;

    // 1. usershell --pts /dev/pts/3 --no-echo + DUET_PTS env
    {
        const char* argv[] = {"/bin/usershell.elf", "--pts", "/dev/pts/3", "--no-echo"};
        const char* envp[] = {"PATH=/bin", "DUET_PTS=7"};
        ElfNativeStackSpec spec{};
        spec.stack_va = kStackVa;
        spec.stack_top = kStackTop;
        spec.argv = argv;
        spec.argc = 4;
        spec.envp = envp;
        spec.envc = 2;

        std::vector<u8> buf(4096, 0xCC);
        u64 rsp_init = 0;
        u64 bytes_used = 0;
        const bool built = ElfBuildNativeInitialStack(spec, buf.data(), buf.size(), &rsp_init, &bytes_used);
        EXPECT_TRUE(built);
        if (!built)
            return;
        EXPECT_EQ(rsp_init & 0xFULL, 0ULL);
        EXPECT_TRUE(rsp_init >= kStackVa && rsp_init < kStackTop);
        EXPECT_EQ(bytes_used, kStackTop - rsp_init);

        const u64 base_off = buf.size() - bytes_used;
        const u64 got_argc = ReadLe64(buf.data() + base_off);
        EXPECT_EQ(got_argc, 4ULL);
        for (u64 i = 0; i < 4; ++i)
        {
            const u64 arg_va = ReadLe64(buf.data() + base_off + (1 + i) * 8);
            EXPECT_EQ(ReadStackCstr(buf.data(), buf.size(), kStackTop, arg_va), std::string(argv[i]));
        }
        EXPECT_EQ(ReadLe64(buf.data() + base_off + 5 * 8), 0ULL); // argv[4] == NULL
        for (u64 i = 0; i < 2; ++i)
        {
            const u64 env_va = ReadLe64(buf.data() + base_off + (6 + i) * 8);
            EXPECT_EQ(ReadStackCstr(buf.data(), buf.size(), kStackTop, env_va), std::string(envp[i]));
        }
        EXPECT_EQ(ReadLe64(buf.data() + base_off + 8 * 8), 0ULL); // envp[2] == NULL
    }

    // 2. duet-pkg verify subcommand with 64-hex pin
    {
        const char* pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const char* argv[] = {"/bin/duet-pkg", "verify", "/bin/duet-pkg-fixture.toml", pin};
        ElfNativeStackSpec spec{};
        spec.stack_va = kStackVa;
        spec.stack_top = kStackTop;
        spec.argv = argv;
        spec.argc = 4;
        spec.envp = nullptr;
        spec.envc = 0;

        std::vector<u8> buf(4096, 0xAA);
        u64 rsp_init = 0;
        u64 bytes_used = 0;
        const bool built = ElfBuildNativeInitialStack(spec, buf.data(), buf.size(), &rsp_init, &bytes_used);
        EXPECT_TRUE(built);
        if (!built)
            return;
        EXPECT_EQ(rsp_init & 0xFULL, 0ULL);
        const u64 base_off = buf.size() - bytes_used;
        EXPECT_EQ(ReadLe64(buf.data() + base_off), 4ULL);
        EXPECT_EQ(ReadStackCstr(buf.data(), buf.size(), kStackTop, ReadLe64(buf.data() + base_off + 16)),
                  std::string("verify"));
        EXPECT_EQ(ReadStackCstr(buf.data(), buf.size(), kStackTop, ReadLe64(buf.data() + base_off + 32)),
                  std::string(pin));
        EXPECT_EQ(ReadLe64(buf.data() + base_off + 40), 0ULL);
        EXPECT_EQ(ReadLe64(buf.data() + base_off + 48), 0ULL);
    }

    // 3. Empty argc=0, envc=0 produces minimal 16-byte-aligned [0, NULL, NULL].
    {
        ElfNativeStackSpec spec{};
        spec.stack_va = kStackVa;
        spec.stack_top = kStackTop;
        std::vector<u8> buf(64, 0x55);
        u64 rsp_init = 0;
        u64 bytes_used = 0;
        const bool built = ElfBuildNativeInitialStack(spec, buf.data(), buf.size(), &rsp_init, &bytes_used);
        EXPECT_TRUE(built);
        if (!built)
            return;
        EXPECT_EQ(rsp_init & 0xFULL, 0ULL);
        EXPECT_EQ(bytes_used, 32ULL);
        const u64 base_off = buf.size() - bytes_used;
        EXPECT_EQ(ReadLe64(buf.data() + base_off), 0ULL);
        EXPECT_EQ(ReadLe64(buf.data() + base_off + 8), 0ULL);
        EXPECT_EQ(ReadLe64(buf.data() + base_off + 16), 0ULL);
    }

    // 4. Reject invalid/overflowing specs cleanly.
    {
        std::vector<u8> tiny(64, 0);
        u64 rsp = 0;
        u64 used = 0;
        ElfNativeStackSpec bad{};
        bad.stack_va = kStackVa;
        bad.stack_top = kStackTop;
        EXPECT_FALSE(ElfBuildNativeInitialStack(bad, nullptr, 64, &rsp, &used));
        EXPECT_FALSE(ElfBuildNativeInitialStack(bad, tiny.data(), 16, &rsp, &used));
        EXPECT_FALSE(ElfBuildNativeInitialStack(bad, tiny.data(), 64, nullptr, &used));
        EXPECT_FALSE(ElfBuildNativeInitialStack(bad, tiny.data(), 64, &rsp, nullptr));

        bad.stack_top = kStackTop - 8; // unaligned stack_top
        EXPECT_FALSE(ElfBuildNativeInitialStack(bad, tiny.data(), 64, &rsp, &used));

        bad.stack_top = kStackTop;
        bad.argc = 1;
        bad.argv = nullptr;
        EXPECT_FALSE(ElfBuildNativeInitialStack(bad, tiny.data(), 64, &rsp, &used));

        const char* with_null[] = {"ok", nullptr};
        bad.argc = 2;
        bad.argv = with_null;
        EXPECT_FALSE(ElfBuildNativeInitialStack(bad, tiny.data(), 64, &rsp, &used));

        const char* long_str[] = {"0123456789abcdef0123456789abcdef0123456789abcdef"};
        bad.argc = 1;
        bad.argv = long_str;
        EXPECT_FALSE(ElfBuildNativeInitialStack(bad, tiny.data(), 64, &rsp, &used));

        bad.argc = 129;
        bad.argv = long_str;
        EXPECT_FALSE(ElfBuildNativeInitialStack(bad, tiny.data(), 64, &rsp, &used));
    }
}

void TestNativeStackPagesAndCmdlineWiring()
{
    using namespace duetos::core;
    using namespace duetos::subsystems::win32;

    // Tight sandbox budget stays at 1 stack page (4 KiB); normal budgets get 4 (16 KiB).
    EXPECT_EQ(ComputeNativeStackPagesForBudget(8ULL), 1ULL);
    EXPECT_EQ(ComputeNativeStackPagesForBudget(63ULL), 1ULL);
    EXPECT_EQ(ComputeNativeStackPagesForBudget(64ULL), 4ULL);
    EXPECT_EQ(ComputeNativeStackPagesForBudget(1024ULL), 4ULL);

    // Native ELF cmdline tokenization via verbatim TokenizeCmdlineForElf.
    {
        char storage[384] = {};
        const char* argv[32] = {};
        const u64 argc =
            TokenizeCmdlineForElf("/bin/usershell.elf --pts /dev/pts/2 --no-echo", "/bin/usershell.elf", storage, argv);
        EXPECT_EQ(argc, 4ULL);
        EXPECT_EQ(std::string(argv[0]), "/bin/usershell.elf");
        EXPECT_EQ(std::string(argv[1]), "--pts");
        EXPECT_EQ(std::string(argv[2]), "/dev/pts/2");
        EXPECT_EQ(std::string(argv[3]), "--no-echo");
    }
    {
        char storage[384] = {};
        const char* argv[32] = {};
        const u64 argc = TokenizeCmdlineForElf("/bin/duet-pkg hash 'hello world'", "/bin/duet-pkg", storage, argv);
        EXPECT_EQ(argc, 3ULL);
        EXPECT_EQ(std::string(argv[0]), "/bin/duet-pkg");
        EXPECT_EQ(std::string(argv[1]), "hash");
        EXPECT_EQ(std::string(argv[2]), "hello world");
    }
    {
        char storage[384] = {};
        const char* argv[32] = {};
        const u64 argc = TokenizeCmdlineForElf(nullptr, "/bin/duet-pkg", storage, argv);
        EXPECT_EQ(argc, 1ULL);
        EXPECT_EQ(std::string(argv[0]), "/bin/duet-pkg");
    }

    // SpawnDetectedExecutable must pass tokenized argv/argc to SpawnElfFile,
    // and native SYS_EXECVE must populate a valid native initial stack.
    const std::string spawn_sys = ReadRepoFile("kernel/subsystems/win32/spawn_syscall.cpp");
    EXPECT_TRUE(spawn_sys.find("SpawnElfFile(name, bytes, file_len, child_caps, root, frame_budget, tick_budget,\n"
                               "                                        child_ceiling, exec_path, child_argv, "
                               "child_argc, nullptr, 0, prepare,\n"
                               "                                        prepare_arg)") != std::string::npos ||
                spawn_sys.find("child_ceiling, exec_path, child_argv, child_argc") != std::string::npos);

    const std::string syscall_src = ReadRepoFile("kernel/syscall/syscall.cpp");
    EXPECT_TRUE(syscall_src.find("core::PopulateNativeInitialStack(caller->as, r,") != std::string::npos);
    EXPECT_TRUE(syscall_src.find("frame->rsp = rsp_init;") != std::string::npos);
}

void TestShellMainAndEnvpWiring()
{
    using namespace lg_shell_under_test;

    const char* const env_missing[] = {"PATH=/bin", "DUET_PTS_EXTRA=9", "HOME=/root", nullptr};
    EXPECT_TRUE(duet_shell_find_env_value(static_cast<const char* const*>(nullptr), "DUET_PTS") == nullptr);
    EXPECT_TRUE(duet_shell_find_env_value(env_missing, "DUET_PTS") == nullptr);
    EXPECT_TRUE(duet_shell_find_env_value(env_missing, "") == nullptr);

    const char* const env_present[] = {"PATH=/bin", "DUET_PTS_EXTRA=9", "DUET_PTS=/dev/pts/4", nullptr};
    const char* found = duet_shell_find_env_value(env_present, "DUET_PTS");
    EXPECT_TRUE(found != nullptr);
    if (found == nullptr)
        return;
    EXPECT_EQ(std::string(found), "/dev/pts/4");

    // Env fallback attaches to /dev/pts/4 when CLI omits --pts.
    {
        char pts_path[32] = {};
        EXPECT_EQ(duet_shell_format_pts_path(4u, pts_path, sizeof(pts_path)), 1);
        EXPECT_EQ(std::string(pts_path), "/dev/pts/4");

        const char* argv[] = {"/bin/usershell.elf"};
        duet_shell_pty_config_t cfg{};
        EXPECT_EQ(duet_shell_parse_pty_args(1, argv, found, &cfg), 0);
        EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_PTS_INDEX);
        EXPECT_EQ(cfg.pts_index, 4u);
    }

    // Explicit CLI --pts overrides DUET_PTS env.
    {
        const char* argv[] = {"/bin/usershell.elf", "--pts", "2", "--no-echo"};
        duet_shell_pty_config_t cfg{};
        EXPECT_EQ(duet_shell_parse_pty_args(4, argv, found, &cfg), 0);
        EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_PTS_INDEX);
        EXPECT_EQ(cfg.pts_index, 2u);
        EXPECT_EQ(cfg.local_echo, 0);
        EXPECT_EQ(cfg.explicit_echo_set, 1);
    }

    // Exercise duet_shell_run_with_args end-to-end with DUET_PTS env extraction.
    {
        struct RunCtx
        {
            unsigned int opened_pts = 999u;
            int closed_count = 0;
        } rctx{};
        duet_shell_io_ops_t ops{};
        ops.ctx = &rctx;
        ops.open_pts = [](void* ctx, unsigned int pts_index, int* out_echo) -> long
        {
            static_cast<RunCtx*>(ctx)->opened_pts = pts_index;
            if (out_echo != nullptr)
                *out_echo = 0;
            return 55L;
        };
        ops.read_fn = [](void*, long, void*, size_t) -> long { return 0L; }; // immediate EOF
        ops.write_fn = [](void*, long, const void*, size_t len) -> long { return static_cast<long>(len); };
        ops.close_fn = [](void* ctx, long) -> int
        {
            ++static_cast<RunCtx*>(ctx)->closed_count;
            return 0;
        };
        ops.getpid_fn = [](void*) -> int { return 77; };

        const char* argv[] = {"/bin/usershell.elf"};
        EXPECT_EQ(duet_shell_run_with_args(1, argv, found, &ops), 77);
        EXPECT_EQ(rctx.opened_pts, 4u);
        EXPECT_EQ(rctx.closed_count, 1);
    }

    // Verify shell.c live main() forwards argc/argv/envp instead of (0, NULL, NULL).
    const std::string shell_src = ReadRepoFile("userland/shell/shell.c");
    EXPECT_TRUE(shell_src.find("int main(int argc, char** argv, char** envp)") != std::string::npos);
    EXPECT_TRUE(shell_src.find("duet_shell_run_with_args(argc, (const char* const*)argv, duet_pts_env, &ops)") !=
                std::string::npos);
    EXPECT_TRUE(shell_src.find("duet_shell_run_with_args(0, NULL, NULL, &ops)") == std::string::npos);
    EXPECT_TRUE(shell_src.find("ops.configure_pty = native_configure_pty;") != std::string::npos);
    EXPECT_TRUE(shell_src.find("ops.get_winsize = native_get_winsize;") != std::string::npos);
}

} // namespace

int main()
{
    TestProcessExitTimeDistinguishesStillActive259();
    TestNativeInitialStackLayout();
    TestNativeStackPagesAndCmdlineWiring();
    TestShellMainAndEnvpWiring();
    return duetos_host_test::finish_main("lg_native_libc");
}
