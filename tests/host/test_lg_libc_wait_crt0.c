/* tests/host/test_lg_libc_wait_crt0.c
 *
 * Hosted execution test for Wave 9 LG-native-libc:
 *   1. B36 / U18: compiles the REAL userland/libc/src/syscall.c
 *      (`duet_process_wait`) via duet_libc_syscall_host and proves a child
 *      exiting with code 259 (Win32 STILL_ACTIVE) completes cleanly instead of
 *      hanging forever, while a running child is waited for with one blocking
 *      wait on its process handle and no sleep loop.
 *   2. B39 / U16 / U17: links the REAL assembled userland/libc/src/crt0.S
 *      (with -D_start=duet_crt0_test_start -Dmain=duet_crt0_test_capture) and
 *      executes `_start` on x86-64 against both a SysV native initial stack
 *      (`argc/argv/envp`) and a legacy `-8`-biased zeroed stack, checking
 *      register arguments, `rbp == 0`, and SysV `rsp % 16 == 8` entry
 *      alignment.
 */

#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Linked from duet_libc_syscall_host (userland/libc/src/syscall.c). */
int duet_process_wait(unsigned long proc_handle, unsigned int* out_exit_code);
void duet_park_forever(void);

/* -------------------------------------------------------------------------
 * Mock kernel SYS_PROCESS_QUERY_INFO, SYS_WAIT_MULTI and duet_sleep_ms for
 * duet_process_wait.
 * ------------------------------------------------------------------------- */
struct mock_proc_times
{
    int64_t create_time;
    int64_t exit_time;
    int64_t kernel_time;
    int64_t user_time;
};

struct mock_proc_basic
{
    uint64_t exit_status;
    uint64_t peb_base;
    uint64_t affinity_mask;
    uint64_t base_priority;
    uint64_t unique_pid;
    uint64_t inherited_from_pid;
};

typedef struct mock_wait_state
{
    unsigned long expected_handle;
    int polls_until_exit;
    int polls_seen;
    int sleep_calls;
    int max_sleeps_before_abort;
    uint32_t final_exit_code;
    int64_t final_exit_time;
    long fail_class0_status;
    int wait_calls;
    unsigned long wait_count;
    unsigned long wait_handle;
    unsigned int wait_timeout_ms;
    long wait_result;
    jmp_buf hang_jmp;
} mock_wait_state_t;

static mock_wait_state_t g_wait;
static int g_failures;

static void reset_wait(unsigned long handle, int polls_until_exit, uint32_t final_code)
{
    memset(&g_wait, 0, sizeof(g_wait));
    g_wait.expected_handle = handle;
    g_wait.polls_until_exit = polls_until_exit;
    g_wait.max_sleeps_before_abort = 32;
    g_wait.final_exit_code = final_code;
    g_wait.final_exit_time = 900000;
}

long duet_libc_host_process_query_info(unsigned long proc_handle, unsigned long info_class, void* buf,
                                       unsigned long buf_len, unsigned int* out_retlen)
{
    if (proc_handle != g_wait.expected_handle || buf == NULL)
        return (long)0xC0000008UL; /* STATUS_INVALID_HANDLE */

    const int exited = (g_wait.polls_seen >= g_wait.polls_until_exit);
    if (info_class == 4UL) /* kProcessTimes */
    {
        if (buf_len < sizeof(struct mock_proc_times))
            return (long)0xC0000004UL;
        struct mock_proc_times t;
        memset(&t, 0, sizeof(t));
        t.exit_time = exited ? g_wait.final_exit_time : 0;
        t.kernel_time = 100000;
        memcpy(buf, &t, sizeof(t));
        if (out_retlen != NULL)
            *out_retlen = (unsigned int)sizeof(t);
        ++g_wait.polls_seen;
        return 0;
    }
    if (info_class == 0UL) /* kProcessBasicInformation */
    {
        if (g_wait.fail_class0_status != 0)
            return g_wait.fail_class0_status;
        if (buf_len < sizeof(struct mock_proc_basic))
            return (long)0xC0000004UL;
        struct mock_proc_basic b;
        memset(&b, 0, sizeof(b));
        b.exit_status = exited ? (uint64_t)g_wait.final_exit_code : 259ULL;
        b.unique_pid = 42ULL;
        memcpy(buf, &b, sizeof(b));
        if (out_retlen != NULL)
            *out_retlen = (unsigned int)sizeof(b);
        ++g_wait.polls_seen;
        return 0;
    }
    return (long)0xC0000003UL;
}

long duet_libc_host_wait_handles(unsigned long count, const unsigned long* handles, int wait_all,
                                 unsigned int timeout_ms)
{
    (void)wait_all;
    ++g_wait.wait_calls;
    g_wait.wait_count = count;
    g_wait.wait_handle = (count != 0 && handles != NULL) ? handles[0] : 0UL;
    g_wait.wait_timeout_ms = timeout_ms;
    if (g_wait.wait_result == 0)
        g_wait.polls_seen = g_wait.polls_until_exit; /* the child has ended */
    if (g_wait.wait_calls >= 3)
        longjmp(g_wait.hang_jmp, 1); /* only duet_park_forever waits this often */
    return g_wait.wait_result;
}

void duet_libc_host_sleep_ms(unsigned long ms)
{
    (void)ms;
    ++g_wait.sleep_calls;
    if (g_wait.sleep_calls > g_wait.max_sleeps_before_abort)
        longjmp(g_wait.hang_jmp, 1);
}

static void check(int cond, const char* msg)
{
    if (!cond)
    {
        fprintf(stderr, "FAIL: %s\n", msg);
        ++g_failures;
    }
}

static void check_one_infinite_wait(unsigned long handle)
{
    check(g_wait.sleep_calls == 0, "running child: no sleep loop");
    check(g_wait.wait_calls == 1, "running child: exactly one blocking wait");
    check(g_wait.wait_count == 1UL, "running child: waits on one handle");
    check(g_wait.wait_handle == handle, "running child: waits on the child's handle");
    check(g_wait.wait_timeout_ms == 0xFFFFFFFFu, "running child: the wait has no timeout");
}

static void test_process_wait(void)
{
    /* 1. Already exited with exit code 259 (STILL_ACTIVE): MUST return 0 + 259 without hanging! */
    reset_wait(0x10700UL, 0, 259u);
    unsigned int code = 0xDEADBEEFu;
    if (setjmp(g_wait.hang_jmp) == 0)
    {
        const int rc = duet_process_wait(0x10700UL, &code);
        check(rc == 0, "exit-259 immediate wait returned 0");
        check(code == 259u, "exit-259 immediate wait reported 259");
        check(g_wait.sleep_calls == 0, "exit-259 immediate wait needed 0 sleeps");
        check(g_wait.wait_calls == 0, "exit-259 immediate wait needed no blocking wait");
    }
    else
    {
        check(0, "exit-259 immediate wait hung forever (STILL_ACTIVE confusion)");
    }

    /* 2. Still running, then exits with code 259: one blocking wait, then 259. */
    reset_wait(0x10701UL, 3, 259u);
    code = 0u;
    if (setjmp(g_wait.hang_jmp) == 0)
    {
        const int rc = duet_process_wait(0x10701UL, &code);
        check(rc == 0, "exit-259 delayed wait returned 0");
        check(code == 259u, "exit-259 delayed wait reported 259");
        check_one_infinite_wait(0x10701UL);
    }
    else
    {
        check(0, "exit-259 delayed wait hung forever");
    }

    /* 3. Standard exit codes: 0, 42, 0xFFFFFFFF. */
    const uint32_t codes[] = {0u, 42u, 0xFFFFFFFFu};
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i)
    {
        reset_wait(0x10702UL + (unsigned long)i, 2, codes[i]);
        code = 0x55555555u;
        if (setjmp(g_wait.hang_jmp) == 0)
        {
            const int rc = duet_process_wait(0x10702UL + (unsigned long)i, &code);
            check(rc == 0, "normal exit code wait returned 0");
            check(code == codes[i], "normal exit code matched");
            check_one_infinite_wait(0x10702UL + (unsigned long)i);
        }
        else
        {
            check(0, "normal exit code wait hung");
        }
    }

    /* 4. out_exit_code == NULL works even when child exits with 259. */
    reset_wait(0x10705UL, 1, 259u);
    if (setjmp(g_wait.hang_jmp) == 0)
    {
        const int rc = duet_process_wait(0x10705UL, NULL);
        check(rc == 0, "NULL out_exit_code wait returned 0");
        check_one_infinite_wait(0x10705UL);
    }
    else
    {
        check(0, "NULL out_exit_code wait hung on exit 259");
    }

    /* 5. Invalid handle (0 or unknown) returns -1 immediately. */
    reset_wait(0x10706UL, 0, 0u);
    check(duet_process_wait(0UL, &code) == -1, "handle 0 returns -1");
    check(g_wait.polls_seen == 0, "handle 0 issues 0 syscalls");
    check(duet_process_wait(0x10999UL, &code) == -1, "bogus handle returns -1");

    /* 6. A failed wait (WAIT_FAILED) aborts with -1 and no retry loop. */
    reset_wait(0x10707UL, 5, 0u);
    g_wait.wait_result = -1;
    if (setjmp(g_wait.hang_jmp) == 0)
    {
        check(duet_process_wait(0x10707UL, &code) == -1, "failed wait returns -1");
        check(g_wait.wait_calls == 1, "failed wait is not retried");
        check(g_wait.sleep_calls == 0, "failed wait does not fall back to sleeping");
    }
    else
    {
        check(0, "failed wait hung");
    }

    /* 7. Failure on final ProcessBasicInformation read returns -1. */
    reset_wait(0x10708UL, 0, 7u);
    g_wait.fail_class0_status = (long)0xC0000008UL;
    if (setjmp(g_wait.hang_jmp) == 0)
    {
        check(duet_process_wait(0x10708UL, &code) == -1, "class-0 query failure returns -1");
    }
    else
    {
        check(0, "class-0 query failure hung");
    }
}

static void test_park_forever(void)
{
    /* One infinite wait on the current-process pseudo-handle; no sleeping
     * while the wait holds, and no spinning if the kernel were to refuse it. */
    reset_wait(0UL, 0, 0u);
    if (setjmp(g_wait.hang_jmp) == 0)
        duet_park_forever();
    check(g_wait.wait_calls == 3, "park waits again if a wait ever returns");
    check(g_wait.wait_handle == ~0UL, "park waits on the current-process pseudo-handle");
    check(g_wait.wait_timeout_ms == 0xFFFFFFFFu, "park has no timeout");
    check(g_wait.sleep_calls == 2, "park backs off instead of spinning on a returning wait");
}

/* -------------------------------------------------------------------------
 * Live x86-64 execution of the REAL assembled userland/libc/src/crt0.S!
 * ------------------------------------------------------------------------- */
#if defined(__x86_64__) && defined(DUET_CRT0_EXEC_TEST)

extern void duet_crt0_test_start(void);

uint64_t duet_crt0_saved_rsp;
uint64_t duet_crt0_saved_rbp;
uint64_t duet_crt0_saved_rbx;
uint64_t duet_crt0_saved_r12;
uint64_t duet_crt0_saved_r13;
uint64_t duet_crt0_saved_r14;
uint64_t duet_crt0_saved_r15;
void* duet_crt0_saved_ret_addr;

uint64_t duet_crt0_cap_rdi;
uint64_t duet_crt0_cap_rsi;
uint64_t duet_crt0_cap_rdx;
uint64_t duet_crt0_cap_rsp;
uint64_t duet_crt0_cap_rbp;

/* Defined as a bare asm entry point so we capture the exact register state
 * and `%rsp` delivered by `callq main` inside crt0.S without running any
 * compiler prologue or ASan instrumentation on the synthetic stack. */
__asm__(".text\n"
        ".globl duet_crt0_test_capture\n"
        ".type duet_crt0_test_capture, @function\n"
        "duet_crt0_test_capture:\n"
        "    movq %rdi, duet_crt0_cap_rdi(%rip)\n"
        "    movq %rsi, duet_crt0_cap_rsi(%rip)\n"
        "    movq %rdx, duet_crt0_cap_rdx(%rip)\n"
        "    movq %rsp, duet_crt0_cap_rsp(%rip)\n"
        "    movq %rbp, duet_crt0_cap_rbp(%rip)\n"
        "    movq duet_crt0_saved_rsp(%rip), %rsp\n"
        "    movq duet_crt0_saved_rbp(%rip), %rbp\n"
        "    movq duet_crt0_saved_rbx(%rip), %rbx\n"
        "    movq duet_crt0_saved_r12(%rip), %r12\n"
        "    movq duet_crt0_saved_r13(%rip), %r13\n"
        "    movq duet_crt0_saved_r14(%rip), %r14\n"
        "    movq duet_crt0_saved_r15(%rip), %r15\n"
        "    jmp *duet_crt0_saved_ret_addr(%rip)\n"
        ".size duet_crt0_test_capture, .-duet_crt0_test_capture\n");

#if defined(__clang__) || defined(__GNUC__)
__attribute__((noinline, no_sanitize("address"), no_sanitize("undefined")))
#endif
static void
invoke_real_crt0(uint64_t initial_rsp)
{
    duet_crt0_cap_rdi = 0;
    duet_crt0_cap_rsi = 0;
    duet_crt0_cap_rdx = 0;
    duet_crt0_cap_rsp = 0;
    duet_crt0_cap_rbp = 1;

    uint64_t rsp_arg = initial_rsp;
    __asm__ volatile("movq %%rsp, duet_crt0_saved_rsp(%%rip)\n\t"
                     "movq %%rbp, duet_crt0_saved_rbp(%%rip)\n\t"
                     "movq %%rbx, duet_crt0_saved_rbx(%%rip)\n\t"
                     "movq %%r12, duet_crt0_saved_r12(%%rip)\n\t"
                     "movq %%r13, duet_crt0_saved_r13(%%rip)\n\t"
                     "movq %%r14, duet_crt0_saved_r14(%%rip)\n\t"
                     "movq %%r15, duet_crt0_saved_r15(%%rip)\n\t"
                     "leaq 1f(%%rip), %%rax\n\t"
                     "movq %%rax, duet_crt0_saved_ret_addr(%%rip)\n\t"
                     "movq %[init_rsp], %%rsp\n\t"
                     "movq $0x11223344, %%rdi\n\t"
                     "movq $0x55667788, %%rsi\n\t"
                     "movq $0x99AABBCC, %%rdx\n\t"
                     "movq $0xABCDEF01, %%rbp\n\t"
                     "jmp duet_crt0_test_start\n\t"
                     "1:\n\t"
                     : [init_rsp] "+c"(rsp_arg)
                     :
                     : "rax", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc", "memory");
}

static void test_real_crt0_execution(void)
{
    /* 1. Standard SysV native stack: usershell --pts /dev/pts/3 --no-echo + DUET_PTS=7. */
    {
        _Alignas(16) uint8_t stack_buf[4096];
        memset(stack_buf, 0, sizeof(stack_buf));
        const char* s_a0 = "/bin/usershell.elf";
        const char* s_a1 = "--pts";
        const char* s_a2 = "/dev/pts/3";
        const char* s_a3 = "--no-echo";
        const char* s_e0 = "PATH=/bin";
        const char* s_e1 = "DUET_PTS=7";

        /* Place the vector at a 16-byte aligned offset inside stack_buf. */
        uint64_t* vec = (uint64_t*)(stack_buf + 2048);
        vec[0] = 4ULL;
        vec[1] = (uint64_t)(uintptr_t)s_a0;
        vec[2] = (uint64_t)(uintptr_t)s_a1;
        vec[3] = (uint64_t)(uintptr_t)s_a2;
        vec[4] = (uint64_t)(uintptr_t)s_a3;
        vec[5] = 0ULL;
        vec[6] = (uint64_t)(uintptr_t)s_e0;
        vec[7] = (uint64_t)(uintptr_t)s_e1;
        vec[8] = 0ULL;

        invoke_real_crt0((uint64_t)(uintptr_t)vec);

        check(duet_crt0_cap_rbp == 0ULL, "crt0 SysV: rbp cleared to 0");
        check((duet_crt0_cap_rsp & 15ULL) == 8ULL, "crt0 SysV: rsp % 16 == 8 on main entry");
        check(duet_crt0_cap_rdi == 4ULL, "crt0 SysV: argc == 4");
        check(duet_crt0_cap_rsi == (uint64_t)(uintptr_t)&vec[1], "crt0 SysV: rsi == &argv[0]");
        check(duet_crt0_cap_rdx == (uint64_t)(uintptr_t)&vec[6], "crt0 SysV: rdx == &envp[0]");

        char* const* argv = (char* const*)(uintptr_t)duet_crt0_cap_rsi;
        char* const* envp = (char* const*)(uintptr_t)duet_crt0_cap_rdx;
        if (duet_crt0_cap_rdi == 4ULL && argv != NULL && envp != NULL)
        {
            check(strcmp(argv[0], s_a0) == 0, "crt0 SysV: argv[0]");
            check(strcmp(argv[1], s_a1) == 0, "crt0 SysV: argv[1]");
            check(strcmp(argv[2], s_a2) == 0, "crt0 SysV: argv[2]");
            check(strcmp(argv[3], s_a3) == 0, "crt0 SysV: argv[3]");
            check(argv[4] == NULL, "crt0 SysV: argv[4] == NULL");
            check(strcmp(envp[0], s_e0) == 0, "crt0 SysV: envp[0]");
            check(strcmp(envp[1], s_e1) == 0, "crt0 SysV: envp[1]");
            check(envp[2] == NULL, "crt0 SysV: envp[2] == NULL");
        }
    }

    /* 2. Default single-arg boot (duet-pkg selftest: argc=1, empty envp). */
    {
        _Alignas(16) uint8_t stack_buf[4096];
        memset(stack_buf, 0, sizeof(stack_buf));
        const char* s_a0 = "/bin/duet-pkg";
        uint64_t* vec = (uint64_t*)(stack_buf + 2048);
        vec[0] = 1ULL;
        vec[1] = (uint64_t)(uintptr_t)s_a0;
        vec[2] = 0ULL;
        vec[3] = 0ULL;

        invoke_real_crt0((uint64_t)(uintptr_t)vec);

        check(duet_crt0_cap_rbp == 0ULL, "crt0 default boot: rbp == 0");
        check((duet_crt0_cap_rsp & 15ULL) == 8ULL, "crt0 default boot: rsp % 16 == 8");
        check(duet_crt0_cap_rdi == 1ULL, "crt0 default boot: argc == 1");
        char* const* argv = (char* const*)(uintptr_t)duet_crt0_cap_rsi;
        char* const* envp = (char* const*)(uintptr_t)duet_crt0_cap_rdx;
        if (duet_crt0_cap_rdi == 1ULL && argv != NULL && envp != NULL)
        {
            check(strcmp(argv[0], "/bin/duet-pkg") == 0, "crt0 default boot: argv[0]");
            check(argv[1] == NULL, "crt0 default boot: argv[1] == NULL");
            check(envp[0] == NULL, "crt0 default boot: envp[0] == NULL");
        }
    }

    /* 3. Legacy `-8`-biased zeroed stack (e.g. service_bootstrap_activation
     *    passing `stack.top - 8`): must NOT fault and must synthesize
     *    `argc = 0, argv = {NULL}, envp = {NULL}` with valid SysV alignment. */
    {
        _Alignas(16) uint8_t stack_buf[4096];
        memset(stack_buf, 0, sizeof(stack_buf));
        const uint64_t legacy_rsp = (uint64_t)(uintptr_t)(stack_buf + sizeof(stack_buf) - 8u);
        check((legacy_rsp & 15ULL) == 8ULL, "crt0 legacy: input rsp is -8 biased");

        invoke_real_crt0(legacy_rsp);

        check(duet_crt0_cap_rbp == 0ULL, "crt0 legacy: rbp == 0");
        check((duet_crt0_cap_rsp & 15ULL) == 8ULL, "crt0 legacy: rsp % 16 == 8");
        check(duet_crt0_cap_rdi == 0ULL, "crt0 legacy: argc == 0");
        char* const* argv = (char* const*)(uintptr_t)duet_crt0_cap_rsi;
        char* const* envp = (char* const*)(uintptr_t)duet_crt0_cap_rdx;
        check(argv != NULL && argv[0] == NULL, "crt0 legacy: argv == {NULL}");
        check(envp != NULL && envp[0] == NULL, "crt0 legacy: envp == {NULL}");
    }
}
#endif

int main(void)
{
    test_process_wait();
    test_park_forever();
#if defined(__x86_64__) && defined(DUET_CRT0_EXEC_TEST)
    test_real_crt0_execution();
#endif
    if (g_failures == 0)
        printf("[lg-libc-wait-crt0] PASS\n");
    return g_failures == 0 ? 0 : 1;
}
