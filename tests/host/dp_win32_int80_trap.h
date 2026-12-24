/* Host test aid (Linux x86-64): turn every `int $0x80` a userland DLL issues
 * into SIGSYS through a seccomp filter on the i386 entry, so a test can see
 * which DuetOS syscall a shipping function really makes without a source hook.
 *
 * SYS_EXIT (0) and SYS_PROCESS_TERMINATE (145) are recorded and longjmp to
 * g_int80_back; SYS_WRITE (2) takes at most 4096 bytes, as the kernel does;
 * any other number returns g_int80_reply to the caller, and so does 145 while
 * g_int80_terminate_returns is set (a handle to another process).
 * g_int80_a0/a1 are the x64 argument registers, g_int80_b/c the i386 ones.
 * Single-threaded test use only. Needs _GNU_SOURCE before the first include. */
#ifndef DUETOS_DP_WIN32_INT80_TRAP_H
#define DUETOS_DP_WIN32_INT80_TRAP_H

#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <ucontext.h>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>

#define DP_SYS_EXIT 0
#define DP_SYS_WRITE 2
#define DP_SYS_WRITE_MAX 4096
#define DP_SYS_PROCESS_TERMINATE 145

static sigjmp_buf g_int80_back;
static volatile long long g_int80_nr = -1;
static volatile long long g_int80_a0 = 0;
static volatile long long g_int80_a1 = 0;
static volatile unsigned int g_int80_b = 0;
static volatile unsigned int g_int80_c = 0;
static volatile int g_int80_terminate_returns = 0;
static long long g_int80_reply = 0;
/* Calls that returned to the caller (not an exit). */
static volatile long long g_int80_returned = 0;
/* Number of the last call that returned. */
static volatile long long g_int80_returned_nr = -1;
/* Bytes SYS_WRITE took. */
static volatile long long g_int80_write_bytes = 0;
/* Arguments of the last call that returned g_int80_reply. */
static volatile long long g_int80_last_rdi = 0;
static volatile unsigned int g_int80_last_rbx = 0; /* the first i386 argument */
static volatile long long g_int80_last_rsi = 0;
static volatile long long g_int80_last_rdx = 0;
static volatile long long g_int80_last_r10 = 0;
static volatile long long g_int80_last_r8 = 0;

static void dp_int80_handler(int sig, siginfo_t* info, void* raw)
{
    ucontext_t* uc = (ucontext_t*)raw;
    (void)sig;
    if (info->si_syscall != DP_SYS_EXIT && info->si_syscall != DP_SYS_PROCESS_TERMINATE)
        g_int80_returned_nr = info->si_syscall;
    if (info->si_syscall == DP_SYS_WRITE)
    {
        const long long len = uc->uc_mcontext.gregs[REG_RDX];
        const long long take = len > DP_SYS_WRITE_MAX ? DP_SYS_WRITE_MAX : len;
        uc->uc_mcontext.gregs[REG_RAX] = take;
        g_int80_write_bytes += take;
        ++g_int80_returned;
        return;
    }
    if (info->si_syscall != DP_SYS_EXIT && info->si_syscall != DP_SYS_PROCESS_TERMINATE)
    {
        g_int80_last_rdi = uc->uc_mcontext.gregs[REG_RDI];
        g_int80_last_rbx = (unsigned int)uc->uc_mcontext.gregs[REG_RBX];
        g_int80_last_rsi = uc->uc_mcontext.gregs[REG_RSI];
        g_int80_last_rdx = uc->uc_mcontext.gregs[REG_RDX];
        g_int80_last_r10 = uc->uc_mcontext.gregs[REG_R10];
        g_int80_last_r8 = uc->uc_mcontext.gregs[REG_R8];
        uc->uc_mcontext.gregs[REG_RAX] = g_int80_reply;
        ++g_int80_returned;
        return;
    }
    g_int80_nr = info->si_syscall;
    g_int80_a0 = uc->uc_mcontext.gregs[REG_RDI];
    g_int80_a1 = uc->uc_mcontext.gregs[REG_RSI];
    g_int80_b = (unsigned int)uc->uc_mcontext.gregs[REG_RBX];
    g_int80_c = (unsigned int)uc->uc_mcontext.gregs[REG_RCX];
    if (info->si_syscall == DP_SYS_PROCESS_TERMINATE && g_int80_terminate_returns)
    {
        uc->uc_mcontext.gregs[REG_RAX] = g_int80_reply;
        return;
    }
    siglongjmp(g_int80_back, 1);
}

/* Returns 0 once every later int $0x80 in this process is trapped. */
static int dp_int80_trap_install(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_I386, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {sizeof(filter) / sizeof(filter[0]), filter};
    struct sigaction sa;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = dp_int80_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    if (sigaction(SIGSYS, &sa, (struct sigaction*)0) != 0)
        return -1;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

#endif /* DUETOS_DP_WIN32_INT80_TRAP_H */
