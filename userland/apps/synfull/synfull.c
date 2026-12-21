// Linux-ABI syscall exhaustive exerciser. Issues every Linux x86_64
// spec syscall (374 entries) with zero-args, captures rc per call,
// and emits `[full] <nr>=<rc>` atomic-line output.
//
// Most calls return -EBADF / -EINVAL / -EFAULT at zero-args because
// the handler immediately rejects NULL pointers / fd=0-when-not-tty
// / mode==0 / etc. That's the point: each handler must run and
// return SOMETHING coherent. A return of -ENOSYS (-38) means we
// didn't implement the syscall (intentionally if it's in
// syscall_aux.cpp's exception list, regression otherwise). A
// crash / hang indicates a real bug.
//
// Spawned with kCapFsRead+kCapFsWrite+kCapNet+kCapSpawnThread so
// the syscalls that gate on caps actually reach their handlers.
//
// Skip-list: syscalls that destroy the process / modify TLS in
// ways that break a single-threaded exerciser. See SKIP[] below.

typedef unsigned long long u64;
typedef long long i64;

#define DUET_USER_TRAP_UNREACHABLE()                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        __asm__ volatile("ud2" ::: "memory");                                                                          \
        __builtin_unreachable();                                                                                       \
    } while (0)

__attribute__((used)) void* memset(void* d, int c, unsigned long n)
{
    unsigned char* p = (unsigned char*)d;
    for (unsigned long i = 0; i < n; ++i)
        p[i] = (unsigned char)c;
    return d;
}
__attribute__((used)) void* memcpy(void* d, const void* s, unsigned long n)
{
    unsigned char* dp = (unsigned char*)d;
    const unsigned char* sp = (const unsigned char*)s;
    for (unsigned long i = 0; i < n; ++i)
        dp[i] = sp[i];
    return d;
}

static inline i64 sc6(long nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6)
{
    i64 r;
    register u64 r10 __asm__("r10") = a4;
    register u64 r8 __asm__("r8") = a5;
    register u64 r9 __asm__("r9") = a6;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return r;
}
static inline i64 sc1(long nr, u64 a1)
{
    return sc6(nr, a1, 0, 0, 0, 0, 0);
}
static inline i64 sc3(long nr, u64 a1, u64 a2, u64 a3)
{
    return sc6(nr, a1, a2, a3, 0, 0, 0);
}

static char nbuf[64];

static void put_dec(int n, char* out, int* pos)
{
    int neg = 0;
    if (n < 0)
    {
        neg = 1;
        n = -n;
    }
    char tmp[12];
    int j = 0;
    if (n == 0)
        tmp[j++] = '0';
    while (n > 0)
    {
        tmp[j++] = '0' + (n % 10);
        n /= 10;
    }
    if (neg)
        out[(*pos)++] = '-';
    while (j > 0)
        out[(*pos)++] = tmp[--j];
}

static void emit(int nr, i64 rc)
{
    int i = 0;
    nbuf[i++] = '[';
    nbuf[i++] = 'f';
    nbuf[i++] = 'u';
    nbuf[i++] = 'l';
    nbuf[i++] = 'l';
    nbuf[i++] = ']';
    nbuf[i++] = ' ';
    put_dec(nr, nbuf, &i);
    nbuf[i++] = '=';
    int neg = 0;
    i64 v = rc;
    if (v < 0)
    {
        neg = 1;
        v = -v;
    }
    char tmp[20];
    int j = 0;
    if (v == 0)
        tmp[j++] = '0';
    while (v > 0)
    {
        tmp[j++] = '0' + (int)(v % 10);
        v /= 10;
    }
    if (neg)
        nbuf[i++] = '-';
    while (j > 0)
        nbuf[i++] = tmp[--j];
    nbuf[i++] = '\n';
    sc3(1 /*write*/, 1, (u64)nbuf, i);
}

static void puts_raw(const char* s)
{
    unsigned n = 0;
    while (s[n])
        ++n;
    sc3(1, 1, (u64)s, n);
}

// Skip-list — these are dangerous to issue blindly:
//
//  - Process-destructive: exit, exit_group, kill(getpid()), tgkill,
//    clone, fork, vfork, execve, execveat, reboot.
//  - State-destructive without easy recovery: brk, set_tid_address,
//    arch_prctl, set_thread_area, get_thread_area.
//  - Resource-allocation that could exhaust: mmap (would grow VM
//    cursor); we exercise it elsewhere. munmap (could free our
//    stack if guessed wrong).
//  - Module load: init_module, finit_module, delete_module.
//  - Blocking with no early exit: pause, rt_sigsuspend, rt_sigtimedwait.
//  - Process-tracing: ptrace.
//  - Kernel-state mutating: kexec_load, kexec_file_load.
static int is_skipped(int nr)
{
    static const int skip[] = {
        15,  // rt_sigreturn — terminates the task when there's no
             // saved signal frame (which there isn't outside a
             // handler). The kernel's behaviour is correct; we
             // just can't issue this from a synthetic exerciser.
        13,  // rt_sigaction — installing signal handlers without
             // matching them with rt_sigreturn changes the
             // process's signal disposition in ways that can
             // break later iterations. Safe-ish but we skip to
             // keep the matrix predictable.
        56,  // clone
        57,  // fork
        58,  // vfork
        59,  // execve
        322, // execveat
        60,  // exit
        231, // exit_group
        62,  // kill — could SIGKILL us if pid lookup goes sideways
        200, // tkill
        234, // tgkill
        129, // rt_sigqueueinfo — same, could kill us
        297, // rt_tgsigqueueinfo
        9,   // mmap
        11,  // munmap
        12,  // brk
        25,  // mremap
        158, // arch_prctl
        218, // set_tid_address
        205, // set_thread_area
        211, // get_thread_area
        175, // init_module
        313, // finit_module
        176, // delete_module
        169, // reboot
        246, // kexec_load
        320, // kexec_file_load
        34,  // pause
        130, // rt_sigsuspend
        128, // rt_sigtimedwait
        101, // ptrace
        219, // restart_syscall — internal-ABI, should never be issued
             // directly but it's a no-op that returns -EINTR so
             // safe to keep
        -1,  // sentinel
    };
    for (int i = 0; skip[i] >= 0; ++i)
        if (skip[i] == nr)
            return 1;
    return 0;
}

// exit_group must end every thread of the group (B-B18), not only the
// caller. A forked child starts one CLONE_THREAD sibling that spins in user
// mode forever (it never enters the kernel), then calls exit_group(0x2a).
// wait4 only reports the child after the kernel has reaped every one of its
// tasks, so a sibling that survives exit_group hangs the parent here and the
// PASS line never appears. Runs before the zero-arg matrix so the process
// state is pristine. Needs kCapSpawnThread (fork + clone), which synfull has.
static i64 clone_user_spinner(void)
{
    // CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD.
    const u64 flags = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000;
    i64 r;
    register u64 r10 __asm__("r10") = 0; // ctid
    register u64 r8 __asm__("r8") = 0;   // tls
    // The new thread resumes right after `syscall` with rax == 0 and spins
    // without touching memory, so the stack value only has to be non-zero.
    __asm__ volatile("syscall\n\t"
                     "test %%rax, %%rax\n\t"
                     "jnz 1f\n\t"
                     "2: pause\n\t"
                     "jmp 2b\n\t"
                     "1:\n\t"
                     : "=a"(r)
                     : "a"(56L /*clone*/), "D"(flags), "S"((u64)0x1000), "d"(0ULL), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return r;
}

// Also checks that SIGCHLD reaches the parent once the child's last thread
// is reaped. SIGCHLD is blocked so it stays pending (its default action is
// ignore) and rt_sigpending can see it after wait4 returns.
static void exit_group_threads_probe(void)
{
    const u64 sigchld_bit = 1ull << (17 - 1);
    u64 set = sigchld_bit;
    sc6(14 /*rt_sigprocmask*/, 0 /*SIG_BLOCK*/, (u64)&set, 0, 8, 0, 0);
    const i64 pid = sc1(57 /*fork*/, 0);
    if (pid == 0)
    {
        if (clone_user_spinner() <= 0)
            sc1(231 /*exit_group*/, 0x7f);
        sc1(231 /*exit_group*/, 0x2a);
        DUET_USER_TRAP_UNREACHABLE();
    }
    if (pid < 0)
    {
        puts_raw("[full] exit_group-threads: FAIL (fork)\n");
        return;
    }
    int wstatus = 0;
    const i64 w = sc6(61 /*wait4*/, (u64)pid, (u64)&wstatus, 0, 0, 0, 0);
    if (w == pid && ((wstatus >> 8) & 0xff) == 0x2a)
        puts_raw("[full] exit_group-threads: PASS\n");
    else if (w == pid && ((wstatus >> 8) & 0xff) == 0x7f)
        puts_raw("[full] exit_group-threads: FAIL (clone)\n");
    else
        puts_raw("[full] exit_group-threads: FAIL (wait4)\n");
    u64 pending = 0;
    if (w == pid && sc6(127 /*rt_sigpending*/, (u64)&pending, 8, 0, 0, 0, 0) == 0 && (pending & sigchld_bit) != 0)
        puts_raw("[full] sigchld-after-reap: PASS\n");
    else
        puts_raw("[full] sigchld-after-reap: FAIL\n");
    set = sigchld_bit;
    sc6(14 /*rt_sigprocmask*/, 1 /*SIG_UNBLOCK*/, (u64)&set, 0, 8, 0, 0);
}

// Synfull's design choice: pass all-zero args. We tried "valid
// args" once (a pre-opened fd + real buffer) but that's
// destructive — close(2)/dup(2)/dup2(2) clobber the fd table,
// and shm/sem/mqgetset etc. mutate kernel state. Keeping
// args at zero gives a stable, reproducible matrix where
// every iteration is independent.
//
// For deeper "handler does what it says" coverage, the
// purpose-built exercisers (synxtest / synfs / synet) pass
// valid args per-syscall — synfull's role is broader: prove
// every dispatch case is reachable + returns SOMETHING.

// B37: pthread_join pattern — clone a thread with CLONE_CHILD_SETTID and
// CLONE_CHILD_CLEARTID (distinct ptid/ctid addresses) whose body immediately
// calls SYS_exit(0). The child stores *ctid before entering ring 3 and the
// exit path zeroes *ctid and wakes futex waiters. If the parent also wrote
// *ctid after publication, a fast child's zero could be overwritten with
// child_tid and the join loop would time out.
static i64 clone_fast_exit_thread(void* stack_top, unsigned int* ptid, unsigned int* ctid)
{
    // CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
    // CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID
    const u64 flags = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x100000 | 0x200000 | 0x1000000;
    i64 r;
    register u64 r10 __asm__("r10") = (u64)ctid;
    register u64 r8 __asm__("r8") = 0;
    __asm__ volatile("syscall\n\t"
                     "test %%rax, %%rax\n\t"
                     "jnz 1f\n\t"
                     "mov $60, %%rax\n\t" /* SYS_exit */
                     "xor %%rdi, %%rdi\n\t"
                     "syscall\n\t"
                     "ud2\n\t"
                     "1:\n\t"
                     : "=a"(r)
                     : "a"(56L /*clone*/), "D"(flags), "S"((u64)stack_top), "d"((u64)ptid), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return r;
}

static void clone_fast_exit_cleartid_probe(void)
{
    static unsigned char child_stack[4096] __attribute__((aligned(16)));
    for (int iter = 0; iter < 8; ++iter)
    {
        unsigned int ptid = 0;
        unsigned int ctid = 1u;
        const i64 tid = clone_fast_exit_thread(child_stack + sizeof(child_stack), &ptid, &ctid);
        if (tid <= 0)
        {
            puts_raw("[full] clone-fast-exit-join: FAIL (clone)\n");
            return;
        }
        struct
        {
            i64 sec;
            i64 nsec;
        } ts = {2, 0};
        for (int tries = 0; tries < 20; ++tries)
        {
            const unsigned int v = __atomic_load_n(&ctid, __ATOMIC_ACQUIRE);
            if (v == 0)
                break;
            (void)sc6(202 /*futex*/, (u64)&ctid, 0 /*FUTEX_WAIT*/, (u64)v, (u64)&ts, 0, 0);
        }
        if (__atomic_load_n(&ctid, __ATOMIC_ACQUIRE) != 0)
        {
            puts_raw("[full] clone-fast-exit-join: FAIL (ctid-nonzero)\n");
            return;
        }
    }
    puts_raw("[full] clone-fast-exit-join: PASS\n");
}

// =========================================================================
// L11 behavioural smoke probes (per-thread sigmask, SCHED_FIFO/RR,
// cgroup cpu.max / memory.max / io.max, and truncate -> SIGBUS).
// Each probe runs in an isolated child or cleans up completely before the
// 0..462 zero-arg sweep.
// =========================================================================

static unsigned l11_strlen(const char* s)
{
    unsigned n = 0;
    while (s[n])
        ++n;
    return n;
}

static i64 l11_write_file(const char* path, const char* data, unsigned len)
{
    const i64 fd = sc6(257 /*openat*/, (u64)-100LL /*AT_FDCWD*/, (u64)path, 1 /*O_WRONLY*/, 0, 0, 0);
    if (fd < 0)
        return fd;
    const i64 w = sc3(1 /*write*/, (u64)fd, (u64)data, (u64)len);
    (void)sc1(3 /*close*/, (u64)fd);
    return w;
}

static i64 l11_write_str(const char* path, const char* s)
{
    return l11_write_file(path, s, l11_strlen(s));
}

static i64 l11_read_file(const char* path, char* buf, unsigned cap)
{
    const i64 fd = sc6(257 /*openat*/, (u64)-100LL /*AT_FDCWD*/, (u64)path, 0 /*O_RDONLY*/, 0, 0, 0);
    if (fd < 0)
        return fd;
    const i64 n = sc3(0 /*read*/, (u64)fd, (u64)buf, (u64)(cap - 1));
    (void)sc1(3 /*close*/, (u64)fd);
    if (n >= 0)
        buf[n] = '\0';
    return n;
}

static u64 l11_parse_u64_after(const char* buf, const char* key, int* found)
{
    *found = 0;
    const unsigned klen = l11_strlen(key);
    for (unsigned i = 0; buf[i]; ++i)
    {
        unsigned j = 0;
        while (j < klen && buf[i + j] == key[j])
            ++j;
        if (j == klen)
        {
            unsigned p = i + klen;
            while (buf[p] == ' ' || buf[p] == '\t')
                ++p;
            if (buf[p] < '0' || buf[p] > '9')
                continue;
            u64 v = 0;
            while (buf[p] >= '0' && buf[p] <= '9')
            {
                v = v * 10u + (u64)(buf[p] - '0');
                ++p;
            }
            *found = 1;
            return v;
        }
    }
    return 0;
}

static u64 l11_mono_ns(void)
{
    struct
    {
        i64 sec;
        i64 nsec;
    } ts = {0, 0};
    if (sc6(228 /*clock_gettime*/, 1 /*CLOCK_MONOTONIC*/, (u64)&ts, 0, 0, 0, 0) != 0)
        return 0;
    return (u64)ts.sec * 1000000000ULL + (u64)ts.nsec;
}

static void l11_format_pid_nl(i64 pid, char* out, unsigned* out_len)
{
    int pos = 0;
    put_dec((int)pid, out, &pos);
    out[pos++] = '\n';
    out[pos] = '\0';
    *out_len = (unsigned)pos;
}

// --- Probe 1: Per-thread blocked signal mask (U16) ---
static volatile unsigned int g_l11_sig_stage = 0;
static volatile u64 g_l11_sig_t2_mask = 0;
static unsigned char g_l11_sig_stack[4096] __attribute__((aligned(16)));

static void __attribute__((noreturn)) l11_sigmask_worker(void)
{
    const u64 bit_usr1 = 1ULL << (10 - 1);
    u64 set = bit_usr1;
    (void)sc6(14 /*rt_sigprocmask*/, 0 /*SIG_BLOCK*/, (u64)&set, 0, 8, 0, 0);
    __atomic_store_n(&g_l11_sig_stage, 1u, __ATOMIC_RELEASE);
    while (__atomic_load_n(&g_l11_sig_stage, __ATOMIC_ACQUIRE) < 2u)
        (void)sc1(24 /*sched_yield*/, 0);
    u64 cur = 0;
    (void)sc6(14 /*rt_sigprocmask*/, 2 /*SIG_SETMASK*/, 0, (u64)&cur, 8, 0, 0);
    __atomic_store_n(&g_l11_sig_t2_mask, cur, __ATOMIC_RELEASE);
    sc1(60 /*exit*/, 0);
    DUET_USER_TRAP_UNREACHABLE();
}

static i64 l11_clone_fn(void* stack_top, unsigned int* ctid, void (*fn)(void))
{
    const u64 flags = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x200000 | 0x1000000;
    i64 r;
    register u64 r10 __asm__("r10") = (u64)ctid;
    register u64 r8 __asm__("r8") = 0;
    register u64 r9 __asm__("r9") = (u64)fn;
    __asm__ volatile("syscall\n\t"
                     "test %%rax, %%rax\n\t"
                     "jnz 1f\n\t"
                     "and $-16, %%rsp\n\t"
                     "call *%%r9\n\t"
                     "ud2\n\t"
                     "1:\n\t"
                     : "=a"(r)
                     : "a"(56L /*clone*/), "D"(flags), "S"((u64)stack_top), "d"(0ULL), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return r;
}

static void l11_sigmask_probe(void)
{
    const u64 bit_usr1 = 1ULL << (10 - 1);
    const u64 bit_usr2 = 1ULL << (12 - 1);
    u64 set = bit_usr1;
    (void)sc6(14 /*rt_sigprocmask*/, 0 /*SIG_BLOCK*/, (u64)&set, 0, 8, 0, 0);

    const i64 pid = sc1(57 /*fork*/, 0);
    if (pid == 0)
    {
        // 1. Fork child must inherit creator's SIGUSR1 block.
        u64 cur = 0;
        if (sc6(14, 2, 0, (u64)&cur, 8, 0, 0) != 0 || (cur & bit_usr1) == 0)
            sc1(231, 11);
        // 2. Unblock SIGUSR1 on main thread, spawn sibling that blocks SIGUSR1.
        u64 unb = bit_usr1;
        if (sc6(14, 1 /*SIG_UNBLOCK*/, (u64)&unb, 0, 8, 0, 0) != 0)
            sc1(231, 12);
        __atomic_store_n(&g_l11_sig_stage, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_l11_sig_t2_mask, 0ULL, __ATOMIC_RELEASE);
        unsigned int ctid = 1u;
        if (l11_clone_fn(g_l11_sig_stack + sizeof(g_l11_sig_stack), &ctid, l11_sigmask_worker) <= 0)
            sc1(231, 13);
        while (__atomic_load_n(&g_l11_sig_stage, __ATOMIC_ACQUIRE) < 1u)
            (void)sc1(24 /*sched_yield*/, 0);
        // Main thread must NOT see sibling's SIGUSR1 block!
        u64 main_mask = 0;
        if (sc6(14, 2, 0, (u64)&main_mask, 8, 0, 0) != 0 || (main_mask & bit_usr1) != 0)
            sc1(231, 14);
        // Main thread blocks SIGUSR2; sibling must NOT observe SIGUSR2 blocked.
        u64 b2 = bit_usr2;
        if (sc6(14, 0, (u64)&b2, 0, 8, 0, 0) != 0)
            sc1(231, 15);
        __atomic_store_n(&g_l11_sig_stage, 2u, __ATOMIC_RELEASE);
        while (__atomic_load_n(&ctid, __ATOMIC_ACQUIRE) != 0u)
            (void)sc1(24 /*sched_yield*/, 0);
        const u64 t2_mask = __atomic_load_n(&g_l11_sig_t2_mask, __ATOMIC_ACQUIRE);
        if ((t2_mask & bit_usr1) == 0 || (t2_mask & bit_usr2) != 0)
            sc1(231, 16);
        sc1(231, 0);
        DUET_USER_TRAP_UNREACHABLE();
    }
    int wstatus = 0;
    const i64 w = (pid > 0) ? sc6(61 /*wait4*/, (u64)pid, (u64)&wstatus, 0, 0, 0, 0) : -1;
    set = bit_usr1;
    (void)sc6(14, 1 /*SIG_UNBLOCK*/, (u64)&set, 0, 8, 0, 0);
    if (pid > 0 && w == pid && (wstatus & 0x7f) == 0 && ((wstatus >> 8) & 0xff) == 0)
        puts_raw("[l11-sigmask-smoke] PASS\n");
    else
        puts_raw("[l11-sigmask-smoke] FAIL\n");
}

// --- Probe 2: SCHED_FIFO / SCHED_RR policy + priority round-trip (U14) ---
static void l11_rt_probe(void)
{
    int param = 50;
    if (sc3(144 /*sched_setscheduler*/, 0, 1 /*SCHED_FIFO*/, (u64)&param) != 0)
    {
        puts_raw("[l11-rt-smoke] FAIL (set-fifo)\n");
        return;
    }
    int got_p = 0;
    const i64 pol1 = sc1(145 /*sched_getscheduler*/, 0);
    const i64 gp1 = sc6(143 /*sched_getparam*/, 0, (u64)&got_p, 0, 0, 0, 0);
    param = 70;
    const i64 rr_rc = sc3(144 /*sched_setscheduler*/, 0, 2 /*SCHED_RR*/, (u64)&param);
    int got_p2 = 0;
    const i64 pol2 = sc1(145 /*sched_getscheduler*/, 0);
    const i64 gp2 = sc6(143 /*sched_getparam*/, 0, (u64)&got_p2, 0, 0, 0, 0);
    struct
    {
        i64 sec;
        i64 nsec;
    } rr_ts = {0, 0};
    const i64 rri = sc6(148 /*sched_rr_get_interval*/, 0, (u64)&rr_ts, 0, 0, 0, 0);
    param = 0;
    const i64 rst = sc3(144 /*sched_setscheduler*/, 0, 0 /*SCHED_OTHER*/, (u64)&param);
    if (pol1 == 1 && gp1 == 0 && got_p == 50 && rr_rc == 0 && pol2 == 2 && gp2 == 0 && got_p2 == 70 && rri == 0 &&
        (rr_ts.sec > 0 || rr_ts.nsec > 0) && rst == 0)
        puts_raw("[l11-rt-smoke] PASS\n");
    else
        puts_raw("[l11-rt-smoke] FAIL\n");
}

// --- Probe 3: cgroup cpu.max throttling (U10) ---
static void l11_cgroup_cpu_probe(void)
{
    const i64 pid = sc1(57 /*fork*/, 0);
    if (pid == 0)
    {
        (void)sc6(83 /*mkdir*/, (u64) "/sys/fs/cgroup/l11cpu", 0755, 0, 0, 0, 0);
        if (l11_write_str("/sys/fs/cgroup/l11cpu/cpu.max", "20000 100000\n") < 0)
            sc1(231, 21);
        char pbuf[24];
        unsigned plen = 0;
        l11_format_pid_nl(sc1(39 /*getpid*/, 0), pbuf, &plen);
        if (l11_write_file("/sys/fs/cgroup/l11cpu/cgroup.procs", pbuf, plen) < 0)
            sc1(231, 22);
        const u64 t0 = l11_mono_ns();
        for (unsigned iter = 0; iter < 4000; ++iter)
        {
            for (volatile unsigned spin = 0; spin < 4000; ++spin)
                __asm__ volatile("pause" ::: "memory");
            if (l11_mono_ns() - t0 >= 250000000ULL)
                break;
        }
        char statbuf[256];
        const i64 n = l11_read_file("/sys/fs/cgroup/l11cpu/cpu.stat", statbuf, sizeof(statbuf));
        (void)l11_write_file("/sys/fs/cgroup/cgroup.procs", pbuf, plen);
        (void)sc1(84 /*rmdir*/, (u64) "/sys/fs/cgroup/l11cpu");
        int found = 0;
        const u64 nr_throttled = (n > 0) ? l11_parse_u64_after(statbuf, "nr_throttled", &found) : 0;
        sc1(231, (found && nr_throttled >= 1u) ? 0 : 23);
        DUET_USER_TRAP_UNREACHABLE();
    }
    int wstatus = 0;
    const i64 w = (pid > 0) ? sc6(61 /*wait4*/, (u64)pid, (u64)&wstatus, 0, 0, 0, 0) : -1;
    if (pid > 0 && w == pid && (wstatus & 0x7f) == 0 && ((wstatus >> 8) & 0xff) == 0)
        puts_raw("[l11-cgroup-cpu-smoke] PASS\n");
    else
        puts_raw("[l11-cgroup-cpu-smoke] FAIL\n");
}

// --- Probe 4: cgroup memory.max enforcement + hole-munmap resistance (U11) ---
static void l11_cgroup_mem_probe(void)
{
    const i64 pid = sc1(57 /*fork*/, 0);
    if (pid == 0)
    {
        (void)sc6(83 /*mkdir*/, (u64) "/sys/fs/cgroup/l11mem", 0755, 0, 0, 0, 0);
        if (l11_write_str("/sys/fs/cgroup/l11mem/memory.max", "32768\n") < 0)
            sc1(231, 31);
        char pbuf[24];
        unsigned plen = 0;
        l11_format_pid_nl(sc1(39 /*getpid*/, 0), pbuf, &plen);
        if (l11_write_file("/sys/fs/cgroup/l11mem/cgroup.procs", pbuf, plen) < 0)
            sc1(231, 32);

        // Over-budget mmap (64 KiB > 32 KiB) must fail -ENOMEM (-12).
        const i64 over = sc6(9 /*mmap*/, 0, 65536, 3 /*R|W*/, 0x22 /*PRIV|ANON*/, (u64)-1LL, 0);
        // Under-budget mmap (16 KiB) must succeed.
        const i64 ok = sc6(9 /*mmap*/, 0, 16384, 3 /*R|W*/, 0x22 /*PRIV|ANON*/, (u64)-1LL, 0);
        int pass = (over == -12 && ok > 0);
        if (pass)
        {
            volatile unsigned char* p = (volatile unsigned char*)ok;
            for (u64 off = 0; off < 16384; off += 4096)
                p[off] = 0x55;
            char curbuf[64];
            int f1 = 0;
            u64 cur1 = 0;
            if (l11_read_file("/sys/fs/cgroup/l11mem/memory.current", curbuf, sizeof(curbuf)) > 0)
                cur1 = l11_parse_u64_after(curbuf, "", &f1);
            // Unmapping an unmapped hole must NOT drain memory.current.
            (void)sc6(11 /*munmap*/, (u64)ok + 0x100000ULL, 65536, 0, 0, 0, 0);
            int f2 = 0;
            u64 cur2 = 0;
            if (l11_read_file("/sys/fs/cgroup/l11mem/memory.current", curbuf, sizeof(curbuf)) > 0)
                cur2 = l11_parse_u64_after(curbuf, "", &f2);
            // Real munmap drops memory.current back below 16384.
            (void)sc6(11 /*munmap*/, (u64)ok, 16384, 0, 0, 0, 0);
            int f3 = 0;
            u64 cur3 = 0;
            if (l11_read_file("/sys/fs/cgroup/l11mem/memory.current", curbuf, sizeof(curbuf)) > 0)
                cur3 = l11_parse_u64_after(curbuf, "", &f3);
            char evbuf[128];
            int fmax = 0;
            u64 ev_max = 0;
            if (l11_read_file("/sys/fs/cgroup/l11mem/memory.events", evbuf, sizeof(evbuf)) > 0)
                ev_max = l11_parse_u64_after(evbuf, "max", &fmax);
            if (!f1 || cur1 < 16384u || !f2 || cur2 < 16384u || !f3 || cur3 >= 16384u || !fmax || ev_max < 1u)
                pass = 0;
        }
        (void)l11_write_file("/sys/fs/cgroup/cgroup.procs", pbuf, plen);
        (void)sc1(84 /*rmdir*/, (u64) "/sys/fs/cgroup/l11mem");
        sc1(231, pass ? 0 : 33);
        DUET_USER_TRAP_UNREACHABLE();
    }
    int wstatus = 0;
    const i64 w = (pid > 0) ? sc6(61 /*wait4*/, (u64)pid, (u64)&wstatus, 0, 0, 0, 0) : -1;
    if (pid > 0 && w == pid && (wstatus & 0x7f) == 0 && ((wstatus >> 8) & 0xff) == 0)
        puts_raw("[l11-cgroup-mem-smoke] PASS\n");
    else
        puts_raw("[l11-cgroup-mem-smoke] FAIL\n");
}

// --- Probe 5: cgroup io.max throttling on RamVol 0:3 (U12) ---
static void l11_cgroup_io_probe(void)
{
    const i64 pid = sc1(57 /*fork*/, 0);
    if (pid == 0)
    {
        (void)sc6(83 /*mkdir*/, (u64) "/sys/fs/cgroup/l11io", 0755, 0, 0, 0, 0);
        if (l11_write_str("/sys/fs/cgroup/l11io/io.max", "0:3 wbps=4096 wiops=2\n") < 0)
            sc1(231, 41);
        char pbuf[24];
        unsigned plen = 0;
        l11_format_pid_nl(sc1(39 /*getpid*/, 0), pbuf, &plen);
        if (l11_write_file("/sys/fs/cgroup/l11io/cgroup.procs", pbuf, plen) < 0)
            sc1(231, 42);
        const i64 fd = sc6(257 /*openat*/, (u64)-100LL, (u64) "/tmp/l11io.dat", 0x242 /*CREAT|TRUNC|RDWR*/, 0600, 0, 0);
        if (fd < 0)
        {
            (void)l11_write_file("/sys/fs/cgroup/cgroup.procs", pbuf, plen);
            (void)sc1(84 /*rmdir*/, (u64) "/sys/fs/cgroup/l11io");
            sc1(231, 43);
        }
        const u64 t0 = l11_mono_ns();
        static const char msg[] = "0123456789abcdef";
        int wr_ok = 1;
        for (int k = 0; k < 3; ++k)
        {
            if (sc3(1 /*write*/, (u64)fd, (u64)msg, 16) != 16)
                wr_ok = 0;
        }
        const u64 elapsed = l11_mono_ns() - t0;
        (void)sc1(3 /*close*/, (u64)fd);
        (void)sc1(87 /*unlink*/, (u64) "/tmp/l11io.dat");
        (void)l11_write_file("/sys/fs/cgroup/cgroup.procs", pbuf, plen);
        (void)sc1(84 /*rmdir*/, (u64) "/sys/fs/cgroup/l11io");
        // 3rd write exceeds wiops=2 and parks until the 1-second window rolls over.
        sc1(231, (wr_ok && elapsed >= 500000000ULL) ? 0 : 44);
        DUET_USER_TRAP_UNREACHABLE();
    }
    int wstatus = 0;
    const i64 w = (pid > 0) ? sc6(61 /*wait4*/, (u64)pid, (u64)&wstatus, 0, 0, 0, 0) : -1;
    if (pid > 0 && w == pid && (wstatus & 0x7f) == 0 && ((wstatus >> 8) & 0xff) == 0)
        puts_raw("[l11-cgroup-io-smoke] PASS\n");
    else
        puts_raw("[l11-cgroup-io-smoke] FAIL\n");
}

// --- Probe 6: ftruncate revokes mapped past-EOF page -> SIGBUS (B22) ---
static volatile u64 g_l11_expected_bus_addr = 0;

static void __attribute__((naked)) l11_sigreturn_trampoline(void)
{
    __asm__ volatile("mov $15, %%rax\n\t"
                     "syscall\n\t"
                     "ud2\n\t" ::
                         : "memory");
}

static void l11_sigbus_handler(int sig, const unsigned char* si, void* uctx)
{
    (void)uctx;
    int si_code = 0;
    u64 si_addr = 0;
    if (si != 0)
    {
        memcpy(&si_code, si + 8, sizeof(si_code));
        memcpy(&si_addr, si + 16, sizeof(si_addr));
    }
    if (sig == 7 && si_code == 2 /*BUS_ADRERR*/ && si_addr == g_l11_expected_bus_addr)
        sc1(231 /*exit_group*/, 0x57);
    sc1(231 /*exit_group*/, 0x58);
    DUET_USER_TRAP_UNREACHABLE();
}

static void l11_truncate_sigbus_probe(void)
{
    const i64 fd = sc6(257 /*openat*/, (u64)-100LL, (u64) "/tmp/l11trunc.dat", 0x242 /*CREAT|TRUNC|RDWR*/, 0600, 0, 0);
    if (fd < 0)
    {
        puts_raw("[l11-truncate-sigbus-smoke] FAIL (open)\n");
        return;
    }
    static unsigned char page_buf[4096];
    memset(page_buf, 0x41, sizeof(page_buf));
    if (sc3(1 /*write*/, (u64)fd, (u64)page_buf, sizeof(page_buf)) != 4096 ||
        sc3(1 /*write*/, (u64)fd, (u64)page_buf, sizeof(page_buf)) != 4096)
    {
        (void)sc1(3 /*close*/, (u64)fd);
        (void)sc1(87 /*unlink*/, (u64) "/tmp/l11trunc.dat");
        puts_raw("[l11-truncate-sigbus-smoke] FAIL (write)\n");
        return;
    }

    const i64 pid = sc1(57 /*fork*/, 0);
    if (pid == 0)
    {
        const i64 map = sc6(9 /*mmap*/, 0, 8192, 3 /*R|W*/, 1 /*MAP_SHARED*/, (u64)fd, 0);
        if (map <= 0)
            sc1(231, 51);
        volatile unsigned char* p = (volatile unsigned char*)map;
        // Fault BOTH pages in BEFORE truncate so page 1 is present in PTEs.
        if (p[0] != 0x41 || p[4096] != 0x41)
            sc1(231, 52);
        // Install SIGBUS handler (SA_SIGINFO | SA_RESTORER) so the probe never
        // emits a default-fatal [task-kill] line.
        g_l11_expected_bus_addr = (u64)(map + 4096);
        u64 act[4];
        act[0] = (u64)&l11_sigbus_handler;
        act[1] = 0x04000004ULL; // SA_RESTORER | SA_SIGINFO
        act[2] = (u64)&l11_sigreturn_trampoline;
        act[3] = 0;
        if (sc6(13 /*rt_sigaction*/, 7 /*SIGBUS*/, (u64)act, 0, 8, 0, 0) != 0)
            sc1(231, 53);
        // Truncate file to 1 page -> must revoke page 1's PTE!
        if (sc6(77 /*ftruncate*/, (u64)fd, 4096, 0, 0, 0, 0) != 0)
            sc1(231, 54);
        // Page 0 must remain readable.
        if (p[0] != 0x41)
            sc1(231, 55);
        // Touching page 1 past EOF must deliver SIGBUS (BUS_ADRERR, si_addr=map+4096).
        const unsigned char v = p[4096];
        (void)v;
        sc1(231, 0x99); // FAIL: survived past-EOF read without SIGBUS!
        DUET_USER_TRAP_UNREACHABLE();
    }
    int wstatus = 0;
    const i64 w = (pid > 0) ? sc6(61 /*wait4*/, (u64)pid, (u64)&wstatus, 0, 0, 0, 0) : -1;
    (void)sc1(3 /*close*/, (u64)fd);
    (void)sc1(87 /*unlink*/, (u64) "/tmp/l11trunc.dat");
    if (pid > 0 && w == pid && (wstatus & 0x7f) == 0 && ((wstatus >> 8) & 0xff) == 0x57)
        puts_raw("[l11-truncate-sigbus-smoke] PASS\n");
    else
        puts_raw("[l11-truncate-sigbus-smoke] FAIL\n");
}

void _start(void)
{
    puts_raw("[full] start\n");
    exit_group_threads_probe();
    clone_fast_exit_cleartid_probe();
    l11_sigmask_probe();
    l11_rt_probe();
    l11_cgroup_cpu_probe();
    l11_cgroup_mem_probe();
    l11_cgroup_io_probe();
    l11_truncate_sigbus_probe();
    // Walk the entire 0..462 spec range. Most numbers ARE valid
    // syscalls; gaps in the CSV (deprecated/never-used) get
    // -ENOSYS via the kSysEnosys_* dispatch case. Either way,
    // every iteration produces one output line.
    for (int nr = 0; nr <= 462; ++nr)
    {
        if (is_skipped(nr))
        {
            // Emit a placeholder line so downstream greps know we
            // intentionally skipped, not silently dropped.
            // [full] <nr>=skip
            int i = 0;
            nbuf[i++] = '[';
            nbuf[i++] = 'f';
            nbuf[i++] = 'u';
            nbuf[i++] = 'l';
            nbuf[i++] = 'l';
            nbuf[i++] = ']';
            nbuf[i++] = ' ';
            put_dec(nr, nbuf, &i);
            nbuf[i++] = '=';
            nbuf[i++] = 's';
            nbuf[i++] = 'k';
            nbuf[i++] = 'i';
            nbuf[i++] = 'p';
            nbuf[i++] = '\n';
            sc3(1, 1, (u64)nbuf, i);
            continue;
        }
        // Issue with all-zero args. Most rejecting handlers stop
        // at NULL ptr / fd=0-non-tty / cnt==0 returns. The few
        // that succeed (getpid, gettid, getuid, etc.) return real
        // values. Block-on-NULL-fd cases (read, write) return
        // -EBADF immediately. The recvfrom non-block check we
        // added for synet means it returns -EAGAIN, not block.
        const i64 rc = sc6(nr, 0, 0, 0, 0, 0, 0);
        emit(nr, rc);
    }

    puts_raw("[full] all done, exit 0x80\n");
    sc1(231 /*exit_group*/, 0x80);
    DUET_USER_TRAP_UNREACHABLE();
}
