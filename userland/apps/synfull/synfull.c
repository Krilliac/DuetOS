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

void _start(void)
{
    puts_raw("[full] start\n");
    exit_group_threads_probe();
    clone_fast_exit_cleartid_probe();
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
