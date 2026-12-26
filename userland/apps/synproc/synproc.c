// Linux-ABI process, signal and memory behaviour, checked from ring 3. Every
// probe runs in a forked child so that one failure cannot spoil the next, and
// prints one line: `[synproc] <name> PASS` or `[synproc] <name> FAIL <step>`.
// The probes that would use up a kernel table on a broken kernel run last.
//
// Freestanding: no libc, own _start. Built by tools/build/build-synproc.sh,
// started by SpawnSynprocElf (kernel/subsystems/linux/ring3_smoke.cpp).

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;

enum
{
    kSysRead = 0,
    kSysWrite = 1,
    kSysClose = 3,
    kSysMmap = 9,
    kSysMprotect = 10,
    kSysMunmap = 11,
    kSysBrk = 12,
    kSysSigaction = 13,
    kSysSigreturn = 15,
    kSysPipe = 22,
    kSysMadvise = 28,
    kSysNanosleep = 35,
    kSysSetitimer = 38,
    kSysGetpid = 39,
    kSysSocket = 41,
    kSysAccept = 43,
    kSysSendto = 44,
    kSysRecvfrom = 45,
    kSysSendmsg = 46,
    kSysRecvmsg = 47,
    kSysBind = 49,
    kSysListen = 50,
    kSysSocketpair = 53,
    kSysFork = 57,
    kSysExit = 60,
    kSysWait4 = 61,
    kSysKill = 62,
    kSysFtruncate = 77,
    kSysFutex = 202,
    kSysExitGroup = 231,
    kSysMemfdCreate = 319,
};

__attribute__((used)) void* memset(void* d, int c, unsigned long n)
{
    unsigned char* p = (unsigned char*)d;
    for (unsigned long i = 0; i < n; ++i)
        p[i] = (unsigned char)c;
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
static inline i64 sc4(long nr, u64 a1, u64 a2, u64 a3, u64 a4)
{
    return sc6(nr, a1, a2, a3, a4, 0, 0);
}
static inline i64 sc1(long nr, u64 a1)
{
    return sc6(nr, a1, 0, 0, 0, 0, 0);
}

__attribute__((noreturn)) static void die(int code)
{
    for (;;)
        sc1(kSysExitGroup, (u64)code);
}

static void sleep_ms(int ms)
{
    struct
    {
        i64 sec, nsec;
    } ts = {0, (i64)ms * 1000000};
    sc4(kSysNanosleep, (u64)&ts, 0, 0, 0);
}

// Exit code of `pid`, or -1 if it is still running after 20 s or was killed.
static int join_child(i64 pid)
{
    int status = 0;
    for (int tries = 0; tries < 2000; ++tries)
    {
        const i64 r = sc4(kSysWait4, (u64)pid, (u64)&status, 1 /*WNOHANG*/, 0);
        if (r == pid)
            return (status & 0x7f) == 0 ? (status >> 8) & 0xff : -1;
        if (r < 0)
            return -1;
        sleep_ms(10);
    }
    return -1; // left running: kill(2) on another process needs kCapDebug
}

// ---- memory ---------------------------------------------------------------

enum
{
    kProtRw = 3,
    kMapShared = 0x01,
    kMapPrivate = 0x02,
    kMapFixed = 0x10,
    kMapAnon = 0x20,
};

static int shared_memory_probe(void)
{
    volatile int* p = (volatile int*)sc6(kSysMmap, 0, 4096, kProtRw, kMapShared | kMapAnon, (u64)-1, 0);
    if ((i64)p < 0)
        return 1;
    const i64 pid = sc1(kSysFork, 0);
    if (pid == 0)
    {
        *p = 42;
        die(0);
    }
    if (pid < 0 || join_child(pid) != 0)
        return 2;
    if (*p != 42)
        return 3;
    // The page belongs to both mappings, so dropping this view changes nothing.
    if (sc4(kSysMadvise, (u64)p, 4096, 4 /*MADV_DONTNEED*/, 0) != 0 || *p != 42)
        return 4;
    return 0;
}

// futex(2): a wake on a word in shared memory reaches the other process.
static int wake_other_process(u32* word)
{
    const i64 pid = sc1(kSysFork, 0);
    if (pid == 0)
    {
        struct
        {
            i64 sec, nsec;
        } limit = {5, 0};
        die(sc4(kSysFutex, (u64)word, 0 /*FUTEX_WAIT*/, 0, (u64)&limit) == 0 ? 0 : 1);
    }
    if (pid < 0)
        return 2;
    // The word never changes, so only a wake ends the wait early.
    i64 woken = 0;
    for (int tries = 0; tries < 300 && woken == 0; ++tries)
    {
        sleep_ms(10);
        woken = sc4(kSysFutex, (u64)word, 1 /*FUTEX_WAKE*/, 1, 0);
    }
    if (woken != 1)
        return 3;
    return join_child(pid) == 0 ? 0 : 4;
}

static int shared_futex_probe(void)
{
    u32* word = (u32*)sc6(kSysMmap, 0, 4096, kProtRw, kMapShared | kMapAnon, (u64)-1, 0);
    return (i64)word < 0 ? 1 : wake_other_process(word);
}

// mprotect(2) changes who may write to a memfd page, not who owns it.
static int memfd_protect_probe(void)
{
    const i64 fd = sc4(kSysMemfdCreate, (u64) "synproc", 0, 0, 0);
    if (fd < 0 || sc4(kSysFtruncate, (u64)fd, 4096, 0, 0) != 0)
        return 1;
    volatile u32* p = (volatile u32*)sc6(kSysMmap, 0, 4096, kProtRw, kMapShared, (u64)fd, 0);
    if ((i64)p < 0)
        return 1;
    // Two calls: afterwards the page is as writable as before.
    if (sc4(kSysMprotect, (u64)p, 4096, 1 /*PROT_READ*/, 0) != 0 || sc4(kSysMprotect, (u64)p, 4096, kProtRw, 0) != 0)
        return 5;
    *p = 42;
    if (sc4(kSysMadvise, (u64)p, 4096, 4 /*MADV_DONTNEED*/, 0) != 0 || *p != 42)
        return 6;
    if (sc4(kSysMadvise, (u64)p, 4096, 8 /*MADV_FREE*/, 0) != -22 /*EINVAL*/)
        return 7;
    *p = 0;
    return wake_other_process((u32*)p);
}

static int big_munmap_probe(void)
{
    // Two pages, 128 MiB apart, released by one call.
    const u64 base = 0x200000000000ull;
    const u64 span = 128ull << 20;
    const u64 flags = kMapPrivate | kMapAnon | kMapFixed;
    for (int round = 0; round < 4; ++round)
    {
        if (sc6(kSysMmap, base, 4096, kProtRw, flags, (u64)-1, 0) != (i64)base ||
            sc6(kSysMmap, base + span - 4096, 4096, kProtRw, flags, (u64)-1, 0) != (i64)(base + span - 4096))
            return 1;
        *(volatile int*)base = round;
        if (sc4(kSysMunmap, base, span, 0, 0) != 0)
            return 2;
    }
    return 0;
}

static int brk_probe(void)
{
    const u64 start = ((u64)sc1(kSysBrk, 0) + 4095) & ~4095ull;
    int fds[2];
    if (sc1(kSysPipe, (u64)fds) != 0 || (u64)sc1(kSysBrk, start + 8192) != start + 8192)
        return 1;
    volatile char* heap = (volatile char*)start;
    heap[100] = 1;
    heap[4096] = 1;
    if ((u64)sc1(kSysBrk, start + 50) != start + 50)
        return 2;
    // The page above the break is gone: the kernel cannot read it either.
    if (sc4(kSysWrite, (u64)fds[1], start + 4096, 1, 0) != -14 /*EFAULT*/)
        return 3;
    if ((u64)sc1(kSysBrk, start + 8192) != start + 8192)
        return 4;
    return heap[100] == 0 && heap[4096] == 0 ? 0 : 5;
}

// ---- signals --------------------------------------------------------------

struct ksigaction
{
    u64 handler, flags, restorer, mask;
};

__attribute__((naked, used)) static void sig_restorer(void)
{
    __asm__("mov $15, %eax\n\tsyscall\n\tud2");
}

static i64 set_handler(int sig, void (*handler)(int), u64 flags)
{
    struct ksigaction sa = {(u64)handler, flags | 0x04000000 /*SA_RESTORER*/, (u64)sig_restorer, 0};
    return sc4(kSysSigaction, (u64)sig, (u64)&sa, 0, 8);
}

static i64 raise_sig(int sig)
{
    return sc4(kSysKill, (u64)sc1(kSysGetpid, 0), (u64)sig, 0, 0);
}

static void* g_jump[5];
static volatile int g_hits;

static void jump_out(int sig)
{
    (void)sig;
    ++g_hits;
    __builtin_longjmp(g_jump, 1);
}

static int siglongjmp_probe(void)
{
    // SA_NODEFER: a jump out does not put the signal mask back by itself.
    if (set_handler(10 /*SIGUSR1*/, jump_out, 0x40000000) != 0)
        return 1;
    static volatile int round;
    for (round = 0; round < 10; ++round)
    {
        if (__builtin_setjmp(g_jump) == 0)
        {
            raise_sig(10);
            return 2; // the handler did not run
        }
    }
    return g_hits == 10 ? 0 : 3;
}

static volatile i64 g_forked = -1;

static void fork_in_handler(int sig)
{
    (void)sig;
    g_forked = sc1(kSysFork, 0);
}

static int fork_in_handler_probe(void)
{
    if (set_handler(10, fork_in_handler, 0) != 0 || raise_sig(10) != 0)
        return 1;
    // Parent and child both came back out of the handler.
    if (g_forked == 0)
        die(0);
    if (g_forked < 0)
        return 2;
    return join_child(g_forked) == 0 ? 0 : 3;
}

static int sigchld_ignore_probe(void)
{
    struct ksigaction ign = {1 /*SIG_IGN*/, 0, 0, 0};
    if (sc4(kSysSigaction, 17 /*SIGCHLD*/, (u64)&ign, 0, 8) != 0)
        return 1;
    for (int i = 0; i < 70; ++i) // the parent has 64 rows
    {
        i64 pid = -11;
        // EAGAIN only means the last children are still on their way out.
        for (int tries = 0; pid == -11 && tries < 200; ++tries)
        {
            pid = sc1(kSysFork, 0);
            if (pid == -11)
                sleep_ms(10);
        }
        if (pid == 0)
            die(0);
        if (pid < 0)
            return 2;
    }
    // wait4 blocks until the last child is gone, then finds nothing to report.
    return sc4(kSysWait4, (u64)-1, 0, 0, 0) == -10 /*ECHILD*/ ? 0 : 3;
}

// ---- descriptors ----------------------------------------------------------

struct kmsghdr
{
    void* name;
    u32 name_len;
    u32 pad0;
    void* iov;
    u64 iov_len;
    void* control;
    u64 control_len;
    int flags;
    int pad1;
};

static int scm_rights_probe(void)
{
    // A socket pair queued in itself: nobody can receive it any more.
    for (int round = 0; round < 20; ++round)
    {
        int sv[2];
        if (sc4(kSysSocketpair, 1 /*AF_UNIX*/, 1 /*SOCK_STREAM*/, 0, (u64)sv) != 0)
            return 1;
        char byte = 'x';
        struct
        {
            void* base;
            u64 len;
        } iov = {&byte, 1};
        struct
        {
            u64 len;
            int level, type;
            int fds[2];
        } control = {16 + 8, 1 /*SOL_SOCKET*/, 1 /*SCM_RIGHTS*/, {sv[0], sv[1]}};
        struct kmsghdr msg = {0, 0, 0, &iov, 1, &control, sizeof(control), 0, 0};
        if (sc4(kSysSendmsg, (u64)sv[0], (u64)&msg, 0, 0) != 1)
            return 2;
        sc1(kSysClose, (u64)sv[0]);
        sc1(kSysClose, (u64)sv[1]);
    }
    int fds[2];
    return sc1(kSysPipe, (u64)fds) == 0 ? 0 : 3;
}

// recv(2): a peek leaves the data, MSG_WAITALL waits for the second half that
// a child sends later, and recvmsg() says when a datagram was cut.
static int recv_flags_probe(void)
{
    int sv[2];
    if (sc4(kSysSocketpair, 1 /*AF_UNIX*/, 1 /*SOCK_STREAM*/, 0, (u64)sv) != 0)
        return 1;
    if (sc4(kSysSendto, (u64)sv[0], (u64) "ab", 2, 0) != 2)
        return 2;
    char got[4] = {0, 0, 0, 0};
    if (sc4(kSysRecvfrom, (u64)sv[1], (u64)got, 1, 2 /*MSG_PEEK*/) != 1 || got[0] != 'a')
        return 3;
    const i64 pid = sc1(kSysFork, 0);
    if (pid == 0)
    {
        sleep_ms(50);
        die(sc4(kSysSendto, (u64)sv[0], (u64) "cd", 2, 0) == 2 ? 0 : 1);
    }
    if (pid < 0)
        return 4;
    if (sc4(kSysRecvfrom, (u64)sv[1], (u64)got, 4, 0x100 /*MSG_WAITALL*/) != 4 || got[0] != 'a' || got[3] != 'd')
        return 5;
    if (join_child(pid) != 0)
        return 6;

    if (sc4(kSysSocketpair, 1, 2 /*SOCK_DGRAM*/, 0, (u64)sv) != 0 ||
        sc4(kSysSendto, (u64)sv[0], (u64) "0123456789", 10, 0) != 10)
        return 7;
    struct
    {
        void* base;
        u64 len;
    } iov = {got, 4};
    struct kmsghdr msg = {0, 0, 0, &iov, 1, 0, 0, 0x7fff, 0};
    if (sc4(kSysRecvmsg, (u64)sv[1], (u64)&msg, 0x20 /*MSG_TRUNC*/, 0) != 10)
        return 8;
    return msg.flags == 0x20 ? 0 : 9;
}

static void count_hit(int sig)
{
    (void)sig;
    ++g_hits;
}

static i64 alarm_in_50_ms(void)
{
    struct
    {
        i64 interval_sec, interval_usec, sec, usec;
    } timer = {0, 0, 0, 50000};
    return sc4(kSysSetitimer, 0 /*ITIMER_REAL*/, (u64)&timer, 0, 0);
}

// signal(7): a handler ends a sleeping receive, which returns what it has or
// -EINTR; with SA_RESTART the receive goes on after the handler.
static int recv_signal_probe(void)
{
    enum
    {
        kSigAlrm = 14,
        kSaRestart = 0x10000000,
    };
    int sv[2];
    char got[4] = {0, 0, 0, 0};
    if (sc4(kSysSocketpair, 1 /*AF_UNIX*/, 1 /*SOCK_STREAM*/, 0, (u64)sv) != 0 ||
        set_handler(kSigAlrm, count_hit, 0) != 0)
        return 1;
    if (alarm_in_50_ms() != 0 || sc4(kSysRecvfrom, (u64)sv[1], (u64)got, 4, 0) != -4 /*EINTR*/)
        return 2;
    if (g_hits != 1)
        return 3;
    if (sc4(kSysSendto, (u64)sv[0], (u64) "ab", 2, 0) != 2 || alarm_in_50_ms() != 0)
        return 4;
    if (sc4(kSysRecvfrom, (u64)sv[1], (u64)got, 4, 0x100 /*MSG_WAITALL*/) != 2 || got[1] != 'b' || g_hits != 2)
        return 5;

    if (set_handler(kSigAlrm, count_hit, kSaRestart) != 0)
        return 6;
    const i64 pid = sc1(kSysFork, 0);
    if (pid == 0)
    {
        sleep_ms(300);
        die(sc4(kSysSendto, (u64)sv[0], (u64) "c", 1, 0) == 1 ? 0 : 1);
    }
    if (pid < 0 || alarm_in_50_ms() != 0)
        return 7;
    if (sc4(kSysRecvfrom, (u64)sv[1], (u64)got, 4, 0) != 1 || got[0] != 'c' || g_hits != 3)
        return 8;
    return join_child(pid) == 0 ? 0 : 9;
}

// The same for wait4, a futex and accept(). A signal without a handler ends the
// process in the middle of its accept().
static int wait_signal_probe(void)
{
    enum
    {
        kSigAlrm = 14,
        kSaRestart = 0x10000000,
        kFutexWaitPrivate = 0x80,
        // Use a probe-only port so the accept test can run alongside netd.
        kAcceptProbePortBe = 0x7145, // 17777
    };
    struct
    {
        unsigned short family, port_be;
        unsigned char addr[4];
        u64 zero;
    } local = {2 /*AF_INET*/, kAcceptProbePortBe, {127, 0, 0, 1}, 0};
    u32 word = 0;
    int status = 0;
    const i64 listener = sc4(kSysSocket, 2, 1 /*SOCK_STREAM*/, 0, 0);
    if (listener < 0 || sc4(kSysBind, (u64)listener, (u64)&local, 16, 0) != 0 ||
        sc4(kSysListen, (u64)listener, 1, 0, 0) != 0)
        return 1;
    i64 pid = sc1(kSysFork, 0);
    if (pid == 0)
    {
        alarm_in_50_ms();
        (void)sc4(kSysAccept, (u64)listener, 0, 0, 0);
        die(1);
    }
    if (pid < 0 || sc4(kSysWait4, (u64)pid, (u64)&status, 0, 0) != pid || status != kSigAlrm)
        return 2;

    pid = sc1(kSysFork, 0);
    if (pid == 0)
    {
        sleep_ms(600);
        die(0);
    }
    if (pid < 0 || set_handler(kSigAlrm, count_hit, 0) != 0)
        return 3;
    if (alarm_in_50_ms() != 0 || sc4(kSysWait4, (u64)pid, 0, 0, 0) != -4 /*EINTR*/ || g_hits != 1)
        return 4;
    if (alarm_in_50_ms() != 0 || sc4(kSysFutex, (u64)&word, kFutexWaitPrivate, 0, 0) != -4 || g_hits != 2)
        return 5;
    if (alarm_in_50_ms() != 0 || sc4(kSysAccept, (u64)listener, 0, 0, 0) != -4 || g_hits != 3)
        return 6;
    if (sc1(kSysClose, (u64)listener) != 0)
        return 9;
    if (set_handler(kSigAlrm, count_hit, kSaRestart) != 0 || alarm_in_50_ms() != 0)
        return 7;
    if (sc4(kSysWait4, (u64)pid, (u64)&status, 0, 0) != pid || status != 0 || g_hits != 4)
        return 8;
    return 0;
}

// ---- threads --------------------------------------------------------------

// A thread whose tid word the kernel sets and, at its end, zeroes. `spin`: it
// never ends by itself.
static i64 start_thread(void* stack_top, u32* tid_word, int spin)
{
    // CLONE_VM | FS | FILES | SIGHAND | THREAD | CHILD_CLEARTID | CHILD_SETTID
    const u64 flags = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x200000 | 0x1000000;
    i64 r;
    register u64 r10 __asm__("r10") = (u64)tid_word;
    register u64 r8 __asm__("r8") = 0;
    __asm__ volatile("syscall\n\t"
                     "test %%rax, %%rax\n\t"
                     "jnz 2f\n\t"
                     "1: test %%ebx, %%ebx\n\t"
                     "pause\n\t"
                     "jnz 1b\n\t"
                     "mov $60, %%eax\n\t"
                     "xor %%edi, %%edi\n\t"
                     "syscall\n\t"
                     "ud2\n\t"
                     "2:\n\t"
                     : "=a"(r)
                     : "a"(56L /*clone*/), "D"(flags), "S"(stack_top), "d"(0L), "r"(r10), "r"(r8), "b"(spin)
                     : "rcx", "r11", "memory");
    return r;
}

static int clear_tid_probe(void)
{
    enum
    {
        kThreads = 9
    };
    static unsigned char stack[4096] __attribute__((aligned(16)));
    static volatile u32 words[kThreads];
    // 72 threads that never exit but are ended by exit_group. They only spin,
    // so they can share the stack.
    for (int i = 0; i < 8; ++i)
    {
        const i64 pid = sc1(kSysFork, 0);
        if (pid == 0)
        {
            for (int t = 0; t < kThreads; ++t)
            {
                if (start_thread(stack + sizeof(stack), (u32*)&words[t], 1) <= 0)
                    die(1);
                for (int tries = 0; words[t] == 0 && tries < 500; ++tries)
                    sleep_ms(1);
                if (words[t] == 0)
                    die(2);
            }
            die(0);
        }
        if (pid < 0 || join_child(pid) != 0)
            return 1;
    }
    volatile u32* const word = &words[0];
    // A thread can still be joined.
    *word = 1;
    if (start_thread(stack + sizeof(stack), (u32*)word, 0) <= 0)
        return 2;
    struct
    {
        i64 sec, nsec;
    } timeout = {2, 0};
    for (int tries = 0; tries < 5; ++tries)
    {
        const u32 seen = *word;
        if (seen == 0)
            return 0;
        sc4(kSysFutex, (u64)word, 0 /*FUTEX_WAIT*/, seen, (u64)&timeout);
    }
    return *word == 0 ? 0 : 3;
}

// A thread that runs `body` and ends.
static i64 start_thread_at(void* stack_top, void (*body)(void))
{
    // CLONE_VM | FS | FILES | SIGHAND | THREAD
    const u64 flags = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000;
    i64 r;
    register u64 r10 __asm__("r10") = 0;
    register u64 r8 __asm__("r8") = 0;
    __asm__ volatile("syscall\n\t"
                     "test %%rax, %%rax\n\t"
                     "jnz 2f\n\t"
                     "call *%%rbx\n\t"
                     "mov $60, %%eax\n\t"
                     "xor %%edi, %%edi\n\t"
                     "syscall\n\t"
                     "ud2\n\t"
                     "2:\n\t"
                     : "=a"(r)
                     : "a"(56L /*clone*/), "D"(flags), "S"(stack_top), "d"(0L), "r"(r10), "r"(r8), "b"(body)
                     : "rcx", "r11", "memory");
    return r;
}

static volatile u32 g_never_posted;
static volatile i64 g_sibling_result;

static void sibling_waits(void)
{
    g_sibling_result = sc4(kSysFutex, (u64)&g_never_posted, 0x80 /*FUTEX_WAIT_PRIVATE*/, 0, 0);
}

// One signal for a process with two sleeping threads: the thread that runs the
// handler gets -EINTR, the other one sleeps on. On a slow machine the signal
// can come before both sleep and then ends neither call; that round proves
// nothing and is played again.
static int sibling_signal_probe(void)
{
    static unsigned char stack[32768] __attribute__((aligned(16)));
    g_sibling_result = 99;
    if (set_handler(14 /*SIGALRM*/, count_hit, 0) != 0)
        return 1;
    if (start_thread_at(stack + sizeof(stack), sibling_waits) <= 0)
        return 2;
    for (int round = 1; round <= 8; ++round)
    {
        const i64 pid = sc1(kSysFork, 0);
        if (pid == 0)
        {
            sleep_ms(500);
            die(0);
        }
        if (pid < 0)
            return 1;
        sleep_ms(50);
        if (alarm_in_50_ms() != 0)
            return 3;
        const i64 waited = sc4(kSysWait4, (u64)pid, 0, 0, 0);
        if (waited != -4 && waited != pid)
            return 6;
        for (int i = 0; i < 40 && g_hits < round; ++i)
            sleep_ms(50);
        sleep_ms(200); // time for a second, wrong -EINTR to show
        if (g_hits != round)
            return 4;
        if (waited == -4)
            return g_sibling_result == 99 ? 0 : 5;
        if (g_sibling_result != 99)
            return g_sibling_result == -4 ? 0 : 7;
    }
    return 8;
}

// ---- runner ---------------------------------------------------------------

static void say(const char* name, const char* verdict, int step)
{
    char line[96];
    int n = 0;
    for (const char* s = "[synproc] "; *s; ++s)
        line[n++] = *s;
    for (; *name && n < 60; ++name)
        line[n++] = *name;
    line[n++] = ' ';
    for (; *verdict; ++verdict)
        line[n++] = *verdict;
    if (step != 0)
    {
        line[n++] = ' ';
        line[n++] = step > 0 && step < 10 ? (char)('0' + step) : '?';
    }
    line[n++] = '\n';
    sc4(kSysWrite, 1, (u64)line, (u64)n, 0);
}

static void run(const char* name, int (*probe)(void))
{
    const i64 pid = sc1(kSysFork, 0);
    if (pid == 0)
        die(probe());
    const int code = pid < 0 ? -1 : join_child(pid);
    say(name, code == 0 ? "PASS" : "FAIL", code);
}

__attribute__((used)) static void synproc_main(void)
{
    run("shared-memory", shared_memory_probe);
    run("shared-futex", shared_futex_probe);
    run("memfd-protect", memfd_protect_probe);
    run("big-munmap", big_munmap_probe);
    run("brk-shrink", brk_probe);
    run("siglongjmp", siglongjmp_probe);
    run("fork-in-handler", fork_in_handler_probe);
    run("sigchld-ignore", sigchld_ignore_probe);
    run("recv-flags", recv_flags_probe);
    run("recv-signal", recv_signal_probe);
    run("wait-signal", wait_signal_probe);
    run("sibling-signal", sibling_signal_probe);
    run("scm-rights-cycle", scm_rights_probe);
    run("clear-tid", clear_tid_probe);
    die(0);
}

// The kernel enters with rsp 16-aligned and no return address.
__attribute__((naked, noreturn)) void _start(void)
{
    __asm__("xor %ebp, %ebp\n\tand $-16, %rsp\n\tcall synproc_main\n\tud2");
}
