/*
 * kernel/arch/aarch64/hw/user/proctest/proctest.c
 *
 * /bin/proctest: the EL0 process-model test the kernel runs from
 * UserProcSelfTest (hw/user.cpp). Embedded into the kernel like /init.
 *
 *  1. threads: 4 thread_create workers + the main thread spin for ~60 ms
 *     each on a shared atomic counter (no yields: only the timer moves
 *     them), sampling getcpu; thread_join returns each worker's exit code;
 *     a second join of the same tid is -ESRCH, joining oneself -EDEADLK.
 *  2. fds: /tmp/log created, dup'd; both fds write at one shared offset.
 *  3. fork + execve: the child writes through the inherited fd, closes the
 *     dup, changes a global (must not show in the parent) and execs
 *     /bin/child with the fd number; /bin/child writes through the same
 *     description and exits 42; the parent's wait4 sees status 42 << 8.
 *  4. exit_group: a forked child starts a thread that spins at EL0 forever
 *     and calls exit_group(7): the spinner must be stopped (wait4 returns,
 *     status 7 << 8).
 *  5. a forked child faults: wait4(-1) reports it killed (status 9); then
 *     wait4 with no children left is -ECHILD.
 *  6. the file must read back "P1;P2;C1;X1;P3;".
 * Prints three lines and exits (exit_group) with a bitmask of the failed
 * checks; any failure adds the word FAIL to the last line.
 *
 * With argv[1] = "exec-race" (UserExecRaceSelfTest) it runs only this:
 * kRaceRounds times, fork a child that starts kRacers threads which exit
 * at once and retries execve("/bin/child", {"/bin/child", "race"}) while
 * it is -EBUSY, so the execve lands while the siblings are still leaving
 * their CPUs; /bin/child then exits 43. One line, exit_group(rounds that
 * did not end in status 43).
 */

#include "../lib/ulib.h"

enum
{
    kWorkers = 4,
    kWorkerStackBytes = 8192,
    kSpinMs = 60,
    kFailThreads = 1u << 0,
    kFailJoin = 1u << 1,
    kFailCounter = 1u << 2,
    kFailFd = 1u << 3,
    kFailExec = 1u << 4,
    kFailCow = 1u << 5,
    kFailGroup = 1u << 6,
    kFailKill = 1u << 7,
    kFailEchild = 1u << 8,
    kFailFile = 1u << 9,
    kRaceRounds = 24, /* keep in sync with kExecRaceRounds in hw/user.cpp */
    kRacers = 2,      /* keep in sync with kExecRaceRacers in hw/user.cpp */
    kRaceBusyMs = 2000,
    kEbusy = 16,
};

static volatile u64 g_counter;
static volatile u64 g_per[kWorkers + 1];
static volatile u32 g_mask[kWorkers + 1];
static volatile u64 g_cow = 1;
static volatile u64 g_spin;

static void spin_work(u32 idx)
{
    const u64 end = now_ms() + kSpinMs;
    u64 n = 0;
    u32 mask = 0;
    for (;;)
    {
        for (u32 k = 0; k < 256; ++k)
        {
            __atomic_fetch_add(&g_counter, 1u, __ATOMIC_RELAXED);
            ++n;
        }
        mask |= 1u << (u32)sys(kSysGetcpu, 0, 0, 0, 0);
        if (now_ms() >= end)
        {
            break;
        }
    }
    g_per[idx] = n;
    g_mask[idx] = mask;
}

static void worker(u64 idx)
{
    spin_work((u32)idx);
    (void)sys(kSysExit, (i64)(100 + idx), 0, 0, 0);
    for (;;)
    {
    }
}

static void spinner(u64 arg)
{
    (void)arg;
    for (;;)
    {
        __atomic_fetch_add(&g_spin, 1u, __ATOMIC_RELAXED);
    }
}

static i64 wait_for(i64 pid, u32* status)
{
    *status = 0xFFFFFFFFu;
    return sys(kSysWait4, pid, (i64)status, 0, 0);
}

static void child_exec(i64 fd, i64 fd2)
{
    g_cow = 1;
    (void)write_str(fd, "C1;");
    (void)sys(kSysClose, fd2, 0, 0, 0);
    char fdstr[4] = {(char)('0' + fd % 10), '\0', '\0', '\0'};
    const char* argv[4] = {"/bin/child", fdstr, "via-exec", (const char*)0};
    (void)sys(kSysExecve, (i64) "/bin/child", (i64)argv, 0, 0);
    (void)sys(kSysExit, 99, 0, 0, 0); /* execve failed */
}

static void child_group_exit(void)
{
    const i64 stack = sys(kSysMmap, 0, kWorkerStackBytes, kProtRead | kProtWrite, kMapPrivate | kMapAnonymous);
    if (stack > 0)
    {
        (void)sys(kSysThreadCreate, (i64)(u64)spinner, stack + kWorkerStackBytes, 0, 0);
    }
    const struct Timespec req = {0, 30000000};
    (void)sys(kSysNanosleep, (i64)&req, 0, 0, 0);
    (void)sys(kSysExitGroup, 7, 0, 0, 0);
}

static void racer(u64 arg)
{
    (void)arg;
    (void)sys(kSysExit, 0, 0, 0, 0);
    for (;;)
    {
    }
}

static void exec_race_child(void)
{
    const i64 stacks =
        sys(kSysMmap, 0, kRacers * kWorkerStackBytes, kProtRead | kProtWrite, kMapPrivate | kMapAnonymous);
    if (stacks <= 0)
    {
        (void)sys(kSysExit, 96, 0, 0, 0);
    }
    for (u32 i = 0; i < kRacers; ++i)
    {
        if (sys(kSysThreadCreate, (i64)(u64)racer, stacks + (i64)(i + 1) * kWorkerStackBytes, i, 0) <= 0)
        {
            (void)sys(kSysExit, 95, 0, 0, 0);
        }
    }
    const char* argv[3] = {"/bin/child", "race", (const char*)0};
    const u64 end = now_ms() + kRaceBusyMs;
    /* Returns only on failure: -EBUSY until both racers are out. */
    while (sys(kSysExecve, (i64) "/bin/child", (i64)argv, 0, 0) == -kEbusy && now_ms() < end)
    {
    }
    (void)sys(kSysExit, 97, 0, 0, 0);
}

static void exec_race_main(void)
{
    u32 won = 0;
    for (u32 r = 0; r < kRaceRounds; ++r)
    {
        const i64 c = sys(kSysFork, 0, 0, 0, 0);
        if (c == 0)
        {
            exec_race_child();
        }
        u32 st = 0;
        if (c > 0 && wait_for(c, &st) == c && st == (43u << 8))
        {
            ++won;
        }
    }
    struct Line line = {{0}, 0};
    put(&line, "proctest exec-race: ");
    putd(&line, won);
    put(&line, "/");
    putd(&line, kRaceRounds);
    put(&line, " forked children execve'd /bin/child while ");
    putd(&line, kRacers);
    put(&line, " sibling threads exited, status 43");
    put(&line, won == kRaceRounds ? "" : " FAIL");
    flush(&line);
    (void)sys(kSysExitGroup, (i64)(kRaceRounds - won), 0, 0, 0);
    for (;;)
    {
    }
}

void init_main(u64* sp)
{
    if (sp[0] == 2 && streq(((char**)(sp + 1))[1], "exec-race"))
    {
        exec_race_main();
    }
    u32 fails = 0;
    struct Line line = {{0}, 0};

    /* 1. threads */
    const i64 stacks =
        sys(kSysMmap, 0, kWorkers * kWorkerStackBytes, kProtRead | kProtWrite, kMapPrivate | kMapAnonymous);
    i64 tids[kWorkers] = {0, 0, 0, 0};
    if (stacks <= 0)
    {
        fails |= kFailThreads;
    }
    else
    {
        for (u32 i = 0; i < kWorkers; ++i)
        {
            tids[i] = sys(kSysThreadCreate, (i64)(u64)worker, stacks + (i64)(i + 1) * kWorkerStackBytes, i, 0);
            if (tids[i] <= 0)
            {
                fails |= kFailThreads;
            }
        }
    }
    spin_work(kWorkers);
    u32 joined = 0;
    for (u32 i = 0; i < kWorkers; ++i)
    {
        if (tids[i] > 0 && sys(kSysThreadJoin, tids[i], 0, 0, 0) == (i64)(100 + i))
        {
            ++joined;
        }
    }
    if (joined != kWorkers || sys(kSysThreadJoin, tids[0], 0, 0, 0) != -kEsrch ||
        sys(kSysThreadJoin, sys(kSysGettid, 0, 0, 0, 0), 0, 0, 0) != -kEdeadlk)
    {
        fails |= kFailJoin;
    }
    u64 sum = 0;
    u32 mask = 0;
    for (u32 i = 0; i <= kWorkers; ++i)
    {
        sum += g_per[i];
        mask |= g_mask[i];
    }
    if (sum == 0 || sum != g_counter)
    {
        fails |= kFailCounter;
    }
    put(&line, "proctest threads: ");
    putd(&line, kWorkers + 1);
    put(&line, " EL0 threads, shared atomic counter ");
    putd(&line, g_counter);
    put(&line, (fails & kFailCounter) == 0 ? " = sum of per-thread counts" : " != sum of per-thread counts");
    put(&line, ", getcpu mask ");
    puthex(&line, mask);
    put(&line, ", thread_join codes 100-103 ");
    put(&line, (fails & kFailJoin) == 0 ? "ok" : "WRONG");
    flush(&line);

    /* 2. fds */
    const i64 fd = sys(kSysOpen, (i64) "/tmp/log", kOCreat | kORdWr | kOTrunc, 0, 0);
    const i64 fd2 = (fd >= 3) ? sys(kSysDup, fd, 0, 0, 0) : -1;
    if (fd < 3 || fd > 9 || fd2 < 3 || fd2 == fd || write_str(fd, "P1;") != 3 || write_str(fd2, "P2;") != 3)
    {
        fails |= kFailFd;
    }

    /* 3. fork + execve */
    g_cow = 7777;
    u32 st = 0;
    const i64 c1 = sys(kSysFork, 0, 0, 0, 0);
    if (c1 == 0)
    {
        child_exec(fd, fd2);
    }
    const i64 w1 = wait_for(c1, &st);
    const u32 st1 = st;
    if (c1 <= 0 || w1 != c1 || st1 != (42u << 8))
    {
        fails |= kFailExec;
    }
    if (g_cow != 7777)
    {
        fails |= kFailCow;
    }
    if (write_str(fd2, "P3;") != 3)
    {
        fails |= kFailFd;
    }

    /* 4. exit_group of a multithreaded child */
    const i64 c2 = sys(kSysFork, 0, 0, 0, 0);
    if (c2 == 0)
    {
        child_group_exit();
    }
    const i64 w2 = wait_for(c2, &st);
    const u32 st2 = st;
    if (c2 <= 0 || w2 != c2 || st2 != (7u << 8))
    {
        fails |= kFailGroup;
    }

    /* 5. a child killed by a fault, then no children left */
    const i64 c3 = sys(kSysFork, 0, 0, 0, 0);
    if (c3 == 0)
    {
        *(volatile u64*)8 = 1; /* below the user window: data abort */
        (void)sys(kSysExit, 98, 0, 0, 0);
    }
    const i64 w3 = wait_for(-1, &st);
    const u32 st3 = st;
    if (c3 <= 0 || w3 != c3 || st3 != 9u)
    {
        fails |= kFailKill;
    }
    if (sys(kSysWait4, -1, 0, 0, 0) != -kEchild)
    {
        fails |= kFailEchild;
    }
    put(&line, "proctest fork/exec/wait: exec'd child status ");
    putd(&line, st1 >> 8);
    put(&line, ", exit_group child status ");
    putd(&line, st2 >> 8);
    put(&line, " (its spinning thread stopped), killed child status ");
    putd(&line, st3);
    put(&line, (fails & kFailEchild) == 0 ? ", wait4 without children -ECHILD" : ", wait4 without children WRONG");
    put(&line, (fails & kFailCow) == 0 ? ", fork copy isolated" : ", fork copy SHARED");
    flush(&line);

    /* 6. what reached the file */
    char buf[64];
    i64 got = -1;
    const i64 rfd = sys(kSysOpen, (i64) "/tmp/log", kORdOnly, 0, 0);
    if (rfd >= 0)
    {
        got = sys(kSysRead, rfd, (i64)buf, (i64)sizeof(buf) - 1, 0);
        (void)sys(kSysClose, rfd, 0, 0, 0);
    }
    buf[(got > 0) ? got : 0] = '\0';
    if (!streq(buf, "P1;P2;C1;X1;P3;"))
    {
        fails |= kFailFile;
    }
    if (sys(kSysClose, fd, 0, 0, 0) != 0 || sys(kSysClose, fd2, 0, 0, 0) != 0)
    {
        fails |= kFailFd;
    }
    put(&line, "proctest fds: /tmp/log = \"");
    put(&line, buf);
    put(&line, "\" (dup, fork and execve share one offset) fails=");
    putd(&line, fails);
    put(&line, fails == 0 ? "" : " FAIL");
    flush(&line);
    (void)sys(kSysExitGroup, (i64)fails, 0, 0, 0);
    for (;;)
    {
    }
}
