// Linux-ABI runtime probe of the user VA ceiling (deep-pass w3s-a1, DP-18).
//
// The last canonical page 0x7FFFFFFFF000..0x7FFFFFFFFFFF is never user
// mappable (kernel/mm/uaccess_bounds.h, Linux TASK_SIZE_MAX). Before that
// ceiling existed, a process could map it, put `syscall` at 0x7FFFFFFFFFFE,
// and the return stub would iretq to RCX = 0x800000000000: a CPL0 #GP that
// any user could turn into a kernel crash. This probe checks the ceiling
// from ring 3 through the real Linux syscalls:
//
//   1. mmap MAP_FIXED of the reserved page            -> -ENOMEM
//   2. mmap MAP_FIXED straddling the ceiling          -> -ENOMEM
//   3. mmap with the reserved page as a hint          -> a mapping below it
//   4. mremap MREMAP_FIXED onto the reserved page     -> -EINVAL
//   5. the last usable page maps (temporal-W^X JIT page, RW then RX)
//   6. `syscall` (kill self, SIGUSR1) in the last two bytes of that page:
//      the handler's ucontext must show RIP = 0x7FFFFFFFF000, the canonical
//      address right after the instruction. The handler resumes elsewhere.
//
// All passing prints `[smoke] top-page-syscall OK`. Then, deliberately and
// last, a plain getpid `syscall` from the same spot falls through to
// 0x7FFFFFFFF000: a ring-3 #PF on an unmapped page, so the kernel kills this
// task with exactly one `[task-kill]` (DuetOS delivers no SIGSEGV for a
// plain ring-3 #PF). tools/test/top-page-verdict.py accepts that one kill
// only after the announcement line below and only for this rip/cr2; any
// other fault fails the boot.
//
// Spawned only with the boot cmdline `va_probe=top-page`
// (kernel/arch/x86_64/va_ceiling_probe.cpp), with kCapSerialConsole and
// kCapJitCode plus a per-process temporal-W^X opt-in. No libc, no crt.
typedef unsigned long long u64;
typedef long long i64;

enum
{
    kSysWrite = 1,
    kSysMmap = 9,
    kSysMprotect = 10,
    kSysMunmap = 11,
    kSysRtSigaction = 13,
    kSysRtSigreturn = 15,
    kSysMremap = 25,
    kSysGetpid = 39,
    kSysKill = 62,
    kSysExitGroup = 231,
};

#define TP_ENOMEM 12
#define TP_EINVAL 22
#define TP_PROT_READ 0x1ULL
#define TP_PROT_WRITE 0x2ULL
#define TP_PROT_EXEC 0x4ULL
#define TP_MAP_PRIVATE 0x02ULL
#define TP_MAP_FIXED 0x10ULL
#define TP_MAP_ANON 0x20ULL
#define TP_MAP_JIT 0x0800ULL
#define TP_MREMAP_MAYMOVE 0x1ULL
#define TP_MREMAP_FIXED 0x2ULL
#define TP_SA_SIGINFO 0x00000004ULL
#define TP_SA_RESTORER 0x04000000ULL
#define TP_SIGUSR1 10

#define TP_PAGE 0x1000ULL
#define TP_CEILING 0x00007FFFFFFFF000ULL   // first never-mappable user address
#define TP_LAST_PAGE 0x00007FFFFFFFE000ULL // last mappable user page
#define TP_SYSCALL_VA (TP_CEILING - 2)     // `syscall` (0F 05) ends exactly at the ceiling

// Linux x86_64 ucontext_t: uc_mcontext starts at byte 40; gregs are
// r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip (u64 each).
#define TP_UC_RAX_INDEX ((40 + 13 * 8) / 8)
#define TP_UC_RIP_INDEX ((40 + 16 * 8) / 8)

// clang may emit calls to these for aggregate initialisation even under
// -fno-builtin; keep the freestanding link self-contained.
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

static inline i64 sc1(long nr, u64 a1)
{
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return r;
}
static inline i64 sc2(long nr, u64 a1, u64 a2)
{
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return r;
}
static inline i64 sc3(long nr, u64 a1, u64 a2, u64 a3)
{
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}
static inline i64 sc4(long nr, u64 a1, u64 a2, u64 a3, u64 a4)
{
    i64 r;
    register u64 r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
static inline i64 sc5(long nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5)
{
    i64 r;
    register u64 r10 __asm__("r10") = a4;
    register u64 r8 __asm__("r8") = a5;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return r;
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

// One line per write(2): the kernel emits each write as one serial chunk,
// so build the whole line first.
static char g_line[160];
static unsigned g_len;

static void line_str(const char* s)
{
    while (*s != 0 && g_len < sizeof(g_line) - 1)
        g_line[g_len++] = *s++;
}
static void line_hex(u64 v)
{
    static const char kDigits[] = "0123456789abcdef";
    char tmp[16];
    int n = 0;
    do
    {
        tmp[n++] = kDigits[v & 0xF];
        v >>= 4;
    } while (v != 0 && n < 16);
    line_str("0x");
    while (n > 0 && g_len < sizeof(g_line) - 1)
        g_line[g_len++] = tmp[--n];
}
static void line_flush(void)
{
    if (g_len < sizeof(g_line))
        g_line[g_len++] = '\n';
    sc3(kSysWrite, 1, (u64)g_line, g_len);
    g_len = 0;
}

static int g_failures;

static void check(const char* name, int ok, i64 got)
{
    // "] FAIL " is a forbidden boot-verdict signature: a failed check fails
    // the boot on its own, whatever the smoke script greps for.
    line_str(ok ? "[top-page-probe] ok " : "[top-page-probe] FAIL ");
    line_str(name);
    line_str(" rc=");
    line_hex((u64)got);
    line_flush();
    if (!ok)
        ++g_failures;
}

// tp_top_call(nr, a0, a1, target): saves the callee-saved registers and the
// stack pointer, loads rax = nr, rdi = a0, rsi = a1 and jumps to `target`,
// where a lone `syscall` sits in the last two bytes below the ceiling.
// tp_resume is where the SIGUSR1 handler sends execution back.
extern i64 tp_top_call(u64 nr, u64 a0, u64 a1, u64 target);
extern char tp_resume[];
extern char tp_restorer[];
u64 g_tp_saved_rsp;

__asm__(".text\n"
        ".globl tp_top_call\n"
        "tp_top_call:\n"
        "    push %rbx\n"
        "    push %rbp\n"
        "    push %r12\n"
        "    push %r13\n"
        "    push %r14\n"
        "    push %r15\n"
        "    mov %rsp, g_tp_saved_rsp(%rip)\n"
        "    mov %rdi, %rax\n"
        "    mov %rsi, %rdi\n"
        "    mov %rdx, %rsi\n"
        "    jmp *%rcx\n"
        ".globl tp_resume\n"
        "tp_resume:\n"
        "    mov g_tp_saved_rsp(%rip), %rsp\n"
        "    pop %r15\n"
        "    pop %r14\n"
        "    pop %r13\n"
        "    pop %r12\n"
        "    pop %rbp\n"
        "    pop %rbx\n"
        "    ret\n"
        ".globl tp_restorer\n"
        "tp_restorer:\n"
        "    mov $15, %eax\n"
        "    syscall\n"
        "    ud2\n");

static volatile u64 g_seen_signo;
static volatile u64 g_seen_rip;
static volatile u64 g_seen_rax;

static void on_sigusr1(int signo, void* info, void* ucv)
{
    (void)info;
    u64* uc = (u64*)ucv;
    g_seen_signo = (u64)signo;
    g_seen_rip = uc[TP_UC_RIP_INDEX];
    g_seen_rax = uc[TP_UC_RAX_INDEX];
    // Resume in tp_resume instead of at the ceiling: rt_sigreturn reloads
    // RIP from the ucontext, and tp_resume restores the saved stack.
    uc[TP_UC_RIP_INDEX] = (u64)tp_resume;
}

static void exit_group(u64 code)
{
    sc1(kSysExitGroup, code);
    for (;;)
        __asm__ volatile("ud2");
}

void _start(void)
{
    line_str("[top-page-probe] start ceiling=");
    line_hex(TP_CEILING);
    line_flush();

    const u64 anon = TP_MAP_PRIVATE | TP_MAP_ANON;

    // 1. The reserved page itself.
    i64 r = sc6(kSysMmap, TP_CEILING, TP_PAGE, TP_PROT_READ | TP_PROT_WRITE, anon | TP_MAP_FIXED, (u64)-1, 0);
    check("mmap-fixed-reserved-page", r == -TP_ENOMEM, r);

    // 2. A span that starts on the last usable page and crosses the ceiling.
    r = sc6(kSysMmap, TP_LAST_PAGE, 2 * TP_PAGE, TP_PROT_READ | TP_PROT_WRITE, anon | TP_MAP_FIXED, (u64)-1, 0);
    check("mmap-fixed-straddle", r == -TP_ENOMEM, r);

    // 3. A hint is only a hint: the mapping must land wholly below the ceiling.
    const i64 hinted = sc6(kSysMmap, TP_CEILING, TP_PAGE, TP_PROT_READ | TP_PROT_WRITE, anon, (u64)-1, 0);
    check("mmap-hint-below-ceiling",
          hinted > 0 && ((u64)hinted & (TP_PAGE - 1)) == 0 && (u64)hinted <= TP_CEILING - TP_PAGE, hinted);

    // 4. mremap cannot move a mapping onto the reserved page.
    if (hinted > 0)
    {
        r = sc5(kSysMremap, (u64)hinted, TP_PAGE, TP_PAGE, TP_MREMAP_MAYMOVE | TP_MREMAP_FIXED, TP_CEILING);
        check("mremap-fixed-reserved-page", r == -TP_EINVAL, r);
        r = sc2(kSysMunmap, (u64)hinted, TP_PAGE);
        check("munmap-hinted", r == 0, r);
    }

    // 5. The last usable page maps. Code there must come from a JIT page:
    //    sticky W^X refuses RW -> RX on an ordinary page.
    r = sc6(kSysMmap, TP_LAST_PAGE, TP_PAGE, TP_PROT_READ | TP_PROT_WRITE, anon | TP_MAP_FIXED | TP_MAP_JIT, (u64)-1,
            0);
    check("mmap-fixed-last-usable-page", r == (i64)TP_LAST_PAGE, r);
    if (r != (i64)TP_LAST_PAGE)
    {
        line_str("[top-page-probe] FAIL cannot map the last usable page; summary skipped");
        line_flush();
        exit_group(1);
    }
    unsigned char* page = (unsigned char*)TP_LAST_PAGE;
    for (u64 i = 0; i < TP_PAGE; ++i)
        page[i] = 0xCC; // int3 everywhere but the syscall
    page[TP_PAGE - 2] = 0x0F;
    page[TP_PAGE - 1] = 0x05;
    r = sc3(kSysMprotect, TP_LAST_PAGE, TP_PAGE, TP_PROT_READ | TP_PROT_EXEC);
    check("mprotect-last-page-rx", r == 0, r);

    // 6. A syscall ending exactly at the ceiling. kill(self, SIGUSR1) makes
    //    the kernel deliver the signal on that syscall's return, so the
    //    handler sees the return RIP the CPU produced.
    u64 act[4];
    act[0] = (u64)on_sigusr1;
    act[1] = TP_SA_SIGINFO | TP_SA_RESTORER;
    act[2] = (u64)tp_restorer;
    act[3] = 0;
    r = sc4(kSysRtSigaction, TP_SIGUSR1, (u64)act, 0, 8);
    check("rt_sigaction-sigusr1", r == 0, r);
    const i64 pid = sc1(kSysGetpid, 0);
    if (r == 0 && g_failures == 0)
    {
        (void)tp_top_call(kSysKill, (u64)pid, TP_SIGUSR1, TP_SYSCALL_VA);
    }
    check("syscall-at-ceiling-signal", g_seen_signo == TP_SIGUSR1, (i64)g_seen_signo);
    check("syscall-at-ceiling-return-rip", g_seen_rip == TP_CEILING, (i64)g_seen_rip);
    check("syscall-at-ceiling-kill-rc", g_seen_rax == 0, (i64)g_seen_rax);

    if (g_failures != 0)
    {
        line_str("[top-page-probe] FAIL failures=");
        line_hex((u64)g_failures);
        line_flush();
        exit_group(1);
    }
    line_str("[smoke] top-page-syscall OK");
    line_flush();

    // 7. Last: the same syscall without a signal returns to 0x7FFFFFFFF000,
    //    a canonical but unmapped address. Expected: one ring-3 #PF there and
    //    a [task-kill] for this task; never a CPL0 fault.
    // No "#PF at" here: that text is itself a forbidden verifier signature.
    line_str("[top-page-probe] expect one ring-3 fault (unmapped fetch) va=");
    line_hex(TP_CEILING);
    line_str(" pid=");
    line_hex((u64)pid);
    line_flush();
    (void)tp_top_call(kSysGetpid, 0, 0, TP_SYSCALL_VA);

    line_str("[top-page-probe] FAIL fall-through returned");
    line_flush();
    exit_group(1);
}
