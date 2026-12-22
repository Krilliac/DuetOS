// Linux-ABI FS-mutation exerciser. No libc — all inline asm.
// Sister of synxtest (which is sandboxed caps=<none>); synfs runs
// with kCapFsRead + kCapFsWrite so each mutation actually reaches
// the filesystem instead of bouncing off the sandbox cap gate.
//
// Each test prints `[fs] <name> rc=<rc>` so the boot log carries
// a per-syscall verdict. Path lifecycle is self-cleaning where it
// can be: a successful mkdir is followed by an rmdir; a creat is
// followed by an unlink. If something earlier in the test leaves a
// stale file, later tests log -EEXIST / -ENOENT but keep running.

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

static void write_cstr(const char* s)
{
    unsigned n = 0;
    while (s[n])
        ++n;
    sc3(1 /*write*/, 1, (u64)s, n);
}
#define TAG(s) write_cstr(s)

// Build "[fs] <label> rc=<v>\n" in one buffer and write it atomically.
// Doing it as a single sc3(write) keeps the line uninterrupted by
// kernel logs that fire on a per-syscall basis. Building +
// reporting in TAG() then FMTI() like synxtest does is fine for
// human reading, but mid-line interleaving with kernel logs makes
// the rc invisible in greps. Synfs takes a strict "compute first,
// print whole line" stance.
static char fsbuf[128];
static void report_rc(const char* label, i64 v)
{
    int i = 0;
    fsbuf[i++] = '[';
    fsbuf[i++] = 'f';
    fsbuf[i++] = 's';
    fsbuf[i++] = ']';
    fsbuf[i++] = ' ';
    while (*label && i < (int)sizeof(fsbuf) - 16)
        fsbuf[i++] = *label++;
    fsbuf[i++] = ' ';
    fsbuf[i++] = 'r';
    fsbuf[i++] = 'c';
    fsbuf[i++] = '=';
    int neg = 0;
    if (v < 0)
    {
        neg = 1;
        v = -v;
    }
    if (v == 0)
        fsbuf[i++] = '0';
    else
    {
        char tmp[20];
        int j = 0;
        while (v > 0)
        {
            tmp[j++] = '0' + (int)(v % 10);
            v /= 10;
        }
        if (neg)
            fsbuf[i++] = '-';
        while (j > 0)
            fsbuf[i++] = tmp[--j];
    }
    fsbuf[i++] = '\n';
    sc3(1, 1, (u64)fsbuf, i);
}

// st_mode of a 144-byte x86_64 struct stat (offset 24), or 0 when the
// stat / fstat call failed.
static unsigned stat_mode(const char* path)
{
    unsigned char st[144];
    memset(st, 0, sizeof(st));
    if (sc2(4 /*stat*/, (u64)path, (u64)st) != 0)
        return 0;
    return (unsigned)st[24] | ((unsigned)st[25] << 8) | ((unsigned)st[26] << 16) | ((unsigned)st[27] << 24);
}
static unsigned fstat_mode(i64 fd)
{
    unsigned char st[144];
    memset(st, 0, sizeof(st));
    if (sc2(5 /*fstat*/, (u64)fd, (u64)st) != 0)
        return 0;
    return (unsigned)st[24] | ((unsigned)st[25] << 8) | ((unsigned)st[26] << 16) | ((unsigned)st[27] << 24);
}

// Append "<label>=<4 octal digits of v & 07777>" to fsbuf at *i.
static void put_oct(int* i, const char* label, unsigned v)
{
    while (*label)
        fsbuf[(*i)++] = *label++;
    fsbuf[(*i)++] = '=';
    for (int shift = 9; shift >= 0; shift -= 3)
        fsbuf[(*i)++] = (char)('0' + ((v >> shift) & 7));
}

// DuetFS stores POSIX modes (owner decision 2026-12-13): open(O_CREAT, 0767)
// stores 0745 (umask 022), fchmod and chmod store their modes, and fstat /
// stat report them as regular files; mkdir(0750) stores 0750 & ~022 and a
// directory stat reports a chmod; mknod(S_IFREG | 0640) stores 0640. One
// grep-able verdict line, counted by tools/test/boot-log-analyze.sh as a
// self-test PASS / FAIL.
static void duetfs_mode_probe(void)
{
    const char* path = "/duetfs/synfs-mode";
    sc1(87 /*unlink*/, (u64)path); // stale copy from an interrupted run
    i64 fd = sc6(257, (u64)-100, (u64)path, 0xC1 /*O_WRONLY|O_CREAT|O_EXCL*/, 0767, 0, 0);
    report_rc("openat(/duetfs/synfs-mode,O_CREAT|O_EXCL,0767)", fd);
    unsigned created = 0, after_fchmod = 0, after_chmod = 0;
    i64 chmod_rc = -1;
    if (fd >= 0)
    {
        created = fstat_mode(fd);
        report_rc("fchmod(/duetfs/synfs-mode,0700)", sc2(91, fd, 0700));
        after_fchmod = fstat_mode(fd);
        chmod_rc = sc2(90, (u64)path, 0755);
        report_rc("chmod(/duetfs/synfs-mode,0755)", chmod_rc);
        after_chmod = stat_mode(path);
        sc1(3, fd);
        report_rc("unlink(/duetfs/synfs-mode)", sc1(87, (u64)path));
    }

    // Directory: mkdir stores mode & 01777 & ~umask; stat of the directory
    // reports the stored mode, before and after a chmod.
    const char* dir = "/duetfs/synfs-mdir";
    sc1(84 /*rmdir*/, (u64)dir);
    const i64 mkdir_rc = sc2(83 /*mkdir*/, (u64)dir, 0750);
    report_rc("mkdir(/duetfs/synfs-mdir,0750)", mkdir_rc);
    unsigned dir_created = 0, dir_after_chmod = 0;
    i64 dir_chmod_rc = -1;
    if (mkdir_rc == 0)
    {
        dir_created = stat_mode(dir);
        dir_chmod_rc = sc2(90, (u64)dir, 0711);
        report_rc("chmod(/duetfs/synfs-mdir,0711)", dir_chmod_rc);
        dir_after_chmod = stat_mode(dir);
        report_rc("rmdir(/duetfs/synfs-mdir)", sc1(84, (u64)dir));
    }

    // mknod of a regular file stores its permission bits (0640 & ~022).
    const char* nod = "/duetfs/synfs-mnod";
    sc1(87, (u64)nod);
    const i64 mknod_rc = sc3(133 /*mknod*/, (u64)nod, 0100640 /*S_IFREG|0640*/, 0);
    report_rc("mknod(/duetfs/synfs-mnod,S_IFREG|0640)", mknod_rc);
    unsigned nod_mode = 0;
    if (mknod_rc == 0)
    {
        nod_mode = stat_mode(nod);
        report_rc("unlink(/duetfs/synfs-mnod)", sc1(87, (u64)nod));
    }

    const int ok = fd >= 0 && created == 0100745 && after_fchmod == 0100700 && chmod_rc == 0 &&
                   after_chmod == 0100755 && mkdir_rc == 0 && dir_created == 040750 && dir_chmod_rc == 0 &&
                   dir_after_chmod == 040711 && mknod_rc == 0 && nod_mode == 0100640;
    const char* head = ok ? "[duetfs-mode-selftest] PASS (" : "[duetfs-mode-selftest] FAIL (";
    int i = 0;
    while (*head)
        fsbuf[i++] = *head++;
    put_oct(&i, "create", created);
    fsbuf[i++] = ' ';
    put_oct(&i, "fchmod", after_fchmod);
    fsbuf[i++] = ' ';
    put_oct(&i, "chmod+stat", after_chmod);
    fsbuf[i++] = ' ';
    put_oct(&i, "mkdir", dir_created);
    fsbuf[i++] = ' ';
    put_oct(&i, "dirchmod+stat", dir_after_chmod);
    fsbuf[i++] = ' ';
    put_oct(&i, "mknod", nod_mode);
    fsbuf[i++] = ')';
    fsbuf[i++] = '\n';
    sc3(1, 1, (u64)fsbuf, i);
}

void _start(void)
{
    TAG("[fs] start\n");

    // === access() ===
    report_rc("access(HELLO.TXT,F_OK)", sc2(21, (u64) "HELLO.TXT", 0));
    report_rc("access(HELLO.TXT,R_OK)", sc2(21, (u64) "HELLO.TXT", 4));
    report_rc("access(HELLO.TXT,W_OK)", sc2(21, (u64) "HELLO.TXT", 2));
    report_rc("access(NOPE,F_OK)", sc2(21, (u64) "NOPE.QQQ", 0));

    // === statfs / fstatfs ===
    {
        char sfsbuf[120] = {0};
        report_rc("statfs(HELLO.TXT)", sc2(137, (u64) "HELLO.TXT", (u64)sfsbuf));
    }
    {
        i64 fd = sc3(2, (u64) "HELLO.TXT", 0, 0);
        if (fd >= 0)
        {
            char sfsbuf[120] = {0};
            report_rc("fstatfs(HELLO.TXT)", sc2(138, fd, (u64)sfsbuf));
            sc1(3, fd);
        }
    }

    // === mkdir / rmdir round-trip ===
    report_rc("mkdir(SYNFSDIR)", sc2(83, (u64) "SYNFSDIR", 0755));
    report_rc("mkdir(SYNFSDIR,again)", sc2(83, (u64) "SYNFSDIR", 0755));
    report_rc("rmdir(SYNFSDIR)", sc1(84, (u64) "SYNFSDIR"));
    report_rc("rmdir(SYNFSDIR,again)", sc1(84, (u64) "SYNFSDIR"));

    // === openat(O_CREAT) + ftruncate / fchmod / fchown / fsync / fdatasync + close ===
    {
        i64 fd = sc6(257, (u64)-100, (u64) "SYNFS.TMP", 0x41 /*O_WRONLY|O_CREAT*/, 0644, 0, 0);
        report_rc("openat(SYNFS.TMP,O_CREAT)", fd);
        if (fd >= 0)
        {
            report_rc("write(SYNFS.TMP,11)", sc3(1, fd, (u64) "synfs-data\n", 11));
            report_rc("ftruncate(SYNFS.TMP,4)", sc2(77, fd, 4));
            report_rc("ftruncate(SYNFS.TMP,32)", sc2(77, fd, 32));
            report_rc("fchmod(SYNFS.TMP,0600)", sc2(91, fd, 0600));
            report_rc("fchown(SYNFS.TMP,0,0)", sc3(93, fd, 0, 0));
            report_rc("fsync(SYNFS.TMP)", sc1(74, fd));
            report_rc("fdatasync(SYNFS.TMP)", sc1(75, fd));
            sc1(3, fd);
        }
    }

    // === path-form metadata mutators ===
    report_rc("chmod(SYNFS.TMP,0644)", sc2(90, (u64) "SYNFS.TMP", 0644));
    report_rc("chown(SYNFS.TMP,0,0)", sc3(92, (u64) "SYNFS.TMP", 0, 0));
    report_rc("truncate(SYNFS.TMP,8)", sc2(76, (u64) "SYNFS.TMP", 8));

    // === DuetFS mode storage ===
    duetfs_mode_probe();

    // === utimensat ===
    {
        u64 times[4] = {0, 0x3fffffff /*UTIME_NOW*/, 0, 0x3fffffff};
        report_rc("utimensat(SYNFS.TMP)", sc6(280, (u64)-100, (u64) "SYNFS.TMP", (u64)times, 0, 0, 0));
    }

    // === rename / renameat2 ===
    report_rc("rename(SYNFS.TMP->SYNFS2.TMP)", sc2(82, (u64) "SYNFS.TMP", (u64) "SYNFS2.TMP"));
    report_rc("renameat2(SYNFS2->SYNFS3)",
              sc6(316, (u64)-100, (u64) "SYNFS2.TMP", (u64)-100, (u64) "SYNFS3.TMP", 0, 0));

    // === copy_file_range ===
    {
        i64 src = sc3(2, (u64) "SYNFS3.TMP", 0, 0);
        i64 dst = sc6(257, (u64)-100, (u64) "SYNFS.COPY", 0x41, 0644, 0, 0);
        report_rc("open(SYNFS3.TMP,r)", src);
        report_rc("open(SYNFS.COPY,w)", dst);
        if (src >= 0 && dst >= 0)
            report_rc("copy_file_range(32)", sc6(326, src, 0, dst, 0, 32, 0));
        if (src >= 0)
            sc1(3, src);
        if (dst >= 0)
            sc1(3, dst);
    }

    // === unlink ===
    report_rc("unlink(SYNFS3.TMP)", sc1(87, (u64) "SYNFS3.TMP"));
    report_rc("unlink(SYNFS.COPY)", sc1(87, (u64) "SYNFS.COPY"));
    report_rc("unlink(NOPE)", sc1(87, (u64) "NOPE.QQQ"));

    // === unlinkat with AT_REMOVEDIR ===
    sc2(83, (u64) "SYNFSDIR2", 0755);
    report_rc("unlinkat(SYNFSDIR2,AT_REMOVEDIR)", sc3(263, (u64)-100, (u64) "SYNFSDIR2", 0x200));

    // === sync / syncfs ===
    report_rc("sync()", sc1(162, 0));
    {
        i64 fd = sc3(2, (u64) "HELLO.TXT", 0, 0);
        if (fd >= 0)
        {
            report_rc("syncfs(HELLO.TXT)", sc1(306, fd));
            sc1(3, fd);
        }
    }

    // === mknod (device) — typically -EPERM ===
    report_rc("mknod(BLK)", sc3(133, (u64) "SYNFS.NOD", 0660 | 0x6000, 0));

    // === link / symlink — facade -ENOSYS in v0 ===
    report_rc("link(HELLO.TXT,HELLO.LNK)", sc2(86, (u64) "HELLO.TXT", (u64) "HELLO.LNK"));
    report_rc("symlink(HELLO.TXT,HELLO.SLK)", sc2(88, (u64) "HELLO.TXT", (u64) "HELLO.SLK"));

    // === open(O_CREAT) makes the file at once, before any write ===
    {
        const char* path = "SYNFS.NEW";
        const char* why = 0;
        unsigned char st[144];
        sc1(87 /*unlink*/, (u64)path);
        i64 fd = sc3(2 /*open*/, (u64)path, 0xC1 /*O_WRONLY|O_CREAT|O_EXCL*/, 0644);
        if (fd < 0)
            why = "open";
        else if (sc3(2, (u64)path, 0xC1, 0644) != -17 /*-EEXIST*/)
            why = "second-excl";
        else if (sc1(3 /*close*/, (u64)fd) != 0)
            why = "close";
        else if (sc2(4 /*stat*/, (u64)path, (u64)st) != 0)
            why = "stat";
        else if (sc3(2, (u64) "SYNFS.NIL/X", 0x41 /*O_WRONLY|O_CREAT*/, 0644) != -2 /*-ENOENT*/)
            why = "no-parent";
        sc1(87, (u64)path);
        if (why == 0)
        {
            TAG("[synfs] creat PASS\n");
        }
        else
        {
            TAG("[synfs] creat FAIL ");
            TAG(why);
            TAG("\n");
        }
    }

    // === flock + fcntl record locks (empty file, two OFDs, dup/close, fork, zombie) ===
    {
        struct synfs_flock
        {
            short l_type;
            short l_whence;
            unsigned _pad0;
            i64 l_start;
            i64 l_len;
            int l_pid;
            unsigned _pad1;
        };
        const char* lock_path = "SYNFS.LCK";
        int ok = 1;
        const char* why = "ok";
        sc1(87 /*unlink*/, (u64)lock_path);
        i64 a = sc6(257, (u64)-100, (u64)lock_path, 0x42 /*O_RDWR|O_CREAT*/, 0644, 0, 0);
        /* Lock the empty file, then write: the first write gives it a cluster
         * and must not change what the lock is on. */
        i64 empty_lock_rc = (a >= 0) ? sc2(73 /*flock*/, (u64)a, 2 /*LOCK_EX*/) : -1;
        if (a >= 0)
            (void)sc3(1 /*write*/, (u64)a, (u64) "x", 1);
        i64 b = sc6(257, (u64)-100, (u64)lock_path, 0x02 /*O_RDWR*/, 0, 0, 0);
        if (a < 0 || b < 0)
        {
            report_rc("flock-open-a", a);
            report_rc("flock-open-b", b);
            if (a >= 0)
                sc1(3, (u64)a);
            if (b >= 0)
                sc1(3, (u64)b);
            ok = 0;
            why = "open";
        }
        else if (empty_lock_rc != 0)
        {
            ok = 0;
            why = "ex-a";
        }
        else
        {
            if (sc2(73, (u64)b, 6 /*LOCK_EX|LOCK_NB*/) != -11 /*-EAGAIN*/)
            {
                TAG("[synfs] flock FAIL empty-file\n");
                ok = 0;
                why = "empty-file";
                /* b acquired LOCK_EX above; unlock it before re-locking via a. */
                (void)sc2(73, (u64)b, 8 /*LOCK_UN*/);
                (void)sc2(73, (u64)a, 2 /*LOCK_EX*/);
            }
            i64 c = sc1(32 /*dup*/, (u64)a);
            sc1(3 /*close*/, (u64)a);
            if (c < 0 || sc2(73, (u64)b, 6) != -11)
            {
                if (ok)
                    why = "dup-keep";
                ok = 0;
            }
            if (c >= 0)
                sc1(3, (u64)c);
            if (sc2(73, (u64)b, 6) != 0)
            {
                if (ok)
                    why = "last-close";
                ok = 0;
            }
            else
            {
                struct synfs_flock q = {1 /*F_WRLCK*/, 0 /*SEEK_SET*/, 0, 0, 0, 0, 0};
                if (sc3(72 /*fcntl*/, (u64)b, 5 /*F_GETLK*/, (u64)&q) != 0 || q.l_type != 2 /*F_UNLCK*/)
                {
                    if (ok)
                        why = "getlk";
                    ok = 0;
                }
                struct synfs_flock p = {1, 0, 0, 0, 10, 0, 0};
                if (sc3(72, (u64)b, 6 /*F_SETLK*/, (u64)&p) != 0)
                {
                    if (ok)
                        why = "setlk-parent";
                    ok = 0;
                }
                else
                {
                    i64 pid = sc1(57 /*fork*/, 0);
                    if (pid == 0)
                    {
                        struct synfs_flock hit = {1, 0, 0, 5, 1, 0, 0};
                        struct synfs_flock miss = {1, 0, 0, 10, 1, 0, 0};
                        int cok = sc2(73, (u64)b, 6) == 0 && /* inherited OFD shares flock */
                                  sc3(72, (u64)b, 6, (u64)&hit) == -11 && sc3(72, (u64)b, 6, (u64)&miss) == 0;
                        sc1(231, cok ? 0 : 1);
                        DUET_USER_TRAP_UNREACHABLE();
                    }
                    int status = -1;
                    if (pid < 0 || sc6(61 /*wait4*/, (u64)pid, (u64)&status, 0, 0, 0, 0) != pid || status != 0)
                    {
                        if (ok)
                            why = "fork-cross";
                        ok = 0;
                    }
                    struct synfs_flock u = {2 /*F_UNLCK*/, 0, 0, 0, 0, 0, 0};
                    sc3(72, (u64)b, 6, (u64)&u);
                }
                /* Exited-but-unreaped zombie child must NOT retain POSIX locks. */
                {
                    int pfds[2] = {-1, -1};
                    i64 prc = sc1(22 /*pipe*/, (u64)pfds);
                    i64 zpid = (prc == 0) ? sc1(57 /*fork*/, 0) : -1;
                    if (zpid == 0)
                    {
                        sc1(3 /*close*/, (u64)pfds[0]);
                        struct synfs_flock zl = {1, 0, 0, 20, 10, 0, 0};
                        int zok = sc3(72, (u64)b, 6 /*F_SETLK*/, (u64)&zl) == 0;
                        if (zok)
                        {
                            char b1 = 'L';
                            (void)sc3(1 /*write*/, (u64)pfds[1], (u64)&b1, 1);
                        }
                        /* Leave pfds[1] open so EOF arrives only during kernel exit teardown. */
                        sc1(231, zok ? 0 : 1);
                        DUET_USER_TRAP_UNREACHABLE();
                    }
                    int got_l = 0;
                    if (prc == 0)
                    {
                        sc1(3 /*close*/, (u64)pfds[1]);
                        char ch = 0;
                        for (;;)
                        {
                            i64 rn = sc3(0 /*read*/, (u64)pfds[0], (u64)&ch, 1);
                            if (rn == -4 /*-EINTR*/)
                                continue;
                            if (rn == 1 && ch == 'L')
                                got_l = 1;
                            else if (rn <= 0)
                                break;
                        }
                        sc1(3 /*close*/, (u64)pfds[0]);
                    }
                    struct synfs_flock ztake = {1, 0, 0, 20, 10, 0, 0};
                    i64 zrc = (zpid > 0 && got_l) ? sc3(72, (u64)b, 6 /*F_SETLK*/, (u64)&ztake) : -1;
                    int zstatus = -1;
                    if (zpid > 0)
                        (void)sc6(61 /*wait4*/, (u64)zpid, (u64)&zstatus, 0, 0, 0, 0);
                    if (prc != 0 || zpid < 0 || !got_l || zstatus != 0 || zrc != 0)
                    {
                        TAG("[synfs] flock FAIL zombie-lock\n");
                        if (ok)
                            why = "zombie-lock";
                        ok = 0;
                    }
                    struct synfs_flock zu = {2 /*F_UNLCK*/, 0, 0, 20, 10, 0, 0};
                    sc3(72, (u64)b, 6, (u64)&zu);
                }
            }
            sc2(73, (u64)b, 8 /*LOCK_UN*/);
            sc1(3, (u64)b);
        }
        sc1(87, (u64)lock_path);
        if (ok)
        {
            TAG("[synfs] flock PASS\n");
        }
        else
        {
            const char* pfx = "[synfs] flock FAIL ";
            int n = 0;
            while (pfx[n] && n < (int)sizeof(fsbuf) - 24)
            {
                fsbuf[n] = pfx[n];
                ++n;
            }
            for (int k = 0; why[k] && n < (int)sizeof(fsbuf) - 2; ++k)
                fsbuf[n++] = why[k];
            fsbuf[n++] = '\n';
            sc3(1, 1, (u64)fsbuf, n);
        }
    }

    TAG("[fs] all done, exit 0x60\n");
    sc1(231, 0x60);
    DUET_USER_TRAP_UNREACHABLE();
}
