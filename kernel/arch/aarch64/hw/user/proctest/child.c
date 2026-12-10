/*
 * kernel/arch/aarch64/hw/user/proctest/child.c
 *
 * /bin/child: the execve target of /bin/proctest (embedded into the kernel
 * like /init). Expects argv = {"/bin/child", "<fd>", "via-exec"}: writes
 * "X1;" through <fd>, a descriptor inherited across fork and execve, prints
 * one line and exits (plain exit: its only thread is the last one) with
 * 42, or 1 if the arguments or the write were wrong.
 * With argv = {"/bin/child", "race"} (proctest exec-race) it exits 43 at
 * once, silently.
 */

#include "../lib/ulib.h"

void init_main(u64* sp)
{
    const u64 argc = sp[0];
    char** argv = (char**)(sp + 1);
    if (argc == 2 && streq(argv[1], "race"))
    {
        (void)sys(kSysExit, 43, 0, 0, 0);
    }
    i64 fd = -1;
    if (argc == 3 && argv[1][0] >= '0' && argv[1][0] <= '9' && argv[1][1] == '\0' && streq(argv[2], "via-exec"))
    {
        fd = argv[1][0] - '0';
    }
    const i64 wrote = (fd >= 0) ? write_str(fd, "X1;") : -1;
    struct Line line = {{0}, 0};
    put(&line, "child: exec'd /bin/child argv[1]=");
    put(&line, (argc == 3) ? argv[1] : "?");
    put(&line, " argv[2]=");
    put(&line, (argc == 3) ? argv[2] : "?");
    put(&line, " pid=");
    putd(&line, (u64)sys(kSysGetpid, 0, 0, 0, 0));
    put(&line, " ppid=");
    putd(&line, (u64)sys(kSysGetppid, 0, 0, 0, 0));
    put(&line, (wrote == 3) ? ", wrote X1; through the inherited fd" : ", inherited fd write FAILED");
    flush(&line);
    (void)sys(kSysExit, (wrote == 3) ? 42 : 1, 0, 0, 0);
    for (;;)
    {
    }
}
