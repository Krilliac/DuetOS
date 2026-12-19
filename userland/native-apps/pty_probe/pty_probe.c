/*
 * DuetOS -- pty_probe, v0.
 *
 * A oneshot service that proves the native pseudo-terminal route on a live
 * boot, end to end, with no window involved:
 *
 *   1. SYS_FILE_OPEN("/dev/ptmx") + SYS_PTY_IOCTL (unlock, slave index,
 *      termios, window size) and SYS_FILE_OPEN("/dev/pts/<N>").
 *   2. SYS_PROCESS_SPAWN_EX of /bin/usershell.elf with the slave as stdin,
 *      stdout and stderr (DevPts rows inherited by the child).
 *   3. The shell's banner and prompt arrive on the master; a typed command
 *      comes back with its output translated by ONLCR.
 *   4. A program started BY that shell (hello_native) writes to the same
 *      terminal: second-level inheritance through the shell's own stdio.
 *   5. `exit` ends the shell; the master sees hangup, then end of file, and
 *      the child's exit status is collected.
 *
 * It is the headless half of the terminal story: duet-term (the windowed
 * client) drives exactly these calls. Every wait is a bounded readiness
 * poll, so a regression prints a FAIL line naming the step instead of
 * hanging. Emits one grep-able line:
 *     [pty-probe] PASS (open+ioctl+spawn-stdio+shell+grandchild+hangup)
 *     [pty-probe] FAIL (<step>)
 *
 * No writable globals: a native image is a single R+X segment, so all state
 * lives on main's stack.
 */

#include "duet/pty.h"
#include "duet/syscall.h"
#include "stdio.h"
#include "string.h"
#include "unistd.h"

#define PROBE_POLL_MS 10UL
#define PROBE_WAIT_TRIES 1500 /* x (PROBE_POLL_MS rounded up to 2 ticks) = about 30 s per step */
#define PROBE_ACC_CAP 512U    /* the whole state sits on the 4 KiB native stack */

typedef struct probe_state
{
    unsigned long master;
    char acc[PROBE_ACC_CAP + 1U]; /* most recent terminal output, NUL-terminated */
    size_t acc_len;
} probe_state_t;

static int acc_contains(const probe_state_t* st, const char* needle)
{
    const size_t n = strlen(needle);
    if (n == 0 || n > st->acc_len)
        return 0;
    for (size_t i = 0; i + n <= st->acc_len; ++i)
    {
        size_t j = 0;
        while (j < n && st->acc[i + j] == needle[j])
            ++j;
        if (j == n)
            return 1;
    }
    return 0;
}

static void acc_append(probe_state_t* st, const char* data, size_t len)
{
    if (len > PROBE_ACC_CAP)
    {
        data += len - PROBE_ACC_CAP;
        len = PROBE_ACC_CAP;
    }
    if (st->acc_len + len > PROBE_ACC_CAP)
    {
        const size_t drop = st->acc_len + len - PROBE_ACC_CAP;
        memmove(st->acc, st->acc + drop, st->acc_len - drop);
        st->acc_len -= drop;
    }
    memcpy(st->acc + st->acc_len, data, len);
    st->acc_len += len;
    st->acc[st->acc_len] = '\0';
}

/* Drain whatever the master has. Returns 1 while the terminal is live, 0 once
 * the master has read end of file. */
static int drain_master(probe_state_t* st)
{
    for (;;)
    {
        const unsigned mask = duet_pty_poll(st->master);
        if ((mask & DUET_PTY_POLLIN) == 0)
            return (mask & (DUET_PTY_POLLHUP | DUET_PTY_POLLERR)) == 0;
        char chunk[128];
        const long n = duet_handle_read(st->master, chunk, sizeof(chunk));
        if (n == 0)
            return 0;
        if (n < 0)
            return 1;
        acc_append(st, chunk, (size_t)n);
    }
}

/* Wait until `needle` has appeared in the terminal output. */
static int expect_output(probe_state_t* st, const char* needle)
{
    for (int i = 0; i < PROBE_WAIT_TRIES; ++i)
    {
        const int live = drain_master(st);
        if (acc_contains(st, needle))
            return 1;
        if (!live)
            return 0;
        duet_sleep_ms(PROBE_POLL_MS);
    }
    return 0;
}

/* Type `text` into the terminal (the keyboard direction). */
static int type_text(probe_state_t* st, const char* text)
{
    size_t done = 0;
    const size_t len = strlen(text);
    for (int i = 0; done < len && i < PROBE_WAIT_TRIES; ++i)
    {
        const long n = duet_handle_write(st->master, text + done, len - done);
        if (n < 0)
            return 0;
        if (n == 0)
        {
            (void)drain_master(st);
            duet_sleep_ms(PROBE_POLL_MS);
            continue;
        }
        done += (size_t)n;
    }
    return done == len;
}

static int fail(const probe_state_t* st, const char* step)
{
    print_fmt("[pty-probe] FAIL (%s)\n", step);
    if (st != NULL && st->acc_len != 0)
    {
        /* The tail of what the terminal showed, with control bytes masked so
         * the diagnostic stays one serial line. */
        char tail[81];
        const size_t n = st->acc_len > 80U ? 80U : st->acc_len;
        for (size_t i = 0; i < n; ++i)
        {
            const char c = st->acc[st->acc_len - n + i];
            tail[i] = (c >= 0x20 && c < 0x7F) ? c : '.';
        }
        tail[n] = '\0';
        print_fmt("[pty-probe] last output: %s\n", tail);
    }
    if (st != NULL && st->master != 0)
        (void)duet_handle_close(st->master);
    return 1;
}

int main(void)
{
    probe_state_t st;
    st.master = 0;
    st.acc_len = 0;
    st.acc[0] = '\0';

    unsigned index = 0;
    if (duet_pty_open_master(&st.master, &index) != 0)
        return fail(&st, "open-master");
    if (!duet_isatty(st.master) || duet_isatty(0x100UL << 20))
        return fail(&st, "isatty");

    unsigned long slave = duet_pty_open_slave(index);
    if (slave == 0)
        return fail(&st, "open-slave");

    /* Raw input (the shell does its own echo and line editing), ONLCR on
     * output. Set on the master end, read back on the slave end. */
    duet_termios_t tio;
    if (duet_pty_ioctl(st.master, DUET_TCGETS, &tio, sizeof(tio)) != 0)
        return fail(&st, "tcgets");
    tio.iflag = 0;
    tio.oflag = DUET_PTY_ONLCR;
    tio.lflag = 0;
    duet_termios_t tio_back;
    if (duet_pty_ioctl(st.master, DUET_TCSETS, &tio, sizeof(tio)) != 0 ||
        duet_pty_ioctl(slave, DUET_TCGETS, &tio_back, sizeof(tio_back)) != 0 || tio_back.lflag != 0 ||
        tio_back.oflag != DUET_PTY_ONLCR)
        return fail(&st, "termios");

    duet_winsize_t ws;
    ws.ws_row = 30;
    ws.ws_col = 100;
    ws.ws_xpixel = 0;
    ws.ws_ypixel = 0;
    duet_winsize_t ws_back;
    ws_back.ws_row = 0;
    ws_back.ws_col = 0;
    if (duet_pty_ioctl(st.master, DUET_TIOCSWINSZ, &ws, sizeof(ws)) != 0 ||
        duet_pty_ioctl(slave, DUET_TIOCGWINSZ, &ws_back, sizeof(ws_back)) != 0 || ws_back.ws_row != 30 ||
        ws_back.ws_col != 100)
        return fail(&st, "winsize");

    /* Wrong argument size and a non-PTY request are refused, not guessed. */
    uint32_t scratch = 0;
    if (duet_pty_ioctl(st.master, DUET_TIOCGWINSZ, &scratch, sizeof(scratch)) != -DUET_EINVAL ||
        duet_pty_ioctl(st.master, 0x5405UL, &scratch, sizeof(scratch)) != -DUET_ENOTTY)
        return fail(&st, "ioctl-refusal");

    /* An idle terminal reads "not ready", not end of file. */
    char probe_byte;
    if ((duet_pty_poll(st.master) & DUET_PTY_POLLIN) != 0 || duet_handle_read(st.master, &probe_byte, 1) != -1)
        return fail(&st, "idle-read");

    duet_spawn_stdio_t stdio;
    stdio.stdin_handle = slave;
    stdio.stdout_handle = slave;
    stdio.stderr_handle = slave;
    unsigned long shell_proc = 0;
    const long shell_pid = duet_spawn_ex("/bin/usershell.elf", 0, &stdio, NULL, &shell_proc);
    /* The child owns its own references now; ours would hold the terminal
     * open after the shell exits. */
    (void)duet_handle_close(slave);
    if (shell_pid <= 0 || shell_proc == 0)
        return fail(&st, "spawn-shell");

    if (!expect_output(&st, "DuetOS userland shell v0") || !expect_output(&st, "duet$ "))
        return fail(&st, "shell-banner");

    /* A builtin: the typed text is echoed by the shell, then the output line
     * arrives with the line discipline's CR LF. */
    st.acc_len = 0;
    if (!type_text(&st, "whoami\r") || !expect_output(&st, "root\r\n") || !expect_output(&st, "duet$ "))
        return fail(&st, "shell-builtin");

    /* A program started by the shell inherits the shell's terminal. */
    st.acc_len = 0;
    if (!type_text(&st, "hello_native\r") || !expect_output(&st, "[hello-native] pid=") ||
        !expect_output(&st, "duet$ "))
        return fail(&st, "grandchild-stdio");

    st.acc_len = 0;
    if (!type_text(&st, "exit\r"))
        return fail(&st, "type-exit");
    int hung_up = 0;
    for (int i = 0; i < PROBE_WAIT_TRIES && !hung_up; ++i)
    {
        if (!drain_master(&st))
            hung_up = 1;
        else
            duet_sleep_ms(PROBE_POLL_MS);
    }
    if (!hung_up)
        return fail(&st, "hangup");
    char eof_byte;
    if (duet_handle_read(st.master, &eof_byte, 1) != 0)
        return fail(&st, "eof-after-hangup");
    if (duet_handle_write(st.master, "x", 1) != -1)
        return fail(&st, "write-after-hangup");

    unsigned int shell_rc = 0;
    if (duet_process_wait(shell_proc, &shell_rc) != 0)
        return fail(&st, "wait-shell");
    (void)duet_handle_close(shell_proc);
    if (duet_handle_close(st.master) != 0)
        return fail(NULL, "close-master");
    st.master = 0;

    /* The pair is gone: its slave path no longer opens. */
    if (duet_pty_open_slave(index) != 0)
        return fail(NULL, "slave-after-close");

    println("[pty-probe] PASS (open+ioctl+spawn-stdio+shell+grandchild+hangup)");
    return 0;
}
