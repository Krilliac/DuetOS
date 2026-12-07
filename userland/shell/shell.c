/*
 * DuetOS — userland shell, v0.
 *
 * Replaces the 181-byte hand-coded ELF stub that previously
 * shipped at /bin/usershell.elf. The hand-built version was
 * "spawn pipeline alive" proof; this is a real C program built
 * via the toolchain that other userland binaries will share
 * (see userland/libc/).
 *
 * Behavior:
 *   1. Print a banner + greet line so we can see the shell came
 *      up cleanly.
 *   2. Print our own PID via SYS_GETPID — sanity check that the
 *      process model is plumbed end-to-end.
 *   3. Drive a real read/eval/print loop. `read()` blocks via
 *      SYS_STDIN_READ on the per-process stdin ring; the kbd-
 *      reader thread in kernel/core/main.cpp pushes printable
 *      ASCII + Enter ('\n') + Backspace ('\x7F') bytes into the
 *      ring once login is closed, so each Enter delivers a full
 *      line into our line buffer. Backspace edits in place; the
 *      `dispatch` table runs the line; "exit" terminates the
 *      shell.
 *
 * No malloc, no printf — just `write()` with hand-formatted
 * decimal expansions. That's fine for the v0 shell; a real
 * stdio lands when a second native binary needs it.
 */

#include "duet/syscall.h"
#include "string.h"
#include "unistd.h"

#define DUET_SHELL_MAX_STAGES 8

/* Convert signed int to decimal ASCII. Returns the number of
 * bytes written into `buf`; buf must have at least 12 bytes. */
static size_t int_to_dec(int v, char* buf)
{
    if (v == 0)
    {
        buf[0] = '0';
        return 1;
    }
    char tmp[12];
    size_t n = 0;
    unsigned int x = (v < 0) ? (unsigned int)(-(v + 1)) + 1u : (unsigned int)v;
    while (x > 0 && n < sizeof(tmp))
    {
        tmp[n++] = (char)('0' + (x % 10u));
        x /= 10u;
    }
    size_t out = 0;
    if (v < 0)
        buf[out++] = '-';
    for (size_t i = 0; i < n; ++i)
        buf[out++] = tmp[n - 1 - i];
    return out;
}

static void write_sink(unsigned long out_handle, const char* buf, size_t len)
{
    if (len == 0)
        return;
    if (out_handle == 0)
    {
        (void)write(STDOUT_FILENO, buf, len);
        return;
    }
    size_t done = 0;
    while (done < len)
    {
        long n = duet_handle_write(out_handle, buf + done, len - done);
        if (n <= 0)
            break;
        done += (size_t)n;
    }
}

static void put_str_to(unsigned long out_handle, const char* s)
{
    write_sink(out_handle, s, strlen(s));
}

static void put_int_to(unsigned long out_handle, int v)
{
    char buf[12];
    size_t n = int_to_dec(v, buf);
    write_sink(out_handle, buf, n);
}

static void put_str(const char* s)
{
    put_str_to(0, s);
}

static void put_int(int v)
{
    put_int_to(0, v);
}

static char* trim_ws(char* s)
{
    while (*s == ' ' || *s == '\t')
        ++s;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t'))
    {
        s[--len] = '\0';
    }
    return s;
}

/* Split `buf` in place at unquoted `|` separators into `stages[0..max_stages-1]`.
 * Returns stage count (>= 1), or -1 on syntax error (leading/trailing/empty stage
 * or > max_stages). Sets `*out_has_pipe = 1` iff at least one unquoted `|` existed. */
static int split_pipeline_stages(char* buf, char** stages, int max_stages, int* out_has_pipe)
{
    *out_has_pipe = 0;
    int count = 0;
    char quote = '\0';
    char* seg_start = buf;

    for (char* p = buf;; ++p)
    {
        const char c = *p;
        if (quote != '\0')
        {
            if (c == quote)
                quote = '\0';
            else if (c == '\0')
                return -1; /* unterminated quote */
            continue;
        }
        if (c == '"' || c == '\'')
        {
            quote = c;
            continue;
        }
        if (c == '|' || c == '\0')
        {
            if (c == '|')
            {
                *out_has_pipe = 1;
                *p = '\0';
            }
            char* trimmed = trim_ws(seg_start);
            if (*out_has_pipe && trimmed[0] == '\0')
                return -1;
            if (count >= max_stages)
                return -1;
            stages[count++] = trimmed;
            if (c == '\0')
                break;
            seg_start = p + 1;
        }
    }
    return count;
}

static int is_builtin_stage(const char* stage)
{
    if (strcmp(stage, "help") == 0 || strcmp(stage, "pid") == 0 || strcmp(stage, "exit") == 0 ||
        strcmp(stage, "tty") == 0 || strcmp(stage, "pwd") == 0 || strcmp(stage, "whoami") == 0 ||
        strcmp(stage, "clear") == 0)
    {
        return 1;
    }
    if (stage[0] == 'e' && stage[1] == 'c' && stage[2] == 'h' && stage[3] == 'o' &&
        (stage[4] == ' ' || stage[4] == '\t' || stage[4] == '\0'))
    {
        return 1;
    }
    if (stage[0] == 'u' && stage[1] == 'n' && stage[2] == 'a' && stage[3] == 'm' && stage[4] == 'e' &&
        (stage[5] == ' ' || stage[5] == '\t' || stage[5] == '\0'))
    {
        return 1;
    }
    return 0;
}

static int run_builtin_stage(const char* stage, unsigned long out_handle, int in_pipeline)
{
    if (strcmp(stage, "help") == 0)
    {
        put_str_to(out_handle,
                   "commands: help, pid, echo <args>, exit, tty, pwd, whoami, uname [-a|-s|-r|-m|-n], clear, "
                   "<path> [args...] [| <cmd> ...]\n");
        return 0;
    }
    if (strcmp(stage, "pid") == 0)
    {
        put_int_to(out_handle, getpid());
        put_str_to(out_handle, "\n");
        return 0;
    }
    if (strcmp(stage, "tty") == 0)
    {
        unsigned long stdin_h = duet_get_inherited_std(STDIN_FILENO);
        if (stdin_h == 0)
        {
            put_str_to(out_handle, "/dev/tty\n");
        }
        else
        {
            /* Inherited PTY slave handles are non-zero and attach across the
             * interactive std streams (shared handle or all 3 std streams).
             * A pipeline-redirected stdin has stdin_h != stdout_h and stderr_h == 0. */
            unsigned long stdout_h = duet_get_inherited_std(STDOUT_FILENO);
            unsigned long stderr_h = duet_get_inherited_std(STDERR_FILENO);
            if (stdin_h == stdout_h || (stdout_h != 0 && stderr_h != 0))
                put_str_to(out_handle, "/dev/pts/0\n");
            else
                put_str_to(out_handle, "not a tty\n");
        }
        return 0;
    }
    if (strcmp(stage, "pwd") == 0)
    {
        put_str_to(out_handle, "/\n");
        return 0;
    }
    if (strcmp(stage, "whoami") == 0)
    {
        put_str_to(out_handle, "root\n");
        return 0;
    }
    if (strcmp(stage, "clear") == 0)
    {
        put_str_to(out_handle, "\x1b[2J\x1b[H");
        return 0;
    }
    if (stage[0] == 'u' && stage[1] == 'n' && stage[2] == 'a' && stage[3] == 'm' && stage[4] == 'e' &&
        (stage[5] == ' ' || stage[5] == '\t' || stage[5] == '\0'))
    {
        const char* opt = &stage[5];
        while (*opt == ' ' || *opt == '\t')
            ++opt;
        if (*opt == '\0' || strcmp(opt, "-s") == 0)
            put_str_to(out_handle, "DuetOS\n");
        else if (strcmp(opt, "-n") == 0)
            put_str_to(out_handle, "duetos\n");
        else if (strcmp(opt, "-r") == 0)
            put_str_to(out_handle, "0.1.0\n");
        else if (strcmp(opt, "-m") == 0)
            put_str_to(out_handle, "x86_64\n");
        else if (strcmp(opt, "-a") == 0)
            put_str_to(out_handle, "DuetOS duetos 0.1.0 x86_64\n");
        else
            put_str_to(out_handle, "usage: uname [-a|-s|-r|-m|-n]\n");
        return 0;
    }
    if (stage[0] == 'e' && stage[1] == 'c' && stage[2] == 'h' && stage[3] == 'o' &&
        (stage[4] == ' ' || stage[4] == '\t' || stage[4] == '\0'))
    {
        const char* rest = &stage[4];
        if (*rest == ' ' || *rest == '\t')
            ++rest;
        put_str_to(out_handle, rest);
        put_str_to(out_handle, "\n");
        return 0;
    }
    if (strcmp(stage, "exit") == 0)
    {
        return in_pipeline ? 0 : 1;
    }
    return 0;
}

static int str_has_char(const char* s, char needle)
{
    for (; *s != '\0'; ++s)
    {
        if (*s == needle)
            return 1;
    }
    return 0;
}

static int build_joined_path(char* dst, size_t cap, const char* prefix, const char* body, const char* suffix)
{
    size_t w = 0;
    for (size_t i = 0; prefix[i] != '\0'; ++i)
    {
        if (w + 1 >= cap)
            return 0;
        dst[w++] = prefix[i];
    }
    for (size_t i = 0; body[i] != '\0'; ++i)
    {
        if (w + 1 >= cap)
            return 0;
        dst[w++] = body[i];
    }
    for (size_t i = 0; suffix[i] != '\0'; ++i)
    {
        if (w + 1 >= cap)
            return 0;
        dst[w++] = suffix[i];
    }
    dst[w] = '\0';
    return 1;
}

static int build_stage_cmdline(char* dst, size_t cap, const char* resolved_path, const char* args_tail)
{
    size_t w = 0;
    for (size_t i = 0; resolved_path[i] != '\0'; ++i)
    {
        if (w + 1 >= cap)
            return 0;
        dst[w++] = resolved_path[i];
    }
    if (args_tail != NULL && args_tail[0] != '\0')
    {
        if (w + 1 >= cap)
            return 0;
        dst[w++] = ' ';
        for (size_t i = 0; args_tail[i] != '\0'; ++i)
        {
            if (w + 1 >= cap)
                return 0;
            dst[w++] = args_tail[i];
        }
    }
    dst[w] = '\0';
    return 1;
}

static int token_eq(const char* tok, size_t len, const char* lit)
{
    size_t i = 0;
    while (lit[i] != '\0')
    {
        if (i >= len || tok[i] != lit[i])
            return 0;
        ++i;
    }
    return i == len;
}

static long try_spawn_joined(const char* prefix, const char* body, const char* suffix, const char* args_tail,
                             unsigned long extra_flags, const duet_spawn_stdio_t* stdio, unsigned long* out_proc_handle)
{
    char candidate[160];
    char cmdline[256];
    if (!build_joined_path(candidate, sizeof(candidate), prefix, body, suffix))
        return -1;
    if (!build_stage_cmdline(cmdline, sizeof(cmdline), candidate, args_tail))
        return -1;
    unsigned long ph = 0;
    long pid = duet_spawn_ex(candidate, DUET_SPAWN_FLAG_LEAST_PRIV | extra_flags, stdio, cmdline, &ph);
    if (pid > 0)
        *out_proc_handle = ph;
    return pid;
}

/* Resolve an external stage (supporting optional `linuxexec` / `peexec` verbs,
 * explicit `/bin/...` or `/disk/0/...` or `/fat/...` paths, and bare names in
 * `/bin` or `/disk/0`) and spawn it with least-privilege capabilities,
 * inherited `stdio`, and a pre-publication retained process handle. */
static long spawn_external_stage(const char* stage, const duet_spawn_stdio_t* stdio, unsigned long* out_proc_handle,
                                 char* err_tok, size_t err_cap)
{
    const char* p = stage;
    while (*p == ' ' || *p == '\t')
        ++p;

    const char* tok_start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t')
        ++p;
    size_t tok_len = (size_t)(p - tok_start);

    /* Optional compatibility prefixes matching kernel shell `linuxexec` / `peexec`. */
    unsigned long extra_flags = 0;
    const int is_linuxexec = token_eq(tok_start, tok_len, "linuxexec");
    if (is_linuxexec || token_eq(tok_start, tok_len, "peexec"))
    {
        if (is_linuxexec)
            extra_flags |= DUET_SPAWN_FLAG_LINUX_ABI;
        while (*p == ' ' || *p == '\t')
            ++p;
        tok_start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t')
            ++p;
        tok_len = (size_t)(p - tok_start);
    }

    if (tok_len == 0 || tok_len >= 128u)
    {
        if (err_cap > 0)
            err_tok[0] = '\0';
        return -1;
    }

    char cmd_tok[128];
    for (size_t i = 0; i < tok_len; ++i)
        cmd_tok[i] = tok_start[i];
    cmd_tok[tok_len] = '\0';

    if (err_cap > 0)
    {
        size_t copy_n = (tok_len + 1 < err_cap) ? tok_len : (err_cap - 1);
        for (size_t i = 0; i < copy_n; ++i)
            err_tok[i] = cmd_tok[i];
        err_tok[copy_n] = '\0';
    }

    while (*p == ' ' || *p == '\t')
        ++p;
    const char* args_tail = p;
    const int has_dot = str_has_char(cmd_tok, '.');

    if (str_has_char(cmd_tok, '/'))
    {
        const char* lead = (cmd_tok[0] == '/') ? "" : "/";
        long pid = try_spawn_joined(lead, cmd_tok, "", args_tail, extra_flags, stdio, out_proc_handle);
        if (pid > 0)
            return pid;
        if (!has_dot)
        {
            pid = try_spawn_joined(lead, cmd_tok, ".exe", args_tail, extra_flags, stdio, out_proc_handle);
            if (pid > 0)
                return pid;
            pid = try_spawn_joined(lead, cmd_tok, ".elf", args_tail, extra_flags, stdio, out_proc_handle);
            if (pid > 0)
                return pid;
        }
        return -1;
    }

    long pid = try_spawn_joined("/bin/", cmd_tok, "", args_tail, extra_flags, stdio, out_proc_handle);
    if (pid > 0)
        return pid;
    if (!has_dot)
    {
        pid = try_spawn_joined("/bin/", cmd_tok, ".exe", args_tail, extra_flags, stdio, out_proc_handle);
        if (pid > 0)
            return pid;
        pid = try_spawn_joined("/bin/", cmd_tok, ".elf", args_tail, extra_flags, stdio, out_proc_handle);
        if (pid > 0)
            return pid;
    }
    pid = try_spawn_joined("/disk/0/", cmd_tok, "", args_tail, extra_flags, stdio, out_proc_handle);
    if (pid > 0)
        return pid;
    if (!has_dot)
    {
        pid = try_spawn_joined("/disk/0/", cmd_tok, ".exe", args_tail, extra_flags, stdio, out_proc_handle);
        if (pid > 0)
            return pid;
    }
    return try_spawn_joined("/disk/0/bin/", cmd_tok, "", args_tail, extra_flags, stdio, out_proc_handle);
}

static void reap_and_close_children(unsigned long* proc_handles, int proc_count)
{
    for (int i = 0; i < proc_count; ++i)
    {
        if (proc_handles[i] != 0)
        {
            unsigned int rc = 0;
            (void)duet_process_wait(proc_handles[i], &rc);
            (void)duet_handle_close(proc_handles[i]);
            proc_handles[i] = 0;
        }
    }
}

/* Built-in + multi-stage multi-ABI pipeline command dispatcher. */
static int dispatch(const char* raw_line)
{
    if (raw_line[0] == '\0')
        return 0;

    char work[256];
    size_t raw_len = strlen(raw_line);
    if (raw_len >= sizeof(work))
        raw_len = sizeof(work) - 1;
    memcpy(work, raw_line, raw_len);
    work[raw_len] = '\0';

    char* stages[DUET_SHELL_MAX_STAGES];
    int has_pipe = 0;
    int stage_count = split_pipeline_stages(work, stages, DUET_SHELL_MAX_STAGES, &has_pipe);
    if (stage_count < 0)
    {
        put_str("syntax error: invalid pipeline\n");
        return 0;
    }
    if (stage_count == 1 && stages[0][0] == '\0')
        return 0;

    /* Fast path for single-stage builtins (preserves exact v0 behavior). */
    if (!has_pipe && stage_count == 1 && is_builtin_stage(stages[0]))
        return run_builtin_stage(stages[0], 0, 0);

    unsigned long proc_handles[DUET_SHELL_MAX_STAGES];
    int proc_count = 0;
    unsigned long prev_read = 0;

    for (int i = 0; i < stage_count; ++i)
    {
        unsigned long next_read = 0;
        unsigned long next_write = 0;
        if (i + 1 < stage_count)
        {
            if (duet_pipe_create(&next_read, &next_write) != 0)
            {
                if (prev_read != 0)
                    (void)duet_handle_close(prev_read);
                reap_and_close_children(proc_handles, proc_count);
                put_str("pipeline error: pipe allocation failed\n");
                return 0;
            }
        }

        if (is_builtin_stage(stages[i]))
        {
            if (prev_read != 0)
            {
                (void)duet_handle_close(prev_read);
                prev_read = 0;
            }
            (void)run_builtin_stage(stages[i], next_write, 1);
            if (next_write != 0)
            {
                (void)duet_handle_close(next_write);
                next_write = 0;
            }
            prev_read = next_read;
            continue;
        }

        duet_spawn_stdio_t stdio;
        stdio.stdin_handle = prev_read;
        stdio.stdout_handle = next_write;
        stdio.stderr_handle = 0;

        unsigned long ph = 0;
        char failed_tok[64];
        failed_tok[0] = '\0';
        long pid = spawn_external_stage(stages[i], &stdio, &ph, failed_tok, sizeof(failed_tok));

        /* Drop parent ends immediately so EOF and broken-pipe depend solely on
         * the connected child processes. */
        if (prev_read != 0)
        {
            (void)duet_handle_close(prev_read);
            prev_read = 0;
        }
        if (next_write != 0)
        {
            (void)duet_handle_close(next_write);
            next_write = 0;
        }

        if (pid <= 0)
        {
            if (next_read != 0)
                (void)duet_handle_close(next_read);
            reap_and_close_children(proc_handles, proc_count);
            if (!has_pipe && stage_count == 1)
            {
                put_str("unknown command: ");
                put_str(raw_line);
                put_str("\n");
            }
            else
            {
                put_str("pipeline error: spawn failed: ");
                put_str(failed_tok[0] != '\0' ? failed_tok : stages[i]);
                put_str("\n");
            }
            return 0;
        }

        if (ph != 0 && proc_count < DUET_SHELL_MAX_STAGES)
            proc_handles[proc_count++] = ph;
        prev_read = next_read;
    }

    if (prev_read != 0)
        (void)duet_handle_close(prev_read);

    reap_and_close_children(proc_handles, proc_count);
    return 0;
}

static int is_valid_utf8_byte(unsigned char uc)
{
    /* RFC 3629: continuation bytes 0x80..0xBF, lead bytes 0xC2..0xF4. */
    return (uc >= 0x80u && uc <= 0xBFu) || (uc >= 0xC2u && uc <= 0xF4u);
}

int main(void)
{
    put_str("DuetOS userland shell v0\n");
    put_str("pid=");
    put_int(getpid());
    put_str("\n");
    put_str("type 'help' for commands.\n");

    /* Line-buffered REPL. `read()` returns up to N bytes from
     * the kernel's per-process stdin ring; we accumulate into
     * `line` until we see an Enter ('\n'), then dispatch the
     * complete line. Backspace ('\x7F' from the kbd-reader)
     * rubs out the last char in the buffer with a CR-erase-CR
     * echo so the prompt redraw is visible to the user. */
    char line[256];
    size_t pos = 0;
    int prev_cr = 0;
    /* ANSI escape state: 0=ground, 1=saw ESC, 2=inside CSI (`ESC [`), 3=inside SS3 (`ESC O`). */
    int esc_state = 0;
    put_str("duet$ ");
    for (;;)
    {
        char chunk[64];
        ssize_t n = read(STDIN_FILENO, chunk, sizeof(chunk));
        if (n <= 0)
        {
            /* Read failed (e.g. stdin closed) — exit cleanly so
             * the reaper logs a clean round-trip rather than
             * leaving the task in a busy spin. */
            put_str("\n[shell] stdin closed — exiting\n");
            break;
        }
        for (ssize_t i = 0; i < n; ++i)
        {
            const char c = chunk[i];
            const unsigned char uc = (unsigned char)c;

            if (esc_state != 0 && c != '\x03')
            {
                prev_cr = 0;
                if (esc_state == 1)
                {
                    if (c == '[')
                        esc_state = 2;
                    else if (c == 'O')
                        esc_state = 3;
                    else
                        esc_state = 0;
                }
                else if (esc_state == 2)
                {
                    if (uc >= 0x40u && uc <= 0x7Eu)
                        esc_state = 0;
                    else if (uc == 0x1Bu)
                        esc_state = 1;
                    else if (!(uc >= 0x20u && uc <= 0x3Fu))
                        esc_state = 0;
                }
                else
                {
                    esc_state = 0;
                }
                continue;
            }
            if (uc == 0x1Bu)
            {
                prev_cr = 0;
                esc_state = 1;
                continue;
            }
            if (c == '\x03')
                esc_state = 0;

            if (c == '\n' && prev_cr)
            {
                /* Absorb LF immediately following CR from CRLF PTY/serial input. */
                prev_cr = 0;
                continue;
            }
            if (c == '\n' || c == '\r')
            {
                prev_cr = (c == '\r') ? 1 : 0;
                /* Echo the newline so the next prompt starts
                 * on a fresh line, then dispatch + reprompt. */
                put_str("\n");
                line[pos] = '\0';
                int rc = dispatch(line);
                pos = 0;
                if (rc != 0)
                    return getpid();
                put_str("duet$ ");
            }
            else if (c == '\x7F' || c == '\b')
            {
                prev_cr = 0;
                if (pos > 0)
                {
                    /* Pop full UTF-8 codepoint (continuation bytes 0x80..0xBF + lead byte). */
                    while (pos > 1 && (((unsigned char)line[pos - 1]) & 0xC0u) == 0x80u)
                        --pos;
                    --pos;
                    /* Visual erase: backspace, space, backspace. */
                    put_str("\b \b");
                }
            }
            else if (c == '\x15')
            {
                /* Ctrl-U (VKILL): erase entire current input line. */
                prev_cr = 0;
                while (pos > 0)
                {
                    --pos;
                    put_str("\b \b");
                }
            }
            else if (c == '\x17')
            {
                /* Ctrl-W (VWERASE): erase trailing whitespace then previous word. */
                prev_cr = 0;
                while (pos > 0 && (line[pos - 1] == ' ' || line[pos - 1] == '\t'))
                {
                    --pos;
                    put_str("\b \b");
                }
                while (pos > 0 && line[pos - 1] != ' ' && line[pos - 1] != '\t')
                {
                    --pos;
                    put_str("\b \b");
                }
            }
            else if (c == '\x03')
            {
                /* Ctrl-C (VINTR): cancel current line and show a fresh prompt. */
                prev_cr = 0;
                pos = 0;
                put_str("^C\n");
                put_str("duet$ ");
            }
            else if (c == '\x04')
            {
                /* Ctrl-D (VEOF): exit cleanly when pressed on an empty line. */
                prev_cr = 0;
                if (pos == 0)
                {
                    put_str("\n");
                    return getpid();
                }
            }
            else if (c == '\x0C')
            {
                /* Ctrl-L: clear screen and redraw prompt + current line buffer. */
                prev_cr = 0;
                put_str("\x1b[2J\x1b[H");
                put_str("duet$ ");
                if (pos > 0)
                    write_sink(0, line, pos);
            }
            else if ((uc >= 0x20u && uc < 0x7Fu) || c == '\t' || is_valid_utf8_byte(uc))
            {
                prev_cr = 0;
                if (pos + 1 < sizeof(line))
                {
                    line[pos++] = c;
                    /* Echo the character locally — the kbd-reader's
                     * COM1 mirror happens kernel-side before SYS_
                     * STDIN_READ delivers, but the userland-visible
                     * stdout still needs the echo. */
                    write_sink(0, &c, 1);
                }
            }
            else
            {
                /* Ignore stray non-printable control bytes. */
                prev_cr = 0;
            }
            /* Buffer full — drop the byte silently. A real shell
             * would beep; we don't have an audible alert tier. */
        }
    }
    return getpid();
}
