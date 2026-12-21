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

#ifndef DUET_SHELL_HOST_TEST
#include "duet/pty.h"
#include "duet/syscall.h"
#include "string.h"
#include "unistd.h"
#endif

#define DUET_SHELL_MAX_STAGES 8
#define DUET_SHELL_ERR_AGAIN (-11L)
#define DUET_SHELL_SPAWN_NOT_FOUND (-1L)
#define DUET_SHELL_SPAWN_TOO_LONG (-2L)
#define DUET_SHELL_SPAWN_BAD_QUOTE (-3L)

typedef enum duet_shell_attach_kind
{
    DUET_SHELL_ATTACH_NONE = 0,
    DUET_SHELL_ATTACH_PTS_INDEX = 1,
    DUET_SHELL_ATTACH_PTY_FD = 2
} duet_shell_attach_kind_t;

typedef struct duet_shell_pty_config
{
    duet_shell_attach_kind_t kind;
    unsigned int pts_index;
    long pty_fd;
    int local_echo;
    int explicit_echo_set;
} duet_shell_pty_config_t;

typedef struct duet_shell_winsize
{
    unsigned short rows;
    unsigned short cols;
    unsigned short xpixel;
    unsigned short ypixel;
} duet_shell_winsize_t;

typedef struct duet_shell_io_ops
{
    void* ctx;
    long (*open_pts)(void* ctx, unsigned int pts_index, int* out_pty_echo_enabled);
    int (*configure_pty)(void* ctx, long handle, int want_raw_no_echo, int* out_pty_echo_enabled);
    int (*get_winsize)(void* ctx, long handle, duet_shell_winsize_t* out_ws);
    long (*read_fn)(void* ctx, long handle, void* buf, size_t len);
    long (*write_fn)(void* ctx, long handle, const void* buf, size_t len);
    int (*close_fn)(void* ctx, long handle);
    int (*getpid_fn)(void* ctx);
    void (*sleep_ms_fn)(void* ctx, unsigned long ms);
} duet_shell_io_ops_t;

typedef struct duet_shell_session
{
    int attached;
    int detached;
    int owns_handle;
    int has_pts_index;
    unsigned int pts_index;
    long pty_handle;
    int local_echo;
    int pty_echo_enabled;
    duet_shell_winsize_t winsize;
    char line[256];
    size_t pos;
    int line_overflow;
    int prev_cr;
    int esc_state;
    int exited;
    int eof_seen;
    int exit_code;
    duet_shell_io_ops_t ops;
} duet_shell_session_t;

static size_t uint_to_dec(unsigned int v, char* buf)
{
    if (v == 0u)
    {
        buf[0] = '0';
        return 1u;
    }
    char tmp[12];
    size_t n = 0u;
    while (v > 0u && n < sizeof(tmp))
    {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    for (size_t i = 0u; i < n; ++i)
        buf[i] = tmp[n - 1u - i];
    return n;
}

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

static void write_sink(const duet_shell_session_t* session, unsigned long out_handle, const char* buf, size_t len)
{
    if (len == 0)
        return;
    if (out_handle == 0)
    {
        if (session != NULL && session->ops.write_fn != NULL)
        {
            size_t written = 0u;
            while (written < len)
            {
                long n = session->ops.write_fn(session->ops.ctx, session->pty_handle, buf + written, len - written);
                if (n <= 0)
                    break;
                written += (size_t)n;
            }
            return;
        }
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

static int current_shell_pid(const duet_shell_session_t* session)
{
    if (session != NULL && session->ops.getpid_fn != NULL)
        return session->ops.getpid_fn(session->ops.ctx);
    return getpid();
}

static void put_str_to(const duet_shell_session_t* session, unsigned long out_handle, const char* s)
{
    write_sink(session, out_handle, s, strlen(s));
}

static void put_int_to(const duet_shell_session_t* session, unsigned long out_handle, int v)
{
    char buf[12];
    size_t n = int_to_dec(v, buf);
    write_sink(session, out_handle, buf, n);
}

static void put_str(const duet_shell_session_t* session, const char* s)
{
    put_str_to(session, 0, s);
}

static void put_int(const duet_shell_session_t* session, int v)
{
    put_int_to(session, 0, v);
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

static int run_builtin_stage(const duet_shell_session_t* session, const char* stage, unsigned long out_handle,
                             int in_pipeline)
{
    if (strcmp(stage, "help") == 0)
    {
        put_str_to(session, out_handle,
                   "commands: help, pid, echo <args>, exit, tty, pwd, whoami, uname [-a|-s|-r|-m|-n], clear, "
                   "<path> [args...] [| <cmd> ...]\n");
        return 0;
    }
    if (strcmp(stage, "pid") == 0)
    {
        put_int_to(session, out_handle, current_shell_pid(session));
        put_str_to(session, out_handle, "\n");
        return 0;
    }
    if (strcmp(stage, "tty") == 0)
    {
        if (session != NULL && session->attached)
        {
            if (session->has_pts_index)
            {
                char num_buf[12];
                size_t num_len = uint_to_dec(session->pts_index, num_buf);
                put_str_to(session, out_handle, "/dev/pts/");
                write_sink(session, out_handle, num_buf, num_len);
                put_str_to(session, out_handle, "\n");
            }
            else
            {
                put_str_to(session, out_handle, "/dev/pts/0\n");
            }
            return 0;
        }
        unsigned long stdin_h = duet_get_inherited_std(STDIN_FILENO);
        if (stdin_h == 0)
        {
            put_str_to(session, out_handle, "/dev/tty\n");
        }
        else
        {
            /* Inherited PTY slave handles are non-zero and attach across the
             * interactive std streams (shared handle or all 3 std streams).
             * A pipeline-redirected stdin has stdin_h != stdout_h and stderr_h == 0. */
            unsigned long stdout_h = duet_get_inherited_std(STDOUT_FILENO);
            unsigned long stderr_h = duet_get_inherited_std(STDERR_FILENO);
            if (stdin_h == stdout_h || (stdout_h != 0 && stderr_h != 0))
                put_str_to(session, out_handle, "/dev/pts/0\n");
            else
                put_str_to(session, out_handle, "not a tty\n");
        }
        return 0;
    }
    if (strcmp(stage, "pwd") == 0)
    {
        put_str_to(session, out_handle, "/\n");
        return 0;
    }
    if (strcmp(stage, "whoami") == 0)
    {
        put_str_to(session, out_handle, "root\n");
        return 0;
    }
    if (strcmp(stage, "clear") == 0)
    {
        put_str_to(session, out_handle, "\x1b[2J\x1b[H");
        return 0;
    }
    if (stage[0] == 'u' && stage[1] == 'n' && stage[2] == 'a' && stage[3] == 'm' && stage[4] == 'e' &&
        (stage[5] == ' ' || stage[5] == '\t' || stage[5] == '\0'))
    {
        const char* opt = &stage[5];
        while (*opt == ' ' || *opt == '\t')
            ++opt;
        if (*opt == '\0' || strcmp(opt, "-s") == 0)
            put_str_to(session, out_handle, "DuetOS\n");
        else if (strcmp(opt, "-n") == 0)
            put_str_to(session, out_handle, "duetos\n");
        else if (strcmp(opt, "-r") == 0)
            put_str_to(session, out_handle, "0.1.0\n");
        else if (strcmp(opt, "-m") == 0)
            put_str_to(session, out_handle, "x86_64\n");
        else if (strcmp(opt, "-a") == 0)
            put_str_to(session, out_handle, "DuetOS duetos 0.1.0 x86_64\n");
        else
            put_str_to(session, out_handle, "usage: uname [-a|-s|-r|-m|-n]\n");
        return 0;
    }
    if (stage[0] == 'e' && stage[1] == 'c' && stage[2] == 'h' && stage[3] == 'o' &&
        (stage[4] == ' ' || stage[4] == '\t' || stage[4] == '\0'))
    {
        const char* rest = &stage[4];
        if (*rest == ' ' || *rest == '\t')
            ++rest;
        put_str_to(session, out_handle, rest);
        put_str_to(session, out_handle, "\n");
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
    const int need_quote = str_has_char(resolved_path, ' ') || str_has_char(resolved_path, '\t');
    const char quote_ch = str_has_char(resolved_path, '"') ? '\'' : '"';
    if (need_quote)
    {
        if (w + 1 >= cap)
            return 0;
        dst[w++] = quote_ch;
    }
    for (size_t i = 0; resolved_path[i] != '\0'; ++i)
    {
        if (w + 1 >= cap)
            return 0;
        dst[w++] = resolved_path[i];
    }
    if (need_quote)
    {
        if (w + 1 >= cap)
            return 0;
        dst[w++] = quote_ch;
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

/* Scan one command token from `*pp` into `out[cap]` (NUL-terminated).
 * Supports a single whole-token `'...'` or `"..."` quote so paths with
 * whitespace can be invoked while keeping `args_tail` intact. Rejects
 * unterminated, empty, or glued quotes (`"/bin/x"y` or `a"b"`) with
 * `DUET_SHELL_SPAWN_BAD_QUOTE`, and tokens >= `cap` bytes with
 * `DUET_SHELL_SPAWN_TOO_LONG`. Returns 1 on success, 0 at end of input. */
static long next_cmd_token(const char** pp, char* out, size_t cap)
{
    const char* p = *pp;
    while (*p == ' ' || *p == '\t')
        ++p;
    if (*p == '\0')
    {
        *pp = p;
        return 0L;
    }
    size_t w = 0u;
    if (*p == '"' || *p == '\'')
    {
        const char q = *p++;
        while (*p != '\0' && *p != q)
        {
            if (w + 1u >= cap)
                return DUET_SHELL_SPAWN_TOO_LONG;
            out[w++] = *p++;
        }
        if (*p != q)
            return DUET_SHELL_SPAWN_BAD_QUOTE;
        ++p;
        if (*p != '\0' && *p != ' ' && *p != '\t')
            return DUET_SHELL_SPAWN_BAD_QUOTE;
        if (w == 0u)
            return DUET_SHELL_SPAWN_BAD_QUOTE;
        out[w] = '\0';
        *pp = p;
        return 1L;
    }
    while (*p != '\0' && *p != ' ' && *p != '\t')
    {
        if (*p == '"' || *p == '\'')
            return DUET_SHELL_SPAWN_BAD_QUOTE;
        if (w + 1u >= cap)
            return DUET_SHELL_SPAWN_TOO_LONG;
        out[w++] = *p++;
    }
    out[w] = '\0';
    *pp = p;
    return 1L;
}

static long try_spawn_joined(const char* prefix, const char* body, const char* suffix, const char* args_tail,
                             unsigned long extra_flags, const duet_spawn_stdio_t* stdio, unsigned long* out_proc_handle,
                             int* out_too_long)
{
    char candidate[160];
    char cmdline[256];
    if (!build_joined_path(candidate, sizeof(candidate), prefix, body, suffix) ||
        !build_stage_cmdline(cmdline, sizeof(cmdline), candidate, args_tail))
    {
        if (out_too_long != NULL)
            *out_too_long = 1;
        return DUET_SHELL_SPAWN_TOO_LONG;
    }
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
    char cmd_tok[128];
    long tok_rc = next_cmd_token(&p, cmd_tok, sizeof(cmd_tok));
    if (tok_rc <= 0L)
    {
        if (err_cap > 0)
            err_tok[0] = '\0';
        return (tok_rc == 0L) ? DUET_SHELL_SPAWN_NOT_FOUND : tok_rc;
    }

    /* Optional compatibility prefixes matching kernel shell `linuxexec` / `peexec`. */
    unsigned long extra_flags = 0;
    const int is_linuxexec = (strcmp(cmd_tok, "linuxexec") == 0);
    if (is_linuxexec || strcmp(cmd_tok, "peexec") == 0)
    {
        if (is_linuxexec)
            extra_flags |= DUET_SPAWN_FLAG_LINUX_ABI;
        tok_rc = next_cmd_token(&p, cmd_tok, sizeof(cmd_tok));
        if (tok_rc <= 0L)
        {
            if (err_cap > 0)
                err_tok[0] = '\0';
            return (tok_rc == 0L) ? DUET_SHELL_SPAWN_NOT_FOUND : tok_rc;
        }
    }

    const size_t tok_len = strlen(cmd_tok);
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
    int too_long = 0;

    if (str_has_char(cmd_tok, '/'))
    {
        const char* lead = (cmd_tok[0] == '/') ? "" : "/";
        long pid = try_spawn_joined(lead, cmd_tok, "", args_tail, extra_flags, stdio, out_proc_handle, &too_long);
        if (pid > 0)
            return pid;
        if (!has_dot)
        {
            pid = try_spawn_joined(lead, cmd_tok, ".exe", args_tail, extra_flags, stdio, out_proc_handle, &too_long);
            if (pid > 0)
                return pid;
            pid = try_spawn_joined(lead, cmd_tok, ".elf", args_tail, extra_flags, stdio, out_proc_handle, &too_long);
            if (pid > 0)
                return pid;
        }
        return too_long ? DUET_SHELL_SPAWN_TOO_LONG : DUET_SHELL_SPAWN_NOT_FOUND;
    }

    long pid = try_spawn_joined("/bin/", cmd_tok, "", args_tail, extra_flags, stdio, out_proc_handle, &too_long);
    if (pid > 0)
        return pid;
    if (!has_dot)
    {
        pid = try_spawn_joined("/bin/", cmd_tok, ".exe", args_tail, extra_flags, stdio, out_proc_handle, &too_long);
        if (pid > 0)
            return pid;
        pid = try_spawn_joined("/bin/", cmd_tok, ".elf", args_tail, extra_flags, stdio, out_proc_handle, &too_long);
        if (pid > 0)
            return pid;
    }
    pid = try_spawn_joined("/disk/0/", cmd_tok, "", args_tail, extra_flags, stdio, out_proc_handle, &too_long);
    if (pid > 0)
        return pid;
    if (!has_dot)
    {
        pid = try_spawn_joined("/disk/0/", cmd_tok, ".exe", args_tail, extra_flags, stdio, out_proc_handle, &too_long);
        if (pid > 0)
            return pid;
    }
    pid = try_spawn_joined("/disk/0/bin/", cmd_tok, "", args_tail, extra_flags, stdio, out_proc_handle, &too_long);
    if (pid > 0)
        return pid;
    return too_long ? DUET_SHELL_SPAWN_TOO_LONG : DUET_SHELL_SPAWN_NOT_FOUND;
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
static int dispatch(const duet_shell_session_t* session, const char* raw_line)
{
    if (raw_line[0] == '\0')
        return 0;

    char work[256];
    size_t raw_len = strlen(raw_line);
    if (raw_len >= sizeof(work))
    {
        put_str(session, "error: line too long; not run\n");
        return 0;
    }
    memcpy(work, raw_line, raw_len + 1u);

    char* stages[DUET_SHELL_MAX_STAGES];
    int has_pipe = 0;
    int stage_count = split_pipeline_stages(work, stages, DUET_SHELL_MAX_STAGES, &has_pipe);
    if (stage_count < 0)
    {
        put_str(session, "syntax error: invalid pipeline\n");
        return 0;
    }
    if (stage_count == 1 && stages[0][0] == '\0')
        return 0;

    /* Fast path for single-stage builtins (preserves exact v0 behavior). */
    if (!has_pipe && stage_count == 1 && is_builtin_stage(stages[0]))
        return run_builtin_stage(session, stages[0], 0, 0);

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
                put_str(session, "pipeline error: pipe allocation failed\n");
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
            (void)run_builtin_stage(session, stages[i], next_write, 1);
            if (next_write != 0)
            {
                (void)duet_handle_close(next_write);
                next_write = 0;
            }
            prev_read = next_read;
            continue;
        }

        /* A stream with no pipe on it stays on the stdio this shell itself
         * inherited (a terminal emulator's PTY slave), so a program started
         * here talks to the same terminal. 0 -- nothing inherited -- keeps
         * the kernel console default. */
        duet_spawn_stdio_t stdio;
        stdio.stdin_handle = (prev_read != 0) ? prev_read : duet_get_inherited_std(0);
        stdio.stdout_handle = (next_write != 0) ? next_write : duet_get_inherited_std(1);
        stdio.stderr_handle = duet_get_inherited_std(2);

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
            if (pid == DUET_SHELL_SPAWN_TOO_LONG)
            {
                put_str(session, "command line too long: ");
                put_str(session, failed_tok[0] != '\0' ? failed_tok : stages[i]);
                put_str(session, "\n");
            }
            else if (pid == DUET_SHELL_SPAWN_BAD_QUOTE)
            {
                put_str(session, "syntax error: bad quoting: ");
                put_str(session, stages[i]);
                put_str(session, "\n");
            }
            else if (!has_pipe && stage_count == 1)
            {
                put_str(session, "unknown command: ");
                put_str(session, raw_line);
                put_str(session, "\n");
            }
            else
            {
                put_str(session, "pipeline error: spawn failed: ");
                put_str(session, failed_tok[0] != '\0' ? failed_tok : stages[i]);
                put_str(session, "\n");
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

// GAP: one display column per codepoint (no wcwidth table: East-Asian wide
// glyphs and combining marks mis-erase) -- revisit when the shell gains one.
/* Pop the last UTF-8 codepoint from the line buffer and, when the shell owns
 * echo, erase its single display column. A trailing run of 1-3 continuation
 * bytes (10xxxxxx) is popped together with the byte before it only when that
 * byte is an RFC 3629 lead byte whose encoded length matches the run exactly;
 * anything else (stray continuation byte, truncated or over-long run) pops one
 * byte. Returns 1 when a byte/codepoint was removed, 0 when the buffer was
 * already empty. Shared by Backspace, Ctrl-U and Ctrl-W so all three agree on
 * what one erase means. */
static int line_pop_codepoint(duet_shell_session_t* s)
{
    if (s->pos == 0u)
        return 0;
    size_t start = s->pos - 1u;
    size_t lead = start;
    while (lead > 0u && s->pos - lead < 4u && (((unsigned char)s->line[lead]) & 0xC0u) == 0x80u)
        --lead;
    if (lead != start)
    {
        const unsigned char lb = (unsigned char)s->line[lead];
        const size_t run = s->pos - 1u - lead;
        const size_t want = (lb >= 0xF0u && lb <= 0xF4u)   ? 3u
                            : (lb >= 0xE0u && lb <= 0xEFu) ? 2u
                            : (lb >= 0xC2u && lb <= 0xDFu) ? 1u
                                                           : 0u;
        if (want != 0u && run == want)
            start = lead;
    }
    s->pos = start;
    if (s->local_echo)
        put_str(s, "\b \b");
    return 1;
}

static int str_starts_with(const char* s, const char* prefix)
{
    if (s == NULL || prefix == NULL)
        return 0;
    size_t i = 0u;
    while (prefix[i] != '\0')
    {
        if (s[i] != prefix[i])
            return 0;
        ++i;
    }
    return 1;
}

/* Strict unsigned decimal parser matching DevPtsParsePath rules:
 * rejects empty strings, signs, leading zeros on multi-digit numbers,
 * non-digits, and u32 overflow. */
static int parse_u32_strict(const char* s, unsigned int* out_val)
{
    if (s == NULL || s[0] == '\0' || out_val == NULL)
        return 0;
    if (s[0] == '0' && s[1] != '\0')
        return 0;
    unsigned long long acc = 0ULL;
    for (size_t i = 0u; s[i] != '\0'; ++i)
    {
        const char ch = s[i];
        if (ch < '0' || ch > '9')
            return 0;
        const unsigned long long digit = (unsigned long long)(unsigned char)(ch - '0');
        acc = (acc * 10ULL) + digit;
        if (acc > 0xFFFFFFFFULL)
            return 0;
    }
    *out_val = (unsigned int)acc;
    return 1;
}

/* Accept either "<N>" or "/dev/pts/<N>" (strict decimal <N>). */
static int parse_pts_spec(const char* spec, unsigned int* out_pts_index)
{
    if (spec == NULL || spec[0] == '\0' || out_pts_index == NULL)
        return 0;
    if (str_starts_with(spec, "/dev/pts/"))
        return parse_u32_strict(spec + 9u, out_pts_index);
    return parse_u32_strict(spec, out_pts_index);
}

static int duet_shell_format_pts_path(unsigned int pts_index, char* dst, size_t cap)
{
    if (dst == NULL || cap < 12u)
        return 0;
    char num_buf[12];
    size_t num_len = uint_to_dec(pts_index, num_buf);
    const char prefix[] = "/dev/pts/";
    const size_t prefix_len = 9u;
    if (prefix_len + num_len + 1u > cap)
        return 0;
    memcpy(dst, prefix, prefix_len);
    memcpy(dst + prefix_len, num_buf, num_len);
    dst[prefix_len + num_len] = '\0';
    return 1;
}

static int duet_shell_parse_pty_args(int argc, const char* const* argv, const char* duet_pts_env,
                                     duet_shell_pty_config_t* out_cfg)
{
    if (out_cfg == NULL)
        return -1;
    out_cfg->kind = DUET_SHELL_ATTACH_NONE;
    out_cfg->pts_index = 0u;
    out_cfg->pty_fd = -1L;
    out_cfg->local_echo = 1;
    out_cfg->explicit_echo_set = 0;

    int saw_pts = 0;
    int saw_pty_fd = 0;

    if (argc > 1 && argv != NULL)
    {
        for (int i = 1; i < argc; ++i)
        {
            const char* arg = argv[i];
            if (arg == NULL)
                return -1;
            if (strcmp(arg, "--pts") == 0)
            {
                if (i + 1 >= argc || argv[i + 1] == NULL)
                    return -1;
                unsigned int idx = 0u;
                if (!parse_pts_spec(argv[++i], &idx))
                    return -1;
                saw_pts = 1;
                out_cfg->kind = DUET_SHELL_ATTACH_PTS_INDEX;
                out_cfg->pts_index = idx;
            }
            else if (str_starts_with(arg, "--pts="))
            {
                unsigned int idx = 0u;
                if (!parse_pts_spec(arg + 6u, &idx))
                    return -1;
                saw_pts = 1;
                out_cfg->kind = DUET_SHELL_ATTACH_PTS_INDEX;
                out_cfg->pts_index = idx;
            }
            else if (strcmp(arg, "--pty-fd") == 0)
            {
                if (i + 1 >= argc || argv[i + 1] == NULL)
                    return -1;
                unsigned int fd_val = 0u;
                if (!parse_u32_strict(argv[++i], &fd_val) || fd_val > 0x7FFFFFFFu)
                    return -1;
                saw_pty_fd = 1;
                out_cfg->kind = DUET_SHELL_ATTACH_PTY_FD;
                out_cfg->pty_fd = (long)fd_val;
            }
            else if (str_starts_with(arg, "--pty-fd="))
            {
                unsigned int fd_val = 0u;
                if (!parse_u32_strict(arg + 9u, &fd_val) || fd_val > 0x7FFFFFFFu)
                    return -1;
                saw_pty_fd = 1;
                out_cfg->kind = DUET_SHELL_ATTACH_PTY_FD;
                out_cfg->pty_fd = (long)fd_val;
            }
            else if (strcmp(arg, "--no-echo") == 0 || strcmp(arg, "--pty-echo") == 0)
            {
                out_cfg->local_echo = 0;
                out_cfg->explicit_echo_set = 1;
            }
            else if (strcmp(arg, "--local-echo") == 0)
            {
                out_cfg->local_echo = 1;
                out_cfg->explicit_echo_set = 1;
            }
            else
            {
                return -1;
            }
        }
    }

    if (saw_pts && saw_pty_fd)
        return -1;

    if (!saw_pts && !saw_pty_fd && duet_pts_env != NULL && duet_pts_env[0] != '\0')
    {
        unsigned int env_idx = 0u;
        if (!parse_pts_spec(duet_pts_env, &env_idx))
            return -1;
        out_cfg->kind = DUET_SHELL_ATTACH_PTS_INDEX;
        out_cfg->pts_index = env_idx;
    }

    return 0;
}

static int duet_shell_session_refresh_winsize(duet_shell_session_t* s)
{
    if (s == NULL || !s->attached || s->ops.get_winsize == NULL)
        return -1;
    duet_shell_winsize_t ws;
    ws.rows = 0u;
    ws.cols = 0u;
    ws.xpixel = 0u;
    ws.ypixel = 0u;
    if (s->ops.get_winsize(s->ops.ctx, s->pty_handle, &ws) != 0)
        return -1;
    if (ws.rows == 0u || ws.cols == 0u)
        return -1;
    const int changed = (ws.rows != s->winsize.rows || ws.cols != s->winsize.cols || ws.xpixel != s->winsize.xpixel ||
                         ws.ypixel != s->winsize.ypixel)
                            ? 1
                            : 0;
    s->winsize = ws;
    return changed;
}

static void duet_shell_session_detach(duet_shell_session_t* s)
{
    if (s == NULL)
        return;
    if (s->attached)
    {
        if (s->owns_handle && s->pty_handle >= 0L && s->ops.close_fn != NULL)
            (void)s->ops.close_fn(s->ops.ctx, s->pty_handle);
        s->attached = 0;
        s->owns_handle = 0;
        s->pty_handle = -1L;
        s->detached = 1;
    }
}

static int duet_shell_session_attach(duet_shell_session_t* s, const duet_shell_pty_config_t* cfg,
                                     const duet_shell_io_ops_t* ops)
{
    if (s == NULL || cfg == NULL || ops == NULL)
        return -1;

    memset(s, 0, sizeof(*s));
    s->pty_handle = 0L;
    s->local_echo = 1;
    s->pty_echo_enabled = 0;
    s->winsize.rows = 24u;
    s->winsize.cols = 80u;
    s->ops = *ops;

    if (cfg->kind == DUET_SHELL_ATTACH_PTS_INDEX)
    {
        if (ops->open_pts == NULL)
            return -1;
        int pty_echo = 0;
        long h = ops->open_pts(ops->ctx, cfg->pts_index, &pty_echo);
        if (h < 0L)
            return -1;
        s->attached = 1;
        s->owns_handle = 1;
        s->has_pts_index = 1;
        s->pts_index = cfg->pts_index;
        s->pty_handle = h;
        s->pty_echo_enabled = pty_echo ? 1 : 0;
    }
    else if (cfg->kind == DUET_SHELL_ATTACH_PTY_FD)
    {
        if (cfg->pty_fd < 0L)
            return -1;
        s->attached = 1;
        s->owns_handle = 0;
        s->has_pts_index = 0;
        s->pts_index = 0u;
        s->pty_handle = cfg->pty_fd;
        s->pty_echo_enabled = 0;
    }

    if (s->attached)
    {
        /* Coordinate raw/echo termios so Terminal master + usershell slave
         * NEVER double-echo: local_echo and pty_echo_enabled are mutually
         * exclusive. */
        const int want_raw_no_echo = (cfg->explicit_echo_set && !cfg->local_echo) ? 0 : 1;
        if (ops->configure_pty != NULL)
        {
            int pty_echo_now = s->pty_echo_enabled;
            if (ops->configure_pty(ops->ctx, s->pty_handle, want_raw_no_echo, &pty_echo_now) == 0)
                s->pty_echo_enabled = pty_echo_now ? 1 : 0;
        }
        else if (cfg->explicit_echo_set)
        {
            s->pty_echo_enabled = cfg->local_echo ? 0 : 1;
        }
        s->local_echo = s->pty_echo_enabled ? 0 : 1;
        (void)duet_shell_session_refresh_winsize(s);
    }
    else
    {
        s->local_echo = 1;
        s->pty_echo_enabled = 0;
    }

    put_str(s, "DuetOS userland shell v0\n");
    put_str(s, "pid=");
    put_int(s, current_shell_pid(s));
    put_str(s, "\n");
    put_str(s, "type 'help' for commands.\n");
    put_str(s, "duet$ ");
    return 0;
}

/* Process one read chunk for `s`. Returns:
 *   0  -> EAGAIN (no bytes ready yet; caller may pump/yield and retry)
 *   1  -> bytes processed, session still running
 *   2  -> clean exit via `exit` command or Ctrl-D
 *  -1  -> EOF or read error (session marked exited + eof_seen) */
static int duet_shell_session_poll_once(duet_shell_session_t* s)
{
    if (s == NULL || s->exited)
        return -1;

    char chunk[64];
    long n = -1L;
    if (s->ops.read_fn != NULL)
        n = s->ops.read_fn(s->ops.ctx, s->pty_handle, chunk, sizeof(chunk));
    else
        n = (long)read(STDIN_FILENO, chunk, sizeof(chunk));

    if (n == DUET_SHELL_ERR_AGAIN)
        return 0;

    if (n <= 0L)
    {
        s->eof_seen = 1;
        s->exited = 1;
        s->exit_code = current_shell_pid(s);
        if (!s->attached)
        {
            /* Read failed (e.g. stdin closed) — exit cleanly so
             * the reaper logs a clean round-trip rather than
             * leaving the task in a busy spin. */
            put_str(s, "\n[shell] stdin closed — exiting\n");
        }
        return -1;
    }

    if (n > (long)sizeof(chunk))
        n = (long)sizeof(chunk);

    for (long i = 0L; i < n; ++i)
    {
        const char c = chunk[(size_t)i];
        const unsigned char uc = (unsigned char)c;

        if (s->esc_state != 0 && c != '\x03')
        {
            s->prev_cr = 0;
            if (s->esc_state == 1)
            {
                if (c == '[')
                    s->esc_state = 2;
                else if (c == 'O')
                    s->esc_state = 3;
                else
                    s->esc_state = 0;
            }
            else if (s->esc_state == 2)
            {
                if (uc >= 0x40u && uc <= 0x7Eu)
                    s->esc_state = 0;
                else if (uc == 0x1Bu)
                    s->esc_state = 1;
                else if (!(uc >= 0x20u && uc <= 0x3Fu))
                    s->esc_state = 0;
            }
            else
            {
                s->esc_state = 0;
            }
            continue;
        }
        if (uc == 0x1Bu)
        {
            s->prev_cr = 0;
            s->esc_state = 1;
            continue;
        }
        if (c == '\x03')
            s->esc_state = 0;

        if (c == '\n' && s->prev_cr)
        {
            /* Absorb LF immediately following CR from CRLF PTY/serial input. */
            s->prev_cr = 0;
            continue;
        }
        if (c == '\n' || c == '\r')
        {
            s->prev_cr = (c == '\r') ? 1 : 0;
            /* Echo the newline only when the shell owns local echo (no
             * double-echo when the PTY line discipline already echoed it). */
            if (s->local_echo)
                put_str(s, "\n");
            if (s->line_overflow)
            {
                s->line_overflow = 0;
                s->pos = 0u;
                put_str(s, "error: line too long (max ");
                put_int(s, (int)(sizeof(s->line) - 1u));
                put_str(s, " bytes); not run\n");
                put_str(s, "duet$ ");
                continue;
            }
            s->line[s->pos] = '\0';
            int rc = dispatch(s, s->line);
            s->pos = 0u;
            if (rc != 0)
            {
                s->exited = 1;
                s->exit_code = current_shell_pid(s);
                return 2;
            }
            put_str(s, "duet$ ");
        }
        else if (c == '\x7F' || c == '\b')
        {
            s->prev_cr = 0;
            if (line_pop_codepoint(s) && s->local_echo)
                s->line_overflow = 0;
        }
        else if (c == '\x15')
        {
            /* Ctrl-U (VKILL): erase entire current input line, one codepoint
             * (= one display column) at a time. */
            s->prev_cr = 0;
            s->line_overflow = 0;
            while (line_pop_codepoint(s))
            {
            }
        }
        else if (c == '\x17')
        {
            /* Ctrl-W (VWERASE): erase trailing whitespace then previous word,
             * codepoint by codepoint. Continuation bytes are never ' '/'\t',
             * so each word-loop step pops a whole codepoint. */
            s->prev_cr = 0;
            int erased = 0;
            while (s->pos > 0u && (s->line[s->pos - 1u] == ' ' || s->line[s->pos - 1u] == '\t'))
                erased |= line_pop_codepoint(s);
            while (s->pos > 0u && s->line[s->pos - 1u] != ' ' && s->line[s->pos - 1u] != '\t')
                erased |= line_pop_codepoint(s);
            if (erased && s->local_echo)
                s->line_overflow = 0;
        }
        else if (c == '\x03')
        {
            /* Ctrl-C (VINTR): cancel current line and show a fresh prompt. */
            s->prev_cr = 0;
            s->line_overflow = 0;
            s->pos = 0u;
            if (s->local_echo)
                put_str(s, "^C\n");
            put_str(s, "duet$ ");
        }
        else if (c == '\x04')
        {
            /* Ctrl-D (VEOF): exit cleanly when pressed on an empty line. */
            s->prev_cr = 0;
            if (s->pos == 0u)
            {
                if (s->local_echo)
                    put_str(s, "\n");
                s->exited = 1;
                s->exit_code = current_shell_pid(s);
                return 2;
            }
        }
        else if (c == '\x0C')
        {
            /* Ctrl-L: clear screen and redraw prompt + current line buffer. */
            s->prev_cr = 0;
            put_str(s, "\x1b[2J\x1b[H");
            put_str(s, "duet$ ");
            if (s->pos > 0u)
                write_sink(s, 0, s->line, s->pos);
        }
        else if ((uc >= 0x20u && uc < 0x7Fu) || c == '\t' || is_valid_utf8_byte(uc))
        {
            s->prev_cr = 0;
            if (s->pos + 1u < sizeof(s->line))
            {
                s->line[s->pos++] = c;
                /* Echo locally only when shell owns echo (never double-echo
                 * over a PTY whose line discipline already has ECHO active). */
                if (s->local_echo)
                    write_sink(s, 0, &c, 1u);
            }
            else
            {
                s->line_overflow = 1;
            }
        }
        else
        {
            /* Ignore stray non-printable control bytes. */
            s->prev_cr = 0;
        }
    }
    return 1;
}

static inline const char* duet_shell_find_env_value(const char* const* envp, const char* key)
{
    if (envp == NULL || key == NULL || key[0] == '\0')
        return NULL;
    const size_t key_len = strlen(key);
    for (size_t i = 0u; envp[i] != NULL; ++i)
    {
        const char* entry = envp[i];
        if (str_starts_with(entry, key) && entry[key_len] == '=')
            return entry + key_len + 1u;
    }
    return NULL;
}

static int duet_shell_run_with_args(int argc, const char* const* argv, const char* duet_pts_env,
                                    const duet_shell_io_ops_t* ops)
{
    duet_shell_pty_config_t cfg;
    if (duet_shell_parse_pty_args(argc, argv, duet_pts_env, &cfg) != 0)
        return -1;

    duet_shell_session_t session;
    if (duet_shell_session_attach(&session, &cfg, ops) != 0)
        return -1;

    for (;;)
    {
        int step = duet_shell_session_poll_once(&session);
        if (step == 0)
        {
            if (session.ops.sleep_ms_fn != NULL)
                session.ops.sleep_ms_fn(session.ops.ctx, 1UL);
            continue;
        }
        if (step != 1)
            break;
    }

    int code = session.exit_code;
    duet_shell_session_detach(&session);
    return code;
}

#ifndef DUET_SHELL_HOST_TEST
static long native_open_pts(void* ctx, unsigned int pts_index, int* out_pty_echo_enabled)
{
    (void)ctx;
    char path[32];
    if (!duet_shell_format_pts_path(pts_index, path, sizeof(path)))
        return -1L;
    const unsigned long h = duet_file_open(path);
    if (h == 0UL)
        return -1L;
    if (out_pty_echo_enabled != NULL)
    {
        duet_termios_t tio;
        if (duet_pty_ioctl(h, DUET_TCGETS, &tio, sizeof(tio)) == 0)
            *out_pty_echo_enabled = ((tio.lflag & DUET_PTY_ECHO) != 0U) ? 1 : 0;
        else
            *out_pty_echo_enabled = 0;
    }
    return (long)h;
}

static int native_configure_pty(void* ctx, long handle, int want_raw_no_echo, int* out_pty_echo_enabled)
{
    (void)ctx;
    if (handle <= 0L)
        return -1;
    duet_termios_t tio;
    if (duet_pty_ioctl((unsigned long)handle, DUET_TCGETS, &tio, sizeof(tio)) != 0)
        return -1;
    if (want_raw_no_echo)
        tio.lflag &= ~(DUET_PTY_ICANON | DUET_PTY_ECHO);
    else
        tio.lflag |= DUET_PTY_ECHO;
    if (duet_pty_ioctl((unsigned long)handle, DUET_TCSETS, &tio, sizeof(tio)) != 0)
        return -1;
    if (out_pty_echo_enabled != NULL)
        *out_pty_echo_enabled = ((tio.lflag & DUET_PTY_ECHO) != 0U) ? 1 : 0;
    return 0;
}

static int native_get_winsize(void* ctx, long handle, duet_shell_winsize_t* out_ws)
{
    (void)ctx;
    if (handle <= 0L || out_ws == NULL)
        return -1;
    duet_winsize_t ws;
    if (duet_pty_ioctl((unsigned long)handle, DUET_TIOCGWINSZ, &ws, sizeof(ws)) != 0)
        return -1;
    out_ws->rows = ws.ws_row;
    out_ws->cols = ws.ws_col;
    out_ws->xpixel = ws.ws_xpixel;
    out_ws->ypixel = ws.ws_ypixel;
    return 0;
}

static long native_read_fn(void* ctx, long handle, void* buf, size_t len)
{
    (void)ctx;
    if (handle > 0L)
    {
        const long n = duet_handle_read((unsigned long)handle, buf, len);
        if (n >= 0L)
            return n;
        const unsigned mask = duet_pty_poll((unsigned long)handle);
        if ((mask & DUET_PTY_POLLIN) != 0U)
            return duet_handle_read((unsigned long)handle, buf, len);
        if ((mask & (DUET_PTY_POLLHUP | DUET_PTY_POLLERR)) != 0U)
            return 0L;
        return DUET_SHELL_ERR_AGAIN;
    }
    return (long)read(STDIN_FILENO, buf, len);
}

static long native_write_fn(void* ctx, long handle, const void* buf, size_t len)
{
    (void)ctx;
    if (handle > 0L)
    {
        for (int tries = 0; tries < 256; ++tries)
        {
            const long n = duet_handle_write((unsigned long)handle, buf, len);
            if (n != 0L)
                return n;
            const unsigned mask = duet_pty_poll((unsigned long)handle);
            if ((mask & (DUET_PTY_POLLHUP | DUET_PTY_POLLERR)) != 0U)
                return -1L;
            duet_sleep_ms(1UL);
        }
        return 0L;
    }
    return (long)write(STDOUT_FILENO, buf, len);
}

static int native_close_fn(void* ctx, long handle)
{
    (void)ctx;
    if (handle > 0L)
        return duet_handle_close((unsigned long)handle);
    return 0;
}

static int native_getpid_fn(void* ctx)
{
    (void)ctx;
    return getpid();
}

static void native_sleep_ms_fn(void* ctx, unsigned long ms)
{
    (void)ctx;
    duet_sleep_ms(ms);
}

int main(int argc, char** argv, char** envp)
{
    duet_shell_io_ops_t ops;
    ops.ctx = NULL;
    ops.open_pts = native_open_pts;
    ops.configure_pty = native_configure_pty;
    ops.get_winsize = native_get_winsize;
    ops.read_fn = native_read_fn;
    ops.write_fn = native_write_fn;
    ops.close_fn = native_close_fn;
    ops.getpid_fn = native_getpid_fn;
    ops.sleep_ms_fn = native_sleep_ms_fn;
    const char* duet_pts_env = duet_shell_find_env_value((const char* const*)envp, "DUET_PTS");
    return duet_shell_run_with_args(argc, (const char* const*)argv, duet_pts_env, &ops);
}
#endif
