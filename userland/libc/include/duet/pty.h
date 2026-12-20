#pragma once

/*
 * DuetOS -- userland pseudo-terminal interface (native ABI).
 *
 * A PTY end is an ordinary opaque handle: open "/dev/ptmx" (master) or
 * "/dev/pts/<N>" (slave) with DUET_SYS_FILE_OPEN, move bytes with
 * duet_handle_read / duet_handle_write, close with duet_handle_close, and
 * control it with DUET_SYS_PTY_IOCTL through duet_pty_ioctl. A slave handle
 * can be passed to a child as stdio in duet_spawn_ex's stdio bundle.
 *
 * Reads and writes on these handles never block in the kernel:
 *   - duet_handle_read  returns -1 when nothing is readable yet (and for a
 *     dead handle), 0 at end of file, > 0 for bytes;
 *   - duet_handle_write returns 0 when the peer ring is full, -1 on hangup.
 * Use duet_pty_poll to wait. The libc read() / write() on an inherited PTY
 * stdio handle already wait this way, so a program that only uses
 * read(STDIN_FILENO) / write(STDOUT_FILENO) needs none of this.
 *
 * Request codes and layouts mirror kernel/drivers/tty/devpts.h, pty.h and
 * devpts_native.h; tests/host/test_devpts_native_lg.cpp pins the sizes.
 */

#include <stddef.h>
#include <stdint.h>

#define DUET_TCGETS 0x5401UL
#define DUET_TCSETS 0x5402UL
#define DUET_TCSETSW 0x5403UL
#define DUET_TCSETSF 0x5404UL
#define DUET_TIOCGWINSZ 0x5413UL
#define DUET_TIOCSWINSZ 0x5414UL
#define DUET_FIONREAD 0x541BUL
#define DUET_TIOCGPTN 0x80045430UL
#define DUET_TIOCSPTLCK 0x40045431UL
/* DuetOS readiness query: u32 mask of DUET_PTY_POLL* bits. */
#define DUET_PTY_IOC_POLL 0x80044450UL

#define DUET_PTY_POLLIN 0x0001U
#define DUET_PTY_POLLOUT 0x0004U
#define DUET_PTY_POLLERR 0x0008U
#define DUET_PTY_POLLHUP 0x0010U

/* duet_termios_t::iflag */
#define DUET_PTY_ICRNL (1U << 0)
#define DUET_PTY_IGNCR (1U << 1)
#define DUET_PTY_INLCR (1U << 2)
/* duet_termios_t::oflag */
#define DUET_PTY_ONLCR (1U << 0)
/* duet_termios_t::lflag */
#define DUET_PTY_ICANON (1U << 0)
#define DUET_PTY_ECHO (1U << 1)
#define DUET_PTY_ECHOE (1U << 2)
#define DUET_PTY_ISIG (1U << 3)
#define DUET_PTY_ECHOK (1U << 4)

#define DUET_ENOTTY 25

typedef struct duet_winsize
{
    uint16_t ws_row;
    uint16_t ws_col;
    uint16_t ws_xpixel;
    uint16_t ws_ypixel;
} duet_winsize_t;

typedef struct duet_termios
{
    uint32_t iflag;
    uint32_t oflag;
    uint32_t lflag;
    uint8_t verase;
    uint8_t veof;
    uint8_t vintr;
    uint8_t vkill;
    uint8_t vquit;
    uint8_t vsusp;
} duet_termios_t;

_Static_assert(sizeof(duet_winsize_t) == 8, "duet_winsize_t must match DevPtsWinsize");
_Static_assert(sizeof(duet_termios_t) == 20, "duet_termios_t must match PtyTermios");

/* Open a path with DUET_SYS_FILE_OPEN. Returns the handle (> 0) or 0. */
unsigned long duet_file_open(const char* path);

/* Raw DUET_SYS_PTY_IOCTL. `arg_len` must be the request's exact argument
 * size. Returns 0 or a negative errno (-DUET_EBADF, -DUET_ENOTTY,
 * -DUET_EINVAL, -DUET_EFAULT). */
long duet_pty_ioctl(unsigned long handle, unsigned long request, void* arg, size_t arg_len);

/* Readiness mask of a PTY end (DUET_PTY_POLL* bits). A handle that is not a
 * live PTY end reports DUET_PTY_POLLERR | DUET_PTY_POLLHUP. */
unsigned duet_pty_poll(unsigned long handle);

/* 1 when `handle` is a live PTY end, else 0. */
int duet_isatty(unsigned long handle);

/* Open a new pair: the master handle, already unlocked, plus the slave index
 * N of "/dev/pts/N". Returns 0, or -1 with *out_master == 0. */
int duet_pty_open_master(unsigned long* out_master, unsigned* out_index);

/* Open the slave end "/dev/pts/<index>". Returns the handle (> 0) or 0.
 * Only the process that opened the master may open its slave by path. */
unsigned long duet_pty_open_slave(unsigned index);
