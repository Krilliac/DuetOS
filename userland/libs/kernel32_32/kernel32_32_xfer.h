/*
 * userland/libs/kernel32_32/kernel32_32_xfer.h
 *
 * The one transfer path behind the PE32 kernel32 ReadFile and WriteFile.
 * Freestanding; the includer supplies duet_syscall3/5 (duet32_syscall.h in
 * the DLL, a fake kernel in tests/host/test_dp_win32_kernel32_32_fs.c).
 */
#ifndef DUETOS_KERNEL32_32_XFER_H
#define DUETOS_KERNEL32_32_XFER_H

/* How a pointer travels in a syscall register. A 64-bit host test overrides
 * it to keep the whole address. */
#ifndef DUET32_XFER_ARG
#define DUET32_XFER_ARG(p) ((unsigned)(unsigned long)(p))
#endif

/* Move `n` bytes between `buf` and file handle `h`: through the cursor
 * (SYS_FILE_READ 21 / SYS_FILE_WRITE 43), or at `off` when `positional`
 * (SYS_FILE_READ_AT 242 / SYS_FILE_WRITE_AT 243). Returns the bytes moved, or
 * -1 when the kernel refused the request. The caller holds the handle's
 * transfer lock for a cursor transfer. `buf` is borrowed for the call.
 *
 * The kernel moves at most one 4 KiB stage per syscall, so this loops until
 * the request is done, a syscall moves nothing, or one fails; a failure after
 * progress reports the progress. Never read a pipe or terminal through this
 * (Duet32HandleIsStream): their read returns what is there, and a second one
 * would wait for data that may never come. A write completes the buffer on
 * every kind of handle. */
static inline long long Duet32FileTransfer(int is_write, unsigned h, const void* buf, unsigned n, int positional,
                                           unsigned long long off)
{
    const unsigned char* at = (const unsigned char*)buf;
    unsigned done = 0;
    do
    {
        const unsigned long long pos = off + done;
        const int rv = positional ? duet_syscall5(is_write ? 243 : 242, h, DUET32_XFER_ARG(at + done), n - done,
                                                  (unsigned)pos, (unsigned)(pos >> 32))
                                  : duet_syscall3(is_write ? 43 : 21, h, DUET32_XFER_ARG(at + done), n - done);
        if (rv < 0)
            return done != 0 ? (long long)done : -1;
        if (rv == 0)
            break;
        done += (unsigned)rv;
    } while (done < n);
    return (long long)done;
}

#endif /* DUETOS_KERNEL32_32_XFER_H */
