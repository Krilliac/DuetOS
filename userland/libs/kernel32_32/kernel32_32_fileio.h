/*
 * userland/libs/kernel32_32/kernel32_32_fileio.h
 *
 * Per-handle serialisation of file transfers in the i386 (PE32)
 * kernel32 companion. Freestanding: no libc, no kernel headers; the
 * only outside call is DUET32_FILE_IO_YIELD(), which the DLL maps to
 * SYS_YIELD and tests/host/test_kernel32_32_fileio.cpp maps to the
 * host scheduler.
 *
 * Why this exists
 * ---------------
 * Cursor-based transfers (ReadFile / WriteFile without OVERLAPPED,
 * SetFilePointer and friends) go through the handle's one shared
 * cursor; a seek and the following transfer are separate syscalls, so
 * every cursor-based transfer or move on a kernel file handle holds the
 * handle's lock for its duration.
 *
 * Overlapped transfers do NOT take the lock: they use the positional
 * SYS_FILE_READ_AT / SYS_FILE_WRITE_AT (242 / 243), which run at the
 * OVERLAPPED offset without using or moving the cursor (the kernel
 * still serialises operations per handle slot). Two threads issuing
 * overlapped transfers on one handle (the normal IOCP pattern) can no
 * longer read or write at each other's offset.
 *
 * Model
 * -----
 * DUET32_FILE_IO_STRIPES test-and-set locks, chosen by a multiplicative
 * hash of the handle value. Distinct handles can share a stripe (they
 * then serialise, which is correct, just slower); one handle always
 * maps to one stripe. Contended acquirers yield rather than spin hot.
 * Not recursive; the DLL never nests transfers. A thread killed while
 * holding a stripe would leave it held -- the same exposure as any
 * user-space lock in this DLL (CRITICAL_SECTION included).
 */
#ifndef DUETOS_KERNEL32_32_FILEIO_H
#define DUETOS_KERNEL32_32_FILEIO_H

#define DUET32_FILE_IO_STRIPES 64u

#ifndef DUET32_FILE_IO_YIELD
#define DUET32_FILE_IO_YIELD() duet_syscall0(3 /* SYS_YIELD */)
#endif

/* Stripe index of kernel file handle `h` (0 .. DUET32_FILE_IO_STRIPES-1). */
static inline unsigned Duet32FileIoStripe(unsigned h)
{
    return (h * 2654435761u) >> 26; /* top 6 bits: 64 stripes */
}

static inline void Duet32FileIoAcquire(volatile int* lock)
{
    while (__atomic_exchange_n(lock, 1, __ATOMIC_ACQUIRE) != 0)
    {
        while (__atomic_load_n(lock, __ATOMIC_RELAXED) != 0)
            DUET32_FILE_IO_YIELD();
    }
}

static inline void Duet32FileIoRelease(volatile int* lock)
{
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
}

#endif /* DUETOS_KERNEL32_32_FILEIO_H */
