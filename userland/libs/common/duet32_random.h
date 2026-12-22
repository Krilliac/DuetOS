/* duet32_random.h -- the kernel CSPRNG for the i386 DLLs.
 *
 * Include after duet32_syscall.h. No state, any thread. */
#ifndef DUETOS_USERLAND_LIBS_COMMON_DUET32_RANDOM_H
#define DUETOS_USERLAND_LIBS_COMMON_DUET32_RANDOM_H

/* SYS_RANDOM_BYTES (kernel/syscall/syscall.h): the number of bytes written;
 * a short count means the buffer must NOT be treated as random. */
#define SYS_RANDOM_BYTES 212

/* Fill `buf` from the kernel. Returns 1 only when every byte came from there. */
static int duet32_random_fill(void* buf, unsigned len)
{
    int wrote = duet_syscall2(SYS_RANDOM_BYTES, (unsigned)(unsigned long)buf, len);
    return (wrote >= 0 && (unsigned)wrote == len) ? 1 : 0;
}

#endif
