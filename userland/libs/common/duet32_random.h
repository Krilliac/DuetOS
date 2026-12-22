/* duet32_random.h -- the kernel CSPRNG for the i386 DLLs.
 *
 * Include after duet32_syscall.h. No state, any thread. */
#ifndef DUETOS_USERLAND_LIBS_COMMON_DUET32_RANDOM_H
#define DUETOS_USERLAND_LIBS_COMMON_DUET32_RANDOM_H

/* SYS_RANDOM_BYTES (kernel/syscall/syscall.h): the number of bytes written;
 * a short count means the buffer must NOT be treated as random. */
#define SYS_RANDOM_BYTES 212

/* The kernel caps one SYS_RANDOM_BYTES call at 1 MiB (kRandomBytesMax). */
#define DUET32_RANDOM_CHUNK_MAX (1u << 20)

/* Fill `buf` from the kernel. Returns 1 only when every byte came from there;
 * a short count fails the whole request. */
static int duet32_random_fill(void* buf, unsigned len)
{
    const unsigned base = (unsigned)(unsigned long)buf;
    unsigned done = 0;
    while (done < len)
    {
        const unsigned room = len - done;
        const unsigned chunk = room < DUET32_RANDOM_CHUNK_MAX ? room : DUET32_RANDOM_CHUNK_MAX;
        const int wrote = duet_syscall2(SYS_RANDOM_BYTES, base + done, chunk);
        if (wrote < 0 || (unsigned)wrote != chunk)
            return 0;
        done += chunk;
    }
    return 1;
}

#endif
