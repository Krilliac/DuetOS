#ifndef DUETOS_USERLAND_VIEW_SYNC_H
#define DUETOS_USERLAND_VIEW_SYNC_H

/*
 * Write-back of a mapped file view. A view is a private copy of the file, so
 * writing all of it back would put old bytes over whatever reached the file
 * since. The caller keeps a second copy, `seen`: the bytes as they were last
 * read from or written to the file. Only bytes that differ from it are written.
 * Shared by the x86_64 and i386 kernel32.
 *
 * Freestanding, no state. Two calls for the same `seen` must not overlap; the
 * program may store to the view meanwhile (such a byte stays changed and goes
 * out with the next call). The buffer keeps the frame below the 4 KiB from
 * which the compiler calls __chkstk.
 */

/* Positional transfer on the file: bytes moved, 0 at the end of the file when
 * reading, negative on failure. With len 0 it moves nothing: the comparison got
 * DUET_VIEW_PROGRESS bytes further; a negative answer stops it. */
typedef long long (*DuetViewIo)(void* file, int write, void* buf, unsigned int len, unsigned long long off);

#define DUET_VIEW_CHUNK 2048u
/* Changes with fewer unchanged bytes than this between them share one write. */
#define DUET_VIEW_GAP 512u
#define DUET_VIEW_PROGRESS 0x10000u

static inline int duet_view_put(DuetViewIo io, void* file, unsigned char* buf, unsigned int len, unsigned long long off)
{
    unsigned int done = 0u;
    while (done < len)
    {
        const long long n = io(file, 1, buf + done, len - done, off + done);
        if (n <= 0)
            return 0;
        done += (unsigned int)n;
    }
    return 1;
}

/* Write the changed bytes of view[0..len), which starts at `file_off` of a file
 * of `file_size` bytes. Returns 0 when a transfer failed; what was not written
 * then still counts as changed. */
static inline int duet_view_write_back(const unsigned char* view, unsigned char* seen, unsigned long long len,
                                       unsigned long long file_off, unsigned long long file_size, DuetViewIo io,
                                       void* file)
{
    const volatile unsigned char* const now = view; /* the program's other threads may store to it */
    unsigned char buf[DUET_VIEW_CHUNK];
    unsigned char changed[DUET_VIEW_CHUNK / 8u];
    unsigned long long pos = 0u;
    for (;;)
    {
        while (pos < len && now[pos] == seen[pos])
        {
            ++pos;
            if ((pos & (DUET_VIEW_PROGRESS - 1u)) == 0u && io(file, 0, buf, 0u, file_off + pos) < 0)
                return 0;
        }
        if (pos == len)
            return 1;

        /* The changes from here on that fit one buffer and lie close together. */
        const unsigned long long left = len - pos;
        const unsigned int cap = left < DUET_VIEW_CHUNK ? (unsigned int)left : DUET_VIEW_CHUNK;
        unsigned int n = 1u;
        int holes = 0;
        for (unsigned int i = 1u; i < cap && i - n < DUET_VIEW_GAP; ++i)
        {
            if (now[pos + i] == seen[pos + i])
                continue;
            holes |= i != n;
            n = i + 1u;
        }

        /* Unchanged bytes in between keep what the file holds now. */
        const unsigned long long off = file_off + pos;
        for (unsigned int i = 0u; i < n; ++i)
            buf[i] = 0u;
        for (unsigned int got = 0u; holes && got < n;)
        {
            const long long r = io(file, 0, buf + got, n - got, off + got);
            if (r < 0)
                return 0;
            if (r == 0)
                break;
            got += (unsigned int)r;
        }
        for (unsigned int i = 0u; i < sizeof(changed); ++i)
            changed[i] = 0u;
        for (unsigned int i = 0u; i < n; ++i)
        {
            const unsigned char b = now[pos + i];
            if (holes && b == seen[pos + i])
                continue;
            buf[i] = b;
            changed[i / 8u] = (unsigned char)(changed[i / 8u] | (1u << (i % 8u)));
        }

        /* A positional write leaves no hole. The file ends before this change
         * only if somebody cut it short: fill up with zeros, not old bytes. */
        while (file_size < off)
        {
            unsigned char zero[64];
            const unsigned int z =
                off - file_size < sizeof(zero) ? (unsigned int)(off - file_size) : (unsigned int)sizeof(zero);
            for (unsigned int i = 0u; i < z; ++i)
                zero[i] = 0u;
            if (!duet_view_put(io, file, zero, z, file_size))
                return 0;
            file_size += z;
        }
        if (!duet_view_put(io, file, buf, n, off))
            return 0;
        if (file_size < off + n)
            file_size = off + n;
        for (unsigned int i = 0u; i < n; ++i)
            if ((changed[i / 8u] >> (i % 8u)) & 1u)
                seen[pos + i] = buf[i];
        pos += n;
    }
}

#endif /* DUETOS_USERLAND_VIEW_SYNC_H */
