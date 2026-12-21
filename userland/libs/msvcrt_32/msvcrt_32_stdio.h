/*
 * userland/libs/msvcrt_32/msvcrt_32_stdio.h
 *
 * Shared stdio structures, ABI assertions, and pure path/mode/seek
 * helpers for the i386 (PE32) msvcrt.dll companion. Freestanding and
 * syscall-free so tests/host/test_pe32_surface_abi.cpp can verify
 * the 32-byte _iob stride, path narrowing, mode parsing, and seek
 * resolution directly on the host.
 */

#ifndef DUETOS_MSVCRT_32_STDIO_H
#define DUETOS_MSVCRT_32_STDIO_H

#ifdef __cplusplus
#define DUET32_MSVCRT_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define DUET32_MSVCRT_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

/* Classic i386 MSVC _iobuf (FILE) is 32 bytes (8 x 32-bit fields), half
 * the x86_64 48-byte stride. Callers compute &_iob[1] as _iob + 32,
 * so changing this stride breaks stdout/stderr indexing. */
struct _msvcrt_iobuf
{
    char pad[32];
};

DUET32_MSVCRT_STATIC_ASSERT(sizeof(struct _msvcrt_iobuf) == 32, "i386 msvcrt _iobuf stride must be 32 bytes");

typedef struct
{
    unsigned handle; /* kernel opaque file handle (tag 0x100..0x10F, gen bits 12..30) */
    int eof;
    int err;
} DUET32_FILE;

DUET32_MSVCRT_STATIC_ASSERT(sizeof(DUET32_FILE) == 12, "i386 DUET32_FILE must be 12 bytes");

/* Kernel Win32 file-handle band predicate (mirror Process::kWin32HandleBase). */
static inline int msvcrt32_is_file_handle(unsigned h)
{
    const unsigned tag = h & 0xFFFu;
    const unsigned gen = h >> 12;
    return h <= 0x7FFFFFFFu && gen != 0u && tag >= 0x100u && tag < 0x110u;
}

/* Normalize Windows drive letters identically to kernel32_32
 * (A:/B:/C:/X: -> /disk/0, D:..Z: -> /disk/<letter-'C'>), convert '\' -> '/',
 * leave drive-less paths unchanged, and fail closed on buffer overflow. */
static inline int msvcrt32_normalize_path(const char* src, char* dst, int dst_cap)
{
    int i = 0;
    int j = 0;
    if (!src || !dst || dst_cap < 1)
        return 0;
    if (src[0] != '\0' && src[1] == ':' && ((src[0] >= 'A' && src[0] <= 'Z') || (src[0] >= 'a' && src[0] <= 'z')))
    {
        const char up = (src[0] >= 'a' && src[0] <= 'z') ? (char)(src[0] - 32) : src[0];
        const int vol = (up == 'A' || up == 'B' || up == 'C' || up == 'X') ? 0 : (int)(up - 'C');
        static const char kDisk[] = "/disk/";
        for (int k = 0; kDisk[k] != '\0'; ++k)
        {
            if (j >= dst_cap - 1)
            {
                dst[0] = '\0';
                return 0;
            }
            dst[j++] = kDisk[k];
        }
        if (vol >= 10)
        {
            if (j + 2 > dst_cap - 1)
            {
                dst[0] = '\0';
                return 0;
            }
            dst[j++] = (char)('0' + (vol / 10));
            dst[j++] = (char)('0' + (vol % 10));
        }
        else
        {
            if (j >= dst_cap - 1)
            {
                dst[0] = '\0';
                return 0;
            }
            dst[j++] = (char)('0' + vol);
        }
        if (src[2] != '\0' && src[2] != '/' && src[2] != '\\')
        {
            if (j >= dst_cap - 1)
            {
                dst[0] = '\0';
                return 0;
            }
            dst[j++] = '/';
        }
        i = 2;
    }
    while (src[i] != '\0')
    {
        if (j >= dst_cap - 1)
        {
            dst[0] = '\0';
            return 0;
        }
        const char c = src[i++];
        dst[j++] = (c == '\\') ? '/' : c;
    }
    dst[j] = '\0';
    return j;
}

#define MSVCRT32_MODE_INVALID 0
#define MSVCRT32_MODE_READ 1
#define MSVCRT32_MODE_WRITE 2
#define MSVCRT32_MODE_APPEND 3

/* Parse fopen mode string: returns READ / WRITE / APPEND or INVALID. */
static inline int msvcrt32_parse_mode(const char* mode)
{
    int kind;
    int plus = 0;
    int bt = 0;
    if (!mode || mode[0] == '\0')
        return MSVCRT32_MODE_INVALID;
    if (mode[0] == 'r')
        kind = MSVCRT32_MODE_READ;
    else if (mode[0] == 'w')
        kind = MSVCRT32_MODE_WRITE;
    else if (mode[0] == 'a')
        kind = MSVCRT32_MODE_APPEND;
    else
        return MSVCRT32_MODE_INVALID;

    for (int i = 1; mode[i] != '\0'; ++i)
    {
        const char c = mode[i];
        if (c == '+')
        {
            if (plus)
                return MSVCRT32_MODE_INVALID;
            plus = 1;
        }
        else if (c == 'b' || c == 't')
        {
            if (bt)
                return MSVCRT32_MODE_INVALID;
            bt = 1;
        }
        else
        {
            return MSVCRT32_MODE_INVALID;
        }
    }
    return kind;
}

/* Convert a SEEK_SET(0)/SEEK_CUR(1)/SEEK_END(2) offset into an absolute
 * non-negative SEEK_SET target <= INT32_MAX, because i386 syscall regs
 * zero-extend into the kernel's 64-bit TrapFrame. */
static inline int msvcrt32_resolve_seek(long long anchor, long long off, int whence, unsigned* out_offset,
                                        unsigned* out_whence)
{
    const long long max_off = 0x7FFFFFFFLL;
    long long target;
    if (!out_offset || !out_whence)
        return 0;
    if (whence == 0)
        target = off;
    else if (whence == 1 || whence == 2)
    {
        if (anchor < 0 || anchor > max_off)
            return 0;
        target = anchor + off;
    }
    else
        return 0;
    if (target < 0 || target > max_off)
        return 0;
    *out_offset = (unsigned)target;
    *out_whence = 0u;
    return 1;
}

#endif /* DUETOS_MSVCRT_32_STDIO_H */
