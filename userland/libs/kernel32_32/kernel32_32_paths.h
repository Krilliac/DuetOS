/*
 * userland/libs/kernel32_32/kernel32_32_paths.h
 *
 * Freestanding pure-logic core for the i386 kernel32 companion's file
 * surface: Win32 path narrowing and the SetFilePointer move-resolution
 * arithmetic. No syscalls, no globals, no allocation — so the hosted
 * unit test (tests/host/test_kernel32_32_paths.cpp) can include this
 * header directly and pin the behaviour without a kernel or a PE32
 * process, exactly as gdi32_region.h / kernel32_nls_format.h do for
 * their DLLs.
 *
 * Callers: kernel32_32_fs.c.
 */

#ifndef DUETOS_KERNEL32_32_PATHS_H
#define DUETOS_KERNEL32_32_PATHS_H

/* Win32 dwMoveMethod. */
#define DUET32_FILE_BEGIN 0u
#define DUET32_FILE_CURRENT 1u
#define DUET32_FILE_END 2u

/*
 * Narrow a Win32 path to the kernel's ASCII form.
 *
 * DuetOS has one logical volume, so the drive letter is vestigial:
 * "C:\Foo\bar" and "\Foo\bar" both resolve to "/Foo/bar". Same
 * transform the 64-bit CreateFileW does inline — factored out here
 * because four entry points need it.
 *
 * Returns the length written (excluding the NUL), or 0 for a null /
 * empty source or a capacity too small to hold anything.
 */
static inline int Duet32NormalizePathA(const char* src, char* dst, int dst_cap)
{
    int i = 0;
    int j = 0;
    if (src == 0 || dst == 0 || dst_cap < 1)
        return 0;
    /* Map X:/x: onto the FAT32 disk mount (/disk/0) matching 64-bit
     * kernel32_io.c; strip other single-letter drive prefixes (e.g. C:)
     * onto the ramfs root. */
    if (src[0] != '\0' && src[1] == ':' && ((src[0] >= 'A' && src[0] <= 'Z') || (src[0] >= 'a' && src[0] <= 'z')))
    {
        if (src[0] == 'X' || src[0] == 'x')
        {
            static const char kDisk0[] = "/disk/0";
            for (int k = 0; kDisk0[k] != '\0' && j < dst_cap - 1; ++k)
                dst[j++] = kDisk0[k];
            if (src[2] != '\0' && src[2] != '/' && src[2] != '\\' && j < dst_cap - 1)
                dst[j++] = '/';
        }
        i = 2;
    }
    while (j < dst_cap - 1 && src[i] != '\0')
    {
        const char c = src[i];
        dst[j++] = (c == '\\') ? '/' : c;
        ++i;
    }
    dst[j] = '\0';
    return j;
}

/*
 * UTF-16 -> ASCII narrowing (Latin-1 low byte).
 *
 * Returns 0 with dst[0] = NUL when a code unit is above U+00FF (no byte
 * form) or the name does not fit dst_cap (no silent truncation); callers
 * treat 0 as an invalid name. The 64-bit Win32WidePathToNarrow fails the
 * same two ways.
 *
 * GAP: no real UTF-16 -> UTF-8 transcode - correct for ASCII /
 * Latin-1 only, so a PE32 path with non-Latin-1 characters is refused
 * rather than opened under another name. Transcoding needs a UTF-8
 * path contract in the VFS (kernel/fs), which does not exist yet; both
 * DLLs have to move together once it does.
 */
static inline int Duet32WideToAscii(const unsigned short* src, char* dst, int dst_cap)
{
    int i = 0;
    if (src == 0 || dst == 0 || dst_cap < 1)
        return 0;
    for (; src[i] != 0; ++i)
    {
        if (i >= dst_cap - 1)
        {
            dst[0] = '\0';
            return 0;
        }
        /* A code unit above 0xFF has no byte form: masking it would name a
         * different path (U+0100 becomes NUL). Fail instead; callers treat 0
         * as an invalid name. */
        if (src[i] > 0xFFu)
        {
            dst[0] = '\0';
            return 0;
        }
        dst[i] = (char)(unsigned char)src[i];
    }
    dst[i] = '\0';
    return i;
}

/*
 * Resolve a Win32 SetFilePointer move into the (offset, whence) pair
 * to hand SYS_FILE_SEEK.
 *
 * This exists because the 32-bit syscall ABI ZERO-extends its
 * arguments (see kernel32_32_internal.h): a negative distance passed
 * straight through would arrive at the kernel as a huge positive u64
 * and land at EOF instead of before it. A backwards move is therefore
 * rewritten here into a forward FILE_BEGIN seek against an anchor the
 * caller has already queried — the current cursor for FILE_CURRENT,
 * the file size for FILE_END.
 *
 * Returns 1 and writes both out-params when the move resolves; returns
 * 0 when Win32 rejects it (a negative distance from FILE_BEGIN, or an
 * unknown whence). Every relative move is converted to FILE_BEGIN so
 * the returned cursor stays in the unambiguous signed-eax range. This
 * v0 therefore rejects targets above INT_MAX as well as targets before
 * byte zero.
 */
static inline int Duet32ResolveSeekTarget(long long anchor, int distance, unsigned whence,
                                          unsigned long long* out_offset, unsigned* out_whence)
{
    const unsigned long long max_seek_offset = 0x7FFFFFFFULL;
    long long target = (whence == DUET32_FILE_BEGIN ? 0 : anchor) + (long long)distance;
    if (out_offset == 0 || out_whence == 0)
        return 0;
    if (whence != DUET32_FILE_BEGIN && whence != DUET32_FILE_CURRENT && whence != DUET32_FILE_END)
        return 0;
    if (target < 0 || (unsigned long long)target > max_seek_offset)
        return 0;
    *out_offset = (unsigned long long)target;
    *out_whence = DUET32_FILE_BEGIN;
    return 1;
}

/*
 * Compose SetFilePointer's (lDistanceToMove, *lpDistanceToMoveHigh)
 * pair into the signed 64-bit distance Win32 defines: with a high
 * dword the low dword is UNSIGNED and the two form one i64; without
 * one the low dword alone is a SIGNED 32-bit move.
 */
static inline long long Duet32ComposeMoveDistance(int low, const int* high_or_null)
{
    if (high_or_null == 0)
        return (long long)low;
    return (long long)(((unsigned long long)(unsigned)*high_or_null << 32) | (unsigned long long)(unsigned)low);
}

/*
 * Map a SYS_WIN32_EXT_OP FileSeek64 result position onto SetFilePointer's
 * return convention. With a high-dword out-pointer the full position
 * splits across (return, *high). Without one a position that does not
 * fit in 32 bits is a failure (Win32 returns INVALID_SET_FILE_POINTER).
 * Returns 1 and fills *out_low / *out_high on success, 0 otherwise.
 */
static inline int Duet32SplitSeekResult(unsigned long long pos, int has_high, unsigned* out_low, int* out_high)
{
    if (out_low == 0 || out_high == 0)
        return 0;
    if (!has_high && pos > 0xFFFFFFFFULL)
        return 0;
    *out_low = (unsigned)(pos & 0xFFFFFFFFULL);
    *out_high = (int)(unsigned)(pos >> 32);
    return 1;
}

#endif /* DUETOS_KERNEL32_32_PATHS_H */
