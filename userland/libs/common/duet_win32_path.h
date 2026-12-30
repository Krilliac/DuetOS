/*
 * userland/libs/common/duet_win32_path.h
 *
 * The one place where a Win32 file or directory name becomes a kernel path.
 *
 *   duet_full_path    what GetFullPathName answers for a name
 *   duet_kernel_path  the kernel path of such an answer
 *   duet_resolve_path both, for a call that acts on a file
 *   duet_find_target  for FindFirstFile, duet_temp_name for GetTempFileName
 *
 * The contract: the kernel path is the one GetFullPathName's answer names, or
 * there is a Win32 error and no path. Nothing is cut, no name is passed on as
 * it was written, and no second spelling is tried when the first finds nothing:
 * each of those once made a call delete or overwrite another file.
 *
 * The rules are those of "File path formats on Windows systems" and "Naming
 * Files, Paths, and Namespaces" (Microsoft Learn). Drives A: and B: do not
 * exist, C: and X: are /disk/0, D: is /disk/1 and so on. A name without a drive
 * is always on the current one: "/etc/version" is C:\etc\version. The kernel's
 * own tree is \\?\GLOBALROOT\..., as Windows calls the root of its objects.
 *
 * Freestanding and pure except for duet_process_directory, which reads the
 * process's current directory. Used by the PE32 DLLs too.
 */
#ifndef DUETOS_COMMON_WIN32_PATH_H
#define DUETOS_COMMON_WIN32_PATH_H

#define DUET_KERNEL_PATH_CAP 256 /* kSyscallPathMax, with the terminator */
#define DUET_FULL_PATH_CAP 520
#define DUET_FIND_PATTERN_CAP 64 /* as long as the names in a directory listing */

#define DUET_PATH_NOT_THERE 2u   /* ERROR_FILE_NOT_FOUND: no such device */
#define DUET_PATH_NO_DRIVE 3u    /* ERROR_PATH_NOT_FOUND */
#define DUET_PATH_NO_NETWORK 53u /* ERROR_BAD_NETPATH */
#define DUET_PATH_BAD_NAME 123u  /* ERROR_INVALID_NAME */
#define DUET_PATH_TOO_LONG 206u  /* ERROR_FILENAME_EXCED_RANGE */

/* The current directory of the process: kernel/subsystems/win32/proc_env.h,
 * kProcEnvCwdAOff and what follows it. The parent fills the first copy in and
 * SetCurrentDirectory rewrites both, so that every DLL of the process reads the
 * same one. */
#define DUET_PROCESS_DIRECTORY_CAP 128
#define DUET_LONG_DIRECTORY_CAP 260
#if __STDC_HOSTED__ /* a host test: every source has a process of its own */
static char g_duet_process_directory[2][DUET_PROCESS_DIRECTORY_CAP];
static unsigned g_duet_directory_words[2];
#define DUET_PROCESS_DIRECTORY_SLOT g_duet_process_directory[0]
#define DUET_PROCESS_DIRECTORY_COPY g_duet_process_directory[1]
#define DUET_DIRECTORY_TURN (&g_duet_directory_words[0])
#define DUET_DIRECTORY_WRITER (&g_duet_directory_words[1])
#else
#define DUET_PROCESS_DIRECTORY_SLOT ((char*)(__SIZE_TYPE__)0x65000580u)
#define DUET_PROCESS_DIRECTORY_COPY ((char*)(__SIZE_TYPE__)0x65000680u)
#define DUET_DIRECTORY_TURN ((unsigned*)(__SIZE_TYPE__)0x65000670u)
#define DUET_DIRECTORY_WRITER ((unsigned*)(__SIZE_TYPE__)0x65000674u)
#endif

static inline int duet_name_is_sep(char c)
{
    return c == '\\' || c == '/';
}

/* The upper-case letter of a drive, or 0. */
static inline char duet_name_drive(char c)
{
    const char upper = (char)(c & ~0x20);
    return upper >= 'A' && upper <= 'Z' ? upper : '\0';
}

static inline char duet_name_upper(char c)
{
    return c >= 'a' && c <= 'z' ? (char)(c - 0x20) : c;
}

/* Whether `s` starts with the upper-case `word`, in any case. */
static inline int duet_name_starts(const char* s, const char* word)
{
    for (; *word != '\0'; ++s, ++word)
        if (duet_name_upper(*s) != *word)
            return 0;
    return 1;
}

/* Length of the DOS device that the last part of `name` is ("NUL", "con.txt",
 * "C:\dir\COM1:"), starting at *start, or 0. */
static inline int duet_name_dos_device(const char* name, int* start)
{
    static const char kNames[][8] = {"CON", "PRN", "AUX", "NUL", "COM", "LPT", "CONIN$", "CONOUT$"};
    int at = 0;
    if (duet_name_drive(name[0]) && name[1] == ':')
        at = 2;
    for (int i = at; name[i] != '\0'; ++i)
        if (duet_name_is_sep(name[i]))
            at = i + 1;
    int n = 0;
    while (name[at + n] != '\0' && name[at + n] != '.' && name[at + n] != ':')
        ++n;
    while (n > 0 && name[at + n - 1] == ' ')
        --n;
    *start = at;
    for (int k = 0; k < 8; ++k)
    {
        int length = 0;
        while (length < 8 && kNames[k][length] != '\0')
            ++length;
        const int numbered = k == 4 || k == 5;
        if (n != length + numbered)
            continue;
        int same = 1;
        for (int i = 0; i < length; ++i)
            same = same && duet_name_upper(name[at + i]) == kNames[k][i];
        /* 1 to 9, and the superscript 1, 2 and 3 of Latin-1. */
        const unsigned char d = (unsigned char)name[at + n - 1];
        if (same && (!numbered || (d >= '1' && d <= '9') || d == 0xB9u || d == 0xB2u || d == 0xB3u))
            return n;
    }
    return 0;
}

/* Appends the parts of `rest` to the full name out[0..length), which ends in a
 * separator only when it is just its root. "." and ".." are resolved, never
 * above the root; one dot at the end of a part goes, and all dots and blanks at
 * the end of the name. Returns the new length, 0 when it does not fit. */
static inline int duet_name_append(char* out, int length, int root, int cap, const char* rest)
{
    int ends_in_sep = 0;
    while (*rest != '\0')
    {
        if (duet_name_is_sep(*rest))
        {
            ends_in_sep = 1;
            ++rest;
            continue;
        }
        const char* const part = rest;
        int n = 0;
        while (part[n] != '\0' && !duet_name_is_sep(part[n]))
            ++n;
        rest += n;
        ends_in_sep = 0;
        if (n == 1 && part[0] == '.')
            continue;
        if (n == 2 && part[0] == '.' && part[1] == '.')
        {
            while (length > root && out[length - 1] != '\\')
                --length;
            if (length > root)
                --length;
            continue;
        }
        if (*rest == '\0')
        {
            while (n > 0 && (part[n - 1] == '.' || part[n - 1] == ' '))
                --n;
            if (n == 0) /* "dir\..." is "dir\" */
            {
                ends_in_sep = 1;
                break;
            }
        }
        else if (part[n - 1] == '.' && part[n - 2] != '.')
        {
            --n;
        }
        if (length + 1 + n >= cap)
            return 0;
        if (length > root)
            out[length++] = '\\';
        for (int i = 0; i < n; ++i)
            out[length++] = part[i];
    }
    if (ends_in_sep && length > root)
    {
        if (length + 1 >= cap)
            return 0;
        out[length++] = '\\';
    }
    out[length] = '\0';
    return length;
}

/* Length of the root of a full name, its separator included: "C:\", or the
 * first two parts of a name that starts with two separators. */
static inline int duet_name_root(const char* full)
{
    if (full[0] != '\\' || full[1] != '\\')
        return 3;
    int i = 2;
    for (int parts = 0; full[i] != '\0'; ++i)
        if (full[i] == '\\' && ++parts == 2)
            return i + 1;
    return i;
}

/* Whether the last part of `name` consists of the blanks and dots that go at the
 * end of a name, so that nothing is left of it. "." and ".." have a meaning, and
 * nothing goes behind \\?\. */
static inline int duet_name_is_blank(const char* name)
{
    int at = duet_name_drive(name[0]) && name[1] == ':' ? 2 : 0;
    int n = 0;
    if (name[0] == '\\' && name[1] == '\\' && name[2] == '?' && name[3] == '\\')
        return 0;
    for (int i = at; name[i] != '\0'; ++i)
        if (duet_name_is_sep(name[i]))
            at = i + 1;
    for (; name[at + n] != '\0'; ++n)
        if (name[at + n] != ' ' && name[at + n] != '.')
            return 0;
    const int is_dots = name[at] == '.' && (n == 1 || (n == 2 && name[at + 1] == '.'));
    return n != 0 && !is_dots;
}

/* The error for a name without a full one. */
static inline unsigned duet_full_path_error(const char* name)
{
    return duet_name_is_blank(name) ? DUET_PATH_BAD_NAME : DUET_PATH_TOO_LONG;
}

/* GetFullPathName's answer for `name` with the current directory `directory`,
 * itself such an answer. Returns its length, or 0 when the name is empty or only
 * blanks, or the answer does not fit. */
// GAP: "\\?\" names pass unchanged, GetFullPathName would resolve their dots - no call may, so nothing acts on another file; revisit if a program compares the answers.
static inline int duet_full_path(const char* directory, const char* name, char* out, int cap)
{
    int length = 0;
    int blanks = 0;
    while (name[blanks] == ' ')
        ++blanks;
    if (name[blanks] == '\0' || cap < 8)
        return 0;
    if (duet_name_is_sep(name[0]) && duet_name_is_sep(name[1]))
    {
        const int device = (name[2] == '.' || name[2] == '?') && duet_name_is_sep(name[3]);
        out[length++] = '\\';
        out[length++] = '\\';
        if (device)
        {
            out[length++] = name[2];
            out[length++] = '\\';
            /* The name of a pipe is one string, and \\?\ asks for no changes. */
            const int as_it_is = (name[0] == '\\' && name[1] == '\\' && name[2] == '?' && name[3] == '\\') ||
                                 (duet_name_starts(name + 4, "PIPE") && duet_name_is_sep(name[8]));
            if (!as_it_is)
                return duet_name_append(out, length, length, cap, name + 4);
            for (int i = 4; name[i] != '\0'; ++i)
            {
                if (length + 1 >= cap)
                    return 0;
                out[length++] = name[i];
            }
            out[length] = '\0';
            return length;
        }
        /* \\server\share\ is the root. */
        const char* rest = name + 2;
        for (int part = 0; part < 2; ++part)
        {
            while (duet_name_is_sep(*rest))
                ++rest;
            for (; *rest != '\0' && !duet_name_is_sep(*rest); ++rest)
            {
                if (length + 2 >= cap)
                    return 0;
                out[length++] = *rest;
            }
            if (*rest == '\0')
            {
                out[length] = '\0';
                return length;
            }
            out[length++] = '\\';
        }
        return duet_name_append(out, length, length, cap, rest);
    }

    int start = 0;
    const int device_length = duet_name_dos_device(name, &start);
    if (device_length != 0)
    {
        static const char kPrefix[] = "\\\\.\\";
        if (4 + device_length >= cap)
            return 0;
        for (; length < 4; ++length)
            out[length] = kPrefix[length];
        for (int i = 0; i < device_length; ++i)
            out[length++] = name[start + i];
        out[length] = '\0';
        return length;
    }

    const char drive = name[1] == ':' ? duet_name_drive(name[0]) : '\0';
    int root = 3;
    if (drive && (duet_name_is_sep(name[2]) || directory[1] != ':' || duet_name_drive(directory[0]) != drive))
    {
        /* GAP: only the current drive has a current directory, "D:name" on another one starts at its root - revisit when the "=D:" variables of cmd are kept. */
        out[0] = drive;
        out[1] = ':';
        out[2] = '\\';
        length = 3;
    }
    else
    {
        root = duet_name_root(directory);
        const int whole = drive || !duet_name_is_sep(name[0]);
        for (; directory[length] != '\0' && (whole || length < root); ++length)
        {
            if (length + 1 >= cap)
                return 0;
            out[length] = directory[length];
        }
        if (out[length - 1] == '\\' && length > root)
            --length;
        else if (out[length - 1] != '\\' && length == root) /* a directory that is only \\a\b */
        {
            if (length + 1 >= cap)
                return 0;
            out[length++] = '\\';
            ++root;
        }
    }
    return duet_name_append(out, length, root, cap, drive ? name + 2 : name);
}

/* The kernel path of `full`, an answer of duet_full_path, into `kpath`. Returns
 * 0, or the Win32 error with `kpath` empty. *ends_in_sep tells whether the name
 * ends in a separator, which only a directory's may; the path never does. */
static inline unsigned duet_kernel_path(const char* full, char kpath[DUET_KERNEL_PATH_CAP], int* ends_in_sep)
{
    int length = 0;
    int kernel_tree = 0;
    const char* p = full;
    kpath[0] = '\0';
    *ends_in_sep = 0;
    if (p[0] == '\\' && p[1] == '\\')
    {
        if ((p[2] != '?' && p[2] != '.') || p[3] != '\\')
            return DUET_PATH_NO_NETWORK;
        p += 4;
        if (duet_name_starts(p, "UNC") && (p[3] == '\\' || p[3] == '\0'))
            return DUET_PATH_NO_NETWORK;
        if (duet_name_starts(p, "GLOBALROOT") && (p[10] == '\\' || p[10] == '\0'))
        {
            kernel_tree = 1;
            p += 10;
        }
        /* GAP: no device but a disk and a pipe can be opened by name, not even NUL - revisit when the kernel offers one to Win32. */
        else if (!duet_name_drive(p[0]) || p[1] != ':' || p[2] == '\0')
            return DUET_PATH_NOT_THERE;
    }
    if (!kernel_tree)
    {
        const char drive = duet_name_drive(p[0]);
        if (p[2] != '\\') /* "\\?\C:name" has no drive to be relative to */
            return DUET_PATH_BAD_NAME;
        if (drive == 'A' || drive == 'B')
            return DUET_PATH_NO_DRIVE;
        const int volume = drive == 'X' ? 0 : drive - 'C';
        static const char kDisk[] = "/disk/";
        for (; kDisk[length] != '\0'; ++length)
            kpath[length] = kDisk[length];
        if (volume >= 10)
            kpath[length++] = (char)('0' + volume / 10);
        kpath[length++] = (char)('0' + volume % 10);
        p += 2;
    }
    unsigned error = 0u;
    while (error == 0u && *p != '\0')
    {
        const char* const part = ++p; /* behind the separator */
        while (*p != '\0' && *p != '\\')
            ++p;
        const int n = (int)(p - part);
        if (n == 0 && *p == '\0')
        {
            *ends_in_sep = 1;
            break;
        }
        /* Only behind \\?\ is any of these left. */
        if (n == 0 || (part[0] == '.' && (n == 1 || (n == 2 && part[1] == '.'))))
            error = DUET_PATH_BAD_NAME;
        for (int i = 0; error == 0u && i < n; ++i)
        {
            const char c = part[i];
            if ((unsigned char)c < 0x20u || c == '*' || c == '?' || c == '<' || c == '>' || c == '|' || c == '"' ||
                c == ':' || c == '/')
                error = DUET_PATH_BAD_NAME;
        }
        if (error == 0u && length + 1 + n >= DUET_KERNEL_PATH_CAP)
            error = DUET_PATH_TOO_LONG;
        if (error == 0u)
        {
            kpath[length++] = '/';
            for (int i = 0; i < n; ++i)
                kpath[length++] = part[i];
        }
    }
    if (error == 0u && kernel_tree && length == 0)
    {
        kpath[length++] = '/';
        *ends_in_sep = 1;
    }
    kpath[error == 0u ? length : 0] = '\0';
    return error;
}

/* The kernel path of `name`, its full name in `full`, for a call that acts on it.
 * A name of which only the directory is left is refused, bare or behind any
 * prefix: "C:\dir\..." names no entry, and the call would act on C:\dir. */
// GAP: Windows takes "C:\dir\..." and "C:\dir\ " for C:\dir\ - revisit if a program relies on it.
static inline unsigned duet_name_paths(const char* directory, const char* name, char full[DUET_FULL_PATH_CAP],
                                       char kpath[DUET_KERNEL_PATH_CAP], int* ends_in_sep)
{
    kpath[0] = '\0';
    *ends_in_sep = 0;
    if (duet_full_path(directory, name, full, DUET_FULL_PATH_CAP) == 0)
        return duet_full_path_error(name);
    const unsigned error = duet_kernel_path(full, kpath, ends_in_sep);
    if (error != 0u || !duet_name_is_blank(name))
        return error;
    kpath[0] = '\0';
    return DUET_PATH_BAD_NAME;
}

/* The kernel path of `name` for a call that acts on it. With `ends_in_sep` NULL
 * the call is for files only, and a name that ends in a separator is refused. */
static inline unsigned duet_resolve_path(const char* directory, const char* name, char kpath[DUET_KERNEL_PATH_CAP],
                                         int* ends_in_sep)
{
    char full[DUET_FULL_PATH_CAP];
    int separator = 0;
    kpath[0] = '\0';
    if (ends_in_sep != (int*)0)
        *ends_in_sep = 0;
    if (name == (const char*)0 || name[0] == '\0')
        return DUET_PATH_NO_DRIVE;
    unsigned error = duet_name_paths(directory, name, full, kpath, &separator);
    if (error == 0u && separator && ends_in_sep == (int*)0)
        error = DUET_PATH_BAD_NAME;
    if (error != 0u)
        kpath[0] = '\0';
    else if (ends_in_sep != (int*)0)
        *ends_in_sep = separator;
    return error;
}

/* Splits what FindFirstFile was asked for into the kernel path of a directory
 * and a pattern for its entries. Only the last part of a name may have
 * wildcards; without any, the name means one entry of the directory that holds
 * it, not the children of that entry. Returns 0 or the Win32 error. */
static inline unsigned duet_find_target(const char* directory, const char* name, char kpath[DUET_KERNEL_PATH_CAP],
                                        char pattern[DUET_FIND_PATTERN_CAP])
{
    char holder[DUET_FULL_PATH_CAP];
    int leaf = 0;
    int wild = 0;
    int ends_in_sep = 0;
    int n = 0;
    kpath[0] = '\0';
    pattern[0] = '\0';
    for (; name[n] != '\0'; ++n)
        if (duet_name_is_sep(name[n]) || (n == 1 && name[n] == ':'))
            leaf = n + 1;
    for (int i = leaf; i < n; ++i)
        wild |= name[i] == '*' || name[i] == '?';
    if (wild)
    {
        if (leaf >= (int)sizeof(holder) || n - leaf >= DUET_FIND_PATTERN_CAP)
            return DUET_PATH_TOO_LONG;
        for (int i = 0; i < leaf; ++i)
            holder[i] = name[i];
        holder[leaf] = '\0';
        for (int i = leaf; i <= n; ++i)
            pattern[i - leaf] = name[i];
        return duet_resolve_path(directory, leaf != 0 ? holder : ".", kpath, &ends_in_sep);
    }
    const unsigned error = duet_resolve_path(directory, name, kpath, &ends_in_sep);
    if (error != 0u || ends_in_sep) /* a root is no entry of any directory */
        return error != 0u ? error : DUET_PATH_NOT_THERE;
    n = 0;
    for (int i = 0; kpath[i] != '\0'; ++i, ++n)
        if (kpath[i] == '/')
            leaf = i + 1;
    // GAP: a listing has 63 characters of each name, so a longer one cannot be told from others that start alike - revisit when Win32DirEntryReport carries whole names.
    if (n - leaf >= DUET_FIND_PATTERN_CAP)
        return DUET_PATH_TOO_LONG;
    for (int i = leaf; i <= n; ++i)
        pattern[i - leaf] = kpath[i];
    kpath[leaf > 1 ? leaf - 1 : 1] = '\0';
    return 0u;
}

/* GetTempFileName's "<folder>\<prefix>NNNN.tmp" with the last 16 bits of `id`.
 * The folder is given by its full name, so that the file lands in the one that
 * was named, whatever is current when it is opened. 0 or the Win32 error. */
static inline unsigned duet_temp_name(const char* directory, const char* folder, const char* prefix, unsigned id,
                                      char out[260])
{
    static const char kHex[] = "0123456789ABCDEF";
    static const char kSuffix[] = ".tmp";
    char full[DUET_FULL_PATH_CAP];
    char kpath[DUET_KERNEL_PATH_CAP];
    int ends_in_sep = 0;
    int o = 0;
    out[0] = '\0';
    const unsigned error = duet_resolve_path(directory, folder, kpath, &ends_in_sep);
    if (error != 0u)
        return error;
    int n = duet_full_path(directory, folder, full, (int)sizeof(full));
    if (n > 0 && full[n - 1] == '\\')
        --n;
    if (n > 246) /* MAX_PATH - 14, as documented */
        return 111u /* ERROR_BUFFER_OVERFLOW */;
    for (; o < n; ++o)
        out[o] = full[o];
    out[o++] = '\\';
    for (int i = 0; i < 3 && prefix != (const char*)0 && prefix[i] != '\0'; ++i)
    {
        if (duet_name_is_sep(prefix[i]) || prefix[i] == ':') /* it would lead out of the folder */
        {
            out[0] = '\0';
            return DUET_PATH_BAD_NAME;
        }
        out[o++] = prefix[i];
    }
    for (int shift = 12; shift >= 0; shift -= 4)
        out[o++] = kHex[(id >> shift) & 0xFu];
    for (int i = 0; i < (int)sizeof(kSuffix); ++i)
        out[o++] = kSuffix[i];
    return 0u;
}

/* Bytes that another thread may be reading or writing. Each load is an acquire
 * and each store a release, so none of them passes the turn (below). */
static inline void duet_directory_copy(char* to, const char* from, int cap)
{
    for (int i = 0; i < cap; ++i)
    {
        const char c = i + 1 < cap ? __atomic_load_n(&from[i], __ATOMIC_ACQUIRE) : '\0';
        __atomic_store_n(&to[i], c, __ATOMIC_RELEASE);
        if (c == '\0')
            break;
    }
}

/* The slot has two copies, and the turn says which one to read: the first while
 * it is even, the second while it is odd. A writer changes only the other one
 * and raises the turn in between, so a reader never waits, whatever becomes of
 * the writer, and tries again when the turn has moved under it. With `longer`,
 * two copies of kernel32's own long directory, that one is read along. */
static inline void duet_directory_read(char out[DUET_PROCESS_DIRECTORY_CAP],
                                       const char (*longer)[DUET_LONG_DIRECTORY_CAP], char* longer_out)
{
    unsigned turn;
    do
    {
        turn = __atomic_load_n(DUET_DIRECTORY_TURN, __ATOMIC_ACQUIRE);
        const int second = (int)(turn & 1u);
        duet_directory_copy(out, second ? DUET_PROCESS_DIRECTORY_COPY : DUET_PROCESS_DIRECTORY_SLOT,
                            DUET_PROCESS_DIRECTORY_CAP);
        if (longer != (const char(*)[DUET_LONG_DIRECTORY_CAP])0)
            duet_directory_copy(longer_out, longer[second], DUET_LONG_DIRECTORY_CAP);
    } while (__atomic_load_n(DUET_DIRECTORY_TURN, __ATOMIC_ACQUIRE) != turn);
}

/* One writer at a time. */
// GAP: a thread that is terminated in here keeps the others from changing the directory, as on Windows with the lock of the PEB; they can go on using it - revisit when the kernel tells the DLLs that a thread ended.
static inline void duet_directory_write(const char* directory, char (*longer)[DUET_LONG_DIRECTORY_CAP],
                                        const char* long_directory)
{
    char* const copies[2] = {DUET_PROCESS_DIRECTORY_SLOT, DUET_PROCESS_DIRECTORY_COPY};
    unsigned nobody = 0u;
    while (!__atomic_compare_exchange_n(DUET_DIRECTORY_WRITER, &nobody, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
    {
        nobody = 0u;
        __builtin_ia32_pause();
    }
    unsigned turn = __atomic_load_n(DUET_DIRECTORY_TURN, __ATOMIC_RELAXED);
    /* The parent wrote the first copy only. */
    duet_directory_copy(copies[1], copies[0], DUET_PROCESS_DIRECTORY_CAP);
    if (longer != (char(*)[DUET_LONG_DIRECTORY_CAP])0)
        duet_directory_copy(longer[1], longer[0], DUET_LONG_DIRECTORY_CAP);
    for (int i = 0; i < 2; ++i)
    {
        __atomic_store_n(DUET_DIRECTORY_TURN, ++turn, __ATOMIC_RELEASE);
        duet_directory_copy(copies[i], directory, DUET_PROCESS_DIRECTORY_CAP);
        if (longer != (char(*)[DUET_LONG_DIRECTORY_CAP])0)
            duet_directory_copy(longer[i], long_directory, DUET_LONG_DIRECTORY_CAP);
    }
    __atomic_store_n(DUET_DIRECTORY_WRITER, 0u, __ATOMIC_RELEASE);
}

/* `raw`, read from the slot, as a full name without a separator at its end,
 * unless it is a root. */
// GAP: a directory of more than 127 characters does not fit the slot: only kernel32 knows it then, and relative names fail in the C runtimes - revisit with a longer slot in the proc-env page.
static inline void duet_directory_name(const char raw[DUET_PROCESS_DIRECTORY_CAP], char out[DUET_FULL_PATH_CAP])
{
    static const char kDefault[] = "X:\\";
    int n = duet_full_path(kDefault, raw, out, DUET_FULL_PATH_CAP);
    if (n == 0)
    {
        for (; kDefault[n] != '\0'; ++n)
            out[n] = kDefault[n];
        out[n] = '\0';
    }
    if (n > duet_name_root(out) && out[n - 1] == '\\')
        out[n - 1] = '\0';
}

/* The current directory of the process. */
static inline void duet_process_directory(char out[DUET_FULL_PATH_CAP])
{
    char raw[DUET_PROCESS_DIRECTORY_CAP];
    duet_directory_read(raw, (const char(*)[DUET_LONG_DIRECTORY_CAP])0, (char*)0);
    duet_directory_name(raw, out);
}

/* Whether `directory` only says that kernel32 keeps one too long for the slot. */
#define DUET_DIRECTORY_ELSEWHERE "\\\\.\\current-directory-is-in-kernel32"
static inline int duet_directory_is_elsewhere(const char* directory)
{
    int i = 0;
    while (directory[i] != '\0' && directory[i] == DUET_DIRECTORY_ELSEWHERE[i])
        ++i;
    return directory[i] == DUET_DIRECTORY_ELSEWHERE[i];
}

/* For SetCurrentDirectory and _chdir: the full name of the directory `name`,
 * without a separator at its end unless it is a root, and its kernel path. The
 * caller checks that it is there. Returns 0 or the Win32 error. */
static inline unsigned duet_directory_names(const char* directory, const char* name, char full[DUET_FULL_PATH_CAP],
                                            char kpath[DUET_KERNEL_PATH_CAP])
{
    int ends_in_sep = 0;
    kpath[0] = '\0';
    if (name[0] == '\0')
        return DUET_PATH_NO_DRIVE;
    const unsigned error = duet_name_paths(directory, name, full, kpath, &ends_in_sep);
    int n = 0;
    while (error == 0u && full[n] != '\0')
        ++n;
    if (n > 0 && ends_in_sep && n > duet_name_root(full))
        full[n - 1] = '\0';
    return error;
}

/* Makes `full` the current directory of every DLL in the process. Returns 0
 * when it does not fit; the slot is unchanged then. */
static inline int duet_set_process_directory(const char* full)
{
    int n = 0;
    while (full[n] != '\0')
        ++n;
    if (n >= DUET_PROCESS_DIRECTORY_CAP)
        return 0;
    duet_directory_write(full, (char(*)[DUET_LONG_DIRECTORY_CAP])0, (const char*)0);
    return 1;
}

/* duet_resolve_path with the current directory of the process. */
static inline unsigned duet_resolve_process_path(const char* name, char kpath[DUET_KERNEL_PATH_CAP], int* ends_in_sep)
{
    char directory[DUET_FULL_PATH_CAP];
    duet_process_directory(directory);
    return duet_resolve_path(directory, name, kpath, ends_in_sep);
}

#endif /* DUETOS_COMMON_WIN32_PATH_H */
