#include "../common/duet_handle_bands.h"
#include "kernel32_internal.h"
#include "kernel32_wpath.h"

typedef unsigned long NTSTATUS;

#define STATUS_SUCCESS 0x00000000UL
#define STATUS_USER_APC 0x000000C0UL
#define STATUS_ALERTED 0x00000101UL
#define STATUS_PENDING 0x00000103UL
#define STATUS_PROCESS_NOT_IN_JOB 0x00000123UL
#define STATUS_PROCESS_IN_JOB 0x00000124UL

#define WAIT_OBJECT_0_IO 0x00000000UL
#define WAIT_IO_COMPLETION_IO 0x000000C0UL
#define WAIT_TIMEOUT_IO 258UL
#define WAIT_FAILED_IO 0xFFFFFFFFUL

#define ERROR_FILE_NOT_FOUND 2UL
#define ERROR_PATH_NOT_FOUND 3UL
#define ERROR_ACCESS_DENIED 5UL
#define ERROR_BROKEN_PIPE 109UL
#define DUET_STATUS_PIPE_BROKEN 0xC000014BUL
#define ERROR_INVALID_HANDLE 6UL
#define ERROR_GEN_FAILURE 31UL
#define ERROR_SHARING_VIOLATION 32UL
#define ERROR_FILE_EXISTS 80UL
#define ERROR_INVALID_PARAMETER 87UL
#define ERROR_INSUFFICIENT_BUFFER 122UL
#define ERROR_ALREADY_EXISTS 183UL
#define ERROR_FILENAME_EXCED_RANGE 206UL
#define ERROR_ABANDONED_WAIT_0 735UL
#define ERROR_IO_INCOMPLETE 996UL
#define ERROR_NOT_SUPPORTED 50UL

#define IOCP_REMOVE_FLAG_ALERTABLE (1ULL << 62)

#define JOB_OBJECT_ALL_ACCESS 0x001F001FUL

extern NTSTATUS NtClose(HANDLE Handle);
extern NTSTATUS NtCreateJobObject(HANDLE* JobHandle, ULONG DesiredAccess, void* ObjectAttributes);
extern NTSTATUS NtAssignProcessToJobObject(HANDLE JobHandle, HANDLE ProcessHandle);
extern NTSTATUS NtIsProcessInJob(HANDLE ProcessHandle, HANDLE JobHandle);
extern NTSTATUS NtTerminateJobObject(HANDLE JobHandle, NTSTATUS ExitStatus);
extern NTSTATUS NtQueryInformationJobObject(HANDLE JobHandle, ULONG JobObjectInformationClass,
                                            void* JobObjectInformation, ULONG JobObjectInformationLength,
                                            ULONG* ReturnLength);
extern ULONG RtlNtStatusToDosError(NTSTATUS Status);
extern unsigned int kernel32_drain_user_apcs(void);
extern NTSTATUS kernel32_test_alert(void);
extern __declspec(dllexport) DWORD WaitForSingleObjectEx(HANDLE h, DWORD timeout_ms, BOOL bAlertable);

static BOOL kernel32_job_fail(NTSTATUS status)
{
    SetLastError((DWORD)RtlNtStatusToDosError(status));
    return 0;
}

static BOOL kernel32_is_file_handle(unsigned long long raw)
{
    const unsigned long long tag = raw & 0xFFFULL;
    const unsigned long long generation = raw >> 12;
    return raw <= 0x7FFFFFFFULL && generation != 0 && tag >= 0x100ULL && tag < 0x110ULL;
}

static BOOL kernel32_is_dir_handle(unsigned long long raw)
{
    return raw >= 0xA00ULL && raw < 0xA08ULL;
}

/* File syscalls of this TU. The host test (DUETOS_K32_IO_HOST_TEST) supplies
 * its own bodies over an in-memory file table. */
#ifndef DUETOS_K32_IO_HOST_TEST
static long long kernel32_raw_sys_file_fstat(unsigned long long raw, long long* size_out)
{
    long long status;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)24), /* SYS_FILE_FSTAT */
                       "D"((long long)raw), "S"((long long)(UINT_PTR)size_out)
                     : "memory");
    return status;
}

static long long k32_io_sys_file_seek(unsigned long long h, long long offset, long long whence)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)23) /* SYS_FILE_SEEK */, "D"((long long)h), "S"(offset), "d"(whence)
                     : "memory");
    return rv;
}

static long long k32_io_sys_file_read(unsigned long long h, void* buf, unsigned long long n)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)21) /* SYS_FILE_READ */, "D"((long long)h), "S"((long long)(UINT_PTR)buf),
                       "d"((long long)n)
                     : "memory");
    return rv;
}

static long long k32_io_sys_file_write(unsigned long long h, const void* buf, unsigned long long n)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)43) /* SYS_FILE_WRITE */, "D"((long long)h), "S"((long long)(UINT_PTR)buf),
                       "d"((long long)n)
                     : "memory");
    return rv;
}

/* SYS_FILE_READ_AT (242) / SYS_FILE_WRITE_AT (243): positional transfer
 * at `off` that neither uses nor moves the handle cursor. The offset
 * travels as two 32-bit halves (r10 = low, r8 = high), the shape PE32
 * callers can also produce. Returns the byte count or a negative value. */
static long long win32_file_xfer_at(long long nr, unsigned long long h, const void* buf, unsigned long long n,
                                    unsigned long long off)
{
    long long rv;
    register long long r10_lo __asm__("r10") = (long long)(off & 0xFFFFFFFFULL);
    register long long r8_hi __asm__("r8") = (long long)(off >> 32);
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"(nr), "D"((long long)h), "S"((long long)(UINT_PTR)buf), "d"((long long)n), "r"(r10_lo),
                       "r"(r8_hi)
                     : "memory");
    return rv;
}

static long long k32_io_sys_create_pipe(unsigned long long* read_h, unsigned long long* write_h)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)186) /* SYS_WIN32_CREATE_PIPE */, "D"((long long)read_h), "S"((long long)write_h)
                     : "memory");
    return rv;
}

static long long k32_io_sys_file_truncate(long long h, long long sz)
{
    long long trunc_rv;
    __asm__ volatile("int $0x80"
                     : "=a"(trunc_rv)
                     : "a"((long long)232), /* SYS_FILE_TRUNCATE */
                       "D"(h), "S"(sz)
                     : "memory");
    return trunc_rv;
}

/* kWin32ExtPipeState: see kernel32_internal.h. */
long long kernel32_pipe_state(HANDLE h, void* buf, DWORD cap, unsigned int out[4])
{
    long long rv;
    register long long r10_buf __asm__("r10") = (long long)(UINT_PTR)buf;
    register long long r8_cap __asm__("r8") = (long long)cap;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)240) /* SYS_WIN32_EXT_OP */, "D"((long long)15), "S"((long long)(UINT_PTR)h),
                       "d"((long long)(UINT_PTR)out), "r"(r10_buf), "r"(r8_cap)
                     : "memory");
    return rv;
}

/* See kernel32_internal.h. */
long long kernel32_pipe_ext_op(unsigned long long op, unsigned long long a, unsigned long long b)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)240) /* SYS_WIN32_EXT_OP */, "D"((long long)op), "S"((long long)a),
                       "d"((long long)b)
                     : "memory");
    return rv;
}

static long long k32_io_sys_named_pipe_open(const char* name, int name_len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)203) /* SYS_NAMED_PIPE_OPEN */, "D"((long long)name), "S"((long long)name_len)
                     : "memory");
    return rv;
}
#endif /* !DUETOS_K32_IO_HOST_TEST */

static BOOL kernel32_is_live_file_handle(HANDLE handle)
{
    const unsigned long long raw = (unsigned long long)(UINT_PTR)handle;
    if (!kernel32_is_file_handle(raw))
        return 0;
    long long size = 0;
    return kernel32_raw_sys_file_fstat(raw, &size) == 0 ? 1 : 0;
}

static BOOL kernel32_is_live_overlapped_handle(HANDLE handle)
{
    const unsigned long long raw = (unsigned long long)(UINT_PTR)handle;
    if (!kernel32_is_file_handle(raw) && !kernel32_is_dir_handle(raw))
        return 0;
    long long size = 0;
    return kernel32_raw_sys_file_fstat(raw, &size) == 0 ? 1 : 0;
}

/* GetFileAttributesA/W live further down — they use SYS_FILE_QUERY_ATTRIBUTES
 * directly. Skipping our placeholder definitions here avoids duplicates. */

/* The kernel's file table: a handle is 0x100 + slot, with a generation above
 * the low 12 bits that only grows. */
#define DUETOS_KERNEL_FILE_SLOTS 16

/* Kernel slot of a file handle, or -1. */
static int kernel32_file_slot(HANDLE h)
{
    const unsigned long long raw = (unsigned long long)(UINT_PTR)h;
    return kernel32_is_file_handle(raw) ? (int)((raw & 0xFFFULL) - 0x100ULL) : -1;
}

/* What kernel32 knows about open file handles, one entry per kernel slot. The
 * C runtimes and NtClose close a file with the system call, so an entry may
 * name a handle that is gone; the next handle in its slot replaces it. */
typedef struct
{
    int in_use;
    HANDLE handle;
    DWORD desired_access;
    int refs;
} DUETOS_FILE_META;

static DUETOS_FILE_META g_file_meta[DUETOS_KERNEL_FILE_SLOTS];

static int file_meta_find(HANDLE h)
{
    const int idx = kernel32_file_slot(h);
    return idx >= 0 && g_file_meta[idx].in_use && g_file_meta[idx].handle == h ? idx : -1;
}

static void file_meta_record(HANDLE h, DWORD desired_access)
{
    const int idx = kernel32_file_slot(h);
    if (idx >= 0)
    {
        g_file_meta[idx].in_use = 1;
        g_file_meta[idx].handle = h;
        g_file_meta[idx].desired_access = desired_access;
        g_file_meta[idx].refs = 1;
    }
}

/* A process handle is one kernel row and DuplicateHandle hands the same value
 * back, so kernel32 counts the extra aliases and CloseHandle drops one of them
 * before it closes the row. Word per slot: (handle << 32) | extra aliases, so
 * a later handle in the same slot starts from zero. */
static unsigned long long g_process_aliases[DUET_PROCESS_HANDLE_ROWS];

static void process_alias_add(unsigned long long handle)
{
    unsigned long long* word = &g_process_aliases[(handle & 0xFFFULL) - DUET_PROCESS_HANDLE_TAG];
    unsigned long long seen = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    unsigned long long next;
    do
    {
        const unsigned long long extra = (seen >> 32) == handle ? (seen & 0xFFFFFFFFULL) : 0ULL;
        next = (handle << 32) | (extra + 1ULL);
    } while (!__atomic_compare_exchange_n(word, &seen, next, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
}

/* 1 if an alias was dropped and the handle must stay open. */
static int process_alias_drop(unsigned long long handle)
{
    unsigned long long* word = &g_process_aliases[(handle & 0xFFFULL) - DUET_PROCESS_HANDLE_TAG];
    unsigned long long seen = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    while ((seen >> 32) == handle && (seen & 0xFFFFFFFFULL) != 0)
    {
        if (__atomic_compare_exchange_n(word, &seen, seen - 1ULL, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return 1;
    }
    return 0;
}

/* CreateFileMappingW / OpenFileMappingW / MapViewOfFile / UnmapViewOfFile:
 * Back each mapping with its own page-aligned VirtualAlloc allocation so
 * VirtualProtect(..., PAGE_READONLY) on a mapped view never shares a 4 KiB
 * page with the Win32 process heap. For real file handles, read the file's
 * contents into the mapping (preserving the caller's file cursor). */
typedef struct
{
    int in_use;
    int handle_refs;
    int view_refs;
    unsigned long long size;
    unsigned long long alloc_size;
    DWORD protect;
    void* base;
    /* Set only for a PAGE_READWRITE mapping of a file: the kernel handle its
     * changes are written through (the mapping's own, so the program may close
     * its handle in any way), and one hash per page of the bytes the file is
     * known to hold. */
    HANDLE file;
    unsigned long long* page_hash;
    char name[260]; /* MAX_PATH, including the NUL */
} DUETOS_FILEMAPPING;

#define DUETOS_FILEMAPPING_MAX 32
static DUETOS_FILEMAPPING g_filemappings[DUETOS_FILEMAPPING_MAX];

/* FILE_MAP_COPY views. All other views of a mapping share its one buffer; a
 * copy view has its own, so its changes stay private. */
typedef struct
{
    int slot; /* mapping index + 1; 0 = free entry */
    void* base;
    unsigned long long size;
} DUETOS_COPY_VIEW;

#define DUETOS_COPY_VIEW_MAX 32
static DUETOS_COPY_VIEW g_copy_views[DUETOS_COPY_VIEW_MAX];

#define DFM_PAGE_BYTES 4096ULL

static unsigned long long dfm_hash(const unsigned char* p, unsigned long long n)
{
    unsigned long long h = n;
    while (n != 0)
    {
        unsigned long long word = 0;
        const unsigned int take = n < sizeof(word) ? (unsigned int)n : (unsigned int)sizeof(word);
        for (unsigned int i = 0; i < take; ++i)
            word |= (unsigned long long)p[i] << (8u * i);
        /* The shift spreads a change of the top bit; multiplying alone would
         * let two sign flips in a row cancel out. */
        h = (h ^ word) * 0x9E3779B97F4A7C15ULL;
        h ^= h >> 32;
        p += take;
        n -= take;
    }
    return h;
}

/* Bytes of page `page` that belong to the file (the last page may be short). */
static unsigned long long dfm_page_bytes(const DUETOS_FILEMAPPING* m, unsigned long long page)
{
    const unsigned long long left = m->size - page * DFM_PAGE_BYTES;
    return left < DFM_PAGE_BYTES ? left : DFM_PAGE_BYTES;
}

/* Write the changed pages of [begin, end) back to the file. Unchanged pages
 * are left alone, so a WriteFile to another part of the file is not undone.
 * Returns 0 if a page could not be written; that page is tried again by the
 * next flush. */
static int dfm_write_back(DUETOS_FILEMAPPING* m, unsigned long long begin, unsigned long long end)
{
    if (m->file == (HANDLE)0)
        return 1;
    if (end > m->size)
        end = m->size;
    int ok = 1;
    for (unsigned long long page = begin / DFM_PAGE_BYTES; page * DFM_PAGE_BYTES < end; ++page)
    {
        const unsigned long long off = page * DFM_PAGE_BYTES;
        const unsigned long long len = dfm_page_bytes(m, page);
        const unsigned char* src = (const unsigned char*)m->base + off;
        /* Hashed before the write: a store that lands in between is seen as a
         * change by the next flush. */
        const unsigned long long now = dfm_hash(src, len);
        if (now == m->page_hash[page])
            continue;
        unsigned long long done = 0;
        while (done < len)
        {
            const long long put = win32_file_xfer_at(243 /* SYS_FILE_WRITE_AT */, (unsigned long long)(UINT_PTR)m->file,
                                                     src + done, len - done, off + done);
            if (put <= 0)
                break;
            done += (unsigned long long)put;
        }
        if (done == len)
            m->page_hash[page] = now;
        else
            ok = 0;
    }
    return ok;
}

/* ExitProcess: changes in views that are still mapped reach their files. */
void kernel32_flush_mapped_views(void)
{
    for (int i = 0; i < DUETOS_FILEMAPPING_MAX; ++i)
    {
        if (g_filemappings[i].in_use && g_filemappings[i].view_refs > 0)
            (void)dfm_write_back(&g_filemappings[i], 0, g_filemappings[i].size);
    }
}

static int dfm_name_eq(const char* a, const char* b)
{
    int i = 0;
    while (a[i] && b[i])
    {
        if (a[i] != b[i])
            return 0;
        ++i;
    }
    return a[i] == 0 && b[i] == 0;
}

/* Give back what a mapping owns, or what a failed CreateFileMappingW got so
 * far; each may be NULL. */
static void dfm_free(void* base, unsigned long long* page_hash, HANDLE file)
{
    if (base != (void*)0)
        (void)VirtualFree(base, 0, 0x8000u /* MEM_RELEASE */);
    if (page_hash != (unsigned long long*)0)
        (void)VirtualFree(page_hash, 0, 0x8000u /* MEM_RELEASE */);
    if (file != (HANDLE)0)
        (void)NtClose(file);
}

static void dfm_maybe_release(int slot)
{
    if (slot < 0 || slot >= DUETOS_FILEMAPPING_MAX || !g_filemappings[slot].in_use)
        return;
    if (g_filemappings[slot].handle_refs <= 0 && g_filemappings[slot].view_refs <= 0)
    {
        dfm_free(g_filemappings[slot].base, g_filemappings[slot].page_hash, g_filemappings[slot].file);
        g_filemappings[slot].page_hash = (unsigned long long*)0;
        g_filemappings[slot].file = (HANDLE)0;
        g_filemappings[slot].base = (void*)0;
        g_filemappings[slot].size = 0;
        g_filemappings[slot].alloc_size = 0;
        g_filemappings[slot].name[0] = '\0';
        g_filemappings[slot].in_use = 0;
    }
}

__declspec(dllexport) HANDLE CreateFileMappingW(HANDLE hFile, void* sec, DWORD protect, DWORD sizeHigh, DWORD sizeLow,
                                                const WCHAR_t* name)
{
    (void)sec;
    /* Enforce W^X: reject executable section protections (matches
     * DoVirtualAlloc W^X policy and tells callers like Rust memmap2 that
     * execute-mapped views are not permitted). */
    const DWORD base_prot = protect & 0xFFu;
    if (base_prot == 0x10u || base_prot == 0x20u || base_prot == 0x40u || base_prot == 0x80u)
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return (HANDLE)0;
    }

    /* The name is narrowed whole or the call fails: masking each code unit
     * with 0xFF or clipping at 63 chars let distinct names alias one mapping. */
    char nbuf[sizeof(g_filemappings[0].name)];
    nbuf[0] = 0;
    if (name != (const WCHAR_t*)0)
    {
        const int wn = Win32WidePathToNarrow(name, nbuf, (int)sizeof(nbuf));
        if (wn < 0)
        {
            SetLastError(wn == WIN32_WPATH_TOO_LONG ? ERROR_FILENAME_EXCED_RANGE : 123UL /* ERROR_INVALID_NAME */);
            return (HANDLE)0;
        }
    }

    int slot = -1;
    for (int i = 0; i < DUETOS_FILEMAPPING_MAX; ++i)
    {
        if (!g_filemappings[i].in_use)
        {
            slot = i;
            break;
        }
    }
    if (slot < 0)
    {
        SetLastError(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return (HANDLE)0;
    }

    unsigned long long total = ((unsigned long long)sizeHigh << 32) | sizeLow;
    const unsigned long long fh_raw = (unsigned long long)(UINT_PTR)hFile;
    const int is_file_backed =
        (hFile != (HANDLE)0 && hFile != (HANDLE)(long long)-1 && kernel32_is_file_handle(fh_raw));
    unsigned long long file_bytes = 0;

    if (is_file_backed)
    {
        /* Reject PAGE_READWRITE on handles opened read-only. */
        if (base_prot == 0x04u /* PAGE_READWRITE */)
        {
            int midx = file_meta_find(hFile);
            if (midx >= 0)
            {
                const DWORD acc = g_file_meta[midx].desired_access;
                /* GENERIC_WRITE (0x40000000) | GENERIC_ALL (0x10000000) |
                 * MAXIMUM_ALLOWED (0x02000000) | FILE_WRITE_DATA (0x0002). */
                if ((acc & 0x52000002u) == 0u)
                {
                    SetLastError(ERROR_ACCESS_DENIED);
                    return (HANDLE)0;
                }
            }
        }
        long long fsize = 0;
        if (kernel32_raw_sys_file_fstat(fh_raw, &fsize) != 0 || fsize < 0)
        {
            SetLastError(ERROR_INVALID_HANDLE);
            return (HANDLE)0;
        }
        file_bytes = (unsigned long long)fsize;
        if (total == 0)
        {
            if (file_bytes == 0)
            {
                /* Windows refuses CreateFileMapping with size=0 on a 0-byte file. */
                SetLastError(1006 /* ERROR_FILE_INVALID */);
                return (HANDLE)0;
            }
            total = file_bytes;
        }
    }
    else if (total == 0)
    {
        total = 0x1000ULL;
    }

    /* Cap single mapping at 4 MiB so large files cleanly fail and fall back to
     * ReadFile instead of exhausting the process frame budget. */
    const unsigned long long kMappingMaxBytes = 0x400000ULL;
    if (total > kMappingMaxBytes)
    {
        SetLastError(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return (HANDLE)0;
    }
    const unsigned long long alloc_size = (total + 0xFFFULL) & ~0xFFFULL;
    void* mem = VirtualAlloc((void*)0, alloc_size, 0x3000u /* MEM_COMMIT | MEM_RESERVE */, 0x04u /* PAGE_READWRITE */);
    if (mem == (void*)0)
    {
        SetLastError(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return (HANDLE)0;
    }

    const int writes_back = is_file_backed && base_prot == 0x04u /* PAGE_READWRITE */;
    unsigned long long* page_hash = (unsigned long long*)0;
    HANDLE own_file = (HANDLE)0;
    if (writes_back)
    {
        const unsigned long long pages = alloc_size / DFM_PAGE_BYTES;
        page_hash = (unsigned long long*)VirtualAlloc((void*)0, pages * sizeof(*page_hash), 0x3000u, 0x04u);
        /* Windows keeps the file open until the mapping is gone. The program
         * may close its handle past kernel32, so a count here is not enough.
         * GAP: this takes one of the 16 file handles of the process - revisit
         * when that table grows. */
        const long long dup =
            page_hash != (unsigned long long*)0 ? kernel32_pipe_ext_op(21 /* kWin32ExtFileDuplicate */, fh_raw, 0) : -1;
        if (dup <= 0)
        {
            dfm_free(mem, page_hash, (HANDLE)0);
            SetLastError(8 /* ERROR_NOT_ENOUGH_MEMORY */);
            return (HANDLE)0;
        }
        own_file = (HANDLE)(UINT_PTR)dup;
        /* The file takes the size of the mapping at once: a positional write
         * may not start past its end. */
        if (total > file_bytes && k32_io_sys_file_truncate((long long)fh_raw, (long long)total) != 0)
        {
            dfm_free(mem, page_hash, own_file);
            SetLastError(112 /* ERROR_DISK_FULL */);
            return (HANDLE)0;
        }
    }

    if (is_file_backed && file_bytes > 0)
    {
        const long long saved_pos = k32_io_sys_file_seek(fh_raw, 0, 1 /* SEEK_CUR */);
        (void)k32_io_sys_file_seek(fh_raw, 0, 0 /* SEEK_SET */);
        unsigned long long want = (file_bytes < total) ? file_bytes : total;
        unsigned long long got = 0;
        unsigned char* dst = (unsigned char*)mem;
        while (got < want)
        {
            unsigned long long chunk = want - got;
            if (chunk > 0x10000ULL)
                chunk = 0x10000ULL;
            const long long rrv = k32_io_sys_file_read(fh_raw, dst + got, chunk);
            if (rrv <= 0)
                break;
            got += (unsigned long long)rrv;
        }
        if (saved_pos >= 0)
            (void)k32_io_sys_file_seek(fh_raw, saved_pos, 0 /* SEEK_SET */);
        if (writes_back && got < want)
        {
            /* Zeros stand where the file could not be read; they must never
             * be written over it. */
            dfm_free(mem, page_hash, own_file);
            SetLastError(30 /* ERROR_READ_FAULT */);
            return (HANDLE)0;
        }
    }

    if ((protect & 0xFFu) == 0x02u /* PAGE_READONLY */)
    {
        DWORD old_prot = 0;
        (void)VirtualProtect(mem, alloc_size, 0x02u /* PAGE_READONLY */, &old_prot);
    }

    g_filemappings[slot].in_use = 1;
    g_filemappings[slot].handle_refs = 1;
    g_filemappings[slot].view_refs = 0;
    g_filemappings[slot].size = total;
    g_filemappings[slot].alloc_size = alloc_size;
    g_filemappings[slot].protect = protect;
    g_filemappings[slot].base = mem;
    g_filemappings[slot].page_hash = page_hash;
    g_filemappings[slot].file = own_file;
    if (writes_back)
    {
        for (unsigned long long page = 0; page * DFM_PAGE_BYTES < total; ++page)
            page_hash[page] = dfm_hash((const unsigned char*)mem + page * DFM_PAGE_BYTES,
                                       dfm_page_bytes(&g_filemappings[slot], page));
    }
    for (int ni = 0; ni < (int)sizeof(nbuf); ++ni)
        g_filemappings[slot].name[ni] = nbuf[ni];
    /* Sentinel handle: 0x6000 + slot. */
    return (HANDLE)(unsigned long long)(0x6000 + slot);
}

__declspec(dllexport) HANDLE OpenFileMappingW(DWORD desired, BOOL inherit, const WCHAR_t* name)
{
    (void)desired;
    (void)inherit;
    if (name == (const WCHAR_t*)0)
        return (HANDLE)0;
    /* Narrowed whole or not at all, like CreateFileMappingW: a masked or
     * clipped name could open a different mapping. */
    char abuf[sizeof(g_filemappings[0].name)];
    const int wn = Win32WidePathToNarrow(name, abuf, (int)sizeof(abuf));
    if (wn < 0)
    {
        SetLastError(wn == WIN32_WPATH_TOO_LONG ? ERROR_FILENAME_EXCED_RANGE : 123UL /* ERROR_INVALID_NAME */);
        return (HANDLE)0;
    }
    if (abuf[0] == 0)
        return (HANDLE)0;
    for (int s = 0; s < DUETOS_FILEMAPPING_MAX; ++s)
    {
        if (g_filemappings[s].in_use && dfm_name_eq(g_filemappings[s].name, abuf))
        {
            g_filemappings[s].handle_refs += 1;
            return (HANDLE)(unsigned long long)(0x6000 + s);
        }
    }
    return (HANDLE)0;
}

__declspec(dllexport) void* MapViewOfFile(HANDLE h, DWORD desired, DWORD offHigh, DWORD offLow,
                                          unsigned long long bytes)
{
    unsigned long long handle_v = (unsigned long long)h;
    if (handle_v < 0x6000 || handle_v >= 0x6000 + DUETOS_FILEMAPPING_MAX)
        return (void*)0;
    int slot = (int)(handle_v - 0x6000);
    if (!g_filemappings[slot].in_use || g_filemappings[slot].base == (void*)0)
        return (void*)0;
    unsigned long long offset = ((unsigned long long)offHigh << 32) | offLow;
    if (offset >= g_filemappings[slot].alloc_size)
        return (void*)0;
    unsigned char* src = (unsigned char*)g_filemappings[slot].base + offset;
    const int wants_write = (desired & 0x2u /* FILE_MAP_WRITE */) != 0;
    if (wants_write && (g_filemappings[slot].protect & 0xFFu) != 0x04u /* PAGE_READWRITE */)
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return (void*)0;
    }
    if (!wants_write && (desired & 0x1u /* FILE_MAP_COPY */) != 0)
    {
        const unsigned long long rest = g_filemappings[slot].alloc_size - offset;
        const unsigned long long size = bytes != 0 && bytes < rest ? bytes : rest;
        for (int i = 0; i < DUETOS_COPY_VIEW_MAX; ++i)
        {
            if (g_copy_views[i].slot != 0)
                continue;
            unsigned char* copy = (unsigned char*)VirtualAlloc((void*)0, size, 0x3000u, 0x04u);
            if (copy == (unsigned char*)0)
                break;
            for (unsigned long long b = 0; b < size; ++b)
                copy[b] = src[b];
            g_copy_views[i].slot = slot + 1;
            g_copy_views[i].base = copy;
            g_copy_views[i].size = size;
            g_filemappings[slot].view_refs += 1;
            return copy;
        }
        SetLastError(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return (void*)0;
    }
    g_filemappings[slot].view_refs += 1;
    return src;
}

/* Index of the mapping whose shared buffer holds `base`, or -1. */
static int dfm_slot_of_view(const void* base)
{
    const unsigned long long addr = (unsigned long long)(UINT_PTR)base;
    for (int s = 0; s < DUETOS_FILEMAPPING_MAX; ++s)
    {
        if (!g_filemappings[s].in_use || g_filemappings[s].base == (void*)0)
            continue;
        const unsigned long long lo = (unsigned long long)(UINT_PTR)g_filemappings[s].base;
        if (addr >= lo && addr < lo + g_filemappings[s].alloc_size)
            return s;
    }
    return -1;
}

static int dfm_copy_view_of(const void* base)
{
    const unsigned long long addr = (unsigned long long)(UINT_PTR)base;
    for (int i = 0; i < DUETOS_COPY_VIEW_MAX; ++i)
    {
        const unsigned long long lo = (unsigned long long)(UINT_PTR)g_copy_views[i].base;
        if (g_copy_views[i].slot != 0 && addr >= lo && addr < lo + g_copy_views[i].size)
            return i;
    }
    return -1;
}

__declspec(dllexport) BOOL FlushViewOfFile(const void* base, SIZE_T bytes)
{
    if (dfm_copy_view_of(base) >= 0)
        return 1; /* private data: nothing goes to the file */
    const int s = dfm_slot_of_view(base);
    if (s < 0)
    {
        SetLastError(487 /* ERROR_INVALID_ADDRESS */);
        return 0;
    }
    const unsigned long long begin =
        (unsigned long long)(UINT_PTR)base - (unsigned long long)(UINT_PTR)g_filemappings[s].base;
    const unsigned long long rest = g_filemappings[s].alloc_size - begin;
    const unsigned long long len = bytes != 0 && (unsigned long long)bytes < rest ? (unsigned long long)bytes : rest;
    if (!dfm_write_back(&g_filemappings[s], begin, begin + len))
    {
        SetLastError(29 /* ERROR_WRITE_FAULT */);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL UnmapViewOfFile(const void* base)
{
    if (base == (const void*)0)
        return 0;
    const int copy = dfm_copy_view_of(base);
    const int s = copy >= 0 ? g_copy_views[copy].slot - 1 : dfm_slot_of_view(base);
    if (s < 0)
        return 1;
    if (copy >= 0)
    {
        (void)VirtualFree(g_copy_views[copy].base, 0, 0x8000u /* MEM_RELEASE */);
        g_copy_views[copy].slot = 0;
        g_copy_views[copy].base = (void*)0;
        g_copy_views[copy].size = 0;
    }
    if (g_filemappings[s].view_refs > 0)
        g_filemappings[s].view_refs -= 1;
    const int saved = g_filemappings[s].view_refs > 0 || dfm_write_back(&g_filemappings[s], 0, g_filemappings[s].size);
    dfm_maybe_release(s);
    if (!saved)
    {
        SetLastError(29 /* ERROR_WRITE_FAULT */);
        return 0;
    }
    return 1;
}

/* Win32 Job APIs are last-error facades over ntdll's NTSTATUS
 * boundary; ntdll alone owns the DuetOS syscall register ABI. */
__declspec(dllexport) HANDLE CreateJobObjectW(void* sec, const WCHAR_t* name)
{
    /* Named Jobs and SECURITY_ATTRIBUTES require an object-manager
     * namespace plus handle inheritance, neither of which exists yet.
     * Reject them explicitly instead of manufacturing an unnamed Job. */
    if (sec != (void*)0 || (name != (const WCHAR_t*)0 && name[0] != 0))
    {
        SetLastError(ERROR_NOT_SUPPORTED);
        return (HANDLE)0;
    }

    HANDLE job = (HANDLE)0;
    const NTSTATUS status = NtCreateJobObject(&job, JOB_OBJECT_ALL_ACCESS, (void*)0);
    if (status != STATUS_SUCCESS)
    {
        kernel32_job_fail(status);
        return (HANDLE)0;
    }
    return job;
}

__declspec(dllexport) BOOL AssignProcessToJobObject(HANDLE job, HANDLE proc)
{
    const NTSTATUS status = NtAssignProcessToJobObject(job, proc);
    return status == STATUS_SUCCESS ? 1 : kernel32_job_fail(status);
}

__declspec(dllexport) BOOL IsProcessInJob(HANDLE proc, HANDLE job, BOOL* in_job)
{
    if (in_job == (BOOL*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *in_job = 0;

    const NTSTATUS status = NtIsProcessInJob(proc, job);
    if (status == STATUS_PROCESS_IN_JOB)
    {
        *in_job = 1;
        return 1;
    }
    if (status == STATUS_PROCESS_NOT_IN_JOB)
        return 1;
    return kernel32_job_fail(status);
}

__declspec(dllexport) BOOL TerminateJobObject(HANDLE job, UINT exit_code)
{
    const NTSTATUS status = NtTerminateJobObject(job, (NTSTATUS)exit_code);
    return status == STATUS_SUCCESS ? 1 : kernel32_job_fail(status);
}

__declspec(dllexport) BOOL QueryInformationJobObject(HANDLE job, int info_class, void* info, DWORD info_length,
                                                     DWORD* return_length)
{
    const NTSTATUS status =
        NtQueryInformationJobObject(job, (ULONG)info_class, info, (ULONG)info_length, (ULONG*)return_length);
    return status == STATUS_SUCCESS ? 1 : kernel32_job_fail(status);
}

/* CreateIoCompletionPort — backed by the real kernel `ipc::IocpPort` via
 * SYS_IOCP_CREATE / SET / REMOVE / CLOSE / POST (with a small in-process
 * fallback ring ONLY if SYS_IOCP_CREATE is denied in a cap-restricted
 * sandbox).
 *
 * File handles (`kernel32_is_file_handle`) record bindings in `g_iocp_bindings`
 * so overlapped ReadFile / WriteFile post to the port via SYS_IOCP_POST and
 * signal `OVERLAPPED::hEvent`. Socket handles (`0..255`, kernel socket pool
 * indices) bind directly in the kernel via SYS_SOCKET_OP (`kSockOpBindIocp`),
 * so WSARecv / WSASend / WSARecvFrom post genuine `ipc::IocpCompletion`
 * packets to the associated `IocpPort`.
 */
#define DUETOS_IOCP_RING 32
typedef struct
{
    DWORD bytes;
    unsigned long long key;
    void* ov;
} DuetosIocpEntry;
typedef struct
{
    DuetosIocpEntry ring[DUETOS_IOCP_RING];
    int head, tail;
    int in_use;
    int refs;
} DuetosIocp;

#define DUETOS_IOCP_MAX 4
static DuetosIocp g_iocp[DUETOS_IOCP_MAX];

/* One per kernel file slot, so the entry of a closed file is taken over. */
#define DUETOS_IOCP_BINDING_SLOTS DUETOS_KERNEL_FILE_SLOTS
typedef struct
{
    int in_use;
    HANDLE file_handle;
    HANDLE iocp_handle;
    unsigned long long completion_key;
} DuetosIocpBinding;
static DuetosIocpBinding g_iocp_bindings[DUETOS_IOCP_BINDING_SLOTS];

static BOOL kernel32_is_kernel_iocp_handle(unsigned long long raw)
{
    const unsigned long long tag = raw & 0xFFFULL;
    const unsigned long long generation = raw >> 12;
    return raw <= 0x7FFFFFFFULL && generation != 0 && tag >= 0xB00ULL && tag < 0xB40ULL;
}

static long long kernel32_iocp_create_kernel(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)159) /* SYS_IOCP_CREATE */ : "memory");
    return rv;
}

static long long kernel32_iocp_post_kernel(HANDLE iocp, DWORD bytes, unsigned long long key, void* ov)
{
    register long long r10_ov __asm__("r10") = (long long)(unsigned long long)(UINT_PTR)ov;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)213) /* SYS_IOCP_POST */, "D"((long long)(unsigned long long)(UINT_PTR)iocp),
                       "S"((long long)(unsigned long long)bytes), "d"((long long)key), "r"(r10_ov)
                     : "memory");
    return rv;
}

static long long kernel32_iocp_set_kernel(HANDLE iocp, unsigned long long key, void* ov, unsigned long status,
                                          unsigned long long bytes)
{
    register long long r10_st __asm__("r10") = (long long)(unsigned long long)status;
    register long long r8_inf __asm__("r8") = (long long)bytes;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)160) /* SYS_IOCP_SET */, "D"((long long)(unsigned long long)(UINT_PTR)iocp),
                       "S"((long long)key), "d"((long long)(unsigned long long)(UINT_PTR)ov), "r"(r10_st), "r"(r8_inf)
                     : "memory");
    return rv;
}

static long long kernel32_iocp_remove_kernel(HANDLE iocp, unsigned long long* out_key, unsigned long long* out_ov,
                                             unsigned long long out_iosb[2], unsigned long long timeout_arg)
{
    register long long r10_iosb __asm__("r10") = (long long)(unsigned long long)(UINT_PTR)out_iosb;
    register long long r8_to __asm__("r8") = (long long)timeout_arg;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)161) /* SYS_IOCP_REMOVE */, "D"((long long)(unsigned long long)(UINT_PTR)iocp),
                       "S"((long long)(unsigned long long)(UINT_PTR)out_key),
                       "d"((long long)(unsigned long long)(UINT_PTR)out_ov), "r"(r10_iosb), "r"(r8_to)
                     : "memory");
    return rv;
}

static long long kernel32_iocp_close_kernel(HANDLE iocp)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)162) /* SYS_IOCP_CLOSE */, "D"((long long)(unsigned long long)(UINT_PTR)iocp)
                     : "memory");
    return rv;
}

static long long kernel32_sock_bind_iocp(unsigned long long sock_idx, HANDLE iocp, unsigned long long key)
{
    register long long r10_key __asm__("r10") = (long long)key;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)153) /* SYS_SOCKET_OP */, "D"((long long)17) /* kSockOpBindIocp */,
                       "S"((long long)sock_idx), "d"((long long)(unsigned long long)(UINT_PTR)iocp), "r"(r10_key)
                     : "memory");
    return rv;
}

#include "kernel32_dir_notify.h"

static void kernel32_event_set_raw(unsigned long long ev_raw)
{
    const unsigned long long clean = kernel32_unmask_overlapped_event(ev_raw);
    if (clean == 0ULL)
        return;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)31) /* SYS_EVENT_SET */, "D"((long long)clean)
                     : "memory");
}

static int win32_iocp_slot_of_handle(HANDLE iocp)
{
    unsigned long long h = (unsigned long long)(UINT_PTR)iocp;
    if (h < 0x8000 || h >= 0x8000 + DUETOS_IOCP_MAX)
        return -1;
    int slot = (int)(h - 0x8000);
    if (!g_iocp[slot].in_use)
        return -1;
    return slot;
}

/* Push a completion packet onto a port (kernel IOCP or legacy fallback).
 * Returns 1 on enqueue, 0 on full/closed. */
static int win32_iocp_post_internal(int slot, DWORD bytes, unsigned long long key, void* ov)
{
    if (slot < 0 || slot >= DUETOS_IOCP_MAX || !g_iocp[slot].in_use)
        return 0;
    int next = (g_iocp[slot].tail + 1) % DUETOS_IOCP_RING;
    if (next == g_iocp[slot].head)
        return 0;
    g_iocp[slot].ring[g_iocp[slot].tail].bytes = bytes;
    g_iocp[slot].ring[g_iocp[slot].tail].key = key;
    g_iocp[slot].ring[g_iocp[slot].tail].ov = ov;
    g_iocp[slot].tail = next;
    return 1;
}

static void win32_iocp_deliver_file_completion(HANDLE iocp_handle, DWORD bytes, unsigned long long key, void* ov,
                                               unsigned long status)
{
    unsigned long long hevent = 0;
    if (ov != (void*)0)
    {
        const unsigned char* p = (const unsigned char*)ov;
        __builtin_memcpy(&hevent, p + 24 /* OVERLAPPED_OFF_HEVENT */, sizeof(hevent));
    }
    const int suppress_iocp = (hevent & 1ULL) != 0ULL;
    if (!suppress_iocp && iocp_handle != (HANDLE)0)
    {
        const unsigned long long h_raw = (unsigned long long)(UINT_PTR)iocp_handle;
        if (kernel32_is_kernel_iocp_handle(h_raw))
        {
            if (status == 0UL)
                (void)kernel32_iocp_post_kernel(iocp_handle, bytes, key, ov);
            else
                (void)kernel32_iocp_set_kernel(iocp_handle, key, ov, status, (unsigned long long)bytes);
        }
        else
        {
            const int slot = win32_iocp_slot_of_handle(iocp_handle);
            (void)win32_iocp_post_internal(slot, bytes, key, ov);
        }
    }
    if (hevent != 0ULL)
        kernel32_event_set_raw(hevent);
}

/* Look up a binding for a given file handle. Returns the
 * matching slot index in g_iocp_bindings, or -1 on miss. */
static int win32_iocp_lookup_binding(HANDLE file_handle)
{
    for (int i = 0; i < DUETOS_IOCP_BINDING_SLOTS; ++i)
    {
        if (g_iocp_bindings[i].in_use && g_iocp_bindings[i].file_handle == file_handle)
            return i;
    }
    return -1;
}

__declspec(dllexport) HANDLE CreateIoCompletionPort(HANDLE fileHandle, HANDLE existing, unsigned long long key,
                                                    DWORD numThreads)
{
    (void)numThreads;
    HANDLE iocp = existing;
    int created_here = 0;
    if (iocp == (HANDLE)0)
    {
        const long long kh = kernel32_iocp_create_kernel();
        if (kh > 0)
        {
            iocp = (HANDLE)(unsigned long long)kh;
            created_here = 1;
        }
        else
        {
            for (int i = 0; i < DUETOS_IOCP_MAX; ++i)
                if (!g_iocp[i].in_use)
                {
                    g_iocp[i].head = 0;
                    g_iocp[i].tail = 0;
                    g_iocp[i].in_use = 1;
                    g_iocp[i].refs = 1;
                    iocp = (HANDLE)(unsigned long long)(0x8000 + i);
                    created_here = 1;
                    break;
                }
            if (iocp == (HANDLE)0)
                return (HANDLE)0;
        }
    }
    /* Win32 sentinel: INVALID_HANDLE_VALUE = (HANDLE)-1 means "create the port,
     * no binding". File handles register in `g_iocp_bindings`; Winsock SOCKET
     * pool indices (0..255) bind directly in the kernel via kSockOpBindIocp.
     * Note: socket pool index 0 == (HANDLE)0 is valid when `existing != NULL`. */
    const unsigned long long fh_raw = (unsigned long long)(UINT_PTR)fileHandle;
    if (fileHandle != (HANDLE)(long long)-1)
    {
        if (fileHandle != (HANDLE)0 && kernel32_is_file_handle(fh_raw))
        {
            /* Win32: a file handle is associated with one completion port
             * once; a second association fails with ERROR_INVALID_PARAMETER
             * and keeps the first. Kernel file handles are generation-tagged,
             * so a closed handle's value is not reissued to another file. */
            if (win32_iocp_lookup_binding(fileHandle) >= 0)
            {
                if (created_here)
                {
                    if (kernel32_is_kernel_iocp_handle((unsigned long long)(UINT_PTR)iocp))
                        (void)kernel32_iocp_close_kernel(iocp);
                    else
                        g_iocp[(int)((unsigned long long)(UINT_PTR)iocp - 0x8000ULL)].in_use = 0;
                }
                SetLastError(ERROR_INVALID_PARAMETER);
                return (HANDLE)0;
            }
            /* An older generation than the noted one is closed for certain. */
            const int target = kernel32_file_slot(fileHandle);
            if (!g_iocp_bindings[target].in_use || fh_raw > (UINT_PTR)g_iocp_bindings[target].file_handle)
            {
                g_iocp_bindings[target].in_use = 1;
                g_iocp_bindings[target].file_handle = fileHandle;
                g_iocp_bindings[target].iocp_handle = iocp;
                g_iocp_bindings[target].completion_key = key;
            }
        }
        else if (fh_raw < 256ULL && (existing != (HANDLE)0 || fileHandle != (HANDLE)0) &&
                 kernel32_is_kernel_iocp_handle((unsigned long long)(UINT_PTR)iocp))
        {
            const long long bind_rv = kernel32_sock_bind_iocp(fh_raw, iocp, key);
            if (bind_rv < 0)
            {
                if (created_here)
                    (void)kernel32_iocp_close_kernel(iocp);
                SetLastError(ERROR_INVALID_HANDLE);
                return (HANDLE)0;
            }
        }
    }
    return iocp;
}

__declspec(dllexport) BOOL PostQueuedCompletionStatus(HANDLE iocp, DWORD bytes, unsigned long long key, void* ov)
{
    const unsigned long long h_raw = (unsigned long long)(UINT_PTR)iocp;
    if (kernel32_is_kernel_iocp_handle(h_raw))
        return kernel32_iocp_post_kernel(iocp, bytes, key, ov) == 0 ? 1 : 0;
    int slot = win32_iocp_slot_of_handle(iocp);
    if (slot < 0)
        return 0;
    return win32_iocp_post_internal(slot, bytes, key, ov) ? 1 : 0;
}

__declspec(dllexport) BOOL GetQueuedCompletionStatus(HANDLE iocp, DWORD* bytes, unsigned long long* key, void** ov,
                                                     DWORD timeout)
{
    const unsigned long long h_raw = (unsigned long long)(UINT_PTR)iocp;
    if (kernel32_is_kernel_iocp_handle(h_raw))
    {
        unsigned long long out_key = 0;
        unsigned long long out_ov = 0;
        unsigned long long iosb[2] = {0, 0};
        const long long rv = kernel32_iocp_remove_kernel(iocp, &out_key, &out_ov, iosb, (unsigned long long)timeout);
        if (rv == 1)
        {
            if (bytes != (DWORD*)0)
                *bytes = (DWORD)iosb[1];
            if (key != (unsigned long long*)0)
                *key = out_key;
            if (ov != (void**)0)
                *ov = (void*)(UINT_PTR)out_ov;
            if (iosb[0] != 0ULL)
            {
                SetLastError((DWORD)RtlNtStatusToDosError((NTSTATUS)iosb[0]));
                return 0;
            }
            return 1;
        }
        if (ov != (void**)0)
            *ov = (void*)0;
        if (rv == 0)
            SetLastError(WAIT_TIMEOUT_IO);
        else if (rv == -2)
            SetLastError(ERROR_ABANDONED_WAIT_0);
        else
            SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    int slot = win32_iocp_slot_of_handle(iocp);
    if (slot < 0)
    {
        if (ov != (void**)0)
            *ov = (void*)0;
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    if (g_iocp[slot].head == g_iocp[slot].tail)
    {
        if (ov != (void**)0)
            *ov = (void*)0;
        SetLastError(WAIT_TIMEOUT_IO);
        return 0; /* empty — legacy fallback is non-blocking. */
    }
    if (bytes != (DWORD*)0)
        *bytes = g_iocp[slot].ring[g_iocp[slot].head].bytes;
    if (key != (unsigned long long*)0)
        *key = g_iocp[slot].ring[g_iocp[slot].head].key;
    if (ov != (void**)0)
        *ov = g_iocp[slot].ring[g_iocp[slot].head].ov;
    g_iocp[slot].head = (g_iocp[slot].head + 1) % DUETOS_IOCP_RING;
    return 1;
}

typedef struct
{
    UINT_PTR lpCompletionKey;
    void* lpOverlapped;
    UINT_PTR Internal;
    DWORD dwNumberOfBytesTransferred;
} DUETOS_OVERLAPPED_ENTRY;

static void win32_iocp_store_entry(DUETOS_OVERLAPPED_ENTRY* dst, unsigned long long key, unsigned long long ov,
                                   unsigned long long status, unsigned long long bytes)
{
    dst->lpCompletionKey = (UINT_PTR)key;
    dst->lpOverlapped = (void*)(UINT_PTR)ov;
    dst->Internal = (UINT_PTR)status;
    dst->dwNumberOfBytesTransferred = (DWORD)bytes;
}

__declspec(dllexport) BOOL GetQueuedCompletionStatusEx(HANDLE CompletionPort,
                                                       DUETOS_OVERLAPPED_ENTRY* lpCompletionPortEntries, ULONG ulCount,
                                                       ULONG* ulNumEntriesRemoved, DWORD dwMilliseconds,
                                                       BOOL fAlertable)
{
    if (ulNumEntriesRemoved != (ULONG*)0)
        *ulNumEntriesRemoved = 0UL;
    if (lpCompletionPortEntries == (DUETOS_OVERLAPPED_ENTRY*)0 || ulNumEntriesRemoved == (ULONG*)0 || ulCount == 0UL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (CompletionPort == (HANDLE)0 || CompletionPort == (HANDLE)(long long)-1)
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }

    const unsigned long long h_raw = (unsigned long long)(UINT_PTR)CompletionPort;
    if (kernel32_is_kernel_iocp_handle(h_raw))
    {
        unsigned long long out_key = 0;
        unsigned long long out_ov = 0;
        unsigned long long iosb[2] = {0, 0};
        long long rv;

        if (fAlertable)
        {
            /* Non-blocking probe first: validates the handle before any APC
             * fires and dequeues an already-ready completion without parking. */
            rv = kernel32_iocp_remove_kernel(CompletionPort, &out_key, &out_ov, iosb, 0ULL);
            if (rv == 0)
            {
                const NTSTATUS alert_st = kernel32_test_alert();
                if (alert_st == STATUS_USER_APC || alert_st == STATUS_ALERTED)
                {
                    SetLastError(WAIT_IO_COMPLETION_IO);
                    return 0;
                }
                if (dwMilliseconds != 0u)
                {
                    const unsigned long long timeout_arg =
                        IOCP_REMOVE_FLAG_ALERTABLE | (unsigned long long)dwMilliseconds;
                    rv = kernel32_iocp_remove_kernel(CompletionPort, &out_key, &out_ov, iosb, timeout_arg);
                }
            }
        }
        else
        {
            rv = kernel32_iocp_remove_kernel(CompletionPort, &out_key, &out_ov, iosb,
                                             (unsigned long long)dwMilliseconds);
        }

        if (rv == 1)
        {
            ULONG filled = 1UL;
            win32_iocp_store_entry(&lpCompletionPortEntries[0], out_key, out_ov, iosb[0], iosb[1]);
            while (filled < ulCount)
            {
                out_key = 0;
                out_ov = 0;
                iosb[0] = 0;
                iosb[1] = 0;
                if (kernel32_iocp_remove_kernel(CompletionPort, &out_key, &out_ov, iosb, 0ULL) != 1)
                    break;
                win32_iocp_store_entry(&lpCompletionPortEntries[filled], out_key, out_ov, iosb[0], iosb[1]);
                ++filled;
            }
            *ulNumEntriesRemoved = filled;
            return 1;
        }
        if (rv == 2)
        {
            (void)kernel32_test_alert();
            SetLastError(WAIT_IO_COMPLETION_IO);
            return 0;
        }
        if (rv == 3)
        {
            (void)kernel32_drain_user_apcs();
            SetLastError(WAIT_IO_COMPLETION_IO);
            return 0;
        }
        if (rv == 0)
        {
            if (fAlertable)
            {
                const NTSTATUS alert_st = kernel32_test_alert();
                if (alert_st == STATUS_USER_APC || alert_st == STATUS_ALERTED)
                {
                    SetLastError(WAIT_IO_COMPLETION_IO);
                    return 0;
                }
            }
            SetLastError(WAIT_TIMEOUT_IO);
            return 0;
        }
        if (rv == -2)
        {
            SetLastError(ERROR_ABANDONED_WAIT_0);
            return 0;
        }
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }

    int slot = win32_iocp_slot_of_handle(CompletionPort);
    if (slot < 0)
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    ULONG filled = 0UL;
    while (filled < ulCount && g_iocp[slot].head != g_iocp[slot].tail)
    {
        const DuetosIocpEntry* e = &g_iocp[slot].ring[g_iocp[slot].head];
        win32_iocp_store_entry(&lpCompletionPortEntries[filled], e->key, (unsigned long long)(UINT_PTR)e->ov, 0ULL,
                               (unsigned long long)e->bytes);
        g_iocp[slot].head = (g_iocp[slot].head + 1) % DUETOS_IOCP_RING;
        ++filled;
    }
    if (filled > 0UL)
    {
        *ulNumEntriesRemoved = filled;
        return 1;
    }
    if (fAlertable)
    {
        const NTSTATUS alert_st = kernel32_test_alert();
        if (alert_st == STATUS_USER_APC || alert_st == STATUS_ALERTED)
        {
            SetLastError(WAIT_IO_COMPLETION_IO);
            return 0;
        }
    }
    SetLastError(WAIT_TIMEOUT_IO);
    return 0;
}

/* OVERLAPPED layout (Microsoft SDK):
 *   +0  ULONG_PTR Internal       — completion status (NTSTATUS)
 *   +8  ULONG_PTR InternalHigh   — bytes transferred
 *   +16 DWORD     Offset         — file offset low
 *   +20 DWORD     OffsetHigh     — file offset high
 *   +24 HANDLE    hEvent         — optional event signaled on done
 * Used by ReadFile / WriteFile when lpOverlapped != NULL.
 */
#define OVERLAPPED_OFF_INTERNAL 0
#define OVERLAPPED_OFF_INTERNAL_HIGH 8
#define OVERLAPPED_OFF_OFFSET_LO 16
#define OVERLAPPED_OFF_OFFSET_HI 20
#define OVERLAPPED_OFF_HEVENT 24

static unsigned long long win32_overlapped_offset(const void* ov)
{
    if (ov == (const void*)0)
        return 0xFFFFFFFFFFFFFFFFULL;
    const unsigned char* p = (const unsigned char*)ov;
    DWORD lo, hi;
    __builtin_memcpy(&lo, p + OVERLAPPED_OFF_OFFSET_LO, sizeof(lo));
    __builtin_memcpy(&hi, p + OVERLAPPED_OFF_OFFSET_HI, sizeof(hi));
    return ((unsigned long long)hi << 32) | lo;
}

static void win32_overlapped_complete(void* ov, unsigned long long status, unsigned long long bytes)
{
    if (ov == (void*)0)
        return;
    unsigned char* p = (unsigned char*)ov;
    __builtin_memcpy(p + OVERLAPPED_OFF_INTERNAL, &status, sizeof(status));
    __builtin_memcpy(p + OVERLAPPED_OFF_INTERNAL_HIGH, &bytes, sizeof(bytes));
}

static unsigned long long win32_overlapped_read_u64(const void* ov, unsigned int off)
{
    const volatile unsigned char* p = (const volatile unsigned char*)ov + off;
    unsigned long long val = 0;
    unsigned char* dst = (unsigned char*)&val;
    for (unsigned int i = 0; i < sizeof(val); ++i)
        dst[i] = p[i];
    return val;
}

/* GetOverlappedResultEx — honours dwMilliseconds + bAlertable by waiting on
 * OVERLAPPED::hEvent (masked for low-bit IOCP suppression) via
 * WaitForSingleObjectEx when the operation is still STATUS_PENDING.
 * Preserves the caller's prior LastError on STATUS_SUCCESS and keeps
 * hEvent==NULL pending calls honest (ERROR_IO_INCOMPLETE after alert check). */
__declspec(dllexport) BOOL GetOverlappedResultEx(HANDLE hFile, void* lpOverlapped, DWORD* lpNumberOfBytesTransferred,
                                                 DWORD dwMilliseconds, BOOL bAlertable)
{
    if (lpOverlapped == (void*)0 || lpNumberOfBytesTransferred == (DWORD*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!kernel32_is_live_overlapped_handle(hFile))
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }

    unsigned long long raw_status = win32_overlapped_read_u64(lpOverlapped, OVERLAPPED_OFF_INTERNAL);
    NTSTATUS status = (NTSTATUS)raw_status;

    if (status == STATUS_PENDING)
    {
        const unsigned long long raw_event = win32_overlapped_read_u64(lpOverlapped, OVERLAPPED_OFF_HEVENT);
        const HANDLE ev = (HANDLE)(UINT_PTR)kernel32_unmask_overlapped_event(raw_event);

        if (dwMilliseconds == 0u)
        {
            if (bAlertable)
            {
                const NTSTATUS alert_st = kernel32_test_alert();
                if (alert_st == STATUS_USER_APC || alert_st == STATUS_ALERTED)
                {
                    SetLastError(WAIT_IO_COMPLETION_IO);
                    return 0;
                }
            }
            SetLastError(ERROR_IO_INCOMPLETE);
            return 0;
        }

        if (ev != (HANDLE)0)
        {
            const DWORD w = WaitForSingleObjectEx(ev, dwMilliseconds, bAlertable);
            if (w == WAIT_IO_COMPLETION_IO)
            {
                SetLastError(WAIT_IO_COMPLETION_IO);
                return 0;
            }
            if (w == WAIT_TIMEOUT_IO)
            {
                SetLastError(WAIT_TIMEOUT_IO);
                return 0;
            }
            if (w != WAIT_OBJECT_0_IO)
            {
                SetLastError(ERROR_INVALID_HANDLE);
                return 0;
            }
            raw_status = win32_overlapped_read_u64(lpOverlapped, OVERLAPPED_OFF_INTERNAL);
            status = (NTSTATUS)raw_status;
            if (status == STATUS_PENDING)
            {
                SetLastError(ERROR_IO_INCOMPLETE);
                return 0;
            }
        }
        else
        {
            if (bAlertable)
            {
                const NTSTATUS alert_st = kernel32_test_alert();
                if (alert_st == STATUS_USER_APC || alert_st == STATUS_ALERTED)
                {
                    SetLastError(WAIT_IO_COMPLETION_IO);
                    return 0;
                }
            }
            SetLastError(ERROR_IO_INCOMPLETE);
            return 0;
        }
    }

    const unsigned long long raw_bytes = win32_overlapped_read_u64(lpOverlapped, OVERLAPPED_OFF_INTERNAL_HIGH);
    *lpNumberOfBytesTransferred = (DWORD)raw_bytes;
    if (status == STATUS_SUCCESS)
        return 1;

    SetLastError((DWORD)RtlNtStatusToDosError(status));
    return 0;
}

__declspec(dllexport) BOOL GetOverlappedResult(HANDLE hFile, void* lpOverlapped, DWORD* lpNumberOfBytesTransferred,
                                               BOOL bWait)
{
    return GetOverlappedResultEx(hFile, lpOverlapped, lpNumberOfBytesTransferred, bWait ? 0xFFFFFFFFUL : 0UL, 0);
}

/* CreateTimerQueue / DeleteTimerQueue — sentinel handle. */
__declspec(dllexport) HANDLE CreateTimerQueue(void)
{
    return (HANDLE)0x8801ULL;
}

__declspec(dllexport) BOOL DeleteTimerQueue(HANDLE q)
{
    (void)q;
    return 1;
}

/* CreateWaitableTimerW / SetWaitableTimer / CancelWaitableTimer
 * land below CreateThread (which the service-thread spawn depends
 * on). See the comment block on the implementation for the v0
 * polling-thread design. */

/* WTSGetActiveConsoleSessionId stub — return 1. */
__declspec(dllexport) DWORD WTSGetActiveConsoleSessionId(void)
{
    return 1;
}

__declspec(dllexport) BOOL ProcessIdToSessionId(DWORD pid, DWORD* session)
{
    (void)pid;
    if (session != (DWORD*)0)
        *session = 1;
    return 1;
}

/* GetSystemPowerStatus — return canned "AC plugged, full battery". */
typedef struct
{
    unsigned char ACLineStatus;
    unsigned char BatteryFlag;
    unsigned char BatteryLifePercent;
    unsigned char Reserved1;
    DWORD BatteryLifeTime;
    DWORD BatteryFullLifeTime;
} DUETOS_SYSTEM_POWER_STATUS;

__declspec(dllexport) BOOL GetSystemPowerStatus(DUETOS_SYSTEM_POWER_STATUS* sps)
{
    if (sps == (DUETOS_SYSTEM_POWER_STATUS*)0)
        return 0;
    sps->ACLineStatus = 1;          /* AC online */
    sps->BatteryFlag = 0x80;        /* no system battery */
    sps->BatteryLifePercent = 0xFF; /* unknown */
    sps->Reserved1 = 0;
    sps->BatteryLifeTime = 0xFFFFFFFFu;
    sps->BatteryFullLifeTime = 0xFFFFFFFFu;
    return 1;
}

__declspec(dllexport) DWORD SetThreadExecutionState(DWORD esFlags)
{
    /* Return previous state (just echo input). */
    return esFlags;
}

__declspec(dllexport) BOOL IsSystemResumeAutomatic(void)
{
    return 0;
}

/* GeoID family — return USA = 244. */
__declspec(dllexport) int GetUserGeoID(int geoclass)
{
    (void)geoclass;
    return 244;
}

__declspec(dllexport) int GetSystemGeoID(int geoclass)
{
    (void)geoclass;
    return 244;
}

__declspec(dllexport) int GetGeoInfoW(int geoid, int gtype, wchar_t16* buf, int cchData, unsigned short langid)
{
    (void)geoid;
    (void)langid;
    static const wchar_t16 sIso2[] = {'U', 'S', 0};
    static const wchar_t16 sIso3[] = {'U', 'S', 'A', 0};
    static const wchar_t16 sName[] = {'U', 'n', 'i', 't', 'e', 'd', ' ', 'S', 't', 'a', 't', 'e', 's', 0};
    const wchar_t16* msg;
    /* gtype: GEO_ISO2=4, GEO_ISO3=5, GEO_FRIENDLYNAME=8 */
    if (gtype == 4)
        msg = sIso2;
    else if (gtype == 5)
        msg = sIso3;
    else
        msg = sName;
    int needed = 0;
    while (msg[needed] != 0)
        ++needed;
    ++needed;
    if (cchData == 0)
        return needed;
    if (buf == (wchar_t16*)0 || cchData < needed)
        return 0;
    int j = 0;
    while (msg[j] != 0)
    {
        buf[j] = msg[j];
        ++j;
    }
    buf[j] = 0;
    return needed;
}

/* GetCalendarInfoEx — return canned strings for common selectors. */
__declspec(dllexport) int GetCalendarInfoEx(const wchar_t16* locale, unsigned int cal, const wchar_t16* reserved,
                                            unsigned int caltype, wchar_t16* buf, int cchData, unsigned int* val)
{
    (void)locale;
    (void)cal;
    (void)reserved;
    (void)val;
    static const wchar_t16 sName[] = {'G', 'r', 'e', 'g', 'o', 'r', 'i', 'a', 'n', 0};
    /* CAL_SCALNAME = 2, others mostly canned. */
    if (caltype != 2 && caltype != 0x1000) /* CAL_SCALNAME or NOUSEROVERRIDE | CAL_SCALNAME */
        return 0;
    int needed = 10;
    if (cchData == 0)
        return needed;
    if (buf == (wchar_t16*)0 || cchData < needed)
        return 0;
    for (int i = 0; i < 9; ++i)
        buf[i] = sName[i];
    buf[9] = 0;
    return needed;
}

__declspec(dllexport) int GetCalendarInfoA(unsigned int locale, unsigned int cal, unsigned int caltype, char* buf,
                                           int cchData, unsigned int* val)
{
    (void)locale;
    (void)cal;
    (void)val;
    if (caltype != 2)
        return 0;
    static const char sName[] = "Gregorian";
    int needed = 10;
    if (cchData == 0)
        return needed;
    if (buf == (char*)0 || cchData < needed)
        return 0;
    for (int i = 0; i < 9; ++i)
        buf[i] = sName[i];
    buf[9] = 0;
    return needed;
}

/* GetDpiForSystem — assume 96 dpi (default 100% scale). */
__declspec(dllexport) unsigned int GetDpiForSystem(void)
{
    return 96;
}

/* Date/time/number format APIs — canned MM/DD/YYYY, HH:MM:SS, pass-through. */
static int duetos_u32_to_dec(unsigned int v, char* out)
{
    if (v == 0)
    {
        out[0] = '0';
        return 1;
    }
    char tmp[16];
    int n = 0;
    while (v != 0)
    {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (int i = 0; i < n; ++i)
        out[i] = tmp[n - 1 - i];
    return n;
}

typedef struct
{
    unsigned short y, m, dow, d, h, min, s, ms;
} DUETOS_SYSTEMTIME;

/* en-US locale name tables (DuetOS is en-US-only) shared by the
 * date/time picture formatter. */
static const char* const k_day_full[7] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
static const char* const k_day_abbr[7] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
static const char* const k_mon_full[12] = {"January", "February", "March",     "April",   "May",      "June",
                                           "July",    "August",   "September", "October", "November", "December"};
static const char* const k_mon_abbr[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

static int dt_emit_str(char* s, int pos, int cap, const char* str)
{
    while (*str && pos < cap - 1)
        s[pos++] = *str++;
    return pos;
}

static int dt_emit_num(char* s, int pos, int cap, unsigned v, int min_width)
{
    char t[16];
    int n = duetos_u32_to_dec(v, t);
    for (int i = n; i < min_width && pos < cap - 1; ++i)
        s[pos++] = '0';
    for (int i = 0; i < n && pos < cap - 1; ++i)
        s[pos++] = t[i];
    return pos;
}

/* Format a SYSTEMTIME through a Win32 date/time picture string into
 * `scratch` (NUL-terminated), returning the length. Honors the
 * documented run-length tokens — d/dd/ddd/dddd, M/MM/MMM/MMMM,
 * y/yy/yyyy, H/HH (24h), h/hh (12h), m/mm, s/ss, t/tt (AM/PM) — plus
 * single-quoted literals ('' = a literal quote). Any other character
 * is copied verbatim. One unified walker serves both Get*Format APIs;
 * each just supplies its default picture. */
static int duetos_fmt_datetime(const DUETOS_SYSTEMTIME* st, const char* fmt, char* scratch, int scap)
{
    int pos = 0;
    const char* p = fmt;
    while (*p && pos < scap - 1)
    {
        char c = *p;
        if (c == '\'')
        {
            ++p;
            while (*p && pos < scap - 1)
            {
                if (*p == '\'')
                {
                    if (p[1] == '\'') /* '' -> literal quote */
                    {
                        scratch[pos++] = '\'';
                        p += 2;
                        continue;
                    }
                    ++p;
                    break;
                }
                scratch[pos++] = *p++;
            }
            continue;
        }
        int run = 0;
        while (p[run] == c)
            ++run;
        unsigned dow = st->dow % 7u;
        unsigned mon = (st->m >= 1 && st->m <= 12) ? (unsigned)(st->m - 1) : 0u;
        if (c == 'd')
        {
            if (run >= 4)
                pos = dt_emit_str(scratch, pos, scap, k_day_full[dow]);
            else if (run == 3)
                pos = dt_emit_str(scratch, pos, scap, k_day_abbr[dow]);
            else
                pos = dt_emit_num(scratch, pos, scap, st->d, run == 2 ? 2 : 1);
        }
        else if (c == 'M')
        {
            if (run >= 4)
                pos = dt_emit_str(scratch, pos, scap, k_mon_full[mon]);
            else if (run == 3)
                pos = dt_emit_str(scratch, pos, scap, k_mon_abbr[mon]);
            else
                pos = dt_emit_num(scratch, pos, scap, st->m, run == 2 ? 2 : 1);
        }
        else if (c == 'y')
        {
            if (run >= 3)
                pos = dt_emit_num(scratch, pos, scap, st->y, 4);
            else
                pos = dt_emit_num(scratch, pos, scap, st->y % 100u, 2);
        }
        else if (c == 'H')
            pos = dt_emit_num(scratch, pos, scap, st->h, run >= 2 ? 2 : 1);
        else if (c == 'h')
        {
            unsigned h12 = st->h % 12u;
            if (h12 == 0)
                h12 = 12;
            pos = dt_emit_num(scratch, pos, scap, h12, run >= 2 ? 2 : 1);
        }
        else if (c == 'm')
            pos = dt_emit_num(scratch, pos, scap, st->min, run >= 2 ? 2 : 1);
        else if (c == 's')
            pos = dt_emit_num(scratch, pos, scap, st->s, run >= 2 ? 2 : 1);
        else if (c == 't')
        {
            const char* ap = (st->h < 12) ? "AM" : "PM";
            if (run >= 2)
                pos = dt_emit_str(scratch, pos, scap, ap);
            else if (pos < scap - 1)
                scratch[pos++] = ap[0];
        }
        else
        {
            for (int i = 0; i < run && pos < scap - 1; ++i)
                scratch[pos++] = c;
        }
        p += run;
    }
    scratch[pos] = 0;
    return pos;
}

/* Shared tail: copy `scratch` into the caller buffer honoring the
 * cchData==0 (query size) / too-small (return 0) contract. */
static int dt_finish(const char* scratch, int len, char* buf, int cchData)
{
    int needed = len + 1;
    if (cchData == 0)
        return needed;
    if (buf == (char*)0 || cchData < needed)
        return 0;
    for (int i = 0; i < len; ++i)
        buf[i] = scratch[i];
    buf[len] = 0;
    return needed;
}

__declspec(dllexport) int GetDateFormatA(unsigned long lcid, DWORD flags, const DUETOS_SYSTEMTIME* st, const char* fmt,
                                         char* buf, int cchData)
{
    (void)lcid;
    (void)flags;
    if (st == (const DUETOS_SYSTEMTIME*)0)
        return 0;
    char scratch[128];
    int len = duetos_fmt_datetime(st, (fmt && fmt[0]) ? fmt : "M/d/yyyy", scratch, (int)sizeof(scratch));
    return dt_finish(scratch, len, buf, cchData);
}

__declspec(dllexport) int GetDateFormatW(unsigned long lcid, DWORD flags, const DUETOS_SYSTEMTIME* st,
                                         const WCHAR_t* fmt, WCHAR_t* buf, int cchData)
{
    (void)lcid;
    (void)flags;
    if (st == (const DUETOS_SYSTEMTIME*)0)
        return 0;
    /* Narrow the wide picture (en-US tokens are all ASCII), format,
     * then widen the result back out. */
    char nfmt[128];
    int fi = 0;
    if (fmt)
        for (; fmt[fi] && fi < (int)sizeof(nfmt) - 1; ++fi)
            nfmt[fi] = (char)(fmt[fi] & 0xFF);
    nfmt[fi] = 0;
    char scratch[128];
    int len = duetos_fmt_datetime(st, (fi > 0) ? nfmt : "M/d/yyyy", scratch, (int)sizeof(scratch));
    int needed = len + 1;
    if (cchData == 0)
        return needed;
    if (buf == (WCHAR_t*)0 || cchData < needed)
        return 0;
    for (int i = 0; i < len; ++i)
        buf[i] = (WCHAR_t)(unsigned char)scratch[i];
    buf[len] = 0;
    return needed;
}

__declspec(dllexport) int GetTimeFormatA(unsigned long lcid, DWORD flags, const DUETOS_SYSTEMTIME* st, const char* fmt,
                                         char* buf, int cchData)
{
    (void)lcid;
    (void)flags;
    if (st == (const DUETOS_SYSTEMTIME*)0)
        return 0;
    char scratch[128];
    int len = duetos_fmt_datetime(st, (fmt && fmt[0]) ? fmt : "HH:mm:ss", scratch, (int)sizeof(scratch));
    return dt_finish(scratch, len, buf, cchData);
}

__declspec(dllexport) int GetTimeFormatW(unsigned long lcid, DWORD flags, const DUETOS_SYSTEMTIME* st,
                                         const WCHAR_t* fmt, WCHAR_t* buf, int cchData)
{
    (void)lcid;
    (void)flags;
    if (st == (const DUETOS_SYSTEMTIME*)0)
        return 0;
    char nfmt[128];
    int fi = 0;
    if (fmt)
        for (; fmt[fi] && fi < (int)sizeof(nfmt) - 1; ++fi)
            nfmt[fi] = (char)(fmt[fi] & 0xFF);
    nfmt[fi] = 0;
    char scratch[128];
    int len = duetos_fmt_datetime(st, (fi > 0) ? nfmt : "HH:mm:ss", scratch, (int)sizeof(scratch));
    int needed = len + 1;
    if (cchData == 0)
        return needed;
    if (buf == (WCHAR_t*)0 || cchData < needed)
        return 0;
    for (int i = 0; i < len; ++i)
        buf[i] = (WCHAR_t)(unsigned char)scratch[i];
    buf[len] = 0;
    return needed;
}

__declspec(dllexport) BOOL FileTimeToSystemTime(const void* ft, DUETOS_SYSTEMTIME* st);

static const DUETOS_SYSTEMTIME* duetos_resolve_st_or_now(const DUETOS_SYSTEMTIME* st, DUETOS_SYSTEMTIME* scratch)
{
    if (st != (const DUETOS_SYSTEMTIME*)0)
        return st;
    long long ft = 0;
    __asm__ volatile("int $0x80" : "=a"(ft) : "a"((long long)17) : "memory");
    if (!FileTimeToSystemTime(&ft, scratch))
    {
        scratch->y = 2026;
        scratch->m = 12;
        scratch->dow = 2;
        scratch->d = 1;
        scratch->h = (unsigned short)((ft / 36000000000LL) % 24LL);
        scratch->min = (unsigned short)((ft / 600000000LL) % 60LL);
        scratch->s = (unsigned short)((ft / 10000000LL) % 60LL);
        scratch->ms = 0;
    }
    return scratch;
}

__declspec(dllexport) int GetDateFormatEx(const WCHAR_t* lpLocaleName, DWORD dwFlags, const DUETOS_SYSTEMTIME* lpDate,
                                          const WCHAR_t* lpFormat, WCHAR_t* lpDateStr, int cchDate,
                                          const WCHAR_t* lpCalendar)
{
    (void)lpLocaleName;
    (void)lpCalendar;
    DUETOS_SYSTEMTIME now;
    return GetDateFormatW(0x0409, dwFlags, duetos_resolve_st_or_now(lpDate, &now), lpFormat, lpDateStr, cchDate);
}

__declspec(dllexport) int GetTimeFormatEx(const WCHAR_t* lpLocaleName, DWORD dwFlags, const DUETOS_SYSTEMTIME* lpTime,
                                          const WCHAR_t* lpFormat, WCHAR_t* lpTimeStr, int cchTime)
{
    (void)lpLocaleName;
    DUETOS_SYSTEMTIME now;
    return GetTimeFormatW(0x0409, dwFlags, duetos_resolve_st_or_now(lpTime, &now), lpFormat, lpTimeStr, cchTime);
}

/* NUMBERFMT formatting core (DUETOS_NUMBERFMT_A + num_format_core_a)
 * lives in the freestanding header so the same code is exercised by a
 * fast hosted unit test (tests/host/test_kernel32_nls.cpp) as well as
 * the DLL build. See kernel32_nls_format.h for the rounding + grouping
 * contract. */
#include "kernel32_nls_format.h"

/* Default locale NUMBERFMT for en-US (used when fmt == NULL). */
static const DUETOS_NUMBERFMT_A k_default_numfmt_a = {
    2,   /* NumDigits: 2 decimal places */
    1,   /* LeadingZero */
    3,   /* Grouping: thousands */
    ".", /* lpDecimalSep */
    ",", /* lpThousandSep */
    1,   /* NegativeOrder: -1.1 */
};

/* Default locale CURRENCYFMT for en-US (used when fmt == NULL):
 * "$1,234.50" positive, "($1,234.50)" negative. */
static const DUETOS_CURRENCYFMT_A k_default_curfmt_a = {
    2,   /* NumDigits */
    1,   /* LeadingZero */
    3,   /* Grouping */
    ".", /* lpDecimalSep */
    ",", /* lpThousandSep */
    0,   /* NegativeOrder: ($1.1) */
    0,   /* PositiveOrder: $1.1 */
    "$", /* lpCurrencySymbol */
};

/* W-path plumbing: the narrow core formats with these sentinel
 * separator strings, and nls_widen_expand() substitutes the caller's
 * wide separators back in (kernel32_nls_format.h has the contract). */
static const char k_sent_dec[2] = {DUETOS_NLS_SENT_DECIMAL, 0};
static const char k_sent_tho[2] = {DUETOS_NLS_SENT_THOUSAND, 0};
static const char k_sent_sym[2] = {DUETOS_NLS_SENT_SYMBOL, 0};
static const WCHAR_t k_wdot[2] = {'.', 0};
static const WCHAR_t k_wcomma[2] = {',', 0};
static const WCHAR_t k_wdollar[2] = {'$', 0};

/* Narrow a wide digit string for the number core: code points outside
 * ASCII become '?' (never a digit), so e.g. U+0130 cannot alias '0'. */
static int narrow_num_str(const WCHAR_t* num, char* out, int out_cap)
{
    int ni = 0;
    for (; num[ni] != 0 && ni < out_cap - 1; ++ni)
        out[ni] = (num[ni] < 0x80) ? (char)num[ni] : '?';
    out[ni] = 0;
    return ni;
}

__declspec(dllexport) int GetNumberFormatA(unsigned long lcid, DWORD flags, const char* num, void* fmt, char* buf,
                                           int cchData)
{
    (void)lcid;
    (void)flags;
    if (num == (const char*)0)
        return 0;

    const DUETOS_NUMBERFMT_A* nf = (fmt != (void*)0) ? (const DUETOS_NUMBERFMT_A*)fmt : &k_default_numfmt_a;

    char scratch[256];
    int len = num_format_core_a(num, nf, scratch, (int)sizeof(scratch));
    int needed = len + 1;
    if (cchData == 0)
        return needed;
    if (buf == (char*)0 || cchData < needed)
        return 0;
    for (int i = 0; i < len; ++i)
        buf[i] = scratch[i];
    buf[len] = 0;
    return needed;
}

/* GetNumberFormatW — wide variant. The numeric fields feed the narrow
 * core directly; the wide separator strings are carried through as
 * sentinels and substituted back while widening, so non-ASCII
 * NUMBERFMTW separators round-trip un-truncated. */
__declspec(dllexport) int GetNumberFormatW(unsigned long lcid, DWORD flags, const WCHAR_t* num, void* fmt, WCHAR_t* buf,
                                           int cchData)
{
    (void)lcid;
    (void)flags;
    if (num == (const WCHAR_t*)0)
        return 0;

    char num_a[128];
    narrow_num_str(num, num_a, (int)sizeof(num_a));

    DUETOS_NUMBERFMT_A nf_a = k_default_numfmt_a;
    const WCHAR_t* wdec = k_wdot;
    const WCHAR_t* wtho = k_wcomma;
    if (fmt != (void*)0)
    {
        /* The wide NUMBERFMT mirrors the A one but with LPWSTR
         * separator fields. */
        typedef struct
        {
            unsigned int NumDigits;
            unsigned int LeadingZero;
            unsigned int Grouping;
            const WCHAR_t* lpDecimalSep;
            const WCHAR_t* lpThousandSep;
            unsigned int NegativeOrder;
        } NUMBERFMT_W;
        const NUMBERFMT_W* wf = (const NUMBERFMT_W*)fmt;
        nf_a.NumDigits = wf->NumDigits;
        nf_a.LeadingZero = wf->LeadingZero;
        nf_a.Grouping = wf->Grouping;
        nf_a.NegativeOrder = wf->NegativeOrder;
        if (wf->lpDecimalSep && wf->lpDecimalSep[0]) /* empty/NULL -> locale default, as in the A core */
            wdec = wf->lpDecimalSep;
        if (wf->lpThousandSep) /* empty string is legal: grouping with no visible separator */
            wtho = wf->lpThousandSep;
    }
    nf_a.lpDecimalSep = k_sent_dec;
    nf_a.lpThousandSep = k_sent_tho;

    char scratch[256];
    num_format_core_a(num_a, &nf_a, scratch, (int)sizeof(scratch));
    WCHAR_t wide[256];
    int len = nls_widen_expand(scratch, wdec, wtho, (const WCHAR_t*)0, wide, 256);
    int needed = len + 1;
    if (cchData == 0)
        return needed;
    if (buf == (WCHAR_t*)0 || cchData < needed)
        return 0;
    for (int i = 0; i <= len; ++i)
        buf[i] = wide[i];
    return needed;
}

__declspec(dllexport) BOOL EnumSystemLocalesA(BOOL(__stdcall* cb)(char*), DWORD flags)
{
    (void)flags;
    if (cb == (BOOL(__stdcall*)(char*))0)
        return 0;
    char id[] = "00000409";
    cb(id);
    return 1;
}

__declspec(dllexport) BOOL EnumSystemLocalesEx(BOOL(__stdcall* cb)(WCHAR_t*, DWORD, long long), DWORD flags,
                                               long long lparam, void* reserved)
{
    (void)flags;
    (void)reserved;
    if (cb == (BOOL(__stdcall*)(WCHAR_t*, DWORD, long long))0)
        return 0;
    WCHAR_t loc[] = {'e', 'n', '-', 'U', 'S', 0};
    cb(loc, 0x00000001u /* LOCALE_ALL */, lparam);
    return 1;
}

__declspec(dllexport) BOOL GetDiskFreeSpaceExW(const wchar_t16* dir, void* avail, void* total, void* free_)
{
    (void)dir;
    unsigned long long free_b = 1ULL * 1024 * 1024 * 1024;
    unsigned long long total_b = 8ULL * 1024 * 1024 * 1024;
    if (avail != (void*)0)
        *(unsigned long long*)avail = free_b;
    if (total != (void*)0)
        *(unsigned long long*)total = total_b;
    if (free_ != (void*)0)
        *(unsigned long long*)free_ = free_b;
    return 1;
}

__declspec(dllexport) BOOL GetThreadIOPendingFlag(HANDLE thread, BOOL* pending)
{
    (void)thread;
    if (pending != (BOOL*)0)
        *pending = 0;
    return 1;
}

/* GetUserDefaultUILanguage / GetSystemDefaultUILanguage — en-US. */
__declspec(dllexport) unsigned short GetUserDefaultUILanguage(void)
{
    return 0x0409;
}
__declspec(dllexport) unsigned short GetSystemDefaultUILanguage(void)
{
    return 0x0409;
}

/* Console title — in-memory state. */
static char g_console_title[256] = "DuetOS Console";
__declspec(dllexport) BOOL SetConsoleTitleA(const char* title)
{
    if (title == (const char*)0)
        return 0;
    int i = 0;
    while (i < 255 && title[i] != 0)
    {
        g_console_title[i] = title[i];
        ++i;
    }
    g_console_title[i] = 0;
    return 1;
}
__declspec(dllexport) BOOL SetConsoleTitleW(const wchar_t16* title)
{
    if (title == (const WCHAR_t*)0)
        return 0;
    int i = 0;
    while (i < 255 && title[i] != 0)
    {
        g_console_title[i] = (char)(title[i] & 0xFF);
        ++i;
    }
    g_console_title[i] = 0;
    return 1;
}
__declspec(dllexport) DWORD GetConsoleTitleA(char* title, DWORD size)
{
    if (title == (char*)0 || size == 0)
        return 0;
    int i = 0;
    while ((DWORD)i < size - 1 && g_console_title[i] != 0)
    {
        title[i] = g_console_title[i];
        ++i;
    }
    title[i] = 0;
    return (DWORD)i;
}
__declspec(dllexport) DWORD GetConsoleTitleW(wchar_t16* title, DWORD size)
{
    if (title == (wchar_t16*)0 || size == 0)
        return 0;
    int i = 0;
    while ((DWORD)i < size - 1 && g_console_title[i] != 0)
    {
        title[i] = (wchar_t16)(unsigned char)g_console_title[i];
        ++i;
    }
    title[i] = 0;
    return (DWORD)i;
}

/* FoldStringW — pass-through (LCMapStringW lives further down). */
__declspec(dllexport) int FoldStringW(unsigned long flags, const wchar_t16* src, int srclen, wchar_t16* dst, int dstlen)
{
    (void)flags;
    if (src == (const WCHAR_t*)0)
        return 0;
    int n = 0;
    if (srclen < 0)
    {
        while (src[n] != 0)
            ++n;
        ++n;
    }
    else
        n = srclen;
    if (dstlen == 0)
        return n;
    if (dst == (wchar_t16*)0 || dstlen < n)
        return 0;
    for (int i = 0; i < n; ++i)
        dst[i] = src[i];
    return n;
}

/* GetCurrencyFormatA — en-US default: "$1,234.50"; negative
 * "($1,234.50)". Honours the CURRENCYFMT struct argument (NumDigits /
 * LeadingZero / Grouping / separators / symbol + the LOCALE_ICURRENCY
 * and LOCALE_INEGCURR order tables); the magnitude routes through the
 * shared NUMBERFMT core so grouping + half-up rounding match
 * GetNumberFormat. */
__declspec(dllexport) int GetCurrencyFormatA(unsigned long lcid, DWORD flags, const char* num, void* fmt, char* buf,
                                             int cchData)
{
    (void)lcid;
    (void)flags;
    if (num == (const char*)0)
        return 0;

    const DUETOS_CURRENCYFMT_A* cf = (fmt != (void*)0) ? (const DUETOS_CURRENCYFMT_A*)fmt : &k_default_curfmt_a;

    char scratch[160];
    int len = currency_format_core_a(num, cf, scratch, (int)sizeof(scratch));
    int needed = len + 1;
    if (cchData == 0)
        return needed;
    if (buf == (char*)0 || cchData < needed)
        return 0;
    for (int i = 0; i < len; ++i)
        buf[i] = scratch[i];
    buf[len] = 0;
    return needed;
}

/* GetCurrencyFormatW — wide variant. Numeric fields feed the narrow
 * core; the wide separator / symbol strings travel as sentinels and
 * are substituted back while widening, so non-ASCII CURRENCYFMTW
 * separators and symbols round-trip un-truncated. */
__declspec(dllexport) int GetCurrencyFormatW(unsigned long lcid, DWORD flags, const WCHAR_t* num, void* fmt,
                                             WCHAR_t* buf, int cchData)
{
    (void)lcid;
    (void)flags;
    if (num == (const WCHAR_t*)0)
        return 0;

    char num_a[128];
    narrow_num_str(num, num_a, (int)sizeof(num_a));

    DUETOS_CURRENCYFMT_A cf_a = k_default_curfmt_a;
    const WCHAR_t* wdec = k_wdot;
    const WCHAR_t* wtho = k_wcomma;
    const WCHAR_t* wsym = k_wdollar;
    if (fmt != (void*)0)
    {
        /* The wide CURRENCYFMT mirrors the A one but with LPWSTR
         * separator / symbol fields. */
        typedef struct
        {
            unsigned int NumDigits;
            unsigned int LeadingZero;
            unsigned int Grouping;
            const WCHAR_t* lpDecimalSep;
            const WCHAR_t* lpThousandSep;
            unsigned int NegativeOrder;
            unsigned int PositiveOrder;
            const WCHAR_t* lpCurrencySymbol;
        } CURRENCYFMT_W;
        const CURRENCYFMT_W* wf = (const CURRENCYFMT_W*)fmt;
        cf_a.NumDigits = wf->NumDigits;
        cf_a.LeadingZero = wf->LeadingZero;
        cf_a.Grouping = wf->Grouping;
        cf_a.NegativeOrder = wf->NegativeOrder;
        cf_a.PositiveOrder = wf->PositiveOrder;
        if (wf->lpDecimalSep && wf->lpDecimalSep[0])
            wdec = wf->lpDecimalSep;
        if (wf->lpThousandSep)
            wtho = wf->lpThousandSep;
        if (wf->lpCurrencySymbol)
            wsym = wf->lpCurrencySymbol;
    }
    cf_a.lpDecimalSep = k_sent_dec;
    cf_a.lpThousandSep = k_sent_tho;
    cf_a.lpCurrencySymbol = k_sent_sym;

    char scratch[160];
    currency_format_core_a(num_a, &cf_a, scratch, (int)sizeof(scratch));
    WCHAR_t wide[256];
    int len = nls_widen_expand(scratch, wdec, wtho, wsym, wide, 256);
    int needed = len + 1;
    if (cchData == 0)
        return needed;
    if (buf == (WCHAR_t*)0 || cchData < needed)
        return 0;
    for (int i = 0; i <= len; ++i)
        buf[i] = wide[i];
    return needed;
}

/* GetExitCodeThread is defined further down; v17 dup removed. */

#ifndef DUETOS_K32_IO_HOST_TEST
static long long k32_io_sys_process_open(DWORD pid);
static long long k32_io_sys_thread_open(DWORD tid);
#endif

/* OpenThread: reject tid==0, return self pseudo-handle only for the caller's
 * own TID, otherwise delegate to SYS_THREAD_OPEN and fail closed on denial. */
__declspec(dllexport) HANDLE OpenThread(DWORD access, BOOL inherit, DWORD tid)
{
    (void)access;
    (void)inherit;
    if (tid == 0u)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    if (tid == GetCurrentThreadId())
        return (HANDLE)(long long)-2;
    long long rv = k32_io_sys_thread_open(tid);
    if (rv <= 0)
    {
        SetLastError(5u /* ERROR_ACCESS_DENIED */);
        return (HANDLE)0;
    }
    return (HANDLE)rv;
}

static long long k32_io_sys_performance_info(void* info, unsigned long long bytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)184) /* SYS_SYSTEM_PERFORMANCE_INFO */, "D"(info), "S"(bytes)
                     : "memory");
    return rv;
}

/* GetPhysicallyInstalledSystemMemory: all RAM fitted, in KiB. It can be more
 * than GlobalMemoryStatusEx reports, which is the RAM the kernel can use. */
__declspec(dllexport) BOOL GetPhysicallyInstalledSystemMemory(unsigned long long* mem_in_kb)
{
    /* SystemPerformanceInfoEx: the last of its 14 quadwords is InstalledPages. */
    unsigned long long info[14];
    if (mem_in_kb == (unsigned long long*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    if (k32_io_sys_performance_info(info, sizeof(info)) != 0)
    {
        SetLastError(13u /* ERROR_INVALID_DATA */);
        return 0;
    }
    *mem_in_kb = info[13] * 4u; /* 4 KiB pages */
    return 1;
}

/* HeapValidate / GetProcessHeaps — accept everything. */
__declspec(dllexport) BOOL HeapValidate(HANDLE heap, DWORD flags, const void* p)
{
    (void)heap;
    (void)flags;
    (void)p;
    return 1;
}

__declspec(dllexport) DWORD GetProcessHeaps(DWORD count, HANDLE* heaps)
{
    /* Single sentinel "process heap" handle — matches what
     * GetProcessHeap returns elsewhere in this TU. */
    if (heaps != (HANDLE*)0 && count >= 1)
        heaps[0] = (HANDLE)1;
    return 1;
}

__declspec(dllexport) BOOL HeapLock(HANDLE heap)
{
    (void)heap;
    return 1;
}

__declspec(dllexport) BOOL HeapUnlock(HANDLE heap)
{
    (void)heap;
    return 1;
}

__declspec(dllexport) BOOL HeapWalk(HANDLE heap, void* entry)
{
    (void)heap;
    (void)entry;
    SetLastError(259 /* ERROR_NO_MORE_ITEMS */);
    return 0;
}

extern int duetos_heap_info_recorded(HANDLE heap, DWORD* compat, DWORD* term_on_corrupt);

__declspec(dllexport) BOOL HeapQueryInformation(HANDLE heap, int info_class, void* info, SIZE_T len, SIZE_T* ret_len)
{
    if (info_class == 0 /* HeapCompatibilityInformation */)
    {
        /* A value recorded by HeapSetInformation wins; an untouched
         * heap reports 2 (LFH), the Windows default for new heaps. */
        DWORD compat = 2;
        DWORD term = 0;
        (void)duetos_heap_info_recorded(heap, &compat, &term);
        if (ret_len != (SIZE_T*)0)
            *ret_len = sizeof(DWORD);
        if (info == (void*)0 || len < sizeof(DWORD))
        {
            SetLastError(122 /* ERROR_INSUFFICIENT_BUFFER */);
            return 0;
        }
        *(DWORD*)info = compat;
        return 1;
    }
    SetLastError(87);
    return 0;
}

/* DuplicateHandle — refcount intra-process duplicates of tracked file,
 * file-mapping, IOCP and process handles so closing one alias does not close
 * the underlying kernel handle while another owner still holds it. */
__declspec(dllexport) BOOL DuplicateHandle(HANDLE src_proc, HANDLE src, HANDLE dst_proc, HANDLE* dst, DWORD access,
                                           BOOL inherit, DWORD opts)
{
    (void)src_proc;
    (void)dst_proc;
    (void)access;
    (void)inherit;
    if (dst == (HANDLE*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const int close_source = (opts & 0x1u /* DUPLICATE_CLOSE_SOURCE */) != 0;
    const unsigned long long src_raw = (unsigned long long)(UINT_PTR)src;
    if (!close_source)
    {
        if (src_raw >= 0x6000ULL && src_raw < 0x6000ULL + DUETOS_FILEMAPPING_MAX)
        {
            int slot = (int)(src_raw - 0x6000ULL);
            if (!g_filemappings[slot].in_use)
            {
                SetLastError(ERROR_INVALID_HANDLE);
                return 0;
            }
            g_filemappings[slot].handle_refs += 1;
        }
        else if (src_raw >= 0x8000ULL && src_raw < 0x8000ULL + DUETOS_IOCP_MAX)
        {
            int slot = (int)(src_raw - 0x8000ULL);
            if (!g_iocp[slot].in_use)
            {
                SetLastError(ERROR_INVALID_HANDLE);
                return 0;
            }
            g_iocp[slot].refs += 1;
        }
        else if (duet_is_process_handle(src_raw))
        {
            process_alias_add(src_raw);
        }
        else if (kernel32_is_file_handle(src_raw))
        {
            int midx = file_meta_find(src);
            if (midx >= 0)
            {
                g_file_meta[midx].refs += 1;
            }
            else
            {
                /* Opened past kernel32; the kernel knows its access. An older
                 * generation than the noted one is closed for certain. */
                midx = kernel32_file_slot(src);
                if (!g_file_meta[midx].in_use || (UINT_PTR)src > (UINT_PTR)g_file_meta[midx].handle)
                {
                    file_meta_record(src, 0xC0000000u /* GENERIC_READ | GENERIC_WRITE */);
                    g_file_meta[midx].refs += 1;
                }
            }
        }
    }
    *dst = src;
    return 1;
}

/* GetHandleInformation / SetHandleInformation. */
__declspec(dllexport) BOOL GetHandleInformation(HANDLE h, DWORD* flags)
{
    (void)h;
    if (flags != (DWORD*)0)
        *flags = 0;
    return 1;
}

__declspec(dllexport) BOOL SetHandleInformation(HANDLE h, DWORD mask, DWORD flags)
{
    (void)h;
    (void)mask;
    (void)flags;
    return 1;
}

/* QueryProcessCycleTime / QueryThreadCycleTime — use rdtsc. */
__declspec(dllexport) BOOL QueryProcessCycleTime(HANDLE p, unsigned long long* cycles)
{
    (void)p;
    if (cycles == (unsigned long long*)0)
        return 0;
    unsigned int lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    *cycles = ((unsigned long long)hi << 32) | lo;
    return 1;
}

__declspec(dllexport) BOOL QueryThreadCycleTime(HANDLE t, unsigned long long* cycles)
{
    (void)t;
    if (cycles == (unsigned long long*)0)
        return 0;
    unsigned int lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    *cycles = ((unsigned long long)hi << 32) | lo;
    return 1;
}

/* SYS_WIN32_EXT_OP (240) ops 2 / 3: three u64 FILETIMEs {creation,
 * access, write} against the kernel per-file timestamp overlay
 * (kernel/fs/file_times.h). Shared by GetFileTime, SetFileTime (in
 * kernel32_fs.c) and GetFileInformationByHandle. Returns 1 on success. */
int kernel32_file_times_op(unsigned long long op, HANDLE f, unsigned long long times[3])
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)240), /* SYS_WIN32_EXT_OP */
                       "D"((long long)op), "S"((long long)(unsigned long long)f), "d"((long long)times)
                     : "memory");
    return rv == 0;
}

/* GetFileTime - the kernel answers with the stored overlay times, else
 * the backend's own write time (FAT32), else a boot-stable default. */
__declspec(dllexport) BOOL GetFileTime(HANDLE f, void* create, void* access, void* write)
{
    unsigned long long t[3] = {0, 0, 0};
    if (!kernel32_is_file_handle_raw((unsigned long long)f) || !kernel32_file_times_op(2 /* FileGetTimes */, f, t))
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    if (create != (void*)0)
        *(unsigned long long*)create = t[0];
    if (access != (void*)0)
        *(unsigned long long*)access = t[1];
    if (write != (void*)0)
        *(unsigned long long*)write = t[2];
    return 1;
}

/* GetFileInformationByHandle — fill BY_HANDLE_FILE_INFORMATION. */
__declspec(dllexport) BOOL GetFileInformationByHandle(HANDLE f, void* info)
{
    if (info == (void*)0)
        return 0;
    long long size = 0;
    long long rv = -1;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)24) /* SYS_FILE_FSTAT */, "D"((long long)f), "S"((long long)&size)
                     : "memory");
    if (rv != 0)
        size = 0;
    /* 4 (attrs) + 24 (3 FILETIMEs) + 4 (volSerial) + 4 (sizeHi) +
     * 4 (sizeLo) + 4 (numLinks) + 4+4 (fileIdx). 52 bytes. */
    unsigned char* b = (unsigned char*)info;
    for (int i = 0; i < 52; ++i)
        b[i] = 0;
    *(DWORD*)(b + 0) = 0x80; /* FILE_ATTRIBUTE_NORMAL */
    /* Creation / access / write FILETIMEs from the kernel; a handle the
     * kernel cannot time (pipe, pseudo-handle) keeps the fixed
     * 2026-01-01T00:00:00Z stamp (0x01DC7AD0A8000000ULL). */
    unsigned long long t[3] = {0x01DC7AD0A8000000ULL, 0x01DC7AD0A8000000ULL, 0x01DC7AD0A8000000ULL};
    if (kernel32_is_file_handle_raw((unsigned long long)f))
        (void)kernel32_file_times_op(2 /* FileGetTimes */, f, t);
    for (int i = 0; i < 3; ++i)
    {
        *(DWORD*)(b + 4 + 8 * i) = (DWORD)(t[i] & 0xFFFFFFFFu);
        *(DWORD*)(b + 8 + 8 * i) = (DWORD)(t[i] >> 32);
    }
    *(DWORD*)(b + 28) = 0xCAFEBABE; /* volSerial */
    *(DWORD*)(b + 32) = (DWORD)((unsigned long long)size >> 32);
    *(DWORD*)(b + 36) = (DWORD)((unsigned long long)size & 0xFFFFFFFFu);
    *(DWORD*)(b + 40) = 1; /* numLinks */
    *(DWORD*)(b + 48) = (DWORD)((unsigned long long)f & 0xFFFFFFFFu);
    return 1;
}

/* SystemTimeToFileTime — convert SYSTEMTIME to 100-ns intervals
 * since 1601-01-01. Days-since-1601 algorithm. */
__declspec(dllexport) BOOL SystemTimeToFileTime(const DUETOS_SYSTEMTIME* st, void* ft)
{
    if (st == (const DUETOS_SYSTEMTIME*)0 || ft == (void*)0)
        return 0;
    /* Days from 1601-01-01 to year start. */
    int y = st->y;
    if (y < 1601 || y > 30828)
        return 0;
    static const int dom_normal[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    static const int dom_leap[12] = {31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    long long days = 0;
    for (int yr = 1601; yr < y; ++yr)
    {
        int leap = ((yr % 4 == 0) && (yr % 100 != 0)) || (yr % 400 == 0);
        days += leap ? 366 : 365;
    }
    int leap_y = ((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0);
    const int* dom = leap_y ? dom_leap : dom_normal;
    int m = st->m;
    if (m < 1 || m > 12)
        return 0;
    for (int i = 0; i < m - 1; ++i)
        days += dom[i];
    days += (st->d - 1);
    long long secs = days * 86400LL + (long long)st->h * 3600 + (long long)st->min * 60 + st->s;
    long long ticks = secs * 10000000LL + (long long)st->ms * 10000;
    *(long long*)ft = ticks;
    return 1;
}

__declspec(dllexport) BOOL FileTimeToSystemTime(const void* ft, DUETOS_SYSTEMTIME* st)
{
    if (ft == (const void*)0 || st == (DUETOS_SYSTEMTIME*)0)
        return 0;
    long long ticks = *(const long long*)ft;
    long long secs = ticks / 10000000LL;
    int ms = (int)((ticks / 10000LL) % 1000);
    long long days = secs / 86400;
    int sod = (int)(secs % 86400);
    st->h = (unsigned short)(sod / 3600);
    st->min = (unsigned short)((sod % 3600) / 60);
    st->s = (unsigned short)(sod % 60);
    st->ms = (unsigned short)ms;
    int y = 1601;
    static const int dom_normal[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    static const int dom_leap[12] = {31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    while (1)
    {
        int leap = ((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0);
        long long yd = leap ? 366 : 365;
        if (days < yd)
            break;
        days -= yd;
        ++y;
    }
    int leap_y = ((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0);
    const int* dom = leap_y ? dom_leap : dom_normal;
    int m = 0;
    while (m < 11 && days >= dom[m])
    {
        days -= dom[m];
        ++m;
    }
    st->y = (unsigned short)y;
    st->m = (unsigned short)(m + 1);
    st->d = (unsigned short)(days + 1);
    st->dow = 0;
    return 1;
}

/* CompareFileTime. */
__declspec(dllexport) long CompareFileTime(const void* a, const void* b)
{
    if (a == (const void*)0 || b == (const void*)0)
        return 0;
    long long va = *(const long long*)a;
    long long vb = *(const long long*)b;
    if (va < vb)
        return -1;
    if (va > vb)
        return 1;
    return 0;
}

/* OpenProcess: reject pid==0, return self pseudo-handle only for the caller's
 * own PID, otherwise delegate to SYS_PROCESS_OPEN and fail closed on denial. */
__declspec(dllexport) HANDLE OpenProcess(DWORD access, BOOL inherit, DWORD pid)
{
    (void)access;
    (void)inherit;
    if (pid == 0u)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    if (pid == GetCurrentProcessId())
        return (HANDLE)(long long)-1;
    long long rv = k32_io_sys_process_open(pid);
    if (rv <= 0)
    {
        SetLastError(5u /* ERROR_ACCESS_DENIED */);
        return (HANDLE)0;
    }
    return (HANDLE)rv;
}

/* CreatePipe — anonymous cross-process pipe (T11-02).
 *
 * Routes through SYS_WIN32_CREATE_PIPE (186): the kernel
 * allocates a pipe pool slot (the same pool the Linux pipe(2)
 * syscall uses) and writes two Win32-shaped file handles back
 * to the caller. ReadFile / WriteFile / CloseHandle on those
 * handles dispatch by FsBackingKind through the file-route
 * layer to PipeRead / PipeWrite / PipeReleaseRead / PipeReleaseWrite.
 *
 * When the kernel has no pipe or no handle left, the call fails; a private
 * ring inside this DLL would lose what a child process writes. */
__declspec(dllexport) BOOL CreatePipe(HANDLE* rd, HANDLE* wr, void* sa, DWORD sz)
{
    (void)sa;
    (void)sz;
    if (rd == (HANDLE*)0 || wr == (HANDLE*)0)
        return 0;
    /* SYS_WIN32_CREATE_PIPE = 186. Returns 0 on success with
     * both handles written to the user pointers; non-zero on
     * pool / table full. */
    unsigned long long read_h = 0;
    unsigned long long write_h = 0;
    const long long rv = k32_io_sys_create_pipe(&read_h, &write_h);
    if (rv == 0 && read_h != 0 && write_h != 0)
    {
        *rd = (HANDLE)(UINT_PTR)read_h;
        *wr = (HANDLE)(UINT_PTR)write_h;
        return 1;
    }
    SetLastError(1450 /* ERROR_NO_SYSTEM_RESOURCES */);
    return 0;
}

/* Win32 named-pipe surface — CreateNamedPipeA/W + helpers.
 *
 * Backed by SYS_NAMED_PIPE_CREATE (202) on the server side and the
 * "\\.\pipe\NAME" prefix branch of CreateFileW on the client side
 * (which dispatches SYS_NAMED_PIPE_OPEN (203)). The kernel
 * ipc::named_pipes registry maps the name to a kernel pipe-pool
 * slot; ReadFile / WriteFile / CloseHandle on the returned handles
 * dispatch through the same FsBackingKind::Pipe code path that
 * anonymous CreatePipe handles already use.
 *
 * v0 honours PIPE_ACCESS_INBOUND (0x01) and PIPE_ACCESS_OUTBOUND
 * (0x02) only. DUPLEX (0x03) requires two pool slots and is
 * rejected at the syscall layer; callers see INVALID_HANDLE_VALUE.
 * ConnectNamedPipe is a no-op that returns TRUE (clients may
 * already have connected by the time the server calls it; v0 has
 * no overlapped-wait surface). A pipe has one client at a time:
 * until the server disconnects it, others get ERROR_PIPE_BUSY and
 * can wait with WaitNamedPipe. */

#define DUETOS_PIPE_ACCESS_INBOUND 0x00000001UL
#define DUETOS_PIPE_ACCESS_OUTBOUND 0x00000002UL
#define DUETOS_PIPE_ACCESS_DUPLEX 0x00000003UL

#define DUETOS_PIPE_NAME_PREFIX_LEN 9 /* "\\.\pipe\" or "//./pipe/" */

static int duetos_named_pipe_strip_prefix_a(const char* in, char* out, int out_cap)
{
    if (in == (const char*)0 || out == (char*)0 || out_cap <= 1)
        return 0;
    int i = 0;
    int j = 0;
    /* Accept either "\\.\pipe\" or the slash-normalised form
     * "//./pipe/". Anything else fails — the kernel registry holds
     * bare names only. */
    if (!((in[0] == '\\' && in[1] == '\\' && in[2] == '.' && in[3] == '\\' && in[4] == 'p' && in[5] == 'i' &&
           in[6] == 'p' && in[7] == 'e' && in[8] == '\\') ||
          (in[0] == '/' && in[1] == '/' && in[2] == '.' && in[3] == '/' && in[4] == 'p' && in[5] == 'i' &&
           in[6] == 'p' && in[7] == 'e' && in[8] == '/')))
        return 0;
    i = DUETOS_PIPE_NAME_PREFIX_LEN;
    while (j + 1 < out_cap && in[i] != '\0')
        out[j++] = in[i++];
    out[j] = '\0';
    return j;
}

__declspec(dllexport) HANDLE CreateNamedPipeA(const char* lpName, DWORD dwOpenMode, DWORD dwPipeMode,
                                              DWORD nMaxInstances, DWORD nOutBufferSize, DWORD nInBufferSize,
                                              DWORD nDefaultTimeOut, void* lpSecurityAttributes)
{
    (void)dwPipeMode;
    (void)nMaxInstances;
    (void)nOutBufferSize;
    (void)nInBufferSize;
    (void)nDefaultTimeOut;
    (void)lpSecurityAttributes;
    char bare[96];
    const int name_len = duetos_named_pipe_strip_prefix_a(lpName, bare, sizeof(bare));
    if (name_len <= 0)
        return (HANDLE)(long long)-1; /* INVALID_HANDLE_VALUE */
    const unsigned long mode = (dwOpenMode & DUETOS_PIPE_ACCESS_DUPLEX);
    /* DUPLEX is rejected at the kernel boundary too; fail fast here
     * so callers can fall back without paying the syscall cost. */
    if (mode != DUETOS_PIPE_ACCESS_INBOUND && mode != DUETOS_PIPE_ACCESS_OUTBOUND)
        return (HANDLE)(long long)-1;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)202), /* SYS_NAMED_PIPE_CREATE */
                       "D"((long long)bare), "S"((long long)name_len), "d"((long long)mode)
                     : "memory");
    return (HANDLE)rv;
}

__declspec(dllexport) HANDLE CreateNamedPipeW(const wchar_t16* lpName, DWORD dwOpenMode, DWORD dwPipeMode,
                                              DWORD nMaxInstances, DWORD nOutBufferSize, DWORD nInBufferSize,
                                              DWORD nDefaultTimeOut, void* lpSecurityAttributes)
{
    if (lpName == (const wchar_t16*)0)
        return (HANDLE)(long long)-1;
    char ascii[128];
    const int wn = Win32WidePathToNarrow(lpName, ascii, (int)sizeof(ascii));
    if (wn < 0)
    {
        SetLastError(wn == WIN32_WPATH_TOO_LONG ? ERROR_FILENAME_EXCED_RANGE : 123UL /* ERROR_INVALID_NAME */);
        return (HANDLE)(long long)-1;
    }
    return CreateNamedPipeA(ascii, dwOpenMode, dwPipeMode, nMaxInstances, nOutBufferSize, nInBufferSize,
                            nDefaultTimeOut, lpSecurityAttributes);
}

/* ConnectNamedPipe — Win32 contract: block until a client connects
 * (or return immediately with ERROR_PIPE_CONNECTED if one already
 * has). Here it succeeds at once: clients can connect at any time
 * after CreateNamedPipe or DisconnectNamedPipe, and a read by the
 * server waits for the first one. */
// GAP: does not wait for a client; an outbound server that loops connect, write, disconnect without a flush spins and drops each message - revisit with a kernel wait on the pipe's session (kWin32ExtNamedPipeListed can only be polled)
__declspec(dllexport) BOOL ConnectNamedPipe(HANDLE h, void* lpOverlapped)
{
    (void)h;
    (void)lpOverlapped;
    return 1;
}

/* DisconnectNamedPipe — the server is done with this client: unread data goes
 * (FlushFileBuffers waits for the client to read it), a client that is still
 * there gets an error, and the server's end waits for the next client. */
__declspec(dllexport) BOOL DisconnectNamedPipe(HANDLE h)
{
    if (kernel32_pipe_ext_op(16 /* kWin32ExtNamedPipeDisconnect */, (unsigned long long)(UINT_PTR)h, 0) == 0)
        return 1;
    SetLastError(ERROR_INVALID_HANDLE);
    return 0;
}

/* WaitNamedPipe — wait until the server of NAME can take a client. This must not
 * open the pipe: the server would take the open and close for a client that came
 * and went. dwTimeout 0 is the server's default, 50 ms, and 0xFFFFFFFF is for
 * ever. The kernel has no wait for this, so it looks every 10 ms. */
__declspec(dllexport) BOOL WaitNamedPipeA(const char* lpName, DWORD dwTimeout)
{
    char bare[96];
    const int name_len = duetos_named_pipe_strip_prefix_a(lpName, bare, sizeof(bare));
    const ULONGLONG limit = dwTimeout == 0u ? 50u : dwTimeout;
    const ULONGLONG start = GetTickCount64();
    while (name_len > 0)
    {
        const long long state = kernel32_pipe_ext_op(17 /* kWin32ExtNamedPipeListed */,
                                                     (unsigned long long)(UINT_PTR)bare, (unsigned long long)name_len);
        if (state == 0)
            return 1;
        if (state != 1)
            break;
        if (dwTimeout != 0xFFFFFFFFu && GetTickCount64() - start >= limit)
        {
            SetLastError(121 /* ERROR_SEM_TIMEOUT */);
            return 0;
        }
        Sleep(10);
    }
    SetLastError(ERROR_FILE_NOT_FOUND);
    return 0;
}

__declspec(dllexport) BOOL WaitNamedPipeW(const wchar_t16* lpName, DWORD dwTimeout)
{
    if (lpName == (const wchar_t16*)0)
        return 0;
    char ascii[128];
    const int wn = Win32WidePathToNarrow(lpName, ascii, (int)sizeof(ascii));
    if (wn < 0)
    {
        SetLastError(wn == WIN32_WPATH_TOO_LONG ? ERROR_FILENAME_EXCED_RANGE : 123UL /* ERROR_INVALID_NAME */);
        return 0;
    }
    return WaitNamedPipeA(ascii, dwTimeout);
}

/* VirtualQuery — return MEMORY_BASIC_INFORMATION for the supplied
 * pointer. v0 reports MEM_COMMIT|PAGE_READWRITE for any non-NULL
 * input — sufficient for stdio probes that just want the call to
 * succeed. */
typedef struct
{
    void* BaseAddress;
    void* AllocationBase;
    DWORD AllocationProtect;
    unsigned short PartitionId;
    SIZE_T RegionSize;
    DWORD State;
    DWORD Protect;
    DWORD Type;
} DUETOS_MBI;

__declspec(dllexport) SIZE_T VirtualQuery(const void* addr, DUETOS_MBI* info, SIZE_T n)
{
    if (info == (DUETOS_MBI*)0 || n < sizeof(*info))
        return 0;
    info->BaseAddress = (void*)((unsigned long long)addr & ~0xFFFULL);
    info->AllocationBase = info->BaseAddress;
    info->AllocationProtect = 0x04; /* PAGE_READWRITE */
    info->PartitionId = 0;
    info->RegionSize = 0x1000;
    info->State = 0x1000; /* MEM_COMMIT */
    info->Protect = 0x04;
    info->Type = 0x20000; /* MEM_PRIVATE */
    return sizeof(*info);
}

/* SetErrorMode / GetErrorMode — in-memory state. */
static UINT g_kernel32_error_mode = 0;
__declspec(dllexport) UINT SetErrorMode(UINT mode)
{
    UINT prev = g_kernel32_error_mode;
    g_kernel32_error_mode = mode;
    return prev;
}
__declspec(dllexport) UINT GetErrorMode(void)
{
    return g_kernel32_error_mode;
}

/* GetComputerNameExW — return "duetos" for any name-type. */
__declspec(dllexport) BOOL GetComputerNameExW(int name_type, wchar_t16* buf, DWORD* sz)
{
    (void)name_type;
    if (sz == (DWORD*)0)
        return 0;
    static const wchar_t16 hn[] = {'d', 'u', 'e', 't', 'o', 's', 0};
    DWORD needed = 7;
    if (buf == (wchar_t16*)0 || *sz < needed)
    {
        *sz = needed;
        return 0;
    }
    for (int i = 0; i < 7; ++i)
        buf[i] = hn[i];
    *sz = 6;
    return 1;
}

/* GetLogicalDriveStringsA — return "X:\\\0\0" to match the
 * X-drive sentinel that GetLogicalDrives, GetTempPath,
 * GetWindowsDirectory, GetSystemDirectory and the env-var
 * defaults all use. */
__declspec(dllexport) DWORD GetLogicalDriveStringsA(DWORD bufsz, char* buf)
{
    if (bufsz < 5 || buf == (char*)0)
        return 5;
    buf[0] = 'X';
    buf[1] = ':';
    buf[2] = '\\';
    buf[3] = 0;
    buf[4] = 0;
    return 4;
}

/* GetProcessHandleCount — sentinel. */
__declspec(dllexport) BOOL GetProcessHandleCount(HANDLE p, DWORD* count)
{
    (void)p;
    if (count != (DWORD*)0)
        *count = 8;
    return 1;
}

__declspec(dllexport) DWORD GetPrivateProfileStringA(const char* section, const char* key, const char* def_val,
                                                     char* buf, DWORD size, const char* file)
{
    (void)section;
    (void)key;
    (void)file;
    if (buf == (char*)0 || size == 0)
        return 0;
    if (def_val == (const char*)0)
    {
        buf[0] = 0;
        return 0;
    }
    DWORD i = 0;
    while (i < size - 1 && def_val[i] != 0)
    {
        buf[i] = def_val[i];
        ++i;
    }
    buf[i] = 0;
    return i;
}

__declspec(dllexport) UINT GetPrivateProfileIntA(const char* section, const char* key, int def_val, const char* file)
{
    (void)section;
    (void)key;
    (void)file;
    return (UINT)def_val;
}

__declspec(dllexport) DWORD GetProfileStringA(const char* section, const char* key, const char* def_val, char* buf,
                                              DWORD size)
{
    return GetPrivateProfileStringA(section, key, def_val, buf, size, "");
}

__declspec(dllexport) DWORD GetFullPathNameW(const wchar_t16* lpFileName, DWORD nBufferLength, wchar_t16* lpBuffer,
                                             wchar_t16** lpFilePart)
{
    if (lpFileName == (const WCHAR_t*)0)
        return 0;
    int srclen = 0;
    while (lpFileName[srclen] != 0)
        ++srclen;
    const int is_extended =
        (srclen >= 4 && (lpFileName[0] == '\\' || lpFileName[0] == '/') &&
         (lpFileName[1] == '\\' || lpFileName[1] == '/') && (lpFileName[2] == '?' || lpFileName[2] == '.') &&
         (lpFileName[3] == '\\' || lpFileName[3] == '/'));
    const int has_drive =
        (srclen >= 2 &&
         ((lpFileName[0] >= 'A' && lpFileName[0] <= 'Z') || (lpFileName[0] >= 'a' && lpFileName[0] <= 'z')) &&
         lpFileName[1] == ':');
    const int starts_sep = (srclen > 0 && (lpFileName[0] == '\\' || lpFileName[0] == '/'));
    const int prefix_len = (is_extended || has_drive) ? 0 : (starts_sep ? 2 : 3);
    DWORD needed = (DWORD)(srclen + 1 + prefix_len);
    if (lpBuffer == (wchar_t16*)0 || needed > nBufferLength)
        return needed;
    int j = 0;
    if (prefix_len >= 2)
    {
        lpBuffer[j++] = 'X';
        lpBuffer[j++] = ':';
        if (prefix_len == 3)
            lpBuffer[j++] = '\\';
    }
    int last_sep = (prefix_len > 0) ? (j - 1) : -1;
    for (int i = 0; i < srclen; ++i)
    {
        if (lpFileName[i] == '\\' || lpFileName[i] == '/')
            last_sep = j;
        else if (has_drive && i == 1 && lpFileName[1] == ':')
            last_sep = j;
        lpBuffer[j++] = lpFileName[i];
    }
    lpBuffer[j] = 0;
    if (lpFilePart != (wchar_t16**)0)
    {
        if (last_sep >= 0 && lpBuffer[last_sep + 1] != 0)
            *lpFilePart = lpBuffer + last_sep + 1;
        else
            *lpFilePart = (wchar_t16*)0;
    }
    return (DWORD)j;
}

/* GetCPInfo — fill a CPINFO so callers checking MaxCharSize > 0
 * pass. We only support CP_ACP / CP_OEMCP / CP_UTF8 / CP_THREAD_ACP
 * out-of-the-box; anything else still gets a generic single-byte
 * code page. The DefaultChar is "?" for fidelity with ANSI Windows. */
typedef struct
{
    unsigned int MaxCharSize;
    unsigned char DefaultChar[2];
    unsigned char LeadByte[12];
} DUETOS_CPINFO;

__declspec(dllexport) BOOL GetCPInfo(unsigned int CodePage, DUETOS_CPINFO* lpCPInfo)
{
    if (lpCPInfo == (DUETOS_CPINFO*)0)
        return 0;
    for (int i = 0; i < 12; ++i)
        lpCPInfo->LeadByte[i] = 0;
    lpCPInfo->DefaultChar[0] = '?';
    lpCPInfo->DefaultChar[1] = 0;
    if (CodePage == 65001) /* CP_UTF8 */
        lpCPInfo->MaxCharSize = 4;
    else
        lpCPInfo->MaxCharSize = 1; /* single-byte ANSI / OEM */
    return 1;
}

__declspec(dllexport) int LCMapStringW(unsigned long Locale, DWORD dwMapFlags, const wchar_t16* lpSrcStr, int cchSrc,
                                       wchar_t16* lpDestStr, int cchDest)
{
    (void)Locale;
    const unsigned long NORM_IGNORECASE = 0x00000001;
    const unsigned long LCMAP_LOWERCASE = 0x00000100;
    const unsigned long LCMAP_UPPERCASE = 0x00000200;
    const unsigned long LCMAP_SORTKEY = 0x00000400;
    if (lpSrcStr == (const WCHAR_t*)0 || cchSrc >= 0x7FFFFFFF || cchDest < 0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }

    if (dwMapFlags & LCMAP_SORTKEY)
    {
        /* Sort-key request: dest is a BYTE buffer, cchDest is in bytes,
         * and the key covers the string content (no source NUL). The
         * key is upcased-ordinal so it is case-insensitive whether or
         * not NORM_IGNORECASE is set — a valid en-US/invariant
         * weighting (see nls_sortkey_core in kernel32_nls_format.h). */
        int n = cchSrc;
        if (n < 0)
        {
            n = 0;
            while (lpSrcStr[n] != 0)
            {
                if (n >= 0x7FFFFFFE)
                {
                    SetLastError(87u /* ERROR_INVALID_PARAMETER */);
                    return 0;
                }
                ++n;
            }
        }
        return nls_sortkey_core(lpSrcStr, n, (unsigned char*)lpDestStr, cchDest);
    }

    /* Compute source length. */
    int src_len = cchSrc;
    if (src_len < 0)
    {
        src_len = 0;
        while (lpSrcStr[src_len] != 0)
            ++src_len;
        ++src_len; /* include NUL */
    }
    /* Sizing call — return required dest length. */
    if (cchDest == 0 || lpDestStr == (wchar_t16*)0)
        return src_len;
    if (cchDest < src_len)
        return 0;
    /* Apply the requested transformation. Standalone NORM_IGNORECASE
     * (no explicit case-map flag) case-folds to lowercase so callers
     * get a comparison-stable string. */
    const int fold_lower =
        (dwMapFlags & LCMAP_LOWERCASE) || ((dwMapFlags & NORM_IGNORECASE) && !(dwMapFlags & LCMAP_UPPERCASE));
    for (int i = 0; i < src_len; ++i)
    {
        wchar_t16 c = lpSrcStr[i];
        if (fold_lower && c >= 'A' && c <= 'Z')
            c = (wchar_t16)(c + ('a' - 'A'));
        else if ((dwMapFlags & LCMAP_UPPERCASE) && c >= 'a' && c <= 'z')
            c = (wchar_t16)(c - ('a' - 'A'));
        lpDestStr[i] = c;
    }
    return src_len;
}

__declspec(dllexport) int LCMapStringEx(const wchar_t16* lpLocaleName, DWORD dwMapFlags, const wchar_t16* lpSrcStr,
                                        int cchSrc, wchar_t16* lpDestStr, int cchDest, void* lpVersionInformation,
                                        void* lpReserved, void* sortHandle)
{
    (void)lpLocaleName;
    (void)lpVersionInformation;
    (void)lpReserved;
    (void)sortHandle;
    return LCMapStringW(0x0409, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
}

/* CompareStringW / CompareStringA — ordinal compare with optional
 * (kOffReturnTwo) always returns 2 (CSTR_EQUAL), which mis-sorts any
 * non-equal strings. The real Win32 contract is to return one of:
 *   CSTR_LESS_THAN    = 1   (lhs <  rhs)
 *   CSTR_EQUAL        = 2   (lhs == rhs)
 *   CSTR_GREATER_THAN = 3   (lhs >  rhs)
 *   0                       (error / invalid arg)
 * v0 implements ordinal compare (no locale collation tables) which
 * matches the documented behaviour when LOCALE_INVARIANT or
 * LOCALE_NEUTRAL is passed. NORM_IGNORECASE folds A-Z → a-z. */
__declspec(dllexport) int CompareStringW(unsigned long Locale, DWORD dwCmpFlags, const wchar_t16* lpString1,
                                         int cchCount1, const wchar_t16* lpString2, int cchCount2)
{
    (void)Locale;
    const unsigned long NORM_IGNORECASE = 0x00000001;
    if (lpString1 == (const WCHAR_t*)0 || lpString2 == (const WCHAR_t*)0)
        return 0;
    int n1 = cchCount1;
    if (n1 < 0)
    {
        n1 = 0;
        while (lpString1[n1] != 0)
            ++n1;
    }
    int n2 = cchCount2;
    if (n2 < 0)
    {
        n2 = 0;
        while (lpString2[n2] != 0)
            ++n2;
    }
    int n = n1 < n2 ? n1 : n2;
    int fold = (dwCmpFlags & NORM_IGNORECASE) != 0;
    for (int i = 0; i < n; ++i)
    {
        wchar_t16 a = lpString1[i];
        wchar_t16 b = lpString2[i];
        if (fold)
        {
            if (a >= 'A' && a <= 'Z')
                a = (wchar_t16)(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z')
                b = (wchar_t16)(b + ('a' - 'A'));
        }
        if (a < b)
            return 1;
        if (a > b)
            return 3;
    }
    if (n1 < n2)
        return 1;
    if (n1 > n2)
        return 3;
    return 2;
}

__declspec(dllexport) int CompareStringA(unsigned long Locale, DWORD dwCmpFlags, const char* lpString1, int cchCount1,
                                         const char* lpString2, int cchCount2)
{
    (void)Locale;
    const unsigned long NORM_IGNORECASE = 0x00000001;
    if (lpString1 == (const char*)0 || lpString2 == (const char*)0)
        return 0;
    int n1 = cchCount1;
    if (n1 < 0)
    {
        n1 = 0;
        while (lpString1[n1] != 0)
            ++n1;
    }
    int n2 = cchCount2;
    if (n2 < 0)
    {
        n2 = 0;
        while (lpString2[n2] != 0)
            ++n2;
    }
    int n = n1 < n2 ? n1 : n2;
    int fold = (dwCmpFlags & NORM_IGNORECASE) != 0;
    for (int i = 0; i < n; ++i)
    {
        unsigned char a = (unsigned char)lpString1[i];
        unsigned char b = (unsigned char)lpString2[i];
        if (fold)
        {
            if (a >= 'A' && a <= 'Z')
                a = (unsigned char)(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z')
                b = (unsigned char)(b + ('a' - 'A'));
        }
        if (a < b)
            return 1;
        if (a > b)
            return 3;
    }
    if (n1 < n2)
        return 1;
    if (n1 > n2)
        return 3;
    return 2;
}

__declspec(dllexport) int CompareStringEx(const wchar_t16* lpLocaleName, DWORD dwCmpFlags, const wchar_t16* lpString1,
                                          int cchCount1, const wchar_t16* lpString2, int cchCount2,
                                          void* lpVersionInformation, void* lpReserved, void* lParam)
{
    (void)lpLocaleName;
    (void)lpVersionInformation;
    (void)lpReserved;
    (void)lParam;
    return CompareStringW(0, dwCmpFlags, lpString1, cchCount1, lpString2, cchCount2);
}

/* GetStringTypeW / GetStringTypeA — classify each input char into
 * CT_CTYPE1 bitfields. v0 covers ASCII; anything 0x80+ gets zero
 * (the conservative default — caller treats as "unknown class"). */
__declspec(dllexport) BOOL GetStringTypeW(DWORD dwInfoType, const wchar_t16* lpSrcStr, int cchSrc,
                                          unsigned short* lpCharType)
{
    /* C1_UPPER  = 0x0001, C1_LOWER  = 0x0002, C1_DIGIT = 0x0004,
     * C1_SPACE  = 0x0008, C1_PUNCT  = 0x0010, C1_CNTRL = 0x0020,
     * C1_BLANK  = 0x0040, C1_XDIGIT = 0x0080, C1_ALPHA = 0x0100. */
    if (lpSrcStr == (const WCHAR_t*)0 || lpCharType == (unsigned short*)0)
        return 0;
    int n = cchSrc;
    if (n < 0)
    {
        n = 0;
        while (lpSrcStr[n] != 0)
            ++n;
    }
    /* dwInfoType: CT_CTYPE1 = 1, CT_CTYPE2 = 2, CT_CTYPE3 = 4. We
     * support CT_CTYPE1 properly; CT_CTYPE2/3 fill zeros (which
     * matches "no class info available"). */
    if (dwInfoType != 1)
    {
        for (int i = 0; i < n; ++i)
            lpCharType[i] = 0;
        return 1;
    }
    for (int i = 0; i < n; ++i)
    {
        unsigned short c = (unsigned short)lpSrcStr[i];
        unsigned short t = 0;
        if (c >= 'A' && c <= 'Z')
            t |= 0x0001 | 0x0100; /* UPPER | ALPHA */
        if (c >= 'a' && c <= 'z')
            t |= 0x0002 | 0x0100; /* LOWER | ALPHA */
        if (c >= '0' && c <= '9')
            t |= 0x0004 | 0x0080; /* DIGIT | XDIGIT */
        if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
            t |= 0x0080; /* XDIGIT */
        if (c == ' ')
            t |= 0x0008 | 0x0040; /* SPACE | BLANK */
        if (c == '\t')
            t |= 0x0008 | 0x0040;
        if (c == '\n' || c == '\r' || c == '\v' || c == '\f')
            t |= 0x0008;
        if (c < 0x20 || c == 0x7F)
            t |= 0x0020; /* CNTRL */
        if ((c >= 0x21 && c <= 0x2F) || (c >= 0x3A && c <= 0x40) || (c >= 0x5B && c <= 0x60) ||
            (c >= 0x7B && c <= 0x7E))
            t |= 0x0010; /* PUNCT */
        lpCharType[i] = t;
    }
    return 1;
}

__declspec(dllexport) BOOL GetStringTypeA(unsigned long Locale, DWORD dwInfoType, const char* lpSrcStr, int cchSrc,
                                          unsigned short* lpCharType)
{
    (void)Locale;
    /* Translate single-byte input to wide on the stack — same v0
     * ASCII-range classification applies. Cap at 256 chars per call;
     * larger inputs chunk through the loop. */
    if (lpSrcStr == (const char*)0 || lpCharType == (unsigned short*)0)
        return 0;
    int n = cchSrc;
    if (n < 0)
    {
        n = 0;
        while (lpSrcStr[n] != 0)
            ++n;
    }
    wchar_t16 wbuf[256];
    int off = 0;
    while (off < n)
    {
        int chunk = n - off;
        if (chunk > 256)
            chunk = 256;
        for (int i = 0; i < chunk; ++i)
            wbuf[i] = (wchar_t16)(unsigned char)lpSrcStr[off + i];
        if (!GetStringTypeW(dwInfoType, wbuf, chunk, lpCharType + off))
            return 0;
        off += chunk;
    }
    return 1;
}

__declspec(dllexport) BOOL GetStringTypeExW(unsigned long Locale, DWORD dwInfoType, const wchar_t16* lpSrcStr,
                                            int cchSrc, unsigned short* lpCharType)
{
    (void)Locale;
    return GetStringTypeW(dwInfoType, lpSrcStr, cchSrc, lpCharType);
}

#define FORMAT_MESSAGE_ALLOCATE_BUFFER 0x00000100u

static const wchar_t16* LookupFormatMessageText(DWORD dwMessageId)
{
    static const wchar_t16 kOk[] = {'T', 'h', 'e', ' ', 'o', 'p', 'e', 'r', 'a', 't', 'i', 'o', 'n',
                                    ' ', 'c', 'o', 'm', 'p', 'l', 'e', 't', 'e', 'd', ' ', 's', 'u',
                                    'c', 'c', 'e', 's', 's', 'f', 'u', 'l', 'l', 'y', '.', 0};
    static const wchar_t16 kFileNotFound[] = {'T', 'h', 'e', ' ', 's', 'y', 's', 't', 'e', 'm', ' ', 'c', 'a', 'n', 'n',
                                              'o', 't', ' ', 'f', 'i', 'n', 'd', ' ', 't', 'h', 'e', ' ', 'f', 'i', 'l',
                                              'e', ' ', 's', 'p', 'e', 'c', 'i', 'f', 'i', 'e', 'd', '.', 0};
    static const wchar_t16 kNotFound[] = {'T', 'h', 'e', ' ', 's', 'y', 's', 't', 'e', 'm', ' ',
                                          'c', 'a', 'n', 'n', 'o', 't', ' ', 'f', 'i', 'n', 'd',
                                          ' ', 't', 'h', 'e', ' ', 'p', 'a', 't', 'h', '.', 0};
    static const wchar_t16 kAccessDenied[] = {'A', 'c', 'c', 'e', 's', 's', ' ', 'i', 's',
                                              ' ', 'd', 'e', 'n', 'i', 'e', 'd', '.', 0};
    static const wchar_t16 kGen[] = {'E', 'r', 'r', 'o', 'r', ' ', '(', 'g', 'e', 'n', 'e', 'r', 'i',
                                     'c', ' ', 'f', 'a', 'i', 'l', 'u', 'r', 'e', ')', '.', 0};
    if (dwMessageId == 0)
        return kOk;
    if (dwMessageId == 2)
        return kFileNotFound; /* ERROR_FILE_NOT_FOUND */
    if (dwMessageId == 3)
        return kNotFound; /* ERROR_PATH_NOT_FOUND */
    if (dwMessageId == 5)
        return kAccessDenied; /* ERROR_ACCESS_DENIED */
    return kGen;
}

/* FormatMessageW / FormatMessageA — canned messages for
 * FORMAT_MESSAGE_FROM_SYSTEM with optional FORMAT_MESSAGE_ALLOCATE_BUFFER. */
__declspec(dllexport) DWORD FormatMessageW(DWORD dwFlags, const void* lpSource, DWORD dwMessageId, DWORD dwLanguageId,
                                           wchar_t16* lpBuffer, DWORD nSize, void* Arguments)
{
    (void)lpSource;
    (void)dwLanguageId;
    (void)Arguments;
    if (lpBuffer == (wchar_t16*)0)
        return 0;
    const wchar_t16* msg = LookupFormatMessageText(dwMessageId);
    DWORD len = 0;
    while (msg[len] != 0)
        ++len;

    if ((dwFlags & FORMAT_MESSAGE_ALLOCATE_BUFFER) != 0)
    {
        DWORD chars = (nSize > len + 1) ? nSize : (len + 1);
        wchar_t16* alloc_buf = (wchar_t16*)LocalAlloc(0, (SIZE_T)chars * sizeof(wchar_t16));
        if (alloc_buf == (wchar_t16*)0)
            return 0;
        for (DWORD i = 0; i <= len; ++i)
            alloc_buf[i] = msg[i];
        *(wchar_t16**)lpBuffer = alloc_buf;
        return len;
    }

    if (nSize == 0)
        return 0;
    DWORD i = 0;
    while (msg[i] != 0 && i < nSize - 1)
    {
        lpBuffer[i] = msg[i];
        ++i;
    }
    lpBuffer[i] = 0;
    return i;
}

__declspec(dllexport) DWORD FormatMessageA(DWORD dwFlags, const void* lpSource, DWORD dwMessageId, DWORD dwLanguageId,
                                           char* lpBuffer, DWORD nSize, void* Arguments)
{
    (void)lpSource;
    (void)dwLanguageId;
    (void)Arguments;
    if (lpBuffer == (char*)0)
        return 0;
    const wchar_t16* msg = LookupFormatMessageText(dwMessageId);
    DWORD len = 0;
    while (msg[len] != 0)
        ++len;

    if ((dwFlags & FORMAT_MESSAGE_ALLOCATE_BUFFER) != 0)
    {
        DWORD chars = (nSize > len + 1) ? nSize : (len + 1);
        char* alloc_buf = (char*)LocalAlloc(0, (SIZE_T)chars);
        if (alloc_buf == (char*)0)
            return 0;
        for (DWORD i = 0; i <= len; ++i)
            alloc_buf[i] = (char)(msg[i] & 0xFF);
        *(char**)lpBuffer = alloc_buf;
        return len;
    }

    if (nSize == 0)
        return 0;
    DWORD i = 0;
    while (msg[i] != 0 && i < nSize - 1)
    {
        lpBuffer[i] = (char)(msg[i] & 0xFF);
        ++i;
    }
    lpBuffer[i] = 0;
    return i;
}

__declspec(dllexport) DWORD ExpandEnvironmentStringsA(const char* src, char* dst, DWORD size)
{
    /* Route through the wide implementation so the %VAR% expansion
     * lives in one place. Convert src ASCII → UTF-16, expand,
     * convert the result back to ASCII. The narrow buffer caps the
     * intermediate at DUETOS_ENV_VAL * DUETOS_ENV_MAX which is
     * comfortably larger than any path or command-line value the
     * v0 env table can hold. */
    if (src == (const char*)0)
        return 0;

    enum
    {
        kScratch = DUETOS_ENV_VAL * 8
    };
    wchar_t16 wsrc[kScratch];
    wchar_t16 wdst[kScratch];

    int slen = 0;
    while (slen < kScratch - 1 && src[slen] != 0)
    {
        wsrc[slen] = (wchar_t16)(unsigned char)src[slen];
        ++slen;
    }
    wsrc[slen] = 0;

    DWORD wresult = ExpandEnvironmentStringsW(wsrc, wdst, (DWORD)kScratch);
    if (wresult == 0u)
        return 0u;
    /* wresult includes the NUL. */
    if (dst == (char*)0 || size == 0u)
        return wresult;

    const wchar_t16* src_wide = wdst;
    wchar_t16* heap_wdst = (wchar_t16*)0;
    DWORD available = (DWORD)kScratch;
    if (wresult > (DWORD)kScratch)
    {
        if (wresult > 65536u)
        {
            SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
            return 0u;
        }
        heap_wdst = (wchar_t16*)LocalAlloc(0u, (SIZE_T)wresult * sizeof(wchar_t16));
        if (heap_wdst == (wchar_t16*)0)
        {
            SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
            return 0u;
        }
        DWORD wresult2 = ExpandEnvironmentStringsW(wsrc, heap_wdst, wresult);
        if (wresult2 == 0u || wresult2 > wresult)
        {
            (void)LocalFree((HANDLE)heap_wdst);
            return wresult2;
        }
        src_wide = heap_wdst;
        available = wresult;
        wresult = wresult2;
    }

    DWORD copy_len = wresult; /* includes NUL */
    if (copy_len > size)
        copy_len = size; /* truncate but always leave NUL */
    if (copy_len > available)
        copy_len = available;

    DWORD j = 0u;
    for (; j + 1u < copy_len; ++j)
        dst[j] = (char)(src_wide[j] & 0xFF);
    dst[j] = 0;
    if (heap_wdst != (wchar_t16*)0)
        (void)LocalFree((HANDLE)heap_wdst);
    return wresult;
}

__declspec(dllexport) wchar_t16* lstrcatW(wchar_t16* dst, const wchar_t16* src)
{
    if (dst == (wchar_t16*)0 || src == (const WCHAR_t*)0)
        return dst;
    wchar_t16* d = dst;
    while (*d != 0)
        ++d;
    while ((*d++ = *src++) != 0)
    { /* copy including NUL */
    }
    return dst;
}

/* ------------------------------------------------------------------
 * File / console I/O
 *
 * Backed by the file syscall family:
 *   SYS_WRITE      = 2  — fd-based write (fd=1 → stdout)
 *   SYS_FILE_OPEN  = 20 — open (rdi=ASCII path, rsi=len)
 *   SYS_FILE_READ  = 21 — read (rdi=handle, rsi=buf, rdx=count)
 *   SYS_FILE_CLOSE = 22 — close (rdi=handle, no-op for unknown)
 *   SYS_FILE_SEEK  = 23 — seek (rdi=handle, rsi=offset, rdx=whence)
 *   SYS_FILE_FSTAT = 24 — fstat-style size (rdi=handle, rsi=outptr)
 *
 * The Win32 contract: handle goes in rcx, then rdx, r8, r9 for
 * args 2-4, with arg 5+ on the stack. Our SYS_* take args in
 * rdi, rsi, rdx, r10, r8, r9 — so the trampolines mostly just
 * shuffle the calling convention.
 *
 * WriteFile dispatches by handle range:
 *   - Generation-bearing kernel file handles (low 12-bit tag
 *     0x100..0x10F, planted by CreateFileW via SYS_FILE_OPEN /
 *     SYS_FILE_CREATE) → SYS_FILE_WRITE
 *     (syscall 43); cap-gated on kCapFsWrite. Routes through the
 *     per-handle cursor + fat32 in-place-or-grow write.
 *   - Std-output / std-error handles (the negative-int values
 *     GetStdHandle hands back: STD_OUTPUT_HANDLE = (HANDLE)-11,
 *     STD_ERROR_HANDLE = (HANDLE)-12) → SYS_WRITE(fd=1).
 *   - Anything else → fail (return FALSE, *lpWritten = 0). The
 *     legacy "dump everything to stdout" fallback used to mask
 *     bugs where a Win32 caller passed a stale handle.
 *
 * WriteConsole* always route to stdout regardless of handle —
 * they're console-bound by Win32 contract.
 * ------------------------------------------------------------------ */

typedef void* LPDWORD_t; /* DWORD* via opaque pointer to avoid C-warning chains */

__declspec(dllexport) BOOL WriteFile(HANDLE hFile, const void* buf, DWORD n, DWORD* lpWritten, void* lpOverlapped)
{
    const unsigned long long h_raw = (unsigned long long)(UINT_PTR)hFile;

    /* Kernel file handle (opaque generation plus low 0x100..0x10F tag).
     * Route through SYS_FILE_WRITE so the per-handle cursor +
     * canary wall + cap gate fire. T7-03: when lpOverlapped is
     * supplied, honour OVERLAPPED.Offset (seek before write) and
     * write OVERLAPPED.Internal / InternalHigh on completion. If
     * the file is bound to an IOCP via CreateIoCompletionPort,
     * post a completion packet so GetQueuedCompletionStatus
     * surfaces the result. */
    if (kernel32_is_file_handle(h_raw))
    {
        /* OVERLAPPED.Offset is read once, up front. A real offset goes
         * through the positional SYS_FILE_WRITE_AT, which leaves the shared
         * cursor alone, so concurrent overlapped writes on one handle never
         * land at each other's offsets. A plain WriteFile (no OVERLAPPED)
         * writes at the cursor. */
        unsigned long long ov_off =
            lpOverlapped != (void*)0 ? win32_overlapped_offset(lpOverlapped) : 0xFFFFFFFFFFFFFFFFULL;
        int positional = ov_off != 0xFFFFFFFFFFFFFFFFULL;
        /* OVERLAPPED Offset = OffsetHigh = 0xFFFFFFFF is
         * FILE_WRITE_TO_END_OF_FILE: append at the current EOF. Resolve it to
         * the file size and write positionally there, so the shared cursor is
         * left alone. A pipe answers size 0 and then refuses the position; the
         * loop below goes on without one.
         * The size query + write below is not atomic (see the GAP marker). */
        // GAP: EOF append is size query + write, not atomic; two concurrent appenders can pick the same EOF - revisit with a kernel append-write op
        if (lpOverlapped != (void*)0 && !positional)
        {
            long long eof_size = -1;
            if (kernel32_raw_sys_file_fstat(h_raw, &eof_size) == 0 && eof_size >= 0)
            {
                ov_off = (unsigned long long)eof_size;
                positional = 1;
            }
        }
        const unsigned char* src_bytes = (const unsigned char*)buf;
        DWORD total_written = 0;
        unsigned int state[4]; /* {type, flags, ..}, asked for only when a transfer fails */
        unsigned long ov_error = 0xC0000001UL;
        int ok = 1;
        while (total_written < n)
        {
            DWORD chunk = n - total_written;
            long long rv;
            if (positional)
            {
                rv = win32_file_xfer_at(243 /* SYS_FILE_WRITE_AT */, h_raw, src_bytes + total_written, chunk,
                                        ov_off + total_written);
            }
            else
            {
                rv = k32_io_sys_file_write(h_raw, src_bytes + total_written, chunk);
            }
            if (rv < 0 || (unsigned long long)rv == ~0ULL)
            {
                const int stream = kernel32_pipe_state(hFile, (void*)0, 0u, state) == 0 && state[0] != 1u;
                if (stream && positional)
                {
                    positional = 0; /* a pipe or terminal ignores the offset */
                    continue;
                }
                if (total_written == 0)
                {
                    ok = 0;
                    if (stream && state[0] == 3u)
                    {
                        const int reader_gone = (state[1] & 3u) == 3u;
                        ov_error = reader_gone ? DUET_STATUS_PIPE_BROKEN : 0xC0000022UL /* STATUS_ACCESS_DENIED */;
                        SetLastError(reader_gone ? ERROR_BROKEN_PIPE : ERROR_ACCESS_DENIED);
                    }
                }
                break;
            }
            if (rv == 0)
                break;
            total_written += (DWORD)rv;
        }
        const DWORD bytes = ok ? total_written : 0;
        if (lpWritten != (DWORD*)0)
            *lpWritten = bytes;
        if (lpOverlapped != (void*)0)
        {
            const unsigned long ov_status = ok ? 0UL : ov_error;
            win32_overlapped_complete(lpOverlapped, (unsigned long long)ov_status, (unsigned long long)bytes);
            const int bidx = win32_iocp_lookup_binding(hFile);
            win32_iocp_deliver_file_completion(bidx >= 0 ? g_iocp_bindings[bidx].iocp_handle : (HANDLE)0, bytes,
                                               bidx >= 0 ? g_iocp_bindings[bidx].completion_key : 0ULL, lpOverlapped,
                                               ov_status);
        }
        return ok ? 1 : 0;
    }

    /* Std handles. Accept both zero-extended (GetStdHandle: 0x00000000FFFFFFF5)
     * and sign-extended (CRT / (HANDLE)-11: 0xFFFFFFFFFFFFFFF5) sentinels. */
    if (kernel32_is_std_handle_raw(h_raw))
    {
        /* ENABLE_VIRTUAL_TERMINAL_PROCESSING: the bytes pass to the
         * VT-interpreting sink (host serial terminal / windowed
         * Terminal) unmodified — interpretation happens there, one
         * source of truth. What must update HERE is the
         * CONSOLE_SCREEN_BUFFER_INFO mirror (cursor + attributes)
         * so GetConsoleScreenBufferInfo tracks VT-driven state.
         * No-op when the flag is clear or the handle isn't a
         * console output handle. */
        kernel32_console_vt_observe(hFile, buf, n);
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)2),   /* SYS_WRITE */
                           "D"((long long)1),   /* fd=1 (stdout) */
                           "S"((long long)buf), /* buf */
                           "d"((long long)n)    /* count */
                         : "memory");
        if (lpWritten != (DWORD*)0)
            *lpWritten = rv >= 0 ? (DWORD)rv : 0;
        return rv >= 0 ? 1 : 0;
    }

    /* Unknown handle — fail rather than silently routing to
     * stdout. Caller almost certainly passed a stale or never-
     * opened handle. */
    if (lpWritten != (DWORD*)0)
        *lpWritten = 0;
    return 0;
}

__declspec(dllexport) BOOL WriteConsoleA(HANDLE hConsole, const void* buf, DWORD n, DWORD* lpWritten, void* lpReserved)
{
    /* Same shape as WriteFile — alias the impl. */
    return WriteFile(hConsole, buf, n, lpWritten, lpReserved);
}

/* WriteConsoleW — n is wide-char count. Emit each wchar's low
 * byte to stdout (UTF-16 → ASCII strip; fine for ASCII and
 * Latin-1 codepoints, garbles the rest. Same approximation as
 * the flat stub at kOffWriteConsoleW). */
__declspec(dllexport) BOOL WriteConsoleW(HANDLE hConsole, const wchar_t16* buf, DWORD n, DWORD* lpWritten,
                                         void* lpReserved)
{
    (void)lpReserved;
    if (buf == (const WCHAR_t*)0 || n == 0)
    {
        if (lpWritten != (DWORD*)0)
            *lpWritten = 0;
        return 1;
    }
    /* Strip into a stack-local ASCII buffer up to 256 bytes
     * per call. CRT writes typically come a line at a time so
     * this is rarely a real cap. */
    char ascii[256];
    DWORD cap = n > 256 ? 256 : n;
    for (DWORD i = 0; i < cap; ++i)
        ascii[i] = (char)(buf[i] & 0xFF);
    /* VT mirror tracking — see the WriteFile std-handle branch. */
    kernel32_console_vt_observe(hConsole, ascii, cap);
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)2), /* SYS_WRITE */
                       "D"((long long)1), /* fd=1 */
                       "S"((long long)ascii), "d"((long long)cap)
                     : "memory");
    if (lpWritten != (DWORD*)0)
        *lpWritten = rv >= 0 ? (DWORD)rv : 0;
    return rv >= 0 ? 1 : 0;
}

/* ReadConsoleA/W moved to kernel32_console.c — real blocking
 * implementations over SYS_STDIN_READ with line/echo mode
 * handling, sharing the console-input byte carry with
 * ReadConsoleInput. */

static int kernel32_try_close_local(HANDLE h, BOOL* out_ok)
{
    const unsigned long long handle_v = (unsigned long long)(UINT_PTR)h;
    if (handle_v >= 0x6000ULL && handle_v < 0x6000ULL + DUETOS_FILEMAPPING_MAX)
    {
        int slot = (int)(handle_v - 0x6000ULL);
        if (!g_filemappings[slot].in_use)
        {
            SetLastError(ERROR_INVALID_HANDLE);
            *out_ok = 0;
            return 1;
        }
        if (g_filemappings[slot].handle_refs > 0)
            g_filemappings[slot].handle_refs -= 1;
        dfm_maybe_release(slot);
        *out_ok = 1;
        return 1;
    }
    if (kernel32_is_kernel_iocp_handle(handle_v))
    {
        for (int i = 0; i < DUETOS_IOCP_BINDING_SLOTS; ++i)
        {
            if (g_iocp_bindings[i].in_use && g_iocp_bindings[i].iocp_handle == h)
                g_iocp_bindings[i].in_use = 0;
        }
        const long long close_rv = kernel32_iocp_close_kernel(h);
        if (close_rv != 0)
        {
            SetLastError(ERROR_INVALID_HANDLE);
            *out_ok = 0;
            return 1;
        }
        *out_ok = 1;
        return 1;
    }
    if (handle_v >= 0x8000ULL && handle_v < 0x8000ULL + DUETOS_IOCP_MAX)
    {
        int slot = (int)(handle_v - 0x8000ULL);
        if (!g_iocp[slot].in_use)
        {
            SetLastError(ERROR_INVALID_HANDLE);
            *out_ok = 0;
            return 1;
        }
        if (g_iocp[slot].refs > 1)
        {
            g_iocp[slot].refs -= 1;
            *out_ok = 1;
            return 1;
        }
        g_iocp[slot].refs = 0;
        g_iocp[slot].head = 0;
        g_iocp[slot].tail = 0;
        g_iocp[slot].in_use = 0;
        for (int i = 0; i < DUETOS_IOCP_BINDING_SLOTS; ++i)
        {
            if (g_iocp_bindings[i].in_use && g_iocp_bindings[i].iocp_handle == h)
                g_iocp_bindings[i].in_use = 0;
        }
        *out_ok = 1;
        return 1;
    }
    if (duet_is_process_handle(handle_v) && process_alias_drop(handle_v))
    {
        *out_ok = 1;
        return 1;
    }
    if (kernel32_is_file_handle(handle_v))
    {
        int midx = file_meta_find(h);
        if (midx >= 0)
        {
            if (g_file_meta[midx].refs > 1)
            {
                g_file_meta[midx].refs -= 1;
                *out_ok = 1;
                return 1;
            }
            g_file_meta[midx].in_use = 0;
            g_file_meta[midx].handle = (HANDLE)0;
            g_file_meta[midx].desired_access = 0;
            g_file_meta[midx].refs = 0;
        }
    }
    return 0;
}

__declspec(dllexport) BOOL CloseHandle(HANDLE h)
{
    BOOL local_ok = 0;
    if (kernel32_try_close_local(h, &local_ok))
        return local_ok;
    const NTSTATUS status = NtClose(h);
    return status == STATUS_SUCCESS ? 1 : kernel32_job_fail(status);
}

/* Probe whether `path` names an existing directory via SYS_FILE_QUERY_ATTRIBUTES
 * (151). Used when SYS_FILE_OPEN rejects a directory so CreateFileA/W reports
 * ERROR_ACCESS_DENIED (5) instead of ERROR_FILE_NOT_FOUND (2), matching Windows
 * and allowing CPython's win32_xstat_impl to fall back to GetFileAttributesExW. */
#ifndef DUETOS_K32_IO_HOST_TEST
static long long k32_io_sys_query_attrs(const char* path, int path_len, unsigned char* fni, long long cap)
{
    long long status = -1;
    register long long cap_reg __asm__("r10") = cap;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)151) /* SYS_FILE_QUERY_ATTRIBUTES */, "D"((long long)path),
                       "S"((long long)path_len), "d"((long long)fni), "r"(cap_reg)
                     : "memory");
    return status;
}

static long long k32_io_sys_file_open(const char* path, unsigned long long flags_len, DWORD desired_access,
                                      DWORD share_mode)
{
    long long opened = -1;
    register long long open_share __asm__("r10") = (long long)(unsigned long long)share_mode;
    __asm__ volatile("int $0x80"
                     : "=a"(opened)
                     : "a"((long long)20), /* SYS_FILE_OPEN */
                       "D"((long long)path), "S"((long long)flags_len),
                       "d"((long long)(unsigned long long)desired_access), "r"(open_share)
                     : "memory");
    return opened;
}

static long long k32_io_sys_file_create(const char* path, int path_len)
{
    long long created;
    register long long init_len __asm__("r10") = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(created)
                     : "a"((long long)44), /* SYS_FILE_CREATE */
                       "D"((long long)path), "S"((long long)path_len), "d"((long long)0), "r"(init_len)
                     : "memory");
    return created;
}

static long long k32_io_sys_process_open(DWORD pid)
{
    long long rv = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)131) /* SYS_PROCESS_OPEN */, "D"((long long)pid)
                     : "memory");
    return rv;
}

static long long k32_io_sys_thread_open(DWORD tid)
{
    long long rv = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)139) /* SYS_THREAD_OPEN */, "D"((long long)tid)
                     : "memory");
    return rv;
}
#endif /* !DUETOS_K32_IO_HOST_TEST */

static int win32_probe_is_directory(const char* path, int path_len)
{
    if (path == (const char*)0 || path_len <= 0)
        return 0;
    unsigned char fni[56];
    for (int i = 0; i < 56; ++i)
        fni[i] = 0;
    long long status = k32_io_sys_query_attrs(path, path_len, fni, 56LL);
    if (status != 0)
        return 0;
    unsigned int attrs = 0;
    __builtin_memcpy(&attrs, fni + 48, sizeof(attrs));
    return (attrs & 0x10u) != 0u; /* FILE_ATTRIBUTE_DIRECTORY */
}

/* SYS_FILE_OPEN rsi bit 31: rdx carries dwDesiredAccess, which the
 * kernel stores as the handle's granted-access mask and checks on every
 * read / write / truncate / SetFileTime (kernel/fs/win32_file_access.h).
 * rsi bit 30: r10 carries dwShareMode; a FAT32 file opened without
 * FILE_SHARE_DELETE then refuses DeleteFile / MoveFile from anyone with a
 * sharing violation until the handle closes. */
#define WIN32_FILE_OPEN_ACCESS_PRESENT 0x80000000ULL
#define WIN32_FILE_OPEN_SHARE_MODE_PRESENT 0x40000000ULL
#define WIN32_FILE_OPEN_FLAGS (WIN32_FILE_OPEN_ACCESS_PRESENT | WIN32_FILE_OPEN_SHARE_MODE_PRESENT)
#define WIN32_STATUS_SHARING_VIOLATION 0xC0000043ULL

static HANDLE win32_create_file_normalized(const char* path, int path_len, DWORD disposition, int had_c_drive,
                                           DWORD desired_access, DWORD share_mode)
{
    if (path_len == 0)
    {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return (HANDLE)(long long)-1;
    }

    /* Named-pipe prefix recognition. After backslash normalisation,
     * "\\.\pipe\NAME" becomes "//./pipe/NAME". */
    if (path_len > 9 && path[0] == '/' && path[1] == '/' && path[2] == '.' && path[3] == '/' && path[4] == 'p' &&
        path[5] == 'i' && path[6] == 'p' && path[7] == 'e' && path[8] == '/')
    {
        const char* name = path + 9;
        const int name_len = path_len - 9;
        const long long rv_pipe = k32_io_sys_named_pipe_open(name, name_len);
        if (rv_pipe > 0)
            return (HANDLE)rv_pipe;
        SetLastError(rv_pipe == -2 ? 231 /* ERROR_PIPE_BUSY */ : ERROR_FILE_NOT_FOUND);
        return (HANDLE)(long long)-1;
    }

    char disk_path[300];
    int disk_len = 0;
    if (path[0] != '/')
        disk_len = kernel32_make_disk0_fallback(path, path_len, disk_path, (int)sizeof(disk_path));
    else if (had_c_drive && path_len > 1)
        disk_len = kernel32_make_disk0_fallback(path + 1, path_len - 1, disk_path, (int)sizeof(disk_path));
    const char* active_path = (disk_len > 0 && !had_c_drive) ? disk_path : path;
    int active_len = (disk_len > 0 && !had_c_drive) ? disk_len : path_len;

    long long opened = -1;
    /* Every disposition probes once so CREATE_NEW can distinguish an
     * existing target and the create-or-open variants can report it. */
    if (disposition >= 1UL && disposition <= 5UL)
    {
        opened = k32_io_sys_file_open(path, (unsigned long long)path_len | WIN32_FILE_OPEN_FLAGS, desired_access,
                                      share_mode);
        if (opened != -1)
        {
            active_path = path;
            active_len = path_len;
        }
        else if (disk_len > 0)
        {
            opened = k32_io_sys_file_open(disk_path, (unsigned long long)disk_len | WIN32_FILE_OPEN_FLAGS,
                                          desired_access, share_mode);
            if (opened != -1)
            {
                active_path = disk_path;
                active_len = disk_len;
            }
        }
        if (disposition == 1UL && opened != -1) /* CREATE_NEW */
        {
            (void)NtClose((HANDLE)opened);
            SetLastError(ERROR_FILE_EXISTS);
            return (HANDLE)(long long)-1;
        }
        if (disposition == 3UL) /* OPEN_EXISTING */
        {
            if (opened == -1)
            {
                if (win32_probe_is_directory(path, path_len) ||
                    (disk_len > 0 && win32_probe_is_directory(disk_path, disk_len)))
                    SetLastError(ERROR_ACCESS_DENIED);
                else
                    SetLastError(ERROR_FILE_NOT_FOUND);
            }
            return (HANDLE)opened;
        }
        if (disposition == 4UL && opened != -1) /* OPEN_ALWAYS */
        {
            SetLastError(ERROR_ALREADY_EXISTS);
            return (HANDLE)opened;
        }
        if (disposition == 5UL && opened == -1) /* TRUNCATE_EXISTING */
        {
            if (win32_probe_is_directory(path, path_len) ||
                (disk_len > 0 && win32_probe_is_directory(disk_path, disk_len)))
                SetLastError(ERROR_ACCESS_DENIED);
            else
                SetLastError(ERROR_FILE_NOT_FOUND);
            return (HANDLE)(long long)-1;
        }
    }

    if (disposition != 1UL && disposition != 2UL && disposition != 4UL && disposition != 5UL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (HANDLE)(long long)-1;
    }

    /* SYS_FILE_CREATE is create-new, so CREATE_ALWAYS and TRUNCATE_EXISTING
     * on an existing file truncate in place (never unlink+recreate, which would
     * destroy the file on any subsequent create failure). When CREATE_ALWAYS
     * opens an existing file without write access, truncate via a transient
     * write handle on active_path; TRUNCATE_EXISTING requires write access on
     * the opened handle and fails closed otherwise. */
    if (opened != -1 && (disposition == 2UL || disposition == 5UL))
    {
        long long trunc_rv = k32_io_sys_file_truncate(opened, 0);
        if (trunc_rv == 0)
        {
            SetLastError(disposition == 2UL ? ERROR_ALREADY_EXISTS : 0UL);
            return (HANDLE)opened;
        }
        if (disposition == 2UL)
        {
            long long tw = k32_io_sys_file_open(active_path, (unsigned long long)active_len | WIN32_FILE_OPEN_FLAGS,
                                                0x40000000u /* GENERIC_WRITE */, 0x7u /* FILE_SHARE_ALL */);
            if (tw != -1)
            {
                long long tw_rv = k32_io_sys_file_truncate(tw, 0);
                (void)NtClose((HANDLE)tw);
                if (tw_rv == 0)
                {
                    SetLastError(ERROR_ALREADY_EXISTS);
                    return (HANDLE)opened;
                }
            }
        }
        (void)NtClose((HANDLE)opened);
        SetLastError(ERROR_ACCESS_DENIED);
        return (HANDLE)(long long)-1;
    }

    long long created = k32_io_sys_file_create(active_path, active_len);
    if (created == -1 && disk_len > 0 && active_path != disk_path)
    {
        active_path = disk_path;
        active_len = disk_len;
        created = k32_io_sys_file_create(active_path, active_len);
    }
    if (created == -13) /* -EACCES from the syscall gate: no right to write files */
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return (HANDLE)(long long)-1;
    }
    if (created == -1)
    {
        SetLastError(ERROR_GEN_FAILURE);
        return (HANDLE)(long long)-1;
    }
    /* Close the unrestricted create handle and re-open with WIN32_FILE_OPEN_FLAGS
     * so dwDesiredAccess and dwShareMode are enforced immediately without
     * self-conflicting on exclusive share modes. */
    (void)NtClose((HANDLE)created);
    long long enforced = k32_io_sys_file_open(active_path, (unsigned long long)active_len | WIN32_FILE_OPEN_FLAGS,
                                              desired_access, share_mode);
    if (enforced == -1)
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return (HANDLE)(long long)-1;
    }
    if (disposition == 2UL || disposition == 4UL) /* CREATE_ALWAYS / OPEN_ALWAYS */
        SetLastError(0UL);
    return (HANDLE)enforced;
}

static int win32_normalize_create_path_a(const char* raw, char* out, int out_cap, int* out_c_drive)
{
    int i = 0;
    int j = 0;
    *out_c_drive = 0;
    /* Strip Win32 extended-length prefix ("\\?\" or "//?/"). Preserve "\\.\" for pipes. */
    if ((raw[0] == '\\' || raw[0] == '/') && (raw[1] == '\\' || raw[1] == '/') && raw[2] == '?' &&
        (raw[3] == '\\' || raw[3] == '/'))
    {
        i = 4;
    }
    if (raw[i] != '\0' && raw[i + 1] == ':')
    {
        const char d = raw[i];
        if (d == 'C' || d == 'c')
        {
            *out_c_drive = 1;
            i += 2;
        }
        else if ((d >= 'A' && d <= 'Z') || (d >= 'a' && d <= 'z'))
        {
            const char up = (d >= 'a' && d <= 'z') ? (char)(d - 'a' + 'A') : d;
            const int idx = (up < 'C' || up == 'X') ? 0 : (int)(up - 'C');
            static const char kDisk[] = "/disk/";
            const int need = 6 + (idx >= 10 ? 2 : 1);
            if (j + need >= out_cap)
                return -1;
            for (int k = 0; k < 6; ++k)
                out[j++] = kDisk[k];
            if (idx >= 10)
            {
                out[j++] = (char)('0' + (idx / 10));
                out[j++] = (char)('0' + (idx % 10));
            }
            else
            {
                out[j++] = (char)('0' + idx);
            }
            i += 2;
            if (raw[i] != '\0' && raw[i] != '\\' && raw[i] != '/')
            {
                if (j + 1 >= out_cap)
                    return -1;
                out[j++] = '/';
            }
        }
    }
    while (j < out_cap - 1 && raw[i] != '\0')
    {
        const char c = raw[i++];
        out[j++] = (c == '\\') ? '/' : c;
    }
    if (raw[i] != '\0')
        return -1;
    out[j] = '\0';
    return kernel32_collapse_dot_segments(out);
}

static long long kernel32_raw_sys_dir_open(const char* path)
{
    long long dir_h = -1;
    __asm__ volatile("int $0x80"
                     : "=a"(dir_h)
                     : "a"((long long)154) /* SYS_DIR_OPEN */, "D"((long long)path)
                     : "memory");
    return dir_h;
}

static HANDLE win32_try_open_dir_backup_semantics(const char* path, int path_len, int had_c_drive, DWORD disposition)
{
    if (path_len <= 0)
        return (HANDLE)(long long)-1;
    char disk_path[300];
    int disk_len = 0;
    if (path[0] != '/')
        disk_len = kernel32_make_disk0_fallback(path, path_len, disk_path, (int)sizeof(disk_path));
    else if (had_c_drive && path_len > 1)
        disk_len = kernel32_make_disk0_fallback(path + 1, path_len - 1, disk_path, (int)sizeof(disk_path));
    long long dir_h = kernel32_raw_sys_dir_open(path);
    if (dir_h < 0 && disk_len > 0)
        dir_h = kernel32_raw_sys_dir_open(disk_path);
    if (dir_h >= 0)
    {
        SetLastError(disposition == 4UL ? ERROR_ALREADY_EXISTS : 0UL);
        return (HANDLE)dir_h;
    }
    return (HANDLE)(long long)-1;
}

__declspec(dllexport) HANDLE CreateFileA(const char* lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                         void* lpSecurityAttributes, DWORD dwCreationDisposition,
                                         DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    (void)lpSecurityAttributes;
    (void)hTemplateFile;
    if (lpFileName == (const char*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (HANDLE)(long long)-1;
    }

    char ascii[256];
    int had_c_drive = 0;
    const int j = win32_normalize_create_path_a(lpFileName, ascii, (int)sizeof(ascii), &had_c_drive);
    if (j < 0)
    {
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return (HANDLE)(long long)-1;
    }
    /* FILE_FLAG_BACKUP_SEMANTICS (0x02000000): allow opening an existing
     * directory handle via SYS_DIR_OPEN (154) for ReadDirectoryChangesW. */
    if ((dwFlagsAndAttributes & 0x02000000UL) != 0UL && (dwCreationDisposition == 3UL || dwCreationDisposition == 4UL))
    {
        HANDLE dir_h = win32_try_open_dir_backup_semantics(ascii, j, had_c_drive, dwCreationDisposition);
        if (dir_h != (HANDLE)(long long)-1)
            return dir_h;
    }
    HANDLE h = win32_create_file_normalized(ascii, j, dwCreationDisposition, had_c_drive, dwDesiredAccess, dwShareMode);
    if (h != (HANDLE)(long long)-1)
        file_meta_record(h, dwDesiredAccess);
    return h;
}

/* CreateFileW — UTF-16-to-ASCII facade over the same native open/create
 * path as CreateFileA. The five creation dispositions are distinguished. */
#include "kernel32_wpath.h"

__declspec(dllexport) HANDLE CreateFileW(const wchar_t16* lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                         void* lpSecurityAttributes, DWORD dwCreationDisposition,
                                         DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    if (lpFileName == (const WCHAR_t*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (HANDLE)(long long)-1;
    }

    char raw_ascii[256];
    /* A code unit above 0xFF must fail the open: masking it to one byte would
     * open a different file (U+0100 even ends the path). */
    const int wn = Win32WidePathToNarrow(lpFileName, raw_ascii, (int)sizeof(raw_ascii));
    if (wn < 0)
    {
        SetLastError(wn == WIN32_WPATH_TOO_LONG ? ERROR_FILENAME_EXCED_RANGE : 123UL /* ERROR_INVALID_NAME */);
        return (HANDLE)(long long)-1;
    }
    return CreateFileA(raw_ascii, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition,
                       dwFlagsAndAttributes, hTemplateFile);
}

typedef struct
{
    DWORD dwSize;
    DWORD dwFileAttributes;
    DWORD dwFileFlags;
    DWORD dwSecurityQosFlags;
    void* lpSecurityAttributes;
    HANDLE hTemplateFile;
} DUET_CREATEFILE2_EXTENDED_PARAMETERS;

__declspec(dllexport) HANDLE CreateFile2(const wchar_t16* lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                         DWORD dwCreationDisposition,
                                         DUET_CREATEFILE2_EXTENDED_PARAMETERS* pCreateExParams)
{
    DWORD flags_attrs = 0x80u; /* FILE_ATTRIBUTE_NORMAL */
    void* sa = (void*)0;
    HANDLE tmpl = (HANDLE)0;
    if (pCreateExParams != (DUET_CREATEFILE2_EXTENDED_PARAMETERS*)0)
    {
        if (pCreateExParams->dwSize >= 16u)
            flags_attrs =
                pCreateExParams->dwFileAttributes | pCreateExParams->dwFileFlags | pCreateExParams->dwSecurityQosFlags;
        if (pCreateExParams->dwSize >= 24u)
            sa = pCreateExParams->lpSecurityAttributes;
        if (pCreateExParams->dwSize >= 32u)
            tmpl = pCreateExParams->hTemplateFile;
    }
    return CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, sa, dwCreationDisposition, flags_attrs, tmpl);
}

__declspec(dllexport) BOOL ReadFile(HANDLE h, void* buf, DWORD count, DWORD* lpRead, void* lpOverlapped)
{
    const unsigned long long h_raw = (unsigned long long)(UINT_PTR)h;

    /* Std handles: STDIN reports immediate EOF (no kbd-read syscall
     * yet); STDOUT / STDERR are write-only — Win32 convention is to
     * return TRUE with *lpRead = 0 ("end of file") rather than
     * fall through to a failing SYS_FILE_READ. */
    if (kernel32_is_std_handle_raw(h_raw))
    {
        if (lpRead != (DWORD*)0)
            *lpRead = 0;
        return 1;
    }

    /* Generation-bearing kernel file handle — same tag as WriteFile.
     * Anything else falls through to SYS_FILE_READ which will
     * reject it with -1; we mirror that as FALSE. T7-03: honour
     * lpOverlapped for kernel file handles — seek to
     * OVERLAPPED.Offset, read, stamp Internal/InternalHigh, and
     * post a completion packet if the file is IOCP-bound. */
    /* OVERLAPPED.Offset is read once, up front; the read then goes
     * through the positional SYS_FILE_READ_AT, which neither uses nor
     * moves the shared cursor (no seek + read race between threads). */
    const unsigned long long ov_off = (kernel32_is_file_handle(h_raw) && lpOverlapped != (void*)0)
                                          ? win32_overlapped_offset(lpOverlapped)
                                          : 0xFFFFFFFFFFFFFFFFULL;
    int positional = ov_off != 0xFFFFFFFFFFFFFFFFULL;
    unsigned long ov_error = 0xC0000011UL; /* STATUS_END_OF_FILE */
    int ok = 1;
    DWORD bytes = 0;
    if (kernel32_is_file_handle(h_raw))
    {
        unsigned char* dst_bytes = (unsigned char*)buf;
        DWORD total_read = 0;
        unsigned int state[4] = {0u, 0u, 0u, 0u};
        int known = 0;
        int stream = 0;
        while (total_read < count)
        {
            DWORD chunk = count - total_read;
            long long rv;
            if (positional)
            {
                rv = win32_file_xfer_at(242 /* SYS_FILE_READ_AT */, h_raw, dst_bytes + total_read, chunk,
                                        ov_off + total_read);
            }
            else
            {
                rv = k32_io_sys_file_read(h_raw, dst_bytes + total_read, chunk);
            }
            if (rv > 0)
            {
                total_read += (DWORD)rv;
                if (total_read == count)
                    break;
            }
            /* A read that got all it asked for never comes here. Otherwise it
             * matters what the handle is: a file goes on to its end, but a
             * stream returns what is there, because the next read could wait
             * for data that never comes. */
            if (!known)
            {
                known = 1;
                stream = kernel32_pipe_state(h, (void*)0, 0u, state) == 0 && state[0] != 1u;
            }
            if (rv < 0 && stream && positional)
            {
                positional = 0; /* a pipe or terminal ignores the offset */
                continue;
            }
            if (rv < 0 && total_read == 0)
            {
                ok = 0;
                if (stream && (state[1] & 1u) != 0u) /* the write end of a pipe */
                {
                    ov_error = 0xC0000022UL; /* STATUS_ACCESS_DENIED */
                    SetLastError(ERROR_ACCESS_DENIED);
                }
            }
            if (rv == 0 && stream && state[0] == 3u)
            {
                ok = 0;
                ov_error = DUET_STATUS_PIPE_BROKEN;
                SetLastError(ERROR_BROKEN_PIPE);
            }
            if (rv <= 0 || stream)
                break;
        }
        bytes = ok ? total_read : 0;
    }
    else
    {
        const long long rv = k32_io_sys_file_read(h_raw, buf, count);
        ok = (rv >= 0);
        bytes = ok ? (DWORD)rv : 0;
    }
    if (lpRead != (DWORD*)0)
        *lpRead = bytes;
    if (lpOverlapped != (void*)0)
    {
        const unsigned long ov_status = ok ? 0UL : ov_error;
        win32_overlapped_complete(lpOverlapped, (unsigned long long)ov_status, (unsigned long long)bytes);
        const int bidx = win32_iocp_lookup_binding(h);
        win32_iocp_deliver_file_completion(bidx >= 0 ? g_iocp_bindings[bidx].iocp_handle : (HANDLE)0, bytes,
                                           bidx >= 0 ? g_iocp_bindings[bidx].completion_key : 0ULL, lpOverlapped,
                                           ov_status);
    }
    return ok ? 1 : 0;
}

__declspec(dllexport) DWORD SetFilePointer(HANDLE h, LONG lDistanceToMove, LONG* lpDistanceToMoveHigh,
                                           DWORD dwMoveMethod)
{
    long long dist;
    if (lpDistanceToMoveHigh != (LONG*)0)
    {
        dist = ((long long)(*lpDistanceToMoveHigh) << 32) | (unsigned long long)(unsigned int)lDistanceToMove;
    }
    else
    {
        dist = (long long)(int)lDistanceToMove;
    }
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)23), /* SYS_FILE_SEEK */
                       "D"((long long)h), "S"(dist), "d"((long long)dwMoveMethod)
                     : "memory");
    if (rv < 0)
    {
        SetLastError(131 /* ERROR_NEGATIVE_SEEK */);
        return 0xFFFFFFFFu; /* INVALID_SET_FILE_POINTER */
    }
    if (lpDistanceToMoveHigh != (LONG*)0)
        *lpDistanceToMoveHigh = (LONG)((unsigned long long)rv >> 32);
    SetLastError(0);
    return (DWORD)((unsigned long long)rv & 0xFFFFFFFFULL);
}

__declspec(dllexport) BOOL SetFilePointerEx(HANDLE h, long long liDistance, long long* lpNewPosition,
                                            DWORD dwMoveMethod)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)23), /* SYS_FILE_SEEK */
                       "D"((long long)h), "S"((long long)liDistance), "d"((long long)dwMoveMethod)
                     : "memory");
    /* A seek past EOF succeeds; a negative (or overflowing) result fails
     * with the file pointer and *lpNewPosition left unchanged. */
    if (rv < 0)
    {
        SetLastError(131 /* ERROR_NEGATIVE_SEEK */);
        return 0;
    }
    if (lpNewPosition != (long long*)0)
        *lpNewPosition = rv;
    return 1;
}

__declspec(dllexport) BOOL GetFileSizeEx(HANDLE h, long long* lpFileSize)
{
    if (kernel32_is_dir_handle((unsigned long long)(UINT_PTR)h))
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)24), /* SYS_FILE_FSTAT */
                       "D"((long long)h), "S"((long long)lpFileSize)
                     : "memory");
    /* SYS_FILE_FSTAT returns 0 on success and writes to the
     * out pointer; non-zero is failure. */
    return rv == 0 ? 1 : 0;
}

/* GetFileSize — DWORD version. Same semantics as GetFileSizeEx
 * but returns the size in rax (low 32 bits) and writes the
 * high 32 bits via lpFileSizeHigh if non-null. */
__declspec(dllexport) DWORD GetFileSize(HANDLE h, DWORD* lpFileSizeHigh)
{
    if (kernel32_is_dir_handle((unsigned long long)(UINT_PTR)h))
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0xFFFFFFFFu; /* INVALID_FILE_SIZE */
    }
    long long size = 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)24) /* SYS_FILE_FSTAT */, "D"((long long)h), "S"((long long)&size)
                     : "memory");
    if (rv != 0)
        return 0xFFFFFFFFu; /* INVALID_FILE_SIZE */
    if (lpFileSizeHigh != (DWORD*)0)
        *lpFileSizeHigh = (DWORD)(size >> 32);
    return (DWORD)(size & 0xFFFFFFFFu);
}

__declspec(dllexport) DWORD GetFileType(HANDLE h)
{
    const unsigned long long h_raw = (unsigned long long)(UINT_PTR)h;
    if (kernel32_is_std_handle_raw(h_raw))
        return 2; /* FILE_TYPE_CHAR */
    unsigned int state[4];
    if (kernel32_is_file_handle(h_raw) && kernel32_pipe_state(h, (void*)0, 0u, state) == 0)
        return state[0];
    SetLastError(ERROR_INVALID_HANDLE);
    return 0; /* FILE_TYPE_UNKNOWN */
}

__declspec(dllexport) DWORD GetFinalPathNameByHandleW(HANDLE h, wchar_t16* lpszFilePath, DWORD cchFilePath,
                                                      DWORD dwFlags)
{
    (void)dwFlags;
    if (!kernel32_is_live_file_handle(h))
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    static const wchar_t16 kStubPath[] = {'\\', '\\', '?', '\\', 'C', ':', '\\', 'f', 'i', 'l', 'e', 0};
    DWORD len = 11;
    if (lpszFilePath == (wchar_t16*)0 || cchFilePath <= len)
    {
        if (lpszFilePath && cchFilePath > 0)
            lpszFilePath[0] = 0;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return len + 1;
    }
    for (DWORD i = 0; i <= len; ++i)
        lpszFilePath[i] = kStubPath[i];
    return len;
}

typedef void (*FileIoCompletionRoutine_t)(DWORD dwErrorCode, DWORD dwNumberOfBytesTransfered, void* lpOverlapped);

__declspec(dllexport) BOOL ReadFileEx(HANDLE hFile, void* lpBuffer, DWORD nNumberOfBytesToRead, void* lpOverlapped,
                                      FileIoCompletionRoutine_t lpCompletionRoutine)
{
    DWORD bytes = 0;
    BOOL ok = ReadFile(hFile, lpBuffer, nNumberOfBytesToRead, &bytes, lpOverlapped);
    if (ok && lpCompletionRoutine != (FileIoCompletionRoutine_t)0)
        lpCompletionRoutine(0, bytes, lpOverlapped);
    return ok;
}

__declspec(dllexport) BOOL WriteFileEx(HANDLE hFile, const void* lpBuffer, DWORD nNumberOfBytesToWrite,
                                       void* lpOverlapped, FileIoCompletionRoutine_t lpCompletionRoutine)
{
    DWORD bytes = 0;
    BOOL ok = WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, &bytes, lpOverlapped);
    if (ok && lpCompletionRoutine != (FileIoCompletionRoutine_t)0)
        lpCompletionRoutine(0, bytes, lpOverlapped);
    return ok;
}

__declspec(dllexport) BOOL SetEndOfFile(HANDLE hFile)
{
    if (!kernel32_is_file_handle((unsigned long long)(UINT_PTR)hFile))
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)232), /* SYS_FILE_TRUNCATE */
                       "D"((long long)(UINT_PTR)hFile), "S"((long long)-1LL)
                     : "memory");
    if (rv != 0)
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return 0;
    }
    return 1;
}

static long long kernel32_raw_sys_dir_notify(unsigned long long handle, unsigned int filter, int watch_subtree,
                                             void* buf, unsigned int buf_len)
{
    long long rv;
    register long long r10_buf __asm__("r10") = (long long)(UINT_PTR)buf;
    register long long r8_len __asm__("r8") = (long long)(unsigned long long)buf_len;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)157) /* SYS_DIR_NOTIFY */, "D"((long long)handle),
                       "S"((long long)(unsigned long long)filter), "d"((long long)(watch_subtree ? 1 : 0)),
                       "r"(r10_buf), "r"(r8_len)
                     : "memory");
    return rv;
}

static long long kernel32_sys_dir_notify(unsigned long long handle, unsigned int filter, int watch_subtree, void* buf,
                                         unsigned int buf_len, void* ctx)
{
    (void)ctx;
    return kernel32_raw_sys_dir_notify(handle, filter, watch_subtree, buf, buf_len);
}

static void kernel32_raw_sys_dir_event_set(unsigned long long event_handle)
{
    long long ev_rv;
    __asm__ volatile("int $0x80"
                     : "=a"(ev_rv)
                     : "a"((long long)31) /* SYS_EVENT_SET */, "D"((long long)event_handle)
                     : "memory");
    (void)ev_rv;
}

static void kernel32_sys_dir_event_set(unsigned long long event_handle, void* ctx)
{
    (void)ctx;
    kernel32_raw_sys_dir_event_set(event_handle);
}

static void kernel32_dir_set_last_error(unsigned int err, void* ctx)
{
    (void)ctx;
    SetLastError((DWORD)err);
}

/* ReadDirectoryChangesW — real directory-change notification backed by
 * SYS_DIR_NOTIFY (= 157). Replaces the retired kOffPinReturn0 thunk (U14). */
__declspec(dllexport) BOOL ReadDirectoryChangesW(HANDLE hDirectory, void* lpBuffer, DWORD nBufferLength,
                                                 BOOL bWatchSubtree, DWORD dwNotifyFilter, DWORD* lpBytesReturned,
                                                 void* lpOverlapped, FileIoCompletionRoutine_t lpCompletionRoutine)
{
    const struct Kernel32DirNotifyOps ops = {
        &kernel32_sys_dir_notify,
        &kernel32_sys_dir_event_set,
        &kernel32_dir_set_last_error,
        (void*)0,
    };
    return kernel32_read_directory_changes_core((unsigned long long)(UINT_PTR)hDirectory, lpBuffer,
                                                (unsigned int)nBufferLength, bWatchSubtree ? 1 : 0,
                                                (unsigned int)dwNotifyFilter, (unsigned int*)lpBytesReturned,
                                                lpOverlapped, (Kernel32DirNotifyCompletionFn)lpCompletionRoutine, &ops)
               ? 1
               : 0;
}
