#pragma once

/*
 * Pure C/C++ core for kernel32!ReadDirectoryChangesW (x64 OVERLAPPED layout).
 * Shared verbatim by userland/libs/kernel32/kernel32_io.c and
 * tests/host/test_kernel32_read_dir_changes.cpp so parameter validation,
 * SYS_DIR_NOTIFY dispatch, OVERLAPPED completion, event signalling, and
 * completion-routine invocation are verified without duplicated logic.
 */

#define KERNEL32_FILE_NOTIFY_MIN_BYTES 24u
#define KERNEL32_DIR_NOTIFY_ERR_INVALID_HANDLE 6u
#define KERNEL32_DIR_NOTIFY_ERR_INVALID_PARAMETER 87u
#define KERNEL32_DIR_NOTIFY_ERR_INSUFFICIENT_BUFFER 122u

#define KERNEL32_DIR_OV_OFF_INTERNAL 0u
#define KERNEL32_DIR_OV_OFF_INTERNAL_HIGH 8u
#define KERNEL32_DIR_OV_OFF_HEVENT 24u

typedef void (*Kernel32DirNotifyCompletionFn)(unsigned int dwErrorCode, unsigned int dwNumberOfBytesTransfered,
                                              void* lpOverlapped);

struct Kernel32DirNotifyOps
{
    long long (*sys_dir_notify)(unsigned long long handle, unsigned int filter, int watch_subtree, void* buf,
                                unsigned int buf_len, void* ctx);
    void (*sys_event_set)(unsigned long long event_handle, void* ctx);
    void (*set_last_error)(unsigned int err, void* ctx);
    void* ctx;
};

static inline void kernel32_dir_write_u64(void* base, unsigned int off, unsigned long long value)
{
    unsigned char* p = (unsigned char*)base + off;
    for (unsigned int i = 0; i < 8u; ++i)
        p[i] = (unsigned char)((value >> (i * 8u)) & 0xFFu);
}

static inline unsigned long long kernel32_dir_read_u64(const void* base, unsigned int off)
{
    const unsigned char* p = (const unsigned char*)base + off;
    unsigned long long value = 0ULL;
    for (unsigned int i = 0; i < 8u; ++i)
        value |= ((unsigned long long)p[i]) << (i * 8u);
    return value;
}

static inline unsigned long long kernel32_unmask_overlapped_event(unsigned long long raw)
{
    /* DuetOS 0x300-band KEvent handles encode slot indices directly in bit 0
     * (slot 1 -> 0x1301, slot 3 -> 0x1303, ...). Preserve bit 0 on genuine
     * KEvent handles so WaitForSingleObject / SYS_EVENT_SET never corrupt
     * slot 1 to 0x1300 or cross-signal slot - 1; clear bit 0 on all other
     * values per Win32 OVERLAPPED IOCP-suppression convention. */
    if (raw <= 0x7FFFFFFFULL && (raw >> 12) != 0ULL && (raw & 0xFFFULL) > 0x300ULL && (raw & 0xFFFULL) < 0x340ULL)
        return raw;
    return raw & ~1ULL;
}

static inline void kernel32_dir_set_error(const struct Kernel32DirNotifyOps* ops, unsigned int err)
{
    if (ops != (const struct Kernel32DirNotifyOps*)0 && ops->set_last_error != 0)
        ops->set_last_error(err, ops->ctx);
}

static inline int kernel32_read_directory_changes_core(unsigned long long hDirectory, void* lpBuffer,
                                                       unsigned int nBufferLength, int bWatchSubtree,
                                                       unsigned int dwNotifyFilter, unsigned int* lpBytesReturned,
                                                       void* lpOverlapped,
                                                       Kernel32DirNotifyCompletionFn lpCompletionRoutine,
                                                       const struct Kernel32DirNotifyOps* ops)
{
    if (ops == (const struct Kernel32DirNotifyOps*)0 || ops->sys_dir_notify == 0)
        return 0;

    if (hDirectory == 0ULL || hDirectory == 0xFFFFFFFFFFFFFFFFULL || hDirectory == 0xFFFFFFFFULL)
    {
        kernel32_dir_set_error(ops, KERNEL32_DIR_NOTIFY_ERR_INVALID_HANDLE);
        return 0;
    }

    if (lpBuffer == (void*)0 || dwNotifyFilter == 0u || nBufferLength == 0u ||
        (lpBytesReturned == (unsigned int*)0 && lpOverlapped == (void*)0))
    {
        kernel32_dir_set_error(ops, KERNEL32_DIR_NOTIFY_ERR_INVALID_PARAMETER);
        return 0;
    }

#ifdef __cplusplus
    const unsigned long long buf_addr = reinterpret_cast<unsigned long long>(lpBuffer);
#else
    const unsigned long long buf_addr = (unsigned long long)lpBuffer;
#endif
    if ((buf_addr & 3ULL) != 0ULL)
    {
        kernel32_dir_set_error(ops, KERNEL32_DIR_NOTIFY_ERR_INVALID_PARAMETER);
        return 0;
    }

    if (nBufferLength < KERNEL32_FILE_NOTIFY_MIN_BYTES)
    {
        kernel32_dir_set_error(ops, KERNEL32_DIR_NOTIFY_ERR_INSUFFICIENT_BUFFER);
        return 0;
    }

    const long long rv =
        ops->sys_dir_notify(hDirectory, dwNotifyFilter, bWatchSubtree ? 1 : 0, lpBuffer, nBufferLength, ops->ctx);
    if (rv < 0 || (unsigned long long)rv > (unsigned long long)nBufferLength)
    {
        kernel32_dir_set_error(ops, KERNEL32_DIR_NOTIFY_ERR_INVALID_HANDLE);
        return 0;
    }

    const unsigned int bytes = (unsigned int)rv;
    if (lpBytesReturned != (unsigned int*)0)
        *lpBytesReturned = bytes;

    if (lpOverlapped != (void*)0)
    {
        kernel32_dir_write_u64(lpOverlapped, KERNEL32_DIR_OV_OFF_INTERNAL, 0ULL);
        kernel32_dir_write_u64(lpOverlapped, KERNEL32_DIR_OV_OFF_INTERNAL_HIGH, (unsigned long long)bytes);
        if (lpCompletionRoutine != (Kernel32DirNotifyCompletionFn)0)
        {
            /* Per Win32 ReadDirectoryChangesW, lpOverlapped->hEvent is unused
             * by the system (caller-owned context) when a completion routine
             * is supplied and must not be passed to SYS_EVENT_SET. */
            lpCompletionRoutine(0u, bytes, lpOverlapped);
        }
        else
        {
            const unsigned long long ev =
                kernel32_unmask_overlapped_event(kernel32_dir_read_u64(lpOverlapped, KERNEL32_DIR_OV_OFF_HEVENT));
            if (ev != 0ULL && ops->sys_event_set != 0)
                ops->sys_event_set(ev, ops->ctx);
        }
    }

    return 1;
}
