#pragma once
/* Handle-value bands shared by kernel32 and ntdll, 32-bit companions
 * included. The row counts mirror the kernel tables in kernel/proc/process.h
 * (kWin32ProcessCap, kWin32ForeignThreadCap); change them together. */

/* Process handle: (generation << 12) | (0x700 + slot), from CreateProcess,
 * NtCreateUserProcess or SYS_PROCESS_OPEN. */
#define DUET_PROCESS_HANDLE_TAG 0x700ULL
#define DUET_PROCESS_HANDLE_ROWS 32ULL

/* Thread of another process: 0x800 + slot, no generation. */
#define DUET_FOREIGN_THREAD_HANDLE_BASE 0x800ULL
#define DUET_FOREIGN_THREAD_HANDLE_ROWS 32ULL

static inline int duet_is_process_handle(unsigned long long handle)
{
    const unsigned long long tag = handle & 0xFFFULL;
    return handle <= 0x7FFFFFFFULL && (handle >> 12) != 0 && tag >= DUET_PROCESS_HANDLE_TAG &&
           tag < DUET_PROCESS_HANDLE_TAG + DUET_PROCESS_HANDLE_ROWS;
}

static inline int duet_is_foreign_thread_handle(unsigned long long handle)
{
    return handle >= DUET_FOREIGN_THREAD_HANDLE_BASE &&
           handle < DUET_FOREIGN_THREAD_HANDLE_BASE + DUET_FOREIGN_THREAD_HANDLE_ROWS;
}
