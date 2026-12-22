#pragma once
/* The end of an x64 process: SYS_PROCESS_TERMINATE (145) on self ends every
 * thread and makes `code` the process exit code. SYS_EXIT would end only the
 * calling thread, leaving a multithreaded program alive and its parent's wait
 * on the process handle pending. Every process-fatal DLL path uses this. */

static inline __attribute__((noreturn)) void duet_process_fatal_exit(unsigned int code)
{
    __asm__ volatile("int $0x80" : : "a"((long long)145), "D"((long long)-1), "S"((long long)code) : "memory");
    __asm__ volatile("ud2" ::: "memory");
    __builtin_unreachable();
}
