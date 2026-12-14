#pragma once

/*
 * DuetOS - Linux ABI: the append section of regular-file and memfd writes.
 *
 * Every Linux append-mode write (O_APPEND through the file position, and
 * pwritev2 RWF_APPEND) probes the file's live size, writes there and commits
 * the new size as one step under g_linux_append_mutex. Without it two open
 * file descriptions appending to one file could both read the same end of
 * file and the second write overwrote the first record (triage B19).
 *
 * One mutex for every file: an append moves at most one kLinuxIoMax unit and
 * the mutex is taken after the user copy-in, so it is never held across a
 * user fault. Lock order: OFD position_lock -> g_linux_append_mutex ->
 * backend locks (g_ram_lock, the FAT32 volume guard, the DuetFS metadata
 * mutex); nothing that holds a backend lock takes it.
 *
 * GAP: Win32 and native writers do not take it, so a Linux append can still
 * race a non-Linux writer extending the same file — revisit with an atomic
 * append in each backend (a RamVolAppend that reports its offset, a DuetFS
 * append FFI).
 *
 * Thread affinity: task (syscall) context only; the mutex sleeps. Defined in
 * syscall_io.cpp, its only user.
 */

#include "sched/sched.h"

namespace duetos::subsystems::linux::internal
{

extern sched::Mutex g_linux_append_mutex;

/// Scoped hold of g_linux_append_mutex, taken only when `needed`. Not
/// copyable or movable.
class LinuxAppendSection
{
  public:
    explicit LinuxAppendSection(bool needed) : m_held(needed)
    {
        if (m_held)
            sched::MutexLock(&g_linux_append_mutex);
    }
    ~LinuxAppendSection()
    {
        if (m_held)
            sched::MutexUnlock(&g_linux_append_mutex);
    }
    LinuxAppendSection(const LinuxAppendSection&) = delete;
    LinuxAppendSection& operator=(const LinuxAppendSection&) = delete;

  private:
    bool m_held;
};

} // namespace duetos::subsystems::linux::internal
