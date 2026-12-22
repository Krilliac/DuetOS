#pragma once

#include "proc/process.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/types.h"

/*
 * DuetOS -- the descriptor of an open(2) that changes the file system.
 *
 * Linux takes the descriptor before it creates or truncates anything, so an
 * open that fails with EMFILE or ENFILE has changed nothing. Take() does that
 * here: call it right before the create or the truncate. Without it a program
 * out of descriptors leaves a lock file behind that nobody holds, or empties
 * the file it could not open.
 *
 * OWNERSHIP / THREADING: a stack object of the one task in the syscall. It
 * owns a core::LinuxFdReserve receipt from Take() until Bind() or the end of
 * the scope, which may reap a FAT32 volume: destroy it with no spinlock held.
 * No allocation.
 */

namespace duetos::subsystems::linux::internal
{

class LinuxFdClaim
{
  public:
    LinuxFdClaim() = default;
    LinuxFdClaim(const LinuxFdClaim&) = delete;
    LinuxFdClaim& operator=(const LinuxFdClaim&) = delete;
    ~LinuxFdClaim()
    {
        if (m_held)
            core::LinuxFdPreparedRelease(&m_prepared);
    }

    /// Reserve a descriptor for a file on `backing` / `volume`: 0, kEMFILE or
    /// kENFILE. Does nothing when one is held already.
    i64 Take(core::Process* p, u8 backing, u32 volume, u32 status_flags)
    {
        if (m_held)
            return 0;
        switch (core::LinuxFdReserve(p, &m_prepared, backing, volume, status_flags))
        {
        case core::LinuxFdReserveStatus::NoSlot:
            return kEMFILE;
        case core::LinuxFdReserveStatus::NoDescription:
            return kENFILE;
        case core::LinuxFdReserveStatus::Ok:
            break;
        }
        m_held = true;
        return 0;
    }

    /// Publish the descriptor of `payload` (state 2) and return its number.
    /// An open that changed nothing gets its descriptor only here.
    i64 Bind(core::Process* p, const core::Process::LinuxFd& payload, u32 status_flags, bool cloexec)
    {
        if (const i64 err = Take(p, payload.vfs_backing, payload.vfs_volume, status_flags); err != 0)
            return err;
        if (!core::LinuxFdReservedSetFile(&m_prepared, payload))
            return kENOENT; // the file is gone again
        const i32 fd = core::LinuxFdBindLowest(p, 3, &m_prepared, cloexec);
        if (fd < 0)
            return kEMFILE;
        m_held = false;
        return static_cast<i64>(fd);
    }

  private:
    core::LinuxFdPrepared m_prepared{};
    bool m_held = false;
};

} // namespace duetos::subsystems::linux::internal
