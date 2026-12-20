#pragma once

// Host stand-in for the kernel spinlock, for the tests that compile
// kernel/fs/boot_slot.cpp verbatim (g_current_lock). It really excludes: one
// process-wide std::mutex, so TSan sees the same happens-before edges the
// kernel lock provides and a lost lock fails the torn-snapshot test.
// Include from exactly one TU per test executable.

#include "sync/spinlock.h"

#include <mutex>

namespace duetos::sync
{

inline std::mutex& BootSlotHostLockMutex()
{
    static std::mutex m;
    return m;
}

IrqFlags SpinLockAcquire(SpinLock&)
{
    BootSlotHostLockMutex().lock();
    return IrqFlags{0x200u};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
    BootSlotHostLockMutex().unlock();
}

} // namespace duetos::sync
