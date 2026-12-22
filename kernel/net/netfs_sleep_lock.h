#pragma once

#include "util/types.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#include <atomic>
#include <thread>
#else
#include "sync/adaptive_mutex.h"
#endif

/*
 * DuetOS - sleeping locks for the network-filesystem clients (SMB2, NFSv3).
 *
 * A mount slot's session state and wire buffer are used across transport I/O,
 * which blocks, so the guard must be a sleeping lock rather than a spinlock.
 *
 * Kernel: backed by sync::AdaptiveMutex (sched::Mutex FIFO hand-off). Task
 * context only: never from IRQ context or with preemption disabled, and never
 * while holding a SpinLock. Before SchedInit the single BSP has no contender
 * and AdaptiveMutex Lock/Unlock are no-ops; a pair must not straddle SchedInit.
 *
 * Host tests: a test-and-set flag that yields the thread while contended, so
 * a waiter does not spin a core while the holder is parked in a fake transport.
 *
 * Zero-initialization is complete initialization. Not recursive; use
 * NetfsTaggedLock where a holder may legitimately re-enter.
 */

namespace duetos::net
{

struct NetfsSleepLock
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    std::atomic<bool> held{false};
#else
    sync::AdaptiveMutex mutex{};
#endif
};

inline void NetfsSleepLockAcquire(NetfsSleepLock& lock)
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    while (lock.held.exchange(true, std::memory_order_acquire))
    {
        std::this_thread::yield();
    }
#else
    sync::AdaptiveMutexLock(lock.mutex);
#endif
}

inline void NetfsSleepLockRelease(NetfsSleepLock& lock)
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    lock.held.store(false, std::memory_order_release);
#else
    sync::AdaptiveMutexUnlock(lock.mutex);
#endif
}

/// A flag one task sets and another polls without a common lock.
struct NetfsFlag
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    std::atomic<bool> value{false};
    // Copyable like the kernel's plain bool, so a struct that holds one can be
    // reset by assignment.
    NetfsFlag() = default;
    NetfsFlag(const NetfsFlag& other) : value(other.value.load()) {}
    NetfsFlag& operator=(const NetfsFlag& other)
    {
        value.store(other.value.load());
        return *this;
    }
#else
    bool value = false;
#endif
};

inline bool NetfsFlagGet(const NetfsFlag& flag)
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    return flag.value.load(std::memory_order_acquire);
#else
    return __atomic_load_n(&flag.value, __ATOMIC_ACQUIRE);
#endif
}

inline void NetfsFlagSet(NetfsFlag& flag, bool value)
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    flag.value.store(value, std::memory_order_release);
#else
    __atomic_store_n(&flag.value, value, __ATOMIC_RELEASE);
#endif
}

/// Sleeping lock that the current holder may re-enter with the same tag (an
/// SMB2 client pointer). Different tags wait. `depth` is touched only by the
/// holder. Two threads driving the SAME tag at once is a caller bug (a client
/// object is single-threaded) and is not detected.
struct NetfsTaggedLock
{
    NetfsSleepLock lock{};
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    std::atomic<const void*> owner{nullptr};
#else
    const void* owner = nullptr;
#endif
    u32 depth = 0u;
};

inline const void* NetfsTaggedLockOwner(const NetfsTaggedLock& lock)
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    return lock.owner.load(std::memory_order_acquire);
#else
    return __atomic_load_n(&lock.owner, __ATOMIC_ACQUIRE);
#endif
}

inline void NetfsTaggedLockSetOwner(NetfsTaggedLock& lock, const void* tag)
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    lock.owner.store(tag, std::memory_order_release);
#else
    __atomic_store_n(&lock.owner, tag, __ATOMIC_RELEASE);
#endif
}

inline void NetfsTaggedLockAcquire(NetfsTaggedLock& lock, const void* tag)
{
    if (tag != nullptr && NetfsTaggedLockOwner(lock) == tag)
    {
        ++lock.depth;
        return;
    }
    NetfsSleepLockAcquire(lock.lock);
    NetfsTaggedLockSetOwner(lock, tag);
    lock.depth = 1u;
}

inline void NetfsTaggedLockRelease(NetfsTaggedLock& lock)
{
    if (lock.depth == 0u)
    {
        return;
    }
    if (--lock.depth == 0u)
    {
        NetfsTaggedLockSetOwner(lock, nullptr);
        NetfsSleepLockRelease(lock.lock);
    }
}

} // namespace duetos::net
