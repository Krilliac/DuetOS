#pragma once

#include "util/types.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

namespace duetos::sync
{
#if defined(DUETOS_HOST_SPIN_HOOK)
// Defined by the test: called with +1 after every acquire and -1 after every release, so that it can act between two
// critical sections.
void HostSpinHook(int held);
#endif
// Field-for-field mirror of kernel/sync/spinlock.h's SpinLock.
//
// It is a TICKET lock — (next_ticket, now_serving) free iff equal — and
// callers brace-initialise it with DESIGNATED initialisers naming those
// fields (e.g. kernel/net/socket.cpp's g_socket_lock). This shim used to
// declare a single `locked` word, so any fuzzed TU that named the real
// fields failed to compile with "field designator does not refer to any
// field". The names must track the kernel struct, not merely the size.
struct SpinLock
{
    volatile u32 next_ticket;
    volatile u32 now_serving;
    volatile u32 owner_cpu;
    u16 class_id;
};
struct IrqFlags
{
    u64 rflags;
};
inline IrqFlags SpinLockAcquire(SpinLock& lock)
{
#if defined(DUETOS_HOST_TEST)
    // Hosted whole-TU tests are multithreaded. Use the mirrored ticket words
    // as real atomics so their production critical sections remain serialized
    // and ThreadSanitizer can observe the acquire/release edge. The fuzz
    // harnesses define DUETOS_HOST_TEST too (tests/fuzz/Makefile) and get the
    // same lock; without the macro this is a no-op for one thread.
#if defined(_MSC_VER) && !defined(__clang__)
    static_assert(sizeof(lock.next_ticket) == sizeof(long), "SpinLock ticket width");
    const u32 ticket =
        static_cast<u32>(_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(&lock.next_ticket), 1L));
    while (static_cast<u32>(_InterlockedCompareExchange(reinterpret_cast<volatile long*>(&lock.now_serving), 0L, 0L)) !=
           ticket)
    {
    }
#else
    const u32 ticket = __atomic_fetch_add(&lock.next_ticket, 1u, __ATOMIC_RELAXED);
    while (__atomic_load_n(&lock.now_serving, __ATOMIC_ACQUIRE) != ticket)
    {
    }
#endif
#else
    (void)lock;
#endif
#if defined(DUETOS_HOST_SPIN_HOOK)
    HostSpinHook(1);
#endif
    return IrqFlags{0};
}
#if defined(DUETOS_HOST_TEST)
// A test may run code after every release: that is where another CPU gets in.
inline void (*g_host_after_release)() = nullptr;
#endif
inline void SpinLockRelease(SpinLock& lock, IrqFlags)
{
#if defined(DUETOS_HOST_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
    (void)_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(&lock.now_serving), 1L);
#else
    (void)__atomic_fetch_add(&lock.now_serving, 1u, __ATOMIC_RELEASE);
#endif
    if (g_host_after_release != nullptr)
        g_host_after_release();
#if defined(DUETOS_HOST_SPIN_HOOK)
    HostSpinHook(-1);
#endif
#else
    (void)lock;
#endif
}

// RAII guard mirroring kernel/sync/spinlock.h. Fuzzed TUs that use the
// guard form (kernel/net/socket.cpp, kernel/subsystems/win32/section.cpp)
// link against THIS header, not the kernel one -- the fuzz Makefile puts
// `-I host_shim` ahead of `-I kernel` -- so anything the kernel header
// exposes and a fuzzed TU calls must be mirrored here or the build dies
// with "no member named 'SpinLockGuard'".
//
// LibFuzzer remains single-threaded and uses the no-op path. Hosted whole-TU
// tests define DUETOS_HOST_TEST and receive the real ticket-lock path above.
class SpinLockGuard
{
  public:
    explicit SpinLockGuard(SpinLock& lock) : m_lock(&lock), m_flags(SpinLockAcquire(lock)) {}
    ~SpinLockGuard() { SpinLockRelease(*m_lock, m_flags); }
    SpinLockGuard(const SpinLockGuard&) = delete;
    SpinLockGuard& operator=(const SpinLockGuard&) = delete;

  private:
    SpinLock* m_lock;
    IrqFlags m_flags;
};
} // namespace duetos::sync
