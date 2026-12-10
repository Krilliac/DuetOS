#pragma once

#include "arch/aarch64/hw/hw.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 spinlocks for the hardware layer.
 *
 * SpinLock: FIFO ticket lock. Lock() takes a ticket with a relaxed
 * fetch-add and spins (YIELD hint) until the owner counter reaches it with
 * acquire ordering; Unlock() publishes owner + 1 with release ordering, so
 * everything written inside the critical section is visible to the next
 * holder. Built with -mno-outline-atomics, so the fetch-add is an inline
 * LDXR/STXR loop (ARMv8.0) - no runtime helper. Not recursive; the holder
 * must not sleep or reschedule.
 *
 * IrqSpinLock: SpinLock + PSTATE.I save/restore. LockIrqSave() masks IRQs
 * on this CPU *before* taking the ticket (an IRQ handler on the same CPU
 * taking the same lock cannot deadlock against the holder) and returns the
 * previous DAIF; UnlockIrqRestore(daif) releases, then restores DAIF, so a
 * section entered with IRQs already masked leaves them masked.
 *
 * Ownership: lock objects are plain data (constexpr-constructible, usable
 * as zero-initialised globals before any constructor runs). Thread
 * affinity: any CPU, any context. Hot path: one exclusive RMW + one
 * acquire load uncontended, one release store to unlock, no allocation.
 */

namespace duetos::arch::aarch64::hw
{

class SpinLock
{
  public:
    constexpr SpinLock() = default;
    SpinLock(const SpinLock&) = delete;
    SpinLock& operator=(const SpinLock&) = delete;
    SpinLock(SpinLock&&) = delete;
    SpinLock& operator=(SpinLock&&) = delete;

    void Lock()
    {
        const u32 ticket = __atomic_fetch_add(&m_next, 1u, __ATOMIC_RELAXED);
        while (__atomic_load_n(&m_owner, __ATOMIC_ACQUIRE) != ticket)
        {
            asm volatile("yield" ::: "memory");
        }
    }

    bool TryLock()
    {
        u32 owner = __atomic_load_n(&m_owner, __ATOMIC_RELAXED);
        u32 expected = owner;
        // Only take a ticket when it would be served immediately.
        return __atomic_compare_exchange_n(&m_next, &expected, owner + 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
    }

    void Unlock()
    {
        const u32 owner = __atomic_load_n(&m_owner, __ATOMIC_RELAXED);
        __atomic_store_n(&m_owner, owner + 1u, __ATOMIC_RELEASE);
    }

    bool IsLocked() const
    {
        return __atomic_load_n(&m_owner, __ATOMIC_RELAXED) != __atomic_load_n(&m_next, __ATOMIC_RELAXED);
    }

  private:
    u32 m_next = 0;
    u32 m_owner = 0;
};

class IrqSpinLock
{
  public:
    constexpr IrqSpinLock() = default;
    IrqSpinLock(const IrqSpinLock&) = delete;
    IrqSpinLock& operator=(const IrqSpinLock&) = delete;
    IrqSpinLock(IrqSpinLock&&) = delete;
    IrqSpinLock& operator=(IrqSpinLock&&) = delete;

    /// Mask IRQs, take the lock; returns the DAIF to hand back to
    /// UnlockIrqRestore.
    [[nodiscard]] u64 LockIrqSave()
    {
        const u64 daif = IrqSaveDisable();
        m_lock.Lock();
        return daif;
    }

    void UnlockIrqRestore(u64 daif)
    {
        m_lock.Unlock();
        IrqRestore(daif);
    }

    /// Raw variants for callers that already run with IRQs masked (IRQ
    /// handlers, the scheduler's switch path).
    void LockNoIrq() { m_lock.Lock(); }
    void UnlockNoIrq() { m_lock.Unlock(); }
    bool IsLocked() const { return m_lock.IsLocked(); }

  private:
    SpinLock m_lock;
};

/// RAII holder for an IrqSpinLock. Not movable: the saved DAIF belongs to
/// the frame that took the lock.
class IrqSpinGuard
{
  public:
    explicit IrqSpinGuard(IrqSpinLock& lock) : m_lock(lock), m_daif(lock.LockIrqSave()) {}
    ~IrqSpinGuard() { m_lock.UnlockIrqRestore(m_daif); }
    IrqSpinGuard(const IrqSpinGuard&) = delete;
    IrqSpinGuard& operator=(const IrqSpinGuard&) = delete;
    IrqSpinGuard(IrqSpinGuard&&) = delete;
    IrqSpinGuard& operator=(IrqSpinGuard&&) = delete;

  private:
    IrqSpinLock& m_lock;
    u64 m_daif;
};

} // namespace duetos::arch::aarch64::hw
