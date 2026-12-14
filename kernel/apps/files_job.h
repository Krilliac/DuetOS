#pragma once

#include "util/types.h"

/*
 * DuetOS Files: one-job-at-a-time hand-off slot (pure; hosted-testable).
 *
 * Files runs slow volume work (the trash move / restore) on a worker task
 * so the UI never waits on it under CompositorLock. SingleJobSlot holds the
 * one job in flight:
 *   - TryStart / Abort / Finish / Busy are called with the caller's lock
 *     held (CompositorLock in Files); the slot has no lock of its own.
 *   - While Busy(), only the worker reads Current(), without the lock:
 *     nothing writes the job until Finish() (under the lock) clears busy,
 *     and the lock's release / acquire orders the worker's reads before
 *     the next TryStart's writes.
 * A second TryStart while busy is refused (returns false); the caller
 * reports it, nothing queues behind it. Ownership: the slot owns its copy
 * of the job (copied in by value). Non-copyable.
 */

namespace duetos::apps::files
{

template <typename Job> class SingleJobSlot
{
  public:
    constexpr SingleJobSlot() = default;
    SingleJobSlot(const SingleJobSlot&) = delete;
    SingleJobSlot& operator=(const SingleJobSlot&) = delete;

    /// Lock held. Copy `job` in and mark busy; false if a job is in flight.
    bool TryStart(const Job& job)
    {
        if (m_busy)
            return false;
        m_job = job;
        m_busy = true;
        return true;
    }

    /// Lock held. The worker for the just-started job could not be created.
    void Abort() { m_busy = false; }

    /// Lock held. The worker is done with Current().
    void Finish() { m_busy = false; }

    /// Lock held.
    bool Busy() const { return m_busy; }

    /// Worker only, while Busy() (no lock needed, see above).
    const Job& Current() const { return m_job; }

  private:
    Job m_job{};
    bool m_busy = false;
};

} // namespace duetos::apps::files
