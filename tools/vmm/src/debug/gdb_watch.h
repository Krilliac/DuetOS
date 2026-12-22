// How the gdb stub looks for ^C while the guest runs. Without Windows types, so
// tests/host can prove it (tests/host/test_vmm_breakpoints.cpp).
#pragma once

#include <mutex>

namespace duetos::vmm::debug
{

// One round. `wait()` blocks until the socket has something to read or a time
// limit is over, and says which; `look()` reads it under `socket`, unless the
// run thread has that. Returns what `wait()` said.
//
// The wait is outside the mutex: the run thread reports a stop under it, and
// std::mutex is not fair. A loop that holds it nearly all the time keeps that
// thread out for minutes.
template <typename Mutex, typename Wait, typename Look> bool WatchOnce(Mutex& socket, Wait&& wait, Look&& look)
{
    if (!wait())
    {
        return false;
    }
    std::unique_lock<Mutex> lk(socket, std::try_to_lock);
    if (lk.owns_lock())
    {
        look();
    }
    return true;
}

} // namespace duetos::vmm::debug
