// Closing the lid locks the session, also when a sign-in finishes at that very
// moment. LockForLid is compiled from kernel/env/power_actions.cpp; the login
// gate, the session and the compositor lock are fakes.
//
// A sign-in runs under the compositor lock from the password check to the
// lowered gate (kbd-reader and mouse-reader, boot_tasks.cpp). The other task
// can therefore finish it whenever the lid code does not hold that lock.

#include "host_test_helper.h"

#include "util/types.h"

using duetos::u32;

namespace
{
bool g_authenticated = false;
bool g_gate_up = false;
bool g_signin_running = false; // finishes as soon as the lock is free
bool g_lock_held = false;
u32 g_lock_calls = 0;

void OtherTaskRuns()
{
    if (!g_signin_running || g_lock_held)
        return;
    g_signin_running = false;
    g_authenticated = true;
    g_gate_up = false;
}
} // namespace

namespace duetos::core
{
bool AuthIsAuthenticated()
{
    const bool r = g_authenticated;
    OtherTaskRuns();
    return r;
}
bool LoginIsActive()
{
    const bool r = g_gate_up;
    OtherTaskRuns();
    return r;
}
void LoginLock()
{
    EXPECT_TRUE(g_lock_held); // it repaints
    ++g_lock_calls;
    g_gate_up = true;
}
} // namespace duetos::core

namespace duetos::drivers::video
{
void CompositorLock()
{
    OtherTaskRuns(); // it has the lock; we wait until it is done
    EXPECT_FALSE(g_lock_held);
    g_lock_held = true;
}
void CompositorUnlock()
{
    g_lock_held = false;
    OtherTaskRuns();
}
} // namespace duetos::drivers::video

namespace duetos::env
{
namespace
{
#include "ll_lock_for_lid.inc"
}
} // namespace duetos::env

namespace
{

void Scene(bool authenticated, bool gate_up, bool signin_running)
{
    g_authenticated = authenticated;
    g_gate_up = gate_up;
    g_signin_running = signin_running;
    g_lock_calls = 0;
}

} // namespace

int main()
{
    using duetos::env::LockForLid;

    // A signed-in desktop.
    Scene(true, false, false);
    EXPECT_TRUE(LockForLid());
    EXPECT_TRUE(g_gate_up);
    EXPECT_EQ(g_lock_calls, 1u);

    // Already locked: not locked twice.
    Scene(true, true, false);
    EXPECT_TRUE(LockForLid());
    EXPECT_EQ(g_lock_calls, 0u);

    // Sign-in on screen, nobody in the middle of it.
    Scene(false, true, false);
    EXPECT_TRUE(LockForLid());
    EXPECT_EQ(g_lock_calls, 0u);

    // Lab autologin=1: no session and no gate, nothing to lock.
    Scene(false, false, false);
    EXPECT_FALSE(LockForLid());
    EXPECT_FALSE(g_gate_up);
    EXPECT_EQ(g_lock_calls, 0u);

    // First sign-in, and unlocking a locked session, finish while the lid closes.
    for (u32 was_locked = 0; was_locked < 2u; ++was_locked)
    {
        Scene(was_locked != 0u, true, true);
        EXPECT_TRUE(LockForLid());
        EXPECT_TRUE(g_authenticated);
        EXPECT_TRUE(g_gate_up);
        EXPECT_FALSE(g_lock_held);
    }
    return ::duetos_host_test::finish_main("lid_lock");
}
