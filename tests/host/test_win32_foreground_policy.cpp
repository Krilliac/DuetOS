#include "subsystems/win32/foreground_policy.h"

#include <cstdio>

using duetos::subsystems::win32::ForegroundActivationAllowed;

static int g_failures = 0;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                                                   \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

int main()
{
    // A background process with no input cap and no grant is refused.
    CHECK(!ForegroundActivationAllowed(false, false, false));
    // Each single right is enough.
    CHECK(ForegroundActivationAllowed(true, false, false));
    CHECK(ForegroundActivationAllowed(false, true, false));
    CHECK(ForegroundActivationAllowed(false, false, true));
    CHECK(ForegroundActivationAllowed(true, true, true));
    static_assert(!ForegroundActivationAllowed(false, false, false));
    static_assert(ForegroundActivationAllowed(false, false, true));
    // A banked grant is void once user input moved the epoch (mint, keystroke, spend refuses).
    using duetos::subsystems::win32::ForegroundGrantFresh;
    CHECK(ForegroundGrantFresh(7, 7));
    CHECK(!ForegroundGrantFresh(7, 8));
    CHECK(!ForegroundGrantFresh(0, 1));
    static_assert(ForegroundGrantFresh(3, 3) && !ForegroundGrantFresh(3, 4));
    // Keyboard launch: press bumps the epoch, the launcher mints at that epoch,
    // the same key's release (and a modifier-only / wake event) must not void it.
    using duetos::subsystems::win32::KeyEventVoidsForegroundGrant;
    {
        unsigned long long epoch = 5;
        struct Ev
        {
            bool is_release;
            bool has_key;
        };
        auto feed = [&](Ev e)
        {
            if (KeyEventVoidsForegroundGrant(e.is_release, e.has_key))
                ++epoch;
        };
        feed({false, true});                        // Enter press
        const unsigned long long minted = epoch;    // ProcessCreate mints here
        feed({true, true});                         // Enter release
        feed({false, false});                       // modifier-only transition / broker wake
        CHECK(ForegroundGrantFresh(minted, epoch)); // the spend succeeds
        feed({false, true});                        // a later real press voids it
        CHECK(!ForegroundGrantFresh(minted, epoch));
    }
    if (g_failures == 0)
        std::printf("test_win32_foreground_policy: PASS\n");
    return g_failures == 0 ? 0 : 1;
}
