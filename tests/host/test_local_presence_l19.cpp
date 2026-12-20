// test_local_presence_l19.cpp: the physical-presence verdict for `tpm baseline reseal confirm` and
// `update floor-reset confirm` (kernel/security/local_presence.h). Owner decision 4: a local console
// keypress, never COM1 or drsh. The drsh desktop channel injects key events into the local ring, so a
// remote-tagged key in the password prompt, or an open desktop channel, must refuse the command.

#include "host_test_helper.h"

#include "security/local_presence.h"

namespace
{

namespace sec = duetos::security;

void TestVerdicts()
{
    // Hardware keyboard, no drsh desktop: present.
    EXPECT_EQ(sec::DecidePresence(true, false, false), sec::PresenceVerdict::Present);

    // COM1 / drsh shell line: never present, whatever else is true.
    EXPECT_EQ(sec::DecidePresence(false, false, false), sec::PresenceVerdict::NotLocalChannel);
    EXPECT_EQ(sec::DecidePresence(false, true, true), sec::PresenceVerdict::NotLocalChannel);

    // A drsh desktop channel is open: its keys land in the local ring, so refuse even when the
    // prompt saw no tagged key.
    EXPECT_EQ(sec::DecidePresence(true, true, false), sec::PresenceVerdict::RemoteDesktopOpen);

    // The injected-source refusal: any remote-tagged key in the prompt refuses.
    EXPECT_EQ(sec::DecidePresence(true, false, true), sec::PresenceVerdict::RemoteKeystroke);
    EXPECT_EQ(sec::DecidePresence(true, true, true), sec::PresenceVerdict::RemoteDesktopOpen);

    // Only Present lets the command proceed.
    EXPECT_NE(sec::DecidePresence(true, false, true), sec::PresenceVerdict::Present);
    EXPECT_NE(sec::DecidePresence(true, true, false), sec::PresenceVerdict::Present);
    EXPECT_NE(sec::DecidePresence(false, false, false), sec::PresenceVerdict::Present);
}

} // namespace

int main()
{
    TestVerdicts();
    return duetos_host_test::finish_main("local_presence_l19");
}
