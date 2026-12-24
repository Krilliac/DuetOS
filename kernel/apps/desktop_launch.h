#pragma once

#include "apps/user_scope.h"
#include "proc/desktop_turn.h"
#include "proc/user_launch.h"
#include "security/auth.h"

namespace duetos::apps
{

/// The launch grants of a program started at the desktop (Files, the Start
/// menu's /APPS shortcuts) from volume 0: its own folder, and the data folder
/// of the account whose Local session is open. The shell's counterpart is
/// ShellUserLaunchInit. Arguments as for UserLaunchContextInit; task context.
inline void DesktopUserLaunchInit(core::UserLaunchContext* launch, core::UserLaunchImage image, const char* path,
                                  u64 mount_incarnation)
{
    // Read before the name: `su` in the Terminal takes no compositor lock, and
    // a grant for an account that left in between must not count as current,
    // and the program must not count as the next one's.
    const u64 turn = core::DesktopTurnNow();
    const u64 epoch = core::PathGrantEpochNow();
    char user[core::kAuthNameMax] = {};
    (void)user_scope::DesktopSessionUser(user, sizeof(user));
    core::UserLaunchContextInit(launch, image, user, 0, path, mount_incarnation);
    launch->grants.epoch = epoch;
    launch->desktop_turn = turn;
}

} // namespace duetos::apps
