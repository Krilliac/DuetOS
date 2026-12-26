#pragma once

#include "proc/path_grants.h"
#include "util/types.h"

/*
 * DuetOS - what an app the user starts may reach on disk.
 *
 * Every launcher of user-chosen programs (Files, the Start menu's /APPS
 * shortcuts, the shell's PEEXEC) spawns with CapSetUserLaunch() in
 * RamfsSandboxRoot() and passes UserLaunchPrepareChild as its
 * SpawnPrepareCallback, so one place decides the grants (proc/path_grants.h):
 *
 *   - the folder the program was started from, read-only
 *     (PathGrantAppFolderAccess lists the folders that are never granted);
 *   - /APPDATA/<32 hex>, read and write, made on first launch. The name is
 *     SHA-256 over the account and the program's path, so another program or
 *     another account gets another folder, and neither name can steer it. No
 *     account, no folder. The grant ends when another account signs in at the
 *     desktop (PathGrantsCurrent), a few seconds before the program does.
 *
 * The child also gets the number of the desktop's turn, so that it is ended
 * when its user leaves (proc/desktop_turn.h). The launcher fills it in
 * (DesktopUserLaunchInit, ShellUserLaunchInit), not UserLaunchContextInit.
 *
 * For a PE it also sets the current directory to the program's folder and the
 * module path to the program's real X:\ path, so relative names and
 * GetModuleFileName find the files beside the program.
 *
 * Context: task context (UserLaunchContextInit reads and writes FAT32; the
 * desktop launchers call it where they call the spawn itself, with the
 * compositor lock held). The context is caller-owned and only borrowed by the
 * synchronous spawn.
 */

namespace duetos::core
{

struct Process;

enum class UserLaunchImage : u8
{
    Pe,
    Elf,
};

struct UserLaunchContext
{
    PathGrantTable grants;
    UserLaunchImage image;
    u64 desktop_turn;      ///< DesktopTurnNow() read before the account's name (proc/desktop_turn.h); 0 = nobody's
    char cwd[128];         ///< "X:\DIR", empty = leave the default
    char module_path[256]; ///< "X:\DIR\APP.EXE", empty = leave the default
};

/// Work out the grants for the program at `path` (relative to FAT32 volume
/// `volume`, leading '/' optional) started by account `user` (null or empty =
/// nobody signed in) and make its data folder. `mount_incarnation` is the
/// mount the launcher found the program on (its DirEntry's): when the slot
/// holds another volume by now, nothing is granted and nothing is made.
/// Never fails: whatever cannot be granted is left out, and the app then
/// runs with less.
void UserLaunchContextInit(UserLaunchContext* context, UserLaunchImage image, const char* user, u32 volume,
                           const char* path, u64 mount_incarnation);

/// SpawnPrepareCallback; `context` is a UserLaunchContext. False, and no
/// program, when the child cannot take the grants because it is not a fresh
/// sandboxed process: it would run with folders meant for another one.
bool UserLaunchPrepareChild(Process* child, void* context);

} // namespace duetos::core
