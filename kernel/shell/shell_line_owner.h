#pragma once

#include "util/types.h"

/*
 * DuetOS - kernel shell: ownership of env / alias slots (opus-sec-authz:1).
 *
 * The shell env and alias tables change what a LATER line executes (aliases
 * expand before the verb is matched, $VAR is substituted into argv). A slot
 * therefore records who wrote it, and a line only sees / changes the slots
 * its own authority may:
 *   - System slots: written by the one-shot boot seed window (/etc/profile,
 *     boot self-tests). Visible to every line.
 *   - Session slots: written by the line that owns the active session
 *     (AuthSnapshotOwnedByLine). Visible ONLY to that same console and that
 *     same session generation. A COM1 or drsh line can never plant a slot a
 *     Local admin line later expands, and a new login / su / role change
 *     (new generation) hides every earlier session slot at once.
 *   - None: never visible, never written (the write was refused).
 *
 * Pure and header-only so the hosted tests pin it
 * (tests/host/test_shell_line_owner.cpp). Channels are passed as the raw
 * u8 of duetos::core::AuthChannel so this header needs no auth.h.
 *
 * Owner word (one u64 so a reader can never pair one writer's channel with
 * another's generation):
 *   0                                   none
 *   2                                   system seed
 *   (generation << 3) | (channel << 1) | 1   session slot
 * generation < 2^61 for any real boot (one increment per session write).
 *
 * Context: pure, no state; callable from any context.
 */

namespace duetos::core::shell::internal
{

inline constexpr u64 kShellOwnerNone = 0;
inline constexpr u64 kShellOwnerSystem = 2;

constexpr u64 ShellSessionOwnerWord(u64 generation, u8 channel)
{
    return (generation << 3) | (static_cast<u64>(channel & 3u) << 1) | 1u;
}

constexpr bool ShellOwnerIsSession(u64 owner)
{
    return (owner & 1u) != 0;
}

constexpr u8 ShellOwnerChannel(u64 owner)
{
    return static_cast<u8>((owner >> 1) & 3u);
}

constexpr u64 ShellOwnerGeneration(u64 owner)
{
    return owner >> 3;
}

/// Owner a write from this line is stamped with; kShellOwnerNone = refuse.
/// System seeds only while the one-shot boot window is open and the line is
/// Local: after boot a no-session line (deleted session user, lock fallback,
/// injected desktop keys) must not plant config every later session sees.
constexpr u64 ShellLineWriteOwner(bool seed_window_open, bool line_is_local, bool session_active,
                                  bool line_owns_session, u64 generation, u8 channel)
{
    if (seed_window_open && line_is_local)
    {
        return kShellOwnerSystem;
    }
    if (session_active && line_owns_session)
    {
        return ShellSessionOwnerWord(generation, channel);
    }
    return kShellOwnerNone;
}

/// May the line read this slot? `line_owns_session` is
/// AuthSnapshotOwnedByLine(session, line); `session_generation` is the
/// session snapshot's generation; `line_channel` the line's channel.
constexpr bool ShellConfigSlotVisible(u64 owner, bool line_owns_session, u64 session_generation, u8 line_channel)
{
    if (owner == kShellOwnerNone)
    {
        return false;
    }
    if (owner == kShellOwnerSystem)
    {
        return true;
    }
    return line_owns_session && ShellOwnerChannel(owner) == line_channel &&
           ShellOwnerGeneration(owner) == session_generation;
}

/// A session slot whose session is gone (none open, or a newer generation):
/// invisible to everyone, so its bytes can be zeroed.
constexpr bool ShellOwnerIsStale(u64 owner, bool session_active, u64 session_generation)
{
    return ShellOwnerIsSession(owner) && !(session_active && ShellOwnerGeneration(owner) == session_generation);
}

} // namespace duetos::core::shell::internal
