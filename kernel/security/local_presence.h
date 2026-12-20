#pragma once

#include "util/types.h"

/*
 * DuetOS - physical-presence verdict for owner-authority shell commands
 * (`tpm baseline reseal confirm`, `update floor-reset confirm`).
 *
 * Owner decision 4: re-sealing needs the admin password AND physical presence,
 * "a local console keypress, never COM1 or drsh". A drsh desktop client injects
 * key events into the same ring as the hardware keyboard, and lines typed into
 * the desktop terminal run on unbound tasks (channel Local), so the line channel
 * alone proves nothing. The verdict therefore also requires that:
 *   - no drsh desktop channel is open, and
 *   - no key event of the password prompt carried the remote source tag
 *     (drivers/input/ps2kbd.h kKeySourceRemote, set by the drsh desktop channel and by
 *     the virtio-console RX worker: a host-side chardev is not a local keyboard).
 *
 * Pure logic, host-tested (tests/host/test_local_presence_l19.cpp).
 */

namespace duetos::security
{

enum class PresenceVerdict : u8
{
    Present = 0,
    NotLocalChannel = 1,   // the line came from COM1 or a drsh shell channel
    RemoteDesktopOpen = 2, // a drsh desktop channel is open: its keys are indistinguishable at the line level
    RemoteKeystroke = 3,   // a prompt key carried the remote source tag
};

constexpr PresenceVerdict DecidePresence(bool line_channel_local, bool remote_desktop_open, bool remote_key_seen)
{
    if (!line_channel_local)
        return PresenceVerdict::NotLocalChannel;
    if (remote_desktop_open)
        return PresenceVerdict::RemoteDesktopOpen;
    if (remote_key_seen)
        return PresenceVerdict::RemoteKeystroke;
    return PresenceVerdict::Present;
}

} // namespace duetos::security
