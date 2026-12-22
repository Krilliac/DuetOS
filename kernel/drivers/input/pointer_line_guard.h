#pragma once

#include "drivers/input/input_source.h"
#include "util/types.h"

/*
 * DuetOS - pointer button state per input line.
 *
 * The desktop has one pointer but two input lines (InputSource::Local: the
 * machine's own devices; InputSource::Remote: the drsh desktop channel), and
 * each line carries its own authority. A click is two packets (press, then
 * release), and the release is what runs most actions (AppButton fires
 * on_click on MouseUp). With one shared button state a Remote press followed
 * by a Local packet with no buttons looked like a release on the Local line,
 * so the action ran with the local console's authority.
 *
 * Rule enforced here: a consumer of the button mask never sees a held button
 * change on a line other than the one that pressed it. When the other line's
 * packet arrives while a press is held, the press is first released by a
 * synthetic packet on the Remote line (the lower authority of the two), and
 * only then is the new packet delivered. The local console has priority:
 * while it really holds a button, Remote packets are dropped.
 *
 * Pure state, no allocation, no locks. Thread affinity: the mouse reader
 * task owns its PointerLineArbiter; nothing else reads or writes it.
 */

namespace duetos::drivers::input
{

/// One consumer's view of the button mask: what it last saw, and which line
/// delivered the press (the 0 -> non-zero transition).
struct PointerLineGuard
{
    u8 mask = 0;
    InputSource press_line = InputSource::Local;

    constexpr bool Held() const { return mask != 0; }

    /// True when `source` must not deliver to this consumer yet: it still
    /// holds a press from the other line.
    constexpr bool NeedsCancel(InputSource source) const { return mask != 0 && press_line != source; }

    /// Record a delivery. Callers deliver across lines only to cancel (a zero
    /// mask on the Remote line); any other cross-line delivery downgrades the
    /// press to Remote so its release can never count as Local.
    constexpr void Deliver(InputSource source, u8 new_mask)
    {
        if (mask == 0 && new_mask != 0)
        {
            press_line = source;
        }
        else if (mask != 0 && press_line != source)
        {
            press_line = InputSource::Remote;
        }
        mask = new_mask;
    }
};

enum class PointerStepAction : u8
{
    Deliver,     // dispatch the packet with PointerStep::buttons
    Drop,        // discard the packet
    CancelFirst, // dispatch a zero-button Remote packet first, then this packet
};

struct PointerStep
{
    PointerStepAction action;
    u8 buttons;
};

/// Decides, per packet, what the mouse reader may dispatch.
///
/// `desktop` follows the packets that reach the reader's edge detection;
/// `apps` follows the packets handed to the widget table and the per-app
/// *MouseInput handlers, which see only some of them (not while a drag, an
/// overlay or the login gate takes the pointer) and keep their own pressed
/// state. The reader records deliveries with `desktop.Deliver` /
/// `apps.Deliver`; Step only reads them.
struct PointerLineArbiter
{
    PointerLineGuard desktop;
    PointerLineGuard apps;
    u8 local_raw = 0;            // latest button mask the Local line reported
    u8 remote_raw = 0;           // latest button mask the Remote line reported
    bool remote_latched = false; // Remote buttons ignored until it reports none

    /// The buttons of a packet that `apps` may see. A consumer takes a button
    /// it has not seen down for a new press, whenever it is told. So a button
    /// counts for the apps when it goes down with this very packet or when they
    /// already hold it. One that went down while a dialog, a menu or a drag had
    /// the pointer stays up for them until it is pressed again. Ask before
    /// desktop.Deliver records the packet.
    constexpr u8 AppsButtons(u8 buttons) const
    {
        return static_cast<u8>(buttons & (apps.mask | static_cast<u8>(~desktop.mask)));
    }

    constexpr PointerStep Step(InputSource source, u8 raw_buttons)
    {
        if (source == InputSource::Local)
        {
            local_raw = raw_buttons;
        }
        else
        {
            remote_raw = raw_buttons;
            if (raw_buttons == 0)
            {
                remote_latched = false;
            }
        }

        // The local console really holds a button: it keeps the pointer.
        if (source == InputSource::Remote && desktop.Held() && desktop.press_line == InputSource::Local &&
            local_raw != 0)
        {
            return PointerStep{PointerStepAction::Drop, 0};
        }

        if (desktop.NeedsCancel(source) || apps.NeedsCancel(source))
        {
            // A Local packet ends a Remote press. The Remote client may still
            // hold its button down; that stale mask must not press again.
            if (source == InputSource::Local && remote_raw != 0)
            {
                remote_latched = true;
            }
            return PointerStep{PointerStepAction::CancelFirst, 0};
        }

        const u8 buttons = (source == InputSource::Remote && remote_latched) ? static_cast<u8>(0) : raw_buttons;
        return PointerStep{PointerStepAction::Deliver, buttons};
    }
};

/// A packet held back while its line's cancel packet is dispatched.
template <typename PacketT> struct DeferredPointerPacket
{
    bool valid = false;
    PacketT pkt{};
};

/// Next packet for the mouse reader to dispatch.
///
/// Returns false when the packet was dropped (the caller reads again).
/// Otherwise `out` is the packet to dispatch and `*synthetic_cancel` tells
/// whether it is the zero-button Remote cancel packet; the packet that caused
/// it then waits in `deferred` and is returned, unchanged, by the next call.
/// A caller that cannot dispatch a cancel packet (its Remote bind failed, or
/// the display is not the desktop) must clear `deferred.valid`: the held
/// packet is then dropped too, never delivered against the uncancelled press.
/// `acquire()` blocks for and returns one packet.
template <typename PacketT, typename AcquireFn>
bool AcquireArbitratedPacket(PointerLineArbiter& arb, DeferredPointerPacket<PacketT>& deferred, AcquireFn acquire,
                             PacketT& out, bool* synthetic_cancel)
{
    *synthetic_cancel = false;
    if (deferred.valid)
    {
        // Already arbitrated: its cancel packet was dispatched just before.
        out = deferred.pkt;
        deferred.valid = false;
        return true;
    }
    PacketT p = acquire();
    const PointerStep step = arb.Step(p.source, p.buttons);
    switch (step.action)
    {
    case PointerStepAction::Drop:
        return false;
    case PointerStepAction::CancelFirst:
    {
        deferred.pkt = p;
        deferred.valid = true;
        PacketT cancel{};
        cancel.buttons = 0;
        cancel.source = InputSource::Remote;
        out = cancel;
        *synthetic_cancel = true;
        return true;
    }
    case PointerStepAction::Deliver:
        break;
    }
    p.buttons = step.buttons;
    out = p;
    return true;
}

} // namespace duetos::drivers::input
