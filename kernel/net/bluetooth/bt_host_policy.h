#pragma once

#include "net/bluetooth/le_conn.h"
#include "net/bluetooth/smp.h"
#include "util/types.h"

/*
 * DuetOS -- Bluetooth host trust policy (pure, host-testable).
 *
 * An input device (keyboard, mouse, gamepad) can type into the system, so
 * the host never trusts a peer just because it is nearby:
 *
 *   - Auto-connect only RE-connects HID devices that already hold a stored
 *     bond (resolved through IRKs for private addresses). An unknown
 *     advertiser is never connected automatically, whatever it claims to
 *     be; a new device needs an explicit BtHostConnect (shell `bt connect`).
 *   - Input from a link reaches the input subsystem only when the link's
 *     bond is MITM-authenticated (Numeric Comparison / Passkey) or the user
 *     explicitly approved its Just Works pairing (SmpPolicy::
 *     confirm_just_works). bt_host enforces this at the HID delivery point
 *     through BtHidSetRequireAuthorizedInput / BtHidSetLinkAuthorized.
 *
 * Threading: pure functions; the caller supplies the bond store snapshot
 * under its own lock.
 */

namespace duetos::net::bluetooth
{

struct BtAutoConnectPolicy
{
    /// Reconnect bonded HID devices when they advertise. Never applies to
    /// unknown advertisers.
    bool reconnect_bonded_hid;
};

/// Reconnect of bonded HID devices on; nothing else.
BtAutoConnectPolicy BtDefaultAutoConnectPolicy();

/// HID service UUID (0x1812) advertised, or a HID appearance (0x03C0..0x03CF).
bool BtIsHidAdvertiser(const LeScanResult& r);

/// Should the host initiate a connection to this advertiser on its own?
/// True only for a connectable HID advertiser that matches a stored bond.
bool BtShouldAutoConnect(const BtAutoConnectPolicy& p, const LeScanResult& r, const SmpBondStore& store);

/// May input from a link secured with `bond` reach the input subsystem?
/// Null / invalid bonds and unapproved Just Works bonds are untrusted.
bool BtBondTrustedForInput(const SmpBond* bond);

} // namespace duetos::net::bluetooth
