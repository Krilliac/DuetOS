#pragma once

#include "net/bluetooth/hci_transport.h"
#include "net/bluetooth/le_conn.h"
#include "util/types.h"

/*
 * DuetOS -- Bluetooth host glue. Connects one HCI transport
 * (net/bluetooth/hci_transport.h: btusb, or a UART controller through
 * net/bluetooth/btuart_link.h) to the pure protocol modules:
 *
 *   HCI events  -> LeConnManager (scan, connect, encryption), SspManager
 *                  (classic pairing answers), ScoManager (sync links)
 *   ACL (LE)    -> L2capMux -> CID 0x0006 SmpSession (pairing / bonding)
 *                           -> CID 0x0004 GattClientSession (HOGP)
 *   HID reports -> keyboard: HID layer boot diff path; mouse:
 *                  drivers::input::MouseInjectPacket; gamepad:
 *                  drivers::input::GamepadConnect / GamepadInjectReport
 *
 * Trust policy (net/bluetooth/bt_host_policy.h): only HID devices with a
 * stored, trusted bond are reconnected automatically; an unknown
 * advertiser is never connected on its own (BtHostConnect / `bt connect`
 * is the only way in). Each link pairs with LE Secure Connections (or
 * re-encrypts with a stored bond) BEFORE GATT discovery. Just Works needs
 * the user's yes (SmpPolicy::confirm_just_works); a link whose bond is
 * neither MITM-authenticated nor user-approved is disconnected, and the
 * HID layer drops input from any link bt_host has not authorized.
 * Passkeys to type and Numeric Comparison codes are written to the
 * kernel log; answers go through BtHostConfirm / BtHostPasskey (shell
 * `bt confirm` / `bt passkey`).
 *
 * Flow control (net/bluetooth/hci_flow.h): HCI commands are released per
 * Num_HCI_Command_Packets credit, and a command whose Command Complete /
 * Status never arrives is abandoned after 2 s (credit restored, waiter
 * failed via a synthesized error Command Status). LE ACL egress honours
 * HCI_LE_Read_Buffer_Size (or the shared HCI_Read_Buffer_Size pool):
 * fragments of the controller's packet length, one buffer credit each,
 * returned by Number Of Completed Packets or a disconnect. A
 * "bt-host-timer" task ticks the SMP 30 s timer and the command watchdog
 * every 250 ms even when the controller is silent.
 *
 * Threading: every entry point (transport RX tasks -- btusb event / ACL
 * pumps or bt-uart-rx -- and API callers) serialises on one sleeping
 * mutex; task context only, never from IRQ context. Bonds are in memory
 * only (no persistent key store).
 */

namespace duetos::net::bluetooth
{

struct BtHostStats
{
    bool attached;
    u32 le_links;
    u32 smp_bonds;
    u32 ssp_bonds;
    u32 bond_conflicts;
    u64 hci_cmds_queued;
    u64 hci_cmds_dropped;
    u64 hci_cmd_timeouts;
    u8 hci_cmd_credits;
    bool acl_configured;
    u32 acl_fragment_bytes;
    u32 acl_credits_free;
    u32 acl_credits_total;
    u64 acl_packets_sent;
    u64 acl_packets_waited;
    u64 acl_pdus_rejected;
    u64 malformed_events;
};

/// Attach `transport` (installs the RX sinks through it), configure the
/// controller (event masks, SSP, SC host support, BD_ADDR read). Scanning
/// starts by itself once a trusted bond has no link. Idempotent for the same transport; a second, different
/// transport is refused (false) while one is attached.
bool BtHostAttach(const BtHciTransport& transport);
/// Detach `transport` if it is the attached one: drop every link, reset
/// protocol and HID authorization state (db:s17:00), clear the RX sinks,
/// and allow the next BtHostAttach (any transport) to configure its
/// controller from scratch.
void BtHostDetach(const BtHciTransport& transport);
bool BtHostStartScan(bool active);
bool BtHostStopScan();
bool BtHostConnect(const LeAddress& peer);
bool BtHostDisconnect(u16 handle);
/// Delete the bond with `peer` (its link, identity or current private
/// address; LE and classic) and end its link, so the device can pair again.
/// The host never replaces a bond by itself: whoever fails to use the stored
/// key may be someone else with a copied address. False if there is no bond.
bool BtHostForget(const LeAddress& peer);
/// Automatic reconnect of bonded, trusted HID devices (default on): the host
/// scans passively while one of them has no link. Never enables connecting to
/// unknown advertisers.
void BtHostSetAutoConnectHid(bool on);
/// Numeric Comparison answer, or Just Works approval, for an LE link; for a
/// classic ACL handle, the classic SSP Just Works approval.
bool BtHostConfirm(u16 handle, bool accept);
/// Passkey answer for an LE link (we input).
bool BtHostPasskey(u16 handle, u32 passkey);
/// Allow a new pairing to replace an existing bond (LE and classic).
void BtHostAllowRepair(bool allow);
BtHostStats BtHostStatsRead();

} // namespace duetos::net::bluetooth
