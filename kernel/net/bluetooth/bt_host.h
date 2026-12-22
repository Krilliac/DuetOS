#pragma once

#include "net/bluetooth/hci_transport.h"
#include "net/bluetooth/le_conn.h"
#include "net/bluetooth/smp.h"
#include "util/types.h"

/*
 * DuetOS -- Bluetooth host glue. Connects one HCI transport
 * (net/bluetooth/hci_transport.h: btusb, or a UART controller through
 * net/bluetooth/btuart_link.h) to the pure protocol modules:
 *
 *   HCI events  -> LeConnManager (scan, connect, encryption), SspManager
 *                  (classic pairing answers), ScoManager (sync links)
 *   ACL (LE)    -> L2capMux -> CID 0x0006 SmpSession (pairing / bonding)
 *                           -> CID 0x0004 GattClientSession (HOGP), and a
 *                              read-only GattServerTable for the peer's requests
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

/// How long BtHostStartDiscovery looks for devices.
inline constexpr u64 kBtHostDiscoveryMs = 30000u;

/// One device heard while scanning. `name` comes from a stranger's radio:
/// printable ASCII only (LeParseAdvData), possibly empty, never trustworthy.
struct BtHostNearbyDevice
{
    LeAddress addr;
    char name[kLeMaxNameBytes + 1u];
    i8 rssi;
    bool input_device; // HID service or HID appearance
    bool connectable;
    bool bonded;
    bool connected;
};

/// What a pairing link waits for the user to do.
enum class BtHostWaiting : u8
{
    Nothing = 0,
    CompareCode, // `code` is shown on both sides: BtHostConfirm
    Approval,    // unauthenticated device: BtHostConfirm
    TypeCode,    // type `code` on the device itself
};

/// One bonded and/or connected LE device.
struct BtHostKnownDevice
{
    LeAddress addr;
    bool bonded;
    bool connected;
    u16 handle; // valid while connected
    BtHostWaiting waiting;
    u32 code; // six digits, valid for CompareCode / TypeCode
};

inline constexpr u32 kBtHostMaxKnownDevices = kSmpMaxBonds + kLeMaxConnections;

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
/// Look for nearby LE devices for kBtHostDiscoveryMs (active scan), then go
/// back to waiting for bonded ones. Starts with an empty list. A connection
/// attempt interrupts it. False if no controller is attached.
bool BtHostStartDiscovery();
/// Copy up to `cap` devices heard since the last BtHostStartDiscovery;
/// returns how many. The list outlives the scan.
u32 BtHostScanSnapshot(BtHostNearbyDevice* out, u32 cap);
/// Copy bonded devices, then connected ones without a bond.
u32 BtHostKnownSnapshot(BtHostKnownDevice* out, u32 cap);
/// Connect to `peer` and pair with it. An automatic reconnect that is under way
/// is cancelled first. False if no controller is attached, `peer` is connected
/// already, or another BtHostConnect is still running.
bool BtHostConnect(const LeAddress& peer);
/// End an LE link. The device is not reconnected automatically until the
/// next BtHostConnect to it.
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
