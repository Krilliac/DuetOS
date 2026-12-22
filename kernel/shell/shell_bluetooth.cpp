/*
 * DuetOS -- kernel shell: the `bt` / `bluetooth` command.
 *
 * Sibling TU of shell_network.cpp. Prints the controller, transport and host
 * stack state, and drives the LE host (net/bluetooth/bt_host.h). Everything
 * that starts a radio, admits a device or answers a pairing needs admin: a
 * paired input device can type into the system.
 */

#include "shell/shell_internal.h"

#if defined(__x86_64__)
#include "drivers/serial/bt_uart16550.h"
#endif
#include "drivers/usb/btusb.h"
#include "drivers/video/console.h"
#include "net/bluetooth/bt_host.h"
#include "net/bluetooth/diag.h"
#include "net/bluetooth/hid.h"
#include "sched/sched.h"
#include "shell/shell.h"
#include "sync/spinlock.h"

namespace duetos::core::shell::internal
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

namespace
{

void WriteHexU8(u8 v)
{
    auto nibble = [](u8 n) -> char { return static_cast<char>(n < 10 ? '0' + n : 'a' + (n - 10)); };
    char buf[3] = {nibble(u8((v >> 4) & 0xF)), nibble(u8(v & 0xF)), '\0'};
    ConsoleWrite(buf);
}

void WriteBdAddr(const u8 bd[6])
{
    // BD_ADDR is little-endian on the wire; render the canonical
    // human form (high-byte-first colon-separated).
    for (i32 i = 5; i >= 0; --i)
    {
        WriteHexU8(bd[i]);
        if (i > 0)
            ConsoleWriteChar(':');
    }
}

void WriteHexU16(u16 v)
{
    WriteHexU8(u8((v >> 8) & 0xFF));
    WriteHexU8(u8(v & 0xFF));
}

const char* BtHidKindName(duetos::net::bluetooth::BtHidKind k)
{
    switch (k)
    {
    case duetos::net::bluetooth::BtHidKind::LeHogp:
        return "le-hogp";
    case duetos::net::bluetooth::BtHidKind::Classic:
        return "classic-hidp";
    case duetos::net::bluetooth::BtHidKind::None:
        break;
    }
    return "?";
}

void BtPrintBtusb()
{
    const auto s = duetos::drivers::usb::BtusbStatsRead();
    ConsoleWrite("  btusb transport: ");
    if (!s.online)
    {
        ConsoleWriteln("offline (run `bt probe`)");
        return;
    }
    ConsoleWrite("online slot=");
    WriteHexU16(s.slot_id);
    ConsoleWrite(" acl_in=");
    WriteHexU16(s.acl_in_ep);
    ConsoleWrite(" acl_out=");
    WriteHexU16(s.acl_out_ep);
    ConsoleWrite(" evt_in=");
    WriteHexU16(s.event_in_ep);
    ConsoleWriteln("");
    ConsoleWrite("    acl rx pkts=");
    WriteU64Dec(s.acl_packets_rx);
    ConsoleWrite(" bytes=");
    WriteU64Dec(s.acl_bytes_rx);
    ConsoleWrite(" short_drops=");
    WriteU64Dec(s.acl_short_drops);
    ConsoleWrite(" hci_cmds=");
    WriteU64Dec(s.hci_cmds_sent);
    ConsoleWrite(" acl tx pkts=");
    WriteU64Dec(s.acl_packets_tx);
    ConsoleWriteln("");
    ConsoleWrite("    sco alt=");
    WriteU64Dec(s.sco_alt);
    ConsoleWrite(" rx=");
    WriteU64Dec(s.sco_packets_rx);
    ConsoleWrite(" tx=");
    WriteU64Dec(s.sco_packets_tx);
    ConsoleWrite(" drops=");
    WriteU64Dec(s.sco_tx_drops);
    if (s.fw_required || s.fw_downloaded)
    {
        ConsoleWrite(" fw=");
        if (s.fw_downloaded)
        {
            ConsoleWrite("downloaded(ver=");
            WriteU64Dec(s.fw_version);
            ConsoleWrite(")");
        }
        else if (s.fw_staged)
        {
            ConsoleWrite("staged");
        }
        else
        {
            ConsoleWrite("rom");
        }
    }
    ConsoleWriteln("");
}

void BtPrintHidKeyboards()
{
    const u32 hid = duetos::net::bluetooth::BtHidConnectionCount();
    ConsoleWrite("  HID keyboards: ");
    WriteU64Dec(hid);
    if (hid == 0)
    {
        ConsoleWriteln(" (none connected)");
        return;
    }
    ConsoleWriteln("");
    for (u32 i = 0; i < duetos::net::bluetooth::kBtHidMaxConnections; ++i)
    {
        const auto c = duetos::net::bluetooth::BtHidConnectionAt(i);
        if (!c.live)
            continue;
        ConsoleWrite("    acl=");
        WriteHexU16(c.acl_handle);
        ConsoleWrite(" kind=");
        ConsoleWrite(BtHidKindName(c.kind));
        ConsoleWrite((c.kind == duetos::net::bluetooth::BtHidKind::Classic) ? " int_cid=" : " rpt_handle=");
        WriteHexU16(c.match_id);
        ConsoleWrite(" reports=");
        WriteU64Dec(c.reports_seen);
        ConsoleWriteln("");
    }
}

// "AA:BB:CC:DD:EE:FF" (most significant first, as printed) -> HCI order.
bool ParseBdAddrText(const char* s, u8 out_lsb_first[6])
{
    if (s == nullptr)
        return false;
    for (u32 i = 0; i < 6u; ++i)
    {
        u32 v = 0;
        for (u32 k = 0; k < 2u; ++k)
        {
            const char c = s[i * 3u + k];
            u32 d = 0;
            if (c >= '0' && c <= '9')
                d = static_cast<u32>(c - '0');
            else if (c >= 'a' && c <= 'f')
                d = static_cast<u32>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                d = static_cast<u32>(c - 'A' + 10);
            else
                return false;
            v = (v << 4) | d;
        }
        const char sep = s[i * 3u + 2u];
        if ((i < 5u && sep != ':') || (i == 5u && sep != '\0'))
            return false;
        out_lsb_first[5u - i] = static_cast<u8>(v);
    }
    return true;
}

bool ParseBtHandle(const char* s, u16* out)
{
    u64 v = 0;
    if (!ParseU64Str(s, &v) || v > 0x0EFFu)
        return false;
    *out = static_cast<u16>(v);
    return true;
}

void BtPrintHost()
{
    const auto s = duetos::net::bluetooth::BtHostStatsRead();
    ConsoleWrite("  host stack: ");
    if (!s.attached)
    {
        ConsoleWriteln("not attached (run `bt probe`)");
        return;
    }
    ConsoleWrite("le_links=");
    WriteU64Dec(s.le_links);
    ConsoleWrite(" smp_bonds=");
    WriteU64Dec(s.smp_bonds);
    ConsoleWrite(" ssp_bonds=");
    WriteU64Dec(s.ssp_bonds);
    ConsoleWrite(" bond_conflicts=");
    WriteU64Dec(s.bond_conflicts);
    ConsoleWrite(" hid_untrusted_drops=");
    WriteU64Dec(duetos::net::bluetooth::BtHidUnauthorizedDrops());
    ConsoleWriteln("");
    ConsoleWrite("    hci cmds queued=");
    WriteU64Dec(s.hci_cmds_queued);
    ConsoleWrite(" dropped=");
    WriteU64Dec(s.hci_cmds_dropped);
    ConsoleWrite(" timeouts=");
    WriteU64Dec(s.hci_cmd_timeouts);
    ConsoleWrite(" credits=");
    WriteU64Dec(s.hci_cmd_credits);
    ConsoleWriteln("");
    ConsoleWrite("    le acl ");
    if (!s.acl_configured)
    {
        ConsoleWriteln("buffers unknown (LE Read Buffer Size pending)");
        return;
    }
    ConsoleWrite("frag=");
    WriteU64Dec(s.acl_fragment_bytes);
    ConsoleWrite(" credits=");
    WriteU64Dec(s.acl_credits_free);
    ConsoleWrite("/");
    WriteU64Dec(s.acl_credits_total);
    ConsoleWrite(" sent=");
    WriteU64Dec(s.acl_packets_sent);
    ConsoleWrite(" waited=");
    WriteU64Dec(s.acl_packets_waited);
    ConsoleWrite(" rejected=");
    WriteU64Dec(s.acl_pdus_rejected);
    ConsoleWriteln("");
}

// The list `bt scan` printed last, so that `bt connect <number>` means the
// device the user saw there: the host's own table changes with every advert.
constinit duetos::sync::SpinLock g_bt_list_lock{};
constinit duetos::net::bluetooth::BtHostNearbyDevice g_bt_list[duetos::net::bluetooth::kLeMaxScanResults] = {};
constinit u32 g_bt_list_count = 0u;

void BtWriteAddress(const duetos::net::bluetooth::LeAddress& a)
{
    WriteBdAddr(a.addr);
    ConsoleWrite((a.type & 1u) != 0u ? " random" : " public");
}

void BtScan()
{
    namespace bt = duetos::net::bluetooth;
    if (!bt::BtHostStartDiscovery())
    {
        ConsoleWriteln("BT: no controller attached (run `bt probe`)");
        return;
    }
    ConsoleWriteln("BT: looking for nearby devices for 6 seconds (^C shows the list now)");
    for (u32 i = 0; i < 60u && !ShellInterruptRequested(); ++i)
        duetos::sched::SchedSleepTicks(10);
    bt::BtHostNearbyDevice list[bt::kLeMaxScanResults] = {};
    const u32 n = bt::BtHostScanSnapshot(list, bt::kLeMaxScanResults);
    {
        duetos::sync::SpinLockGuard guard(g_bt_list_lock);
        g_bt_list_count = n;
        for (u32 i = 0; i < n; ++i)
            g_bt_list[i] = list[i];
    }
    for (u32 i = 0; i < n; ++i)
    {
        const auto& d = list[i];
        ConsoleWrite("  ");
        WriteU64Dec(i + 1u);
        ConsoleWrite("  ");
        BtWriteAddress(d.addr);
        ConsoleWrite("  ");
        WriteI64Dec(d.rssi);
        ConsoleWrite(" dBm");
        if (d.input_device)
            ConsoleWrite(" input");
        if (d.bonded)
            ConsoleWrite(" paired");
        if (d.connected)
            ConsoleWrite(" connected");
        else if (!d.connectable)
            ConsoleWrite(" not-connectable");
        ConsoleWrite("  \"");
        ConsoleWrite(d.name);
        ConsoleWriteln("\"");
    }
    if (n == 0u)
        ConsoleWriteln("BT: nothing found; put the device into pairing mode and scan again");
    else
        ConsoleWriteln("BT: `bt connect <number>` pairs with one of them (names are what the device claims)");
}

void BtDevices()
{
    namespace bt = duetos::net::bluetooth;
    bt::BtHostKnownDevice list[bt::kBtHostMaxKnownDevices] = {};
    const u32 n = bt::BtHostKnownSnapshot(list, bt::kBtHostMaxKnownDevices);
    if (n == 0u)
        ConsoleWriteln("BT: no paired or connected device (`bt scan` looks for new ones)");
    for (u32 i = 0; i < n; ++i)
    {
        const auto& d = list[i];
        ConsoleWrite("  ");
        BtWriteAddress(d.addr);
        ConsoleWrite(d.bonded ? "  paired" : "  not paired");
        if (d.connected)
        {
            ConsoleWrite(", connected, handle ");
            WriteU64Dec(d.handle);
        }
        ConsoleWriteln("");
        if (d.waiting == bt::BtHostWaiting::Nothing)
            continue;
        ConsoleWrite("    waiting: ");
        if (d.waiting != bt::BtHostWaiting::Approval)
        {
            u32 divisor = 100000u;
            ConsoleWrite("code ");
            for (; divisor != 0u; divisor /= 10u)
                ConsoleWriteChar(static_cast<char>('0' + (d.code / divisor) % 10u));
        }
        if (d.waiting == bt::BtHostWaiting::TypeCode)
        {
            ConsoleWriteln(", type it on the device, then Enter");
            continue;
        }
        ConsoleWrite(d.waiting == bt::BtHostWaiting::Approval ? "is this your device? `bt confirm "
                                                              : ", same on the device? `bt confirm ");
        WriteU64Dec(d.handle);
        ConsoleWriteln(" yes|no`");
    }
}

// `bt connect <number>`: the address behind a line of the last `bt scan`.
bool BtListAddress(const char* number, duetos::net::bluetooth::LeAddress* out)
{
    u64 v = 0;
    if (!ParseU64Str(number, &v))
        return false;
    duetos::sync::SpinLockGuard guard(g_bt_list_lock);
    if (v == 0u || v > g_bt_list_count)
        return false;
    *out = g_bt_list[v - 1u].addr;
    return true;
}

// `bt scan|devices|connect|disconnect|forget|confirm|passkey|host|uart`. Returns true if argv[1] was one of
// them. Pairing answers and new connections admit an input device that
// can type into the system, so they need admin.
bool CmdBtHost(u32 argc, char** argv)
{
    if (argc < 2)
        return false;
    if (StrEq(argv[1], "host"))
    {
        BtPrintHost();
        return true;
    }
    if (StrEq(argv[1], "scan") || StrEq(argv[1], "devices"))
    {
        if (!RequireAdmin("BT"))
            return true;
        if (StrEq(argv[1], "scan"))
            BtScan();
        else
            BtDevices();
        return true;
    }
    if (StrEq(argv[1], "disconnect"))
    {
        if (!RequireAdmin("BT"))
            return true;
        u16 h = 0;
        if (argc < 3 || !ParseBtHandle(argv[2], &h))
        {
            ConsoleWriteln("BT: usage: bt disconnect <handle>   (handles: `bt devices`)");
            return true;
        }
        ConsoleWriteln(duetos::net::bluetooth::BtHostDisconnect(h)
                           ? "BT: disconnecting; it stays away until the next `bt connect`"
                           : "BT: no device on that handle");
        return true;
    }
    if (StrEq(argv[1], "connect"))
    {
        if (!RequireAdmin("BT"))
            return true;
        duetos::net::bluetooth::LeAddress a{};
        const bool listed = argc == 3 && BtListAddress(argv[2], &a);
        if (!listed)
            a.type = (argc >= 4 && StrEq(argv[3], "random")) ? 1u : 0u;
        if (!listed && (argc < 3 || !ParseBdAddrText(argv[2], a.addr) ||
                        (argc >= 4 && !StrEq(argv[3], "random") && !StrEq(argv[3], "public"))))
        {
            ConsoleWriteln("BT: usage: bt connect <number from `bt scan`> | <AA:BB:CC:DD:EE:FF> [public|random]");
            return true;
        }
        ConsoleWrite("BT: ");
        BtWriteAddress(a);
        ConsoleWriteln("");
        ConsoleWriteln(duetos::net::bluetooth::BtHostConnect(a)
                           ? "BT: connecting; `bt devices` shows what pairing waits for"
                           : "BT: connect refused (host not attached / busy)");
        return true;
    }
    if (StrEq(argv[1], "forget"))
    {
        if (!RequireAdmin("BT"))
            return true;
        duetos::net::bluetooth::LeAddress a{};
        const bool is_random = argc >= 4 && StrEq(argv[3], "random");
        const bool is_public = argc >= 4 && StrEq(argv[3], "public");
        if (argc < 3 || !ParseBdAddrText(argv[2], a.addr) || (argc >= 4 && !is_random && !is_public))
        {
            ConsoleWriteln("BT: usage: bt forget <AA:BB:CC:DD:EE:FF> [public|random]");
            return true;
        }
        // Without a type, either one is meant.
        bool forgotten = false;
        for (u8 type = 0u; type < 2u; ++type)
        {
            a.type = type;
            if ((type == 0u) ? !is_random : !is_public)
                forgotten = duetos::net::bluetooth::BtHostForget(a) || forgotten;
        }
        ConsoleWriteln(forgotten ? "BT: device forgotten; `bt connect` pairs it again"
                                 : "BT: no paired device with that address");
        return true;
    }
    if (StrEq(argv[1], "confirm"))
    {
        if (!RequireAdmin("BT"))
            return true;
        u16 h = 0;
        const bool yes = argc >= 4 && StrEq(argv[3], "yes");
        const bool no = argc >= 4 && StrEq(argv[3], "no");
        if (argc < 4 || !ParseBtHandle(argv[2], &h) || (!yes && !no))
        {
            ConsoleWriteln("BT: usage: bt confirm <handle> yes|no");
            return true;
        }
        ConsoleWriteln(duetos::net::bluetooth::BtHostConfirm(h, yes)
                           ? "BT: answer delivered"
                           : "BT: no pairing on that handle is waiting for a confirmation");
        return true;
    }
    if (StrEq(argv[1], "passkey"))
    {
        if (!RequireAdmin("BT"))
            return true;
        u16 h = 0;
        u64 pk = 0;
        if (argc < 4 || !ParseBtHandle(argv[2], &h) || !ParseU64Str(argv[3], &pk) || pk > 999999u)
        {
            ConsoleWriteln("BT: usage: bt passkey <handle> <000000-999999>");
            return true;
        }
        ConsoleWriteln(duetos::net::bluetooth::BtHostPasskey(h, static_cast<u32>(pk))
                           ? "BT: passkey delivered"
                           : "BT: no pairing on that handle is waiting for a passkey");
        return true;
    }
    if (StrEq(argv[1], "uart"))
    {
        if (!RequireAdmin("BT"))
            return true;
#if defined(__x86_64__)
        u64 base = 0;
        u64 baud = 0;
        u64 target = 0;
        if (argc < 4 || !ParseU64Str(argv[2], &base) || !ParseU64Str(argv[3], &baud) ||
            (argc >= 5 && !ParseU64Str(argv[4], &target)) || base > 0xFFFFu || baud > 0xFFFFFFFFu ||
            target > 0xFFFFFFFFu)
        {
            ConsoleWriteln("BT: usage: bt uart <io-base> <baud> [target-baud]");
            return true;
        }
        const bool ok = duetos::drivers::serial::BtUart16550Attach(static_cast<u16>(base), static_cast<u32>(baud),
                                                                   static_cast<u32>(target));
        ConsoleWriteln(ok ? "BT: UART H:4 bring-up started" : "BT: UART attach refused (see kernel log)");
#else
        ConsoleWriteln("BT: legacy 16550 UART attach is x86_64-only");
#endif
        return true;
    }
    return false;
}

} // namespace

void CmdBt(u32 argc, char** argv)
{
    if (CmdBtHost(argc, argv))
        return;
    if (argc >= 2 && StrEq(argv[1], "probe"))
    {
        if (!RequireAdmin("BT"))
            return;
        ConsoleWriteln("BT: probing for a USB Bluetooth controller...");
        const bool ok = duetos::drivers::usb::BtusbProbe();
        ConsoleWrite("BT: btusb probe ");
        ConsoleWriteln(ok ? "online (ACL RX pump started)" : "no controller found / bring-up failed");
        return;
    }

    const u32 count = duetos::net::bluetooth::BluetoothDiagAdapterCount();
    const bool show_events = (argc >= 2 && StrEq(argv[1], "events"));

    if (count == 0)
    {
        ConsoleWriteln("BT: no Bluetooth adapter registered");
        ConsoleWriteln("    (USB Bluetooth: declare class=0xE0/sub=0x01/prog=0x01)");
        ConsoleWriteln("    (run `bt probe` to bring up an attached USB Bluetooth controller)");
        BtPrintBtusb();
        BtPrintHidKeyboards();
        return;
    }

    ConsoleWrite("BT: ");
    WriteU64Dec(count);
    ConsoleWriteln(" adapter(s)");

    for (u32 i = 0; i < duetos::net::bluetooth::kBluetoothMaxAdapters; ++i)
    {
        duetos::net::bluetooth::BluetoothAdapter a{};
        if (!duetos::net::bluetooth::BluetoothDiagAdapterCopy(i, &a))
            continue;
        ConsoleWrite("  [");
        WriteU64Dec(i);
        ConsoleWrite("] transport=");
        ConsoleWrite(duetos::net::bluetooth::BluetoothTransportName(a.transport));
        ConsoleWrite(" name=\"");
        ConsoleWrite(a.name);
        ConsoleWrite("\" mfr=");
        WriteHexU16(a.manufacturer_id);
        ConsoleWrite(" hci=");
        WriteHexU8(a.hci_version);
        ConsoleWrite(" lmp=");
        WriteHexU8(a.lmp_version);
        ConsoleWrite(" bdaddr=");
        if (a.bd_addr_valid)
            WriteBdAddr(a.bd_addr);
        else
            ConsoleWrite("?");
        ConsoleWriteln("");
        ConsoleWrite("       events=");
        WriteU64Dec(a.events_seen);
        ConsoleWrite(" cc=");
        WriteU64Dec(a.cmd_complete_seen);
        ConsoleWrite(" cs=");
        WriteU64Dec(a.cmd_status_seen);
        ConsoleWrite(" disc=");
        WriteU64Dec(a.disconnection_seen);
        ConsoleWrite(" le=");
        WriteU64Dec(a.le_meta_seen);
        ConsoleWrite(" unknown=");
        WriteU64Dec(a.unknown_seen);
        ConsoleWrite(" overflow=");
        WriteU64Dec(a.ring_overflows);
        ConsoleWriteln("");

        if (show_events)
        {
            const u32 fill = duetos::net::bluetooth::BluetoothDiagEventRingFill(i);
            ConsoleWrite("       events ring (");
            WriteU64Dec(fill);
            ConsoleWriteln("):");
            for (u32 e = 0; e < fill; ++e)
            {
                duetos::net::bluetooth::BluetoothEventRecord r{};
                if (!duetos::net::bluetooth::BluetoothDiagEventCopy(i, e, &r))
                    break; // unplugged while we print
                ConsoleWrite("         seq=");
                WriteU64Dec(r.sequence);
                ConsoleWrite(" code=");
                WriteHexU8(r.event_code);
                ConsoleWrite(" plen=");
                WriteU64Dec(r.parameter_total_length);
                if (r.command_opcode != 0)
                {
                    ConsoleWrite(" opcode=");
                    WriteHexU16(r.command_opcode);
                }
                if (r.le_subevent != 0)
                {
                    ConsoleWrite(" le_sub=");
                    WriteHexU8(r.le_subevent);
                }
                if (r.event_code == duetos::net::bluetooth::kEvtCommandStatus)
                {
                    ConsoleWrite(" status=");
                    WriteHexU8(r.status);
                }
                ConsoleWriteln("");
            }
        }
    }

    BtPrintBtusb();
    BtPrintHidKeyboards();

    if (!show_events)
    {
        ConsoleWriteln("  (try `bt events` to dump per-adapter event ring, `bt probe` to bring up btusb, "
                       "`bt uart <io-base> <baud> [target]` for COM2-4 H:4)");
        ConsoleWriteln(
            "  (`bt scan` nearby devices, `bt connect <number|addr>`, `bt devices` paired and connected ones, "
            "`bt confirm <handle> yes|no`, `bt passkey <handle> <n>`, `bt disconnect <handle>`, "
            "`bt forget <addr>`; `bt host` stack state)");
    }
}

} // namespace duetos::core::shell::internal
