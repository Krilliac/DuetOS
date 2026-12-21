#pragma once

#include "net/bluetooth/acl_ingress.h"
#include "net/bluetooth/btuart.h"
#include "net/bluetooth/hci_transport.h"
#include "util/types.h"

/*
 * DuetOS -- H:4 UART HCI link. Turns a byte-stream UART
 * (BtUartTransportOps) into a BtHciTransport the host stack can attach.
 *
 * Bring-up, driven entirely by RxBytes on the UART RX task:
 *   Bind -> HCI_Reset -> Read_Local_Version_Information -> vendor baud
 *   command (Intel / Broadcom / Realtek, chosen from the manufacturer ID)
 *   -> host divisor switch (ops.set_baud) -> Ready.
 * A controller with no vendor baud command, or one that refuses it (via
 * Command Complete or Command Status), keeps the initial baud and still
 * becomes Ready. After Ready, events go to the event sink and ACL packets
 * pass through the shared PB START+CONT reassembler (acl_ingress.h) so
 * complete L2CAP B-frames reach the host ACL sink identically to btusb.
 *
 * Threading: Bind and RxBytes run on one task. After Ready, send_cmd /
 * send_acl are called only by bt_host under its mutex, so the single TX
 * scratch buffer is never shared concurrently (bring-up TX happens only
 * before Ready).
 *
 * GAP: H:5 three-wire reliable link (SYNC/CONFIG, seq/ack, retransmit) is
 * not driven -- only H:4 controllers attach; revisit with the ACPI serdev /
 * HS-UART slice (Roadmap).
 * GAP: no vendor firmware / patch download over UART (Broadcom .hcd,
 * Realtek config, Intel SFI) -- controllers run their ROM firmware;
 * revisit with the same slice.
 */

namespace duetos::net::bluetooth::uart
{

/// FailStatus() value for a local failure (TX error, host baud switch).
inline constexpr u8 kBtUartLinkLocalFailure = 0xFFu;

enum class BtUartLinkPhase : u8
{
    Unbound = 0,
    ResetSent = 1,
    VersionSent = 2,
    BaudSwitching = 3,
    Ready = 4,
    Failed = 5,
};

struct BtUartLinkStats
{
    u32 events_rx;
    u32 acl_rx;
    u32 rx_errors;   // H:4 invalid type / overflow
    u32 rx_unrouted; // packets with no consumer (pre-Ready ACL, no sink)
    u32 cmds_tx;
    u32 acl_tx;
    u32 tx_failed;
};

class BtUartHciLink
{
  public:
    /// Start bring-up: sends HCI_Reset. `target_baud` 0 = keep `initial_baud`.
    bool Bind(const BtUartTransportOps& ops, u32 initial_baud, u32 target_baud);
    /// Feed received UART bytes (any chunking).
    void RxBytes(const u8* data, usize len);
    /// The host-facing transport; send_* refuse until Phase() == Ready.
    BtHciTransport Transport();

    BtUartLinkPhase Phase() const { return m_phase; }
    u16 Manufacturer() const { return m_manufacturer; }
    BtUartVendor Vendor() const { return m_vendor; }
    u32 ActiveBaud() const { return m_baud.active_baud; }
    u16 FailOpcode() const { return m_fail_opcode; }
    u8 FailStatus() const { return m_fail_status; }
    const BtUartLinkStats& Stats() const { return m_stats; }

  private:
    static bool SendCmd(void* ctx, const u8* cmd, u32 len);
    static bool SendAcl(void* ctx, const u8* acl_pkt, u32 len);
    static void SetRxSinks(void* ctx, BtHostEventSink on_event, BtHostAclSink on_acl);
    static void OnPacket(void* ctx, const H4Packet& pkt);
    void HandleBringUpEvent(const u8* evt, u32 len);
    bool SendBootCommand(u16 opcode);
    void StartBaudSwitch();
    void Fail(u16 opcode, u8 status);
    u16 PendingOpcode() const;

    BtUartTransportOps m_ops{};
    BtUartLinkPhase m_phase = BtUartLinkPhase::Unbound;
    BtUartVendor m_vendor = BtUartVendor::Generic;
    BtUartBaudNegotiator m_baud{};
    u32 m_initial_baud = 0;
    u32 m_target_baud = 0;
    u16 m_manufacturer = 0;
    u16 m_fail_opcode = 0;
    u8 m_fail_status = 0;
    BtHostEventSink m_on_event = nullptr;
    BtHostAclSink m_on_acl = nullptr;
    BtUartLinkStats m_stats{};
    BtAclReassembler m_acl_reasm{};
    H4RxParser m_rx{};
    H4Packet m_pkt{};
    u8 m_tx[kBtUartMaxPacketBytes + 1u]{};
};

} // namespace duetos::net::bluetooth::uart
