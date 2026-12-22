#include "net/bluetooth/btuart_link.h"

namespace duetos::net::bluetooth::uart
{

namespace
{

// Bring-up opcodes (OGF << 10 | OCF): HCI_Reset (Core 5.4 Vol 4 Part E
// 7.3.2) and Read_Local_Version_Information (7.4.1).
constexpr u16 kLinkOpReset = 0x0C03u;
constexpr u16 kLinkOpReadLocalVersion = 0x1001u;
constexpr u8 kLinkEvtCommandComplete = 0x0Eu;
constexpr u8 kLinkEvtCommandStatus = 0x0Fu;
// Bluetooth SIG company identifiers that own a baud command in btuart.
constexpr u16 kMfrIntel = 0x0002u;
constexpr u16 kMfrBroadcom = 0x000Fu;
constexpr u16 kMfrRealtek = 0x005Du;

u16 Le16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

BtUartVendor VendorForManufacturer(u16 manufacturer)
{
    switch (manufacturer)
    {
    case kMfrIntel:
        return BtUartVendor::Intel;
    case kMfrBroadcom:
        return BtUartVendor::Broadcom;
    case kMfrRealtek:
        return BtUartVendor::Realtek;
    default:
        return BtUartVendor::Generic;
    }
}

} // namespace

bool BtUartHciLink::Bind(const BtUartTransportOps& ops, u32 initial_baud, u32 target_baud)
{
    if (m_phase != BtUartLinkPhase::Unbound || ops.write == nullptr || ops.set_baud == nullptr || initial_baud == 0u)
        return false;
    m_ops = ops;
    m_initial_baud = initial_baud;
    m_target_baud = (target_baud == 0u) ? initial_baud : target_baud;
    m_acl_reasm.Reset();
    H4RxReset(&m_rx);
    if (!SendBootCommand(kLinkOpReset))
    {
        Fail(kLinkOpReset, kBtUartLinkLocalFailure);
        return false;
    }
    m_phase = BtUartLinkPhase::ResetSent;
    return true;
}

void BtUartHciLink::RxBytes(const u8* data, usize len)
{
    if (data == nullptr || m_phase == BtUartLinkPhase::Unbound)
        return;
    const u32 errors_before = m_rx.invalid_types + m_rx.overflows;
    (void)H4RxFeedBuffer(&m_rx, data, len, &m_pkt, &BtUartHciLink::OnPacket, this);
    m_stats.rx_errors += (m_rx.invalid_types + m_rx.overflows) - errors_before;
}

BtHciTransport BtUartHciLink::Transport()
{
    return BtHciTransport{"btuart", this, &BtUartHciLink::SendCmd, &BtUartHciLink::SendAcl, &BtUartHciLink::SetRxSinks};
}

bool BtUartHciLink::SendCmd(void* ctx, const u8* cmd, u32 len)
{
    auto* self = static_cast<BtUartHciLink*>(ctx);
    if (self->m_phase != BtUartLinkPhase::Ready)
        return false;
    const bool ok = BtUartSendH4(&self->m_ops, kH4Cmd, cmd, len, self->m_tx, sizeof(self->m_tx));
    if (ok)
        ++self->m_stats.cmds_tx;
    else
        ++self->m_stats.tx_failed;
    return ok;
}

bool BtUartHciLink::SendAcl(void* ctx, const u8* acl_pkt, u32 len)
{
    auto* self = static_cast<BtUartHciLink*>(ctx);
    if (self->m_phase != BtUartLinkPhase::Ready)
        return false;
    const bool ok = BtUartSendH4(&self->m_ops, kH4Acl, acl_pkt, len, self->m_tx, sizeof(self->m_tx));
    if (ok)
        ++self->m_stats.acl_tx;
    else
        ++self->m_stats.tx_failed;
    return ok;
}

void BtUartHciLink::SetRxSinks(void* ctx, BtHostEventSink on_event, BtHostAclSink on_acl)
{
    auto* self = static_cast<BtUartHciLink*>(ctx);
    self->m_on_event = on_event;
    self->m_on_acl = on_acl;
    self->m_acl_reasm.Reset();
}

void BtUartHciLink::OnPacket(void* ctx, const H4Packet& pkt)
{
    auto* self = static_cast<BtUartHciLink*>(ctx);
    if (pkt.type == kH4Evt)
    {
        ++self->m_stats.events_rx;
        self->m_acl_reasm.OnHciEvent(pkt.payload, pkt.length);
        if (self->m_phase == BtUartLinkPhase::Ready)
        {
            if (self->m_on_event != nullptr)
                self->m_on_event(nullptr, pkt.payload, pkt.length);
            else
                ++self->m_stats.rx_unrouted;
        }
        else if (self->m_phase != BtUartLinkPhase::Failed)
        {
            self->HandleBringUpEvent(pkt.payload, pkt.length);
        }
        else
        {
            ++self->m_stats.rx_unrouted;
        }
        return;
    }
    // Share the PB START+CONT L2CAP B-frame reassembler with btusb so
    // fragmented LE ACL packets (SMP Public Key, GATT Read Blob) arrive
    // intact at L2capMux regardless of transport.
    if (pkt.type == kH4Acl && self->m_phase == BtUartLinkPhase::Ready && self->m_on_acl != nullptr &&
        pkt.length >= kBtAclHeaderBytes)
    {
        ++self->m_stats.acl_rx;
        (void)self->m_acl_reasm.FeedAclPacket(pkt.payload, pkt.length, self->m_on_acl, nullptr);
        return;
    }
    ++self->m_stats.rx_unrouted;
}

u16 BtUartHciLink::PendingOpcode() const
{
    switch (m_phase)
    {
    case BtUartLinkPhase::ResetSent:
        return kLinkOpReset;
    case BtUartLinkPhase::VersionSent:
        return kLinkOpReadLocalVersion;
    case BtUartLinkPhase::BaudSwitching:
        return m_baud.last_cmd_opcode;
    default:
        return 0u;
    }
}

void BtUartHciLink::HandleBringUpEvent(const u8* evt, u32 len)
{
    // Command Status: [0x0F, 4, status, ncmd, opcode LE16]. All three
    // bring-up commands answer with Command Complete, so a non-zero status
    // here means the controller refused the command.
    if (len >= 6u && evt[0] == kLinkEvtCommandStatus)
    {
        if (Le16(evt + 4) != PendingOpcode() || evt[2] == 0u)
            return;
        if (m_phase == BtUartLinkPhase::BaudSwitching)
        {
            m_baud.active_baud = m_initial_baud;
            m_phase = BtUartLinkPhase::Ready; // controller kept the initial rate
            return;
        }
        Fail(PendingOpcode(), evt[2]);
        return;
    }
    // Command Complete: [0x0E, plen, ncmd, opcode LE16, status, rparams...].
    if (len < 6u || evt[0] != kLinkEvtCommandComplete || evt[1] < 4u)
        return;
    const u16 opcode = Le16(evt + 3);
    const u8 status = evt[5];
    switch (m_phase)
    {
    case BtUartLinkPhase::ResetSent:
        if (opcode != kLinkOpReset)
            return;
        if (status != 0u)
        {
            Fail(opcode, status);
            return;
        }
        if (!SendBootCommand(kLinkOpReadLocalVersion))
        {
            Fail(kLinkOpReadLocalVersion, kBtUartLinkLocalFailure);
            return;
        }
        m_phase = BtUartLinkPhase::VersionSent;
        return;
    case BtUartLinkPhase::VersionSent:
        if (opcode != kLinkOpReadLocalVersion)
            return;
        // rparams: Status, HCI_Version, HCI_Revision(2), LMP_Version,
        // Manufacturer_Name(2), LMP_Subversion(2) -> 9 bytes after ncmd+opcode.
        if (status != 0u || evt[1] < 3u + 9u || len < 2u + 3u + 9u)
        {
            Fail(opcode, status);
            return;
        }
        m_manufacturer = Le16(evt + 10);
        m_vendor = VendorForManufacturer(m_manufacturer);
        StartBaudSwitch();
        return;
    case BtUartLinkPhase::BaudSwitching:
        if (opcode != m_baud.last_cmd_opcode)
            return;
        if (!BtUartBaudOnCommandComplete(&m_baud, opcode, status))
        {
            // Refused: the controller kept the initial baud (active_baud
            // still says so), and the link works there.
            m_baud.active_baud = m_initial_baud;
            m_phase = BtUartLinkPhase::Ready;
            return;
        }
        if (!BtUartBaudOnHostClockSwitched(&m_baud, m_ops.set_baud(m_ops.ctx, m_target_baud)))
        {
            // The controller already switched; the host could not follow.
            Fail(opcode, kBtUartLinkLocalFailure);
            return;
        }
        m_phase = BtUartLinkPhase::Ready;
        return;
    default:
        return;
    }
}

void BtUartHciLink::StartBaudSwitch()
{
    BtUartBaudInit(&m_baud, m_vendor, m_initial_baud, m_target_baud);
    u8 cmd[16];
    const u32 n = BtUartBaudStart(&m_baud, cmd, static_cast<u32>(sizeof(cmd)));
    if (m_baud.phase != BtUartBaudPhase::WaitingAck)
    {
        // Same baud requested (Complete) or no vendor command for this
        // controller (Failed before anything was sent): stay at initial baud.
        m_baud.active_baud = m_initial_baud;
        m_phase = BtUartLinkPhase::Ready;
        return;
    }
    if (!BtUartSendH4(&m_ops, kH4Cmd, cmd, n, m_tx, sizeof(m_tx)))
    {
        Fail(m_baud.last_cmd_opcode, kBtUartLinkLocalFailure);
        return;
    }
    m_phase = BtUartLinkPhase::BaudSwitching;
}

bool BtUartHciLink::SendBootCommand(u16 opcode)
{
    const u8 cmd[3] = {static_cast<u8>(opcode & 0xFFu), static_cast<u8>(opcode >> 8u), 0u};
    return BtUartSendH4(&m_ops, kH4Cmd, cmd, sizeof(cmd), m_tx, sizeof(m_tx));
}

void BtUartHciLink::Fail(u16 opcode, u8 status)
{
    m_phase = BtUartLinkPhase::Failed;
    m_fail_opcode = opcode;
    m_fail_status = status;
}

} // namespace duetos::net::bluetooth::uart
