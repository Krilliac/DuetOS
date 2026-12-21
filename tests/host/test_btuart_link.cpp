#include "net/bluetooth/btuart_link.h"

#include "host_test_helper.h"

#include <cstring>
#include <vector>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u8;
using duetos::usize;
using namespace duetos::net::bluetooth;
using namespace duetos::net::bluetooth::uart;

struct MockUart
{
    std::vector<std::vector<u8>> writes;
    std::vector<u32> baud_changes;
    bool write_ok = true;
    bool set_baud_ok = true;
    std::vector<std::vector<u8>> rx_events;
    std::vector<std::pair<u16, std::vector<u8>>> rx_acls;
};

usize MockWrite(void* ctx, const u8* data, usize len)
{
    auto* m = static_cast<MockUart*>(ctx);
    if (!m->write_ok)
        return 0u;
    m->writes.emplace_back(data, data + len);
    return len;
}

bool MockSetBaud(void* ctx, u32 baud)
{
    auto* m = static_cast<MockUart*>(ctx);
    m->baud_changes.push_back(baud);
    return m->set_baud_ok;
}

MockUart* g_active_mock = nullptr;

void SinkEvent(void*, const u8* evt, u32 len)
{
    if (g_active_mock != nullptr)
        g_active_mock->rx_events.emplace_back(evt, evt + len);
}

void SinkAcl(void*, u16 handle, const u8* pdu, u32 len)
{
    if (g_active_mock != nullptr)
        g_active_mock->rx_acls.emplace_back(handle, std::vector<u8>(pdu, pdu + len));
}

std::vector<u8> MakeH4CmdComplete(u16 opcode, u8 status, const std::vector<u8>& extra = {})
{
    std::vector<u8> out;
    out.push_back(kH4Evt);
    out.push_back(0x0Eu);
    out.push_back(static_cast<u8>(4u + extra.size()));
    out.push_back(1u); // ncmd
    out.push_back(static_cast<u8>(opcode & 0xFFu));
    out.push_back(static_cast<u8>(opcode >> 8u));
    out.push_back(status);
    out.insert(out.end(), extra.begin(), extra.end());
    return out;
}

std::vector<u8> MakeH4CmdStatus(u16 opcode, u8 status)
{
    return {kH4Evt, 0x0Fu, 4u, status, 1u, static_cast<u8>(opcode & 0xFFu), static_cast<u8>(opcode >> 8u)};
}

std::vector<u8> MakeVersionReply(u16 manufacturer)
{
    // rparams after status: HCI_Ver(1), HCI_Rev(2), LMP_Ver(1), Manufacturer(2), LMP_Subver(2)
    return MakeH4CmdComplete(0x1001u, 0x00u,
                             {0x0Au, 0x01u, 0x00u, 0x0Au, static_cast<u8>(manufacturer & 0xFFu),
                              static_cast<u8>(manufacturer >> 8u), 0x22u, 0x11u});
}

void TestBroadcomFullBringUpChunkedAndAclReassembly()
{
    MockUart mock;
    g_active_mock = &mock;
    BtUartHciLink link;
    BtUartTransportOps ops{&mock, &MockWrite, &MockSetBaud};

    // TX refused before Ready.
    BtHciTransport tr = link.Transport();
    const u8 dummy_cmd[3] = {0x09u, 0x10u, 0x00u};
    EXPECT_FALSE(tr.send_cmd(tr.ctx, dummy_cmd, sizeof(dummy_cmd)));

    EXPECT_TRUE(link.Bind(ops, 115200u, 3000000u));
    EXPECT_EQ(link.Phase(), BtUartLinkPhase::ResetSent);
    EXPECT_EQ(mock.writes.size(), static_cast<usize>(1u));
    const u8 expect_reset[4] = {0x01u, 0x03u, 0x0Cu, 0x00u};
    EXPECT_EQ(mock.writes[0].size(), static_cast<usize>(4u));
    EXPECT_EQ(std::memcmp(mock.writes[0].data(), expect_reset, 4u), 0);

    // Pre-Ready ACL packet must be dropped and counted in rx_unrouted.
    const u8 pre_ready_acl[9] = {kH4Acl, 0x40u, 0x20u, 0x04u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u};
    link.RxBytes(pre_ready_acl, sizeof(pre_ready_acl));
    EXPECT_EQ(link.Stats().rx_unrouted, static_cast<u32>(1u));

    // Combine Reset CC + Version CC and feed one byte at a time across boundary.
    auto reset_cc = MakeH4CmdComplete(0x0C03u, 0x00u);
    auto ver_cc = MakeVersionReply(0x000Fu); // Broadcom
    std::vector<u8> combined;
    combined.insert(combined.end(), reset_cc.begin(), reset_cc.end());
    combined.insert(combined.end(), ver_cc.begin(), ver_cc.end());
    for (u8 b : combined)
        link.RxBytes(&b, 1u);

    EXPECT_EQ(link.Phase(), BtUartLinkPhase::BaudSwitching);
    EXPECT_EQ(link.Manufacturer(), static_cast<u16>(0x000Fu));
    EXPECT_EQ(link.Vendor(), BtUartVendor::Broadcom);
    EXPECT_EQ(mock.writes.size(), static_cast<usize>(3u));
    const u8 expect_ver[4] = {0x01u, 0x01u, 0x10u, 0x00u};
    EXPECT_EQ(std::memcmp(mock.writes[1].data(), expect_ver, 4u), 0);
    // Broadcom 0xFC18 update baud 3000000 = 0x002DC6C0 LE.
    const u8 expect_bcm[10] = {0x01u, 0x18u, 0xFCu, 0x06u, 0x00u, 0x00u, 0xC0u, 0xC6u, 0x2Du, 0x00u};
    EXPECT_EQ(mock.writes[2].size(), static_cast<usize>(10u));
    EXPECT_EQ(std::memcmp(mock.writes[2].data(), expect_bcm, 10u), 0);

    // Baud CC -> set_baud(3000000) -> Ready.
    auto baud_cc = MakeH4CmdComplete(kHciOpBcmUpdateBaud, 0x00u);
    link.RxBytes(baud_cc.data(), baud_cc.size());
    EXPECT_EQ(link.Phase(), BtUartLinkPhase::Ready);
    EXPECT_EQ(link.ActiveBaud(), static_cast<u32>(3000000u));
    EXPECT_EQ(mock.baud_changes.size(), static_cast<usize>(1u));
    EXPECT_EQ(mock.baud_changes[0], static_cast<u32>(3000000u));

    // Event delivered before set_rx_sinks is counted in rx_unrouted.
    auto pre_sink_evt = MakeH4CmdComplete(0x1009u, 0x00u);
    link.RxBytes(pre_sink_evt.data(), pre_sink_evt.size());
    EXPECT_EQ(link.Stats().rx_unrouted, static_cast<u32>(2u));

    // Install RX sinks and verify post-Ready cmd TX + event RX.
    tr.set_rx_sinks(tr.ctx, &SinkEvent, &SinkAcl);
    EXPECT_TRUE(tr.send_cmd(tr.ctx, dummy_cmd, sizeof(dummy_cmd)));
    EXPECT_EQ(mock.writes.back().size(), static_cast<usize>(4u));
    EXPECT_EQ(mock.writes.back()[0], kH4Cmd);

    auto bd_cc = MakeH4CmdComplete(0x1009u, 0x00u, {0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu});
    link.RxBytes(bd_cc.data(), bd_cc.size());
    EXPECT_EQ(mock.rx_events.size(), static_cast<usize>(1u));
    EXPECT_EQ(mock.rx_events[0][0], static_cast<u8>(0x0Eu));

    // Fragmented ACL START (PB=2) + CONT (PB=1) reassembly matching btusb contract.
    // L2CAP B-frame: len=6, cid=0x0004 (ATT), sdu={0x1B, 0x10, 0x00, 0x01, 0x02, 0x03}.
    // Split across START (first 5 bytes: L2CAP hdr + 1st SDU byte) and CONT (5 bytes).
    const u8 frag1[] = {
        kH4Acl, 0x42u, 0x20u, // handle=0x0042, PB=2 (START), BC=0
        0x05u,  0x00u,        // acl data_len = 5
        0x06u,  0x00u,        // L2CAP payload len = 6 (total B-frame = 10)
        0x04u,  0x00u,        // CID = 0x0004
        0x1Bu,                // SDU[0]
    };
    const u8 frag2[] = {
        kH4Acl, 0x42u, 0x10u, // handle=0x0042, PB=1 (CONT), BC=0
        0x05u,  0x00u,        // acl data_len = 5
        0x10u,  0x00u, 0x01u, 0x02u, 0x03u,
    };
    link.RxBytes(frag1, sizeof(frag1));
    EXPECT_EQ(mock.rx_acls.size(), static_cast<usize>(0u)); // incomplete after START
    link.RxBytes(frag2, sizeof(frag2));
    EXPECT_EQ(mock.rx_acls.size(), static_cast<usize>(1u)); // delivered once complete!
    EXPECT_EQ(mock.rx_acls[0].first, static_cast<u16>(0x0042u));
    const u8 expect_bframe[10] = {0x06u, 0x00u, 0x04u, 0x00u, 0x1Bu, 0x10u, 0x00u, 0x01u, 0x02u, 0x03u};
    EXPECT_EQ(mock.rx_acls[0].second.size(), static_cast<usize>(10u));
    EXPECT_EQ(std::memcmp(mock.rx_acls[0].second.data(), expect_bframe, 10u), 0);

    // Orphan CONT fragment must be dropped cleanly.
    link.RxBytes(frag2, sizeof(frag2));
    EXPECT_EQ(mock.rx_acls.size(), static_cast<usize>(1u));
}

void TestGenericAndRefusalPaths()
{
    // 1. Generic manufacturer (CSR 0x000A) keeps initial baud with no vendor cmd.
    {
        MockUart mock;
        BtUartHciLink link;
        BtUartTransportOps ops{&mock, &MockWrite, &MockSetBaud};
        EXPECT_TRUE(link.Bind(ops, 115200u, 921600u));
        auto r = MakeH4CmdComplete(0x0C03u, 0x00u);
        auto v = MakeVersionReply(0x000Au);
        link.RxBytes(r.data(), r.size());
        link.RxBytes(v.data(), v.size());
        EXPECT_EQ(link.Phase(), BtUartLinkPhase::Ready);
        EXPECT_EQ(link.Vendor(), BtUartVendor::Generic);
        EXPECT_EQ(link.ActiveBaud(), static_cast<u32>(115200u));
        EXPECT_EQ(mock.writes.size(), static_cast<usize>(2u));
        EXPECT_EQ(mock.baud_changes.size(), static_cast<usize>(0u));
    }

    // 2. Vendor baud refused via Command Complete -> stays at initial baud & Ready.
    {
        MockUart mock;
        BtUartHciLink link;
        BtUartTransportOps ops{&mock, &MockWrite, &MockSetBaud};
        EXPECT_TRUE(link.Bind(ops, 115200u, 921600u));
        auto r = MakeH4CmdComplete(0x0C03u, 0x00u);
        auto v = MakeVersionReply(0x0002u); // Intel
        link.RxBytes(r.data(), r.size());
        link.RxBytes(v.data(), v.size());
        EXPECT_EQ(link.Phase(), BtUartLinkPhase::BaudSwitching);
        auto refuse = MakeH4CmdComplete(kHciOpIntelSetBaud, 0x01u);
        link.RxBytes(refuse.data(), refuse.size());
        EXPECT_EQ(link.Phase(), BtUartLinkPhase::Ready);
        EXPECT_EQ(link.ActiveBaud(), static_cast<u32>(115200u));
        EXPECT_EQ(mock.baud_changes.size(), static_cast<usize>(0u));
    }

    // 3. Vendor baud refused via Command Status -> stays at initial baud & Ready (critique fix).
    {
        MockUart mock;
        BtUartHciLink link;
        BtUartTransportOps ops{&mock, &MockWrite, &MockSetBaud};
        EXPECT_TRUE(link.Bind(ops, 115200u, 921600u));
        auto r = MakeH4CmdComplete(0x0C03u, 0x00u);
        auto v = MakeVersionReply(0x005Du); // Realtek
        link.RxBytes(r.data(), r.size());
        link.RxBytes(v.data(), v.size());
        EXPECT_EQ(link.Phase(), BtUartLinkPhase::BaudSwitching);
        auto cs_refuse = MakeH4CmdStatus(kHciOpRtlUpdateBaud, 0x01u);
        link.RxBytes(cs_refuse.data(), cs_refuse.size());
        EXPECT_EQ(link.Phase(), BtUartLinkPhase::Ready);
        EXPECT_EQ(link.ActiveBaud(), static_cast<u32>(115200u));
        EXPECT_EQ(mock.baud_changes.size(), static_cast<usize>(0u));
    }

    // 4. Reset refused via Command Status -> Failed, send_cmd refused.
    {
        MockUart mock;
        BtUartHciLink link;
        BtUartTransportOps ops{&mock, &MockWrite, &MockSetBaud};
        EXPECT_TRUE(link.Bind(ops, 115200u, 0u));
        auto cs = MakeH4CmdStatus(0x0C03u, 0x0Cu);
        link.RxBytes(cs.data(), cs.size());
        EXPECT_EQ(link.Phase(), BtUartLinkPhase::Failed);
        EXPECT_EQ(link.FailOpcode(), static_cast<u16>(0x0C03u));
        EXPECT_EQ(link.FailStatus(), static_cast<u8>(0x0Cu));
        BtHciTransport tr = link.Transport();
        const u8 cmd[3] = {0x09u, 0x10u, 0x00u};
        EXPECT_FALSE(tr.send_cmd(tr.ctx, cmd, sizeof(cmd)));
    }

    // 5. Host set_baud failure after controller switched -> Failed with FailStatus 0xFF.
    {
        MockUart mock;
        mock.set_baud_ok = false;
        BtUartHciLink link;
        BtUartTransportOps ops{&mock, &MockWrite, &MockSetBaud};
        EXPECT_TRUE(link.Bind(ops, 115200u, 3000000u));
        auto r = MakeH4CmdComplete(0x0C03u, 0x00u);
        auto v = MakeVersionReply(0x000Fu);
        auto b = MakeH4CmdComplete(kHciOpBcmUpdateBaud, 0x00u);
        link.RxBytes(r.data(), r.size());
        link.RxBytes(v.data(), v.size());
        link.RxBytes(b.data(), b.size());
        EXPECT_EQ(link.Phase(), BtUartLinkPhase::Failed);
        EXPECT_EQ(link.FailOpcode(), kHciOpBcmUpdateBaud);
        EXPECT_EQ(link.FailStatus(), kBtUartLinkLocalFailure);
    }
}

} // namespace

int main()
{
    TestBroadcomFullBringUpChunkedAndAclReassembly();
    TestGenericAndRefusalPaths();
    return ::duetos_host_test::finish_main("btuart_link");
}
