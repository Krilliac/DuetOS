// libFuzzer harness for the Bluetooth HCI + HID parsers:
//   - kernel/net/hci_rust: the single parser for transport-stripped HCI
//     events (header, Command_Complete, Command_Status,
//     Disconnection_Complete, Read_Local_Version, Read_BD_ADDR);
//     kernel/net/bluetooth/hci.cpp wraps it. Mode 0 cross-checks the
//     hci.cpp wrappers against the raw Rust exports on the same bytes.
//   - kernel/net/bluetooth/hid.cpp + kernel/drivers/input/hid_keyboard.cpp
//     (ACL header, L2CAP reassembly, ATT / HIDP boot-keyboard decode)
//
// Byte 0 selects the entry point / state-machine mode.

#include "net/bluetooth/hci.h"
#include "net/bluetooth/hid.h"
#include "net/hci_rust/include/hci_rust.h"

#include <cstddef>
#include <cstdint>

namespace
{

using namespace duetos;
using namespace duetos::net::bluetooth;
using namespace duetos::net::hci_rust;

constexpr u16 kLeHandle = 0x0040;
constexpr u16 kLeAttReportHandle = 0x002A;
constexpr u16 kClassicHandle = 0x0050;
constexpr u16 kClassicInterruptCid = 0x0045;

void NoopAclSink(const u8*, u32) {}

void VerifyCommandBuilders(const u8* buf, usize len)
{
    u8 out[300]{};
    const u8 ogf = len > 0 ? u8(buf[0] & 0x3Fu) : 0x03u;
    const u16 ocf = len > 2 ? u16(((u16(buf[1]) << 8) | buf[2]) & 0x03FFu) : 0x0001u;
    const u8 plen = len > 3 ? buf[3] : 0u;
    const u32 out_cap = len > 4 ? u32(buf[4]) + (len > 5 ? (u32(buf[5]) & 0x01u) * 64u : 0u) : sizeof(out);
    const u32 clamped_cap = out_cap > sizeof(out) ? u32(sizeof(out)) : out_cap;
    const u8* params = len > 6 ? buf + 6 : nullptr;
    const u8 avail = len > 6 ? u8(len - 6 > 255 ? 255 : len - 6) : 0u;
    const u8 safe_plen = plen <= avail ? plen : avail;
    (void)HciBuildCmdWithParams(out, clamped_cap, ogf, ocf, params, safe_plen);
    (void)HciBuildCmdLeSetScanParameters(out, clamped_cap, 1, 0x0010, 0x0010, 0, 0);
}

void RunCppHciParsers(const u8* buf, u32 len)
{
    HciEventHeader ev{};
    if (HciParseEventHeader(buf, len, &ev))
    {
        HciCommandComplete cc{};
        (void)HciParseCommandComplete(buf, len, &cc);
        HciCommandStatus cs{};
        (void)HciParseCommandStatus(buf, len, &cs);
        HciReadLocalVersion lv{};
        (void)HciParseReadLocalVersion(buf, len, &lv);
        HciReadBdAddr bd{};
        (void)HciParseReadBdAddr(buf, len, &bd);
    }
    // Also exercise body parsers on unprefixed buffers directly.
    HciCommandComplete cc2{};
    (void)HciParseCommandComplete(buf, len, &cc2);
    HciCommandStatus cs2{};
    (void)HciParseCommandStatus(buf, len, &cs2);
    HciReadLocalVersion lv2{};
    (void)HciParseReadLocalVersion(buf, len, &lv2);
    HciReadBdAddr bd2{};
    (void)HciParseReadBdAddr(buf, len, &bd2);
}

void DiffCppVsRust(const u8* buf, u32 len)
{
    HciEventHeader ev{};
    DuetosHciEvent rev{};
    const bool c_ev = HciParseEventHeader(buf, len, &ev);
    const bool r_ev = duetos_hci_parse_event_header(buf, len, &rev) && rev.ok != 0;
    if (c_ev != r_ev)
        __builtin_trap();
    if (c_ev)
    {
        if (ev.event_code != rev.event_code || ev.parameter_total_length != rev.param_total_length)
            __builtin_trap();
        if (rev.param_total_length > 0 && (ev.parameters != buf + rev.param_off || ev.parameters < buf ||
                                           ev.parameters + ev.parameters_size > buf + len))
            __builtin_trap();
        if (rev.param_total_length == 0 && ev.parameters != nullptr)
            __builtin_trap();
    }

    HciCommandComplete cc{};
    DuetosHciCommandComplete rcc{};
    const bool c_cc = HciParseCommandComplete(buf, len, &cc);
    const bool r_cc = duetos_hci_parse_command_complete(buf, len, &rcc) && rcc.ok != 0;
    if (c_cc != r_cc)
        __builtin_trap();
    if (c_cc)
    {
        if (cc.command_opcode != rcc.command_opcode || cc.return_parameters_size != rcc.return_parameters_size)
            __builtin_trap();
        if (rcc.return_parameters_size > 0 &&
            (cc.return_parameters != buf + rcc.return_parameters_off || cc.return_parameters < buf ||
             cc.return_parameters + cc.return_parameters_size > buf + len))
            __builtin_trap();
        if (rcc.return_parameters_size == 0 && cc.return_parameters != nullptr)
            __builtin_trap();
    }

    HciCommandStatus cs{};
    DuetosHciCommandStatus rcs{};
    const bool c_cs = HciParseCommandStatus(buf, len, &cs);
    const bool r_cs = duetos_hci_parse_command_status(buf, len, &rcs) && rcs.ok != 0;
    if (c_cs != r_cs || (c_cs && (cs.status != rcs.status || cs.command_opcode != rcs.command_opcode)))
        __builtin_trap();
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    BtHidInit();
    BtHidSetAclSink(&NoopAclSink);
    (void)BtHidRegisterLeKeyboard(kLeHandle, kLeAttReportHandle);
    (void)BtHidRegisterClassicKeyboard(kClassicHandle, kClassicInterruptCid);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0)
        return 0;

    const u8 sel = u8(data[0] & 0x0Fu);
    const u8* buf = data + 1;
    const usize len = size - 1;
    const u32 len32 = static_cast<u32>(len > 0xFFFFFFFFu ? 0xFFFFFFFFu : len);

    switch (sel)
    {
    case 0:
        RunCppHciParsers(buf, len32);
        DiffCppVsRust(buf, len32);
        VerifyCommandBuilders(buf, len);
        break;
    case 1:
    {
        DuetosHciEvent ev{};
        if (duetos_hci_parse_event_header(buf, len, &ev))
        {
            DuetosHciCommandComplete cc{};
            DuetosHciCommandStatus cs{};
            DuetosHciDisconnectionComplete dc{};
            DuetosHciReadLocalVersion lv{};
            DuetosHciReadBdAddr bd{};
            (void)duetos_hci_parse_command_complete(buf, len, &cc);
            (void)duetos_hci_parse_command_status(buf, len, &cs);
            (void)duetos_hci_parse_disconnection_complete(buf, len, &dc);
            (void)duetos_hci_parse_read_local_version(buf, len, &lv);
            (void)duetos_hci_parse_read_bd_addr(buf, len, &bd);
        }
        break;
    }
    case 2:
    {
        DuetosHciCommandComplete cc{};
        (void)duetos_hci_parse_command_complete(buf, len, &cc);
        break;
    }
    case 3:
    {
        DuetosHciCommandStatus cs{};
        (void)duetos_hci_parse_command_status(buf, len, &cs);
        break;
    }
    case 4:
    {
        DuetosHciDisconnectionComplete dc{};
        (void)duetos_hci_parse_disconnection_complete(buf, len, &dc);
        break;
    }
    case 6:
    {
        DuetosHciReadLocalVersion lv{};
        (void)duetos_hci_parse_read_local_version(buf, len, &lv);
        break;
    }
    case 7:
    {
        DuetosHciReadBdAddr bd{};
        (void)duetos_hci_parse_read_bd_addr(buf, len, &bd);
        break;
    }
    case 8:
    {
        BtHidAclHeader acl{};
        const u8* payload = nullptr;
        u32 plen = 0;
        if (BtHidParseAclHeader(buf, len32, &acl, &payload, &plen))
        {
            u16 cid = 0;
            const u8* sdu = nullptr;
            u32 sdu_len = 0;
            if (BtHidParseL2cap(payload, plen, &cid, &sdu, &sdu_len))
            {
                u8 report[8]{};
                (void)BtHidExtractBootReport(BtHidKind::LeHogp, kLeAttReportHandle, sdu, sdu_len, report);
                (void)BtHidExtractBootReport(BtHidKind::Classic, 0, sdu, sdu_len, report);
            }
        }
        break;
    }
    case 9:
    {
        u16 cid = 0;
        const u8* sdu = nullptr;
        u32 sdu_len = 0;
        if (BtHidParseL2cap(buf, len32, &cid, &sdu, &sdu_len))
        {
            u8 report[8]{};
            (void)BtHidExtractBootReport(BtHidKind::LeHogp, kLeAttReportHandle, sdu, sdu_len, report);
            (void)BtHidExtractBootReport(BtHidKind::Classic, 0, sdu, sdu_len, report);
        }
        break;
    }
    case 10:
    {
        const u16 att_handle = (len >= 2) ? u16(buf[0] | (u16(buf[1]) << 8)) : kLeAttReportHandle;
        const u8* att_sdu = (len >= 2) ? buf + 2 : buf;
        const u32 att_len = (len >= 2) ? len32 - 2u : len32;
        u8 report[8]{};
        (void)BtHidExtractBootReport(BtHidKind::LeHogp, att_handle, att_sdu, att_len, report);
        (void)BtHidExtractBootReport(BtHidKind::LeHogp, kLeAttReportHandle, buf, len32, report);
        break;
    }
    case 11:
    {
        u8 report[8]{};
        (void)BtHidExtractBootReport(BtHidKind::Classic, 0, buf, len32, report);
        break;
    }
    case 12:
        BtHidDeliverAcl(buf, len32);
        break;
    case 13:
    {
        // Chunked multi-packet ACL delivery for L2CAP START+CONT reassembly.
        usize off = 0;
        for (u32 n = 0; n < 8 && off < len; ++n)
        {
            const u32 chunk = buf[off++];
            const u32 avail = static_cast<u32>(len - off);
            const u32 pkt_len = chunk <= avail ? chunk : avail;
            BtHidDeliverAcl(buf + off, pkt_len);
            off += pkt_len;
        }
        break;
    }
    case 14:
    {
        if (len >= 4)
        {
            const u16 dyn_handle = u16((u16(buf[0]) | (u16(buf[1]) << 8)) & 0x0EFFu);
            const u16 dyn_param = u16(buf[2] | (u16(buf[3]) << 8));
            if (dyn_handle != kLeHandle && dyn_handle != kClassicHandle)
            {
                if ((buf[0] & 1u) != 0)
                    (void)BtHidRegisterLeKeyboard(dyn_handle, dyn_param);
                else
                    (void)BtHidRegisterClassicKeyboard(dyn_handle, dyn_param);
                BtHidDeliverAcl(buf + 4, len32 - 4u);
                BtHidUnregister(dyn_handle);
            }
        }
        break;
    }
    default:
    {
        RunCppHciParsers(buf, len32);
        DuetosHciEvent ev{};
        (void)duetos_hci_parse_event_header(buf, len, &ev);
        BtHidDeliverAcl(buf, len32);
        break;
    }
    }

    return 0;
}
