// tests/host/test_bt_sdp.cpp
//
// Host tests for kernel/net/bluetooth/sdp.{h,cpp}: data-element parsing,
// ServiceSearchAttributeRequest encoding, HIDDescriptorList extraction,
// the SdpClient continuation loop, and hostile responses (lying lengths,
// oversize continuation, endless continuation, forged transaction IDs,
// truncations of a valid response).

#include "host_test_helper.h"

#include "net/bluetooth/sdp.h"

#include <cstring>
#include <vector>

using namespace duetos;
using namespace duetos::net::bluetooth;

namespace
{

// 5-button wheel mouse report descriptor (52 bytes).
const u8 kMouseDesc[] = {0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19,
                         0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02,
                         0x95, 0x01, 0x75, 0x03, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09,
                         0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xC0, 0xC0};

// AttributeLists: DES{ record DES{ 0x0206 : DES{ DES{ 0x22, text desc } } } }
std::vector<u8> BuildAttrLists(bool with_report_type = true)
{
    std::vector<u8> entry = {0x08, static_cast<u8>(with_report_type ? 0x22 : 0x23), 0x25,
                             static_cast<u8>(sizeof(kMouseDesc))};
    entry.insert(entry.end(), kMouseDesc, kMouseDesc + sizeof(kMouseDesc));
    std::vector<u8> list = {0x35, static_cast<u8>(entry.size())};
    list.insert(list.end(), entry.begin(), entry.end());
    std::vector<u8> outer_list = {0x35, static_cast<u8>(list.size())};
    outer_list.insert(outer_list.end(), list.begin(), list.end());
    // Record: an unrelated attribute first (0x0001 ServiceClassIDList), then 0x0206.
    std::vector<u8> rec = {0x09, 0x00, 0x01, 0x35, 0x03, 0x19, 0x11, 0x24, 0x09, 0x02, 0x06};
    rec.insert(rec.end(), outer_list.begin(), outer_list.end());
    std::vector<u8> recd = {0x35, static_cast<u8>(rec.size())};
    recd.insert(recd.end(), rec.begin(), rec.end());
    std::vector<u8> all = {0x35, static_cast<u8>(recd.size())};
    all.insert(all.end(), recd.begin(), recd.end());
    return all;
}

std::vector<u8> Rsp(u16 tid, const u8* bytes, u32 n, const std::vector<u8>& cont)
{
    std::vector<u8> params;
    params.push_back(static_cast<u8>(n >> 8));
    params.push_back(static_cast<u8>(n & 0xFF));
    params.insert(params.end(), bytes, bytes + n);
    params.push_back(static_cast<u8>(cont.size()));
    params.insert(params.end(), cont.begin(), cont.end());
    std::vector<u8> pdu = {kSdpServiceSearchAttributeRsp, static_cast<u8>(tid >> 8), static_cast<u8>(tid & 0xFF),
                           static_cast<u8>(params.size() >> 8), static_cast<u8>(params.size() & 0xFF)};
    pdu.insert(pdu.end(), params.begin(), params.end());
    return pdu;
}

struct Wire
{
    std::vector<std::vector<u8>> sent;
    int done_calls = 0;
    bool ok = false;
    std::vector<u8> desc;
} g_w;

bool Tx(void*, const u8* pdu, u32 len)
{
    g_w.sent.emplace_back(pdu, pdu + len);
    return true;
}

void Done(void*, bool ok, const u8* d, u32 n)
{
    ++g_w.done_calls;
    g_w.ok = ok;
    if (ok)
        g_w.desc.assign(d, d + n);
}

u16 LastTid()
{
    const auto& s = g_w.sent.back();
    return static_cast<u16>((s[1] << 8) | s[2]);
}

void TestElements()
{
    SdpElement e{};
    const u8 u16e[] = {0x09, 0x12, 0x34};
    EXPECT_TRUE(SdpParseElement(u16e, sizeof(u16e), &e));
    u32 v = 0;
    EXPECT_TRUE(SdpElementUint(e, &v));
    EXPECT_EQ(v, 0x1234u);
    EXPECT_FALSE(SdpParseElement(u16e, 2, &e)); // truncated
    const u8 nil[] = {0x00};
    EXPECT_TRUE(SdpParseElement(nil, 1, &e));
    EXPECT_EQ(e.data_len, 0u);
    const u8 uuid128[17] = {0x1C};
    EXPECT_TRUE(SdpParseElement(uuid128, sizeof(uuid128), &e));
    const u8 bad_uuid[] = {0x18, 0x01}; // UUID with 1-byte size index: invalid
    EXPECT_FALSE(SdpParseElement(bad_uuid, sizeof(bad_uuid), &e));
    const u8 text_short_idx[] = {0x20, 'a'}; // text must use size idx 5..7
    EXPECT_FALSE(SdpParseElement(text_short_idx, sizeof(text_short_idx), &e));
    const u8 reserved[] = {0x48, 0x00}; // type 9 reserved
    EXPECT_FALSE(SdpParseElement(reserved, sizeof(reserved), &e));
    const u8 seq16[] = {0x36, 0x00, 0x02, 0x08, 0x01};
    EXPECT_TRUE(SdpParseElement(seq16, sizeof(seq16), &e));
    EXPECT_EQ(e.header_len, 3u);
    const u8 lying32[] = {0x37, 0xFF, 0xFF, 0xFF, 0xF0, 0x00};
    EXPECT_FALSE(SdpParseElement(lying32, sizeof(lying32), &e)); // no wrap-around
    const u8 u64e[] = {0x0B, 1, 2, 3, 4, 5, 6, 7, 8};
    EXPECT_TRUE(SdpParseElement(u64e, sizeof(u64e), &e));
    EXPECT_FALSE(SdpElementUint(e, &v)); // 8-byte uint not representable
}

void TestRequest()
{
    u8 b[64];
    const u32 n = SdpBuildServiceSearchAttributeReq(b, sizeof(b), 0x0102, kSdpUuidHid, 0x0200,
                                                    kSdpAttrHidDescriptorList, kSdpAttrHidDescriptorList, nullptr, 0);
    const u8 expect[] = {0x06, 0x01, 0x02, 0x00, 0x0F, 0x35, 0x03, 0x19, 0x11, 0x24,
                         0x02, 0x00, 0x35, 0x05, 0x0A, 0x02, 0x06, 0x02, 0x06, 0x00};
    EXPECT_EQ(n, sizeof(expect));
    EXPECT_EQ(std::memcmp(b, expect, sizeof(expect)), 0);
    const u8 cont[17] = {};
    EXPECT_EQ(SdpBuildServiceSearchAttributeReq(b, sizeof(b), 1, kSdpUuidHid, 0x200, 0, 0xFFFF, cont, 17), 0u);
    EXPECT_EQ(SdpBuildServiceSearchAttributeReq(b, sizeof(b), 1, kSdpUuidHid, 6, 0, 0xFFFF, nullptr, 0), 0u);
    EXPECT_EQ(SdpBuildServiceSearchAttributeReq(b, 10, 1, kSdpUuidHid, 0x200, 0, 0xFFFF, nullptr, 0), 0u);
}

void TestExtract()
{
    const auto lists = BuildAttrLists();
    SdpElement attr{};
    EXPECT_TRUE(SdpFindAttribute(lists.data(), static_cast<u32>(lists.size()), kSdpAttrHidDescriptorList, &attr));
    const u8* d = nullptr;
    u32 dl = 0;
    EXPECT_TRUE(SdpExtractHidReportDescriptor(attr, &d, &dl));
    EXPECT_EQ(dl, sizeof(kMouseDesc));
    EXPECT_EQ(std::memcmp(d, kMouseDesc, sizeof(kMouseDesc)), 0);
    SdpElement other{};
    EXPECT_FALSE(SdpFindAttribute(lists.data(), static_cast<u32>(lists.size()), 0x0207, &other));
    // Physical descriptor (0x23) only: no report descriptor.
    const auto phys = BuildAttrLists(false);
    EXPECT_TRUE(SdpFindAttribute(phys.data(), static_cast<u32>(phys.size()), kSdpAttrHidDescriptorList, &attr));
    EXPECT_FALSE(SdpExtractHidReportDescriptor(attr, &d, &dl));
    // Every truncation of the blob fails cleanly.
    for (u32 cut = 0; cut < lists.size(); ++cut)
    {
        std::vector<u8> t(lists.begin(), lists.begin() + cut);
        SdpElement a{};
        if (SdpFindAttribute(t.empty() ? nullptr : t.data(), cut, kSdpAttrHidDescriptorList, &a))
            EXPECT_TRUE(a.data + a.data_len <= t.data() + t.size());
    }
    // Attribute ID that is not uint16 is rejected.
    const u8 badid[] = {0x35, 0x06, 0x35, 0x04, 0x08, 0x01, 0x08, 0x02};
    EXPECT_FALSE(SdpFindAttribute(badid, sizeof(badid), 1, &attr));
}

void TestClientContinuation()
{
    static SdpClient c;
    c.Reset();
    g_w = {};
    c.SetTx(Tx, nullptr);
    c.SetComplete(Done, nullptr);
    EXPECT_TRUE(c.StartHidQuery());
    EXPECT_FALSE(c.StartHidQuery()); // already waiting
    const auto lists = BuildAttrLists();
    const u32 total = static_cast<u32>(lists.size());
    const u32 a = 20, b = 30;
    auto r1 = Rsp(LastTid(), lists.data(), a, {0xAA, 0xBB});
    EXPECT_TRUE(c.HandlePdu(r1.data(), static_cast<u32>(r1.size())));
    EXPECT_EQ(g_w.sent.size(), 2u);
    // The continuation state is echoed at the end of the next request.
    const auto& req2 = g_w.sent.back();
    EXPECT_EQ(req2[req2.size() - 3], 2);
    EXPECT_EQ(req2[req2.size() - 2], 0xAA);
    EXPECT_EQ(req2[req2.size() - 1], 0xBB);
    // A response with a stale transaction ID is ignored.
    auto stale = Rsp(static_cast<u16>(LastTid() - 1), lists.data() + a, b, {0x01});
    EXPECT_FALSE(c.HandlePdu(stale.data(), static_cast<u32>(stale.size())));
    EXPECT_TRUE(c.State() == SdpClientState::WaitResponse);
    auto r2 = Rsp(LastTid(), lists.data() + a, b, {0x01});
    EXPECT_TRUE(c.HandlePdu(r2.data(), static_cast<u32>(r2.size())));
    auto r3 = Rsp(LastTid(), lists.data() + a + b, total - a - b, {});
    EXPECT_TRUE(c.HandlePdu(r3.data(), static_cast<u32>(r3.size())));
    EXPECT_TRUE(c.State() == SdpClientState::Done);
    EXPECT_EQ(g_w.done_calls, 1);
    EXPECT_TRUE(g_w.ok);
    EXPECT_EQ(g_w.desc.size(), sizeof(kMouseDesc));
}

void TestClientHostile()
{
    static SdpClient c;
    const auto lists = BuildAttrLists();

    // Error response.
    c.Reset();
    g_w = {};
    c.SetTx(Tx, nullptr);
    c.SetComplete(Done, nullptr);
    EXPECT_TRUE(c.StartHidQuery());
    const u8 err[] = {
        kSdpErrorRsp, static_cast<u8>(LastTid() >> 8), static_cast<u8>(LastTid() & 0xFF), 0x00, 0x02, 0x00, 0x02};
    EXPECT_TRUE(c.HandlePdu(err, sizeof(err)));
    EXPECT_TRUE(c.State() == SdpClientState::Failed);
    EXPECT_EQ(c.LastErrorCode(), 0x0002);
    EXPECT_FALSE(g_w.ok);

    // AttributeListsByteCount larger than the PDU.
    c.Reset();
    g_w = {};
    c.SetTx(Tx, nullptr);
    c.SetComplete(Done, nullptr);
    EXPECT_TRUE(c.StartHidQuery());
    auto lie = Rsp(LastTid(), lists.data(), 10, {});
    lie[5] = 0x01; // count = 0x010A
    EXPECT_FALSE(c.HandlePdu(lie.data(), static_cast<u32>(lie.size())));
    EXPECT_TRUE(c.State() == SdpClientState::Failed);

    // Continuation state longer than 16 bytes.
    c.Reset();
    g_w = {};
    c.SetTx(Tx, nullptr);
    c.SetComplete(Done, nullptr);
    EXPECT_TRUE(c.StartHidQuery());
    auto longcont = Rsp(LastTid(), lists.data(), 10, std::vector<u8>(17, 0x11));
    EXPECT_FALSE(c.HandlePdu(longcont.data(), static_cast<u32>(longcont.size())));
    EXPECT_TRUE(c.State() == SdpClientState::Failed);

    // Endless continuation: capped by kSdpMaxRounds.
    c.Reset();
    g_w = {};
    c.SetTx(Tx, nullptr);
    c.SetComplete(Done, nullptr);
    EXPECT_TRUE(c.StartHidQuery());
    const u8 junk[4] = {0x35, 0x00, 0x35, 0x00};
    u32 guard = 0;
    while (c.State() == SdpClientState::WaitResponse && guard++ < 1000)
    {
        auto r = Rsp(LastTid(), junk, 1, {0x01});
        (void)c.HandlePdu(r.data(), static_cast<u32>(r.size()));
    }
    EXPECT_TRUE(c.State() == SdpClientState::Failed);
    EXPECT_TRUE(g_w.sent.size() <= kSdpMaxRounds + 1u);

    // Accumulated bytes beyond kSdpMaxAttrBytes.
    c.Reset();
    g_w = {};
    c.SetTx(Tx, nullptr);
    c.SetComplete(Done, nullptr);
    EXPECT_TRUE(c.StartHidQuery());
    std::vector<u8> chunk(600, 0x00);
    guard = 0;
    while (c.State() == SdpClientState::WaitResponse && guard++ < 100)
    {
        auto r = Rsp(LastTid(), chunk.data(), static_cast<u32>(chunk.size()), {0x02});
        (void)c.HandlePdu(r.data(), static_cast<u32>(r.size()));
    }
    EXPECT_TRUE(c.State() == SdpClientState::Failed);
    EXPECT_TRUE(guard <= kSdpMaxAttrBytes / 600u + 1u);

    // Complete response whose blob is garbage -> Failed, callback says no.
    c.Reset();
    g_w = {};
    c.SetTx(Tx, nullptr);
    c.SetComplete(Done, nullptr);
    EXPECT_TRUE(c.StartHidQuery());
    auto garbage = Rsp(LastTid(), junk, sizeof(junk), {});
    EXPECT_FALSE(c.HandlePdu(garbage.data(), static_cast<u32>(garbage.size())));
    EXPECT_EQ(g_w.done_calls, 1);
    EXPECT_FALSE(g_w.ok);

    // Every truncation of a valid single response is rejected or ignored.
    for (u32 cut = 0; cut < 40; ++cut)
    {
        c.Reset();
        g_w = {};
        c.SetTx(Tx, nullptr);
        c.SetComplete(Done, nullptr);
        EXPECT_TRUE(c.StartHidQuery());
        auto full = Rsp(LastTid(), lists.data(), static_cast<u32>(lists.size()), {});
        (void)c.HandlePdu(full.data(), cut);
        EXPECT_FALSE(g_w.ok);
    }
    // Not waiting: PDUs ignored.
    c.Reset();
    auto idle = Rsp(1, lists.data(), static_cast<u32>(lists.size()), {});
    EXPECT_FALSE(c.HandlePdu(idle.data(), static_cast<u32>(idle.size())));
}

} // namespace

int main()
{
    TestElements();
    TestRequest();
    TestExtract();
    TestClientContinuation();
    TestClientHostile();
    return duetos_host_test::finish_main("bt_sdp");
}
