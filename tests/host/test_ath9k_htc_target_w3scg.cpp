// test_ath9k_htc_target_w3scg.cpp -- w3s-cg (triage S18): the ath9k_htc
// firmware download protocol matches Linux hif_usb.c, with the per-chip
// entry address taken from the USB VID/PID-matched target, never the
// blob size.
//
// Drives the REAL kernel/drivers/net/ath9k_htc_fw.cpp and
// kernel/drivers/net/ath9k_htc_upload.cpp. Linux reference
// (drivers/net/wireless/ath/ath9k/hif_usb.{h,c}): every FIRMWARE_DOWNLOAD
// chunk goes to AR9271_FIRMWARE (0x501000) + offset for BOTH chips; only
// FIRMWARE_DOWNLOAD_COMP differs, wValue = AR9271_FIRMWARE_TEXT >> 8
// (0x9030) or AR7010_FIRMWARE_TEXT >> 8 (0x9060). The AR9271 size band
// [24, 96] KiB and the AR7010 band [56, 160] KiB overlap, so a size-first
// classifier cannot pick the entry address.
//
// Checks:
//   - a 72 KiB image parses for either match with download base 0x501000
//     and the matched chip's entry address (0x906000 AR7010, 0x903000 AR9271)
//   - AR9271 and AR7010 upload plans: chunk wValues from 0x5010, finalize
//     0x9030 / 0x9060; AthHtcUploadDrive puts exactly those on the wire
//   - an AR7010-only size (130 KiB) offered for an AR9271 match is Corrupt
//   - an Unknown target is InvalidArgument (nothing to derive from)
//   - both in-kernel boot self-tests pass

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "drivers/net/ath9k_htc_fw.h"
#include "drivers/net/ath9k_htc_upload.h"
#include "drivers/usb/xhci.h"
#include "log/klog.h"
#include "net/wireless/wifi_diag.h"

#include <vector>

using namespace duetos_host_test;
namespace net = duetos::drivers::net;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::core::ErrorCode;

namespace
{

struct WireRequest
{
    u8 bm_request_type;
    u8 b_request;
    u16 w_value;
    u16 w_index;
    u16 length;
};

std::vector<WireRequest> g_wire;

} // namespace

// Host stand-ins for the kernel symbols ath9k_htc_upload.cpp links against.
namespace duetos::drivers::usb::xhci
{
bool XhciControlOut(u8, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, const void*, u16 len)
{
    g_wire.push_back(WireRequest{bmRequestType, bRequest, wValue, wIndex, len});
    return true;
}
} // namespace duetos::drivers::usb::xhci

namespace duetos::net::wireless::diag
{
void RecordOk(Layer, const char*, u64, u64, u64, const char*) {}
void RecordErr(Layer, const char*, u32, u64, u64, u64, const char*) {}
} // namespace duetos::net::wireless::diag

namespace duetos::core
{
TraceScope::TraceScope(const char* subsystem, const char* name)
    : m_subsystem(subsystem), m_name(name), m_enter_us(0u), m_slot(-1)
{
    (void)m_subsystem;
    (void)m_name;
    (void)m_enter_us;
    (void)m_slot;
}
TraceScope::~TraceScope() {}
} // namespace duetos::core

namespace
{

std::vector<u8> Blob(u32 size)
{
    std::vector<u8> v(size);
    for (u32 i = 0; i < size; ++i)
        v[i] = static_cast<u8>((i * 13u + 11u) & 0xFFu);
    return v;
}

void TestOverlapFollowsMatch()
{
    const std::vector<u8> b = Blob(72u * 1024u);

    net::AthHtcFirmwareParsed p7010{};
    const auto r7010 =
        net::AthHtcFirmwareParse(b.data(), static_cast<u32>(b.size()), net::AthHtcTarget::Ar7010, &p7010);
    EXPECT_TRUE(r7010.has_value());
    EXPECT_TRUE(p7010.valid);
    EXPECT_EQ(static_cast<u32>(p7010.target), static_cast<u32>(net::AthHtcTarget::Ar7010));
    EXPECT_EQ(p7010.load_address, 0x00501000u);
    EXPECT_EQ(p7010.entry_address, 0x00906000u);
    EXPECT_EQ(p7010.chunk_count, 18u);
    EXPECT_EQ(p7010.tail_chunk_bytes, net::kAthHtcDownloadChunkBytes);

    net::AthHtcFirmwareParsed p9271{};
    const auto r9271 =
        net::AthHtcFirmwareParse(b.data(), static_cast<u32>(b.size()), net::AthHtcTarget::Ar9271, &p9271);
    EXPECT_TRUE(r9271.has_value());
    EXPECT_EQ(static_cast<u32>(p9271.target), static_cast<u32>(net::AthHtcTarget::Ar9271));
    EXPECT_EQ(p9271.load_address, 0x00501000u);
    EXPECT_EQ(p9271.entry_address, 0x00903000u);
    // Same bytes, same fingerprint: only the target changed.
    EXPECT_EQ(p9271.fletcher32, p7010.fletcher32);
}

// Builds the plan for `target`, drives it on a fake slot and checks every
// request that reached the wire against the Linux hif_usb.c sequence.
void CheckPlanAndWire(net::AthHtcTarget target, u32 size, u16 expect_finalize)
{
    const std::vector<u8> b = Blob(size);
    net::AthHtcFirmwareParsed parsed{};
    EXPECT_TRUE(net::AthHtcFirmwareParse(b.data(), size, target, &parsed).has_value());

    static net::AthHtcUploadPlan plan;
    EXPECT_TRUE(net::AthHtcBuildUploadPlan(parsed, &plan).has_value());
    const u32 chunks = (size + net::kAthHtcDownloadChunkBytes - 1) / net::kAthHtcDownloadChunkBytes;
    EXPECT_EQ(plan.chunk_count, chunks);
    EXPECT_EQ(plan.load_address, 0x00501000u);
    EXPECT_EQ(plan.finalize_wvalue, static_cast<u32>(expect_finalize));
    for (u32 i = 0; i < plan.chunk_count; ++i)
        EXPECT_EQ(plan.chunks[i].wvalue, 0x5010u + i * 0x10u);

    g_wire.clear();
    net::AthHtcUploadResult result{};
    EXPECT_TRUE(net::AthHtcUploadDrive(/*slot_id=*/1, b.data(), size, plan, &result).has_value());
    EXPECT_TRUE(result.ok);
    EXPECT_EQ(result.bytes_sent, size);
    EXPECT_EQ(static_cast<u32>(g_wire.size()), chunks + 1);
    if (g_wire.size() != chunks + 1)
        return;
    for (u32 i = 0; i < chunks; ++i)
    {
        EXPECT_EQ(static_cast<u32>(g_wire[i].bm_request_type), 0x40u);
        EXPECT_EQ(static_cast<u32>(g_wire[i].b_request), 0x30u);
        EXPECT_EQ(static_cast<u32>(g_wire[i].w_value), 0x5010u + i * 0x10u);
        EXPECT_EQ(static_cast<u32>(g_wire[i].w_index), 0u);
    }
    const WireRequest& fin = g_wire[chunks];
    EXPECT_EQ(static_cast<u32>(fin.bm_request_type), 0x40u);
    EXPECT_EQ(static_cast<u32>(fin.b_request), 0x31u);
    EXPECT_EQ(static_cast<u32>(fin.w_value), static_cast<u32>(expect_finalize));
    EXPECT_EQ(static_cast<u32>(fin.length), 0u);
}

void TestUploadPlans()
{
    CheckPlanAndWire(net::AthHtcTarget::Ar9271, 51u * 1024u, 0x9030); // AR9271_FIRMWARE_TEXT >> 8
    CheckPlanAndWire(net::AthHtcTarget::Ar7010, 72u * 1024u, 0x9060); // AR7010_FIRMWARE_TEXT >> 8
    CheckPlanAndWire(net::AthHtcTarget::Ar7010, 130u * 1024u, 0x9060);
}

void TestWrongChipSizeRefused()
{
    const std::vector<u8> big = Blob(130u * 1024u);
    net::AthHtcFirmwareParsed p{};
    const auto r = net::AthHtcFirmwareParse(big.data(), static_cast<u32>(big.size()), net::AthHtcTarget::Ar9271, &p);
    EXPECT_FALSE(r.has_value());
    if (!r.has_value())
        EXPECT_EQ(static_cast<u32>(r.error()), static_cast<u32>(ErrorCode::Corrupt));
    EXPECT_FALSE(p.valid);
    EXPECT_EQ(p.entry_address, 0u);

    // Too small for AR7010 (fits only the AR9271 band).
    const std::vector<u8> small = Blob(40u * 1024u);
    net::AthHtcFirmwareParsed q{};
    const auto rq =
        net::AthHtcFirmwareParse(small.data(), static_cast<u32>(small.size()), net::AthHtcTarget::Ar7010, &q);
    EXPECT_FALSE(rq.has_value());
    EXPECT_FALSE(q.valid);
}

void TestUnknownTarget()
{
    const std::vector<u8> b = Blob(51u * 1024u);
    net::AthHtcFirmwareParsed p{};
    const auto r = net::AthHtcFirmwareParse(b.data(), static_cast<u32>(b.size()), net::AthHtcTarget::Unknown, &p);
    EXPECT_FALSE(r.has_value());
    if (!r.has_value())
        EXPECT_EQ(static_cast<u32>(r.error()), static_cast<u32>(ErrorCode::InvalidArgument));
    EXPECT_FALSE(net::AthHtcSizeFitsTarget(net::AthHtcTarget::Unknown, 51u * 1024u));
    EXPECT_EQ(net::AthHtcEntryAddressForTarget(net::AthHtcTarget::Unknown), 0u);
}

void TestBootSelfTests()
{
    g_crypto_serial.clear();
    net::AthHtcFirmwareSelfTest(); // a failed KASSERT aborts the process
    net::AthHtcUploadSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[ath9k-htc-fw] selftest pass") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[ath9k-htc-upload] selftest pass") != std::string::npos);
}

} // namespace

int main()
{
    TestOverlapFollowsMatch();
    TestUploadPlans();
    TestWrongChipSizeRefused();
    TestUnknownTarget();
    TestBootSelfTests();
    return finish_main("ath9k_htc_target_w3scg");
}
