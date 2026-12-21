#include "net/wireless/ccmp.h"

#include "crypto_host_shims.h"
#include "host_test_helper.h"
#include "net/wireless/ext_iv.h"

#include <cstring>

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::core::ErrorCode;
using duetos::net::wireless::CcmpProtect;
using duetos::net::wireless::CcmpUnprotect;
using duetos::net::wireless::kCcmpHeaderBytes;
using duetos::net::wireless::kCcmpOverheadBytes;
using duetos::net::wireless::kExtIvKeyIdByte;
using duetos::net::wireless::kExtIvPnMax;

void TestAnnexJKatAndTamper()
{
    static const u8 kTk[16] = {0xc9, 0x7c, 0x1f, 0x67, 0xce, 0x37, 0x11, 0x85,
                               0x51, 0x4a, 0x8a, 0x19, 0xf2, 0xbd, 0xd5, 0x2f};
    static const u8 kHdr[24] = {0x08, 0x48, 0xc3, 0x2c, 0x0f, 0xd2, 0xe1, 0x28, 0xa5, 0x7c, 0x50, 0x30,
                                0xf1, 0x84, 0x44, 0x08, 0xab, 0xae, 0xa5, 0xb8, 0xfc, 0xba, 0x80, 0x33};
    static const u8 kPt[20] = {0xf8, 0xba, 0x1a, 0x55, 0xd0, 0x2f, 0x85, 0xae, 0x96, 0x7b,
                               0xb6, 0x2f, 0xb6, 0xcd, 0xa8, 0xeb, 0x7e, 0x78, 0xa0, 0x50};
    static const u8 kExpect[36] = {0x0c, 0xe7, 0x00, 0x20, 0x76, 0x97, 0x03, 0xb5, 0xf3, 0xd0, 0xa2, 0xfe,
                                   0x9a, 0x3d, 0xbf, 0x23, 0x42, 0xa6, 0x43, 0xe4, 0x32, 0x46, 0xe8, 0x0c,
                                   0x3c, 0x04, 0xd0, 0x19, 0x78, 0x45, 0xce, 0x0b, 0x16, 0xf9, 0x76, 0x23};
    constexpr u64 kPn = 0xB5039776E70CULL;

    u8 out[64] = {};
    u32 out_len = 0;
    auto pr = CcmpProtect(kTk, kHdr, sizeof(kHdr), kPn, kPt, sizeof(kPt), out, sizeof(out), &out_len);
    EXPECT_TRUE(pr.has_value());
    EXPECT_EQ(out_len, static_cast<u32>(sizeof(kExpect)));
    EXPECT_EQ(std::memcmp(out, kExpect, sizeof(kExpect)), 0);

    u8 rec[64] = {};
    u32 rec_len = 0;
    u64 rec_pn = 0;
    auto ur = CcmpUnprotect(kTk, kHdr, sizeof(kHdr), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len);
    EXPECT_TRUE(ur.has_value());
    EXPECT_EQ(rec_pn, kPn);
    EXPECT_EQ(rec_len, static_cast<u32>(sizeof(kPt)));
    EXPECT_EQ(std::memcmp(rec, kPt, sizeof(kPt)), 0);

    // Tamper ciphertext -> Corrupt + wipe rec.
    u8 bad[36];
    std::memcpy(bad, out, sizeof(bad));
    bad[kCcmpHeaderBytes + 4u] ^= 0x04u;
    std::memset(rec, 0xCC, sizeof(rec));
    auto r1 = CcmpUnprotect(kTk, kHdr, sizeof(kHdr), bad, sizeof(bad), &rec_pn, rec, sizeof(rec), &rec_len);
    EXPECT_FALSE(r1.has_value());
    EXPECT_EQ(r1.error(), ErrorCode::Corrupt);
    for (u32 i = 0; i < sizeof(kPt); ++i)
        EXPECT_EQ(rec[i], static_cast<u8>(0u));

    // Tamper MIC -> Corrupt + wipe rec.
    std::memcpy(bad, out, sizeof(bad));
    bad[sizeof(bad) - 1u] ^= 0x01u;
    std::memset(rec, 0xDD, sizeof(rec));
    auto r2 = CcmpUnprotect(kTk, kHdr, sizeof(kHdr), bad, sizeof(bad), &rec_pn, rec, sizeof(rec), &rec_len);
    EXPECT_FALSE(r2.has_value());
    EXPECT_EQ(r2.error(), ErrorCode::Corrupt);
    for (u32 i = 0; i < sizeof(kPt); ++i)
        EXPECT_EQ(rec[i], static_cast<u8>(0u));

    // Tamper A2 in MAC header -> Corrupt + wipe rec.
    u8 bad_hdr[24];
    std::memcpy(bad_hdr, kHdr, sizeof(bad_hdr));
    bad_hdr[12] ^= 0x01u;
    std::memset(rec, 0xEE, sizeof(rec));
    auto r3 = CcmpUnprotect(kTk, bad_hdr, sizeof(bad_hdr), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len);
    EXPECT_FALSE(r3.has_value());
    EXPECT_EQ(r3.error(), ErrorCode::Corrupt);
    for (u32 i = 0; i < sizeof(kPt); ++i)
        EXPECT_EQ(rec[i], static_cast<u8>(0u));

    // Masked AAD fields (Retry, PwrMgt, MoreData, data subtype b4..b6, Protected cleared, seq num) ignored.
    u8 masked_hdr[24];
    std::memcpy(masked_hdr, kHdr, sizeof(masked_hdr));
    masked_hdr[0] |= 0x70u;  // subtype b4..b6
    masked_hdr[1] ^= 0x38u;  // Retry/PwrMgt/MoreData
    masked_hdr[1] &= ~0x40u; // Protected cleared
    masked_hdr[22] ^= 0xF0u; // seq num low bits
    masked_hdr[23] ^= 0xFFu; // seq num high bits
    auto r4 = CcmpUnprotect(kTk, masked_hdr, sizeof(masked_hdr), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len);
    EXPECT_TRUE(r4.has_value());
    EXPECT_EQ(std::memcmp(rec, kPt, sizeof(kPt)), 0);

    // Fragment number (SC bits 0..3) IS bound into AAD -> tampering fails.
    std::memcpy(bad_hdr, kHdr, sizeof(bad_hdr));
    bad_hdr[22] ^= 0x01u;
    EXPECT_FALSE(
        CcmpUnprotect(kTk, bad_hdr, sizeof(bad_hdr), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len).has_value());
}

void TestHeaderShapes()
{
    static const u8 kTk[16] = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
                               0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30};
    static const u8 kPt[16] = {'8', '0', '2', '.', '1', '1', '-', 'c', 'c', 'm', 'p', '-', 't', 'e', 's', 't'};

    // 1. 4-address QoS Data header (32 bytes): A4 + TID bound; QC bits 4..15 + QoS Order masked.
    u8 hdr_q4[32] = {};
    hdr_q4[0] = 0x88u; // Data | QoS Data (subtype 8)
    hdr_q4[1] = 0x43u; // Protected | ToDS | FromDS
    for (u32 i = 4; i < 30; ++i)
        hdr_q4[i] = static_cast<u8>(0x10u + i);
    hdr_q4[30] = 0x05u; // TID = 5
    hdr_q4[31] = 0x00u;

    u8 out[64] = {};
    u32 out_len = 0;
    EXPECT_TRUE(
        CcmpProtect(kTk, hdr_q4, sizeof(hdr_q4), 42u, kPt, sizeof(kPt), out, sizeof(out), &out_len).has_value());

    u8 rec[64] = {};
    u32 rec_len = 0;
    u64 rec_pn = 0;
    EXPECT_TRUE(
        CcmpUnprotect(kTk, hdr_q4, sizeof(hdr_q4), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len).has_value());
    EXPECT_EQ(rec_pn, static_cast<u64>(42u));
    EXPECT_EQ(std::memcmp(rec, kPt, sizeof(kPt)), 0);

    // Flipping QC upper bits (not TID) must still authenticate.
    u8 hdr_q4_mut[32];
    std::memcpy(hdr_q4_mut, hdr_q4, sizeof(hdr_q4));
    hdr_q4_mut[30] |= 0xF0u;
    hdr_q4_mut[31] = 0xFFu;
    EXPECT_TRUE(CcmpUnprotect(kTk, hdr_q4_mut, sizeof(hdr_q4_mut), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len)
                    .has_value());

    // Flipping TID must fail.
    std::memcpy(hdr_q4_mut, hdr_q4, sizeof(hdr_q4));
    hdr_q4_mut[30] ^= 0x01u;
    EXPECT_FALSE(CcmpUnprotect(kTk, hdr_q4_mut, sizeof(hdr_q4_mut), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len)
                     .has_value());

    // Flipping A4 must fail.
    std::memcpy(hdr_q4_mut, hdr_q4, sizeof(hdr_q4));
    hdr_q4_mut[27] ^= 0x80u;
    EXPECT_FALSE(CcmpUnprotect(kTk, hdr_q4_mut, sizeof(hdr_q4_mut), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len)
                     .has_value());

    // 2. QoS Data + +HTC (30 bytes: 24 + 2 QC + 4 HTC).
    u8 hdr_htc[30] = {};
    hdr_htc[0] = 0x88u; // QoS Data
    hdr_htc[1] = 0xC1u; // +HTC/Order | Protected | ToDS
    for (u32 i = 4; i < 24; ++i)
        hdr_htc[i] = static_cast<u8>(0x50u + i);
    hdr_htc[24] = 0x03u; // TID = 3
    hdr_htc[26] = 0xAAu; // HTC bytes (not included in AAD)
    hdr_htc[29] = 0xBBu;
    EXPECT_TRUE(
        CcmpProtect(kTk, hdr_htc, sizeof(hdr_htc), 99u, kPt, sizeof(kPt), out, sizeof(out), &out_len).has_value());
    // Mutating the +HTC control bytes does not affect AAD.
    hdr_htc[26] ^= 0xFFu;
    hdr_htc[29] ^= 0xFFu;
    EXPECT_TRUE(
        CcmpUnprotect(kTk, hdr_htc, sizeof(hdr_htc), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len).has_value());
    // Wrong header length (passing 26 instead of 30 when +HTC bit is set) must reject.
    EXPECT_FALSE(CcmpProtect(kTk, hdr_htc, 26u, 99u, kPt, sizeof(kPt), out, sizeof(out), &out_len).has_value());

    // 3. Management frame (type=0, subtype=Action=13 -> 0xD0): nonce mgmt bit + subtype unmasked.
    u8 hdr_mgmt[24] = {};
    hdr_mgmt[0] = 0xD0u; // Management | Action
    hdr_mgmt[1] = 0x40u; // Protected
    for (u32 i = 4; i < 22; ++i)
        hdr_mgmt[i] = static_cast<u8>(0x70u + i);
    u8 out_mgmt[64] = {};
    u32 out_mgmt_len = 0;
    EXPECT_TRUE(
        CcmpProtect(kTk, hdr_mgmt, sizeof(hdr_mgmt), 7u, kPt, sizeof(kPt), out_mgmt, sizeof(out_mgmt), &out_mgmt_len)
            .has_value());
    EXPECT_TRUE(
        CcmpUnprotect(kTk, hdr_mgmt, sizeof(hdr_mgmt), out_mgmt, out_mgmt_len, &rec_pn, rec, sizeof(rec), &rec_len)
            .has_value());
    // Management subtype bits are NOT masked -> changing subtype must fail.
    u8 hdr_mgmt_sub[24];
    std::memcpy(hdr_mgmt_sub, hdr_mgmt, sizeof(hdr_mgmt));
    hdr_mgmt_sub[0] = 0xC0u; // Deauth instead of Action
    EXPECT_FALSE(CcmpUnprotect(kTk, hdr_mgmt_sub, sizeof(hdr_mgmt_sub), out_mgmt, out_mgmt_len, &rec_pn, rec,
                               sizeof(rec), &rec_len)
                     .has_value());

    // Same addresses/PN as Data frame produces a different ciphertext because nonce bit 0x10 differs.
    u8 hdr_data_same[24];
    std::memcpy(hdr_data_same, hdr_mgmt, sizeof(hdr_mgmt));
    hdr_data_same[0] = 0x08u; // Data
    u8 out_data[64] = {};
    u32 out_data_len = 0;
    EXPECT_TRUE(CcmpProtect(kTk, hdr_data_same, sizeof(hdr_data_same), 7u, kPt, sizeof(kPt), out_data, sizeof(out_data),
                            &out_data_len)
                    .has_value());
    EXPECT_NE(std::memcmp(out_mgmt + kCcmpHeaderBytes, out_data + kCcmpHeaderBytes, sizeof(kPt)), 0);
}

void TestRejects()
{
    static const u8 kTk[16] = {1};
    static const u8 kHdr[24] = {0x08, 0x41};
    static const u8 kPt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    u8 out[64] = {};
    u32 out_len = 0;
    u64 rec_pn = 0;

    // Zero PN and PN > 2^48-1 rejected on Protect.
    EXPECT_FALSE(CcmpProtect(kTk, kHdr, sizeof(kHdr), 0u, kPt, sizeof(kPt), out, sizeof(out), &out_len).has_value());
    EXPECT_FALSE(CcmpProtect(kTk, kHdr, sizeof(kHdr), kExtIvPnMax + 1u, kPt, sizeof(kPt), out, sizeof(out), &out_len)
                     .has_value());
    // Plaintext > 65535 rejected upfront on Protect.
    EXPECT_FALSE(CcmpProtect(kTk, kHdr, sizeof(kHdr), 1u, kPt, 65536u, out, 70000u, &out_len).has_value());

    // Control frame (type=1 -> 0x04) rejected.
    u8 ctrl_hdr[24] = {0x04u, 0x40u};
    EXPECT_FALSE(
        CcmpProtect(kTk, ctrl_hdr, sizeof(ctrl_hdr), 1u, kPt, sizeof(kPt), out, sizeof(out), &out_len).has_value());

    // Buffer too small.
    auto bts = CcmpProtect(kTk, kHdr, sizeof(kHdr), 1u, kPt, sizeof(kPt), out, kCcmpOverheadBytes + 7u, &out_len);
    EXPECT_FALSE(bts.has_value());
    EXPECT_EQ(bts.error(), ErrorCode::BufferTooSmall);

    // Zero PN in wire ExtIV header rejected on Unprotect.
    u8 zero_pn_wire[24] = {};
    zero_pn_wire[3] = kExtIvKeyIdByte;
    auto zpn =
        CcmpUnprotect(kTk, kHdr, sizeof(kHdr), zero_pn_wire, sizeof(zero_pn_wire), &rec_pn, out, sizeof(out), &out_len);
    EXPECT_FALSE(zpn.has_value());
    EXPECT_EQ(zpn.error(), ErrorCode::Corrupt);

    // Missing ExtIV bit rejected on Unprotect.
    EXPECT_TRUE(CcmpProtect(kTk, kHdr, sizeof(kHdr), 1u, kPt, sizeof(kPt), out, sizeof(out), &out_len).has_value());
    out[3] = 0x00u;
    u8 rec[32] = {};
    u32 rec_len = 0;
    EXPECT_FALSE(CcmpUnprotect(kTk, kHdr, sizeof(kHdr), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len).has_value());

    // Truncated body rejected.
    EXPECT_FALSE(
        CcmpUnprotect(kTk, kHdr, sizeof(kHdr), out, kCcmpOverheadBytes - 1u, &rec_pn, rec, sizeof(rec), &rec_len)
            .has_value());
}

} // namespace

int main()
{
    TestAnnexJKatAndTamper();
    TestHeaderShapes();
    TestRejects();
    return ::duetos_host_test::finish_main("wifi_ccmp");
}
