#include "net/wireless/ccmp.h"

#include "crypto/aes_ccm.h"
#include "crypto/wipe.h"
#include "net/wireless/ext_iv.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "log/klog.h"
#endif

namespace duetos::net::wireless
{

namespace
{

using ::duetos::core::Err;
using ::duetos::core::ErrorCode;
using ::duetos::core::Result;

constexpr u32 kCcmpNonceBytes = 13;
constexpr u32 kCcmpMaxAadBytes = 30; // FC + A1..A3 + SC + A4 + QC

struct HdrShape
{
    bool mgmt;
    bool has_a4;
    bool qos;
    u8 tid;
};

bool ParseHeader(const u8* h, u32 len, HdrShape* s)
{
    if (len < 24u)
        return false;
    const u8 type = static_cast<u8>((h[0] >> 2) & 0x3u);
    const u8 subtype = static_cast<u8>((h[0] >> 4) & 0xFu);
    if (type != 0u && type != 2u) // only management + data frames carry CCMP
        return false;
    s->mgmt = (type == 0u);
    s->has_a4 = (type == 2u) && ((h[1] & 0x03u) == 0x03u);
    s->qos = (type == 2u) && ((subtype & 0x8u) != 0u);
    const bool htc = (h[1] & 0x80u) != 0u && (s->qos || s->mgmt); // +HTC field present
    const u32 qc_off = 24u + (s->has_a4 ? 6u : 0u);
    const u32 expect = qc_off + (s->qos ? 2u : 0u) + (htc ? 4u : 0u);
    if (len != expect)
        return false;
    s->tid = s->qos ? static_cast<u8>(h[qc_off] & 0x0Fu) : static_cast<u8>(0u);
    return true;
}

u32 BuildAad(const u8* h, const HdrShape& s, u8 aad[kCcmpMaxAadBytes])
{
    u8 fc0 = h[0];
    if (!s.mgmt)
        fc0 = static_cast<u8>(fc0 & 0x8Fu); // data: mask subtype bits b4..b6
    u8 fc1 = static_cast<u8>(h[1] & 0xC7u); // Retry, PwrMgt, MoreData -> 0
    fc1 = static_cast<u8>(fc1 | 0x40u);     // Protected -> 1
    if (s.qos)
        fc1 = static_cast<u8>(fc1 & 0x7Fu); // QoS data: Order -> 0
    aad[0] = fc0;
    aad[1] = fc1;
    for (u32 i = 0; i < 18u; ++i)
        aad[2u + i] = h[4u + i];              // A1, A2, A3
    aad[20] = static_cast<u8>(h[22] & 0x0Fu); // SC: fragment number only
    aad[21] = 0u;
    u32 n = 22u;
    if (s.has_a4)
    {
        for (u32 i = 0; i < 6u; ++i)
            aad[n + i] = h[24u + i];
        n += 6u;
    }
    if (s.qos)
    {
        aad[n++] = s.tid; // QC masked to TID
        aad[n++] = 0u;
    }
    return n;
}

void BuildNonce(const u8* h, const HdrShape& s, u64 pn, u8 nonce[kCcmpNonceBytes])
{
    nonce[0] = static_cast<u8>(s.tid | (s.mgmt ? 0x10u : 0u)); // Priority | Management flag
    for (u32 i = 0; i < 6u; ++i)
        nonce[1u + i] = h[10u + i]; // A2
    for (u32 i = 0; i < 6u; ++i)
        nonce[7u + i] = static_cast<u8>((pn >> (8u * (5u - i))) & 0xFFu); // PN5..PN0
}

} // namespace

Result<void> CcmpProtect(const u8 tk[kCcmpTkBytes], const u8* mac_hdr, u32 mac_hdr_len, u64 pn, const u8* pt,
                         u32 pt_len, u8* out, u32 out_cap, u32* out_len)
{
    if (tk == nullptr || mac_hdr == nullptr || out == nullptr || out_len == nullptr || (pt == nullptr && pt_len != 0u))
        return Err{ErrorCode::InvalidArgument};
    if (pn == 0u || pn > kExtIvPnMax || pt_len > 0xFFFFu)
        return Err{ErrorCode::InvalidArgument};
    HdrShape shape{};
    if (!ParseHeader(mac_hdr, mac_hdr_len, &shape))
        return Err{ErrorCode::InvalidArgument};
    if (out_cap < kCcmpOverheadBytes || pt_len > out_cap - kCcmpOverheadBytes)
        return Err{ErrorCode::BufferTooSmall};

    u8 aad[kCcmpMaxAadBytes];
    const u32 aad_len = BuildAad(mac_hdr, shape, aad);
    u8 nonce[kCcmpNonceBytes];
    BuildNonce(mac_hdr, shape, pn, nonce);

    WriteExtIvHeader(out, pn);
    u8* ct = out + kCcmpHeaderBytes;
    const bool ok =
        crypto::AesCcm128Encrypt(tk, nonce, kCcmpNonceBytes, aad, aad_len, pt, pt_len, ct, ct + pt_len, kCcmpMicBytes);
    crypto::VolatileZero(aad, sizeof(aad));
    crypto::VolatileZero(nonce, sizeof(nonce));
    if (!ok)
        return Err{ErrorCode::IoError};
    *out_len = pt_len + kCcmpOverheadBytes;
    return Result<void>{};
}

Result<void> CcmpUnprotect(const u8 tk[kCcmpTkBytes], const u8* mac_hdr, u32 mac_hdr_len, const u8* in, u32 in_len,
                           u64* out_pn, u8* pt_out, u32 pt_cap, u32* pt_len)
{
    if (tk == nullptr || mac_hdr == nullptr || in == nullptr || out_pn == nullptr || pt_out == nullptr ||
        pt_len == nullptr)
        return Err{ErrorCode::InvalidArgument};
    if (in_len < kCcmpOverheadBytes || (in[3] & kExtIvKeyIdByte) == 0u)
        return Err{ErrorCode::Corrupt};
    HdrShape shape{};
    if (!ParseHeader(mac_hdr, mac_hdr_len, &shape))
        return Err{ErrorCode::Corrupt};
    const u32 ct_len = in_len - kCcmpOverheadBytes;
    if (pt_cap < ct_len)
        return Err{ErrorCode::BufferTooSmall};

    const u64 pn = ReadExtIvPn(in);
    if (pn == 0u)
        return Err{ErrorCode::Corrupt};
    u8 aad[kCcmpMaxAadBytes];
    const u32 aad_len = BuildAad(mac_hdr, shape, aad);
    u8 nonce[kCcmpNonceBytes];
    BuildNonce(mac_hdr, shape, pn, nonce);

    const u8* ct = in + kCcmpHeaderBytes;
    const bool ok = crypto::AesCcm128Decrypt(tk, nonce, kCcmpNonceBytes, aad, aad_len, ct, ct_len, ct + ct_len,
                                             kCcmpMicBytes, pt_out);
    crypto::VolatileZero(aad, sizeof(aad));
    crypto::VolatileZero(nonce, sizeof(nonce));
    if (!ok)
        return Err{ErrorCode::Corrupt};
    *out_pn = pn;
    *pt_len = ct_len;
    return Result<void>{};
}

#if !defined(DUETOS_HOST_TEST)

namespace
{
void CcmpSelfTestFail(const char* what, u64 code)
{
    KLOG_WARN_V("net/wireless/ccmp", what, code);
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, code);
}
} // namespace

void CcmpSelfTest()
{
    // IEEE 802.11-2020 Annex J CCMP test vector (PN = 0xB5039776E70C).
    static const u8 tk[16] = {0xc9, 0x7c, 0x1f, 0x67, 0xce, 0x37, 0x11, 0x85,
                              0x51, 0x4a, 0x8a, 0x19, 0xf2, 0xbd, 0xd5, 0x2f};
    static const u8 hdr[24] = {0x08, 0x48, 0xc3, 0x2c, 0x0f, 0xd2, 0xe1, 0x28, 0xa5, 0x7c, 0x50, 0x30,
                               0xf1, 0x84, 0x44, 0x08, 0xab, 0xae, 0xa5, 0xb8, 0xfc, 0xba, 0x80, 0x33};
    static const u8 pt[20] = {0xf8, 0xba, 0x1a, 0x55, 0xd0, 0x2f, 0x85, 0xae, 0x96, 0x7b,
                              0xb6, 0x2f, 0xb6, 0xcd, 0xa8, 0xeb, 0x7e, 0x78, 0xa0, 0x50};
    static const u8 expect[36] = {0x0c, 0xe7, 0x00, 0x20, 0x76, 0x97, 0x03, 0xb5, 0xf3, 0xd0, 0xa2, 0xfe,
                                  0x9a, 0x3d, 0xbf, 0x23, 0x42, 0xa6, 0x43, 0xe4, 0x32, 0x46, 0xe8, 0x0c,
                                  0x3c, 0x04, 0xd0, 0x19, 0x78, 0x45, 0xce, 0x0b, 0x16, 0xf9, 0x76, 0x23};
    constexpr u64 kPn = 0xB5039776E70CULL;

    u8 out[64];
    u32 out_len = 0;
    auto pr = CcmpProtect(tk, hdr, sizeof(hdr), kPn, pt, sizeof(pt), out, sizeof(out), &out_len);
    bool ok = pr.has_value() && out_len == sizeof(expect);
    for (u32 i = 0; ok && i < sizeof(expect); ++i)
        ok = out[i] == expect[i];
    if (!ok)
    {
        CcmpSelfTestFail("CCMP Annex J protect mismatch", 1);
        return;
    }

    u8 rec[64];
    u32 rec_len = 0;
    u64 rec_pn = 0;
    auto ur = CcmpUnprotect(tk, hdr, sizeof(hdr), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len);
    ok = ur.has_value() && rec_pn == kPn && rec_len == sizeof(pt);
    for (u32 i = 0; ok && i < sizeof(pt); ++i)
        ok = rec[i] == pt[i];
    if (!ok)
    {
        CcmpSelfTestFail("CCMP Annex J unprotect mismatch", 2);
        return;
    }

    out[kCcmpHeaderBytes + 5u] ^= 0x01u;
    if (CcmpUnprotect(tk, hdr, sizeof(hdr), out, out_len, &rec_pn, rec, sizeof(rec), &rec_len).has_value())
    {
        CcmpSelfTestFail("CCMP tampered frame accepted", 3);
        return;
    }
    arch::SerialWrite("[wifi-ccmp] PASS - CCMP-128 Annex J KAT + tamper-reject\n");
}

#else

void CcmpSelfTest() {}

#endif

} // namespace duetos::net::wireless
