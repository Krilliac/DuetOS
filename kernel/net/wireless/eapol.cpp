#include "net/wireless/eapol.h"

#include "core/panic.h"
#include "crypto/hmac.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "net/wireless/wifi_diag.h"

namespace duetos::net::wireless
{

namespace
{

u16 ReadBe16(const u8* buf, u32 off)
{
    return static_cast<u16>((static_cast<u16>(buf[off]) << 8u) | static_cast<u16>(buf[off + 1u]));
}

void WriteBe16(u8* buf, u32 off, u16 v)
{
    buf[off] = static_cast<u8>((v >> 8u) & 0xFFu);
    buf[off + 1u] = static_cast<u8>(v & 0xFFu);
}

void CopyBytes(u8* dst, const u8* src, u32 len)
{
    for (u32 i = 0; i < len; ++i)
        dst[i] = src[i];
}

void ZeroBytes(u8* dst, u32 len)
{
    for (u32 i = 0; i < len; ++i)
        dst[i] = 0;
}

// Offset of the MIC field within an EAPOL key body (after the 4-byte EAPOL header):
// 1 (descriptor_type) + 2 (key_info) + 2 (key_length) + 8 (replay) + 32 (nonce)
// + 16 (iv) + 8 (rsc) + 8 (reserved) = 77.
constexpr u32 kMicOffsetInBody = 1u + 2u + 2u + 8u + 32u + 16u + 8u + 8u;

// ---------------------------------------------------------------------------
// Self-contained FIPS 197 AES-128 forward block cipher + RFC 4493 AES-128-CMAC.
// Kept TU-local so standalone EAPOL host/fuzz targets (which link only
// eapol.cpp + hmac/sha1/sha256) remain self-contained with zero extra link
// dependencies while supporting WPA3-SAE / FT / PSK-SHA256 KDV=3/0 MICs.
// ---------------------------------------------------------------------------

constexpr u8 kAesSBox[256] = {
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76, 0xCA, 0x82, 0xC9,
    0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0, 0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F,
    0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15, 0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07,
    0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75, 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3,
    0x29, 0xE3, 0x2F, 0x84, 0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58,
    0xCF, 0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8, 0x51, 0xA3,
    0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2, 0xCD, 0x0C, 0x13, 0xEC, 0x5F,
    0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73, 0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88,
    0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB, 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC,
    0x62, 0x91, 0x95, 0xE4, 0x79, 0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A,
    0xAE, 0x08, 0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A, 0x70,
    0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E, 0xE1, 0xF8, 0x98, 0x11,
    0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF, 0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42,
    0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16};

constexpr u8 kAesRcon[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36};

u8 AesXTime(u8 b)
{
    return static_cast<u8>((static_cast<u32>(b) << 1u) ^ (((static_cast<u32>(b) >> 7u) & 1u) * 0x1Bu));
}

void Aes128ExpandKey(const u8 key[16], u8 rk[176])
{
    for (u32 i = 0; i < 16u; ++i)
        rk[i] = key[i];
    for (u32 i = 4u; i < 44u; ++i)
    {
        u8 t0 = rk[(i - 1u) * 4u + 0u];
        u8 t1 = rk[(i - 1u) * 4u + 1u];
        u8 t2 = rk[(i - 1u) * 4u + 2u];
        u8 t3 = rk[(i - 1u) * 4u + 3u];
        if ((i & 3u) == 0u)
        {
            const u8 r0 = t0;
            t0 = static_cast<u8>(kAesSBox[t1] ^ kAesRcon[i >> 2u]);
            t1 = kAesSBox[t2];
            t2 = kAesSBox[t3];
            t3 = kAesSBox[r0];
        }
        rk[i * 4u + 0u] = static_cast<u8>(rk[(i - 4u) * 4u + 0u] ^ t0);
        rk[i * 4u + 1u] = static_cast<u8>(rk[(i - 4u) * 4u + 1u] ^ t1);
        rk[i * 4u + 2u] = static_cast<u8>(rk[(i - 4u) * 4u + 2u] ^ t2);
        rk[i * 4u + 3u] = static_cast<u8>(rk[(i - 4u) * 4u + 3u] ^ t3);
    }
}

void Aes128EncryptBlock(const u8 rk[176], const u8 in[16], u8 out[16])
{
    u8 s[16];
    duetos::crypto::ScopeWipe wipe_s{s, sizeof(s)};
    for (u32 i = 0; i < 16u; ++i)
        s[i] = static_cast<u8>(in[i] ^ rk[i]);

    for (u32 round = 1u; round <= 10u; ++round)
    {
        for (u32 i = 0; i < 16u; ++i)
            s[i] = kAesSBox[s[i]];

        // ShiftRows
        u8 t = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t;

        t = s[2];
        s[2] = s[10];
        s[10] = t;
        t = s[6];
        s[6] = s[14];
        s[14] = t;

        t = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t;

        if (round < 10u)
        {
            for (u32 c = 0; c < 4u; ++c)
            {
                const u32 b = c * 4u;
                const u8 a0 = s[b + 0u];
                const u8 a1 = s[b + 1u];
                const u8 a2 = s[b + 2u];
                const u8 a3 = s[b + 3u];
                s[b + 0u] = static_cast<u8>(AesXTime(a0) ^ AesXTime(a1) ^ a1 ^ a2 ^ a3);
                s[b + 1u] = static_cast<u8>(a0 ^ AesXTime(a1) ^ AesXTime(a2) ^ a2 ^ a3);
                s[b + 2u] = static_cast<u8>(a0 ^ a1 ^ AesXTime(a2) ^ AesXTime(a3) ^ a3);
                s[b + 3u] = static_cast<u8>(AesXTime(a0) ^ a0 ^ a1 ^ a2 ^ AesXTime(a3));
            }
        }

        const u8* rkey = rk + round * 16u;
        for (u32 i = 0; i < 16u; ++i)
            s[i] = static_cast<u8>(s[i] ^ rkey[i]);
    }

    for (u32 i = 0; i < 16u; ++i)
        out[i] = s[i];
}

void CmacDoubleSubkey(const u8 in[16], u8 out[16])
{
    const u8 msb = static_cast<u8>((in[0] >> 7u) & 1u);
    for (u32 i = 0; i < 15u; ++i)
        out[i] = static_cast<u8>((in[i] << 1u) | (in[i + 1u] >> 7u));
    out[15] = static_cast<u8>((in[15] << 1u) ^ (msb * 0x87u));
}

bool ComputeEapolMic(const u8* frame_zeroed_mic, u32 total_len, const u8* kck, u32 kck_len, u16 kdv, u8 out_mic[16])
{
    if (kdv == kKdvHmacSha1)
    {
        u8 mac[20];
        duetos::crypto::ScopeWipe wipe_mac{mac, sizeof(mac)};
        duetos::crypto::HmacSha1(kck, kck_len, frame_zeroed_mic, total_len, mac);
        for (u32 i = 0; i < kEapolMicBytes; ++i)
            out_mic[i] = mac[i];
        return true;
    }
    if (kdv == kKdvAesCmac || kdv == kKdvAkmDefined)
    {
        if (kck_len < 16u)
            return false;
        auto cr = EapolAes128Cmac(kck, frame_zeroed_mic, total_len, out_mic);
        return cr.has_value();
    }
    return false;
}

u16 KdvForAkm(EapolAkmSuite akm)
{
    switch (akm)
    {
    case EapolAkmSuite::Psk:
        return kKdvHmacSha1;
    case EapolAkmSuite::PskSha256:
    case EapolAkmSuite::Sae:
        return kKdvAesCmac;
    default:
        return 0xFFFFu;
    }
}

} // namespace

EapolAkmSuite EapolParseAkmSuiteSelector(const u8 selector[4])
{
    if (selector == nullptr)
        return EapolAkmSuite::None;
    if (selector[0] != 0x00u || selector[1] != 0x0Fu || selector[2] != 0xACu)
        return EapolAkmSuite::None;
    switch (selector[3])
    {
    case 2u:
        return EapolAkmSuite::Psk;
    case 6u:
        return EapolAkmSuite::PskSha256;
    case 8u:
        return EapolAkmSuite::Sae;
    default:
        return EapolAkmSuite::None;
    }
}

void EapolEncodeAkmSuiteSelector(EapolAkmSuite akm, u8 out_selector[4])
{
    if (out_selector == nullptr)
        return;
    out_selector[0] = 0x00u;
    out_selector[1] = 0x0Fu;
    out_selector[2] = 0xACu;
    out_selector[3] = static_cast<u8>(akm);
}

::duetos::core::Result<void> EapolPreparePmkHandoff(EapolAkmSuite akm, const u8 pmk[kEapolPmkBytes], const u8* pmkid,
                                                    u32 pmkid_len, EapolPmkHandoff* out)
{
    if (out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out = {};
    if (pmk == nullptr || duetos::crypto::ConstTimeIsZero(pmk, kEapolPmkBytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (pmkid_len != 0u && (pmkid == nullptr || pmkid_len != kEapolPmkidBytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    switch (akm)
    {
    case EapolAkmSuite::Psk:
        out->key_descriptor_version = kKdvHmacSha1;
        out->use_kdf_sha256 = false;
        out->use_aes_cmac_mic = false;
        break;
    case EapolAkmSuite::PskSha256:
    case EapolAkmSuite::Sae:
        out->key_descriptor_version = kKdvAesCmac;
        out->use_kdf_sha256 = true;
        out->use_aes_cmac_mic = true;
        break;
    default:
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    out->akm = akm;
    CopyBytes(out->pmk, pmk, kEapolPmkBytes);
    if (pmkid_len == kEapolPmkidBytes)
    {
        CopyBytes(out->pmkid, pmkid, kEapolPmkidBytes);
        out->pmkid_valid = true;
    }
    out->valid = true;
    diag::RecordOk(diag::Layer::KeyMgmt, "pmk-handoff", static_cast<u64>(akm), out->pmkid_valid ? 1u : 0u,
                   out->key_descriptor_version);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> EapolAes128Cmac(const u8 key[16], const u8* data, u32 data_len, u8 out[16])
{
    if (key == nullptr || out == nullptr || (data == nullptr && data_len > 0u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u8 rk[176];
    u8 zero_blk[16] = {};
    u8 sub_l[16];
    u8 k1[16];
    u8 k2[16];
    u8 x[16] = {};
    u8 y[16] = {};
    u8 m_last[16] = {};

    duetos::crypto::ScopeWipe wipe_rk{rk, sizeof(rk)};
    duetos::crypto::ScopeWipe wipe_l{sub_l, sizeof(sub_l)};
    duetos::crypto::ScopeWipe wipe_k1{k1, sizeof(k1)};
    duetos::crypto::ScopeWipe wipe_k2{k2, sizeof(k2)};
    duetos::crypto::ScopeWipe wipe_x{x, sizeof(x)};
    duetos::crypto::ScopeWipe wipe_y{y, sizeof(y)};
    duetos::crypto::ScopeWipe wipe_ml{m_last, sizeof(m_last)};

    Aes128ExpandKey(key, rk);
    Aes128EncryptBlock(rk, zero_blk, sub_l);
    CmacDoubleSubkey(sub_l, k1);
    CmacDoubleSubkey(k1, k2);

    const u32 num_blocks = EapolCmacBlockCount(data_len);
    const bool last_complete = (data_len > 0u) && ((data_len & 15u) == 0u);

    for (u32 blk = 0; blk + 1u < num_blocks; ++blk)
    {
        const u32 off = blk * 16u;
        for (u32 i = 0; i < 16u; ++i)
            y[i] = static_cast<u8>(x[i] ^ data[off + i]);
        Aes128EncryptBlock(rk, y, x);
    }

    const u32 last_off = (num_blocks - 1u) * 16u;
    if (last_complete)
    {
        for (u32 i = 0; i < 16u; ++i)
            m_last[i] = static_cast<u8>(data[last_off + i] ^ k1[i]);
    }
    else
    {
        const u32 rem = data_len - last_off;
        for (u32 i = 0; i < rem; ++i)
            m_last[i] = data[last_off + i];
        m_last[rem] = 0x80u;
        for (u32 i = 0; i < 16u; ++i)
            m_last[i] = static_cast<u8>(m_last[i] ^ k2[i]);
    }

    for (u32 i = 0; i < 16u; ++i)
        y[i] = static_cast<u8>(x[i] ^ m_last[i]);
    Aes128EncryptBlock(rk, y, out);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> EapolBuildPmkidKde(const u8 pmkid[kEapolPmkidBytes], u8* out_buf, u32 cap, u32* out_len)
{
    if (pmkid == nullptr || out_buf == nullptr || out_len == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cap < kEapolPmkidKdeBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    out_buf[0] = 0xDDu; // KDE type
    out_buf[1] = 20u;   // OUI(3) + DataType(1) + PMKID(16)
    out_buf[2] = 0x00u;
    out_buf[3] = 0x0Fu;
    out_buf[4] = 0xACu;
    out_buf[5] = 0x04u; // PMKID KDE data type per IEEE 802.11-2020 Table 12-6
    CopyBytes(out_buf + 6u, pmkid, kEapolPmkidBytes);
    *out_len = kEapolPmkidKdeBytes;
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> EapolExtractPmkidKde(const u8* key_data, u32 key_data_len, u8 out_pmkid[kEapolPmkidBytes])
{
    if (key_data == nullptr || out_pmkid == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u32 off = 0;
    while (off + 2u <= key_data_len)
    {
        const u8 type = key_data[off];
        const u8 len = key_data[off + 1u];
        if (type == 0xDDu && len == 0u)
            break; // 802.11i KeyData padding sentinel
        if (off + 2u + static_cast<u32>(len) > key_data_len)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        if (type == 0xDDu && len == 20u && key_data[off + 2u] == 0x00u && key_data[off + 3u] == 0x0Fu &&
            key_data[off + 4u] == 0xACu && key_data[off + 5u] == 0x04u)
        {
            CopyBytes(out_pmkid, key_data + off + 6u, kEapolPmkidBytes);
            return ::duetos::core::Result<void>{};
        }
        off += 2u + static_cast<u32>(len);
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
}

::duetos::core::Result<void> EapolKeyParse(const u8* frame, u32 len, EapolKeyFrame* out)
{
    if (frame == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out = {};
    if (len < kEapolHdrBytes + kEapolKeyFixedBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // EAPOL header (4 bytes).
    out->version = frame[0];
    out->packet_type = frame[1];
    out->body_length = ReadBe16(frame, 2);
    if (out->packet_type != kEapolPacketTypeKey)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/eapol", "parse: non-key EAPOL packet_type",
                     static_cast<u64>(out->packet_type));
        diag::RecordErr(diag::Layer::Eapol, "key-parse-bad-pkt", static_cast<u32>(::duetos::core::ErrorCode::Corrupt),
                        out->packet_type, 0, 0);
        *out = {};
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (out->body_length < kEapolKeyFixedBytes || kEapolHdrBytes + static_cast<u32>(out->body_length) > len)
    {
        KLOG_WARN_2V("net/wireless/eapol", "parse: truncated body", "body_length", static_cast<u64>(out->body_length),
                     "frame_len", static_cast<u64>(len));
        diag::RecordErr(diag::Layer::Eapol, "key-parse-trunc", static_cast<u32>(::duetos::core::ErrorCode::Corrupt),
                        out->body_length, len, 0);
        *out = {};
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    // EAPOL-Key body fields. Body starts at offset 4.
    const u8* body = frame + kEapolHdrBytes;
    u32 off = 0;
    out->descriptor_type = body[off++];
    out->key_info = ReadBe16(body, off);
    off += 2u;
    out->key_length = ReadBe16(body, off);
    off += 2u;
    CopyBytes(out->replay_counter, body + off, kEapolReplayBytes);
    off += kEapolReplayBytes;
    CopyBytes(out->key_nonce, body + off, kEapolNonceBytes);
    off += kEapolNonceBytes;
    CopyBytes(out->eapol_key_iv, body + off, kEapolIvBytes);
    off += kEapolIvBytes;
    CopyBytes(out->key_rsc, body + off, kEapolRscBytes);
    off += kEapolRscBytes;
    CopyBytes(out->reserved, body + off, 8u);
    off += 8u;
    CopyBytes(out->key_mic, body + off, kEapolMicBytes);
    off += kEapolMicBytes;
    out->key_data_len = ReadBe16(body, off);
    off += 2u;

    if (off + out->key_data_len > out->body_length)
    {
        KLOG_WARN_2V("net/wireless/eapol", "parse: key_data overruns body", "key_data_len",
                     static_cast<u64>(out->key_data_len), "body_length", static_cast<u64>(out->body_length));
        diag::RecordErr(diag::Layer::Eapol, "key-parse-data-trunc",
                        static_cast<u32>(::duetos::core::ErrorCode::Corrupt), out->key_data_len, out->body_length, 0);
        *out = {};
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    out->key_data = body + off;

    out->eapol_body = body;
    out->eapol_body_len = out->body_length;
    out->mic_offset_in_body = kMicOffsetInBody;

    diag::RecordOk(diag::Layer::Eapol, "key-parse-ok", out->key_info, out->key_data_len, out->descriptor_type);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> EapolKeyBuild(const EapolKeyFrame& f, u8* out_buf, u32 cap, u32* out_len)
{
    if (out_buf == nullptr || out_len == nullptr || (f.key_data_len > 0u && f.key_data == nullptr))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u32 body_len = kEapolKeyFixedBytes + f.key_data_len;
    const u32 frame_len = kEapolHdrBytes + body_len;
    if (frame_len > cap || f.key_data_len > kEapolKeyDataMaxBytes)
    {
        KLOG_WARN_2V("net/wireless/eapol", "build: capacity exceeded", "want", static_cast<u64>(frame_len), "cap",
                     static_cast<u64>(cap));
        diag::RecordErr(diag::Layer::Eapol, "key-build-cap",
                        static_cast<u32>(::duetos::core::ErrorCode::InvalidArgument), frame_len, cap, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    out_buf[0] = f.version;
    out_buf[1] = kEapolPacketTypeKey;
    WriteBe16(out_buf, 2u, static_cast<u16>(body_len));

    u8* body = out_buf + kEapolHdrBytes;
    u32 off = 0;
    body[off++] = f.descriptor_type;
    WriteBe16(body, off, f.key_info);
    off += 2u;
    WriteBe16(body, off, f.key_length);
    off += 2u;
    CopyBytes(body + off, f.replay_counter, kEapolReplayBytes);
    off += kEapolReplayBytes;
    CopyBytes(body + off, f.key_nonce, kEapolNonceBytes);
    off += kEapolNonceBytes;
    CopyBytes(body + off, f.eapol_key_iv, kEapolIvBytes);
    off += kEapolIvBytes;
    CopyBytes(body + off, f.key_rsc, kEapolRscBytes);
    off += kEapolRscBytes;
    CopyBytes(body + off, f.reserved, 8u);
    off += 8u;
    // MIC is intentionally zero — caller patches via EapolMicPatch.
    ZeroBytes(body + off, kEapolMicBytes);
    off += kEapolMicBytes;
    WriteBe16(body, off, f.key_data_len);
    off += 2u;
    if (f.key_data != nullptr && f.key_data_len > 0u)
        CopyBytes(body + off, f.key_data, f.key_data_len);

    *out_len = frame_len;
    diag::RecordOk(diag::Layer::Eapol, "key-build-ok", f.key_info, f.key_data_len, frame_len);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> EapolMicPatch(u8* frame, u32 len, const u8* kck, u32 kck_len, u16 kdv)
{
    if (frame == nullptr || kck == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (len < kEapolHdrBytes + kEapolKeyFixedBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (frame[1] != kEapolPacketTypeKey)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    u8* body = frame + kEapolHdrBytes;
    const u32 body_len = ReadBe16(frame, 2u);
    if (body_len < kEapolKeyFixedBytes || body_len > len - kEapolHdrBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (kdv != kKdvHmacSha1 && kdv != kKdvAesCmac && kdv != kKdvAkmDefined)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/eapol", "mic-patch: unsupported KDV",
                     static_cast<u64>(kdv));
        diag::RecordErr(diag::Layer::Eapol, "mic-patch-kdv-unsup",
                        static_cast<u32>(::duetos::core::ErrorCode::Unsupported), kdv, 0, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    // Zero the MIC field in-place before computing over the complete
    // EAPOL frame (4-byte header + body) per IEEE 802.11-2020 §12.7.2.
    ZeroBytes(body + kMicOffsetInBody, kEapolMicBytes);

    u8 mic[kEapolMicBytes];
    duetos::crypto::ScopeWipe wipe_mic{mic, sizeof(mic)};
    if (!ComputeEapolMic(frame, kEapolHdrBytes + body_len, kck, kck_len, kdv, mic))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    CopyBytes(body + kMicOffsetInBody, mic, kEapolMicBytes);
    diag::RecordOk(diag::Layer::Eapol, (kdv == kKdvHmacSha1) ? "mic-patch-sha1" : "mic-patch-cmac", body_len, kdv, 0);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> EapolMicVerify(const u8* frame, u32 len, const u8* kck, u32 kck_len, u16 kdv)
{
    if (frame == nullptr || kck == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (len < kEapolHdrBytes + kEapolKeyFixedBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    if (kdv != kKdvHmacSha1 && kdv != kKdvAesCmac && kdv != kKdvAkmDefined)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/eapol", "mic-verify: unsupported KDV",
                     static_cast<u64>(kdv));
        diag::RecordErr(diag::Layer::Eapol, "mic-verify-kdv-unsup",
                        static_cast<u32>(::duetos::core::ErrorCode::Unsupported), kdv, 0, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    if (frame[1] != kEapolPacketTypeKey)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    u8 work[kEapolHdrBytes + kEapolKeyFixedBytes + kEapolKeyDataMaxBytes];
    const u32 body_len = ReadBe16(frame, 2u);
    if (body_len < kEapolKeyFixedBytes || body_len > kEapolKeyFixedBytes + kEapolKeyDataMaxBytes ||
        body_len > len - kEapolHdrBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u32 total_len = kEapolHdrBytes + body_len;
    for (u32 i = 0; i < total_len; ++i)
        work[i] = frame[i];
    ZeroBytes(work + kEapolHdrBytes + kMicOffsetInBody, kEapolMicBytes);

    u8 expected[kEapolMicBytes];
    duetos::crypto::ScopeWipe wipe_exp{expected, sizeof(expected)};
    if (!ComputeEapolMic(work, total_len, kck, kck_len, kdv, expected))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u8* body = frame + kEapolHdrBytes;
    if (!duetos::crypto::ConstTimeEqual(body + kMicOffsetInBody, expected, kEapolMicBytes))
    {
        KLOG_DEBUG_A(::duetos::core::LogArea::Wireless, "net/wireless/eapol", "mic-verify: MIC mismatch");
        diag::RecordErr(diag::Layer::Eapol, "mic-verify-fail", static_cast<u32>(::duetos::core::ErrorCode::Corrupt),
                        kdv, body_len, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    diag::RecordOk(diag::Layer::Eapol, "mic-verify-ok", body_len, kdv, 0);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> EapolMicPatchForAkm(u8* frame, u32 len, const u8* kck, u32 kck_len, EapolAkmSuite akm)
{
    const u16 kdv = KdvForAkm(akm);
    if (kdv == 0xFFFFu)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    return EapolMicPatch(frame, len, kck, kck_len, kdv);
}

::duetos::core::Result<void> EapolMicVerifyForAkm(const u8* frame, u32 len, const u8* kck, u32 kck_len,
                                                  EapolAkmSuite akm)
{
    const u16 kdv = KdvForAkm(akm);
    if (kdv == 0xFFFFu)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    return EapolMicVerify(frame, len, kck, kck_len, kdv);
}

void EapolSelfTest()
{
    KLOG_TRACE_SCOPE("net/wireless/eapol", "EapolSelfTest");
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/eapol",
                "self-test: build/patch/verify round-trip (HMAC-SHA1 + AES-128-CMAC)");
    EapolKeyFrame in{};
    in.version = 2;
    in.packet_type = kEapolPacketTypeKey;
    in.descriptor_type = kEapolKeyDescriptorRsn;
    in.key_info = kKiKeyType | kKiAck | kKdvHmacSha1;
    in.key_length = 16;
    in.key_data_len = 0;
    in.key_data = nullptr;
    for (u32 i = 0; i < kEapolReplayBytes; ++i)
        in.replay_counter[i] = static_cast<u8>(i);
    for (u32 i = 0; i < kEapolNonceBytes; ++i)
        in.key_nonce[i] = static_cast<u8>(0x10u + i);

    u8 frame[256] = {};
    u32 frame_len = 0;
    auto br = EapolKeyBuild(in, frame, sizeof(frame), &frame_len);
    KASSERT(br.has_value(), "net/wireless/eapol", "EAPOL build failed");
    KASSERT(frame_len == kEapolHdrBytes + kEapolKeyFixedBytes, "net/wireless/eapol", "EAPOL build bad length");

    u8 kck[16] = {};
    for (u32 i = 0; i < 16u; ++i)
        kck[i] = static_cast<u8>(0xA0u + i);
    auto pr = EapolMicPatch(frame, frame_len, kck, 16u, kKdvHmacSha1);
    KASSERT(pr.has_value(), "net/wireless/eapol", "EAPOL MIC patch failed");

    auto vr = EapolMicVerify(frame, frame_len, kck, 16u, kKdvHmacSha1);
    KASSERT(vr.has_value(), "net/wireless/eapol", "EAPOL MIC verify failed");

    // Tamper one byte in body -> MIC must fail.
    frame[kEapolHdrBytes + 5u] ^= 0x01u;
    auto vr2 = EapolMicVerify(frame, frame_len, kck, 16u, kKdvHmacSha1);
    KASSERT(!vr2.has_value(), "net/wireless/eapol", "EAPOL MIC verify accepted tampered body");
    frame[kEapolHdrBytes + 5u] ^= 0x01u;

    // Tamper EAPOL header version byte -> MIC must also cover the 4-byte header.
    frame[0] ^= 0x01u;
    auto vr3 = EapolMicVerify(frame, frame_len, kck, 16u, kKdvHmacSha1);
    KASSERT(!vr3.has_value(), "net/wireless/eapol", "EAPOL MIC verify accepted tampered header");
    frame[0] ^= 0x01u;

    // AES-128-CMAC (block-count u32 wrap-freedom + RFC 4493 §4 empty-message KAT + WPA3-SAE AKM MIC round-trip).
    {
        KASSERT(EapolCmacBlockCount(0u) == 1u, "net/wireless/eapol", "CMAC block count(0) failed");
        KASSERT(EapolCmacBlockCount(1u) == 1u, "net/wireless/eapol", "CMAC block count(1) failed");
        KASSERT(EapolCmacBlockCount(16u) == 1u, "net/wireless/eapol", "CMAC block count(16) failed");
        KASSERT(EapolCmacBlockCount(17u) == 2u, "net/wireless/eapol", "CMAC block count(17) failed");
        KASSERT(EapolCmacBlockCount(0xFFFFFFF0u) == 0x0FFFFFFFu, "net/wireless/eapol",
                "CMAC block count(0xFFFFFFF0) failed");
        KASSERT(EapolCmacBlockCount(0xFFFFFFF1u) == 0x10000000u, "net/wireless/eapol",
                "CMAC block count(0xFFFFFFF1) wrapped");
        KASSERT(EapolCmacBlockCount(0xFFFFFFFFu) == 0x10000000u, "net/wireless/eapol",
                "CMAC block count(0xFFFFFFFF) wrapped");

        const u8 rfc_key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
        const u8 want_empty[16] = {0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                                   0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46};
        u8 tag[16] = {};
        auto cr = EapolAes128Cmac(rfc_key, nullptr, 0u, tag);
        KASSERT(cr.has_value() && duetos::crypto::ConstTimeEqual(tag, want_empty, 16u), "net/wireless/eapol",
                "AES-128-CMAC RFC 4493 empty KAT failed");

        auto psae = EapolMicPatchForAkm(frame, frame_len, kck, 16u, EapolAkmSuite::Sae);
        KASSERT(psae.has_value(), "net/wireless/eapol", "SAE AES-CMAC MIC patch failed");
        auto vsae = EapolMicVerifyForAkm(frame, frame_len, kck, 16u, EapolAkmSuite::Sae);
        KASSERT(vsae.has_value(), "net/wireless/eapol", "SAE AES-CMAC MIC verify failed");
    }

    // Parse round-trip — recover the field values.
    EapolKeyFrame out{};
    auto rp = EapolKeyParse(frame, frame_len, &out);
    KASSERT(rp.has_value(), "net/wireless/eapol", "EAPOL parse failed");
    KASSERT(out.descriptor_type == kEapolKeyDescriptorRsn, "net/wireless/eapol", "EAPOL parse desc-type");
    KASSERT(out.key_length == 16u, "net/wireless/eapol", "EAPOL parse key-length");
    KASSERT(out.key_info == in.key_info, "net/wireless/eapol", "EAPOL parse key-info");
    bool nonce_ok = true;
    for (u32 i = 0; i < kEapolNonceBytes; ++i)
        if (out.key_nonce[i] != in.key_nonce[i])
            nonce_ok = false;
    KASSERT(nonce_ok, "net/wireless/eapol", "EAPOL parse nonce mismatch");
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/eapol",
                "self-test OK (build + HMAC-SHA1/AES-CMAC patch + verify + parse)");
}

} // namespace duetos::net::wireless
