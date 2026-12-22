#include "net/wireless/fourway.h"

#include "core/panic.h"
#include "crypto/aes.h"
#include "crypto/aes_keywrap.h"
#include "crypto/prf.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "net/wireless/wifi_diag.h"
#include "util/random.h"

namespace duetos::net::wireless
{

namespace
{

bool MacLess(const u8 a[6], const u8 b[6])
{
    for (u32 i = 0; i < 6; ++i)
    {
        if (a[i] < b[i])
            return true;
        if (a[i] > b[i])
            return false;
    }
    return false;
}

bool NonceLess(const u8 a[32], const u8 b[32])
{
    for (u32 i = 0; i < 32; ++i)
    {
        if (a[i] < b[i])
            return true;
        if (a[i] > b[i])
            return false;
    }
    return false;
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

// Returns true iff 8-byte replay counter `incoming` is strictly
// greater than `last`. Treated as a 64-bit big-endian unsigned
// integer per 802.11i §8.4.2.
bool ReplayGt(const u8 incoming[8], const u8 last[8])
{
    for (u32 i = 0; i < 8; ++i)
    {
        if (incoming[i] > last[i])
            return true;
        if (incoming[i] < last[i])
            return false;
    }
    return false;
}

// Build the PRF seed: min(SPA, AA) || max(SPA, AA) ||
//                     min(SNonce, ANonce) || max(SNonce, ANonce).
// Length: 6 + 6 + 32 + 32 = 76 bytes.
void BuildPrfSeed(const u8 spa[6], const u8 aa[6], const u8 snonce[32], const u8 anonce[32], u8 seed_out[76])
{
    if (MacLess(spa, aa))
    {
        CopyBytes(seed_out, spa, 6);
        CopyBytes(seed_out + 6, aa, 6);
    }
    else
    {
        CopyBytes(seed_out, aa, 6);
        CopyBytes(seed_out + 6, spa, 6);
    }
    if (NonceLess(snonce, anonce))
    {
        CopyBytes(seed_out + 12, snonce, 32);
        CopyBytes(seed_out + 12 + 32, anonce, 32);
    }
    else
    {
        CopyBytes(seed_out + 12, anonce, 32);
        CopyBytes(seed_out + 12 + 32, snonce, 32);
    }
}

// Walk an EAPOL key-data field looking for a GTK KDE.
// KDE format: u8 type=0xDD, u8 len, u8 oui[3]={00:0F:AC},
// u8 data_type=1 (GTK), u8 KeyId+TX, u8 reserved, u8 gtk[N].
//
// Three outcomes:
//   Found       — GTK KDE present and copied into `gtk`.
//   None        — KeyData walked cleanly to the end with no GTK
//                 KDE. Legitimate for early-WPA setups that ship
//                 the GTK in a separate Group Key Handshake.
//   Corrupt     — A KDE length advanced past `key_data_len`, or
//                 the GTK payload is not a valid 16/32-byte key or
//                 exceeded `gtk_capacity`. Caller must fail the
//                 handshake.
enum class GtkKdeResult : u8
{
    None = 0,
    Found = 1,
    Corrupt = 2,
};

GtkKdeResult ExtractGtkKde(const u8* key_data, u32 key_data_len, u8* gtk, u32 gtk_capacity, u32* gtk_len_out,
                           u8* gtk_index_out)
{
    u32 off = 0;
    while (off + 2 <= key_data_len)
    {
        const u8 type = key_data[off];
        const u8 len = key_data[off + 1];
        if (off + 2u + len > key_data_len)
            return GtkKdeResult::Corrupt;
        if (type == 0xDD && len >= 6 && key_data[off + 2] == 0x00 && key_data[off + 3] == 0x0F &&
            key_data[off + 4] == 0xAC && key_data[off + 5] == 0x01)
        {
            // GTK KDE: 6-byte header + 16-byte (CCMP/GCMP-128) or 32-byte (GCMP-256) GTK.
            const u8 key_id_tx = key_data[off + 6];
            // off+7 reserved
            const u32 gtk_bytes = static_cast<u32>(len) - 6u;
            if ((gtk_bytes != 16u && gtk_bytes != 32u) || gtk_bytes > gtk_capacity)
                return GtkKdeResult::Corrupt;
            for (u32 i = 0; i < gtk_bytes; ++i)
                gtk[i] = key_data[off + 8 + i];
            *gtk_len_out = gtk_bytes;
            *gtk_index_out = key_id_tx & 0x03u;
            return GtkKdeResult::Found;
        }
        off += 2u + len;
    }
    return GtkKdeResult::None;
}

// Find the first element `id` in plaintext M3 KeyData (elements and KDEs
// share the ID/length framing). 1 = found (`*out`/`*out_len` cover ID +
// length + body), 0 = absent, -1 = an element overruns the KeyData. The
// 802.11 KeyData pad (0xDD followed by zero bytes) walks as harmless
// zero-length elements.
int FindKeyDataElement(const u8* key_data, u32 key_data_len, u8 id, const u8** out, u32* out_len)
{
    u32 off = 0;
    while (off + 2u <= key_data_len)
    {
        const u8 type = key_data[off];
        const u32 len = key_data[off + 1u];
        if (off + 2u + len > key_data_len)
            return -1;
        if (type == id)
        {
            *out = key_data + off;
            *out_len = 2u + len;
            return 1;
        }
        off += 2u + len;
    }
    return 0;
}

// True when the element `id` in KeyData is present exactly when `want_len`
// is non-zero and then byte-identical to `want`.
bool KeyDataElementMatches(const u8* key_data, u32 key_data_len, u8 id, const u8* want, u32 want_len)
{
    const u8* got = nullptr;
    u32 got_len = 0;
    const int fr = FindKeyDataElement(key_data, key_data_len, id, &got, &got_len);
    if (fr < 0)
        return false;
    if (fr == 0)
        return want_len == 0u;
    if (got_len != want_len)
        return false;
    for (u32 i = 0; i < got_len; ++i)
        if (got[i] != want[i])
            return false;
    return true;
}

} // namespace

const char* FourWayStateName(FourWayState s)
{
    switch (s)
    {
    case FourWayState::Idle:
        return "idle";
    case FourWayState::AwaitingM1:
        return "await-m1";
    case FourWayState::AwaitingM3:
        return "await-m3";
    case FourWayState::AwaitingM4Ack:
        return "await-m4-ack";
    case FourWayState::Established:
        return "established";
    case FourWayState::Failed:
        return "failed";
    default:
        return "?";
    }
}

void FourWayInit(FourWayContext& ctx, const u8 pmk[32], const u8 sta_mac[6], const u8 ap_mac[6], bool sha256,
                 bool aes_cmac)
{
    ctx = {};
    CopyBytes(ctx.pmk, pmk, 32);
    CopyBytes(ctx.sta_mac, sta_mac, 6);
    CopyBytes(ctx.ap_mac, ap_mac, 6);
    ctx.sha256 = sha256;
    ctx.aes_cmac = aes_cmac;
    ctx.state = FourWayState::AwaitingM1;
    KLOG_INFO_A2V(::duetos::core::LogArea::Wireless, "net/wireless/fourway", "4way init", "sha256",
                  static_cast<u64>(sha256 ? 1 : 0), "aes_cmac", static_cast<u64>(aes_cmac ? 1 : 0));
    diag::RecordOk(diag::Layer::Eapol, "4way-init", sha256 ? 1 : 0, aes_cmac ? 1 : 0);
}

void FourWaySetExpectedPmkid(FourWayContext& ctx, const u8 pmkid[kEapolPmkidBytes])
{
    if (pmkid == nullptr)
        return;
    CopyBytes(ctx.expected_pmkid, pmkid, kEapolPmkidBytes);
    ctx.expected_pmkid_valid = true;
    ctx.pmkid_verified = false;
}

bool FourWaySetExpectedApIes(FourWayContext& ctx, const u8* rsn_ie, u32 rsn_ie_len, const u8* rsnxe, u32 rsnxe_len)
{
    if ((rsn_ie == nullptr && rsn_ie_len != 0u) || (rsnxe == nullptr && rsnxe_len != 0u) ||
        rsn_ie_len > kRsnIeCaptureMaxBytes || rsnxe_len > kRsnxeCaptureMaxBytes)
        return false;
    CopyBytes(ctx.ap_rsn_ie, rsn_ie, rsn_ie_len);
    ctx.ap_rsn_ie_len = rsn_ie_len;
    CopyBytes(ctx.ap_rsnxe, rsnxe, rsnxe_len);
    ctx.ap_rsnxe_len = rsnxe_len;
    ctx.ap_ies_bound = true;
    diag::RecordOk(diag::Layer::Eapol, "4way-ap-ies", rsn_ie_len, rsnxe_len, 0);
    return true;
}

void FourWayWipe(FourWayContext& ctx)
{
    duetos::crypto::VolatileZero(&ctx, sizeof(ctx));
}

::duetos::core::Result<void> FourWayProcessIncoming(FourWayContext& ctx, const u8* frame, u32 len)
{
    EapolKeyFrame f{};
    auto pr = EapolKeyParse(frame, len, &f);
    if (!pr.has_value())
        return pr;

    // Replay-counter check: once any message has been accepted, every
    // subsequent incoming replay counter must be strictly greater
    // (including when the initial replay counter was all-zero).
    if (ctx.replay_seen && !ReplayGt(f.replay_counter, ctx.last_replay))
    {
        ++ctx.retries_seen;
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                    "incoming replay counter <= last seen — frame rejected");
        diag::RecordErr(diag::Layer::Eapol, "4way-replay", static_cast<u32>(::duetos::core::ErrorCode::Corrupt), 0, 0,
                        0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    const bool has_mic = (f.key_info & kKiMic) != 0;
    const bool ack = (f.key_info & kKiAck) != 0;
    const bool install = (f.key_info & kKiInstall) != 0;
    const bool secure = (f.key_info & kKiSecure) != 0;
    const bool encrypted = (f.key_info & kKiEncrypted) != 0;
    (void)secure;

    // Classify message:
    //   M1: ACK=1, MIC=0           (pairwise install bit may be 0)
    //   M2: ACK=0, MIC=1           (no Install)
    //   M3: ACK=1, MIC=1, Install=1
    //   M4: ACK=0, MIC=1
    if (ack && !has_mic)
    {
        // M1.
        if (ctx.state != FourWayState::AwaitingM1)
        {
            ++ctx.unexpected_messages;
            KLOG_WARN_AS(::duetos::core::LogArea::Wireless, "net/wireless/fourway", "M1 received in unexpected state",
                         "state", FourWayStateName(ctx.state));
            diag::RecordErr(diag::Layer::Eapol, "4way-m1-unexp", static_cast<u32>(::duetos::core::ErrorCode::BadState),
                            static_cast<u64>(ctx.state), 0, 0);
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
        // M1 carries no MIC, so nothing in it is authenticated: any check that
        // fails here discards this M1 and keeps waiting (state unchanged).
        const u16 m1_kdv = static_cast<u16>(f.key_info & kKiKeyDescriptorVersionMask);
        if (ctx.aes_cmac && m1_kdv != kKdvAesCmac && m1_kdv != kKdvAkmDefined)
        {
            ++ctx.discarded_messages;
            KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                         "M1 KDV downgrade in AES-CMAC mode - M1 discarded", static_cast<u64>(m1_kdv));
            diag::RecordErr(diag::Layer::Eapol, "4way-m1-kdv", static_cast<u32>(::duetos::core::ErrorCode::Corrupt),
                            m1_kdv, 0, 0);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        bool m1_pmkid_matched = false;
        if (ctx.expected_pmkid_valid && f.key_data_len > 0u && f.key_data != nullptr)
        {
            // The PMKID KDE is optional in M1 (IEEE 802.11-2020 12.7.6.2); only
            // a KDE that is present must match. Malformed KeyData is discarded.
            u8 rx_pmkid[kEapolPmkidBytes] = {};
            duetos::crypto::ScopeWipe wipe_pmkid{rx_pmkid, sizeof(rx_pmkid)};
            auto pk = EapolExtractPmkidKde(f.key_data, f.key_data_len, rx_pmkid);
            if (pk.has_value())
            {
                if (!duetos::crypto::ConstTimeEqual(rx_pmkid, ctx.expected_pmkid, kEapolPmkidBytes))
                {
                    ++ctx.discarded_messages;
                    KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                                "M1 PMKID KDE mismatch - M1 discarded");
                    diag::RecordErr(diag::Layer::Eapol, "4way-m1-pmkid",
                                    static_cast<u32>(::duetos::core::ErrorCode::Corrupt), f.key_data_len, 0, 0);
                    return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
                }
                m1_pmkid_matched = true;
            }
            else if (pk.error() != ::duetos::core::ErrorCode::NotFound)
            {
                ++ctx.discarded_messages;
                diag::RecordErr(diag::Layer::Eapol, "4way-m1-keydata", static_cast<u32>(pk.error()), f.key_data_len, 0,
                                0);
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
        }
        // Fresh 256-bit SNonce, drawn before `ctx` changes: with no seeded pool the M1 is discarded and the access
        // point's repeat of it is still accepted later.
        u8 snonce[32];
        if (!::duetos::core::RandomFillKeyBytes(snonce, sizeof(snonce)))
        {
            ++ctx.discarded_messages;
            KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                        "no secure random source - M1 discarded");
            diag::RecordErr(diag::Layer::Eapol, "4way-m1-entropy",
                            static_cast<u32>(::duetos::core::ErrorCode::NotReady), 0, 0, 0);
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
        }
        ctx.pmkid_verified = m1_pmkid_matched;
        CopyBytes(ctx.anonce, f.key_nonce, 32);
        CopyBytes(ctx.last_replay, f.replay_counter, kEapolReplayBytes);
        ctx.replay_seen = true;
        ++ctx.messages_processed;
        CopyBytes(ctx.snonce, snonce, sizeof(snonce));

        // Derive PTK.
        u8 seed[76];
        duetos::crypto::ScopeWipe wipe_seed{seed, sizeof(seed)};
        BuildPrfSeed(ctx.sta_mac, ctx.ap_mac, ctx.snonce, ctx.anonce, seed);
        if (ctx.sha256)
            duetos::crypto::KdfSha256(ctx.pmk, 32, "Pairwise key expansion", seed, 76, kPtkBytes * 8u, ctx.ptk);
        else
            duetos::crypto::Prf(ctx.pmk, 32, "Pairwise key expansion", seed, 76, kPtkBytes * 8u, ctx.ptk);
        ctx.ptk_valid = true;
        ctx.state = FourWayState::AwaitingM3;
        KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                    "M1 processed — PTK derived; awaiting M3");
        diag::RecordOk(diag::Layer::Eapol, "4way-m1-ok", f.key_info, 0, 0);
        return ::duetos::core::Result<void>{};
    }
    if (ack && has_mic && install)
    {
        // M3.
        if (ctx.state != FourWayState::AwaitingM3)
        {
            ++ctx.unexpected_messages;
            KLOG_WARN_AS(::duetos::core::LogArea::Wireless, "net/wireless/fourway", "M3 received in unexpected state",
                         "state", FourWayStateName(ctx.state));
            diag::RecordErr(diag::Layer::Eapol, "4way-m3-unexp", static_cast<u32>(::duetos::core::ErrorCode::BadState),
                            static_cast<u64>(ctx.state), 0, 0);
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
        // Verify KDV and MIC against KCK first. Until the MIC verifies, this
        // M3 is unauthenticated: discard it (IEEE 802.11-2020 12.7.6.4) and
        // keep waiting in AwaitingM3 rather than failing the exchange.
        const u16 m3_kdv = static_cast<u16>(f.key_info & kKiKeyDescriptorVersionMask);
        if (ctx.aes_cmac && m3_kdv != kKdvAesCmac && m3_kdv != kKdvAkmDefined)
        {
            ++ctx.discarded_messages;
            KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                         "M3 KDV downgrade in AES-CMAC mode - M3 discarded", static_cast<u64>(m3_kdv));
            diag::RecordErr(diag::Layer::Eapol, "4way-m3-kdv", static_cast<u32>(::duetos::core::ErrorCode::Corrupt),
                            m3_kdv, 0, 0);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        const u16 kdv = ctx.aes_cmac ? kKdvAesCmac : kKdvHmacSha1;
        auto vr = EapolMicVerify(frame, len, FourWayKck(ctx), kKckBytes, kdv);
        if (!vr.has_value())
        {
            ++ctx.mic_failures;
            ++ctx.discarded_messages;
            KLOG_DEBUG_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                         "M3 MIC verify FAILED - M3 discarded");
            diag::RecordErr(diag::Layer::Eapol, "4way-m3-mic", static_cast<u32>(vr.error()), 0, 0, 0);
            return vr;
        }
        // Past this point the M3 is authenticated by the KCK: any further
        // inconsistency is a genuine protocol failure and fails the exchange.
        // IEEE 802.11-2020 §12.7.6.4: M3 ANonce MUST match the ANonce from M1.
        u8 anonce_diff = 0;
        for (u32 i = 0; i < 32; ++i)
            anonce_diff |= static_cast<u8>(f.key_nonce[i] ^ ctx.anonce[i]);
        if (anonce_diff != 0)
        {
            ++ctx.mic_failures;
            ctx.state = FourWayState::Failed;
            KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                        "M3 ANonce mismatch — handshake aborted");
            diag::RecordErr(diag::Layer::Eapol, "4way-m3-anonce", static_cast<u32>(::duetos::core::ErrorCode::Corrupt),
                            0, 0, 0);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        // RSN M3 carrying KeyData (GTK KDE) MUST be AES-KW encrypted under KEK.
        if (f.key_data_len > 0 && !encrypted)
        {
            ++ctx.mic_failures;
            ctx.state = FourWayState::Failed;
            KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                        "M3 unencrypted KeyData rejected — handshake aborted");
            diag::RecordErr(diag::Layer::Eapol, "4way-m3-plaintext-kd",
                            static_cast<u32>(::duetos::core::ErrorCode::Corrupt), f.key_data_len, 0, 0);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        // Decide which buffer + length we're walking for KDEs. If
        // KeyInfo.Encrypted is set, the KeyData is AES-KW-wrapped
        // under the KEK (upper half of the PTK); we unwrap into a
        // stack-local buffer and walk that instead. Plain KeyData
        // (no Encrypted flag) walks `f.key_data` directly.
        const u8* keydata = f.key_data;
        u32 keydata_len = f.key_data_len;
        // 256 bytes covers a GTK KDE + IGTK KDE + 802.11i pad. The
        // hard ceiling lives at `kAesKwMaxSemiBlocks * 8 = 512` in
        // the AES-KW module; keeping this smaller avoids a
        // kernel-stack hog on the M3 path.
        constexpr u32 kUnwrapScratchMax = 256;
        u8 unwrapped[kUnwrapScratchMax];
        duetos::crypto::ScopeWipe wipe_unwrapped{unwrapped, sizeof(unwrapped)};
        if (encrypted)
        {
            if (f.key_data_len < 24u || (f.key_data_len % 8u) != 0u)
            {
                ++ctx.mic_failures;
                ctx.state = FourWayState::Failed;
                KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                             "M3 encrypted key-data length invalid", static_cast<u64>(f.key_data_len));
                diag::RecordErr(diag::Layer::Eapol, "4way-m3-keydata-len",
                                static_cast<u32>(::duetos::core::ErrorCode::Corrupt), f.key_data_len, 0, 0);
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            const u32 plain_len = f.key_data_len - 8u;
            if (plain_len > kUnwrapScratchMax)
            {
                ctx.state = FourWayState::Failed;
                KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                             "M3 encrypted key-data exceeds unwrap scratch — refusing", static_cast<u64>(plain_len));
                diag::RecordErr(diag::Layer::Eapol, "4way-m3-keydata-too-big",
                                static_cast<u32>(::duetos::core::ErrorCode::Corrupt), plain_len, 0, 0);
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            duetos::crypto::AesCtx kek_ctx;
            duetos::crypto::ScopeWipe wipe_kek{&kek_ctx, sizeof(kek_ctx)};
            duetos::crypto::AesKeyExpand128(kek_ctx, FourWayKek(ctx));
            if (!duetos::crypto::AesKeyUnwrap(kek_ctx, f.key_data, f.key_data_len, unwrapped))
            {
                ++ctx.mic_failures;
                ctx.state = FourWayState::Failed;
                // DEBUG (not WARN): AES-KW unwrap failure is a legitimate
                // per-handshake outcome — wrong KEK, corrupted M3 payload,
                // or the tamper-detect self-test exercising the failure
                // leg. RecordErr + the caller's `Err` return are the
                // real notification channels.
                KLOG_DEBUG_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                             "M3 AES-KW unwrap integrity check FAILED — handshake aborted");
                diag::RecordErr(diag::Layer::Eapol, "4way-m3-kw-fail",
                                static_cast<u32>(::duetos::core::ErrorCode::Corrupt), f.key_data_len, 0, 0);
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            keydata = unwrapped;
            keydata_len = plain_len;
            diag::RecordOk(diag::Layer::Eapol, "4way-m3-kw-ok", plain_len, 0, 0);
        }
        // IEEE 802.11-2020 12.7.6.4: the RSN element (and RSNXE) in M3 must
        // match the Beacon / Probe Response. A mismatch means the beacon we
        // chose the AKM from was not the AP's (forged-beacon downgrade) or the
        // AP changed its policy: abort and let the caller deauthenticate.
        if (ctx.ap_ies_bound &&
            (!KeyDataElementMatches(keydata, keydata_len, kIeRsn, ctx.ap_rsn_ie, ctx.ap_rsn_ie_len) ||
             !KeyDataElementMatches(keydata, keydata_len, kIeRsnx, ctx.ap_rsnxe, ctx.ap_rsnxe_len)))
        {
            ++ctx.ie_mismatches;
            ctx.state = FourWayState::Failed;
            KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                        "M3 RSN element/RSNXE differs from the beacon (downgrade?) - handshake aborted");
            diag::RecordErr(diag::Layer::Eapol, "4way-m3-ie-mismatch",
                            static_cast<u32>(::duetos::core::ErrorCode::Corrupt), keydata_len, ctx.ap_rsn_ie_len,
                            ctx.ap_rsnxe_len);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        if (keydata_len > 0)
        {
            u8 gtk[kGtkMaxBytes];
            duetos::crypto::ScopeWipe wipe_gtk{gtk, sizeof(gtk)};
            u32 gtk_len = 0;
            u8 gtk_idx = 0;
            const GtkKdeResult gr = ExtractGtkKde(keydata, keydata_len, gtk, sizeof(gtk), &gtk_len, &gtk_idx);
            if (gr == GtkKdeResult::Corrupt)
            {
                ++ctx.mic_failures;
                ctx.state = FourWayState::Failed;
                KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                            "M3 KeyData GTK KDE corrupt — handshake aborted");
                diag::RecordErr(diag::Layer::Eapol, "4way-m3-gtk-corrupt",
                                static_cast<u32>(::duetos::core::ErrorCode::Corrupt), keydata_len, 0, 0);
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            if (gr == GtkKdeResult::Found)
            {
                CopyBytes(ctx.gtk, gtk, gtk_len);
                ctx.gtk_len = gtk_len;
                ctx.gtk_index = gtk_idx;
                CopyBytes(ctx.gtk_rsc, f.key_rsc, kEapolRscBytes);
                ctx.gtk_valid = true;
                KLOG_INFO_A2V(::duetos::core::LogArea::Wireless, "net/wireless/fourway", "GTK installed from M3",
                              "gtk_len", static_cast<u64>(gtk_len), "gtk_index", static_cast<u64>(gtk_idx));
                diag::RecordOk(diag::Layer::KeyMgmt, "gtk-installed", gtk_len, gtk_idx, 0);
            }
        }
        CopyBytes(ctx.last_replay, f.replay_counter, kEapolReplayBytes);
        ctx.replay_seen = true;
        ++ctx.messages_processed;
        ctx.state = FourWayState::AwaitingM4Ack;
        KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway", "M3 processed — awaiting M4 ack");
        diag::RecordOk(diag::Layer::Eapol, "4way-m3-ok", f.key_info, f.key_data_len, 0);
        return ::duetos::core::Result<void>{};
    }
    // M2 / M4 are SUPPLICANT-side outgoing — receiving them as a
    // supplicant is a protocol error.
    ++ctx.unexpected_messages;
    KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                 "rx of supplicant-side msg (M2/M4) — key_info", static_cast<u64>(f.key_info));
    diag::RecordErr(diag::Layer::Eapol, "4way-rx-unexpected", static_cast<u32>(::duetos::core::ErrorCode::BadState),
                    f.key_info, 0, 0);
    return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
}

::duetos::core::Result<void> FourWayBuildOutgoing(const FourWayContext& ctx, const u8* rsn_ie, u32 rsn_ie_len,
                                                  u8* out_buf, u32 cap, u32* out_len)
{
    if (out_buf == nullptr || out_len == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    EapolKeyFrame f{};
    f.version = ctx.aes_cmac ? 3u : 2u;
    f.packet_type = kEapolPacketTypeKey;
    f.descriptor_type = kEapolKeyDescriptorRsn;
    f.key_length = 16;
    CopyBytes(f.replay_counter, ctx.last_replay, kEapolReplayBytes);

    if (ctx.state == FourWayState::AwaitingM3)
    {
        // M2: SNonce + RSN IE in key data, MIC.
        f.key_info = kKiKeyType | kKiMic | kKdvHmacSha1;
        if (ctx.aes_cmac)
            f.key_info = static_cast<u16>((f.key_info & ~kKiKeyDescriptorVersionMask) | kKdvAesCmac);
        CopyBytes(f.key_nonce, ctx.snonce, 32);
        f.key_data = rsn_ie;
        f.key_data_len = static_cast<u16>(rsn_ie_len);
    }
    else if (ctx.state == FourWayState::AwaitingM4Ack)
    {
        // M4: ack, MIC, no key data.
        f.key_info = kKiKeyType | kKiMic | kKiSecure | kKdvHmacSha1;
        if (ctx.aes_cmac)
            f.key_info = static_cast<u16>((f.key_info & ~kKiKeyDescriptorVersionMask) | kKdvAesCmac);
        ZeroBytes(f.key_nonce, 32);
        f.key_data = nullptr;
        f.key_data_len = 0;
    }
    else
    {
        KLOG_WARN_AS(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                     "BuildOutgoing called from unexpected state", "state", FourWayStateName(ctx.state));
        diag::RecordErr(diag::Layer::Eapol, "4way-build-unexp", static_cast<u32>(::duetos::core::ErrorCode::BadState),
                        static_cast<u64>(ctx.state), 0, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }

    auto br = EapolKeyBuild(f, out_buf, cap, out_len);
    if (!br.has_value())
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway", "BuildOutgoing: EapolKeyBuild failed");
        return br;
    }
    if (!ctx.ptk_valid)
    {
        KLOG_ERROR_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                     "BuildOutgoing: PTK not derived — cannot MIC");
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }
    const u16 kdv = ctx.aes_cmac ? kKdvAesCmac : kKdvHmacSha1;
    return EapolMicPatch(out_buf, *out_len, FourWayKck(ctx), kKckBytes, kdv);
}

void FourWaySelfTest()
{
    KLOG_TRACE_SCOPE("net/wireless/fourway", "FourWaySelfTest");
    if (!::duetos::core::RandomIsSeeded())
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                    "self-test SKIP: no secure random source");
        return;
    }
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                "self-test: synthetic 4-way handshake (M1→M2→M3→M4)");
    // Synthetic two-party 4-way handshake. PMK is 32 bytes of
    // 0xAA, SPA = 02:11:22:33:44:55, AA = 02:AA:BB:CC:DD:EE.
    // We construct M1 manually (as the AP would), feed it to the
    // supplicant context, then use the supplicant to build M2 and
    // verify MIC validity.
    u8 pmk[32];
    for (u32 i = 0; i < 32; ++i)
        pmk[i] = 0xAA;
    const u8 spa[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const u8 aa[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    FourWayContext ctx{};
    FourWayInit(ctx, pmk, spa, aa, /*sha256=*/false, /*aes_cmac=*/false);
    KASSERT(ctx.state == FourWayState::AwaitingM1, "net/wireless/fourway", "init not awaiting M1");

    // Build M1 as the AP would.
    EapolKeyFrame m1{};
    m1.version = 2;
    m1.packet_type = kEapolPacketTypeKey;
    m1.descriptor_type = kEapolKeyDescriptorRsn;
    m1.key_info = kKiKeyType | kKiAck | kKdvHmacSha1;
    m1.key_length = 16;
    for (u32 i = 0; i < 32; ++i)
        m1.key_nonce[i] = static_cast<u8>(0xA0 + (i & 0x0Fu));
    for (u32 i = 0; i < 8; ++i)
        m1.replay_counter[i] = static_cast<u8>(i + 1);
    m1.key_data_len = 0;
    m1.key_data = nullptr;

    u8 m1_buf[256] = {};
    u32 m1_len = 0;
    auto br = EapolKeyBuild(m1, m1_buf, sizeof(m1_buf), &m1_len);
    KASSERT(br.has_value(), "net/wireless/fourway", "M1 build failed");
    // M1 has no MIC (AP doesn't have KCK yet from supplicant POV).

    auto pr = FourWayProcessIncoming(ctx, m1_buf, m1_len);
    KASSERT(pr.has_value(), "net/wireless/fourway", "M1 process failed");
    KASSERT(ctx.state == FourWayState::AwaitingM3, "net/wireless/fourway", "M1 didn't advance to AwaitingM3");
    KASSERT(ctx.ptk_valid, "net/wireless/fourway", "PTK not derived after M1");

    // Build M2 (supplicant → AP) and verify MIC self-consistency.
    const u8 fake_rsn_ie[24] = {0x30, 0x14, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F,
                                0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02, 0x00, 0x00, 0x00, 0x00};
    u8 m2_buf[256] = {};
    u32 m2_len = 0;
    auto br2 = FourWayBuildOutgoing(ctx, fake_rsn_ie, sizeof(fake_rsn_ie), m2_buf, sizeof(m2_buf), &m2_len);
    KASSERT(br2.has_value(), "net/wireless/fourway", "M2 build failed");

    auto vr = EapolMicVerify(m2_buf, m2_len, FourWayKck(ctx), kKckBytes, kKdvHmacSha1);
    KASSERT(vr.has_value(), "net/wireless/fourway", "M2 self-MIC verify failed");

    // Build M3 with a GTK KDE padded to 32 bytes and AES-KW wrapped
    // under the KEK (RSN M3 requires kKiEncrypted for KeyData).
    u8 m3_keydata[32];
    u32 kd = 0;
    m3_keydata[kd++] = 0xDD; // KDE type
    m3_keydata[kd++] = 22;   // length: 6 (OUI+type+id+resv) + 16 (GTK)
    m3_keydata[kd++] = 0x00;
    m3_keydata[kd++] = 0x0F;
    m3_keydata[kd++] = 0xAC;
    m3_keydata[kd++] = 0x01; // GTK KDE
    m3_keydata[kd++] = 0x01; // KeyId=1, TX=0
    m3_keydata[kd++] = 0x00;
    for (u32 i = 0; i < 16; ++i)
        m3_keydata[kd++] = static_cast<u8>(0xE0 + i);
    // 802.11i KeyData pad: 0xDD then zeros to 8-byte boundary (32 bytes).
    m3_keydata[kd++] = 0xDD;
    while (kd < 32)
        m3_keydata[kd++] = 0x00;

    u8 m3_wrapped[40];
    {
        duetos::crypto::AesCtx wrap_ctx;
        duetos::crypto::AesKeyExpand128(wrap_ctx, FourWayKek(ctx));
        KASSERT(duetos::crypto::AesKeyWrap(wrap_ctx, m3_keydata, 32, m3_wrapped), "net/wireless/fourway",
                "AES-KW wrap of M3 key data failed");
    }

    EapolKeyFrame m3{};
    m3.version = 2;
    m3.packet_type = kEapolPacketTypeKey;
    m3.descriptor_type = kEapolKeyDescriptorRsn;
    m3.key_info = kKiKeyType | kKiAck | kKiMic | kKiInstall | kKiSecure | kKiEncrypted | kKdvHmacSha1;
    m3.key_length = 16;
    for (u32 i = 0; i < 32; ++i)
        m3.key_nonce[i] = m1.key_nonce[i];
    for (u32 i = 0; i < 8; ++i)
        m3.replay_counter[i] = static_cast<u8>(i + 2);
    m3.key_data_len = 40;
    m3.key_data = m3_wrapped;

    u8 m3_buf[256] = {};
    u32 m3_len = 0;
    auto br3 = EapolKeyBuild(m3, m3_buf, sizeof(m3_buf), &m3_len);
    KASSERT(br3.has_value(), "net/wireless/fourway", "M3 build failed");
    // Patch with KCK as if the AP had derived the same PTK we did.
    auto pp = EapolMicPatch(m3_buf, m3_len, FourWayKck(ctx), kKckBytes, kKdvHmacSha1);
    KASSERT(pp.has_value(), "net/wireless/fourway", "M3 MIC patch failed");

    auto pr3 = FourWayProcessIncoming(ctx, m3_buf, m3_len);
    KASSERT(pr3.has_value(), "net/wireless/fourway", "M3 process failed");
    KASSERT(ctx.state == FourWayState::AwaitingM4Ack, "net/wireless/fourway", "M3 didn't advance to AwaitingM4Ack");
    KASSERT(ctx.gtk_valid && ctx.gtk_len == 16, "net/wireless/fourway", "GTK not extracted from M3");
    KASSERT(ctx.gtk[0] == 0xE0 && ctx.gtk[15] == 0xEF, "net/wireless/fourway", "GTK bytes wrong");

    // Build M4 — should succeed with valid MIC.
    u8 m4_buf[256] = {};
    u32 m4_len = 0;
    auto br4 = FourWayBuildOutgoing(ctx, nullptr, 0, m4_buf, sizeof(m4_buf), &m4_len);
    KASSERT(br4.has_value(), "net/wireless/fourway", "M4 build failed");
    auto vr4 = EapolMicVerify(m4_buf, m4_len, FourWayKck(ctx), kKckBytes, kKdvHmacSha1);
    KASSERT(vr4.has_value(), "net/wireless/fourway", "M4 MIC verify failed");

    // ---------------------------------------------------------------
    // Negative M3 checks:
    //   1. Plaintext M3 KeyData (missing kKiEncrypted) must be rejected.
    //   2. Tampered AES-KW ciphertext fails integrity and bumps mic_failures.
    {
        FourWayContext c_plain{};
        FourWayInit(c_plain, pmk, spa, aa, /*sha256=*/false, /*aes_cmac=*/false);
        KASSERT(FourWayProcessIncoming(c_plain, m1_buf, m1_len).has_value(), "net/wireless/fourway",
                "plaintext-M3 prereq M1 failed");
        EapolKeyFrame m3p = m3;
        m3p.key_info = kKiKeyType | kKiAck | kKiMic | kKiInstall | kKiSecure | kKdvHmacSha1;
        m3p.key_data = m3_keydata;
        m3p.key_data_len = 24;
        u8 m3p_buf[256] = {};
        u32 m3p_len = 0;
        KASSERT(EapolKeyBuild(m3p, m3p_buf, sizeof(m3p_buf), &m3p_len).has_value(), "net/wireless/fourway",
                "plaintext M3 build failed");
        KASSERT(EapolMicPatch(m3p_buf, m3p_len, FourWayKck(c_plain), kKckBytes, kKdvHmacSha1).has_value(),
                "net/wireless/fourway", "plaintext M3 MIC patch failed");
        KASSERT(!FourWayProcessIncoming(c_plain, m3p_buf, m3p_len).has_value(), "net/wireless/fourway",
                "plaintext M3 KeyData was accepted");
        KASSERT(c_plain.state == FourWayState::Failed, "net/wireless/fourway",
                "plaintext M3 did not move state to Failed");

        // Tampered-M3 negative case — wrap under c3's KEK, flip one
        // bit in the wrapped IV, and assert AES-KW integrity rejects it.
        FourWayContext c3{};
        FourWayInit(c3, pmk, spa, aa, /*sha256=*/false, /*aes_cmac=*/false);
        auto pr_b = FourWayProcessIncoming(c3, m1_buf, m1_len);
        KASSERT(pr_b.has_value(), "net/wireless/fourway", "tampered-M3 prereq M1 failed");

        u8 wrapped_tamper[40];
        {
            duetos::crypto::AesCtx wrap_ctx;
            duetos::crypto::AesKeyExpand128(wrap_ctx, FourWayKek(c3));
            KASSERT(duetos::crypto::AesKeyWrap(wrap_ctx, m3_keydata, 32, wrapped_tamper), "net/wireless/fourway",
                    "AES-KW wrap for tampered M3 failed");
        }
        wrapped_tamper[0] ^= 0x01; // flip a bit in the wrapped IV

        EapolKeyFrame m3t = m3;
        m3t.key_data = wrapped_tamper;
        m3t.key_data_len = 40;
        u8 m3t_buf[256] = {};
        u32 m3t_len = 0;
        auto br3t = EapolKeyBuild(m3t, m3t_buf, sizeof(m3t_buf), &m3t_len);
        KASSERT(br3t.has_value(), "net/wireless/fourway", "tampered M3 build failed");
        auto pp_t = EapolMicPatch(m3t_buf, m3t_len, FourWayKck(c3), kKckBytes, kKdvHmacSha1);
        KASSERT(pp_t.has_value(), "net/wireless/fourway", "tampered M3 MIC patch failed");
        const u32 mic_before = c3.mic_failures;
        auto pr_t = FourWayProcessIncoming(c3, m3t_buf, m3t_len);
        KASSERT(!pr_t.has_value(), "net/wireless/fourway", "tampered M3 was accepted (AES-KW integrity check broken)");
        KASSERT(c3.state == FourWayState::Failed, "net/wireless/fourway", "tampered M3 didn't move state to Failed");
        KASSERT(c3.mic_failures == mic_before + 1u, "net/wireless/fourway", "tampered M3 didn't bump mic_failures");
    }
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/fourway",
                "self-test OK (M1+M2+encrypted M3+M4 + GTK + MIC + plaintext/tamper rejection verified)");
}

} // namespace duetos::net::wireless
