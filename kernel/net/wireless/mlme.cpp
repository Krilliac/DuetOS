#include "net/wireless/mlme.h"

#include "core/panic.h"
#include "crypto/pbkdf2.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "net/wireless/wifi_diag.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "util/random.h"
#include "util/result_check.h"
#if !defined(DUETOS_HOST_TEST)
#include "time/cyclic.h"
#endif

namespace duetos::net::wireless
{

namespace
{

u16 ReadLe16(const u8* buf, u32 off)
{
    return static_cast<u16>(static_cast<u16>(buf[off]) | (static_cast<u16>(buf[off + 1u]) << 8u));
}

void WriteLe16(u8* buf, u32 off, u16 v)
{
    buf[off] = static_cast<u8>(v & 0xFFu);
    buf[off + 1] = static_cast<u8>((v >> 8) & 0xFFu);
}

u32 BoundedStrLen(const char* s, u32 max_len)
{
    u32 n = 0;
    if (s != nullptr)
    {
        while (n < max_len && s[n] != '\0')
            ++n;
    }
    return n;
}

void CopyBytes(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

bool MacIsZero(const u8 m[6])
{
    for (u32 i = 0; i < 6; ++i)
        if (m[i] != 0)
            return false;
    return true;
}

bool MacEqual(const u8 a[6], const u8 b[6])
{
    for (u32 i = 0; i < 6; ++i)
        if (a[i] != b[i])
            return false;
    return true;
}

u32 BuildMgmtMacHeader(u8 subtype, const u8 da[6], const u8 sa[6], const u8 bssid[6], u8* out)
{
    const u16 fc =
        (static_cast<u16>(FrameType::Management) << kFcTypeShift) | (static_cast<u16>(subtype) << kFcSubtypeShift);
    WriteLe16(out, 0, fc);
    WriteLe16(out, 2, 0); // duration
    CopyBytes(out + 4, da, 6);
    CopyBytes(out + 10, sa, 6);
    CopyBytes(out + 16, bssid, 6);
    WriteLe16(out, 22, 0); // sequence
    return 24;
}

bool BeaconMatchesSsid(const BeaconParsed& b, const char* ssid, u8 ssid_len)
{
    if (b.ssid_length != ssid_len)
        return false;
    for (u8 i = 0; i < ssid_len; ++i)
        if (b.ssid[i] != ssid[i])
            return false;
    return true;
}

} // namespace

bool MlmeRsnIeCapabilities(const u8* ie, u32 ie_len, u16* out_caps)
{
    if (out_caps == nullptr)
        return false;
    *out_caps = 0;
    if (ie == nullptr || ie_len < 2u || ie[0] != kIeRsn)
        return false;
    const u32 body_len = ie[1];
    if (2u + body_len > ie_len)
        return false;
    const u8* p = ie + 2u;
    // Version(2) + group cipher(4) + pairwise count(2).
    u32 off = 8u;
    if (off > body_len)
        return false;
    const u32 pair_cnt = ReadLe16(p, 6u);
    if (pair_cnt > (body_len - off) / 4u)
        return false;
    off += pair_cnt * 4u;
    if (off + 2u > body_len)
        return false;
    const u32 akm_cnt = ReadLe16(p, off);
    off += 2u;
    if (akm_cnt > (body_len - off) / 4u)
        return false;
    off += akm_cnt * 4u;
    if (off + 2u > body_len)
        return false;
    *out_caps = ReadLe16(p, off);
    return true;
}

u32 MlmeBuildDefaultRsnIe(u8* out, u32 cap)
{
    return MlmeBuildPskRsnIe(EapolAkmSuite::Psk, out, cap, false);
}

u32 MlmeBuildPskRsnIe(EapolAkmSuite akm, u8* out, u32 cap, bool mfp_capable)
{
    if (out == nullptr || cap < 22 || (akm != EapolAkmSuite::Psk && akm != EapolAkmSuite::PskSha256))
        return 0;
    u32 o = 0;
    out[o++] = kIeRsn;
    out[o++] = 20; // body length
    // Version 1.
    out[o++] = 0x01;
    out[o++] = 0x00;
    // Group cipher: CCMP-128.
    out[o++] = 0x00;
    out[o++] = 0x0F;
    out[o++] = 0xAC;
    out[o++] = kCipherCcmp128;
    // Pairwise count = 1.
    out[o++] = 0x01;
    out[o++] = 0x00;
    out[o++] = 0x00;
    out[o++] = 0x0F;
    out[o++] = 0xAC;
    out[o++] = kCipherCcmp128;
    // AKM count = 1: exactly the AKM chosen for this association.
    out[o++] = 0x01;
    out[o++] = 0x00;
    out[o++] = 0x00;
    out[o++] = 0x0F;
    out[o++] = 0xAC;
    out[o++] = (akm == EapolAkmSuite::PskSha256) ? kAkmPskSha256 : kAkmPsk;
    // RSN capabilities: MFPC iff this STA can verify protected management
    // frames (IEEE 802.11w: PMF is optional with WPA2-PSK, negotiated when
    // both sides set MFPC). MFPR stays 0: the STA does not demand PMF of the
    // AP, it only offers it (an AP with MFPR=1 then gets the PMF it needs).
    const u16 caps = mfp_capable ? kRsnCapMfpc : static_cast<u16>(0u);
    WriteLe16(out, o, caps);
    o += 2u;
    return o;
}

::duetos::core::Result<EapolAkmSuite> MlmeSelectRsnAkm(const BeaconParsed& bss, bool driver_verifies_mgmt_protection,
                                                       bool require_wpa3)
{
    if (!bss.rsn_present)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const bool offers_sae = BeaconOffersAkm(bss, kAkmSae);
    const bool mfp_required = (bss.rsn_capabilities & kRsnCapMfpr) != 0u;
    // PMF is negotiated iff both sides advertise MFPC (an AP's MFPR=1 implies
    // it is capable) and this STA's driver can verify protected frames.
    const bool mfp_negotiated =
        driver_verifies_mgmt_protection && (bss.rsn_capabilities & (kRsnCapMfpc | kRsnCapMfpr)) != 0u;
    // SAE whenever both sides can do it: with a PMF-verifying driver a BSS
    // that lists SAE is never joined with PSK, whatever else it lists.
    if (offers_sae && driver_verifies_mgmt_protection)
        return EapolAkmSuite::Sae;
    // SAE mandates PMF. A driver that cannot verify protected management
    // frames cannot do SAE; the caller asked for nothing less.
    if (require_wpa3)
        return ::duetos::core::Err{offers_sae ? ::duetos::core::ErrorCode::Unsupported
                                              : ::duetos::core::ErrorCode::PermissionDenied};
    // WPA2-PSK (plain, or a WPA3 transition-mode BSS on a driver without
    // SAE). An AP that requires MFP (MFPR=1) is joined only when PMF can be
    // negotiated, i.e. by a PMF-capable driver (which advertises MFPC=1).
    if (mfp_required && !mfp_negotiated)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    // PSK-SHA256 (00-0F-AC:6) is used only together with PMF: it is the PSK
    // AKM of 802.11w (Wi-Fi Alliance PMF / WPA3 transition practice), and an
    // association without MFP falls back to 00-0F-AC:2. With PMF it is
    // preferred when offered (SHA-256 KDF, AES-CMAC MIC).
    if (mfp_negotiated && BeaconOffersAkm(bss, kAkmPskSha256))
        return EapolAkmSuite::PskSha256;
    if (BeaconOffersAkm(bss, kAkmPsk))
        return EapolAkmSuite::Psk;
    // SAE-only BSS on this driver, AKM 6 without PMF, or no personal AKM.
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}

namespace
{
// Message 3 of the 4-way handshake must repeat the RSN element and the RSNXE
// byte for byte; without a complete copy that check cannot be made.
bool RsnElementsCaptured(const BeaconParsed& bss)
{
    return bss.rsn_ie_raw_len != 0u && !bss.rsn_ie_raw_overflow && !bss.rsnxe_raw_overflow;
}
} // namespace

bool MlmeWpa3RulesOutPsk(const BeaconParsed& bss, bool driver_verifies_mgmt_protection)
{
    if (!BeaconOffersWpa3Personal(bss))
        return false;
    const auto akm = MlmeSelectRsnAkm(bss, driver_verifies_mgmt_protection, false);
    return !akm.has_value() || akm.value() == EapolAkmSuite::Sae || !RsnElementsCaptured(bss);
}

u32 MlmeBuildSaeRsnIe(const u8* pmkid_or_null, u8* out, u32 cap)
{
    const bool has_pmkid = (pmkid_or_null != nullptr);
    const u32 body_len = has_pmkid ? 38u : 20u;
    const u32 total_len = 2u + body_len;
    if (out == nullptr || cap < total_len)
        return 0u;

    u32 o = 0;
    out[o++] = kIeRsn;
    out[o++] = static_cast<u8>(body_len);
    // Version 1.
    out[o++] = 0x01;
    out[o++] = 0x00;
    // Group cipher: CCMP-128 (00-0F-AC:4).
    out[o++] = 0x00;
    out[o++] = 0x0F;
    out[o++] = 0xAC;
    out[o++] = kCipherCcmp128;
    // Pairwise cipher count = 1, CCMP-128.
    out[o++] = 0x01;
    out[o++] = 0x00;
    out[o++] = 0x00;
    out[o++] = 0x0F;
    out[o++] = 0xAC;
    out[o++] = kCipherCcmp128;
    // AKM count = 1, SAE (00-0F-AC:8).
    out[o++] = 0x01;
    out[o++] = 0x00;
    out[o++] = 0x00;
    out[o++] = 0x0F;
    out[o++] = 0xAC;
    out[o++] = kAkmSae;
    // RSN capabilities: MFPR | MFPC (PMF mandatory for WPA3-SAE).
    const u16 rsn_caps = static_cast<u16>(kRsnCapMfpr | kRsnCapMfpc);
    WriteLe16(out, o, rsn_caps);
    o += 2u;
    if (has_pmkid)
    {
        // PMKID count = 1 + 16-byte PMKID.
        WriteLe16(out, o, 1u);
        o += 2u;
        CopyBytes(out + o, pmkid_or_null, kSaePmkidBytes);
        o += kSaePmkidBytes;
    }
    return o;
}

::duetos::core::Result<u32> MlmeBuildAuthSaeCommitFrame(SaeContext& sae, const u8 sta_mac[6], const u8 ap_mac[6],
                                                        u8* out, u32 cap, const u8* rand_be32, const u8* mask_be32)
{
    if (sta_mac == nullptr || ap_mac == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cap < kFrameMacHeaderBytes + kSaeCommitMinBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    const u32 hdr_len = BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::Authentication), ap_mac, sta_mac, ap_mac, out);
    u32 body_len = 0;
    auto br = SaeBuildCommit(sae, rand_be32, mask_be32, out + hdr_len, cap - hdr_len, &body_len);
    if (!br.has_value())
        return ::duetos::core::Err{br.error()};
    diag::RecordOk(diag::Layer::Mlme, "sae-commit-build", hdr_len + body_len, static_cast<u64>(sae.method), 0);
    return hdr_len + body_len;
}

::duetos::core::Result<u32> MlmeBuildAuthSaeConfirmFrame(SaeContext& sae, const u8 sta_mac[6], const u8 ap_mac[6],
                                                         u8* out, u32 cap)
{
    if (sta_mac == nullptr || ap_mac == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cap < kFrameMacHeaderBytes + kSaeConfirmFrameBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    const u32 hdr_len = BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::Authentication), ap_mac, sta_mac, ap_mac, out);
    u32 body_len = 0;
    auto br = SaeBuildConfirm(sae, out + hdr_len, cap - hdr_len, &body_len);
    if (!br.has_value())
        return ::duetos::core::Err{br.error()};
    diag::RecordOk(diag::Layer::Mlme, "sae-confirm-build", hdr_len + body_len, sae.send_confirm, 0);
    return hdr_len + body_len;
}

::duetos::core::Result<void> MlmeParseAuthSaeFrame(const u8* frame, u32 frame_len, MlmeParsedSaeAuth* out)
{
    if (frame == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out = {};
    if (frame_len < kFrameMacHeaderBytes + kSaeAuthHdrBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    const u16 fc = ReadLe16(frame, 0u);
    if (FcType(fc) != FrameType::Management || FcSubtype(fc) != static_cast<u8>(MgmtSubtype::Authentication))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    CopyBytes(out->da, frame + 4u, 6u);
    CopyBytes(out->sa, frame + 10u, 6u);
    CopyBytes(out->bssid, frame + 16u, 6u);

    const u8* body = frame + kFrameMacHeaderBytes;
    const u32 body_len = frame_len - kFrameMacHeaderBytes;
    const u16 alg = ReadLe16(body, 0u);
    const u16 seq = ReadLe16(body, 2u);
    const u16 status = ReadLe16(body, 4u);
    if (alg != kSaeAuthAlgorithm)
    {
        *out = {};
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    out->status_code = status;
    out->auth_body = body;
    out->auth_body_len = body_len;

    if (seq == kSaeAuthSeqCommit)
    {
        out->kind = MlmeSaeAuthKind::Commit;
        auto dr = SaeDecodeCommit(body, body_len, &out->commit);
        if (!dr.has_value())
        {
            *out = {};
            return dr;
        }
        return ::duetos::core::Result<void>{};
    }
    if (seq == kSaeAuthSeqConfirm)
    {
        out->kind = MlmeSaeAuthKind::Confirm;
        auto dr = SaeDecodeConfirm(body, body_len, &out->confirm);
        if (!dr.has_value())
        {
            *out = {};
            return dr;
        }
        return ::duetos::core::Result<void>{};
    }

    *out = {};
    return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
}

// ---------------------------------------------------------------------------
// MLME clock + timers (SAE t0, SA Query, association comeback)
// ---------------------------------------------------------------------------

namespace
{

constexpr u64 kMlmeMsPerTick = 10;
#if defined(DUETOS_HOST_TEST)
constinit u64 (*g_mlme_clock_override)() = nullptr;
#else
static_assert(1000u / time::TickHz() == kMlmeMsPerTick, "MLME clock assumes a 10 ms tick");
// Written only under the MLME lock (MlmeEnsureTimerService).
constinit time::CyclicId g_mlme_timer_cyclic = time::kInvalidCyclicId;
#endif

::duetos::core::Result<void> SendMgmt(WirelessDevice* wdev, const u8* frame, u32 len)
{
    if (wdev->ops.SendMgmtFrame == nullptr)
        return ::duetos::core::Result<void>{};
    return wdev->ops.SendMgmtFrame(wdev, frame, len, wdev->connected_channel);
}

void FailAttempt(WirelessDevice* wdev, bool preserve_failure_diag)
{
    WirelessWipeSecurityState(wdev, preserve_failure_diag);
    WirelessSetState(wdev, WirelessOpState::Failed);
}

bool BytesEqual(const u8* a, const u8* b, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        if (a[i] != b[i])
            return false;
    return true;
}

void SaeT0Disarm(WirelessDevice* wdev)
{
    wdev->sae_t0_armed = false;
    wdev->sae_t0_deadline_ms = 0;
}

// Arm (or re-arm) t0 after we sent a Commit/Confirm, but only while the SAE
// exchange is still waiting for the peer: a driver may deliver the peer's
// reply synchronously inside SendMgmtFrame and complete the exchange.
void SaeT0RearmIfWaiting(WirelessDevice* wdev, u64 now_ms)
{
    if (wdev->sae_active && wdev->op_state == WirelessOpState::Authenticating &&
        (wdev->sae.state == SaeState::Committed || wdev->sae.state == SaeState::Confirmed))
    {
        wdev->sae_t0_armed = true;
        wdev->sae_t0_deadline_ms = now_ms + kMlmeSaeRetransPeriodMs;
        return;
    }
    SaeT0Disarm(wdev);
}

// Re-send our existing Commit (same scalar/element/token).
::duetos::core::Result<void> SaeRetransmitCommit(WirelessDevice* wdev)
{
    u8 buf[kMlmeSaeAuthFrameMaxBytes];
    const u32 hdr = BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::Authentication), wdev->connected_bssid, wdev->mac,
                                       wdev->connected_bssid, buf);
    u32 body = 0;
    auto rb = SaeRebuildCommit(wdev->sae, buf + hdr, static_cast<u32>(sizeof(buf)) - hdr, &body);
    if (!rb.has_value())
        return rb;
    return SendMgmt(wdev, buf, hdr + body);
}

// Send a Confirm (in Confirmed, SaeBuildConfirm increments send-confirm).
::duetos::core::Result<void> SaeSendConfirm(WirelessDevice* wdev)
{
    u8 buf[kFrameMacHeaderBytes + kSaeConfirmFrameBytes + 16u];
    auto cb =
        MlmeBuildAuthSaeConfirmFrame(wdev->sae, wdev->mac, wdev->connected_bssid, buf, static_cast<u32>(sizeof(buf)));
    if (!cb.has_value())
        return ::duetos::core::Err{cb.error()};
    return SendMgmt(wdev, buf, cb.value());
}

// Build and send the SAE Association Request (SAE RSN IE). On failure the
// attempt is ended (Failed, security state wiped) and the error returned.
::duetos::core::Result<void> SendSaeAssocRequest(WirelessDevice* wdev)
{
    const u8 kDefaultRates[8] = {0x82, 0x84, 0x8B, 0x96, 0, 0, 0, 0};
    u8 assoc_buf[kMlmeAssocReqFrameMaxBytes];
    auto ar = MlmeBuildAssocReqFrame(wdev->mac, wdev->connected_bssid, wdev->connected_ssid, wdev->connected_ssid_len,
                                     kDefaultRates, 4u, wdev->active_rsn_ie, wdev->active_rsn_ie_len, assoc_buf,
                                     static_cast<u32>(sizeof(assoc_buf)));
    if (!ar.has_value())
    {
        FailAttempt(wdev, false);
        return ::duetos::core::Err{ar.error()};
    }

    if (wdev->ops.SendMgmtFrame != nullptr)
    {
        auto sr = wdev->ops.SendMgmtFrame(wdev, assoc_buf, ar.value(), wdev->connected_channel);
        if (!sr.has_value())
        {
            FailAttempt(wdev, /*preserve_failure_diag=*/true);
            return sr;
        }
    }
    else if (wdev->ops.Associate != nullptr)
    {
        WirelessAssocRequest as{};
        CopyBytes(as.bssid, wdev->connected_bssid, 6u);
        as.ssid_len = wdev->connected_ssid_len;
        for (u8 i = 0; i < wdev->connected_ssid_len; ++i)
            as.ssid[i] = wdev->connected_ssid[i];
        as.ssid[wdev->connected_ssid_len] = '\0';
        as.channel = wdev->connected_channel;
        CopyBytes(as.rsn_ie, wdev->active_rsn_ie, wdev->active_rsn_ie_len);
        as.rsn_ie_len = wdev->active_rsn_ie_len;
        as.timeout_ms = 1000u;
        auto sr = wdev->ops.Associate(wdev, as);
        if (!sr.has_value())
        {
            FailAttempt(wdev, /*preserve_failure_diag=*/true);
            return sr;
        }
    }
    return ::duetos::core::Result<void>{};
}

// Walk the Association Response IEs (after cap/status/AID) for a Timeout
// Interval element of type "association comeback". Bounds-checked; false on
// a malformed IE list or when the element is absent.
bool ParseAssocComebackMs(const u8* ies, u32 len, u64* out_ms)
{
    u32 off = 0;
    while (off + 2u <= len)
    {
        const u8 id = ies[off];
        const u32 ie_len = ies[off + 1u];
        if (off + 2u + ie_len > len)
            return false;
        const u8* body = ies + off + 2u;
        if (id == kIeTimeoutInterval && ie_len == kIeTimeoutIntervalLen && body[0] == kTimeoutIntervalAssocComeback)
        {
            const u64 tu = static_cast<u64>(body[1]) | (static_cast<u64>(body[2]) << 8u) |
                           (static_cast<u64>(body[3]) << 16u) | (static_cast<u64>(body[4]) << 24u);
            *out_ms = MlmeTuToMsCeil(tu);
            return true;
        }
        off += 2u + ie_len;
    }
    return false;
}

void SaQueryClear(WirelessDevice* wdev)
{
    wdev->sa_query_active = false;
    wdev->sa_query_start_ms = 0;
    wdev->sa_query_retry_ms = 0;
    for (u32 i = 0; i < kWdevSaQueryMaxTransIds; ++i)
        wdev->sa_query_trans_ids[i] = 0;
    wdev->sa_query_trans_count = 0;
}

// Send one protected SA Query Request with a fresh random transaction
// identifier and schedule the next retry. A send failure is only recorded:
// the procedure's maximum timeout still decides the association's fate.
void SaQuerySendRequest(WirelessDevice* wdev, u64 now_ms)
{
    wdev->sa_query_retry_ms = now_ms + kMlmeSaQueryRetryTimeoutMs;
    if (wdev->sa_query_trans_count >= kWdevSaQueryMaxTransIds)
        return;
    u8 id_bytes[2] = {};
    ::duetos::core::RandomFillBytes(id_bytes, sizeof(id_bytes));
    const u16 trans_id = static_cast<u16>(static_cast<u16>(id_bytes[0]) | (static_cast<u16>(id_bytes[1]) << 8u));
    wdev->sa_query_trans_ids[wdev->sa_query_trans_count++] = trans_id;

    u8 buf[kMlmeSaQueryFrameBytes];
    auto fb = MlmeBuildSaQueryFrame(wdev->mac, wdev->connected_bssid, kSaQueryActionRequest, trans_id, buf,
                                    static_cast<u32>(sizeof(buf)));
    ::duetos::core::Result<void> sr = ::duetos::core::Result<void>{};
    if (fb.has_value())
        sr = SendMgmt(wdev, buf, fb.value());
    else
        sr = ::duetos::core::Err{fb.error()};
    if (!sr.has_value())
    {
        diag::RecordErr(diag::Layer::Mlme, "sa-query-tx-err", static_cast<u32>(sr.error()), wdev->sa_query_trans_count,
                        0, wdev->wdev_id);
        return;
    }
    diag::RecordOk(diag::Layer::Mlme, "sa-query-req-tx", trans_id, wdev->sa_query_trans_count, wdev->wdev_id);
}

void SaQueryStart(WirelessDevice* wdev, u64 now_ms)
{
    if (wdev->sa_query_active)
        return; // one procedure at a time; its timeout already decides
    SaQueryClear(wdev);
    wdev->sa_query_active = true;
    wdev->sa_query_start_ms = now_ms;
    ++wdev->sa_query_started;
    KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                "unprotected deauth/disassoc reason 6/7 with PMF: starting SA Query");
    SaQuerySendRequest(wdev, now_ms);
}

void SaeT0Expired(WirelessDevice* wdev, u64 now_ms)
{
    SaeT0Disarm(wdev);
    if (!wdev->sae_active || wdev->op_state != WirelessOpState::Authenticating ||
        (wdev->sae.state != SaeState::Committed && wdev->sae.state != SaeState::Confirmed))
        return;
    if (wdev->sae_sync >= kMlmeSaeMaxSync)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "SAE retransmissions exhausted");
        diag::RecordErr(diag::Layer::Mlme, "sae-t0-sync-exhausted",
                        static_cast<u32>(::duetos::core::ErrorCode::Timeout), wdev->sae_sync,
                        static_cast<u64>(wdev->sae.state), wdev->wdev_id);
        FailAttempt(wdev, false);
        return;
    }
    ++wdev->sae_sync;
    ++wdev->sae_retransmits;
    const bool committed = wdev->sae.state == SaeState::Committed;
    auto r = committed ? SaeRetransmitCommit(wdev) : SaeSendConfirm(wdev);
    if (!r.has_value())
    {
        diag::RecordErr(diag::Layer::Mlme, "sae-t0-retx-err", static_cast<u32>(r.error()), wdev->sae_sync,
                        committed ? 1u : 2u, wdev->wdev_id);
        FailAttempt(wdev, /*preserve_failure_diag=*/true);
        return;
    }
    diag::RecordOk(diag::Layer::Mlme, "sae-t0-retx", wdev->sae_sync, committed ? 1u : 2u, wdev->wdev_id);
    SaeT0RearmIfWaiting(wdev, now_ms);
}

void AssocComebackExpired(WirelessDevice* wdev)
{
    wdev->assoc_comeback_pending = false;
    wdev->assoc_comeback_deadline_ms = 0;
    if (!wdev->sae_active || wdev->op_state != WirelessOpState::Associating || wdev->sae.state != SaeState::Accepted)
        return;
    diag::RecordOk(diag::Layer::Mlme, "assoc-comeback-retx", wdev->assoc_comeback_count, 0, wdev->wdev_id);
    (void)SendSaeAssocRequest(wdev);
}

void SaQueryService(WirelessDevice* wdev, u64 now_ms)
{
    if (!wdev->pmf_active || wdev->op_state != WirelessOpState::Connected)
    {
        SaQueryClear(wdev);
        return;
    }
    if (now_ms - wdev->sa_query_start_ms >= kMlmeSaQueryMaxTimeoutMs)
    {
        ++wdev->sa_query_timeouts;
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                    "SA Query timed out: association no longer valid");
        diag::RecordErr(diag::Layer::Mlme, "sa-query-timeout", static_cast<u32>(::duetos::core::ErrorCode::Timeout),
                        wdev->sa_query_trans_count, wdev->sa_query_timeouts, wdev->wdev_id);
        SaQueryClear(wdev);
        (void)MlmeDisconnect(wdev, kReasonAuthExpired);
        return;
    }
    if (now_ms >= wdev->sa_query_retry_ms)
        SaQuerySendRequest(wdev, now_ms);
}

void ServiceTimersLocked(WirelessDevice* wdev, u64 now_ms)
{
    if (wdev->sae_t0_armed && now_ms >= wdev->sae_t0_deadline_ms)
        SaeT0Expired(wdev, now_ms);
    if (wdev->assoc_comeback_pending && now_ms >= wdev->assoc_comeback_deadline_ms)
        AssocComebackExpired(wdev);
    if (wdev->sa_query_active)
        SaQueryService(wdev, now_ms);
}

#if !defined(DUETOS_HOST_TEST)
// Low-level cyclic (kthread context, every tick). Never blocks on the MLME
// lock: a busy lock just defers the service to the next tick.
void MlmeTimerCyclic(void*)
{
    if (!WirelessMlmeTryLock())
        return;
    const u64 now_ms = MlmeNowMs();
    const u32 n = WirelessDeviceCount();
    for (u32 i = 0; i < n; ++i)
    {
        WirelessDevice* w = WirelessDeviceAt(i);
        if (w != nullptr)
            ServiceTimersLocked(w, now_ms);
    }
    WirelessMlmeUnlock();
}
#endif

} // namespace

u64 MlmeNowMs()
{
#if defined(DUETOS_HOST_TEST)
    if (g_mlme_clock_override != nullptr)
        return g_mlme_clock_override();
#endif
    return time::TickCount() * kMlmeMsPerTick;
}

#if defined(DUETOS_HOST_TEST)
void MlmeSetClockForTest(u64 (*now_ms)())
{
    g_mlme_clock_override = now_ms;
}
#endif

void MlmeServiceTimers(WirelessDevice* wdev, u64 now_ms)
{
    if (wdev == nullptr)
        return;
    WirelessMlmeLockGuard mlme_guard;
    ServiceTimersLocked(wdev, now_ms);
}

bool MlmeEnsureTimerService()
{
#if defined(DUETOS_HOST_TEST)
    return true;
#else
    WirelessMlmeLockGuard mlme_guard;
    if (g_mlme_timer_cyclic != time::kInvalidCyclicId)
        return true;
    g_mlme_timer_cyclic = time::CyclicRegister(time::CyclicLevel::Low, 1u, &MlmeTimerCyclic, nullptr, "wifi-mlme");
    return g_mlme_timer_cyclic != time::kInvalidCyclicId;
#endif
}

::duetos::core::Result<u32> MlmeBuildSaQueryFrame(const u8 sta_mac[6], const u8 ap_mac[6], u8 action, u16 trans_id,
                                                  u8* out, u32 cap)
{
    if (sta_mac == nullptr || ap_mac == nullptr || out == nullptr ||
        (action != kSaQueryActionRequest && action != kSaQueryActionResponse))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cap < kMlmeSaQueryFrameBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};
    u32 o = BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::Action), ap_mac, sta_mac, ap_mac, out);
    WriteLe16(out, 0u, static_cast<u16>(ReadLe16(out, 0u) | kFcProtected));
    out[o++] = kActionCategorySaQuery;
    out[o++] = action;
    WriteLe16(out, o, trans_id);
    o += 2u;
    return o;
}

::duetos::core::Result<void> MlmeHandleMgmtFrame(WirelessDevice* wdev, const WirelessFrameRx& f)
{
    if (wdev == nullptr || f.frame == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (f.frame_len < kFrameMacHeaderBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u16 fc = ReadLe16(f.frame, 0u);
    if (FcType(fc) != FrameType::Management)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const MgmtSubtype subtype = static_cast<MgmtSubtype>(FcSubtype(fc));
    const u8* da = f.frame + 4u;
    const u8* sa = f.frame + 10u;
    const u8* bssid = f.frame + 16u;

    // IEEE 802.11-2020 12.2.8 / 11.13: a robust management frame is only
    // protected if its CCMP/GCMP (or BIP) check passed. FC.Protected is just a
    // header bit anyone can set, so a "protected" Deauth / Disassoc / Action
    // frame the driver did not validate is forged (or undecryptable) and is
    // dropped before it can tear the association down or answer an SA Query.
    const bool robust =
        subtype == MgmtSubtype::Deauthentication || subtype == MgmtSubtype::Disassoc || subtype == MgmtSubtype::Action;
    if (robust && (fc & kFcProtected) != 0u && !f.protection_verified)
    {
        ++wdev->unverified_protected_mgmt_drops;
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                    "protected robust mgmt frame without verified protection dropped");
        diag::RecordErr(diag::Layer::Mlme, "mgmt-protected-unverified-drop",
                        static_cast<u32>(::duetos::core::ErrorCode::PermissionDenied), static_cast<u64>(subtype),
                        wdev->unverified_protected_mgmt_drops, wdev->wdev_id);
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
    }

    if (subtype == MgmtSubtype::Deauthentication || subtype == MgmtSubtype::Disassoc)
    {
        if (wdev->op_state != WirelessOpState::Idle && wdev->op_state != WirelessOpState::Down &&
            MacEqual(bssid, wdev->connected_bssid))
        {
            // IEEE 802.11w: once keys are installed with PMF negotiated, an
            // unprotected Deauth/Disassoc is unauthenticated and must not tear
            // the association down. Reason 6/7 (the AP claims it lost our
            // state) starts the SA Query procedure (IEEE 802.11-2020 11.13):
            // only a protected SA Query Response keeps the association.
            // A frame reaching here with FC.Protected set had
            // WirelessFrameRx::protection_verified (checked above), and PMF is
            // only ever active on a driver that sets it from real decrypt / MIC
            // evidence (WirelessDeviceOps::verifies_mgmt_protection). GAP: the
            // data plane now supports software CCMP-128 and GCMP-128, but no
            // hardware driver registers a WirelessDevice with live RX/TX ops yet
            // (see Roadmap: "Wireless: first hardware WirelessDevice"); only the
            // software mock AP device exercises PMF management protection today.
            if (wdev->pmf_active && (fc & kFcProtected) == 0u)
            {
                ++wdev->unprotected_mgmt_drops;
                KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                            "unprotected deauth/disassoc dropped (PMF active)");
                diag::RecordErr(diag::Layer::Mlme, "mgmt-deauth-unprot-drop",
                                static_cast<u32>(::duetos::core::ErrorCode::PermissionDenied),
                                static_cast<u64>(subtype), wdev->unprotected_mgmt_drops, wdev->wdev_id);
                const u16 reason =
                    (f.frame_len >= kFrameMacHeaderBytes + 2u) ? ReadLe16(f.frame, kFrameMacHeaderBytes) : 0u;
                if ((reason == kReasonClass2FromNonAuth || reason == kReasonClass3FromNonAssoc) &&
                    wdev->op_state == WirelessOpState::Connected && MacEqual(da, wdev->mac))
                    SaQueryStart(wdev, MlmeNowMs());
                return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
            }
            KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                        "deauth/disassoc received — wiping security state");
            diag::RecordOk(diag::Layer::Mlme, "mgmt-deauth-rx", static_cast<u64>(subtype), 0, wdev->wdev_id);
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Idle);
        }
        return ::duetos::core::Result<void>{};
    }

    if (subtype == MgmtSubtype::Action)
    {
        if (f.frame_len < kFrameMacHeaderBytes + 1u)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        if (f.frame[kFrameMacHeaderBytes] != kActionCategorySaQuery)
            return ::duetos::core::Result<void>{}; // other categories are not handled by the MLME
        if (f.frame_len < kMlmeSaQueryFrameBytes)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        if (wdev->op_state == WirelessOpState::Idle || wdev->op_state == WirelessOpState::Down ||
            !MacEqual(da, wdev->mac) || !MacEqual(sa, wdev->connected_bssid) || !MacEqual(bssid, wdev->connected_bssid))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        if (!wdev->pmf_active)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState}; // SA Query needs PMF
        if ((fc & kFcProtected) == 0u)
        {
            // Robust Action frame without protection: unauthenticated.
            ++wdev->unprotected_mgmt_drops;
            diag::RecordErr(diag::Layer::Mlme, "sa-query-unprot-drop",
                            static_cast<u32>(::duetos::core::ErrorCode::PermissionDenied),
                            f.frame[kFrameMacHeaderBytes + 1u], wdev->unprotected_mgmt_drops, wdev->wdev_id);
            return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
        }
        const u8 action = f.frame[kFrameMacHeaderBytes + 1u];
        const u16 trans_id = ReadLe16(f.frame, kFrameMacHeaderBytes + 2u);
        if (action == kSaQueryActionRequest)
        {
            if (wdev->op_state != WirelessOpState::Connected)
                return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
            u8 resp[kMlmeSaQueryFrameBytes];
            auto rb = MlmeBuildSaQueryFrame(wdev->mac, wdev->connected_bssid, kSaQueryActionResponse, trans_id, resp,
                                            static_cast<u32>(sizeof(resp)));
            if (!rb.has_value())
                return ::duetos::core::Err{rb.error()};
            diag::RecordOk(diag::Layer::Mlme, "sa-query-resp-tx", trans_id, 0, wdev->wdev_id);
            return SendMgmt(wdev, resp, rb.value());
        }
        if (action == kSaQueryActionResponse)
        {
            if (wdev->sa_query_active)
            {
                for (u32 i = 0; i < wdev->sa_query_trans_count; ++i)
                {
                    if (wdev->sa_query_trans_ids[i] != trans_id)
                        continue;
                    ++wdev->sa_query_confirmed;
                    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                                "SA Query answered: association kept");
                    diag::RecordOk(diag::Layer::Mlme, "sa-query-confirmed", trans_id, wdev->sa_query_trans_count,
                                   wdev->wdev_id);
                    SaQueryClear(wdev);
                    return ::duetos::core::Result<void>{};
                }
            }
            diag::RecordErr(diag::Layer::Mlme, "sa-query-resp-discard",
                            static_cast<u32>(::duetos::core::ErrorCode::Corrupt), trans_id,
                            wdev->sa_query_active ? 1u : 0u, wdev->wdev_id);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    if (subtype == MgmtSubtype::Authentication)
    {
        if (f.frame_len < kFrameMacHeaderBytes + kSaeAuthHdrBytes)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

        const u16 auth_algo = ReadLe16(f.frame, kFrameMacHeaderBytes);
        if (auth_algo == 0u)
        {
            // Open System Authentication response (WPA2-PSK / Open path).
            return ::duetos::core::Result<void>{};
        }
        if (auth_algo != kSaeAuthAlgorithm)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

        if (!wdev->sae_active)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

        if (!MacEqual(da, wdev->mac) || !MacEqual(sa, wdev->connected_bssid) || !MacEqual(bssid, wdev->connected_bssid))
        {
            diag::RecordErr(diag::Layer::Mlme, "sae-addr-mismatch",
                            static_cast<u32>(::duetos::core::ErrorCode::Corrupt), f.frame_len, 0, wdev->wdev_id);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }

        // Invalid frames below are discarded rather than fatal; the SAE
        // retransmission timer t0 (MlmeServiceTimers) re-sends our last
        // message and fails the attempt once Sync exceeds dot11RSNASAESync.
        MlmeParsedSaeAuth parsed{};
        auto pr = MlmeParseAuthSaeFrame(f.frame, f.frame_len, &parsed);
        if (!pr.has_value())
        {
            // Unauthenticated malformed/invalid Commit or Confirm (bad scalar,
            // off-curve element, truncated, unknown status): silently discard,
            // keeping the SAE instance and op_state as they were.
            diag::RecordErr(diag::Layer::Mlme, "sae-parse-discard", static_cast<u32>(pr.error()), f.frame_len, 0,
                            wdev->wdev_id);
            return pr;
        }

        if (wdev->op_state != WirelessOpState::Authenticating)
        {
            // Reject replayed SAE Confirm frames arriving after SAE already completed.
            if (parsed.kind == MlmeSaeAuthKind::Confirm && wdev->sae.peer_confirm_seen &&
                parsed.confirm.send_confirm <= wdev->sae.peer_rc && parsed.confirm.send_confirm != 0xFFFFu)
            {
                diag::RecordErr(diag::Layer::Mlme, "sae-confirm-replay",
                                static_cast<u32>(::duetos::core::ErrorCode::Corrupt), parsed.confirm.send_confirm,
                                wdev->sae.peer_rc, wdev->wdev_id);
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }

        if (parsed.kind == MlmeSaeAuthKind::Commit && wdev->sae.state == SaeState::Confirmed &&
            wdev->sae.peer_commit_seen && !parsed.commit.is_anti_clogging_request &&
            BytesEqual(parsed.commit.scalar, wdev->sae.peer_scalar, kSaeScalarBytes) &&
            BytesEqual(parsed.commit.element.x, wdev->sae.peer_element.x, kSaeFieldBytes) &&
            BytesEqual(parsed.commit.element.y, wdev->sae.peer_element.y, kSaeFieldBytes))
        {
            // IEEE 802.11-2020 12.4.8.6.5: the peer repeated its Commit (it
            // lost ours or our Confirm). Re-send Commit and Confirm, bump Sync.
            if (wdev->sae_sync >= kMlmeSaeMaxSync)
            {
                diag::RecordErr(diag::Layer::Mlme, "sae-commit-dup-sync-cap",
                                static_cast<u32>(::duetos::core::ErrorCode::Timeout), wdev->sae_sync, 0, wdev->wdev_id);
                FailAttempt(wdev, false);
                return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
            }
            ++wdev->sae_sync;
            ++wdev->sae_retransmits;
            auto cr = SaeRetransmitCommit(wdev);
            if (cr.has_value())
                cr = SaeSendConfirm(wdev);
            if (!cr.has_value())
            {
                FailAttempt(wdev, /*preserve_failure_diag=*/true);
                return cr;
            }
            diag::RecordOk(diag::Layer::Mlme, "sae-commit-dup-resend", wdev->sae_sync, wdev->sae.send_confirm,
                           wdev->wdev_id);
            SaeT0RearmIfWaiting(wdev, MlmeNowMs());
            return ::duetos::core::Result<void>{};
        }

        if (parsed.kind == MlmeSaeAuthKind::Commit)
        {
            SaeCommitAction action = SaeCommitAction::None;
            auto cr = SaeProcessCommit(wdev->sae, parsed.auth_body, parsed.auth_body_len, &action);
            if (!cr.has_value())
            {
                if (cr.error() == ::duetos::core::ErrorCode::Overflow)
                {
                    // Anti-clogging retry cap reached: a local decision to stop
                    // the token ping-pong, so the attempt ends here.
                    WirelessWipeSecurityState(wdev);
                    WirelessSetState(wdev, WirelessOpState::Failed);
                    diag::RecordErr(diag::Layer::Mlme, "sae-clog-retry-cap", static_cast<u32>(cr.error()), 0, 0,
                                    wdev->wdev_id);
                    return cr;
                }
                // Invalid, reflected or wrong-state Commit: silently discard
                // (IEEE 802.11-2020 12.4.8.6). SaeProcessCommit leaves the
                // protocol instance unchanged on every such failure.
                diag::RecordErr(diag::Layer::Mlme, "sae-commit-discard", static_cast<u32>(cr.error()), 0, 0,
                                wdev->wdev_id);
                return cr;
            }

            if (action == SaeCommitAction::RetryWithToken)
            {
                u8 retry_buf[kMlmeSaeAuthFrameMaxBytes];
                auto rb = MlmeBuildAuthSaeCommitFrame(wdev->sae, wdev->mac, wdev->connected_bssid, retry_buf,
                                                      static_cast<u32>(sizeof(retry_buf)));
                if (!rb.has_value())
                {
                    WirelessWipeSecurityState(wdev);
                    WirelessSetState(wdev, WirelessOpState::Failed);
                    return ::duetos::core::Err{rb.error()};
                }
                if (wdev->ops.SendMgmtFrame != nullptr)
                {
                    auto sr = wdev->ops.SendMgmtFrame(wdev, retry_buf, rb.value(), wdev->connected_channel);
                    if (!sr.has_value())
                    {
                        WirelessWipeSecurityState(wdev, /*preserve_failure_diag=*/true);
                        WirelessSetState(wdev, WirelessOpState::Failed);
                        return sr;
                    }
                }
                SaeT0RearmIfWaiting(wdev, MlmeNowMs());
                return ::duetos::core::Result<void>{};
            }

            if (action == SaeCommitAction::SendConfirm)
            {
                u8 confirm_buf[kFrameMacHeaderBytes + kSaeConfirmFrameBytes + 16u];
                auto cb = MlmeBuildAuthSaeConfirmFrame(wdev->sae, wdev->mac, wdev->connected_bssid, confirm_buf,
                                                       static_cast<u32>(sizeof(confirm_buf)));
                if (!cb.has_value())
                {
                    WirelessWipeSecurityState(wdev);
                    WirelessSetState(wdev, WirelessOpState::Failed);
                    return ::duetos::core::Err{cb.error()};
                }
                if (wdev->ops.SendMgmtFrame != nullptr)
                {
                    auto sr = wdev->ops.SendMgmtFrame(wdev, confirm_buf, cb.value(), wdev->connected_channel);
                    if (!sr.has_value())
                    {
                        WirelessWipeSecurityState(wdev, /*preserve_failure_diag=*/true);
                        WirelessSetState(wdev, WirelessOpState::Failed);
                        return sr;
                    }
                }
                SaeT0RearmIfWaiting(wdev, MlmeNowMs());
            }
            return ::duetos::core::Result<void>{};
        }

        // Incoming AP SAE Confirm -> verify Confirm MAC -> SaeState::Accepted -> send AssocReq.
        auto vr = SaeProcessConfirm(wdev->sae, parsed.auth_body, parsed.auth_body_len);
        if (!vr.has_value() || wdev->sae.state != SaeState::Accepted)
        {
            // Bad Confirm MAC, replayed send-confirm, or Confirm before keys:
            // silently discard (IEEE 802.11-2020 12.4.8.6.5/6). The Confirm is
            // unauthenticated until its MAC verifies, so it cannot end the
            // exchange; SaeProcessConfirm only bumps its failure counter.
            diag::RecordErr(diag::Layer::Mlme, "sae-confirm-discard",
                            static_cast<u32>(vr.has_value() ? ::duetos::core::ErrorCode::BadState : vr.error()), 0, 0,
                            wdev->wdev_id);
            return vr.has_value() ? ::duetos::core::Err{::duetos::core::ErrorCode::BadState} : vr;
        }

        EapolPmkHandoff handoff{};
        duetos::crypto::ScopeWipe wipe_handoff{&handoff, sizeof(handoff)};
        auto hr = SaeExportEapolHandoff(wdev->sae, &handoff);
        if (!hr.has_value() || !handoff.valid)
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            return hr.has_value() ? ::duetos::core::Err{::duetos::core::ErrorCode::BadState} : hr;
        }

        if (handoff.pmkid_valid)
        {
            CopyBytes(wdev->sae_pmkid, handoff.pmkid, kSaePmkidBytes);
            wdev->sae_pmkid_valid = true;
        }
        wdev->active_akm = EapolAkmSuite::Sae;
        wdev->active_rsn_ie_len = MlmeBuildSaeRsnIe(wdev->sae_pmkid_valid ? wdev->sae_pmkid : nullptr,
                                                    wdev->active_rsn_ie, static_cast<u32>(sizeof(wdev->active_rsn_ie)));
        if (wdev->active_rsn_ie_len == 0u)
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};
        }

        SaeT0Disarm(wdev);
        WirelessSetState(wdev, WirelessOpState::Associating);
        return SendSaeAssocRequest(wdev);
    }

    if (subtype == MgmtSubtype::AssocResponse)
    {
        if (f.frame_len < kFrameMacHeaderBytes + 6u)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

        // AssocResp body: u16 cap_info, u16 status_code, u16 aid.
        const u16 status = ReadLe16(f.frame, kFrameMacHeaderBytes + 2u);
        if (!wdev->sae_active)
        {
            if (status != kStatusSuccess)
                return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
            return ::duetos::core::Result<void>{};
        }

        if (wdev->op_state != WirelessOpState::Associating || wdev->sae.state != SaeState::Accepted)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        if (!MacEqual(da, wdev->mac) || !MacEqual(sa, wdev->connected_bssid) || !MacEqual(bssid, wdev->connected_bssid))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        if (status == kStatusAssocRejectedTemporarily)
        {
            // Association comeback (IEEE 802.11-2020 9.4.2.48 Timeout Interval
            // type 3): re-send the Association Request after the advertised
            // time, a bounded number of times. A missing/malformed element,
            // an excessive comeback time or too many deferrals end the attempt.
            u64 comeback_ms = 0;
            if (wdev->assoc_comeback_count < kMlmeAssocComebackMaxCount &&
                ParseAssocComebackMs(f.frame + kFrameMacHeaderBytes + 6u, f.frame_len - (kFrameMacHeaderBytes + 6u),
                                     &comeback_ms) &&
                comeback_ms <= kMlmeAssocComebackMaxMs)
            {
                ++wdev->assoc_comeback_count;
                wdev->assoc_comeback_pending = true;
                wdev->assoc_comeback_deadline_ms = MlmeNowMs() + comeback_ms;
                diag::RecordOk(diag::Layer::Mlme, "sae-assoc-comeback", comeback_ms, wdev->assoc_comeback_count,
                               wdev->wdev_id);
                return ::duetos::core::Result<void>{};
            }
        }
        if (status != kStatusSuccess)
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            diag::RecordErr(diag::Layer::Mlme, "sae-assoc-denied",
                            static_cast<u32>(::duetos::core::ErrorCode::PermissionDenied), status, 0, wdev->wdev_id);
            return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
        }
        wdev->assoc_comeback_pending = false;
        wdev->assoc_comeback_deadline_ms = 0;

        EapolPmkHandoff handoff{};
        duetos::crypto::ScopeWipe wipe_handoff{&handoff, sizeof(handoff)};
        auto hr = SaeExportEapolHandoff(wdev->sae, &handoff);
        if (!hr.has_value() || !handoff.valid)
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            return hr.has_value() ? ::duetos::core::Err{::duetos::core::ErrorCode::BadState} : hr;
        }

        FourWayInit(wdev->fw, handoff.pmk, wdev->mac, wdev->connected_bssid, handoff.use_kdf_sha256,
                    handoff.use_aes_cmac_mic);
        if (handoff.pmkid_valid)
            FourWaySetExpectedPmkid(wdev->fw, handoff.pmkid);
        if (!FourWaySetExpectedApIes(wdev->fw, wdev->bss_rsn_ie, wdev->bss_rsn_ie_len, wdev->bss_rsnxe,
                                     wdev->bss_rsnxe_len))
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
        WirelessSetState(wdev, WirelessOpState::Handshaking);
        diag::RecordOk(diag::Layer::Mlme, "sae-4way-init", handoff.key_descriptor_version,
                       handoff.pmkid_valid ? 1u : 0u, wdev->wdev_id);
        return ::duetos::core::Result<void>{};
    }

    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<u32> MlmeBuildAuthOpenFrame(const u8 sta_mac[6], const u8 ap_mac[6], u8* out, u32 cap)
{
    if (out == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "BuildAuthOpenFrame: null out buffer");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (cap < kMlmeAuthFrameMaxBytes)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                     "BuildAuthOpenFrame: buffer too small, cap=", static_cast<u64>(cap));
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};
    }
    u32 o = BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::Authentication), ap_mac, sta_mac, ap_mac, out);
    // Auth body: u16 algo (0=open), u16 seq (1), u16 status (0).
    WriteLe16(out, o, 0);
    o += 2;
    WriteLe16(out, o, 1);
    o += 2;
    WriteLe16(out, o, kStatusSuccess);
    o += 2;
    diag::RecordOk(diag::Layer::Mlme, "auth-build", o, 0, 0);
    return o;
}

::duetos::core::Result<u32> MlmeBuildAssocReqFrame(const u8 sta_mac[6], const u8 ap_mac[6], const char* ssid,
                                                   u8 ssid_len, const u8 supp_rates[8], u8 supp_rates_count,
                                                   const u8* rsn_ie, u32 rsn_ie_len, u8* out, u32 cap)
{
    if (out == nullptr || ssid == nullptr || supp_rates == nullptr || supp_rates_count > 8 ||
        (rsn_ie == nullptr && rsn_ie_len != 0) || ssid_len > kSsidMaxBytes || rsn_ie_len > 256)
    {
        KLOG_WARN_2V("net/wireless/mlme", "BuildAssocReqFrame: invalid args", "ssid_len", static_cast<u64>(ssid_len),
                     "rsn_ie_len", static_cast<u64>(rsn_ie_len));
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (cap < 24 + 4 + 2 + ssid_len + 2 + supp_rates_count + rsn_ie_len)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                     "BuildAssocReqFrame: buffer too small, cap=", static_cast<u64>(cap));
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};
    }

    u32 o = BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::AssocRequest), ap_mac, sta_mac, ap_mac, out);
    // Capability info: ESS + Privacy + ShortPreamble + ShortSlotTime.
    WriteLe16(out, o, kCapEss | kCapPrivacy | kCapShortPreamble | kCapShortSlotTime);
    o += 2;
    // Listen interval (10 beacons typical).
    WriteLe16(out, o, 10);
    o += 2;
    // SSID IE.
    out[o++] = kIeSsid;
    out[o++] = ssid_len;
    for (u8 i = 0; i < ssid_len; ++i)
        out[o++] = static_cast<u8>(ssid[i]);
    // Supported rates IE.
    out[o++] = kIeSupportedRates;
    out[o++] = supp_rates_count;
    for (u8 i = 0; i < supp_rates_count; ++i)
        out[o++] = supp_rates[i];
    // RSN IE if provided.
    if (rsn_ie != nullptr && rsn_ie_len > 0)
    {
        for (u32 i = 0; i < rsn_ie_len; ++i)
            out[o++] = rsn_ie[i];
    }
    diag::RecordOk(diag::Layer::Mlme, "assoc-build", o, ssid_len, rsn_ie_len);
    return o;
}

::duetos::core::Result<u32> MlmeBuildDeauthFrame(const u8 sta_mac[6], const u8 ap_mac[6], u16 reason_code, u8* out,
                                                 u32 cap)
{
    if (out == nullptr || cap < 24 + 2)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                    "BuildDeauthFrame: bad args or buffer too small");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    u32 o = BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::Deauthentication), ap_mac, sta_mac, ap_mac, out);
    WriteLe16(out, o, reason_code);
    o += 2;
    diag::RecordOk(diag::Layer::Mlme, "deauth-build", o, reason_code, 0);
    return o;
}

::duetos::core::Result<void> MlmeScanAndWait(WirelessDevice* wdev, const WirelessScanRequest& req, u32 timeout_ticks)
{
    KLOG_TRACE_SCOPE("net/wireless/mlme", "MlmeScanAndWait");
    if (wdev == nullptr || wdev->ops.Scan == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "ScanAndWait: wdev or ops.Scan is null");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    KLOG_INFO_A2V(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "scan starting", "channels",
                  static_cast<u64>(req.channel_count), "dwell_ms", static_cast<u64>(req.dwell_ms_per_channel));
    diag::RecordOk(diag::Layer::Mlme, "scan-start", req.channel_count, req.dwell_ms_per_channel, wdev->wdev_id);
    WirelessSetState(wdev, WirelessOpState::Scanning);
    WirelessScanRequest numbered = req;
    numbered.scan_id = WirelessScanBegin(wdev, req);
    auto sr = wdev->ops.Scan(wdev, numbered);
    if (!sr.has_value())
    {
        KLOG_ERROR_AV(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "scan: driver Scan op returned error",
                      static_cast<u64>(sr.error()));
        diag::RecordErr(diag::Layer::Mlme, "scan-issue-err", static_cast<u32>(sr.error()), 0, 0, 0);
        WirelessSetState(wdev, WirelessOpState::Failed);
        return sr;
    }

    // Wait until the driver says the scan is over. The first beacon is no
    // sign of that: the wanted network may be on a channel still to come.
    // v0 polls TickCount; production should wait on a wakeup event from the
    // driver. Yield each iteration so the calling task doesn't hog the CPU
    // during the wait window — without this, the spin keeps the same TID on
    // the runqueue and the soft-lockup detector eventually trips when other
    // boot-time work doesn't preempt naturally.
    const u64 deadline = duetos::time::TickCount() + timeout_ticks;
    bool finished = WirelessScanFinished(*wdev);
    while (!finished && duetos::time::TickCount() < deadline)
    {
        duetos::sched::SchedYield();
        finished = WirelessScanFinished(*wdev);
    }
    // A timeout is not an error: what was heard so far is usable.
    KLOG_INFO_A2V(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "scan ended", "results",
                  static_cast<u64>(wdev->scan_result_count), "timed_out", finished ? 0u : 1u);
    diag::RecordOk(diag::Layer::Mlme, finished ? "scan-done" : "scan-timeout", wdev->scan_result_count, 0,
                   wdev->wdev_id);
    WirelessSetState(wdev, WirelessOpState::Idle);
    return ::duetos::core::Result<void>{};
}

namespace
{

// How well a scan entry suits a request; a higher rank wins.
enum class BssRank : u8
{
    Unusable = 0,
    Legacy = 1, // Open, or WPA without an RSN element
    Psk = 2,    // WPA2-PSK
    Sae = 3,    // WPA3-SAE
};

enum class BssRefusal : u8
{
    None = 0,
    NeedsPassphrase,   // secured (or WEP), but there is no usable credential
    Wpa3Downgrade,     // the caller insists on WPA3, the entry has no SAE
    OpenDowngrade,     // passphrase given, the entry is Open
    NoUsableAkm,       // MlmeSelectRsnAkm found nothing for this station
    RsnElementMissing, // no complete RSN element copy to check message 3 against
};

struct BssVerdict
{
    BssRank rank;
    EapolAkmSuite akm; // None without an RSN element
    BssRefusal refusal;
    ::duetos::core::ErrorCode error; // meaningful when `refusal` is set
};

BssVerdict RefuseBss(BssRefusal refusal, ::duetos::core::ErrorCode error)
{
    return BssVerdict{BssRank::Unusable, EapolAkmSuite::None, refusal, error};
}

BssVerdict JudgeBss(const BeaconParsed& bss, const MlmeConnectRequest& req, bool driver_verifies_mgmt_protection)
{
    using ::duetos::core::ErrorCode;
    const bool have_passphrase = req.passphrase[0] != '\0';
    // require_wpa3 needs a BSS whose RSN AKM list offers SAE (WPA3-only or
    // transition mode); the label alone is not the AKM list.
    if (req.require_wpa3 && !BeaconOffersAkm(bss, kAkmSae))
        return RefuseBss(BssRefusal::Wpa3Downgrade, ErrorCode::PermissionDenied);
    // With a passphrase an Open twin must not silently replace the secured network.
    if (bss.security == WirelessSecurity::Open)
        return have_passphrase ? RefuseBss(BssRefusal::OpenDowngrade, ErrorCode::PermissionDenied)
                               : BssVerdict{BssRank::Legacy, EapolAkmSuite::None, BssRefusal::None, ErrorCode::Ok};
    if (!bss.rsn_present)
    {
        // No RSN element (WPA-1, or a hand-built scan entry): the legacy label decides.
        if (have_passphrase && (bss.security == WirelessSecurity::Wpa2 || bss.security == WirelessSecurity::Wpa))
            return BssVerdict{BssRank::Legacy, EapolAkmSuite::None, BssRefusal::None, ErrorCode::Ok};
        return RefuseBss(BssRefusal::NeedsPassphrase, ErrorCode::InvalidArgument);
    }

    // RSN BSS: pick the AKM from its full AKM list, as wpa_supplicant does
    // (MlmeSelectRsnAkm). WPA3-SAE mandates PMF (the SAE RSN IE carries
    // MFPR|MFPC); a driver that cannot verify protected management frames
    // would drop the AP's genuine protected SA Query Response, so it never
    // does SAE. It joins a transition-mode BSS (SAE + PSK, MFPR=0) with
    // WPA2-PSK and MFP off instead, and is refused a WPA3-only one.
    auto akm = MlmeSelectRsnAkm(bss, driver_verifies_mgmt_protection, req.require_wpa3);
    if (!akm.has_value())
        return RefuseBss(BssRefusal::NoUsableAkm, akm.error());
    if (!RsnElementsCaptured(bss))
        return RefuseBss(BssRefusal::RsnElementMissing, ErrorCode::Unsupported);
    if (!have_passphrase)
        return RefuseBss(BssRefusal::NeedsPassphrase, ErrorCode::InvalidArgument);
    return BssVerdict{akm.value() == EapolAkmSuite::Sae ? BssRank::Sae : BssRank::Psk, akm.value(), BssRefusal::None,
                      ErrorCode::Ok};
}

// Why an entry was turned down, with what the report needs of the entry.
struct BssRefused
{
    bool present;
    BssRefusal refusal;
    ::duetos::core::ErrorCode error;
    bool is_wpa3; // WPA3-Personal, also with an AKM we cannot do
    u16 rsn_capabilities;
    u8 rsn_akm_count;
};

struct BssChoice
{
    bool found;
    BeaconParsed target; // copy: the scan table may change under us
    EapolAkmSuite akm;
    BssRefused refused;  // what to report without a target; not present = no entry has the name
    bool sae_blocks_psk; // a usable PSK entry was turned down beside a WPA3 one
};

// The best entry for the request. Entries this station cannot use are skipped,
// so an access point that merely borrows the name cannot block the join; only
// when none is usable is the first refusal reported.
//
// One refusal does end the search for a PSK network: an entry with any
// WPA3-Personal AKM that cannot be used says that the network is a WPA3 one,
// and then a PSK entry of the same name may be a fake set up to collect a
// handshake for guessing the passphrase offline. A caller that wants exactly
// that access point names it in `desired_bssid`, which leaves the others out of
// the decision. A forged beacon with the address of the WPA3 access point itself
// is dealt with in the scan table, which keeps the stricter element.
//
// GAP: only what the scan table holds is seen; see ScanKeepRank in wdev.cpp -
// revisit when saved profiles can remember that a network was WPA3.
//
// Equally good entries are told apart by signal strength.
void ChooseBss(const WirelessDevice& wdev, const MlmeConnectRequest& req, BssChoice* choice)
{
    BssChoice& c = *choice;
    c = {};
    BssRank best = BssRank::Unusable;
    BssRefused unusable_wpa3{};
    BeaconParsed bss;
    for (u32 i = 0; WirelessScanResultAt(wdev, i, &bss); ++i)
    {
        if (!BeaconMatchesSsid(bss, req.ssid, req.ssid_len))
            continue;
        if (!MacIsZero(req.desired_bssid) && !MacEqual(bss.bssid, req.desired_bssid))
            continue;
        const BssVerdict v = JudgeBss(bss, req, wdev.ops.verifies_mgmt_protection);
        if (v.rank == BssRank::Unusable)
        {
            const BssRefused refused{
                true, v.refusal, v.error, BeaconOffersWpa3Personal(bss), bss.rsn_capabilities, bss.rsn_akm_count};
            // A missing capability says more than "that one was a downgrade".
            const auto is_downgrade = [](BssRefusal r)
            { return r == BssRefusal::OpenDowngrade || r == BssRefusal::Wpa3Downgrade; };
            if (!c.refused.present || (is_downgrade(c.refused.refusal) && !is_downgrade(v.refusal)))
                c.refused = refused;
            if (!unusable_wpa3.present && refused.is_wpa3)
                unusable_wpa3 = refused;
            continue;
        }
        if (v.rank > best || (v.rank == best && bss.rssi_dbm > c.target.rssi_dbm))
        {
            best = v.rank;
            c.found = true;
            c.target = bss;
            c.akm = v.akm;
        }
    }
    if (c.found && best != BssRank::Sae && req.passphrase[0] != '\0' && unusable_wpa3.present)
    {
        c.found = false;
        c.refused = unusable_wpa3;
        c.sae_blocks_psk = true;
    }
}

::duetos::core::ErrorCode BssError(const BssChoice& c)
{
    return c.refused.present ? c.refused.error : ::duetos::core::ErrorCode::NotFound;
}

// Log and record why no entry was chosen.
void ReportNoBss(const WirelessDevice& wdev, const MlmeConnectRequest& req, const BssChoice& c)
{
    [[maybe_unused]] const char* message = "connect: target SSID not in scan results"; // unused without klog
    const char* tag = "connect-no-bss";
    if (c.refused.present)
    {
        const bool sae_no_pmf = c.refused.is_wpa3 && !wdev.ops.verifies_mgmt_protection;
        switch (c.refused.refusal)
        {
        case BssRefusal::Wpa3Downgrade:
            message = "connect: refusing Open/WPA2 downgrade when require_wpa3 is set";
            tag = "connect-wpa3-downgrade";
            break;
        case BssRefusal::OpenDowngrade:
            message = "connect: refusing Open downgrade when passphrase was supplied";
            tag = "connect-open-downgrade";
            break;
        case BssRefusal::NeedsPassphrase:
            message = "connect: secured network, but no passphrase it can use";
            tag = "connect-no-psk";
            break;
        case BssRefusal::RsnElementMissing:
            message = "connect: BSS RSN element/RSNXE not captured; cannot verify the 4-way handshake";
            tag = "connect-rsn-uncaptured";
            break;
        case BssRefusal::NoUsableAkm:
        case BssRefusal::None:
            message = sae_no_pmf ? "connect: WPA3-only BSS needs PMF; this driver cannot verify protected "
                                   "management frames"
                                 : "connect: BSS offers no AKM this STA can use";
            tag = sae_no_pmf ? "connect-sae-no-pmf" : "connect-akm-unsupported";
            break;
        }
        if (c.sae_blocks_psk)
        {
            message = "connect: unusable WPA3 BSS of this name; not falling back to WPA2-PSK";
            tag = "connect-sae-downgrade";
        }
    }
    char shown[kSsidMaxBytes + 1];
    SsidToDisplay(req.ssid, req.ssid_len, shown);
    KLOG_WARN_AS(::duetos::core::LogArea::Wireless, "net/wireless/mlme", message, "ssid", shown);
    diag::RecordErr(diag::Layer::Mlme, tag, static_cast<u32>(BssError(c)), req.ssid_len, c.refused.rsn_capabilities,
                    c.refused.rsn_akm_count, shown);
}

} // namespace

::duetos::core::Result<void> MlmeConnect(WirelessDevice* wdev, const MlmeConnectRequest& req)
{
    KLOG_TRACE_SCOPE("net/wireless/mlme", "MlmeConnect");
    if (wdev == nullptr || req.ssid_len > kSsidMaxBytes)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "Connect: invalid wdev or ssid_len");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    WirelessMlmeLockGuard mlme_guard;
    if (!MlmeEnsureTimerService())
    {
        // Without the timer service SAE is not retransmitted and an SA Query
        // never times out (the association is then kept, as before 11.13).
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                    "connect: MLME timer service unavailable (cyclic registration refused)");
        diag::RecordErr(diag::Layer::Mlme, "mlme-timer-unavailable",
                        static_cast<u32>(::duetos::core::ErrorCode::BadState), 0, 0, wdev->wdev_id);
    }
    char shown_ssid[kSsidMaxBytes + 1];
    SsidToDisplay(req.ssid, req.ssid_len, shown_ssid);
    KLOG_INFO_AS(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "connect starting", "ssid", shown_ssid);
    diag::RecordOk(diag::Layer::Mlme, "connect-start", req.ssid_len, req.desired_channel, wdev->wdev_id, shown_ssid);

    const bool want_psk = req.passphrase[0] != '\0';
    if (req.require_wpa3 && !want_psk)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                    "connect: require_wpa3 set with empty passphrase");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    BssChoice choice;
    ChooseBss(*wdev, req, &choice);
    if (!choice.found)
    {
        ReportNoBss(*wdev, req, choice);
        return ::duetos::core::Err{BssError(choice)};
    }
    const BeaconParsed* const target = &choice.target;
    const EapolAkmSuite rsn_akm = choice.akm;

    // Clear any stale key material before beginning a fresh association.
    WirelessWipeSecurityState(wdev);
    wdev->peer_mfpc = target->rsn_present && (target->rsn_capabilities & kRsnCapMfpc) != 0u;

    if (target->rsn_present)
    {
        // Message 3 of the 4-way handshake must repeat these byte for byte.
        CopyBytes(wdev->bss_rsn_ie, target->rsn_ie_raw, target->rsn_ie_raw_len);
        wdev->bss_rsn_ie_len = target->rsn_ie_raw_len;
        CopyBytes(wdev->bss_rsnxe, target->rsnxe_raw, target->rsnxe_raw_len);
        wdev->bss_rsnxe_len = target->rsnxe_raw_len;
        diag::RecordOk(diag::Layer::Mlme, "connect-akm", static_cast<u64>(rsn_akm), target->rsn_capabilities,
                       wdev->wdev_id, shown_ssid);
    }

    // WPA3-SAE live path: Commit -> Confirm -> AssocReq (SAE RSN IE) -> AES-128-CMAC 4-way.
    if (rsn_akm == EapolAkmSuite::Sae)
    {
        const u32 pass_len = BoundedStrLen(req.passphrase, static_cast<u32>(sizeof(req.passphrase) - 1u));
        CopyBytes(wdev->connected_bssid, target->bssid, 6u);
        wdev->connected_ssid_len = req.ssid_len;
        for (u8 i = 0; i < req.ssid_len; ++i)
            wdev->connected_ssid[i] = req.ssid[i];
        wdev->connected_ssid[req.ssid_len] = '\0';
        wdev->connected_security = WirelessSecurity::Wpa3;
        wdev->connected_channel = (req.desired_channel != 0u) ? req.desired_channel : target->channel;
        wdev->active_akm = EapolAkmSuite::Sae;

        SaeConfig scfg{};
        CopyBytes(scfg.own_mac, wdev->mac, 6u);
        CopyBytes(scfg.peer_mac, target->bssid, 6u);
        scfg.ssid = reinterpret_cast<const u8*>(req.ssid);
        scfg.ssid_len = req.ssid_len;
        scfg.password = reinterpret_cast<const u8*>(req.passphrase);
        scfg.password_len = pass_len;
        scfg.method = req.sae_method;

        auto ir = SaeInit(wdev->sae, scfg);
        if (!ir.has_value())
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            return ir;
        }
        wdev->sae_active = true;
        WirelessSetState(wdev, WirelessOpState::Authenticating);

        u8 commit_buf[kMlmeSaeAuthFrameMaxBytes];
        auto cb = MlmeBuildAuthSaeCommitFrame(wdev->sae, wdev->mac, target->bssid, commit_buf,
                                              static_cast<u32>(sizeof(commit_buf)));
        if (!cb.has_value())
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            return ::duetos::core::Err{cb.error()};
        }
        if (wdev->ops.SendMgmtFrame != nullptr)
        {
            auto sr = wdev->ops.SendMgmtFrame(wdev, commit_buf, cb.value(), wdev->connected_channel);
            if (!sr.has_value())
            {
                WirelessWipeSecurityState(wdev, /*preserve_failure_diag=*/true);
                WirelessSetState(wdev, WirelessOpState::Failed);
                return sr;
            }
        }
        if (wdev->op_state == WirelessOpState::Failed)
        {
            WirelessWipeSecurityState(wdev, /*preserve_failure_diag=*/true);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        SaeT0RearmIfWaiting(wdev, MlmeNowMs());
        diag::RecordOk(diag::Layer::Mlme, "connect-sae-handoff", static_cast<u64>(req.sae_method), 0, wdev->wdev_id);
        return ::duetos::core::Result<void>{};
    }

    // Derive PMK from passphrase + SSID.
    u8 pmk[32] = {};
    duetos::crypto::ScopeWipe wipe_pmk{pmk, sizeof(pmk)};
    // ChooseBss only returns an entry this passphrase (or its absence) fits:
    // everything but Open runs the PSK handshake. No RSN element (WPA-1, or a
    // hand-built scan entry) means plain PSK.
    const bool rsn_psk = rsn_akm == EapolAkmSuite::Psk || rsn_akm == EapolAkmSuite::PskSha256;
    const EapolAkmSuite psk_akm = (rsn_akm == EapolAkmSuite::PskSha256) ? EapolAkmSuite::PskSha256 : EapolAkmSuite::Psk;
    const bool psk_mode = target->security != WirelessSecurity::Open;
    if (psk_mode)
    {
        duetos::crypto::WpaPmkDerive(req.passphrase, req.ssid, req.ssid_len, pmk);
        diag::RecordOk(diag::Layer::Mlme, "pmk-derived", req.ssid_len, 0, wdev->wdev_id);
    }

    // Authenticate.
    WirelessSetState(wdev, WirelessOpState::Authenticating);
    if (wdev->ops.Authenticate != nullptr)
    {
        WirelessAuthRequest ar{};
        CopyBytes(ar.bssid, target->bssid, 6);
        ar.channel = target->channel;
        ar.auth_type = 0; // open
        ar.timeout_ms = 1000;
        auto r = wdev->ops.Authenticate(wdev, ar);
        if (!r.has_value())
        {
            KLOG_ERROR_AV(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "Authenticate failed",
                          static_cast<u64>(r.error()));
            diag::RecordErr(diag::Layer::Mlme, "auth-issue-err", static_cast<u32>(r.error()), 0, 0, 0);
            WirelessSetState(wdev, WirelessOpState::Failed);
            return r;
        }
    }

    // Associate.
    WirelessSetState(wdev, WirelessOpState::Associating);
    if (wdev->ops.Associate != nullptr)
    {
        WirelessAssocRequest as{};
        CopyBytes(as.bssid, target->bssid, 6);
        as.ssid_len = req.ssid_len;
        for (u8 i = 0; i < req.ssid_len; ++i)
            as.ssid[i] = req.ssid[i];
        as.ssid[req.ssid_len] = '\0';
        as.channel = target->channel;
        if (psk_mode)
            as.rsn_ie_len =
                MlmeBuildPskRsnIe(psk_akm, as.rsn_ie, sizeof(as.rsn_ie), wdev->ops.verifies_mgmt_protection);
        as.timeout_ms = 1000;
        auto r = wdev->ops.Associate(wdev, as);
        if (!r.has_value())
        {
            KLOG_ERROR_AV(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "Associate failed",
                          static_cast<u64>(r.error()));
            diag::RecordErr(diag::Layer::Mlme, "assoc-issue-err", static_cast<u32>(r.error()), 0, 0, 0);
            WirelessSetState(wdev, WirelessOpState::Failed);
            return r;
        }
    }

    // Initialize 4-way handshake context. Real flow waits for M1
    // from AP; here we just prepare the supplicant side.
    if (psk_mode)
    {
        CopyBytes(wdev->connected_bssid, target->bssid, 6);
        wdev->connected_ssid_len = req.ssid_len;
        for (u8 i = 0; i < req.ssid_len; ++i)
            wdev->connected_ssid[i] = req.ssid[i];
        wdev->connected_ssid[req.ssid_len] = '\0';
        // A transition-mode BSS carries the Wpa3 label but this association is
        // WPA2-PSK; report what was negotiated.
        wdev->connected_security = rsn_psk ? WirelessSecurity::Wpa2 : target->security;
        wdev->connected_channel = target->channel;
        wdev->active_akm = psk_akm;
        wdev->active_rsn_ie_len =
            MlmeBuildPskRsnIe(psk_akm, wdev->active_rsn_ie, static_cast<u32>(sizeof(wdev->active_rsn_ie)),
                              wdev->ops.verifies_mgmt_protection);
        // PSK-SHA256 (00-0F-AC:6) uses the SHA-256 KDF and AES-128-CMAC MIC.
        const bool sha256_akm = psk_akm == EapolAkmSuite::PskSha256;
        FourWayInit(wdev->fw, pmk, wdev->mac, target->bssid, sha256_akm, sha256_akm);
        // Bind the beacon's RSN element / RSNXE (empty for a non-RSN BSS) so a
        // message 3 that differs aborts the handshake.
        if (!FourWaySetExpectedApIes(wdev->fw, wdev->bss_rsn_ie, wdev->bss_rsn_ie_len, wdev->bss_rsnxe,
                                     wdev->bss_rsnxe_len))
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }
        WirelessSetState(wdev, WirelessOpState::Handshaking);
        KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                    "PSK mode — 4-way handshake context initialized");
    }
    else
    {
        WirelessSetState(wdev, WirelessOpState::Connected);
        CopyBytes(wdev->connected_bssid, target->bssid, 6);
        wdev->connected_ssid_len = req.ssid_len;
        for (u8 i = 0; i < req.ssid_len; ++i)
            wdev->connected_ssid[i] = req.ssid[i];
        wdev->connected_ssid[req.ssid_len] = '\0';
        wdev->connected_security = WirelessSecurity::Open;
        wdev->connected_channel = target->channel;
        wdev->active_akm = EapolAkmSuite::None;
        KLOG_INFO_AS(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "open network — connected", "ssid",
                     shown_ssid);
    }
    diag::RecordOk(diag::Layer::Mlme, "connect-handoff", 0, 0, wdev->wdev_id);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> MlmeDisconnect(WirelessDevice* wdev, u16 reason)
{
    if (wdev == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "Disconnect: null wdev");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    WirelessMlmeLockGuard mlme_guard;
    KLOG_INFO_AV(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "disconnecting; reason",
                 static_cast<u64>(reason));
    diag::RecordOk(diag::Layer::Mlme, "disconnect", reason, 0, wdev->wdev_id);
    WirelessSetState(wdev, WirelessOpState::Disconnecting);
    WirelessWipeSecurityState(wdev);
    for (u32 i = 0; i < 6u; ++i)
        wdev->connected_bssid[i] = 0;
    for (u32 i = 0; i < sizeof(wdev->connected_ssid); ++i)
        wdev->connected_ssid[i] = '\0';
    wdev->connected_ssid_len = 0;
    wdev->connected_security = WirelessSecurity::Open;
    wdev->connected_channel = 0;
    if (wdev->ops.Disconnect != nullptr)
    {
#if defined(DUETOS_HOST_TEST)
        auto dr = wdev->ops.Disconnect(wdev, reason);
        (void)dr;
#else
        RESULT_LOG_AND_DROP(wdev->ops.Disconnect(wdev, reason), "net/wireless/mlme", "driver Disconnect op");
#endif
    }
    WirelessSetState(wdev, WirelessOpState::Idle);
    return ::duetos::core::Result<void>{};
}

void MlmeSelfTest()
{
    KLOG_TRACE_SCOPE("net/wireless/mlme", "MlmeSelfTest");
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                "self-test: auth/assoc/deauth frame builders + RSN IE");
    // Build the three frame types into a static buffer; assert
    // header offsets + IE layout.
    const u8 sta[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const u8 ap[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};

    {
        u8 buf[64] = {};
        auto r = MlmeBuildAuthOpenFrame(sta, ap, buf, sizeof(buf));
        KASSERT(r.has_value() && r.value() == 30, "net/wireless/mlme", "auth frame bad length");
        // FC type = Mgmt (0), subtype = Authentication (11).
        const u16 fc = static_cast<u16>(buf[0]) | (static_cast<u16>(buf[1]) << 8);
        KASSERT(FcType(fc) == FrameType::Management, "net/wireless/mlme", "auth FC type wrong");
        KASSERT(FcSubtype(fc) == static_cast<u8>(MgmtSubtype::Authentication), "net/wireless/mlme",
                "auth FC subtype wrong");
        // Algo + seq + status.
        KASSERT(buf[24] == 0 && buf[25] == 0, "net/wireless/mlme", "auth algo not Open");
        KASSERT(buf[26] == 1 && buf[27] == 0, "net/wireless/mlme", "auth seq != 1");
        KASSERT(buf[28] == 0 && buf[29] == 0, "net/wireless/mlme", "auth status != Success");
    }

    {
        u8 rsn[32];
        const u32 rsn_len = MlmeBuildDefaultRsnIe(rsn, sizeof(rsn));
        KASSERT(rsn_len == 22, "net/wireless/mlme", "default RSN IE wrong length");
        KASSERT(rsn[0] == kIeRsn, "net/wireless/mlme", "RSN IE id wrong");
        KASSERT(rsn[1] == 20, "net/wireless/mlme", "RSN IE inner length wrong");
        KASSERT(rsn[7] == kCipherCcmp128, "net/wireless/mlme", "RSN group cipher != CCMP-128");

        const u8 rates[8] = {0x82, 0x84, 0x8B, 0x96, 0, 0, 0, 0};
        u8 buf[256] = {};
        const char* ssid = "TestNet";
        auto r = MlmeBuildAssocReqFrame(sta, ap, ssid, 7, rates, 4, rsn, rsn_len, buf, sizeof(buf));
        KASSERT(r.has_value(), "net/wireless/mlme", "assoc-req build failed");
        // 24 (hdr) + 2 (cap) + 2 (listen) + 2+7 (ssid) + 2+4 (rates) + 22 (rsn) = 65.
        KASSERT(r.value() == 65, "net/wireless/mlme", "assoc-req unexpected length");
        KASSERT(buf[28] == kIeSsid && buf[29] == 7, "net/wireless/mlme", "assoc SSID IE wrong");
    }

    {
        u8 buf[32] = {};
        auto r = MlmeBuildDeauthFrame(sta, ap, kReasonDeauthLeaving, buf, sizeof(buf));
        KASSERT(r.has_value() && r.value() == 26, "net/wireless/mlme", "deauth frame bad length");
        KASSERT(buf[24] == kReasonDeauthLeaving && buf[25] == 0, "net/wireless/mlme", "deauth reason wrong");
    }

    {
        u8 sae_rsn[48] = {};
        const u32 len_no_pmkid = MlmeBuildSaeRsnIe(nullptr, sae_rsn, static_cast<u32>(sizeof(sae_rsn)));
        KASSERT(len_no_pmkid == 22u, "net/wireless/mlme", "SAE RSN IE (no PMKID) wrong length");
        KASSERT(sae_rsn[0] == kIeRsn && sae_rsn[1] == 20u, "net/wireless/mlme", "SAE RSN IE header wrong");
        KASSERT(sae_rsn[19] == kAkmSae, "net/wireless/mlme", "SAE RSN IE AKM != SAE");
        KASSERT(ReadLe16(sae_rsn, 20u) == (kRsnCapMfpr | kRsnCapMfpc), "net/wireless/mlme",
                "SAE RSN IE missing MFPR|MFPC");

        const u8 pmkid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        const u32 len_pmkid = MlmeBuildSaeRsnIe(pmkid, sae_rsn, static_cast<u32>(sizeof(sae_rsn)));
        KASSERT(len_pmkid == 40u, "net/wireless/mlme", "SAE RSN IE (with PMKID) wrong length");
        KASSERT(sae_rsn[1] == 38u && ReadLe16(sae_rsn, 22u) == 1u && sae_rsn[24] == 1u && sae_rsn[39] == 16u,
                "net/wireless/mlme", "SAE RSN IE PMKID payload wrong");
        u16 caps = 0;
        KASSERT(MlmeRsnIeCapabilities(sae_rsn, len_pmkid, &caps) && caps == (kRsnCapMfpr | kRsnCapMfpc),
                "net/wireless/mlme", "RSN IE capability parse wrong");
        KASSERT(!MlmeRsnIeCapabilities(sae_rsn, 21u, &caps) && caps == 0u, "net/wireless/mlme",
                "truncated RSN IE capability parse accepted");
        (void)len_no_pmkid;
        (void)len_pmkid;
        (void)caps;
    }
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                "self-test OK (auth/assoc/deauth + WPA2/SAE RSN IE verified)");
}

} // namespace duetos::net::wireless
