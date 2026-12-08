#include "net/wireless/mlme.h"

#include "core/panic.h"
#include "crypto/pbkdf2.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "net/wireless/wifi_diag.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "util/result_check.h"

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

u32 MlmeBuildDefaultRsnIe(u8* out, u32 cap)
{
    if (out == nullptr || cap < 22)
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
    // AKM count = 1, PSK.
    out[o++] = 0x01;
    out[o++] = 0x00;
    out[o++] = 0x00;
    out[o++] = 0x0F;
    out[o++] = 0xAC;
    out[o++] = kAkmPsk;
    // RSN capabilities = 0.
    out[o++] = 0x00;
    out[o++] = 0x00;
    return o;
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

    if (subtype == MgmtSubtype::Deauthentication || subtype == MgmtSubtype::Disassoc)
    {
        if (wdev->op_state != WirelessOpState::Idle && wdev->op_state != WirelessOpState::Down &&
            MacEqual(bssid, wdev->connected_bssid))
        {
            KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                        "deauth/disassoc received — wiping security state");
            diag::RecordOk(diag::Layer::Mlme, "mgmt-deauth-rx", static_cast<u64>(subtype), 0, wdev->wdev_id);
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Idle);
        }
        return ::duetos::core::Result<void>{};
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

        MlmeParsedSaeAuth parsed{};
        auto pr = MlmeParseAuthSaeFrame(f.frame, f.frame_len, &parsed);
        if (!pr.has_value())
        {
            if (wdev->op_state == WirelessOpState::Authenticating)
            {
                WirelessWipeSecurityState(wdev);
                WirelessSetState(wdev, WirelessOpState::Failed);
            }
            diag::RecordErr(diag::Layer::Mlme, "sae-parse-err", static_cast<u32>(pr.error()), f.frame_len, 0,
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

        if (parsed.kind == MlmeSaeAuthKind::Commit)
        {
            SaeCommitAction action = SaeCommitAction::None;
            auto cr = SaeProcessCommit(wdev->sae, parsed.auth_body, parsed.auth_body_len, &action);
            if (!cr.has_value())
            {
                WirelessWipeSecurityState(wdev);
                WirelessSetState(wdev, WirelessOpState::Failed);
                diag::RecordErr(diag::Layer::Mlme, "sae-commit-rx-err", static_cast<u32>(cr.error()), 0, 0,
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
            }
            return ::duetos::core::Result<void>{};
        }

        // Incoming AP SAE Confirm -> verify Confirm MAC -> SaeState::Accepted -> send AssocReq.
        auto vr = SaeProcessConfirm(wdev->sae, parsed.auth_body, parsed.auth_body_len);
        if (!vr.has_value() || wdev->sae.state != SaeState::Accepted)
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            diag::RecordErr(diag::Layer::Mlme, "sae-confirm-fail",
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

        WirelessSetState(wdev, WirelessOpState::Associating);

        const u8 kDefaultRates[8] = {0x82, 0x84, 0x8B, 0x96, 0, 0, 0, 0};
        u8 assoc_buf[kMlmeAssocReqFrameMaxBytes];
        auto ar = MlmeBuildAssocReqFrame(wdev->mac, wdev->connected_bssid, wdev->connected_ssid,
                                         wdev->connected_ssid_len, kDefaultRates, 4u, wdev->active_rsn_ie,
                                         wdev->active_rsn_ie_len, assoc_buf, static_cast<u32>(sizeof(assoc_buf)));
        if (!ar.has_value())
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            return ::duetos::core::Err{ar.error()};
        }

        if (wdev->ops.SendMgmtFrame != nullptr)
        {
            auto sr = wdev->ops.SendMgmtFrame(wdev, assoc_buf, ar.value(), wdev->connected_channel);
            if (!sr.has_value())
            {
                WirelessWipeSecurityState(wdev, /*preserve_failure_diag=*/true);
                WirelessSetState(wdev, WirelessOpState::Failed);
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
                WirelessWipeSecurityState(wdev, /*preserve_failure_diag=*/true);
                WirelessSetState(wdev, WirelessOpState::Failed);
                return sr;
            }
        }
        return ::duetos::core::Result<void>{};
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
        if (status != kStatusSuccess)
        {
            WirelessWipeSecurityState(wdev);
            WirelessSetState(wdev, WirelessOpState::Failed);
            diag::RecordErr(diag::Layer::Mlme, "sae-assoc-denied",
                            static_cast<u32>(::duetos::core::ErrorCode::PermissionDenied), status, 0, wdev->wdev_id);
            return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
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

        FourWayInit(wdev->fw, handoff.pmk, wdev->mac, wdev->connected_bssid, handoff.use_kdf_sha256,
                    handoff.use_aes_cmac_mic);
        if (handoff.pmkid_valid)
            FourWaySetExpectedPmkid(wdev->fw, handoff.pmkid);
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
    wdev->scan_result_count = 0;
    wdev->scan_started_tick = duetos::time::TickCount();
    auto sr = wdev->ops.Scan(wdev, req);
    if (!sr.has_value())
    {
        KLOG_ERROR_AV(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "scan: driver Scan op returned error",
                      static_cast<u64>(sr.error()));
        diag::RecordErr(diag::Layer::Mlme, "scan-issue-err", static_cast<u32>(sr.error()), 0, 0, 0);
        WirelessSetState(wdev, WirelessOpState::Failed);
        return sr;
    }

    // Wait for results. v0 polls TickCount; production should wait
    // on a wakeup event from the driver. Yield each iteration so
    // the calling task doesn't hog the CPU during the wait window
    // — without this, the spin keeps the same TID on the runqueue
    // and the soft-lockup detector eventually trips when other
    // boot-time work doesn't preempt naturally. The completion
    // check uses `>=` so a synchronous driver that finishes inside
    // the same tick as scan_started_tick still breaks the loop.
    const u64 deadline = duetos::time::TickCount() + timeout_ticks;
    while (duetos::time::TickCount() < deadline)
    {
        if (wdev->scan_completed_tick >= wdev->scan_started_tick && wdev->scan_result_count > 0)
            break;
        duetos::sched::SchedYield();
    }
    KLOG_INFO_AV(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "scan complete; results",
                 static_cast<u64>(wdev->scan_result_count));
    diag::RecordOk(diag::Layer::Mlme, "scan-done", wdev->scan_result_count, 0, wdev->wdev_id);
    WirelessSetState(wdev, WirelessOpState::Idle);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> MlmeConnect(WirelessDevice* wdev, const MlmeConnectRequest& req)
{
    KLOG_TRACE_SCOPE("net/wireless/mlme", "MlmeConnect");
    if (wdev == nullptr || req.ssid_len > kSsidMaxBytes)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "Connect: invalid wdev or ssid_len");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    KLOG_INFO_AS(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "connect starting", "ssid", req.ssid);
    diag::RecordOk(diag::Layer::Mlme, "connect-start", req.ssid_len, req.desired_channel, wdev->wdev_id, req.ssid);

    // Pick a target BSS. When a passphrase is supplied, refuse Open
    // networks so an evil-twin AP broadcasting the same SSID without
    // RSN/WPA cannot silently downgrade a PSK connection. When
    // `require_wpa3` is set, also refuse WPA/WPA2 downgrades.
    const bool want_psk = req.passphrase[0] != '\0';
    if (req.require_wpa3 && !want_psk)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                    "connect: require_wpa3 set with empty passphrase");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    BeaconParsed* target = nullptr;
    bool saw_open_downgrade = false;
    bool saw_wpa3_downgrade = false;
    for (u32 i = 0; i < wdev->scan_result_count; ++i)
    {
        if (!BeaconMatchesSsid(wdev->scan_results[i], req.ssid, req.ssid_len))
            continue;
        if (!MacIsZero(req.desired_bssid) && !MacEqual(wdev->scan_results[i].bssid, req.desired_bssid))
            continue;
        if (req.require_wpa3 && wdev->scan_results[i].security != WirelessSecurity::Wpa3)
        {
            saw_wpa3_downgrade = true;
            continue;
        }
        if (want_psk && wdev->scan_results[i].security == WirelessSecurity::Open)
        {
            saw_open_downgrade = true;
            continue;
        }
        target = &wdev->scan_results[i];
        break;
    }
    if (target == nullptr)
    {
        if (saw_wpa3_downgrade)
        {
            KLOG_WARN_AS(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                         "connect: refusing Open/WPA2 downgrade when require_wpa3 is set", "ssid", req.ssid);
            diag::RecordErr(diag::Layer::Mlme, "connect-wpa3-downgrade",
                            static_cast<u32>(::duetos::core::ErrorCode::PermissionDenied), req.ssid_len, 0, 0,
                            req.ssid);
            return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
        }
        if (saw_open_downgrade)
        {
            KLOG_WARN_AS(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                         "connect: refusing Open downgrade when passphrase was supplied", "ssid", req.ssid);
            diag::RecordErr(diag::Layer::Mlme, "connect-open-downgrade",
                            static_cast<u32>(::duetos::core::ErrorCode::PermissionDenied), req.ssid_len, 0, 0,
                            req.ssid);
            return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
        }
        KLOG_WARN_AS(::duetos::core::LogArea::Wireless, "net/wireless/mlme", "connect: target SSID not in scan results",
                     "ssid", req.ssid);
        diag::RecordErr(diag::Layer::Mlme, "connect-no-bss", static_cast<u32>(::duetos::core::ErrorCode::NotFound),
                        req.ssid_len, 0, 0, req.ssid);
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    }

    // Clear any stale key material before beginning a fresh association.
    WirelessWipeSecurityState(wdev);

    // WPA3-SAE live path: Commit -> Confirm -> AssocReq (SAE RSN IE) -> AES-128-CMAC 4-way.
    if (target->security == WirelessSecurity::Wpa3)
    {
        if (!want_psk)
        {
            KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                        "connect: WPA3-SAE network requires non-empty passphrase");
            diag::RecordErr(diag::Layer::Mlme, "connect-sae-no-pass",
                            static_cast<u32>(::duetos::core::ErrorCode::InvalidArgument), 0, 0, 0);
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        }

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
        diag::RecordOk(diag::Layer::Mlme, "connect-sae-handoff", static_cast<u64>(req.sae_method), 0, wdev->wdev_id);
        return ::duetos::core::Result<void>{};
    }

    // Derive PMK from passphrase + SSID.
    u8 pmk[32] = {};
    duetos::crypto::ScopeWipe wipe_pmk{pmk, sizeof(pmk)};
    bool psk_mode = false;
    if (want_psk && (target->security == WirelessSecurity::Wpa2 || target->security == WirelessSecurity::Wpa))
    {
        duetos::crypto::WpaPmkDerive(req.passphrase, req.ssid, req.ssid_len, pmk);
        psk_mode = true;
        diag::RecordOk(diag::Layer::Mlme, "pmk-derived", req.ssid_len, 0, wdev->wdev_id);
    }
    else if (target->security != WirelessSecurity::Open)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                     "connect: secured network with empty passphrase, security=", static_cast<u64>(target->security));
        diag::RecordErr(diag::Layer::Mlme, "connect-no-psk",
                        static_cast<u32>(::duetos::core::ErrorCode::InvalidArgument),
                        static_cast<u64>(target->security), 0, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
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
            as.rsn_ie_len = MlmeBuildDefaultRsnIe(as.rsn_ie, sizeof(as.rsn_ie));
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
        wdev->connected_security = target->security;
        wdev->connected_channel = target->channel;
        wdev->active_akm = EapolAkmSuite::Psk;
        wdev->active_rsn_ie_len =
            MlmeBuildDefaultRsnIe(wdev->active_rsn_ie, static_cast<u32>(sizeof(wdev->active_rsn_ie)));
        FourWayInit(wdev->fw, pmk, wdev->mac, target->bssid, /*sha256=*/false, /*aes_cmac=*/false);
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
                     req.ssid);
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
        (void)len_no_pmkid;
        (void)len_pmkid;
    }
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/mlme",
                "self-test OK (auth/assoc/deauth + WPA2/SAE RSN IE verified)");
}

} // namespace duetos::net::wireless
