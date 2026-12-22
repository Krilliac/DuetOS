#include "net/wireless/mock_isp.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/aes.h"
#include "crypto/aes_keywrap.h"
#include "crypto/prf.h"
#include "crypto/wipe.h"
#include "net/wireless/mlme.h"
#include "net/wireless/wifi_diag.h"
#include "util/types.h"

#if !defined(DUETOS_HOST_TEST)
#include "net/stack.h"
#include "net/wifi.h"
#include "net/wireless/test/loopback_driver.h"
#include "sched/sched.h"
#include "util/random.h"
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
    buf[off + 1u] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void CopyBytes(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

bool MacEqual(const u8 a[6], const u8 b[6])
{
    for (u32 i = 0; i < 6u; ++i)
        if (a[i] != b[i])
            return false;
    return true;
}

bool MacLess(const u8 a[6], const u8 b[6])
{
    for (u32 i = 0; i < 6u; ++i)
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
    for (u32 i = 0; i < 32u; ++i)
    {
        if (a[i] < b[i])
            return true;
        if (a[i] > b[i])
            return false;
    }
    return false;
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

void BuildPrfSeed(const u8 sta[6], const u8 ap[6], const u8 snonce[32], const u8 anonce[32], u8 seed[76])
{
    if (MacLess(sta, ap))
    {
        CopyBytes(seed, sta, 6u);
        CopyBytes(seed + 6u, ap, 6u);
    }
    else
    {
        CopyBytes(seed, ap, 6u);
        CopyBytes(seed + 6u, sta, 6u);
    }
    if (NonceLess(snonce, anonce))
    {
        CopyBytes(seed + 12u, snonce, 32u);
        CopyBytes(seed + 44u, anonce, 32u);
    }
    else
    {
        CopyBytes(seed + 12u, anonce, 32u);
        CopyBytes(seed + 44u, snonce, 32u);
    }
}

void IncrementReplay(u8 rc[8])
{
    for (i32 i = 7; i >= 0; --i)
    {
        if (++rc[i] != 0u)
            return;
    }
}

u32 BuildMgmtMacHeader(u8 subtype, const u8 da[6], const u8 sa[6], const u8 bssid[6], u8* out)
{
    const u16 fc =
        (static_cast<u16>(FrameType::Management) << kFcTypeShift) | (static_cast<u16>(subtype) << kFcSubtypeShift);
    WriteLe16(out, 0u, fc);
    WriteLe16(out, 2u, 0u);
    CopyBytes(out + 4u, da, 6u);
    CopyBytes(out + 10u, sa, 6u);
    CopyBytes(out + 16u, bssid, 6u);
    WriteLe16(out, 22u, 0u);
    return kFrameMacHeaderBytes;
}

// Validate that an incoming 802.11 Association Request carries a well-formed
// SAE RSN IE (version 1, CCMP-128, AKM 00-0F-AC:8, MFPR|MFPC).
// The mock AP's RSN element: SAE-only with MFPR|MFPC, or (transition mode)
// AKMs PSK + SAE with MFPC only. Used for the beacon and repeated in M3.
u32 MockSaeApRsnIe(bool transition, u8* out, u32 cap)
{
    if (!transition)
        return MlmeBuildSaeRsnIe(nullptr, out, cap);
    constexpr u32 kLen = 26u;
    if (out == nullptr || cap < kLen)
        return 0u;
    const u8 ie[kLen] = {kIeRsn, 24u,     0x01u, 0x00u, 0x00u,          0x0Fu,   0xACu, kCipherCcmp128, 0x01u,
                         0x00u,  0x00u,   0x0Fu, 0xACu, kCipherCcmp128, 0x02u,   0x00u, 0x00u,          0x0Fu,
                         0xACu,  kAkmPsk, 0x00u, 0x0Fu, 0xACu,          kAkmSae, 0x80u, 0x00u}; // caps: MFPC
    for (u32 i = 0; i < kLen; ++i)
        out[i] = ie[i];
    return kLen;
}

bool AssocReqHasValidSaeRsnIe(const u8* frame, u32 frame_len)
{
    if (frame_len < kFrameMacHeaderBytes + 4u)
        return false;
    u32 off = kFrameMacHeaderBytes + 4u;
    while (off + 2u <= frame_len)
    {
        const u8 id = frame[off];
        const u8 len = frame[off + 1u];
        if (off + 2u + static_cast<u32>(len) > frame_len)
            return false;
        if (id == kIeRsn && len >= 20u)
        {
            const u8* p = frame + off + 2u;
            u32 ro = 0;
            if (ReadLe16(p, ro) != 1u)
                return false;
            ro += 2u;
            // Group cipher: CCMP-128
            if (p[ro] != 0x00u || p[ro + 1u] != 0x0Fu || p[ro + 2u] != 0xACu || p[ro + 3u] != kCipherCcmp128)
                return false;
            ro += 4u;
            const u16 pair_cnt = ReadLe16(p, ro);
            ro += 2u;
            if (pair_cnt == 0u || ro + static_cast<u32>(pair_cnt) * 4u + 2u > len)
                return false;
            ro += static_cast<u32>(pair_cnt) * 4u;
            const u16 akm_cnt = ReadLe16(p, ro);
            ro += 2u;
            if (akm_cnt == 0u || ro + static_cast<u32>(akm_cnt) * 4u + 2u > len)
                return false;
            bool has_sae = false;
            for (u16 i = 0; i < akm_cnt; ++i)
            {
                if (EapolParseAkmSuiteSelector(p + ro) == EapolAkmSuite::Sae)
                    has_sae = true;
                ro += 4u;
            }
            if (!has_sae)
                return false;
            const u16 caps = ReadLe16(p, ro);
            const u16 need_pmf = static_cast<u16>(kRsnCapMfpr | kRsnCapMfpc);
            return (caps & need_pmf) == need_pmf;
        }
        off += 2u + static_cast<u32>(len);
    }
    return false;
}

MockSaeAp* SaeApFromCtx(WirelessDevice* wdev)
{
    if (wdev == nullptr)
        return nullptr;
    return static_cast<MockSaeAp*>(wdev->ops.drv_ctx);
}

::duetos::core::Result<void> MockSaeOpUp(WirelessDevice* wdev)
{
    diag::RecordOk(diag::Layer::Driver, "sae-ap-up", (wdev != nullptr) ? wdev->wdev_id : 0u, 0, 0);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> MockSaeOpDown(WirelessDevice* wdev)
{
    diag::RecordOk(diag::Layer::Driver, "sae-ap-down", (wdev != nullptr) ? wdev->wdev_id : 0u, 0, 0);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> MockSaeOpScan(WirelessDevice* wdev, const WirelessScanRequest& req)
{
    MockSaeAp* ap = SaeApFromCtx(wdev);
    if (ap == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    u8 beacon[256] = {};
    const u32 blen = MockSaeApBuildBeacon(ap, beacon, static_cast<u32>(sizeof(beacon)));
    if (blen == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};

    WirelessFrameRx rx{};
    rx.frame = beacon;
    rx.frame_len = blen;
    rx.rssi_dbm = -42;
    rx.channel = ap->channel;
    auto delivered = WirelessDeliverBeacon(wdev, rx);
    WirelessDeliverScanComplete(wdev, req.scan_id);
    return delivered;
}

::duetos::core::Result<void> MockSaeOpSendMgmtFrame(WirelessDevice* wdev, const u8* frame, u32 frame_len,
                                                    u8 /*channel*/)
{
    MockSaeAp* ap = SaeApFromCtx(wdev);
    if (ap == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    return MockSaeApHandleStaMgmt(ap, wdev, frame, frame_len);
}

::duetos::core::Result<void> MockSaeOpSendEapolFrame(WirelessDevice* wdev, const u8* frame, u32 frame_len)
{
    MockSaeAp* ap = SaeApFromCtx(wdev);
    if (ap == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    return MockSaeApHandleStaEapol(ap, wdev, frame, frame_len);
}

::duetos::core::Result<void> MockSaeOpInstallKey(WirelessDevice* wdev, const WirelessKeyInstallRequest& req)
{
    MockSaeAp* ap = SaeApFromCtx(wdev);
    if (ap == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    ++ap->keys_installed;
    if (req.key_index == 0u)
    {
        if (req.key_len > sizeof(ap->sta_tk))
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        CopyBytes(ap->sta_tk, req.key, req.key_len);
        ap->sta_tk_len = req.key_len;
    }
    else
    {
        if (req.key_len > sizeof(ap->sta_gtk))
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        CopyBytes(ap->sta_gtk, req.key, req.key_len);
        ap->sta_gtk_len = req.key_len;
        ap->sta_gtk_index = req.key_index;
    }
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> MockSaeOpDisconnect(WirelessDevice* wdev, u16 reason)
{
    MockSaeAp* ap = SaeApFromCtx(wdev);
    if (ap == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    ++ap->disconnect_calls;
    ap->last_disconnect_reason = reason;
    SaeWipe(ap->sae);
    duetos::crypto::VolatileZero(ap->pmk, sizeof(ap->pmk));
    duetos::crypto::VolatileZero(ap->pmkid, sizeof(ap->pmkid));
    duetos::crypto::VolatileZero(ap->ptk, sizeof(ap->ptk));
    ap->ptk_valid = false;
    ap->state = MockSaeApState::Idle;
    return ::duetos::core::Result<void>{};
}

#if !defined(DUETOS_HOST_TEST)
using test::LoopbackDriver;

// One WPA2-PSK network behind one software gateway. The AP side
// is initialised with the router's configured password; a client
// must present the same PSK to complete the 4-way handshake.
constexpr char kSsid[] = "DuetOS-ISP";
constexpr char kRouterPass[] = "DuetOS-ISP-pass";
constexpr u8 kApMac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x10};
constexpr u8 kStaMac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x10};
constexpr u8 kChannel = 6;
constexpr u32 kNetIface = 3; // stack iface (0=e1000, 1/2=self-tests)
constexpr u8 kGwIp[4] = {10, 7, 0, 1};
constexpr u8 kLeaseIp[4] = {10, 7, 0, 55};

constinit LoopbackDriver g_drv = {};
constinit bool g_registered = false;
constinit bool g_connected = false;
constinit bool g_pump_started = false;

bool StrEqual(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    for (u32 i = 0;; ++i)
    {
        if (a[i] != b[i])
            return false;
        if (a[i] == '\0')
            return true;
    }
}

void PumpThreadEntry(void*)
{
    for (;;)
    {
        if (g_connected && g_drv.netif != nullptr)
            test::LoopbackDriverPump(&g_drv);
        duetos::sched::SchedSleepTicks(1);
    }
}

bool MockScan(void* /*ctx*/, WifiScanResult* out, u32 max_results, u32* out_count)
{
    if (out_count != nullptr)
        *out_count = 0;
    if (out == nullptr || max_results < 1 || !g_registered)
        return false;
    out[0] = {};
    for (u32 i = 0; kSsid[i] != '\0' && i < kWifiSsidMaxBytes; ++i)
        out[0].ssid[i] = kSsid[i];
    out[0].rssi_dbm = -52;
    out[0].security = WifiSecurity::Wpa2Psk;
    if (out_count != nullptr)
        *out_count = 1;
    return true;
}

bool MockConnect(void* /*ctx*/, const char* ssid, WifiSecurity security, const char* psk_or_null)
{
    if (!g_registered || !StrEqual(ssid, kSsid) || security != WifiSecurity::Wpa2Psk)
        return false;
    if (psk_or_null == nullptr || psk_or_null[0] == '\0')
        return false;

    // Fresh attempt: reset handshake state, drive scan + associate
    // + 4-way with the *client-supplied* PSK. A wrong PSK fails the
    // MIC check and never reaches Connected.
    if (g_connected)
    {
        test::LoopbackDriverReset(&g_drv);
        g_drv.netif = nullptr;
        g_connected = false;
    }
    test::LoopbackDriverReset(&g_drv);

    auto dr = test::LoopbackDriverDrive(&g_drv, psk_or_null);
    if (!dr.has_value() || g_drv.wdev == nullptr || g_drv.wdev->op_state != WirelessOpState::Connected)
    {
        arch::SerialWrite("[mock-isp] connect rejected — wrong PSK or handshake failure\n");
        return false;
    }

    auto br = test::LoopbackDriverBindNetif(&g_drv, kNetIface, kGwIp, kLeaseIp);
    if (!br.has_value())
    {
        arch::SerialWrite("[mock-isp] connect: netif bind failed\n");
        return false;
    }
    g_connected = true;

    // Acquire a lease before returning so `wifi status` is online
    // immediately; the pump thread then keeps the link serviced.
    duetos::net::DhcpStart(kNetIface);
    for (u32 round = 0; round < 16 && !duetos::net::DhcpLeaseRead(kNetIface).valid; ++round)
    {
        test::LoopbackDriverPump(&g_drv);
        duetos::sched::SchedYield();
    }

    if (!g_pump_started)
    {
        duetos::sched::SchedCreate(PumpThreadEntry, nullptr, "mock-isp-pump");
        g_pump_started = true;
    }
    arch::SerialWrite("[mock-isp] connected + DHCP over GCMP link\n");
    return true;
}

bool MockDisconnect(void* /*ctx*/)
{
    if (g_connected)
    {
        test::LoopbackDriverReset(&g_drv);
        g_drv.netif = nullptr;
        g_connected = false;
    }
    return true;
}
#endif // !defined(DUETOS_HOST_TEST)

} // namespace

::duetos::core::Result<void> MockSaeApInit(MockSaeAp* ap, const char* ssid, const char* passphrase, const u8 ap_mac[6],
                                           u8 channel, SaePweMethod method)
{
    if (ap == nullptr || ssid == nullptr || passphrase == nullptr || ap_mac == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u32 sl = BoundedStrLen(ssid, kSsidMaxBytes + 1u);
    const u32 pl = BoundedStrLen(passphrase, static_cast<u32>(sizeof(ap->passphrase)));
    if (sl == 0u || sl > kSsidMaxBytes || pl == 0u || pl >= sizeof(ap->passphrase))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    MockSaeApWipe(ap);
    for (u32 i = 0; i < sl; ++i)
        ap->ssid[i] = ssid[i];
    ap->ssid[sl] = '\0';
    ap->ssid_len = static_cast<u8>(sl);
    for (u32 i = 0; i < pl; ++i)
        ap->passphrase[i] = passphrase[i];
    ap->passphrase[pl] = '\0';
    ap->passphrase_len = pl;
    CopyBytes(ap->mac, ap_mac, 6u);
    ap->channel = channel;
    ap->method = method;

    for (u32 i = 0; i < 16u; ++i)
        ap->gtk[i] = static_cast<u8>(0x80u + i);
    ap->gtk_index = 2u;
    for (u32 i = 0; i < 16u; ++i)
        ap->anti_clogging_token[i] = static_cast<u8>(0xC0u + i);
    ap->anti_clogging_token_len = 16u;
    ap->state = MockSaeApState::Idle;
    return ::duetos::core::Result<void>{};
}

void MockSaeApReset(MockSaeAp* ap)
{
    if (ap == nullptr)
        return;
    SaeWipe(ap->sae);
    duetos::crypto::VolatileZero(ap->sta_mac, sizeof(ap->sta_mac));
    duetos::crypto::VolatileZero(ap->pmk, sizeof(ap->pmk));
    duetos::crypto::VolatileZero(ap->pmkid, sizeof(ap->pmkid));
    duetos::crypto::VolatileZero(ap->anonce, sizeof(ap->anonce));
    duetos::crypto::VolatileZero(ap->ptk, sizeof(ap->ptk));
    duetos::crypto::VolatileZero(ap->replay_counter, sizeof(ap->replay_counter));
    duetos::crypto::VolatileZero(ap->sta_tk, sizeof(ap->sta_tk));
    duetos::crypto::VolatileZero(ap->sta_gtk, sizeof(ap->sta_gtk));
    duetos::crypto::VolatileZero(ap->last_ap_confirm, sizeof(ap->last_ap_confirm));
    ap->last_ap_confirm_len = 0;
    ap->ptk_valid = false;
    ap->sta_tk_len = 0;
    ap->sta_gtk_len = 0;
    ap->sta_gtk_index = 0;
    ap->state = MockSaeApState::Idle;
    ap->beacons_tx = 0;
    ap->commits_rx = 0;
    ap->anti_clog_tx = 0;
    ap->confirms_rx = 0;
    ap->assoc_req_rx = 0;
    ap->m1_tx = 0;
    ap->m2_rx_ok = 0;
    ap->m2_mic_fail = 0;
    ap->m3_tx = 0;
    ap->m4_rx_ok = 0;
    ap->m4_mic_fail = 0;
    ap->keys_installed = 0;
    ap->disconnect_calls = 0;
    ap->last_disconnect_reason = 0;
}

void MockSaeApWipe(MockSaeAp* ap)
{
    if (ap == nullptr)
        return;
    SaeWipe(ap->sae);
    duetos::crypto::VolatileZero(ap, sizeof(*ap));
}

u32 MockSaeApBuildBeacon(MockSaeAp* ap, u8* out, u32 cap)
{
    if (ap == nullptr || out == nullptr)
        return 0u;
    const u32 need = 24u + 12u + 2u + ap->ssid_len + 2u + 4u + 2u + 1u + 26u;
    if (cap < need)
        return 0u;

    const u8 broadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    u32 o = BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::Beacon), broadcast, ap->mac, ap->mac, out);
    // Timestamp (8 bytes).
    for (u32 i = 0; i < 8u; ++i)
        out[o++] = 0u;
    // Beacon interval (100 TU).
    WriteLe16(out, o, 100u);
    o += 2u;
    // Capability info (ESS + Privacy + ShortPreamble + ShortSlotTime).
    WriteLe16(out, o, kCapEss | kCapPrivacy | kCapShortPreamble | kCapShortSlotTime);
    o += 2u;
    // SSID IE.
    out[o++] = kIeSsid;
    out[o++] = ap->ssid_len;
    for (u8 i = 0; i < ap->ssid_len; ++i)
        out[o++] = static_cast<u8>(ap->ssid[i]);
    // Supported rates IE.
    out[o++] = kIeSupportedRates;
    out[o++] = 4u;
    out[o++] = 0x82u;
    out[o++] = 0x84u;
    out[o++] = 0x8Bu;
    out[o++] = 0x96u;
    // DS Parameter Set (channel).
    out[o++] = kIeDsParamSet;
    out[o++] = 1u;
    out[o++] = ap->channel;
    // WPA3-SAE RSN IE (CCMP-128, AKM 00-0F-AC:8, MFPR|MFPC), or the
    // transition-mode AKM list (PSK + SAE, MFPC).
    const u32 rsn_len = MockSaeApRsnIe(ap->transition_mode, out + o, cap - o);
    if (rsn_len == 0u)
        return 0u;
    o += rsn_len;
    ++ap->beacons_tx;
    return o;
}

void MockSaeApAttachOps(MockSaeAp* ap, WirelessDevice* wdev)
{
    if (ap == nullptr || wdev == nullptr)
        return;
    wdev->ops = {};
    wdev->ops.drv_ctx = ap;
    wdev->ops.Up = MockSaeOpUp;
    wdev->ops.Down = MockSaeOpDown;
    wdev->ops.Scan = MockSaeOpScan;
    wdev->ops.SendMgmtFrame = MockSaeOpSendMgmtFrame;
    wdev->ops.SendEapolFrame = MockSaeOpSendEapolFrame;
    wdev->ops.InstallKey = MockSaeOpInstallKey;
    wdev->ops.Disconnect = MockSaeOpDisconnect;
    // The mock AP is this device's "hardware": every frame it hands the STA
    // is built in-kernel, so its RX status is exact. It never delivers an
    // FC.Protected frame it did not protect, and would report one it did
    // through WirelessFrameRx::protection_verified. That makes it MFP-capable.
    wdev->ops.verifies_mgmt_protection = true;
}

::duetos::core::Result<void> MockSaeApHandleStaMgmt(MockSaeAp* ap, WirelessDevice* wdev, const u8* frame, u32 frame_len)
{
    if (ap == nullptr || wdev == nullptr || frame == nullptr || frame_len < kFrameMacHeaderBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u16 fc = ReadLe16(frame, 0u);
    if (FcType(fc) != FrameType::Management)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    const MgmtSubtype subtype = static_cast<MgmtSubtype>(FcSubtype(fc));

    if (subtype == MgmtSubtype::Authentication)
    {
        MlmeParsedSaeAuth parsed{};
        auto pr = MlmeParseAuthSaeFrame(frame, frame_len, &parsed);
        if (!pr.has_value())
        {
            ap->state = MockSaeApState::Failed;
            return pr;
        }
        if (!MacEqual(parsed.da, ap->mac) || !MacEqual(parsed.bssid, ap->mac))
        {
            ap->state = MockSaeApState::Failed;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }

        if (parsed.kind == MlmeSaeAuthKind::Commit)
        {
            ++ap->commits_rx;
            if (ap->state == MockSaeApState::Idle)
            {
                CopyBytes(ap->sta_mac, parsed.sa, 6u);
                if (ap->require_anti_clogging && parsed.commit.anti_clogging_token_len == 0u)
                {
                    u8 clog_frame[kMlmeSaeAuthFrameMaxBytes] = {};
                    const u32 hdr = BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::Authentication), ap->sta_mac,
                                                       ap->mac, ap->mac, clog_frame);
                    u32 body_len = 0;
                    const bool h2e_ie = (ap->method == SaePweMethod::HashToElement);
                    auto er = SaeEncodeAntiCloggingRejection(kSaeGroupP256, ap->anti_clogging_token,
                                                             ap->anti_clogging_token_len, h2e_ie, clog_frame + hdr,
                                                             static_cast<u32>(sizeof(clog_frame)) - hdr, &body_len);
                    if (!er.has_value())
                    {
                        ap->state = MockSaeApState::Failed;
                        return er;
                    }
                    ap->state = MockSaeApState::AntiClogSent;
                    ++ap->anti_clog_tx;
                    WirelessFrameRx rx{};
                    rx.frame = clog_frame;
                    rx.frame_len = hdr + body_len;
                    rx.rssi_dbm = -42;
                    rx.channel = ap->channel;
                    return WirelessDeliverMgmt(wdev, rx);
                }
            }
            else if (ap->state == MockSaeApState::AntiClogSent)
            {
                if (parsed.commit.anti_clogging_token_len != ap->anti_clogging_token_len ||
                    !duetos::crypto::ConstTimeEqual(parsed.commit.anti_clogging_token, ap->anti_clogging_token,
                                                    ap->anti_clogging_token_len))
                {
                    ap->state = MockSaeApState::Failed;
                    return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
                }
            }
            else
            {
                ap->state = MockSaeApState::Failed;
                return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
            }

            SaeConfig acfg{};
            CopyBytes(acfg.own_mac, ap->mac, 6u);
            CopyBytes(acfg.peer_mac, ap->sta_mac, 6u);
            acfg.ssid = reinterpret_cast<const u8*>(ap->ssid);
            acfg.ssid_len = ap->ssid_len;
            acfg.password = reinterpret_cast<const u8*>(ap->passphrase);
            acfg.password_len = ap->passphrase_len;
            acfg.method = ap->method;
            auto ir = SaeInit(ap->sae, acfg);
            if (!ir.has_value())
            {
                ap->state = MockSaeApState::Failed;
                return ir;
            }

            u8 ap_commit[kMlmeSaeAuthFrameMaxBytes] = {};
            const u32 hdr = BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::Authentication), ap->sta_mac, ap->mac,
                                               ap->mac, ap_commit);
            u32 body_len = 0;
            auto cb = SaeBuildCommit(ap->sae, nullptr, nullptr, ap_commit + hdr,
                                     static_cast<u32>(sizeof(ap_commit)) - hdr, &body_len);
            if (!cb.has_value())
            {
                ap->state = MockSaeApState::Failed;
                return cb;
            }

            SaeCommitAction act = SaeCommitAction::None;
            auto pc = SaeProcessCommit(ap->sae, parsed.auth_body, parsed.auth_body_len, &act);
            if (!pc.has_value() || act != SaeCommitAction::SendConfirm)
            {
                ap->state = MockSaeApState::Failed;
                return pc.has_value() ? ::duetos::core::Err{::duetos::core::ErrorCode::BadState} : pc;
            }
            ap->state = MockSaeApState::Confirmed;

            WirelessFrameRx rx{};
            rx.frame = ap_commit;
            rx.frame_len = hdr + body_len;
            rx.rssi_dbm = -42;
            rx.channel = ap->channel;
            return WirelessDeliverMgmt(wdev, rx);
        }

        // Incoming STA SAE Confirm.
        ++ap->confirms_rx;
        if (ap->state != MockSaeApState::Confirmed)
        {
            ap->state = MockSaeApState::Failed;
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }

        // Build AP Confirm while still in SaeState::Confirmed (send_confirm = 1)
        // before SaeProcessConfirm advances ap->sae to SaeState::Accepted (which
        // emits send_confirm = 0xFFFF per IEEE 802.11 §12.4.8.6.4).
        u8 ap_confirm[80] = {};
        const u32 hdr =
            BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::Authentication), ap->sta_mac, ap->mac, ap->mac, ap_confirm);
        u32 body_len = 0;
        auto bc = SaeBuildConfirm(ap->sae, ap_confirm + hdr, static_cast<u32>(sizeof(ap_confirm)) - hdr, &body_len);
        if (!bc.has_value())
        {
            ap->state = MockSaeApState::Failed;
            return bc;
        }

        auto vc = SaeProcessConfirm(ap->sae, parsed.auth_body, parsed.auth_body_len);
        if (!vc.has_value())
        {
            ap->state = MockSaeApState::Failed;
            return vc;
        }

        EapolPmkHandoff handoff{};
        duetos::crypto::ScopeWipe wipe_ho{&handoff, sizeof(handoff)};
        auto hr = SaeExportEapolHandoff(ap->sae, &handoff);
        if (!hr.has_value() || !handoff.valid || !handoff.pmkid_valid)
        {
            ap->state = MockSaeApState::Failed;
            return hr.has_value() ? ::duetos::core::Err{::duetos::core::ErrorCode::BadState} : hr;
        }
        CopyBytes(ap->pmk, handoff.pmk, kEapolPmkBytes);
        CopyBytes(ap->pmkid, handoff.pmkid, kEapolPmkidBytes);

        if (ap->tamper_confirm_mac)
            ap_confirm[hdr + 12u] ^= 0x80u;

        CopyBytes(ap->last_ap_confirm, ap_confirm, hdr + body_len);
        ap->last_ap_confirm_len = hdr + body_len;
        ap->state = MockSaeApState::SaeAccepted;

        WirelessFrameRx rx{};
        rx.frame = ap_confirm;
        rx.frame_len = hdr + body_len;
        rx.rssi_dbm = -42;
        rx.channel = ap->channel;
        auto dr = WirelessDeliverMgmt(wdev, rx);
        if (!dr.has_value())
            ap->state = MockSaeApState::Failed;
        return dr;
    }

    if (subtype == MgmtSubtype::AssocRequest)
    {
        ++ap->assoc_req_rx;
        if (ap->state != MockSaeApState::SaeAccepted)
        {
            ap->state = MockSaeApState::Failed;
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        }

        const bool rsn_ok = !ap->reject_assoc && AssocReqHasValidSaeRsnIe(frame, frame_len);
        u8 assoc_resp[64] = {};
        u32 o =
            BuildMgmtMacHeader(static_cast<u8>(MgmtSubtype::AssocResponse), ap->sta_mac, ap->mac, ap->mac, assoc_resp);
        WriteLe16(assoc_resp, o, kCapEss | kCapPrivacy);
        o += 2u;
        WriteLe16(assoc_resp, o, rsn_ok ? kStatusSuccess : kStatusInvalidAkmp);
        o += 2u;
        WriteLe16(assoc_resp, o, rsn_ok ? 1u : 0u); // AID
        o += 2u;

        WirelessFrameRx arx{};
        arx.frame = assoc_resp;
        arx.frame_len = o;
        arx.rssi_dbm = -42;
        arx.channel = ap->channel;
        auto adr = WirelessDeliverMgmt(wdev, arx);
        if (!adr.has_value() || !rsn_ok)
        {
            ap->state = MockSaeApState::Failed;
            return adr.has_value() ? ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied} : adr;
        }
        ap->state = MockSaeApState::Associated;

        // Immediately initiate the AES-128-CMAC 4-way handshake with M1 carrying PMKID KDE.
        for (u32 i = 0; i < 32u; ++i)
            ap->anonce[i] = static_cast<u8>(0xB0u ^ ap->mac[i % 6u] ^ static_cast<u8>(i));

        u8 m1_pmkid[kEapolPmkidBytes];
        duetos::crypto::ScopeWipe wipe_m1_pmkid{m1_pmkid, sizeof(m1_pmkid)};
        CopyBytes(m1_pmkid, ap->pmkid, kEapolPmkidBytes);
        if (ap->tamper_m1_pmkid)
            m1_pmkid[0] ^= 0xFFu;

        u8 pmkid_kde[32] = {};
        u32 pmkid_kde_len = 0;
        auto kr = EapolBuildPmkidKde(m1_pmkid, pmkid_kde, static_cast<u32>(sizeof(pmkid_kde)), &pmkid_kde_len);
        if (!kr.has_value())
        {
            ap->state = MockSaeApState::Failed;
            return kr;
        }

        EapolKeyFrame m1{};
        m1.version = 3u;
        m1.packet_type = kEapolPacketTypeKey;
        m1.descriptor_type = kEapolKeyDescriptorRsn;
        m1.key_info = kKiKeyType | kKiAck | kKdvAesCmac;
        m1.key_length = 16u;
        IncrementReplay(ap->replay_counter);
        CopyBytes(m1.replay_counter, ap->replay_counter, 8u);
        CopyBytes(m1.key_nonce, ap->anonce, 32u);
        m1.key_data = pmkid_kde;
        m1.key_data_len = static_cast<u16>(pmkid_kde_len);

        u8 m1_buf[256] = {};
        u32 m1_len = 0;
        auto bm1 = EapolKeyBuild(m1, m1_buf, static_cast<u32>(sizeof(m1_buf)), &m1_len);
        if (!bm1.has_value())
        {
            ap->state = MockSaeApState::Failed;
            return bm1;
        }
        ap->state = MockSaeApState::SentM1;
        ++ap->m1_tx;

        WirelessFrameRx erx{};
        erx.frame = m1_buf;
        erx.frame_len = m1_len;
        erx.rssi_dbm = -42;
        erx.channel = ap->channel;
        auto edr = WirelessDeliverEapol(wdev, erx);
        if (!edr.has_value())
            ap->state = MockSaeApState::Failed;
        return edr;
    }

    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> MockSaeApHandleStaEapol(MockSaeAp* ap, WirelessDevice* wdev, const u8* frame,
                                                     u32 frame_len)
{
    if (ap == nullptr || wdev == nullptr || frame == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    if (ap->state == MockSaeApState::SentM1)
    {
        EapolKeyFrame m2{};
        auto pr = EapolKeyParse(frame, frame_len, &m2);
        if (!pr.has_value())
        {
            ap->state = MockSaeApState::Failed;
            return pr;
        }

        u8 seed[76];
        duetos::crypto::ScopeWipe wipe_seed{seed, sizeof(seed)};
        BuildPrfSeed(ap->sta_mac, ap->mac, m2.key_nonce, ap->anonce, seed);
        duetos::crypto::KdfSha256(ap->pmk, kEapolPmkBytes, "Pairwise key expansion", seed, 76u, kPtkBytes * 8u,
                                  ap->ptk);
        ap->ptk_valid = true;

        auto vr = EapolMicVerifyForAkm(frame, frame_len, ap->ptk, kKckBytes, EapolAkmSuite::Sae);
        if (!vr.has_value())
        {
            ++ap->m2_mic_fail;
            ap->state = MockSaeApState::Failed;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        ++ap->m2_rx_ok;

        // Build M3: the AP's RSN element (as in the beacon, unless the test
        // tampers it), then the GTK KDE; AES-KW-wrapped, AES-128-CMAC MIC.
        u8 m3_kd[64] = {};
        duetos::crypto::ScopeWipe wipe_kd{m3_kd, sizeof(m3_kd)};
        const bool m3_transition = ap->transition_mode != ap->tamper_m3_rsn_ie;
        u32 kd = MockSaeApRsnIe(m3_transition, m3_kd, static_cast<u32>(sizeof(m3_kd)));
        if (kd == 0u)
        {
            ap->state = MockSaeApState::Failed;
            return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};
        }
        m3_kd[kd++] = 0xDDu;
        m3_kd[kd++] = 22u;
        m3_kd[kd++] = 0x00u;
        m3_kd[kd++] = 0x0Fu;
        m3_kd[kd++] = 0xACu;
        m3_kd[kd++] = 0x01u; // GTK KDE
        m3_kd[kd++] = static_cast<u8>(ap->gtk_index & 0x03u);
        m3_kd[kd++] = 0x00u;
        for (u32 i = 0; i < 16u; ++i)
            m3_kd[kd++] = ap->gtk[i];
        if ((kd % 8u) != 0u)
        {
            m3_kd[kd++] = 0xDDu; // 802.11i KeyData pad: 0xDD then zeros to 8 bytes
            while ((kd % 8u) != 0u)
                m3_kd[kd++] = 0x00u;
        }

        u8 wrapped[sizeof(m3_kd) + 8u] = {};
        duetos::crypto::AesCtx kek_ctx{};
        duetos::crypto::ScopeWipe wipe_kek{&kek_ctx, sizeof(kek_ctx)};
        duetos::crypto::AesKeyExpand128(kek_ctx, ap->ptk + kKckBytes);
        if (!duetos::crypto::AesKeyWrap(kek_ctx, m3_kd, kd, wrapped))
        {
            ap->state = MockSaeApState::Failed;
            return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
        }

        EapolKeyFrame m3{};
        m3.version = 3u;
        m3.packet_type = kEapolPacketTypeKey;
        m3.descriptor_type = kEapolKeyDescriptorRsn;
        m3.key_info = kKiKeyType | kKiAck | kKiMic | kKiInstall | kKiSecure | kKiEncrypted | kKdvAesCmac;
        m3.key_length = 16u;
        IncrementReplay(ap->replay_counter);
        CopyBytes(m3.replay_counter, ap->replay_counter, 8u);
        CopyBytes(m3.key_nonce, ap->anonce, 32u);
        m3.key_data = wrapped;
        m3.key_data_len = static_cast<u16>(kd + 8u);

        u8 m3_buf[256] = {};
        u32 m3_len = 0;
        auto bm3 = EapolKeyBuild(m3, m3_buf, static_cast<u32>(sizeof(m3_buf)), &m3_len);
        if (!bm3.has_value())
        {
            ap->state = MockSaeApState::Failed;
            return bm3;
        }
        auto pm3 = EapolMicPatchForAkm(m3_buf, m3_len, ap->ptk, kKckBytes, EapolAkmSuite::Sae);
        if (!pm3.has_value())
        {
            ap->state = MockSaeApState::Failed;
            return pm3;
        }
        ap->state = MockSaeApState::SentM3;
        ++ap->m3_tx;

        WirelessFrameRx erx{};
        erx.frame = m3_buf;
        erx.frame_len = m3_len;
        erx.rssi_dbm = -42;
        erx.channel = ap->channel;
        auto edr = WirelessDeliverEapol(wdev, erx);
        if (!edr.has_value())
            ap->state = MockSaeApState::Failed;
        return edr;
    }

    if (ap->state == MockSaeApState::SentM3)
    {
        auto vr = EapolMicVerifyForAkm(frame, frame_len, ap->ptk, kKckBytes, EapolAkmSuite::Sae);
        if (!vr.has_value())
        {
            ++ap->m4_mic_fail;
            ap->state = MockSaeApState::Failed;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        ++ap->m4_rx_ok;
        ap->state = MockSaeApState::Established;
        return ::duetos::core::Result<void>{};
    }

    ap->state = MockSaeApState::Failed;
    return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
}

const u8* MockSaeApInstalledTk(const MockSaeAp* ap)
{
    return (ap != nullptr) ? (ap->ptk + kKckBytes + kKekBytes) : nullptr;
}

const u8* MockSaeApInstalledGtk(const MockSaeAp* ap)
{
    return (ap != nullptr) ? ap->gtk : nullptr;
}

void MockIspWpa3SelfTest()
{
    static MockSaeAp ap = {};
    static WirelessDevice wdev = {};
    ap = {};
    wdev = {};

    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x33};
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x33};
    const char ssid[] = "DuetOS-WPA3-Live";
    const char pass[] = "correct-horse-battery-staple";

    auto ir = MockSaeApInit(&ap, ssid, pass, ap_mac, 36u, SaePweMethod::HashToElement);
    KASSERT(ir.has_value(), "net/wireless/mock", "MockSaeApInit failed");

    CopyBytes(wdev.mac, sta_mac, 6u);
    wdev.if_type = WirelessIfType::Station;
    wdev.op_state = WirelessOpState::Idle;
    MockSaeApAttachOps(&ap, &wdev);

    WirelessScanRequest sr{};
    sr.active = true;
    sr.dwell_ms_per_channel = 10u;
    auto scr = MlmeScanAndWait(&wdev, sr, 2u);
    KASSERT(scr.has_value() && wdev.scan_result_count == 1u, "net/wireless/mock", "WPA3 mock scan failed");
    KASSERT(wdev.scan_results[0].security == WirelessSecurity::Wpa3, "net/wireless/mock",
            "WPA3 mock beacon did not advertise Wpa3");

    MlmeConnectRequest req{};
    req.ssid_len = 16u;
    for (u8 i = 0; i < req.ssid_len; ++i)
        req.ssid[i] = ssid[i];
    for (u32 i = 0; pass[i] != '\0'; ++i)
        req.passphrase[i] = pass[i];
    req.require_wpa3 = true;
    req.sae_method = SaePweMethod::HashToElement;

    auto cr = MlmeConnect(&wdev, req);
    KASSERT(cr.has_value(), "net/wireless/mock", "WPA3 live MlmeConnect failed");
    KASSERT(wdev.op_state == WirelessOpState::Connected, "net/wireless/mock", "WPA3 wdev not Connected");
    KASSERT(ap.state == MockSaeApState::Established, "net/wireless/mock", "WPA3 mock AP not Established");
    KASSERT(wdev.fw.pmkid_verified, "net/wireless/mock", "WPA3 M1 PMKID KDE was not verified");
    KASSERT(ap.sta_tk_len == kTkBytes && duetos::crypto::ConstTimeEqual(ap.sta_tk, MockSaeApInstalledTk(&ap), kTkBytes),
            "net/wireless/mock", "WPA3 STA/AP TK mismatch");
    KASSERT(ap.sta_gtk_len == 16u && duetos::crypto::ConstTimeEqual(ap.sta_gtk, MockSaeApInstalledGtk(&ap), 16u),
            "net/wireless/mock", "WPA3 STA/AP GTK mismatch");

    auto dr = MlmeDisconnect(&wdev, kReasonDeauthLeaving);
    KASSERT(dr.has_value(), "net/wireless/mock", "WPA3 MlmeDisconnect failed");
    KASSERT(wdev.op_state == WirelessOpState::Idle, "net/wireless/mock", "WPA3 wdev not Idle after disconnect");
    KASSERT(duetos::crypto::ConstTimeIsZero(wdev.sae.pmk, kSaePmkBytes), "net/wireless/mock",
            "WPA3 SAE PMK not wiped on disconnect");
    KASSERT(duetos::crypto::ConstTimeIsZero(wdev.fw.ptk, kPtkBytes), "net/wireless/mock",
            "WPA3 4-way PTK not wiped on disconnect");
    (void)ir;
    (void)scr;
    (void)cr;
    (void)dr;

    MockSaeApWipe(&ap);
    arch::SerialWrite("[mock-isp] WPA3-SAE live self-test PASS\n");
}

#if !defined(DUETOS_HOST_TEST)
void MockIspInit()
{
    auto rr = test::LoopbackDriverRegister(&g_drv, kSsid, kRouterPass, kApMac, kStaMac, kChannel);
    if (!rr.has_value())
    {
        arch::SerialWrite("[mock-isp] init: loopback register failed — backend not online\n");
        return;
    }
    g_registered = true;

    WifiBackendOps ops{};
    ops.scan = MockScan;
    ops.connect = MockConnect;
    ops.disconnect = MockDisconnect;
    ops.ctx = nullptr;
    if (!WifiRegisterBackend(/*iface_index=*/0, ops))
    {
        arch::SerialWrite("[mock-isp] init: WifiRegisterBackend rejected\n");
        return;
    }
    arch::SerialWrite("[mock-isp] backend online — SSID \"DuetOS-ISP\" (WPA2-PSK) joinable\n");
}

void MockIspSelfTest()
{
    // Without a seeded pool the handshake below is refused by design.
    if (!g_registered || !::duetos::core::RandomIsSeeded())
        return;

    WifiScanResult scan[kWifiMaxScanResults] = {};
    u32 n = 0;
    const bool scanned = WifiScan(0, scan, kWifiMaxScanResults, &n);
    KASSERT(scanned && n >= 1, "net/wireless/mock", "scan did not list the mock SSID");
    KASSERT(StrEqual(scan[0].ssid, kSsid), "net/wireless/mock", "scan SSID mismatch");

    // Wrong PSK must be rejected (no association, no IP).
    const bool bad = WifiConnect(0, kSsid, WifiSecurity::Wpa2Psk, "definitely-wrong");
    KASSERT(!bad, "net/wireless/mock", "connect accepted a wrong PSK");
    (void)WifiDisconnect(0);

    // Correct PSK joins and leases an IP over the encrypted link.
    const bool good = WifiConnect(0, kSsid, WifiSecurity::Wpa2Psk, kRouterPass);
    KASSERT(good, "net/wireless/mock", "connect rejected the correct PSK");
    const auto ip = duetos::net::InterfaceIp(kNetIface);
    KASSERT(ip.octets[0] == kLeaseIp[0] && ip.octets[3] == kLeaseIp[3], "net/wireless/mock",
            "joined but no DHCP lease over the link");

    const bool dc = WifiDisconnect(0);
    KASSERT(dc, "net/wireless/mock", "disconnect failed");

    arch::SerialWrite("[mock-isp] PASS — SSID scannable, WPA2 join + lease, wrong-PSK rejected\n");
}
#else
void MockIspInit() {}
void MockIspSelfTest() {}
#endif // !defined(DUETOS_HOST_TEST)

} // namespace duetos::net::wireless
