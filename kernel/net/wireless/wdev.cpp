#include "net/wireless/wdev.h"

#include "core/panic.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "net/wireless/ccmp.h"
#include "net/wireless/mlme.h"
#include "net/wireless/wifi_diag.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#if !defined(DUETOS_HOST_TEST)
#include "sched/sched.h"
#include "sync/adaptive_mutex.h"
#endif

namespace duetos::net::wireless
{

namespace
{

constinit WirelessDevice g_devices[kWdevMaxDevices] = {};
constinit u32 g_count = 0;
constinit u32 g_next_id = 1;

// Guards the scan fields of every WirelessDevice. A leaf lock: nothing is
// logged and no other lock is taken while it is held.
constinit sync::SpinLock g_scan_lock{.next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = 0};

#if !defined(DUETOS_HOST_TEST)
// Recursive MLME lock: `g_mlme_owner` is the holder's task id (atomic so a
// non-holder can test "do I hold it?" without a data race), `g_mlme_depth`
// is touched only by the holder. The sentinel can never equal a task id
// (ids are assigned from 0 upward; ~0 is the pre-scheduler id).
constexpr u64 kMlmeNoOwner = ~0ULL - 1ULL;
constinit sync::AdaptiveMutex g_mlme_mutex{};
constinit u64 g_mlme_owner = kMlmeNoOwner;
constinit u32 g_mlme_depth = 0;

bool MlmeLockHeldByMe(u64 me)
{
    return __atomic_load_n(&g_mlme_owner, __ATOMIC_ACQUIRE) == me;
}

void MlmeLockTakeOwnership(u64 me)
{
    __atomic_store_n(&g_mlme_owner, me, __ATOMIC_RELEASE);
    g_mlme_depth = 1;
}
#endif

void CopyBytes(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

bool MacEqual(const u8 a[6], const u8 b[6])
{
    for (u32 i = 0; i < 6; ++i)
        if (a[i] != b[i])
            return false;
    return true;
}

bool NameEqual(const BeaconParsed& a, const BeaconParsed& b)
{
    if (a.ssid_length != b.ssid_length)
        return false;
    for (u32 i = 0; i < a.ssid_length; ++i)
        if (a.ssid[i] != b.ssid[i])
            return false;
    return true;
}

// How firmly an entry says that its network is a WPA3-Personal one: not at all,
// beside a WPA2-PSK this station would join, or without one. The last kind must
// win over the others, since a forged beacon can add PSK to a copy of the real
// one; within it, the AKM the station can do counts more.
u32 Wpa3Rank(const WirelessDevice& wdev, const BeaconParsed& b)
{
    if (!BeaconOffersWpa3Personal(b))
        return 0;
    if (!MlmeWpa3RulesOutPsk(b, wdev.ops.verifies_mgmt_protection))
        return 1;
    return BeaconOffersAkm(b, kAkmSae) ? 3 : 2;
}

// How much an entry matters to the scan that is running. WPA3 entries of the
// wanted network come first: MlmeConnect relies on seeing them to refuse a
// WPA2-PSK access point that borrows the name.
// GAP: no in-tree caller names the wanted network in ssid_filter, and then all
// entries rank alike: a table full of stronger forged beacons pushes the WPA3
// entry out, and a WPA2-PSK fake is joined - revisit when a hardware
// WirelessDevice registers or the Wi-Fi UI starts scans to join.
u32 ScanKeepRank(const WirelessDevice& wdev, const BeaconParsed& b)
{
    u32 wanted_len = 0;
    while (wanted_len < kSsidMaxBytes && wdev.scan_wanted_ssid[wanted_len] != '\0')
        ++wanted_len;
    if (wanted_len == 0 || b.ssid_length != wanted_len)
        return 0;
    for (u32 i = 0; i < wanted_len; ++i)
        if (b.ssid[i] != wdev.scan_wanted_ssid[i])
            return 0;
    return 1 + Wpa3Rank(wdev, b);
}

// An entry is one BSSID with one name. Were it the BSSID alone, a forged
// beacon with another name would take a network out of the table. A hidden name
// may be any, so it matches the entry whose name we know.
bool SameNetwork(const BeaconParsed& a, const BeaconParsed& b)
{
    return MacEqual(a.bssid, b.bssid) && (a.hidden_ssid || b.hidden_ssid || NameEqual(a, b));
}

// True when a further beacon of a stored entry says less than the entry does:
// the name is hidden (beacon after a probe response), or WPA3 is suddenly not
// offered any more, or offered beside PSK. Then only signal and time are taken
// over.
// GAP: a stored entry whose name is still hidden is not protected: the first
// named beacon of its BSSID replaces it, also a forged WPA2-PSK one after a
// WPA3 one - revisit when a hardware WirelessDevice registers (take over the
// name, keep the stricter RSN fields).
bool KeepsStoredEntry(const WirelessDevice& wdev, const BeaconParsed& stored, const BeaconParsed& heard)
{
    if (heard.hidden_ssid && !stored.hidden_ssid)
        return true;
    return NameEqual(stored, heard) && Wpa3Rank(wdev, heard) < Wpa3Rank(wdev, stored);
}

enum class ScanStore : u8
{
    Added,
    Updated,
    Replaced,
    Dropped,
};

// Caller holds g_scan_lock.
ScanStore StoreScanResult(WirelessDevice& wdev, const BeaconParsed& heard, u32* index)
{
    for (u32 i = 0; i < wdev.scan_result_count; ++i)
    {
        BeaconParsed& stored = wdev.scan_results[i];
        if (!SameNetwork(stored, heard))
            continue;
        *index = i;
        if (KeepsStoredEntry(wdev, stored, heard))
        {
            stored.rssi_dbm = heard.rssi_dbm;
            stored.last_seen_tick = heard.last_seen_tick;
        }
        else
            stored = heard;
        return ScanStore::Updated;
    }
    if (wdev.scan_result_count < kWdevMaxScanResults)
    {
        *index = wdev.scan_result_count;
        wdev.scan_results[wdev.scan_result_count++] = heard;
        return ScanStore::Added;
    }

    u32 weakest = 0;
    u32 weakest_rank = ScanKeepRank(wdev, wdev.scan_results[0]);
    for (u32 i = 1; i < kWdevMaxScanResults; ++i)
    {
        const BeaconParsed& e = wdev.scan_results[i];
        const BeaconParsed& w = wdev.scan_results[weakest];
        const u32 rank = ScanKeepRank(wdev, e);
        const bool weaker = rank != weakest_rank       ? rank < weakest_rank
                            : e.rssi_dbm != w.rssi_dbm ? e.rssi_dbm < w.rssi_dbm
                                                       : e.last_seen_tick < w.last_seen_tick;
        if (weaker)
        {
            weakest = i;
            weakest_rank = rank;
        }
    }
    const u32 rank = ScanKeepRank(wdev, heard);
    if (rank < weakest_rank || (rank == weakest_rank && heard.rssi_dbm <= wdev.scan_results[weakest].rssi_dbm))
        return ScanStore::Dropped;
    *index = weakest;
    wdev.scan_results[weakest] = heard;
    return ScanStore::Replaced;
}

} // namespace

const char* WirelessOpStateName(WirelessOpState s)
{
    switch (s)
    {
    case WirelessOpState::Down:
        return "down";
    case WirelessOpState::Idle:
        return "idle";
    case WirelessOpState::Scanning:
        return "scanning";
    case WirelessOpState::Authenticating:
        return "auth";
    case WirelessOpState::Associating:
        return "assoc";
    case WirelessOpState::Handshaking:
        return "handshake";
    case WirelessOpState::Connected:
        return "connected";
    case WirelessOpState::Disconnecting:
        return "disconnecting";
    case WirelessOpState::Failed:
        return "failed";
    default:
        return "?";
    }
}

::duetos::core::Result<u32> WirelessDeviceRegister(const WirelessDevice& proto)
{
    if (g_count >= kWdevMaxDevices)
    {
        KLOG_ERROR_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "register: device table full, capacity",
                      static_cast<u64>(kWdevMaxDevices));
        diag::RecordErr(diag::Layer::Wdev, "register-full", static_cast<u32>(::duetos::core::ErrorCode::OutOfMemory),
                        kWdevMaxDevices, 0, 0);
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }
    g_devices[g_count] = proto;
    g_devices[g_count].wdev_id = g_next_id++;
    g_devices[g_count].op_state = WirelessOpState::Down;
    KLOG_INFO_AS(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "device registered", "name", proto.name);
    diag::RecordOk(diag::Layer::Wdev, "register", g_devices[g_count].wdev_id, 0, 0, proto.name);
    return g_devices[g_count++].wdev_id;
}

WirelessDevice* WirelessDeviceById(u32 id)
{
    for (u32 i = 0; i < g_count; ++i)
        if (g_devices[i].wdev_id == id)
            return &g_devices[i];
    return nullptr;
}

u32 WirelessDeviceCount()
{
    return g_count;
}

WirelessDevice* WirelessDeviceAt(u32 index)
{
    if (index >= g_count)
        return nullptr;
    return &g_devices[index];
}

void WirelessSetState(WirelessDevice* wdev, WirelessOpState s)
{
    if (wdev == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "SetState: null wdev");
        return;
    }
    const auto prev = wdev->op_state;
    wdev->op_state = s;
    if (prev != s)
    {
        KLOG_INFO_A2V(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "wdev op_state change", "from",
                      static_cast<u64>(prev), "to", static_cast<u64>(s));
    }
    diag::RecordOk(diag::Layer::Wdev, "state-change", static_cast<u64>(prev), static_cast<u64>(s), wdev->wdev_id);
}

void WirelessMlmeLock()
{
#if !defined(DUETOS_HOST_TEST)
    const u64 me = sched::CurrentTaskId();
    if (MlmeLockHeldByMe(me))
    {
        ++g_mlme_depth;
        return;
    }
    sync::AdaptiveMutexLock(g_mlme_mutex);
    MlmeLockTakeOwnership(me);
#endif
}

void WirelessMlmeUnlock()
{
#if !defined(DUETOS_HOST_TEST)
    const u64 me = sched::CurrentTaskId();
    if (!MlmeLockHeldByMe(me) || g_mlme_depth == 0)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "MLME unlock by non-owner ignored");
        return;
    }
    if (--g_mlme_depth != 0)
        return;
    __atomic_store_n(&g_mlme_owner, kMlmeNoOwner, __ATOMIC_RELEASE);
    sync::AdaptiveMutexUnlock(g_mlme_mutex);
#endif
}

bool WirelessMlmeTryLock()
{
#if !defined(DUETOS_HOST_TEST)
    const u64 me = sched::CurrentTaskId();
    if (MlmeLockHeldByMe(me))
    {
        ++g_mlme_depth;
        return true;
    }
    if (!sync::AdaptiveMutexTryLock(g_mlme_mutex))
        return false;
    MlmeLockTakeOwnership(me);
#endif
    return true;
}

void WirelessWipeSecurityState(WirelessDevice* wdev, bool preserve_failure_diag)
{
    if (wdev == nullptr)
        return;
    const bool keep_fw_fail = preserve_failure_diag && (wdev->fw.state == FourWayState::Failed);
    const u32 saved_mic_failures = wdev->fw.mic_failures;
    const u32 saved_ie_mismatches = wdev->fw.ie_mismatches;
    SaeWipe(wdev->sae);
    wdev->sae_active = false;
    duetos::crypto::VolatileZero(wdev->sae_pmkid, sizeof(wdev->sae_pmkid));
    wdev->sae_pmkid_valid = false;
    FourWayWipe(wdev->fw);
    if (keep_fw_fail)
    {
        wdev->fw.state = FourWayState::Failed;
        wdev->fw.mic_failures = saved_mic_failures;
        wdev->fw.ie_mismatches = saved_ie_mismatches;
    }
    wdev->active_akm = EapolAkmSuite::None;
    duetos::crypto::VolatileZero(wdev->active_rsn_ie, sizeof(wdev->active_rsn_ie));
    wdev->active_rsn_ie_len = 0;
    duetos::crypto::VolatileZero(wdev->bss_rsn_ie, sizeof(wdev->bss_rsn_ie));
    wdev->bss_rsn_ie_len = 0;
    duetos::crypto::VolatileZero(wdev->bss_rsnxe, sizeof(wdev->bss_rsnxe));
    wdev->bss_rsnxe_len = 0;
    wdev->peer_mfpc = false;
    wdev->pmf_active = false;
    // Timers belong to the security association / attempt being wiped.
    wdev->sa_query_active = false;
    wdev->sa_query_start_ms = 0;
    wdev->sa_query_retry_ms = 0;
    for (u32 i = 0; i < kWdevSaQueryMaxTransIds; ++i)
        wdev->sa_query_trans_ids[i] = 0;
    wdev->sa_query_trans_count = 0;
    wdev->sae_t0_armed = false;
    wdev->sae_t0_deadline_ms = 0;
    wdev->sae_sync = 0;
    wdev->assoc_comeback_pending = false;
    wdev->assoc_comeback_deadline_ms = 0;
    wdev->assoc_comeback_count = 0;
}

::duetos::core::Result<void> WirelessDeliverBeacon(WirelessDevice* wdev, const WirelessFrameRx& f)
{
    if (wdev == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    BeaconParsed parsed{};
    auto pr = BeaconParse(f.frame, f.frame_len, &parsed);
    if (!pr.has_value())
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "beacon parse failed; frame_len",
                     static_cast<u64>(f.frame_len));
        diag::RecordErr(diag::Layer::Rx, "beacon-parse", static_cast<u32>(pr.error()), f.frame_len, 0, 0);
        return pr;
    }

    parsed.rssi_dbm = f.rssi_dbm;
    parsed.last_seen_tick = duetos::time::TickCount();
    u32 index = 0;
    ScanStore stored;
    {
        sync::SpinLockGuard guard(g_scan_lock);
        stored = StoreScanResult(*wdev, parsed, &index);
    }
    switch (stored)
    {
    case ScanStore::Updated:
        diag::RecordOk(diag::Layer::Rx, "beacon-dup", parsed.channel, index, wdev->wdev_id, parsed.ssid_display);
        break;
    case ScanStore::Added:
        KLOG_TRACE_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "scan-result added; channel",
                      static_cast<u64>(parsed.channel));
        diag::RecordOk(diag::Layer::Rx, "beacon-new", parsed.channel, index, wdev->wdev_id, parsed.ssid_display);
        break;
    case ScanStore::Replaced:
        diag::RecordOk(diag::Layer::Rx, "beacon-replace", parsed.channel, index, wdev->wdev_id, parsed.ssid_display);
        break;
    case ScanStore::Dropped:
        KLOG_ONCE_WARN("net/wireless/wdev", "scan-result table full; dropping the weakest beacons");
        diag::RecordErr(diag::Layer::Rx, "beacon-full", static_cast<u32>(::duetos::core::ErrorCode::OutOfMemory),
                        kWdevMaxScanResults, 0, 0);
        break;
    }
    return ::duetos::core::Result<void>{};
}

void WirelessDeliverScanComplete(WirelessDevice* wdev, u32 scan_id)
{
    if (wdev == nullptr)
        return;
    const u64 now = duetos::time::TickCount();
    sync::SpinLockGuard guard(g_scan_lock);
    if (scan_id != wdev->scan_id)
        return; // an earlier scan, given up on after its timeout
    wdev->scan_completed_tick = now;
    wdev->scan_complete = true;
}

u32 WirelessScanBegin(WirelessDevice* wdev, const WirelessScanRequest& req)
{
    const u64 now = duetos::time::TickCount();
    sync::SpinLockGuard guard(g_scan_lock);
    wdev->scan_result_count = 0;
    wdev->scan_started_tick = now;
    wdev->scan_complete = false;
    if (++wdev->scan_id == 0)
        wdev->scan_id = 1; // 0 is a request that never went through here
    for (u32 i = 0; i < kSsidMaxBytes; ++i)
        wdev->scan_wanted_ssid[i] = req.ssid_filter[i];
    wdev->scan_wanted_ssid[kSsidMaxBytes] = '\0';
    return wdev->scan_id;
}

bool WirelessScanFinished(const WirelessDevice& wdev)
{
    sync::SpinLockGuard guard(g_scan_lock);
    return wdev.scan_complete;
}

bool WirelessScanResultAt(const WirelessDevice& wdev, u32 index, BeaconParsed* out)
{
    sync::SpinLockGuard guard(g_scan_lock);
    if (out == nullptr || index >= wdev.scan_result_count || index >= kWdevMaxScanResults)
        return false;
    *out = wdev.scan_results[index];
    return true;
}

::duetos::core::Result<void> WirelessDeliverMgmt(WirelessDevice* wdev, const WirelessFrameRx& f)
{
    if (wdev == nullptr || f.frame == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    WirelessMlmeLockGuard mlme_guard;
    diag::RecordOk(diag::Layer::Mlme, "mgmt-rx", f.frame_len, f.channel, wdev->wdev_id);
    return MlmeHandleMgmtFrame(wdev, f);
}

::duetos::core::Result<void> WirelessDeliverEapol(WirelessDevice* wdev, const WirelessFrameRx& f)
{
    if (wdev == nullptr || f.frame == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    WirelessMlmeLockGuard mlme_guard;
    diag::RecordOk(diag::Layer::Eapol, "eapol-rx", f.frame_len, f.channel, wdev->wdev_id);
    const FourWayState state_before = wdev->fw.state;
    const u32 ie_mismatches_before = wdev->fw.ie_mismatches;
    auto pr = FourWayProcessIncoming(wdev->fw, f.frame, f.frame_len);
    if (!pr.has_value())
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "EAPOL incoming process failed",
                     static_cast<u64>(pr.error()));
        diag::RecordErr(diag::Layer::Eapol, "eapol-rx-err", static_cast<u32>(pr.error()), 0, 0, 0);
        // FourWayProcessIncoming only moves to Failed after a MIC-verified M3
        // fails a later check. Unauthenticated garbage (a bad M1, an M3 whose
        // MIC does not verify, replays, wrong-state messages) is discarded
        // with the state machine untouched, so it must not tear the link down.
        if (wdev->fw.state == FourWayState::Failed)
        {
            if (wdev->sae_active)
            {
                SaeWipe(wdev->sae);
                wdev->sae_active = false;
                duetos::crypto::VolatileZero(wdev->sae_pmkid, sizeof(wdev->sae_pmkid));
                wdev->sae_pmkid_valid = false;
                duetos::crypto::VolatileZero(wdev->fw.pmk, sizeof(wdev->fw.pmk));
                duetos::crypto::VolatileZero(wdev->fw.ptk, sizeof(wdev->fw.ptk));
                duetos::crypto::VolatileZero(wdev->fw.gtk, sizeof(wdev->fw.gtk));
            }
            // M3's RSN element / RSNXE differed from the beacon: deauthenticate
            // with reason 17 as wpa_supplicant does, so the AP drops the
            // half-built association instead of waiting out the handshake.
            if (wdev->fw.ie_mismatches != ie_mismatches_before && wdev->ops.Disconnect != nullptr)
            {
                auto dr = wdev->ops.Disconnect(wdev, kReasonIeMismatch);
                if (!dr.has_value())
                    diag::RecordErr(diag::Layer::Mlme, "ie-mismatch-deauth", static_cast<u32>(dr.error()), 0, 0,
                                    wdev->wdev_id);
            }
            WirelessSetState(wdev, WirelessOpState::Failed);
        }
        return pr;
    }

    // After processing M1 (state advanced to AwaitingM3) the
    // supplicant must build + transmit M2 to keep the handshake
    // moving. Without this, the AP retransmits M1 forever and
    // the handshake stalls.
    if (state_before == FourWayState::AwaitingM1 && wdev->fw.state == FourWayState::AwaitingM3 &&
        wdev->ops.SendEapolFrame != nullptr)
    {
        u8 m2[512];
        u32 m2_len = 0;
        u8 fallback_rsn[48] = {};
        const u8* rsn_ptr = wdev->active_rsn_ie;
        u32 rsn_len = wdev->active_rsn_ie_len;
        if (rsn_len == 0)
        {
            rsn_len = (wdev->active_akm == EapolAkmSuite::Sae)
                          ? MlmeBuildSaeRsnIe(wdev->sae_pmkid_valid ? wdev->sae_pmkid : nullptr, fallback_rsn,
                                              static_cast<u32>(sizeof(fallback_rsn)))
                          : MlmeBuildDefaultRsnIe(fallback_rsn, static_cast<u32>(sizeof(fallback_rsn)));
            rsn_ptr = fallback_rsn;
        }
        auto br = FourWayBuildOutgoing(wdev->fw, rsn_ptr, rsn_len, m2, static_cast<u32>(sizeof(m2)), &m2_len);
        if (!br.has_value())
        {
            KLOG_ERROR_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "M2 build failed",
                          static_cast<u64>(br.error()));
            diag::RecordErr(diag::Layer::Eapol, "m2-build-err", static_cast<u32>(br.error()), 0, 0, 0);
            return br;
        }
        KLOG_INFO_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "TX M2; len", static_cast<u64>(m2_len));
        diag::RecordOk(diag::Layer::Eapol, "m2-tx", m2_len, 0, wdev->wdev_id);
        auto sr = wdev->ops.SendEapolFrame(wdev, m2, m2_len);
        if (!sr.has_value())
        {
            // A wrong PSK fails the AP-side M2 MIC check — a normal
            // authentication outcome, not a system error. The
            // returned Err is the real notification channel; keep
            // this at WARN so a mistyped Wi-Fi password doesn't
            // flood the log at ERROR.
            KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "M2 TX failed (bad PSK?)",
                         static_cast<u64>(sr.error()));
            diag::RecordErr(diag::Layer::Eapol, "m2-tx-err", static_cast<u32>(sr.error()), 0, 0, 0);
            return sr;
        }
    }

    // After M3 the supplicant has the PTK. Install the keys via
    // the driver before we ack M4 — installing AFTER M4 can lose
    // the very first encrypted frame on some chipsets.
    if (wdev->fw.state == FourWayState::AwaitingM4Ack)
    {
        if (wdev->ops.InstallKey != nullptr && wdev->fw.ptk_valid)
        {
            WirelessKeyInstallRequest k{};
            duetos::crypto::ScopeWipe wipe_k{&k, sizeof(k)};
            CopyBytes(k.mac, wdev->connected_bssid, 6);
            CopyBytes(k.key, FourWayTk(wdev->fw), kTkBytes);
            k.key_len = kTkBytes;
            k.key_index = 0;
            // MlmeBuildPskRsnIe / MlmeBuildSaeRsnIe only offer CCMP-128 pairwise,
            // so the installed (and wnetif-bound) data-plane cipher is CCMP-128.
            k.cipher = kPackedSuiteCcmp128;
            k.tx_capable = true;
            auto kr = wdev->ops.InstallKey(wdev, k);
            if (!kr.has_value())
            {
                KLOG_ERROR_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "TK install failed",
                              static_cast<u64>(kr.error()));
                diag::RecordErr(diag::Layer::KeyMgmt, "tk-install-err", static_cast<u32>(kr.error()), 0, 0, 0);
                WirelessSetState(wdev, WirelessOpState::Failed);
                return kr;
            }
            KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "pairwise TK installed");
            diag::RecordOk(diag::Layer::KeyMgmt, "tk-installed", k.key_len, 0, wdev->wdev_id);
        }
        // GAP: the GTK comes from message 3 only; the group key handshake that
        // replaces it later is not handled (FourWayProcessIncoming refuses it),
        // so group frames stop at the AP's first group rekey - revisit with the
        // first hardware WirelessDevice.
        if (wdev->fw.gtk_valid && wdev->fw.gtk_index == 0u)
        {
            // Key ID 0 is the pairwise key (InstallKey would replace the TK
            // with the group key). The link works, group frames do not.
            KLOG_WARN_A(::duetos::core::LogArea::Wireless, "net/wireless/wdev",
                        "GTK with key id 0 refused: no broadcast reception on this link");
            diag::RecordErr(diag::Layer::KeyMgmt, "gtk-key-id-zero",
                            static_cast<u32>(::duetos::core::ErrorCode::Corrupt), 0, 0, 0);
        }
        else if (wdev->fw.gtk_valid && wdev->ops.InstallKey != nullptr)
        {
            WirelessKeyInstallRequest gk{};
            duetos::crypto::ScopeWipe wipe_gk{&gk, sizeof(gk)};
            for (u32 i = 0; i < 6; ++i)
                gk.mac[i] = 0xFF;
            CopyBytes(gk.key, wdev->fw.gtk, wdev->fw.gtk_len);
            gk.key_len = wdev->fw.gtk_len;
            gk.key_index = wdev->fw.gtk_index;
            gk.cipher = kPackedSuiteCcmp128;
            gk.tx_capable = false;
            CopyBytes(gk.rsc, wdev->fw.gtk_rsc, sizeof(gk.rsc));
            auto kr = wdev->ops.InstallKey(wdev, gk);
            if (!kr.has_value())
            {
                KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "GTK install failed",
                             static_cast<u64>(kr.error()));
                diag::RecordErr(diag::Layer::KeyMgmt, "gtk-install-err", static_cast<u32>(kr.error()), 0, 0, 0);
            }
            else
            {
                KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "group GTK installed");
                diag::RecordOk(diag::Layer::KeyMgmt, "gtk-installed", gk.key_len, gk.key_index, wdev->wdev_id);
            }
        }
        // Keys are in place: PMF is in effect iff both sides advertised MFPC
        // (IEEE 802.11-2020 12.6.3) and the driver can verify protected
        // management frames (WirelessDeviceOps::verifies_mgmt_protection).
        // From here unprotected Deauth/Disassoc frames are dropped by
        // MlmeHandleMgmtFrame.
        u16 own_caps = 0;
        wdev->pmf_active = wdev->ops.verifies_mgmt_protection && wdev->peer_mfpc &&
                           MlmeRsnIeCapabilities(wdev->active_rsn_ie, wdev->active_rsn_ie_len, &own_caps) &&
                           (own_caps & kRsnCapMfpc) != 0u;
        diag::RecordOk(diag::Layer::KeyMgmt, "pmf-state", wdev->pmf_active ? 1u : 0u, own_caps, wdev->wdev_id);
    }
    // After processing M3 + installing keys, build and TX M4 to
    // ack the handshake to the AP. Then transition to Established
    // and Connected.
    if (state_before == FourWayState::AwaitingM3 && wdev->fw.state == FourWayState::AwaitingM4Ack &&
        wdev->ops.SendEapolFrame != nullptr)
    {
        u8 m4[256];
        u32 m4_len = 0;
        auto br = FourWayBuildOutgoing(wdev->fw, nullptr, 0, m4, sizeof(m4), &m4_len);
        if (!br.has_value())
        {
            KLOG_ERROR_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "M4 build failed",
                          static_cast<u64>(br.error()));
            diag::RecordErr(diag::Layer::Eapol, "m4-build-err", static_cast<u32>(br.error()), 0, 0, 0);
            return br;
        }
        KLOG_INFO_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "TX M4; len", static_cast<u64>(m4_len));
        diag::RecordOk(diag::Layer::Eapol, "m4-tx", m4_len, 0, wdev->wdev_id);
        auto sr = wdev->ops.SendEapolFrame(wdev, m4, m4_len);
        if (!sr.has_value())
        {
            KLOG_ERROR_AV(::duetos::core::LogArea::Wireless, "net/wireless/wdev", "M4 TX failed",
                          static_cast<u64>(sr.error()));
            diag::RecordErr(diag::Layer::Eapol, "m4-tx-err", static_cast<u32>(sr.error()), 0, 0, 0);
            return sr;
        }
        // Transition the supplicant's view to Established. The
        // 4-way state machine itself only flips to Established
        // when the AP-side ack arrives over the air; in v0 the
        // STA decides locally that M4 having been TX'd is enough
        // because there's no explicit ack signal back from the AP.
        wdev->fw.state = FourWayState::Established;
        WirelessSetState(wdev, WirelessOpState::Connected);
        KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/wdev",
                    "4-way handshake established — link CONNECTED");
    }
    if (wdev->fw.state == FourWayState::Established)
        WirelessSetState(wdev, WirelessOpState::Connected);
    return ::duetos::core::Result<void>{};
}

void WdevSelfTest()
{
    KLOG_TRACE_SCOPE("net/wireless/wdev", "WdevSelfTest");
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/wdev",
                "self-test: register + deliver-beacon + dedupe");
    // Register a fake device, deliver a synthetic beacon, verify
    // it lands in the scan-results table.
    // ~11 KiB (32 scan results with their raw RSN element copies): keep it off
    // the stack. Boot-time, single-threaded caller.
    static WirelessDevice proto;
    static_assert(__is_trivially_copyable(WirelessDevice), "WirelessDevice is zeroed bytewise");
    duetos::crypto::VolatileZero(&proto, sizeof(proto));
    const char* nm = "wlan-test";
    for (u32 i = 0; nm[i] != '\0' && i < sizeof(proto.name) - 1; ++i)
        proto.name[i] = nm[i];
    proto.if_type = WirelessIfType::Station;
    proto.mac[5] = 0x42;
    auto rr = WirelessDeviceRegister(proto);
    KASSERT(rr.has_value(), "net/wireless/wdev", "register failed");
    const u32 id = rr.value();
    WirelessDevice* wdev = WirelessDeviceById(id);
    KASSERT(wdev != nullptr, "net/wireless/wdev", "lookup by id returned null");

    // Build a minimal beacon and deliver.
    static u8 frame[64] = {};
    // FC: Mgmt + Beacon
    const u16 fc = (static_cast<u16>(FrameType::Management) << kFcTypeShift) |
                   (static_cast<u16>(MgmtSubtype::Beacon) << kFcSubtypeShift);
    frame[0] = static_cast<u8>(fc & 0xFFu);
    frame[1] = static_cast<u8>((fc >> 8) & 0xFFu);
    // BSSID at offset 16
    for (u32 i = 0; i < 6; ++i)
        frame[16 + i] = static_cast<u8>(0xAA + i);
    // TS, BcnInt=100, Cap=0x01
    frame[24 + 8] = 100;
    frame[24 + 8 + 1] = 0;
    frame[24 + 8 + 2] = 0x01;
    frame[24 + 8 + 3] = 0x00;
    // SSID IE (id=0, len=2, "hi")
    frame[24 + 12] = 0;
    frame[24 + 13] = 2;
    frame[24 + 14] = 'h';
    frame[24 + 15] = 'i';
    const u32 frame_len = 24 + 12 + 4;

    WirelessFrameRx rxf{};
    rxf.frame = frame;
    rxf.frame_len = frame_len;
    rxf.rssi_dbm = -60;
    rxf.channel = 6;

    auto db = WirelessDeliverBeacon(wdev, rxf);
    KASSERT(db.has_value(), "net/wireless/wdev", "deliver-beacon failed");
    KASSERT(wdev->scan_result_count == 1, "net/wireless/wdev", "scan_result_count wrong");
    KASSERT(wdev->scan_results[0].bssid[0] == 0xAA, "net/wireless/wdev", "BSSID not captured");

    // Re-deliver same BSSID — should dedupe (count stays 1).
    auto db2 = WirelessDeliverBeacon(wdev, rxf);
    KASSERT(db2.has_value(), "net/wireless/wdev", "second deliver-beacon failed");
    KASSERT(wdev->scan_result_count == 1, "net/wireless/wdev", "dedupe failed");
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "net/wireless/wdev",
                "self-test OK (register + beacon delivery + dedupe verified)");
}

} // namespace duetos::net::wireless
