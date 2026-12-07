#include "security/session_switch.h"

#include "arch/x86_64/serial.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "debug/probes.h"
#include "fs/pkg_index.h"
#include "net/rdp_proto.h"

#if defined(DUETOS_HOST_TEST)
#include <mutex>
#else
#include "sync/spinlock.h"
#endif

namespace duetos::security::session
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define W20_NOINLINE __declspec(noinline)
#else
#define W20_NOINLINE __attribute__((noinline))
#endif

#if defined(DUETOS_HOST_TEST)
std::mutex g_session_lock;
struct SessionLockGuard
{
    SessionLockGuard() : guard(g_session_lock) {}
    std::lock_guard<std::mutex> guard;
};
#else
constinit sync::SpinLock g_session_lock{};
struct SessionLockGuard
{
    SessionLockGuard() : guard(g_session_lock) {}
    sync::SpinLockGuard guard;
};
#endif

constinit SessionManager g_session_mgr{};

bool ValidateUsername(const char* name, usize* out_len)
{
    if (name == nullptr || out_len == nullptr)
    {
        return false;
    }
    usize len = 0u;
    while (name[len] != '\0')
    {
        if (len + 1u >= kMaxUsernameLen)
        {
            return false;
        }
        const u8 ch = static_cast<u8>(name[len]);
        // Printable non-whitespace ASCII only (0x21..0x7E).
        if (ch < 0x21u || ch > 0x7Eu)
        {
            return false;
        }
        ++len;
    }
    if (len == 0u)
    {
        return false;
    }
    *out_len = len;
    return true;
}

void CopyUsername(char dst[kMaxUsernameLen], const char* src, usize len)
{
    const usize n = (len < kMaxUsernameLen - 1u) ? len : (kMaxUsernameLen - 1u);
    for (usize i = 0u; i < n; ++i)
    {
        dst[i] = src[i];
    }
    for (usize i = n; i < kMaxUsernameLen; ++i)
    {
        dst[i] = '\0';
    }
}

UserSession* FindLiveSlot(SessionManager& mgr, u32 sid)
{
    if (sid == kInvalidSessionId)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxUserSessions; ++i)
    {
        if (mgr.slots[i].state != SessionState::LoggedOut && mgr.slots[i].sid == sid)
        {
            return &mgr.slots[i];
        }
    }
    return nullptr;
}

const UserSession* FindLiveSlotConst(const SessionManager& mgr, u32 sid)
{
    if (sid == kInvalidSessionId)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxUserSessions; ++i)
    {
        if (mgr.slots[i].state != SessionState::LoggedOut && mgr.slots[i].sid == sid)
        {
            return &mgr.slots[i];
        }
    }
    return nullptr;
}

bool DesktopIdInUse(const SessionManager& mgr, u32 desktop_id)
{
    for (u32 i = 0u; i < kMaxUserSessions; ++i)
    {
        if (mgr.slots[i].state != SessionState::LoggedOut && mgr.slots[i].desktop_id == desktop_id)
        {
            return true;
        }
    }
    return false;
}

u32 AllocateSessionId(SessionManager& mgr)
{
    for (u32 attempt = 0u; attempt < kMaxUserSessions + 2u; ++attempt)
    {
        ++mgr.next_sid;
        if (mgr.next_sid == kInvalidSessionId)
        {
            mgr.next_sid = 1u;
        }
        if (FindLiveSlot(mgr, mgr.next_sid) == nullptr)
        {
            return mgr.next_sid;
        }
    }
    return kInvalidSessionId;
}

u32 AllocateDesktopId(SessionManager& mgr)
{
    if (mgr.next_desktop_id < 100u)
    {
        mgr.next_desktop_id = 100u;
    }
    for (u32 attempt = 0u; attempt < kMaxUserSessions + 2u; ++attempt)
    {
        ++mgr.next_desktop_id;
        if (mgr.next_desktop_id == 0u)
        {
            mgr.next_desktop_id = 100u;
        }
        if (!DesktopIdInUse(mgr, mgr.next_desktop_id))
        {
            return mgr.next_desktop_id;
        }
    }
    return 0u;
}

void EmitPass(const char* label)
{
    arch::SerialWrite("[multiuser-pkg-rdp-selftest] PASS (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
}

void EmitFail(const char* label)
{
    arch::SerialWrite("[multiuser-pkg-rdp-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2010u);
}

bool StrEqLocal(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    usize i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
        {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

bool BytesEqLocal(const u8* a, const u8* b, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

W20_NOINLINE bool TestSessionSwitchSelfTest()
{
    static SessionManager mgr{};
    InitSessionManager(mgr);

    u32 sid_alice = 0u;
    u32 sid_bob = 0u;
    const u64 alice_ceil = kCapNet | kCapFsWrite | kCapPkgInstall | kCapAdmin;
    const u64 alice_caps = kCapNet | kCapFsWrite | kCapAdmin;
    const u64 bob_ceil = kCapNet | kCapRemoteDesktop;
    const u64 bob_caps = kCapNet;

    if (CreateSession(mgr, 1000u, 1000u, "alice", alice_caps, alice_ceil, 1u, &sid_alice) != SessionStatus::Ok)
    {
        return false;
    }
    if (CreateSession(mgr, 1001u, 1001u, "bob", bob_caps, bob_ceil, 2u, &sid_bob) != SessionStatus::Ok)
    {
        return false;
    }

    // Cross-UID switch without auth proof MUST fail closed; alice stays active.
    if (SwitchToSession(mgr, sid_bob, false) != SessionStatus::AuthRequired)
    {
        return false;
    }
    SessionCredentials creds{};
    if (!GetActiveCredentials(mgr, &creds) || creds.sid != sid_alice || creds.uid != 1000u ||
        creds.cap_mask != alice_caps || creds.desktop_id != 1u || !StrEqLocal(creds.username, "alice"))
    {
        return false;
    }

    // Lock alice: active credentials must fail closed, unverified unlock must fail.
    if (LockActiveSession(mgr) != SessionStatus::Ok)
    {
        return false;
    }
    if (GetActiveCredentials(mgr, &creds))
    {
        return false;
    }
    if (SwitchToSession(mgr, sid_alice, false) != SessionStatus::AuthRequired)
    {
        return false;
    }

    // Verified switch to bob activates bob while keeping alice Locked and isolated.
    if (SwitchToSession(mgr, sid_bob, true) != SessionStatus::Ok)
    {
        return false;
    }
    if (!GetActiveCredentials(mgr, &creds) || creds.sid != sid_bob || creds.uid != 1001u ||
        creds.cap_mask != bob_caps || creds.priv_ceiling != bob_ceil || creds.desktop_id != 2u ||
        HasActiveCapability(mgr, kCapAdmin))
    {
        return false;
    }
    UserSession alice_view{};
    if (!GetSessionView(mgr, sid_alice, &alice_view) || alice_view.state != SessionState::Locked)
    {
        return false;
    }

    // Monotonic ceiling: lowering succeeds, raising fails.
    if (LowerCapCeiling(mgr, sid_bob, kCapNet) != SessionStatus::Ok)
    {
        return false;
    }
    if (LowerCapCeiling(mgr, sid_bob, kCapNet | kCapAdmin) != SessionStatus::CapCeilingEscalation)
    {
        return false;
    }

    // Logout wipes session and leaves no active credentials.
    if (LogoutSession(mgr, sid_bob) != SessionStatus::Ok)
    {
        return false;
    }
    if (GetActiveCredentials(mgr, &creds))
    {
        return false;
    }
    return true;
}

W20_NOINLINE bool TestPkgIndexSelfTest()
{
    using namespace duetos::fs::pkg;

    static constexpr char kIndexText[] =
        "pkg libc 1.2.0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
        "pkg libz 1.3.1 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 dep=libc:^1.0.0\n"
        "pkg app 2.0.0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "
        "dep=libz:~1.3.0 dep=libc:>=1.2.0\n";
    static constexpr u8 kKey[16] = {
        0x21u, 0x43u, 0x65u, 0x87u, 0xA9u, 0xCBu, 0xEDu, 0x0Fu, 0x10u, 0x32u, 0x54u, 0x76u, 0x98u, 0xBAu, 0xDCu, 0xFEu,
    };

    const u8* raw = reinterpret_cast<const u8*>(kIndexText);
    const u32 raw_len = static_cast<u32>(sizeof(kIndexText) - 1u);

    u8 mac[crypto::kSha256DigestBytes] = {};
    if (!ComputePkgIndexHmac(raw, raw_len, kKey, sizeof(kKey), mac))
    {
        return false;
    }

    static PkgIndex idx{};
    // Bad MAC must fail closed before parsing.
    mac[0] ^= 0xFFu;
    if (ParseSignedPkgIndex(raw, raw_len, kKey, sizeof(kKey), mac, &idx) != PkgParseStatus::InvalidSignature ||
        idx.verified || idx.count != 0u)
    {
        return false;
    }
    mac[0] ^= 0xFFu;

    if (ParseSignedPkgIndex(raw, raw_len, kKey, sizeof(kKey), mac, &idx) != PkgParseStatus::Ok || !idx.verified ||
        idx.count != 3u)
    {
        return false;
    }

    static PkgInstallPlan plan{};
    if (PkgPlanInstallSingle(idx, "app", &plan) != PkgPlanStatus::Ok || plan.count != 3u)
    {
        return false;
    }
    if (!StrEqLocal(idx.entries[plan.indices[0]].name, "libc") ||
        !StrEqLocal(idx.entries[plan.indices[1]].name, "libz") || !StrEqLocal(idx.entries[plan.indices[2]].name, "app"))
    {
        return false;
    }

    // Cycle detection test: cyc-a -> cyc-b -> cyc-a.
    static constexpr char kCycleText[] =
        "pkg cyc-a 1.0.0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 dep=cyc-b:^1.0.0\n"
        "pkg cyc-b 1.0.0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 dep=cyc-a:^1.0.0\n";
    const u8* cyc_raw = reinterpret_cast<const u8*>(kCycleText);
    const u32 cyc_len = static_cast<u32>(sizeof(kCycleText) - 1u);
    if (!ComputePkgIndexHmac(cyc_raw, cyc_len, kKey, sizeof(kKey), mac))
    {
        return false;
    }
    if (ParseSignedPkgIndex(cyc_raw, cyc_len, kKey, sizeof(kKey), mac, &idx) != PkgParseStatus::Ok)
    {
        return false;
    }
    if (PkgPlanInstallSingle(idx, "cyc-a", &plan) != PkgPlanStatus::DependencyCycle)
    {
        return false;
    }

    return true;
}

W20_NOINLINE bool TestRdpProtoSelfTest()
{
    using namespace duetos::net::rdp;

    // 1. X.224 Connection Request round-trip.
    X224ConnectionPdu cr{};
    cr.tpdu_type = kX224TpduConnReq;
    cr.dst_ref = 0u;
    cr.src_ref = 0x1234u;
    cr.has_rdp_neg = true;
    cr.neg_type = kRdpNegReqType;
    cr.protocols = kRdpProtoSsl;

    static u8 wire[256] = {};
    usize wlen = 0u;
    if (!EncodeX224ConnectionPdu(cr, wire, sizeof(wire), &wlen))
    {
        return false;
    }
    X224ConnectionPdu dec_cr{};
    if (!DecodeX224ConnectionPdu(wire, wlen, &dec_cr) || dec_cr.src_ref != 0x1234u || !dec_cr.has_rdp_neg ||
        dec_cr.protocols != kRdpProtoSsl)
    {
        return false;
    }

    // 2. MCS Connect + ChannelJoin round-trip.
    McsConnectPdu mc{};
    mc.is_response = false;
    mc.desktop_width = 1280u;
    mc.desktop_height = 720u;
    mc.color_depth_bpp = 32u;
    mc.max_channels = 8u;
    mc.max_users = 2u;
    mc.max_pdu_size = 65535u;
    mc.channel_count = 2u;
    mc.channel_ids[0] = 1003u;
    mc.channel_ids[1] = 1004u;
    if (!EncodeMcsConnectPdu(mc, wire, sizeof(wire), &wlen))
    {
        return false;
    }
    McsConnectPdu dec_mc{};
    if (!DecodeMcsConnectPdu(wire, wlen, &dec_mc) || dec_mc.desktop_width != 1280u || dec_mc.channel_count != 2u ||
        dec_mc.channel_ids[1] != 1004u)
    {
        return false;
    }

    // 3. RLE BGRA32 tile round-trip + crafted RLE overrun rejection.
    static u8 tile_src[16u * 4u] = {};
    static u8 tile_dec[16u * 4u] = {};
    for (u32 p = 0u; p < 12u; ++p)
    {
        tile_src[p * 4u + 0u] = 0x10u;
        tile_src[p * 4u + 1u] = 0x20u;
        tile_src[p * 4u + 2u] = 0x30u;
        tile_src[p * 4u + 3u] = 0xFFu;
    }
    for (u32 p = 12u; p < 16u; ++p)
    {
        tile_src[p * 4u + 0u] = static_cast<u8>(p);
        tile_src[p * 4u + 1u] = 0x55u;
        tile_src[p * 4u + 2u] = 0xAAu;
        tile_src[p * 4u + 3u] = 0xFFu;
    }
    if (!EncodeRdpTile(8u, 16u, 4u, 4u, RdpPixelFormat::Bgra32, true, tile_src, sizeof(tile_src), wire, sizeof(wire),
                       &wlen))
    {
        return false;
    }
    RdpTileHeader th{};
    usize dlen = 0u;
    if (!DecodeRdpTile(wire, wlen, &th, tile_dec, sizeof(tile_dec), &dlen) || dlen != sizeof(tile_src) ||
        !BytesEqLocal(tile_src, tile_dec, sizeof(tile_src)))
    {
        return false;
    }

    // Hostile RLE token requesting 128 pixels into a 4x4 (16 pixel) tile MUST fail.
    wire[kRdpTileHeaderWireBytes] = 0xFFu; // repeat 128 pixels
    if (DecodeRdpTile(wire, wlen, &th, tile_dec, sizeof(tile_dec), &dlen))
    {
        return false;
    }

    // 4. Fast-Path keyboard + pointer wheel round-trip.
    RdpFastPathInputPdu inp{};
    inp.event_count = 2u;
    inp.events[0].kind = RdpInputKind::KeyboardScancode;
    inp.events[0].scancode = 0x1Eu;
    inp.events[0].kbd_flags = kRdpKeyRelease;
    inp.events[1].kind = RdpInputKind::Pointer;
    inp.events[1].ptr_flags = kRdpPtrWheel;
    inp.events[1].x = 400u;
    inp.events[1].y = 300u;
    inp.events[1].wheel_delta = -120;
    if (!EncodeFastPathInputPdu(inp, wire, sizeof(wire), &wlen))
    {
        return false;
    }
    RdpFastPathInputPdu dec_inp{};
    if (!DecodeFastPathInputPdu(wire, wlen, &dec_inp) || dec_inp.event_count != 2u ||
        dec_inp.events[0].scancode != 0x1Eu || dec_inp.events[1].wheel_delta != -120)
    {
        return false;
    }

    return true;
}

} // namespace

void InitSessionManager(SessionManager& mgr)
{
    crypto::VolatileZero(&mgr, sizeof(mgr));
    mgr.foreground_sid = kInvalidSessionId;
    mgr.next_sid = 0u;
    mgr.next_desktop_id = 100u;
    mgr.global_auth_gen = 0u;
}

SessionStatus CreateSession(SessionManager& mgr, u32 uid, u32 gid, const char* username, u64 cap_mask, u64 cap_ceiling,
                            u32 desktop_id, u32* out_sid)
{
    if (out_sid == nullptr)
    {
        return SessionStatus::InvalidArgs;
    }
    *out_sid = kInvalidSessionId;

    usize name_len = 0u;
    if (!ValidateUsername(username, &name_len))
    {
        return SessionStatus::InvalidArgs;
    }
    if ((cap_mask & ~cap_ceiling) != 0ull)
    {
        return SessionStatus::CapExceedsCeiling;
    }

    u32 free_idx = kMaxUserSessions;
    for (u32 i = 0u; i < kMaxUserSessions; ++i)
    {
        if (mgr.slots[i].state == SessionState::LoggedOut)
        {
            free_idx = i;
            break;
        }
    }
    if (free_idx == kMaxUserSessions)
    {
        return SessionStatus::TableFull;
    }

    u32 assigned_desktop = desktop_id;
    if (assigned_desktop == 0u)
    {
        assigned_desktop = AllocateDesktopId(mgr);
        if (assigned_desktop == 0u)
        {
            return SessionStatus::TableFull;
        }
    }
    else if (DesktopIdInUse(mgr, assigned_desktop))
    {
        return SessionStatus::DesktopInUse;
    }

    const u32 new_sid = AllocateSessionId(mgr);
    if (new_sid == kInvalidSessionId)
    {
        return SessionStatus::TableFull;
    }

    UserSession& slot = mgr.slots[free_idx];
    crypto::VolatileZero(&slot, sizeof(slot));
    slot.sid = new_sid;
    slot.uid = uid;
    slot.gid = gid;
    slot.desktop_id = assigned_desktop;
    slot.cap_mask = cap_mask;
    slot.priv_ceiling = cap_ceiling;
    slot.auth_generation = ++mgr.global_auth_gen;
    CopyUsername(slot.username, username, name_len);

    if (mgr.foreground_sid == kInvalidSessionId)
    {
        slot.state = SessionState::Active;
        mgr.foreground_sid = new_sid;
    }
    else
    {
        slot.state = SessionState::Background;
    }

    *out_sid = new_sid;
    return SessionStatus::Ok;
}

SessionStatus LockActiveSession(SessionManager& mgr)
{
    UserSession* fg = FindLiveSlot(mgr, mgr.foreground_sid);
    if (fg == nullptr)
    {
        return SessionStatus::NotFound;
    }
    if (fg->state != SessionState::Active)
    {
        return SessionStatus::InvalidState;
    }

    fg->state = SessionState::Locked;
    fg->auth_generation = ++mgr.global_auth_gen;
    return SessionStatus::Ok;
}

SessionStatus SwitchToSession(SessionManager& mgr, u32 target_sid, bool auth_token_verified)
{
    UserSession* target = FindLiveSlot(mgr, target_sid);
    if (target == nullptr)
    {
        return SessionStatus::NotFound;
    }

    UserSession* current = FindLiveSlot(mgr, mgr.foreground_sid);

    // Already active & unlocked foreground session: idempotent no-op.
    if (current == target && target->state == SessionState::Active)
    {
        return SessionStatus::Ok;
    }

    const bool current_is_unlocked_active = (current != nullptr && current->state == SessionState::Active);
    const bool escalates_privilege =
        current_is_unlocked_active && (((target->priv_ceiling & ~current->priv_ceiling) != 0ull) ||
                                       ((target->cap_mask & ~current->cap_mask) != 0ull));
    const bool needs_auth = (target->state == SessionState::Locked) || !current_is_unlocked_active ||
                            (target->uid != current->uid) || escalates_privilege;
    if (needs_auth && !auth_token_verified)
    {
        return SessionStatus::AuthRequired;
    }

    // Demote prior Active session to Background; preserve prior Locked session as Locked.
    if (current != nullptr && current != target && current->state == SessionState::Active)
    {
        current->state = SessionState::Background;
    }

    target->state = SessionState::Active;
    target->auth_generation = ++mgr.global_auth_gen;
    mgr.foreground_sid = target->sid;
    return SessionStatus::Ok;
}

SessionStatus LogoutSession(SessionManager& mgr, u32 sid)
{
    UserSession* target = FindLiveSlot(mgr, sid);
    if (target == nullptr)
    {
        return SessionStatus::NotFound;
    }

    if (mgr.foreground_sid == sid)
    {
        mgr.foreground_sid = kInvalidSessionId;
    }

    crypto::VolatileZero(target, sizeof(*target));
    target->state = SessionState::LoggedOut;
    target->sid = kInvalidSessionId;
    ++mgr.global_auth_gen;
    return SessionStatus::Ok;
}

SessionStatus LowerCapCeiling(SessionManager& mgr, u32 sid, u64 new_ceiling)
{
    UserSession* target = FindLiveSlot(mgr, sid);
    if (target == nullptr)
    {
        return SessionStatus::NotFound;
    }
    // Ceiling is strictly monotonic: never allow raising bits outside current ceiling.
    if ((new_ceiling & ~target->priv_ceiling) != 0ull)
    {
        return SessionStatus::CapCeilingEscalation;
    }

    target->priv_ceiling = new_ceiling;
    target->cap_mask &= new_ceiling;
    target->auth_generation = ++mgr.global_auth_gen;
    return SessionStatus::Ok;
}

SessionStatus SetSessionCaps(SessionManager& mgr, u32 sid, u64 new_cap_mask)
{
    UserSession* target = FindLiveSlot(mgr, sid);
    if (target == nullptr)
    {
        return SessionStatus::NotFound;
    }
    if ((new_cap_mask & ~target->priv_ceiling) != 0ull)
    {
        return SessionStatus::CapExceedsCeiling;
    }

    target->cap_mask = new_cap_mask;
    target->auth_generation = ++mgr.global_auth_gen;
    return SessionStatus::Ok;
}

bool GetActiveCredentials(const SessionManager& mgr, SessionCredentials* out)
{
    if (out == nullptr)
    {
        return false;
    }
    crypto::VolatileZero(out, sizeof(*out));

    const UserSession* fg = FindLiveSlotConst(mgr, mgr.foreground_sid);
    if (fg == nullptr || fg->state != SessionState::Active)
    {
        return false;
    }

    out->sid = fg->sid;
    out->uid = fg->uid;
    out->gid = fg->gid;
    out->desktop_id = fg->desktop_id;
    out->cap_mask = fg->cap_mask & fg->priv_ceiling;
    out->priv_ceiling = fg->priv_ceiling;
    out->auth_generation = fg->auth_generation;
    for (u32 i = 0u; i < kMaxUsernameLen; ++i)
    {
        out->username[i] = fg->username[i];
    }
    out->username[kMaxUsernameLen - 1u] = '\0';
    return true;
}

bool GetSessionView(const SessionManager& mgr, u32 sid, UserSession* out)
{
    if (out == nullptr)
    {
        return false;
    }
    crypto::VolatileZero(out, sizeof(*out));
    const UserSession* slot = FindLiveSlotConst(mgr, sid);
    if (slot == nullptr)
    {
        return false;
    }
    *out = *slot;
    return true;
}

bool HasActiveCapability(const SessionManager& mgr, u64 required_caps)
{
    const UserSession* fg = FindLiveSlotConst(mgr, mgr.foreground_sid);
    if (fg == nullptr || fg->state != SessionState::Active)
    {
        return false;
    }
    const u64 effective = fg->cap_mask & fg->priv_ceiling;
    return (effective & required_caps) == required_caps;
}

u32 ActiveSessionId(const SessionManager& mgr)
{
    const UserSession* fg = FindLiveSlotConst(mgr, mgr.foreground_sid);
    if (fg == nullptr || fg->state != SessionState::Active)
    {
        return kInvalidSessionId;
    }
    return fg->sid;
}

u32 ForegroundSessionId(const SessionManager& mgr)
{
    const UserSession* fg = FindLiveSlotConst(mgr, mgr.foreground_sid);
    if (fg == nullptr)
    {
        return kInvalidSessionId;
    }
    return fg->sid;
}

u32 CountLiveSessions(const SessionManager& mgr)
{
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxUserSessions; ++i)
    {
        if (mgr.slots[i].state != SessionState::LoggedOut)
        {
            ++count;
        }
    }
    return count;
}

void GlobalSessionReset()
{
    SessionLockGuard lock;
    InitSessionManager(g_session_mgr);
}

SessionStatus GlobalCreateSession(u32 uid, u32 gid, const char* username, u64 cap_mask, u64 cap_ceiling, u32 desktop_id,
                                  u32* out_sid)
{
    SessionLockGuard lock;
    return CreateSession(g_session_mgr, uid, gid, username, cap_mask, cap_ceiling, desktop_id, out_sid);
}

SessionStatus GlobalLockActiveSession()
{
    SessionLockGuard lock;
    return LockActiveSession(g_session_mgr);
}

SessionStatus GlobalSwitchToSession(u32 target_sid, bool auth_token_verified)
{
    SessionLockGuard lock;
    return SwitchToSession(g_session_mgr, target_sid, auth_token_verified);
}

SessionStatus GlobalLogoutSession(u32 sid)
{
    SessionLockGuard lock;
    return LogoutSession(g_session_mgr, sid);
}

SessionStatus GlobalLowerCapCeiling(u32 sid, u64 new_ceiling)
{
    SessionLockGuard lock;
    return LowerCapCeiling(g_session_mgr, sid, new_ceiling);
}

SessionStatus GlobalSetSessionCaps(u32 sid, u64 new_cap_mask)
{
    SessionLockGuard lock;
    return SetSessionCaps(g_session_mgr, sid, new_cap_mask);
}

bool GlobalGetActiveCredentials(SessionCredentials* out)
{
    SessionLockGuard lock;
    return GetActiveCredentials(g_session_mgr, out);
}

bool GlobalGetSessionView(u32 sid, UserSession* out)
{
    SessionLockGuard lock;
    return GetSessionView(g_session_mgr, sid, out);
}

bool GlobalHasActiveCapability(u64 required_caps)
{
    SessionLockGuard lock;
    return HasActiveCapability(g_session_mgr, required_caps);
}

void MultiuserPkgRdpSelfTest()
{
    if (!TestSessionSwitchSelfTest())
    {
        EmitFail("session-switch");
        return;
    }
    EmitPass("session-switch");

    if (!TestPkgIndexSelfTest())
    {
        EmitFail("pkg-index-semver");
        return;
    }
    EmitPass("pkg-index-semver");

    if (!TestRdpProtoSelfTest())
    {
        EmitFail("rdp-proto");
        return;
    }
    EmitPass("rdp-proto");

    EmitPass("all");
}

} // namespace duetos::security::session
