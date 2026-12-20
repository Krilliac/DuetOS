#include "fs/pkg_manager.h"

#include "arch/x86_64/serial.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "debug/probes.h"
#include "net/rdp_proto.h"
#include "net/rdp_server.h"

namespace duetos::fs::pkg
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define W21_NOINLINE __declspec(noinline)
#else
#define W21_NOINLINE __attribute__((noinline))
#endif

bool StrEq(const char* a, const char* b)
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

i32 StrCmp(const char* a, const char* b)
{
    usize i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        const u8 ca = static_cast<u8>(a[i]);
        const u8 cb = static_cast<u8>(b[i]);
        if (ca < cb)
        {
            return -1;
        }
        if (ca > cb)
        {
            return 1;
        }
        ++i;
    }
    const u8 ca = static_cast<u8>(a[i]);
    const u8 cb = static_cast<u8>(b[i]);
    if (ca < cb)
    {
        return -1;
    }
    if (ca > cb)
    {
        return 1;
    }
    return 0;
}

void CopyBytes(u8* dst, const u8* src, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        dst[i] = src[i];
    }
}

bool BytesEq(const u8* a, const u8* b, usize n)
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

void ZeroEntry(InstalledPkg* rec)
{
    auto* p = reinterpret_cast<u8*>(rec);
    for (usize i = 0u; i < sizeof(InstalledPkg); ++i)
    {
        p[i] = 0u;
    }
}

u32 FindInstalledSlot(const PkgDatabase& db, const char* pkg_name)
{
    if (pkg_name == nullptr || pkg_name[0] == '\0')
    {
        return kMaxPkgEntries;
    }
    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        if (db.entries[i].installed && StrEq(db.entries[i].name, pkg_name))
        {
            return i;
        }
    }
    return kMaxPkgEntries;
}

void RecomputeRefcountsAndCount(PkgDatabase& db)
{
    u32 total = 0u;
    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        db.entries[i].refcount = 0u;
        if (db.entries[i].installed)
        {
            ++total;
        }
    }
    db.count = total;

    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        if (!db.entries[i].installed)
        {
            continue;
        }
        const InstalledPkg& dependent = db.entries[i];
        for (u32 d = 0u; d < dependent.dep_count; ++d)
        {
            const u32 dep_slot = FindInstalledSlot(db, dependent.deps[d].name);
            if (dep_slot < kMaxPkgEntries && dep_slot != i)
            {
                ++db.entries[dep_slot].refcount;
            }
        }
    }
}

bool HasPkgInstallCap(const security::session::SessionManager& session_mgr)
{
    return security::session::HasActiveCapability(session_mgr, security::session::kCapPkgInstall);
}

void CopyEntryToInstalled(const PkgEntry& src, bool preserve_pinned, InstalledPkg* dst)
{
    ZeroEntry(dst);
    for (u32 i = 0u; i < kMaxPkgNameLen; ++i)
    {
        dst->name[i] = src.name[i];
    }
    dst->name[kMaxPkgNameLen - 1u] = '\0';
    dst->version = src.version;
    dst->dep_count = (src.dep_count <= kMaxDepsPerPkg) ? src.dep_count : kMaxDepsPerPkg;
    for (u32 i = 0u; i < dst->dep_count; ++i)
    {
        dst->deps[i] = src.deps[i];
    }
    dst->conflict_count = (src.conflict_count <= kMaxConflictsPerPkg) ? src.conflict_count : kMaxConflictsPerPkg;
    for (u32 i = 0u; i < dst->conflict_count; ++i)
    {
        dst->conflicts[i] = src.conflicts[i];
    }
    CopyBytes(dst->sha256, src.sha256, crypto::kSha256DigestBytes);
    dst->payload_size = src.payload_size;
    dst->refcount = 0u;
    dst->pinned = preserve_pinned;
    dst->installed = true;
}

void InvokeRollback(const PkgStoreOps* store)
{
    if (store != nullptr && store->rollback != nullptr)
    {
        store->rollback(store->ctx);
    }
}

// ===========================================================================
// Wave 21 Track 16 Boot Self-Test helpers (all large buffers static, noinline)
// ===========================================================================

struct SelfTestTileCapture
{
    u8* client_fb;
    u16 fb_w;
    u16 fb_h;
    u32 fb_stride;
    u32 tiles_received;
    bool decode_ok;
};

bool SelfTestTileSink(const u8* wire_tile, usize wire_len, void* ctx)
{
    using namespace duetos::net::rdp;
    auto* cap = static_cast<SelfTestTileCapture*>(ctx);
    static u8 dec_px[32u * 32u * 4u] = {};
    RdpTileHeader hdr{};
    usize dec_len = 0u;
    if (!DecodeRdpTile(wire_tile, wire_len, &hdr, dec_px, sizeof(dec_px), &dec_len))
    {
        cap->decode_ok = false;
        return false;
    }
    if (!ApplyRdpTileToFramebuffer(hdr, dec_px, dec_len, cap->client_fb, cap->fb_w, cap->fb_h, cap->fb_stride))
    {
        cap->decode_ok = false;
        return false;
    }
    ++cap->tiles_received;
    return true;
}

struct SelfTestInputCapture
{
    u32 count;
    u8 last_scancode;
    u16 last_ptr_x;
    u16 last_ptr_y;
};

void SelfTestInputSink(const net::rdp::RdpInputEvent& ev, void* ctx)
{
    using namespace duetos::net::rdp;
    auto* cap = static_cast<SelfTestInputCapture*>(ctx);
    ++cap->count;
    if (ev.kind == RdpInputKind::KeyboardScancode)
    {
        cap->last_scancode = ev.scancode;
    }
    else if (ev.kind == RdpInputKind::Pointer)
    {
        cap->last_ptr_x = ev.x;
        cap->last_ptr_y = ev.y;
    }
}

W21_NOINLINE bool SelfTestRdpServer()
{
    using namespace duetos::net::rdp;
    using namespace duetos::security::session;

    static SessionManager mgr{};
    InitSessionManager(mgr);

    u32 sid = 0u;
    const u64 rdp_mask = kCapNet | kCapRemoteDesktop;
    if (CreateSession(mgr, 1000u, 1000u, "rdpuser", rdp_mask, rdp_mask, 1u, &sid) != SessionStatus::Ok)
    {
        return false;
    }

    static RdpServerSession srv{};
    if (srv.Init(32u, 32u, RdpPixelFormat::Bgra32) != RdpServerStatus::Ok)
    {
        return false;
    }

    static u8 req_buf[128] = {};
    static u8 rsp_buf[128] = {};
    usize req_len = 0u;
    usize rsp_len = 0u;

    // 1. X.224 ConnReq -> X224Negotiated
    X224ConnectionPdu cr{};
    cr.tpdu_type = kX224TpduConnReq;
    cr.src_ref = 0x1111u;
    cr.has_rdp_neg = true;
    cr.neg_type = kRdpNegReqType;
    cr.protocols = kRdpProtoSsl;
    if (!EncodeX224ConnectionPdu(cr, req_buf, sizeof(req_buf), &req_len))
    {
        return false;
    }
    if (srv.ProcessClientPdu(req_buf, req_len, rsp_buf, sizeof(rsp_buf), &rsp_len) != RdpServerStatus::Ok ||
        srv.State() != RdpServerState::X224Negotiated)
    {
        return false;
    }

    // 2. MCS ConnectInitial -> McsConnected
    McsConnectPdu mc{};
    mc.is_response = false;
    mc.desktop_width = 32u;
    mc.desktop_height = 32u;
    mc.color_depth_bpp = 32u;
    mc.max_channels = 8u;
    mc.max_users = 1u;
    mc.max_pdu_size = 65535u;
    mc.channel_count = 1u;
    mc.channel_ids[0] = kRdpDefaultIoChannelId;
    if (!EncodeMcsConnectPdu(mc, req_buf, sizeof(req_buf), &req_len))
    {
        return false;
    }
    if (srv.ProcessClientPdu(req_buf, req_len, rsp_buf, sizeof(rsp_buf), &rsp_len) != RdpServerStatus::Ok ||
        srv.State() != RdpServerState::McsConnected)
    {
        return false;
    }

    // 3. AttachUserReq + ChannelJoinReq -> ChannelsJoined
    McsChannelPdu au{};
    au.op = McsChannelOp::AttachUserReq;
    if (!EncodeMcsChannelPdu(au, req_buf, sizeof(req_buf), &req_len))
    {
        return false;
    }
    if (srv.ProcessClientPdu(req_buf, req_len, rsp_buf, sizeof(rsp_buf), &rsp_len) != RdpServerStatus::Ok)
    {
        return false;
    }
    McsChannelPdu cj{};
    cj.op = McsChannelOp::ChannelJoinReq;
    cj.initiator_id = srv.AssignedUserId();
    cj.channel_id = kRdpDefaultIoChannelId;
    if (!EncodeMcsChannelPdu(cj, req_buf, sizeof(req_buf), &req_len))
    {
        return false;
    }
    if (srv.ProcessClientPdu(req_buf, req_len, rsp_buf, sizeof(rsp_buf), &rsp_len) != RdpServerStatus::Ok ||
        srv.State() != RdpServerState::ChannelsJoined)
    {
        return false;
    }

    // 4. Auth/Lock Gate: unbound and unverified MUST fail closed; verified succeeds.
    if (srv.Activate() != RdpServerStatus::AuthRequired)
    {
        return false;
    }
    if (srv.BindSession(&mgr, sid, false) != RdpServerStatus::AuthRequired)
    {
        return false;
    }
    if (srv.BindSession(&mgr, sid, true) != RdpServerStatus::Ok || srv.Activate() != RdpServerStatus::Ok ||
        srv.State() != RdpServerState::Active)
    {
        return false;
    }

    // 5. Dirty-tile scan & pixel parity + mid-session LockActiveSession block.
    static u8 prev_fb[32u * 32u * 4u] = {};
    static u8 curr_fb[32u * 32u * 4u] = {};
    static u8 client_fb[32u * 32u * 4u] = {};
    for (usize i = 0u; i < sizeof(prev_fb); ++i)
    {
        prev_fb[i] = 0u;
        curr_fb[i] = 0u;
        client_fb[i] = 0u;
    }
    for (u32 y = 0u; y < 16u; ++y)
    {
        for (u32 x = 0u; x < 16u; ++x)
        {
            const usize off = (y * 32u + x) * 4u;
            curr_fb[off + 0u] = 0x11u;
            curr_fb[off + 1u] = 0x22u;
            curr_fb[off + 2u] = 0x33u;
            curr_fb[off + 3u] = 0xFFu;
        }
    }

    // LockActiveSession mid-session MUST immediately suspend export!
    if (LockActiveSession(mgr) != SessionStatus::Ok)
    {
        return false;
    }
    SelfTestTileCapture cap{client_fb, 32u, 32u, 32u * 4u, 0u, true};
    DirtyScanStats stats{};
    if (srv.ScanAndEncodeDirtyTiles(prev_fb, curr_fb, 32u, 32u, 32u * 4u, 16u, true, &SelfTestTileSink, &cap, &stats) !=
            RdpServerStatus::AuthRequired ||
        !srv.IsSuspended() || cap.tiles_received != 0u)
    {
        return false;
    }

    // Unlock + re-bind -> dirty-tile scan succeeds with exact pixel parity.
    if (SwitchToSession(mgr, sid, true) != SessionStatus::Ok || srv.BindSession(&mgr, sid, true) != RdpServerStatus::Ok)
    {
        return false;
    }
    if (srv.ScanAndEncodeDirtyTiles(prev_fb, curr_fb, 32u, 32u, 32u * 4u, 16u, true, &SelfTestTileSink, &cap, &stats) !=
            RdpServerStatus::Ok ||
        !cap.decode_ok || cap.tiles_received == 0u || !BytesEq(curr_fb, client_fb, sizeof(curr_fb)) ||
        !BytesEq(prev_fb, curr_fb, sizeof(curr_fb)))
    {
        return false;
    }

    // 6. Fast-Path Input Replay.
    SelfTestInputCapture icap{};
    srv.SetInputSink(&SelfTestInputSink, &icap);
    RdpFastPathInputPdu fp{};
    fp.event_count = 2u;
    fp.events[0].kind = RdpInputKind::KeyboardScancode;
    fp.events[0].scancode = 0x1Eu;
    fp.events[0].kbd_flags = 0u;
    fp.events[1].kind = RdpInputKind::Pointer;
    fp.events[1].ptr_flags = kRdpPtrMove;
    fp.events[1].x = 12u;
    fp.events[1].y = 24u;
    if (!EncodeFastPathInputPdu(fp, req_buf, sizeof(req_buf), &req_len))
    {
        return false;
    }
    if (srv.ProcessClientPdu(req_buf, req_len, rsp_buf, sizeof(rsp_buf), &rsp_len) != RdpServerStatus::Ok ||
        icap.count != 2u || icap.last_scancode != 0x1Eu || icap.last_ptr_x != 12u || icap.last_ptr_y != 24u)
    {
        return false;
    }

    srv.Close();
    return srv.State() == RdpServerState::Closed;
}

struct SelfTestPkgStore
{
    u32 staged;
    u32 commits;
    u32 rollbacks;
    u32 erases;
    char erase_order[4][kMaxPkgNameLen];
    bool tamper_app;
};

bool SelfTestPayloadProvider(const PkgEntry& entry, const u8** out_data, u32* out_len, void* ctx)
{
    static constexpr u8 kEmpty[1] = {0u};
    static constexpr u8 kTampered[4] = {'B', 'A', 'D', '!'};
    auto* st = static_cast<SelfTestPkgStore*>(ctx);
    if (st->tamper_app && StrEq(entry.name, "app"))
    {
        *out_data = kTampered;
        *out_len = sizeof(kTampered);
        return true;
    }
    *out_data = kEmpty;
    *out_len = 0u;
    return true;
}

bool SelfTestStoreStage(const PkgEntry&, const u8*, u32, void* ctx)
{
    auto* st = static_cast<SelfTestPkgStore*>(ctx);
    ++st->staged;
    return true;
}

bool SelfTestStoreCommit(void* ctx)
{
    auto* st = static_cast<SelfTestPkgStore*>(ctx);
    ++st->commits;
    return true;
}

void SelfTestStoreRollback(void* ctx)
{
    auto* st = static_cast<SelfTestPkgStore*>(ctx);
    ++st->rollbacks;
}

bool SelfTestStoreErase(const char* name, void* ctx)
{
    auto* st = static_cast<SelfTestPkgStore*>(ctx);
    if (st->erases < 4u && name != nullptr)
    {
        usize i = 0u;
        while (i + 1u < kMaxPkgNameLen && name[i] != '\0')
        {
            st->erase_order[st->erases][i] = name[i];
            ++i;
        }
        st->erase_order[st->erases][i] = '\0';
    }
    ++st->erases;
    return true;
}

W21_NOINLINE bool SelfTestPkgManager()
{
    using namespace duetos::security::session;

    static SessionManager mgr{};
    InitSessionManager(mgr);

    u32 sid_guest = 0u;
    u32 sid_admin = 0u;
    if (CreateSession(mgr, 1001u, 1001u, "guest", kCapNet, kCapNet, 1u, &sid_guest) != SessionStatus::Ok ||
        CreateSession(mgr, 0u, 0u, "admin", kCapPkgInstall | kCapNet, kCapPkgInstall | kCapNet, 2u, &sid_admin) !=
            SessionStatus::Ok)
    {
        return false;
    }

    // Empty-payload SHA-256 = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    static constexpr char kIdxText[] =
        "pkg libc 1.0.0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
        "pkg app 1.0.0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 dep=libc:^1.0.0\n";
    // Self-test vector only: HMAC index authentication is a symmetric parser check, never a trust
    // anchor. Production installs verify Ed25519 against the release key table (pkg_index_sig.cpp).
    static constexpr u8 kKey[16] = {
        0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u, 0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu, 0x01u,
    };

    const u8* raw = reinterpret_cast<const u8*>(kIdxText);
    const u32 raw_len = static_cast<u32>(sizeof(kIdxText) - 1u);
    u8 mac[crypto::kSha256DigestBytes] = {};
    if (!ComputePkgIndexHmac(raw, raw_len, kKey, sizeof(kKey), mac))
    {
        return false;
    }

    static PkgIndex idx{};
    if (ParseSignedPkgIndex(raw, raw_len, kKey, sizeof(kKey), mac, &idx) != PkgParseStatus::Ok)
    {
        return false;
    }

    PkgInstallPlan plan{};
    if (PkgPlanInstallSingle(idx, "app", &plan) != PkgPlanStatus::Ok || plan.count != 2u)
    {
        return false;
    }

    static PkgDatabase db{};
    InitPkgDatabase(db);
    SelfTestPkgStore st{};
    PkgStoreOps ops{&SelfTestStoreStage, &SelfTestStoreCommit, &SelfTestStoreRollback, &SelfTestStoreErase, &st};

    // Guest lacks kCapPkgInstall -> CapDenied.
    if (InstallFromPlan(db, mgr, idx, plan, &SelfTestPayloadProvider, &st, &ops) != PkgMgrStatus::CapDenied)
    {
        return false;
    }

    // Switch to admin (verified).
    if (SwitchToSession(mgr, sid_admin, true) != SessionStatus::Ok)
    {
        return false;
    }

    // Tampered payload on `app` -> DigestMismatch + rollback + zero installed state.
    st.tamper_app = true;
    if (InstallFromPlan(db, mgr, idx, plan, &SelfTestPayloadProvider, &st, &ops) != PkgMgrStatus::DigestMismatch ||
        CountInstalledPkgs(db) != 0u || st.commits != 0u || st.rollbacks != 1u)
    {
        return false;
    }

    // Clean install -> both `libc` and `app` installed, refcount(libc) == 1.
    st.tamper_app = false;
    if (InstallFromPlan(db, mgr, idx, plan, &SelfTestPayloadProvider, &st, &ops) != PkgMgrStatus::Ok ||
        CountInstalledPkgs(db) != 2u || st.commits != 1u)
    {
        return false;
    }
    const InstalledPkg* libc_rec = FindInstalledPkg(db, "libc");
    if (libc_rec == nullptr || libc_rec->refcount != 1u || !HasActiveDependents(db, "libc"))
    {
        return false;
    }

    // Non-cascading remove of `libc` refused with HasDependents.
    if (RemovePackage(db, mgr, "libc", false, &ops) != PkgMgrStatus::HasDependents || CountInstalledPkgs(db) != 2u)
    {
        return false;
    }

    // Cascading remove removes `app` BEFORE `libc`.
    u32 removed = 0u;
    if (RemovePackage(db, mgr, "libc", true, &ops, &removed) != PkgMgrStatus::Ok || removed != 2u ||
        CountInstalledPkgs(db) != 0u || !StrEq(st.erase_order[0], "app") || !StrEq(st.erase_order[1], "libc"))
    {
        return false;
    }

    return true;
}

} // namespace

void InitPkgDatabase(PkgDatabase& db)
{
    crypto::VolatileZero(&db, sizeof(db));
}

u32 CountInstalledPkgs(const PkgDatabase& db)
{
    u32 n = 0u;
    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        if (db.entries[i].installed)
        {
            ++n;
        }
    }
    return n;
}

const InstalledPkg* FindInstalledPkg(const PkgDatabase& db, const char* pkg_name)
{
    const u32 slot = FindInstalledSlot(db, pkg_name);
    if (slot >= kMaxPkgEntries)
    {
        return nullptr;
    }
    return &db.entries[slot];
}

bool HasActiveDependents(const PkgDatabase& db, const char* pkg_name, u32* out_dependent_count)
{
    if (out_dependent_count != nullptr)
    {
        *out_dependent_count = 0u;
    }
    const u32 target_slot = FindInstalledSlot(db, pkg_name);
    if (target_slot >= kMaxPkgEntries)
    {
        return false;
    }

    u32 dep_cnt = 0u;
    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        if (i == target_slot || !db.entries[i].installed)
        {
            continue;
        }
        for (u32 d = 0u; d < db.entries[i].dep_count; ++d)
        {
            if (StrEq(db.entries[i].deps[d].name, pkg_name))
            {
                ++dep_cnt;
                break;
            }
        }
    }

    if (out_dependent_count != nullptr)
    {
        *out_dependent_count = dep_cnt;
    }
    return dep_cnt > 0u;
}

PkgMgrStatus SetPkgPinned(PkgDatabase& db, const security::session::SessionManager& session_mgr, const char* pkg_name,
                          bool pinned)
{
    if (!HasPkgInstallCap(session_mgr))
    {
        return PkgMgrStatus::CapDenied;
    }
    const u32 slot = FindInstalledSlot(db, pkg_name);
    if (slot >= kMaxPkgEntries)
    {
        return PkgMgrStatus::NotFound;
    }
    db.entries[slot].pinned = pinned;
    return PkgMgrStatus::Ok;
}

PkgMgrStatus InstallFromPlan(PkgDatabase& db, const security::session::SessionManager& session_mgr,
                             const PkgIndex& index, const PkgInstallPlan& plan, PkgPayloadProvider provider,
                             void* provider_ctx, const PkgStoreOps* store)
{
    if (!HasPkgInstallCap(session_mgr))
    {
        return PkgMgrStatus::CapDenied;
    }
    if (!index.verified)
    {
        return PkgMgrStatus::IndexNotVerified;
    }
    if (plan.count == 0u || plan.count > kMaxPkgEntries || index.count > kMaxPkgEntries || provider == nullptr)
    {
        return PkgMgrStatus::InvalidArgs;
    }

    // Phase 1: Validate plan, slot assignments, conflicts, and EVERY SHA-256 digest
    // BEFORE mutating `store` or `db`.
    u32 target_slots[kMaxPkgEntries] = {};
    const u8* payloads[kMaxPkgEntries] = {};
    u32 payload_lens[kMaxPkgEntries] = {};
    u32 replaced_db_mask = 0u;
    u32 reserved_free_mask = 0u;

    for (u32 i = 0u; i < plan.count; ++i)
    {
        const u32 idx = plan.indices[i];
        if (idx >= index.count || !index.entries[idx].valid)
        {
            return PkgMgrStatus::InvalidArgs;
        }
        const PkgEntry& cand = index.entries[idx];

        // Reject duplicate package names inside one plan.
        for (u32 j = 0u; j < i; ++j)
        {
            if (StrEq(index.entries[plan.indices[j]].name, cand.name))
            {
                return PkgMgrStatus::InvalidArgs;
            }
        }

        const u32 existing = FindInstalledSlot(db, cand.name);
        if (existing < kMaxPkgEntries)
        {
            if (CompareSemVer(cand.version, db.entries[existing].version) < 0)
            {
                return PkgMgrStatus::DowngradeRejected;
            }
            target_slots[i] = existing;
            replaced_db_mask |= (1u << existing);
        }
        else
        {
            u32 free_slot = kMaxPkgEntries;
            for (u32 s = 0u; s < kMaxPkgEntries; ++s)
            {
                if (!db.entries[s].installed && ((reserved_free_mask & (1u << s)) == 0u))
                {
                    free_slot = s;
                    break;
                }
            }
            if (free_slot >= kMaxPkgEntries)
            {
                return PkgMgrStatus::DatabaseFull;
            }
            target_slots[i] = free_slot;
            reserved_free_mask |= (1u << free_slot);
        }
    }

    // Validate conflicts and existing-dependent version compatibility against all
    // already-installed packages that are NOT being replaced by this plan.
    for (u32 i = 0u; i < plan.count; ++i)
    {
        const PkgEntry& cand = index.entries[plan.indices[i]];
        for (u32 s = 0u; s < kMaxPkgEntries; ++s)
        {
            if (!db.entries[s].installed || ((replaced_db_mask & (1u << s)) != 0u))
            {
                continue;
            }
            const InstalledPkg& inst = db.entries[s];

            for (u32 c = 0u; c < cand.conflict_count; ++c)
            {
                if (StrEq(cand.conflicts[c].name, inst.name) &&
                    SatisfiesConstraint(inst.version, cand.conflicts[c].constraint))
                {
                    return PkgMgrStatus::ConflictInstalled;
                }
            }
            for (u32 c = 0u; c < inst.conflict_count; ++c)
            {
                if (StrEq(inst.conflicts[c].name, cand.name) &&
                    SatisfiesConstraint(cand.version, inst.conflicts[c].constraint))
                {
                    return PkgMgrStatus::ConflictInstalled;
                }
            }
            for (u32 d = 0u; d < inst.dep_count; ++d)
            {
                if (StrEq(inst.deps[d].name, cand.name) && !SatisfiesConstraint(cand.version, inst.deps[d].constraint))
                {
                    return PkgMgrStatus::ConflictInstalled;
                }
            }
        }
    }

    // Fetch and verify SHA-256 digest of EVERY planned package BEFORE staging/commit.
    for (u32 i = 0u; i < plan.count; ++i)
    {
        const PkgEntry& cand = index.entries[plan.indices[i]];
        const u8* data = nullptr;
        u32 len = 0u;
        if (!provider(cand, &data, &len, provider_ctx))
        {
            InvokeRollback(store);
            return PkgMgrStatus::PayloadFetchFailed;
        }
        if (!VerifyPkgPayloadDigest(cand, data, len))
        {
            InvokeRollback(store);
            return PkgMgrStatus::DigestMismatch;
        }
        payloads[i] = data;
        payload_lens[i] = len;
    }

    // Phase 2: Transactional staging and commit via `PkgStoreOps`.
    if (store != nullptr)
    {
        if (store->stage_write != nullptr)
        {
            for (u32 i = 0u; i < plan.count; ++i)
            {
                const PkgEntry& cand = index.entries[plan.indices[i]];
                if (!store->stage_write(cand, payloads[i], payload_lens[i], store->ctx))
                {
                    InvokeRollback(store);
                    return PkgMgrStatus::StoreStageFailed;
                }
            }
        }
        if (store->commit != nullptr)
        {
            if (!store->commit(store->ctx))
            {
                InvokeRollback(store);
                return PkgMgrStatus::StoreCommitFailed;
            }
        }
    }

    // Phase 3: Commit in-memory DB records (infallible after Phase 1 & Phase 2).
    for (u32 i = 0u; i < plan.count; ++i)
    {
        const u32 slot = target_slots[i];
        const bool preserve_pinned = db.entries[slot].installed ? db.entries[slot].pinned : false;
        CopyEntryToInstalled(index.entries[plan.indices[i]], preserve_pinned, &db.entries[slot]);
    }
    RecomputeRefcountsAndCount(db);
    ++db.tx_generation;
    return PkgMgrStatus::Ok;
}

PkgMgrStatus UpgradePackage(PkgDatabase& db, const security::session::SessionManager& session_mgr,
                            const PkgIndex& index, const char* pkg_name, PkgPayloadProvider provider,
                            void* provider_ctx, const PkgStoreOps* store, PkgInstallPlan* out_plan)
{
    if (!HasPkgInstallCap(session_mgr))
    {
        return PkgMgrStatus::CapDenied;
    }
    if (!index.verified)
    {
        return PkgMgrStatus::IndexNotVerified;
    }
    if (pkg_name == nullptr || pkg_name[0] == '\0' || provider == nullptr)
    {
        return PkgMgrStatus::InvalidArgs;
    }

    const u32 cur_slot = FindInstalledSlot(db, pkg_name);
    if (cur_slot >= kMaxPkgEntries)
    {
        return PkgMgrStatus::NotFound;
    }

    PkgInstallPlan plan{};
    if (PkgPlanInstallSingle(index, pkg_name, &plan) != PkgPlanStatus::Ok)
    {
        return PkgMgrStatus::PlanFailed;
    }

    bool found_target = false;
    for (u32 i = 0u; i < plan.count; ++i)
    {
        const PkgEntry& cand = index.entries[plan.indices[i]];
        if (StrEq(cand.name, pkg_name))
        {
            found_target = true;
            const i32 cmp = CompareSemVer(cand.version, db.entries[cur_slot].version);
            if (cmp < 0)
            {
                return PkgMgrStatus::DowngradeRejected;
            }
            if (cmp == 0)
            {
                return PkgMgrStatus::AlreadyInstalled;
            }
            break;
        }
    }
    if (!found_target)
    {
        return PkgMgrStatus::PlanFailed;
    }

    if (out_plan != nullptr)
    {
        *out_plan = plan;
    }
    return InstallFromPlan(db, session_mgr, index, plan, provider, provider_ctx, store);
}

PkgMgrStatus RemovePackage(PkgDatabase& db, const security::session::SessionManager& session_mgr, const char* pkg_name,
                           bool force_cascade, const PkgStoreOps* store, u32* out_removed_count)
{
    if (out_removed_count != nullptr)
    {
        *out_removed_count = 0u;
    }
    if (!HasPkgInstallCap(session_mgr))
    {
        return PkgMgrStatus::CapDenied;
    }
    const u32 root_slot = FindInstalledSlot(db, pkg_name);
    if (root_slot >= kMaxPkgEntries)
    {
        return PkgMgrStatus::NotFound;
    }
    if (db.entries[root_slot].pinned)
    {
        return PkgMgrStatus::Pinned;
    }

    if (!force_cascade)
    {
        if (HasActiveDependents(db, pkg_name))
        {
            return PkgMgrStatus::HasDependents;
        }
        if (store != nullptr && store->erase != nullptr)
        {
            if (!store->erase(db.entries[root_slot].name, store->ctx))
            {
                return PkgMgrStatus::StoreCommitFailed;
            }
        }
        ZeroEntry(&db.entries[root_slot]);
        RecomputeRefcountsAndCount(db);
        ++db.tx_generation;
        if (out_removed_count != nullptr)
        {
            *out_removed_count = 1u;
        }
        return PkgMgrStatus::Ok;
    }

    // Compute transitive reverse-dependency closure (bounded <= kMaxPkgEntries passes).
    u32 remove_mask = (1u << root_slot);
    for (u32 pass = 0u; pass < kMaxPkgEntries; ++pass)
    {
        bool changed = false;
        for (u32 i = 0u; i < kMaxPkgEntries; ++i)
        {
            if (!db.entries[i].installed || ((remove_mask & (1u << i)) != 0u))
            {
                continue;
            }
            for (u32 d = 0u; d < db.entries[i].dep_count; ++d)
            {
                const u32 dep_slot = FindInstalledSlot(db, db.entries[i].deps[d].name);
                if (dep_slot < kMaxPkgEntries && ((remove_mask & (1u << dep_slot)) != 0u))
                {
                    remove_mask |= (1u << i);
                    changed = true;
                    break;
                }
            }
        }
        if (!changed)
        {
            break;
        }
    }

    // Refuse entire cascade if any member of the closure is pinned.
    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        if (((remove_mask & (1u << i)) != 0u) && db.entries[i].pinned)
        {
            return PkgMgrStatus::Pinned;
        }
    }

    // Compute deterministic reverse topological order (dependents BEFORE dependencies).
    u32 order[kMaxPkgEntries] = {};
    u32 order_len = 0u;
    u32 remaining = remove_mask;

    while (remaining != 0u)
    {
        u32 best = kMaxPkgEntries;
        for (u32 i = 0u; i < kMaxPkgEntries; ++i)
        {
            if ((remaining & (1u << i)) == 0u)
            {
                continue;
            }
            // Check whether any OTHER remaining package depends on `db.entries[i]`.
            bool has_rem_dependent = false;
            for (u32 j = 0u; j < kMaxPkgEntries; ++j)
            {
                if (j == i || ((remaining & (1u << j)) == 0u))
                {
                    continue;
                }
                for (u32 d = 0u; d < db.entries[j].dep_count; ++d)
                {
                    if (StrEq(db.entries[j].deps[d].name, db.entries[i].name))
                    {
                        has_rem_dependent = true;
                        break;
                    }
                }
                if (has_rem_dependent)
                {
                    break;
                }
            }
            if (!has_rem_dependent)
            {
                if (best == kMaxPkgEntries || StrCmp(db.entries[i].name, db.entries[best].name) < 0)
                {
                    best = i;
                }
            }
        }

        if (best == kMaxPkgEntries)
        {
            // Defensive tie-break if a cycle ever existed in pre-populated DB state.
            for (u32 i = 0u; i < kMaxPkgEntries; ++i)
            {
                if ((remaining & (1u << i)) != 0u)
                {
                    best = i;
                    break;
                }
            }
        }

        order[order_len++] = best;
        remaining &= ~(1u << best);
    }

    // Erase in exact reverse topological order.
    u32 erased_count = 0u;
    for (u32 k = 0u; k < order_len; ++k)
    {
        const u32 slot = order[k];
        if (store != nullptr && store->erase != nullptr)
        {
            if (!store->erase(db.entries[slot].name, store->ctx))
            {
                // The entries erased so far are zeroed: the database changed,
                // so its generation moves too. A caller that persists `db`
                // must still save this partial state (GlobalPkgRemove avoids
                // it by saving before any erase).
                RecomputeRefcountsAndCount(db);
                if (erased_count != 0u)
                {
                    ++db.tx_generation;
                }
                if (out_removed_count != nullptr)
                {
                    *out_removed_count = erased_count;
                }
                return PkgMgrStatus::StoreCommitFailed;
            }
        }
        ZeroEntry(&db.entries[slot]);
        ++erased_count;
    }

    RecomputeRefcountsAndCount(db);
    ++db.tx_generation;
    if (out_removed_count != nullptr)
    {
        *out_removed_count = erased_count;
    }
    return PkgMgrStatus::Ok;
}

void MultiuserPkgRdpSrvSelfTest()
{
    if (!SelfTestRdpServer())
    {
        arch::SerialWrite("[multiuser-pkg-rdp-srv-selftest] FAIL (rdp-srv)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2110u);
        return;
    }
    if (!SelfTestPkgManager())
    {
        arch::SerialWrite("[multiuser-pkg-rdp-srv-selftest] FAIL (duet-pkg-tx)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2110u);
        return;
    }
    arch::SerialWrite("[multiuser-pkg-rdp-srv-selftest] PASS (rdp-srv,lock-gate,tile-diff,input-replay,duet-pkg-tx)\n");
}

} // namespace duetos::fs::pkg
