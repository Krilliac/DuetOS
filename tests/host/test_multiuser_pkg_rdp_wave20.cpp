// tests/host/test_multiuser_pkg_rdp_wave20.cpp
//
// Wave 20 Track 16 host regression test suite covering:
//   1. Multi-user fast session switching & credential isolation
//      (`kernel/security/session_switch.{h,cpp}`): create/lock/switch/logout,
//      unverified switch rejection (cross-UID and locked), monotonic
//      capability ceiling enforcement, credential wipe, and global lock API.
//   2. `duet-pkg` signed package index & SemVer dependency solver
//      (`kernel/fs/pkg_index.{h,cpp}`): SemVer parser + `=`, `>=`, `^`, `~`
//      constraint matcher, HMAC-SHA256 index authentication, payload SHA-256
//      verification, multi-version backtracking topological planner, and
//      missing-dep / version-conflict / explicit-conflict / cycle rejection.
//   3. RDP-compatible wire protocol codec (`kernel/net/rdp_proto.{h,cpp}`):
//      TPKT/X.224 Connection Request/Confirm, MCS Connect & ChannelJoin,
//      BGRA32/RGB565 raw & RLE framebuffer tiles + hostile RLE overrun
//      rejection with canary checks, and Fast-Path keyboard/pointer input PDU.
//   4. Boot self-test `MultiuserPkgRdpSelfTest()` PASS lines in `g_crypto_serial`.

#include "host_test_helper.h"

#include "crypto/sha256.h"
#include "crypto_host_shims.h"
#include "fs/pkg_index.h"
#include "net/rdp_proto.h"
#include "security/session_switch.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace
{

using namespace duetos;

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

std::string HexEncode(const u8* data, usize len)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2u);
    for (usize i = 0u; i < len; ++i)
    {
        out.push_back(kHex[(data[i] >> 4u) & 0x0Fu]);
        out.push_back(kHex[data[i] & 0x0Fu]);
    }
    return out;
}

// ===========================================================================
// 1. Multi-User Fast Session Switching & Credential Isolation
// ===========================================================================
void TestMultiUserSessionIsolation()
{
    using namespace duetos::security::session;

    SessionManager mgr{};
    InitSessionManager(mgr);

    // Invalid username / capability ceiling rejections.
    u32 bad_sid = 0u;
    EXPECT_EQ(CreateSession(mgr, 1000u, 1000u, "", kCapNet, kCapNet, 1u, &bad_sid), SessionStatus::InvalidArgs);
    EXPECT_EQ(CreateSession(mgr, 1000u, 1000u, "bad name", kCapNet, kCapNet, 1u, &bad_sid), SessionStatus::InvalidArgs);
    EXPECT_EQ(CreateSession(mgr, 1000u, 1000u, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", kCapNet, kCapNet, 1u, &bad_sid),
              SessionStatus::InvalidArgs);
    EXPECT_EQ(CreateSession(mgr, 1000u, 1000u, "alice", kCapNet | kCapAdmin, kCapNet, 1u, &bad_sid),
              SessionStatus::CapExceedsCeiling);

    // Create Alice (uid 1000), Bob (uid 1001), and Alice2 (same uid 1000).
    u32 sid_alice = 0u;
    u32 sid_bob = 0u;
    u32 sid_alice2 = 0u;
    const u64 alice_ceil = kCapNet | kCapFsWrite | kCapPkgInstall | kCapAdmin;
    const u64 alice_caps = kCapNet | kCapFsWrite | kCapAdmin;
    const u64 bob_ceil = kCapNet | kCapRemoteDesktop;
    const u64 bob_caps = kCapNet;

    EXPECT_EQ(CreateSession(mgr, 1000u, 1000u, "alice", alice_caps, alice_ceil, 10u, &sid_alice), SessionStatus::Ok);
    EXPECT_NE(sid_alice, kInvalidSessionId);
    EXPECT_EQ(ActiveSessionId(mgr), sid_alice);

    // Duplicate desktop ID rejected.
    EXPECT_EQ(CreateSession(mgr, 1001u, 1001u, "bob", bob_caps, bob_ceil, 10u, &sid_bob), SessionStatus::DesktopInUse);

    // Subsequent sessions start in Background with isolated desktop IDs.
    EXPECT_EQ(CreateSession(mgr, 1001u, 1001u, "bob", bob_caps, bob_ceil, 20u, &sid_bob), SessionStatus::Ok);
    EXPECT_EQ(CreateSession(mgr, 1000u, 1000u, "alice", kCapNet, kCapNet | kCapFsWrite, 0u, &sid_alice2),
              SessionStatus::Ok);
    EXPECT_EQ(CountLiveSessions(mgr), 3u);

    UserSession v_bob{};
    EXPECT_TRUE(GetSessionView(mgr, sid_bob, &v_bob));
    EXPECT_EQ(v_bob.state, SessionState::Background);

    // Cross-UID switch without verified auth MUST fail closed.
    UserSession v_alice_before{};
    EXPECT_TRUE(GetSessionView(mgr, sid_alice, &v_alice_before));
    EXPECT_EQ(SwitchToSession(mgr, sid_bob, false), SessionStatus::AuthRequired);
    EXPECT_EQ(ActiveSessionId(mgr), sid_alice);

    SessionCredentials creds{};
    EXPECT_TRUE(GetActiveCredentials(mgr, &creds));
    EXPECT_EQ(creds.sid, sid_alice);
    EXPECT_EQ(creds.uid, 1000u);
    EXPECT_EQ(creds.cap_mask, alice_caps);
    EXPECT_EQ(creds.auth_generation, v_alice_before.auth_generation);
    EXPECT_STREQ(creds.username, "alice");

    // Same-UID unlocked switch (Alice -> Alice2) succeeds without re-auth and isolates caps/desktop.
    EXPECT_EQ(SwitchToSession(mgr, sid_alice2, false), SessionStatus::Ok);
    EXPECT_TRUE(GetActiveCredentials(mgr, &creds));
    EXPECT_EQ(creds.sid, sid_alice2);
    EXPECT_EQ(creds.cap_mask, kCapNet);
    EXPECT_FALSE(HasActiveCapability(mgr, kCapAdmin));
    EXPECT_NE(creds.desktop_id, 10u);
    EXPECT_NE(creds.desktop_id, 20u);

    UserSession v_alice_after{};
    EXPECT_TRUE(GetSessionView(mgr, sid_alice, &v_alice_after));
    EXPECT_EQ(v_alice_after.state, SessionState::Background);

    // Same-UID upward privilege switch (restricted Alice2 -> privileged Alice)
    // MUST require verified auth to prevent capability-ceiling escalation.
    EXPECT_EQ(SwitchToSession(mgr, sid_alice, false), SessionStatus::AuthRequired);
    EXPECT_EQ(ActiveSessionId(mgr), sid_alice2);

    // Lock Alice2: active credentials fail closed, unverified unlock & same-UID lock bypass fail!
    EXPECT_EQ(LockActiveSession(mgr), SessionStatus::Ok);
    EXPECT_EQ(ActiveSessionId(mgr), kInvalidSessionId);
    EXPECT_EQ(ForegroundSessionId(mgr), sid_alice2);
    EXPECT_FALSE(GetActiveCredentials(mgr, &creds));
    EXPECT_EQ(creds.sid, kInvalidSessionId);
    EXPECT_EQ(creds.cap_mask, 0ull);
    EXPECT_FALSE(HasActiveCapability(mgr, kCapNet));

    // Cannot unlock Alice2 or jump to Background Alice without verified auth while locked!
    EXPECT_EQ(SwitchToSession(mgr, sid_alice2, false), SessionStatus::AuthRequired);
    EXPECT_EQ(SwitchToSession(mgr, sid_alice, false), SessionStatus::AuthRequired);
    EXPECT_EQ(SwitchToSession(mgr, sid_bob, false), SessionStatus::AuthRequired);

    // Verified switch to Bob activates Bob while keeping Alice2 Locked (never demoting Locked -> Background!).
    EXPECT_EQ(SwitchToSession(mgr, sid_bob, true), SessionStatus::Ok);
    EXPECT_TRUE(GetActiveCredentials(mgr, &creds));
    EXPECT_EQ(creds.sid, sid_bob);
    EXPECT_EQ(creds.uid, 1001u);
    EXPECT_EQ(creds.gid, 1001u);
    EXPECT_EQ(creds.desktop_id, 20u);
    EXPECT_EQ(creds.cap_mask, bob_caps);
    EXPECT_EQ(creds.priv_ceiling, bob_ceil);
    EXPECT_STREQ(creds.username, "bob");
    EXPECT_TRUE(HasActiveCapability(mgr, kCapNet));
    EXPECT_FALSE(HasActiveCapability(mgr, kCapAdmin));
    EXPECT_FALSE(HasActiveCapability(mgr, kCapFsWrite));

    UserSession v_alice2{};
    EXPECT_TRUE(GetSessionView(mgr, sid_alice2, &v_alice2));
    EXPECT_EQ(v_alice2.state, SessionState::Locked);

    // Monotonic capability ceiling checks on Bob.
    EXPECT_EQ(SetSessionCaps(mgr, sid_bob, kCapNet | kCapRemoteDesktop), SessionStatus::Ok);
    EXPECT_EQ(SetSessionCaps(mgr, sid_bob, kCapNet | kCapAdmin), SessionStatus::CapExceedsCeiling);
    EXPECT_EQ(LowerCapCeiling(mgr, sid_bob, kCapNet), SessionStatus::Ok);
    EXPECT_TRUE(GetActiveCredentials(mgr, &creds));
    EXPECT_EQ(creds.priv_ceiling, kCapNet);
    EXPECT_EQ(creds.cap_mask, kCapNet); // auto-masked to lowered ceiling
    EXPECT_EQ(LowerCapCeiling(mgr, sid_bob, kCapNet | kCapRemoteDesktop), SessionStatus::CapCeilingEscalation);

    // Verified unlock of Locked Alice2 succeeds and demotes Bob to Background.
    EXPECT_EQ(SwitchToSession(mgr, sid_alice2, true), SessionStatus::Ok);
    EXPECT_EQ(ActiveSessionId(mgr), sid_alice2);
    EXPECT_TRUE(GetSessionView(mgr, sid_bob, &v_bob));
    EXPECT_EQ(v_bob.state, SessionState::Background);

    // Logout Alice2 clears foreground (never auto-activates Bob or Alice) and scrubs slot.
    EXPECT_EQ(LogoutSession(mgr, sid_alice2), SessionStatus::Ok);
    EXPECT_EQ(ActiveSessionId(mgr), kInvalidSessionId);
    EXPECT_FALSE(GetActiveCredentials(mgr, &creds));
    EXPECT_FALSE(GetSessionView(mgr, sid_alice2, &v_alice2));
    EXPECT_EQ(CountLiveSessions(mgr), 2u);

    // Fill remaining 6 slots to capacity (kMaxUserSessions = 8), verify 9th rejected.
    u32 extra_sids[6] = {};
    for (u32 i = 0u; i < 6u; ++i)
    {
        char uname[16];
        std::snprintf(uname, sizeof(uname), "user%u", i);
        EXPECT_EQ(CreateSession(mgr, 2000u + i, 2000u, uname, kCapNet, kCapNet, 0u, &extra_sids[i]), SessionStatus::Ok);
    }
    EXPECT_EQ(CountLiveSessions(mgr), kMaxUserSessions);
    EXPECT_EQ(CreateSession(mgr, 3000u, 3000u, "overflow", kCapNet, kCapNet, 0u, &bad_sid), SessionStatus::TableFull);

    // Global locked wrapper smoke check.
    GlobalSessionReset();
    u32 gsid1 = 0u;
    u32 gsid2 = 0u;
    EXPECT_EQ(GlobalCreateSession(500u, 500u, "root", kCapAdmin | kCapNet, kCapAdmin | kCapNet, 1u, &gsid1),
              SessionStatus::Ok);
    EXPECT_EQ(GlobalCreateSession(1000u, 1000u, "guest", kCapNet, kCapNet, 2u, &gsid2), SessionStatus::Ok);
    EXPECT_EQ(GlobalSwitchToSession(gsid2, false), SessionStatus::AuthRequired);
    EXPECT_EQ(GlobalSwitchToSession(gsid2, true), SessionStatus::Ok);
    EXPECT_TRUE(GlobalGetActiveCredentials(&creds));
    EXPECT_EQ(creds.sid, gsid2);
    EXPECT_FALSE(GlobalHasActiveCapability(kCapAdmin));
    EXPECT_EQ(GlobalLockActiveSession(), SessionStatus::Ok);
    EXPECT_FALSE(GlobalGetActiveCredentials(&creds));
    EXPECT_EQ(GlobalLogoutSession(gsid2), SessionStatus::Ok);
    GlobalSessionReset();
}

// ===========================================================================
// 2. `duet-pkg` Signed Package Index & SemVer Dependency Solver
// ===========================================================================
void TestDuetPkgIndexAndSemVer()
{
    using namespace duetos::fs::pkg;

    // 2a. SemVer parser positive & negative tests.
    SemVer sv{};
    EXPECT_TRUE(ParseSemVerCstr("0.0.0", &sv));
    EXPECT_EQ(sv.major, 0u);
    EXPECT_EQ(sv.minor, 0u);
    EXPECT_EQ(sv.patch, 0u);
    EXPECT_TRUE(ParseSemVerCstr("1.23.456", &sv));
    EXPECT_EQ(sv.major, 1u);
    EXPECT_EQ(sv.minor, 23u);
    EXPECT_EQ(sv.patch, 456u);

    EXPECT_FALSE(ParseSemVerCstr("", &sv));
    EXPECT_FALSE(ParseSemVerCstr("1.2", &sv));
    EXPECT_FALSE(ParseSemVerCstr("1.2.3.4", &sv));
    EXPECT_FALSE(ParseSemVerCstr("01.2.3", &sv));
    EXPECT_FALSE(ParseSemVerCstr("1.02.3", &sv));
    EXPECT_FALSE(ParseSemVerCstr("1.2.-3", &sv));
    EXPECT_FALSE(ParseSemVerCstr("1.2.3a", &sv));
    EXPECT_FALSE(ParseSemVerCstr("4294967296.0.0", &sv));

    // 2b. Constraint matcher (`*`, `=`, `>=`, `^`, `~`).
    VersionConstraint vc{};
    EXPECT_TRUE(ParseVersionConstraintCstr("=1.2.3", &vc));
    EXPECT_TRUE(SatisfiesConstraint({1u, 2u, 3u}, vc));
    EXPECT_FALSE(SatisfiesConstraint({1u, 2u, 4u}, vc));

    EXPECT_TRUE(ParseVersionConstraintCstr(">=1.2.3", &vc));
    EXPECT_FALSE(SatisfiesConstraint({1u, 2u, 2u}, vc));
    EXPECT_TRUE(SatisfiesConstraint({1u, 2u, 3u}, vc));
    EXPECT_TRUE(SatisfiesConstraint({2u, 0u, 0u}, vc));

    EXPECT_TRUE(ParseVersionConstraintCstr("~1.2.3", &vc));
    EXPECT_FALSE(SatisfiesConstraint({1u, 2u, 2u}, vc));
    EXPECT_TRUE(SatisfiesConstraint({1u, 2u, 3u}, vc));
    EXPECT_TRUE(SatisfiesConstraint({1u, 2u, 99u}, vc));
    EXPECT_FALSE(SatisfiesConstraint({1u, 3u, 0u}, vc));

    EXPECT_TRUE(ParseVersionConstraintCstr("^1.2.3", &vc));
    EXPECT_FALSE(SatisfiesConstraint({1u, 2u, 2u}, vc));
    EXPECT_TRUE(SatisfiesConstraint({1u, 2u, 3u}, vc));
    EXPECT_TRUE(SatisfiesConstraint({1u, 9u, 0u}, vc));
    EXPECT_FALSE(SatisfiesConstraint({2u, 0u, 0u}, vc));

    EXPECT_TRUE(ParseVersionConstraintCstr("^0.2.3", &vc));
    EXPECT_FALSE(SatisfiesConstraint({0u, 2u, 2u}, vc));
    EXPECT_TRUE(SatisfiesConstraint({0u, 2u, 3u}, vc));
    EXPECT_TRUE(SatisfiesConstraint({0u, 2u, 9u}, vc));
    EXPECT_FALSE(SatisfiesConstraint({0u, 3u, 0u}, vc));

    EXPECT_TRUE(ParseVersionConstraintCstr("^0.0.3", &vc));
    EXPECT_TRUE(SatisfiesConstraint({0u, 0u, 3u}, vc));
    EXPECT_FALSE(SatisfiesConstraint({0u, 0u, 4u}, vc));
    EXPECT_FALSE(SatisfiesConstraint({0u, 1u, 0u}, vc));

    EXPECT_FALSE(ParseVersionConstraintCstr("<=1.2.3", &vc));
    EXPECT_FALSE(ParseVersionConstraintCstr("", &vc));

    // 2c. Signed index HMAC authentication + payload SHA-256 verification.
    const u8 repo_key[16] = {
        0xA1u, 0xB2u, 0xC3u, 0xD4u, 0xE5u, 0xF6u, 0x07u, 0x18u, 0x29u, 0x3Au, 0x4Bu, 0x5Cu, 0x6Du, 0x7Eu, 0x8Fu, 0x90u,
    };
    const u8 wrong_key[16] = {0xFFu};

    const std::string payload_blob = "duetos-package-binary-payload-v1";
    u8 payload_digest[crypto::kSha256DigestBytes] = {};
    crypto::Sha256Hash(reinterpret_cast<const u8*>(payload_blob.data()), static_cast<u32>(payload_blob.size()),
                       payload_digest);
    const std::string h_blob = HexEncode(payload_digest, sizeof(payload_digest));
    const std::string h_empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    // Multi-version diamond graph:
    //   liba 1.0.0, liba 1.4.0, liba 2.0.0
    //   mid 1.0.0 -> dep=liba:^1.0.0
    //   app 1.0.0 -> dep=liba:>=1.0.0 dep=mid:^1.0.0
    // Solver must backtrack from liba 2.0.0 to liba 1.4.0!
    std::string index_body;
    index_body += "# DuetOS signed package index\n";
    index_body += "pkg liba 1.0.0 " + h_empty + "\n";
    index_body += "pkg liba 1.4.0 " + h_blob + " size=" + std::to_string(payload_blob.size()) + "\n";
    index_body += "pkg liba 2.0.0 " + h_empty + "\n";
    index_body += "pkg mid 1.0.0 " + h_empty + " dep=liba:^1.0.0\n";
    index_body += "pkg app 1.0.0 " + h_empty + " dep=liba:>=1.0.0 dep=mid:^1.0.0\n";

    u8 mac[crypto::kSha256DigestBytes] = {};
    EXPECT_TRUE(ComputePkgIndexHmac(reinterpret_cast<const u8*>(index_body.data()), static_cast<u32>(index_body.size()),
                                    repo_key, sizeof(repo_key), mac));

    PkgIndex idx{};
    // Wrong key rejected BEFORE parsing.
    EXPECT_EQ(ParseSignedPkgIndex(reinterpret_cast<const u8*>(index_body.data()), static_cast<u32>(index_body.size()),
                                  wrong_key, sizeof(wrong_key), mac, &idx),
              PkgParseStatus::InvalidSignature);
    EXPECT_FALSE(idx.verified);
    EXPECT_EQ(idx.count, 0u);

    // Tampered index byte rejected BEFORE parsing.
    std::string tampered = index_body;
    tampered[5] ^= 0x01;
    EXPECT_EQ(ParseSignedPkgIndex(reinterpret_cast<const u8*>(tampered.data()), static_cast<u32>(tampered.size()),
                                  repo_key, sizeof(repo_key), mac, &idx),
              PkgParseStatus::InvalidSignature);
    EXPECT_FALSE(idx.verified);

    // Unverified index refused by planner.
    PkgInstallPlan plan{};
    EXPECT_EQ(PkgPlanInstallSingle(idx, "app", &plan), PkgPlanStatus::IndexNotVerified);

    // Envelope with inline HMAC:<64hex> footer verifies and parses.
    std::string envelope = index_body + "HMAC:" + HexEncode(mac, sizeof(mac)) + "\n";
    EXPECT_EQ(ParseSignedPkgIndexEnvelope(reinterpret_cast<const u8*>(envelope.data()),
                                          static_cast<u32>(envelope.size()), repo_key, sizeof(repo_key), &idx),
              PkgParseStatus::Ok);
    EXPECT_TRUE(idx.verified);
    EXPECT_EQ(idx.count, 5u);

    // Payload SHA-256 verification on liba 1.4.0.
    EXPECT_TRUE(VerifyPkgPayloadDigest(idx.entries[1], reinterpret_cast<const u8*>(payload_blob.data()),
                                       static_cast<u32>(payload_blob.size())));
    std::string bad_payload = payload_blob;
    bad_payload[0] = static_cast<char>(~bad_payload[0]);
    EXPECT_FALSE(VerifyPkgPayloadDigest(idx.entries[1], reinterpret_cast<const u8*>(bad_payload.data()),
                                        static_cast<u32>(bad_payload.size())));

    // Planner selects liba 1.4.0 (highest ^1.0.0), then mid 1.0.0, then app 1.0.0.
    EXPECT_EQ(PkgPlanInstallSingle(idx, "app", &plan), PkgPlanStatus::Ok);
    EXPECT_EQ(plan.count, 3u);
    EXPECT_STREQ(idx.entries[plan.indices[0]].name, "liba");
    EXPECT_EQ(idx.entries[plan.indices[0]].version.major, 1u);
    EXPECT_EQ(idx.entries[plan.indices[0]].version.minor, 4u);
    EXPECT_STREQ(idx.entries[plan.indices[1]].name, "mid");
    EXPECT_STREQ(idx.entries[plan.indices[2]].name, "app");

    // 2d. Version conflict rejection (`app` needs `liba:^2.0.0`, `mid` needs `liba:^1.0.0`).
    auto sign_and_parse = [&](const std::string& body, PkgIndex* out_idx) -> PkgParseStatus
    {
        u8 tag[crypto::kSha256DigestBytes] = {};
        EXPECT_TRUE(ComputePkgIndexHmac(reinterpret_cast<const u8*>(body.data()), static_cast<u32>(body.size()),
                                        repo_key, sizeof(repo_key), tag));
        return ParseSignedPkgIndex(reinterpret_cast<const u8*>(body.data()), static_cast<u32>(body.size()), repo_key,
                                   sizeof(repo_key), tag, out_idx);
    };

    {
        std::string conflict_body;
        conflict_body += "pkg liba 1.0.0 " + h_empty + "\n";
        conflict_body += "pkg liba 2.0.0 " + h_empty + "\n";
        conflict_body += "pkg mid 1.0.0 " + h_empty + " dep=liba:^1.0.0\n";
        conflict_body += "pkg app 1.0.0 " + h_empty + " dep=liba:^2.0.0 dep=mid:^1.0.0\n";
        EXPECT_EQ(sign_and_parse(conflict_body, &idx), PkgParseStatus::Ok);
        EXPECT_EQ(PkgPlanInstallSingle(idx, "app", &plan), PkgPlanStatus::VersionConflict);
        EXPECT_STREQ(plan.error_pkg, "liba");
    }

    // 2e. Explicit package conflict rejection.
    {
        std::string pkg_conflict;
        pkg_conflict += "pkg tls-old 1.0.0 " + h_empty + "\n";
        pkg_conflict += "pkg tls-new 2.0.0 " + h_empty + " conflict=tls-old:*\n";
        pkg_conflict += "pkg netapp 1.0.0 " + h_empty + " dep=tls-old:^1.0.0 dep=tls-new:^2.0.0\n";
        EXPECT_EQ(sign_and_parse(pkg_conflict, &idx), PkgParseStatus::Ok);
        EXPECT_EQ(PkgPlanInstallSingle(idx, "netapp", &plan), PkgPlanStatus::PackageConflict);
    }

    // 2f. Missing dependency rejection.
    {
        std::string missing_body = "pkg orphan 1.0.0 " + h_empty + " dep=ghost:>=1.0.0\n";
        EXPECT_EQ(sign_and_parse(missing_body, &idx), PkgParseStatus::Ok);
        EXPECT_EQ(PkgPlanInstallSingle(idx, "orphan", &plan), PkgPlanStatus::MissingDependency);
        EXPECT_STREQ(plan.error_pkg, "ghost");
    }

    // 2g. Dependency cycles: self-cycle and 3-cycle with leaf.
    {
        std::string self_cyc = "pkg self 1.0.0 " + h_empty + " dep=self:^1.0.0\n";
        EXPECT_EQ(sign_and_parse(self_cyc, &idx), PkgParseStatus::Ok);
        EXPECT_EQ(PkgPlanInstallSingle(idx, "self", &plan), PkgPlanStatus::DependencyCycle);

        std::string three_cyc;
        three_cyc += "pkg leaf 1.0.0 " + h_empty + "\n";
        three_cyc += "pkg a 1.0.0 " + h_empty + " dep=b:^1.0.0\n";
        three_cyc += "pkg b 1.0.0 " + h_empty + " dep=c:^1.0.0\n";
        three_cyc += "pkg c 1.0.0 " + h_empty + " dep=a:^1.0.0 dep=leaf:^1.0.0\n";
        EXPECT_EQ(sign_and_parse(three_cyc, &idx), PkgParseStatus::Ok);
        EXPECT_EQ(PkgPlanInstallSingle(idx, "a", &plan), PkgPlanStatus::DependencyCycle);
    }

    // 2h. Parser cap enforcement: >4 deps and >32 packages rejected cleanly.
    {
        std::string too_many_deps = "pkg big 1.0.0 " + h_empty + " dep=a:* dep=b:* dep=c:* dep=d:* dep=e:*\n";
        EXPECT_EQ(sign_and_parse(too_many_deps, &idx), PkgParseStatus::TooManyDeps);

        std::string too_many_pkgs;
        for (u32 i = 0u; i < kMaxPkgEntries + 1u; ++i)
        {
            too_many_pkgs += "pkg p" + std::to_string(i) + " 1.0.0 " + h_empty + "\n";
        }
        EXPECT_EQ(sign_and_parse(too_many_pkgs, &idx), PkgParseStatus::TooManyPackages);
    }
}

// ===========================================================================
// 3. RDP-Compatible TPKT/X.224, MCS, RLE Tile, & Fast-Path Input PDU Codec
// ===========================================================================
void TestRdpProtocolAndHostileInputs()
{
    using namespace duetos::net::rdp;

    u8 wire[2048] = {};
    usize wlen = 0u;

    // 3a. X.224 Connection Request + Confirm round-trips & bounds rejections.
    {
        X224ConnectionPdu cr{};
        cr.tpdu_type = kX224TpduConnReq;
        cr.dst_ref = 0x0000u;
        cr.src_ref = 0x4242u;
        cr.class_opt = 0x00u;
        cr.has_rdp_neg = true;
        cr.neg_type = kRdpNegReqType;
        cr.neg_flags = 0x00u;
        cr.protocols = kRdpProtoSsl | kRdpProtoHybrid;

        EXPECT_TRUE(EncodeX224ConnectionPdu(cr, wire, sizeof(wire), &wlen));
        EXPECT_EQ(wlen, 19u);

        X224ConnectionPdu dec{};
        EXPECT_TRUE(DecodeX224ConnectionPdu(wire, wlen, &dec));
        EXPECT_EQ(dec.tpdu_type, kX224TpduConnReq);
        EXPECT_EQ(dec.src_ref, 0x4242u);
        EXPECT_TRUE(dec.has_rdp_neg);
        EXPECT_EQ(dec.neg_type, kRdpNegReqType);
        EXPECT_EQ(dec.protocols, kRdpProtoSsl | kRdpProtoHybrid);

        // Truncated packet, wrong TPKT version, bad LI rejected.
        EXPECT_FALSE(DecodeX224ConnectionPdu(wire, wlen - 1u, &dec));
        wire[0] = 0x04u;
        EXPECT_FALSE(DecodeX224ConnectionPdu(wire, wlen, &dec));
        wire[0] = kTpktVersion;
        wire[4] = 0xFFu;
        EXPECT_FALSE(DecodeX224ConnectionPdu(wire, wlen, &dec));

        // Connection Confirm without RDP Neg block.
        X224ConnectionPdu cc{};
        cc.tpdu_type = kX224TpduConnCfm;
        cc.dst_ref = 0x4242u;
        cc.src_ref = 0x9999u;
        cc.has_rdp_neg = false;
        EXPECT_TRUE(EncodeX224ConnectionPdu(cc, wire, sizeof(wire), &wlen));
        EXPECT_EQ(wlen, 11u);
        EXPECT_TRUE(DecodeX224ConnectionPdu(wire, wlen, &dec));
        EXPECT_EQ(dec.tpdu_type, kX224TpduConnCfm);
        EXPECT_EQ(dec.dst_ref, 0x4242u);
        EXPECT_EQ(dec.src_ref, 0x9999u);
        EXPECT_FALSE(dec.has_rdp_neg);
    }

    // 3b. MCS Connect + ChannelJoin round-trips & bounds rejections.
    {
        McsConnectPdu mc{};
        mc.is_response = true;
        mc.result = 0u;
        mc.desktop_width = 1920u;
        mc.desktop_height = 1080u;
        mc.color_depth_bpp = 32u;
        mc.max_channels = 8u;
        mc.max_users = 4u;
        mc.max_pdu_size = 65535u;
        mc.channel_count = 3u;
        mc.channel_ids[0] = 1003u;
        mc.channel_ids[1] = 1004u;
        mc.channel_ids[2] = 1005u;

        EXPECT_TRUE(EncodeMcsConnectPdu(mc, wire, sizeof(wire), &wlen));
        McsConnectPdu dec_mc{};
        EXPECT_TRUE(DecodeMcsConnectPdu(wire, wlen, &dec_mc));
        EXPECT_TRUE(dec_mc.is_response);
        EXPECT_EQ(dec_mc.desktop_width, 1920u);
        EXPECT_EQ(dec_mc.desktop_height, 1080u);
        EXPECT_EQ(dec_mc.color_depth_bpp, 32u);
        EXPECT_EQ(dec_mc.channel_count, 3u);
        EXPECT_EQ(dec_mc.channel_ids[2], 1005u);

        // Corrupt channel_count > kRdpMaxChannels rejected.
        wire[11] = static_cast<u8>(kRdpMaxChannels + 1u);
        EXPECT_FALSE(DecodeMcsConnectPdu(wire, wlen, &dec_mc));

        // ChannelJoin Request & Confirm.
        McsChannelPdu cj{};
        cj.op = McsChannelOp::ChannelJoinCfm;
        cj.result = 0u;
        cj.initiator_id = 1007u;
        cj.channel_id = 1003u;
        cj.joined_channel_id = 1003u;
        EXPECT_TRUE(EncodeMcsChannelPdu(cj, wire, sizeof(wire), &wlen));
        McsChannelPdu dec_cj{};
        EXPECT_TRUE(DecodeMcsChannelPdu(wire, wlen, &dec_cj));
        EXPECT_EQ(dec_cj.op, McsChannelOp::ChannelJoinCfm);
        EXPECT_EQ(dec_cj.initiator_id, 1007u);
        EXPECT_EQ(dec_cj.joined_channel_id, 1003u);
        EXPECT_FALSE(DecodeMcsChannelPdu(wire, wlen - 1u, &dec_cj));
    }

    // 3c. Dirty Framebuffer Tile RLE (BGRA32 & RGB565) round-trip + FB blit.
    {
        // 16x16 = 256 BGRA32 pixels (1024 bytes): long solid run (> 128 px) + literal pixels.
        std::vector<u8> src_bgra(256u * 4u, 0u);
        for (u32 p = 0u; p < 200u; ++p)
        {
            src_bgra[p * 4u + 0u] = 0x22u;
            src_bgra[p * 4u + 1u] = 0x44u;
            src_bgra[p * 4u + 2u] = 0x88u;
            src_bgra[p * 4u + 3u] = 0xFFu;
        }
        for (u32 p = 200u; p < 256u; ++p)
        {
            src_bgra[p * 4u + 0u] = static_cast<u8>(p & 0xFFu);
            src_bgra[p * 4u + 1u] = static_cast<u8>((p * 3u) & 0xFFu);
            src_bgra[p * 4u + 2u] = 0x99u;
            src_bgra[p * 4u + 3u] = 0xFFu;
        }

        EXPECT_TRUE(EncodeRdpTile(32u, 48u, 16u, 16u, RdpPixelFormat::Bgra32, true, src_bgra.data(), src_bgra.size(),
                                  wire, sizeof(wire), &wlen));
        // RLE must compress significantly below raw 1024 bytes.
        EXPECT_TRUE(wlen < kRdpTileHeaderWireBytes + 400u);

        RdpTileHeader hdr{};
        std::vector<u8> dec_bgra(src_bgra.size(), 0u);
        usize dlen = 0u;
        EXPECT_TRUE(DecodeRdpTile(wire, wlen, &hdr, dec_bgra.data(), dec_bgra.size(), &dlen));
        EXPECT_EQ(hdr.x, 32u);
        EXPECT_EQ(hdr.y, 48u);
        EXPECT_EQ(hdr.w, 16u);
        EXPECT_EQ(hdr.h, 16u);
        EXPECT_EQ(hdr.encoding, RdpTileEncoding::RleBgra32);
        EXPECT_EQ(dlen, src_bgra.size());
        EXPECT_TRUE(BytesEq(src_bgra.data(), dec_bgra.data(), src_bgra.size()));

        // Blit into a 64x64 framebuffer + reject OOB blit.
        std::vector<u8> fb(64u * 64u * 4u, 0u);
        EXPECT_TRUE(ApplyRdpTileToFramebuffer(hdr, dec_bgra.data(), dlen, fb.data(), 64u, 64u, 64u * 4u));
        EXPECT_EQ(fb[(48u * 64u + 32u) * 4u + 2u], 0x88u);
        EXPECT_FALSE(ApplyRdpTileToFramebuffer(hdr, dec_bgra.data(), dlen, fb.data(), 40u, 64u, 40u * 4u));

        // RGB565 RLE round-trip (8x8 = 64 pixels, 128 bytes).
        std::vector<u8> src_565(64u * 2u, 0u);
        for (u32 p = 0u; p < 50u; ++p)
        {
            src_565[p * 2u + 0u] = 0x1Fu;
            src_565[p * 2u + 1u] = 0xF8u;
        }
        for (u32 p = 50u; p < 64u; ++p)
        {
            src_565[p * 2u + 0u] = static_cast<u8>(p);
            src_565[p * 2u + 1u] = 0x07u;
        }
        EXPECT_TRUE(EncodeRdpTile(0u, 0u, 8u, 8u, RdpPixelFormat::Rgb565, true, src_565.data(), src_565.size(), wire,
                                  sizeof(wire), &wlen));
        std::vector<u8> dec_565(src_565.size(), 0u);
        EXPECT_TRUE(DecodeRdpTile(wire, wlen, &hdr, dec_565.data(), dec_565.size(), &dlen));
        EXPECT_EQ(hdr.encoding, RdpTileEncoding::RleRgb565);
        EXPECT_EQ(dlen, src_565.size());
        EXPECT_TRUE(BytesEq(src_565.data(), dec_565.data(), src_565.size()));
    }

    // 3d. Hostile RLE overrun, under-decode, truncation, and integer-overflow rejections.
    {
        // Guarded output buffer with 16-byte canary tail to prove zero OOB writes.
        constexpr usize kTileBytes = 4u * 4u * 4u; // 4x4 BGRA32 = 16 pixels = 64 bytes
        constexpr usize kCanaryBytes = 16u;
        std::vector<u8> guarded(kTileBytes + kCanaryBytes, 0xA5u);

        auto build_header = [](u8* dst, u16 w, u16 h, RdpTileEncoding enc, u32 plen)
        {
            std::memset(dst, 0, kRdpTileHeaderWireBytes);
            dst[4] = static_cast<u8>(w & 0xFFu);
            dst[5] = static_cast<u8>((w >> 8u) & 0xFFu);
            dst[6] = static_cast<u8>(h & 0xFFu);
            dst[7] = static_cast<u8>((h >> 8u) & 0xFFu);
            dst[8] = static_cast<u8>(enc);
            dst[12] = static_cast<u8>(plen & 0xFFu);
            dst[13] = static_cast<u8>((plen >> 8u) & 0xFFu);
            dst[14] = static_cast<u8>((plen >> 16u) & 0xFFu);
            dst[15] = static_cast<u8>((plen >> 24u) & 0xFFu);
        };

        RdpTileHeader hdr{};
        usize dlen = 0u;

        // Attack 1: Single repeat token claiming 128 pixels for a 16-pixel tile.
        u8 atk1[kRdpTileHeaderWireBytes + 5u] = {};
        build_header(atk1, 4u, 4u, RdpTileEncoding::RleBgra32, 5u);
        atk1[16] = 0xFFu; // repeat 128 pixels
        EXPECT_FALSE(DecodeRdpTile(atk1, sizeof(atk1), &hdr, guarded.data(), kTileBytes, &dlen));

        // Attack 2: Cumulative overrun (10 + 10 = 20 > 16 pixels).
        u8 atk2[kRdpTileHeaderWireBytes + 10u] = {};
        build_header(atk2, 4u, 4u, RdpTileEncoding::RleBgra32, 10u);
        atk2[16] = static_cast<u8>(0x80u | 9u); // 10 pixels
        atk2[21] = static_cast<u8>(0x80u | 9u); // +10 pixels -> 20 > 16
        EXPECT_FALSE(DecodeRdpTile(atk2, sizeof(atk2), &hdr, guarded.data(), kTileBytes, &dlen));

        // Attack 3: Literal token claiming 17 pixels (> 16).
        u8 atk3[kRdpTileHeaderWireBytes + 1u + 17u * 4u] = {};
        build_header(atk3, 4u, 4u, RdpTileEncoding::RleBgra32, 1u + 17u * 4u);
        atk3[16] = 16u; // literal 17 pixels
        EXPECT_FALSE(DecodeRdpTile(atk3, sizeof(atk3), &hdr, guarded.data(), kTileBytes, &dlen));

        // Attack 4: Under-decoded stream (only 8 of 16 pixels).
        u8 atk4[kRdpTileHeaderWireBytes + 5u] = {};
        build_header(atk4, 4u, 4u, RdpTileEncoding::RleBgra32, 5u);
        atk4[16] = static_cast<u8>(0x80u | 7u); // 8 pixels only
        EXPECT_FALSE(DecodeRdpTile(atk4, sizeof(atk4), &hdr, guarded.data(), kTileBytes, &dlen));

        // Attack 5: Truncated repeat pixel (only 2 bytes available for 4-byte BGRA32).
        u8 atk5[kRdpTileHeaderWireBytes + 3u] = {};
        build_header(atk5, 4u, 4u, RdpTileEncoding::RleBgra32, 3u);
        atk5[16] = static_cast<u8>(0x80u | 15u);
        EXPECT_FALSE(DecodeRdpTile(atk5, sizeof(atk5), &hdr, guarded.data(), kTileBytes, &dlen));

        // Attack 6: Integer-overflow payload_len = 0xFFFFFFFFu.
        u8 atk6[kRdpTileHeaderWireBytes + 8u] = {};
        build_header(atk6, 4u, 4u, RdpTileEncoding::RleBgra32, 0xFFFFFFFFu);
        EXPECT_FALSE(DecodeRdpTile(atk6, sizeof(atk6), &hdr, guarded.data(), kTileBytes, &dlen));

        // Verify canary tail bytes are 100% untouched after all hostile decodes.
        for (usize i = 0u; i < kCanaryBytes; ++i)
        {
            EXPECT_EQ(guarded[kTileBytes + i], 0xA5u);
        }
    }

    // 3e. Fast-Path keyboard scancode & pointer (move / left / right / wheel) input PDU codec.
    {
        RdpFastPathInputPdu inp{};
        inp.event_count = 7u;

        // 0: Key down (scancode 0x1E = 'A')
        inp.events[0].kind = RdpInputKind::KeyboardScancode;
        inp.events[0].scancode = 0x1Eu;
        inp.events[0].kbd_flags = 0u;

        // 1: Extended key release (Right Arrow)
        inp.events[1].kind = RdpInputKind::KeyboardScancode;
        inp.events[1].scancode = 0x4Du;
        inp.events[1].kbd_flags = kRdpKeyRelease | kRdpKeyExtended;

        // 2: Pointer move
        inp.events[2].kind = RdpInputKind::Pointer;
        inp.events[2].ptr_flags = kRdpPtrMove;
        inp.events[2].x = 640u;
        inp.events[2].y = 360u;

        // 3: Left button down
        inp.events[3].kind = RdpInputKind::Pointer;
        inp.events[3].ptr_flags = kRdpPtrLeft | kRdpPtrDown;
        inp.events[3].x = 640u;
        inp.events[3].y = 360u;

        // 4: Right button up
        inp.events[4].kind = RdpInputKind::Pointer;
        inp.events[4].ptr_flags = kRdpPtrRight;
        inp.events[4].x = 645u;
        inp.events[4].y = 365u;

        // 5: Positive wheel (+120)
        inp.events[5].kind = RdpInputKind::Pointer;
        inp.events[5].ptr_flags = kRdpPtrWheel;
        inp.events[5].x = 645u;
        inp.events[5].y = 365u;
        inp.events[5].wheel_delta = 120;

        // 6: Negative wheel (-256, min 9-bit signed)
        inp.events[6].kind = RdpInputKind::Pointer;
        inp.events[6].ptr_flags = kRdpPtrWheel;
        inp.events[6].x = 645u;
        inp.events[6].y = 365u;
        inp.events[6].wheel_delta = -256;

        EXPECT_TRUE(EncodeFastPathInputPdu(inp, wire, sizeof(wire), &wlen));

        RdpFastPathInputPdu dec{};
        EXPECT_TRUE(DecodeFastPathInputPdu(wire, wlen, &dec));
        EXPECT_EQ(dec.event_count, 7u);
        EXPECT_EQ(dec.events[0].kind, RdpInputKind::KeyboardScancode);
        EXPECT_EQ(dec.events[0].scancode, 0x1Eu);
        EXPECT_EQ(dec.events[0].kbd_flags, 0u);
        EXPECT_EQ(dec.events[1].kbd_flags, kRdpKeyRelease | kRdpKeyExtended);
        EXPECT_EQ(dec.events[2].ptr_flags, kRdpPtrMove);
        EXPECT_EQ(dec.events[2].x, 640u);
        EXPECT_EQ(dec.events[3].ptr_flags, kRdpPtrLeft | kRdpPtrDown);
        EXPECT_EQ(dec.events[4].ptr_flags, kRdpPtrRight);
        EXPECT_EQ(dec.events[5].ptr_flags, kRdpPtrWheel);
        EXPECT_EQ(dec.events[5].wheel_delta, 120);
        EXPECT_EQ(dec.events[6].ptr_flags, kRdpPtrWheel);
        EXPECT_EQ(dec.events[6].wheel_delta, -256);

        // 2-byte fast-path length form decode check (1 scancode event = 3B hdr + 2B ev = 5B).
        const u8 two_byte_len_pdu[5] = {0x04u, 0x80u, 0x05u, 0x00u, 0x1Cu};
        EXPECT_TRUE(DecodeFastPathInputPdu(two_byte_len_pdu, sizeof(two_byte_len_pdu), &dec));
        EXPECT_EQ(dec.event_count, 1u);
        EXPECT_EQ(dec.events[0].scancode, 0x1Cu);

        // Malformed fast-path inputs rejected.
        EXPECT_FALSE(DecodeFastPathInputPdu(wire, wlen - 1u, &dec));
        const u8 zero_events[2] = {0x00u, 0x02u};
        EXPECT_FALSE(DecodeFastPathInputPdu(zero_events, sizeof(zero_events), &dec));

        RdpFastPathInputPdu bad_wheel{};
        bad_wheel.event_count = 1u;
        bad_wheel.events[0].kind = RdpInputKind::Pointer;
        bad_wheel.events[0].ptr_flags = kRdpPtrWheel;
        bad_wheel.events[0].wheel_delta = 256; // exceeds 9-bit signed max (+255)
        EXPECT_FALSE(EncodeFastPathInputPdu(bad_wheel, wire, sizeof(wire), &wlen));
    }
}

// ===========================================================================
// 4. Kernel Self-Test Verification in `g_crypto_serial`
// ===========================================================================
void TestSelfTestSerialOutput()
{
    g_crypto_serial.clear();
    duetos::security::session::MultiuserPkgRdpSelfTest();

    EXPECT_TRUE(g_crypto_serial.find("[multiuser-pkg-rdp-selftest] PASS (session-switch)\n") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[multiuser-pkg-rdp-selftest] PASS (pkg-index-semver)\n") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[multiuser-pkg-rdp-selftest] PASS (rdp-proto)\n") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[multiuser-pkg-rdp-selftest] PASS (all)\n") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestMultiUserSessionIsolation();
    TestDuetPkgIndexAndSemVer();
    TestRdpProtocolAndHostileInputs();
    TestSelfTestSerialOutput();
    return ::duetos_host_test::finish_main("multiuser_pkg_rdp_wave20");
}
