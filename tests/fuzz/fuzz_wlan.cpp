// DuetOS - 802.11 station fuzz harness: everything an access point, or
// anyone in radio range pretending to be one, can send before and after the
// link is up.
//
// Real sources: net/wireless/{beacon,wdev,mlme,eapol,fourway,wpa3_sae,ccmp,
// gcmp,wnetif}.cpp and the duetos_wifi80211 Rust crate behind BeaconParse.
// fuzz_eapol covers the bare EAPOL-Key parser and cargo-fuzz the bare IE
// walker; neither reaches the state machines that use their results.
//
// Input: byte 0 = start state (index into g_start), then records
//   [op][u16 LE length][payload]
//   op & 7: 0 beacon / probe response   1 management frame
//           2 raw EAPOL frame           3 message 1 or 3 of the handshake
//           4 clock advance + timers    5 MlmeConnect to the first scan result
//           6 data frame                7 stand-alone element parsers
//   op & 0x08: 1 writes our own and the AP's address into the header (an
//              attacker knows both); 3 builds message 3 instead of 1;
//              6 uses GCMP instead of CCMP (a new pairwise cipher binds the
//              interface again); 7 installs a group key instead:
//              [key id][bit 0: GCMP][8 bytes Key RSC][key byte]
//   op & 0x10: 1 the driver verified the frame's protection; 3 prepends the
//              AP's RSN element and RSNXE; 6 the payload is the whole frame,
//              nobody sealed it
//   op & 0x20: 3 breaks the MIC; 6 a broadcast under the last group key, with
//              0x10 as well a frame to our own address under that key, which
//              is what another member of the network can forge
//   op >> 6:   6 packet number: 0 the next, 1 the last accepted one again,
//              2 the highest there is, 3 the last frame again, byte for byte
//
// The binding lives for the whole input. For every sealed frame the harness
// works out from the keys and packet numbers it used (Expect) whether it has to
// arrive, count as a replay or fail, and compares the counters and the
// delivered bytes: a decrypt that fails on a good frame is a finding too.
//
// Message 3 and data frames sit behind a MIC the fuzzer cannot guess, so the
// harness signs and wraps them with the keys the station itself derived: that
// is what a malicious (or compromised) AP can do, and it is the only way to
// the key-data walk after the MIC check. SAE states come from a real exchange
// with a second SaeContext playing the AP. PBKDF2 is replaced by a cheap
// expansion (4096 HMAC rounds per connect would cost 99 % of the run) and the
// random source is reset for every input.
// Seeds: seeds/gen_wlan_seeds.py.

#include "fuzz_input.h"

#include "crypto/aes.h"
#include "crypto/aes_keywrap.h"
#include "crypto/pbkdf2.h"
#include "debug/probes.h"
#include "net/stack.h"
#include "net/wireless/ccmp.h"
#include "net/wireless/eapol.h"
#include "net/wireless/fourway.h"
#include "net/wireless/gcmp.h"
#include "net/wireless/mlme.h"
#include "net/wireless/wdev.h"
#include "net/wireless/wnetif.h"
#include "net/wireless/wpa3_sae.h"
#include "sched/sched.h"
#include "util/random.h"

#include <cstdint>
#include <cstring>
#include <vector>

using namespace duetos;
using namespace duetos::net::wireless;

namespace
{
u64 g_rng = 1;
u64 g_now_ms = 0;

u64 NowMs()
{
    return g_now_ms;
}
} // namespace

namespace duetos::core
{
u64 RandomU64()
{
    g_rng += 0x9E3779B97F4A7C15ULL;
    u64 z = g_rng;
    z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31u);
}
bool RandomIsSeeded()
{
    return true;
}
void RandomFillBytes(void* buf, u64 len)
{
    for (u64 i = 0; i < len; ++i)
        static_cast<u8*>(buf)[i] = static_cast<u8>(RandomU64() >> 24u);
}
} // namespace duetos::core

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::crypto
{
// Stands in for pbkdf2.cpp, see the file comment. Never a parser.
void WpaPmkDerive(const char* passphrase, const char* ssid, u32 ssid_len, u8 out[kPmkBytes])
{
    u8 acc = 0x5A;
    for (const char* p = passphrase; *p != '\0'; ++p)
        acc = static_cast<u8>(acc * 31u + static_cast<u8>(*p));
    for (u32 i = 0; i < ssid_len; ++i)
        acc = static_cast<u8>(acc * 31u + static_cast<u8>(ssid[i]));
    for (u32 i = 0; i < kPmkBytes; ++i)
        out[i] = static_cast<u8>(acc + i);
}
} // namespace duetos::crypto

namespace duetos::net
{
// wnetif.cpp hands decrypted frames to the stack, which fuzz_net covers.
std::vector<u8> g_delivered;
u32 g_deliveries = 0;
bool NetStackBindInterface(u32, MacAddress, Ipv4Address, NetTxFn)
{
    return true;
}
void NetStackInjectRx(u32, const void* frame, u64 len)
{
    FUZZ_ASSERT(len >= kWNetifEthHdr && len <= kWNetifMaxFrame);
    const auto* p = static_cast<const u8*>(frame);
    g_delivered.assign(p, p + len);
    ++g_deliveries;
}
} // namespace duetos::net

namespace
{

constexpr u8 kSta[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
constexpr u8 kAp[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
constexpr char kSsid[] = "FuzzNet";
constexpr char kPass[] = "correct horse";
constexpr u8 kTk[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

enum Start : u32
{
    kIdle,       // nothing yet: scan results, connect
    kPskM1,      // WPA2-PSK, waiting for message 1
    kPskPmfM1,   // PSK-SHA256 with protected management frames, same place
    kSaeCommit,  // SAE: our Commit is out
    kSaeConfirm, // SAE: Commits exchanged, waiting for the peer's Confirm
    kSaeAssoc,   // SAE accepted, association request sent
    kSaeM1,      // SAE associated, waiting for message 1
    kConnected,  // link up with protected management frames
    kStartCount
};

WirelessDevice* g_dev = nullptr;
WirelessDevice g_start[kStartCount];
std::vector<u8> g_last_tx;

core::Result<void> SendMgmt(WirelessDevice*, const u8* frame, u32 len, u8)
{
    g_last_tx.assign(frame, frame + len);
    return {};
}
core::Result<void> SendEapol(WirelessDevice*, const u8* frame, u32 len)
{
    // Whatever we transmit has to be a frame our own parser accepts.
    EapolKeyFrame f{};
    FUZZ_ASSERT(EapolKeyParse(frame, len, &f).has_value());
    return {};
}
core::Result<void> InstallKey(WirelessDevice*, const WirelessKeyInstallRequest& k)
{
    FUZZ_ASSERT(k.key_len == 16u || k.key_len == 32u);
    FUZZ_ASSERT(k.key_index <= 3u);
    return {};
}
core::Result<void> Disconnect(WirelessDevice*, u16)
{
    return {};
}

void Must(bool ok)
{
    // A start state that cannot be built would leave the harness fuzzing an
    // idle device while looking healthy.
    FUZZ_ASSERT(ok);
}

void Put16(std::vector<u8>& v, u16 x)
{
    v.push_back(static_cast<u8>(x));
    v.push_back(static_cast<u8>(x >> 8u));
}

std::vector<u8> MgmtHeader(u8 subtype)
{
    std::vector<u8> f = {static_cast<u8>(subtype << 4u), 0, 0, 0};
    f.insert(f.end(), kSta, kSta + 6);
    f.insert(f.end(), kAp, kAp + 6);
    f.insert(f.end(), kAp, kAp + 6);
    f.insert(f.end(), {0, 0});
    return f;
}

std::vector<u8> Beacon(u8 akm, u16 rsn_caps)
{
    std::vector<u8> f = MgmtHeader(8);
    f.insert(f.end(), 8, 0); // timestamp
    Put16(f, 100);           // interval
    Put16(f, 0x0411);        // ESS, privacy
    f.push_back(0);
    f.push_back(sizeof(kSsid) - 1);
    f.insert(f.end(), kSsid, kSsid + sizeof(kSsid) - 1);
    f.insert(f.end(), {3, 1, 6});                           // DS parameter: channel 6
    f.insert(f.end(), {48, 20, 1, 0, 0x00, 0x0F, 0xAC, 4}); // RSN: group CCMP
    f.insert(f.end(), {1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, akm});
    Put16(f, rsn_caps);
    return f;
}

WirelessFrameRx Rx(const std::vector<u8>& v, bool verified = false)
{
    WirelessFrameRx f{};
    f.frame = v.data();
    f.frame_len = static_cast<u32>(v.size());
    f.rssi_dbm = -40;
    f.channel = 6;
    f.protection_verified = verified;
    return f;
}

// The handshake message a real AP with the same PMK would send now.
std::vector<u8> Handshake(const FourWayContext& ctx, const std::vector<u8>& key_data, bool m3)
{
    EapolKeyFrame f{};
    f.version = 2;
    f.packet_type = kEapolPacketTypeKey;
    f.descriptor_type = kEapolKeyDescriptorRsn;
    const u16 kdv = ctx.aes_cmac ? kKdvAesCmac : kKdvHmacSha1;
    f.key_info = static_cast<u16>(kKiKeyType | kKiAck | kdv);
    f.key_length = 16;
    std::memcpy(f.replay_counter, ctx.last_replay, sizeof f.replay_counter);
    for (u32 i = 8; i-- > 0 && ++f.replay_counter[i] == 0;)
    {
    }
    std::vector<u8> plain = key_data;
    std::vector<u8> wrapped;
    if (m3)
    {
        f.key_info = static_cast<u16>(f.key_info | kKiMic | kKiInstall | kKiSecure | kKiEncrypted);
        std::memcpy(f.key_nonce, ctx.anonce, sizeof f.key_nonce);
        plain.resize(plain.size() < 16 ? 16 : (plain.size() + 7) / 8 * 8);
        if (plain.size() > 512)
            plain.resize(512);
        wrapped.resize(plain.size() + 8);
        crypto::AesCtx kek{};
        crypto::AesKeyExpand128(kek, FourWayKek(ctx));
        Must(crypto::AesKeyWrap(kek, plain.data(), static_cast<u32>(plain.size()), wrapped.data()));
        f.key_data = wrapped.data();
        f.key_data_len = static_cast<u16>(wrapped.size());
    }
    else
    {
        std::memset(f.key_nonce, 0xA5, sizeof f.key_nonce);
        if (plain.size() > kEapolKeyDataMaxBytes)
            plain.resize(kEapolKeyDataMaxBytes);
        f.key_data = plain.data();
        f.key_data_len = static_cast<u16>(plain.size());
    }
    std::vector<u8> out(kEapolHdrBytes + kEapolKeyFixedBytes + f.key_data_len);
    u32 n = 0;
    Must(EapolKeyBuild(f, out.data(), static_cast<u32>(out.size()), &n).has_value());
    out.resize(n);
    if (m3)
        Must(EapolMicPatch(out.data(), n, FourWayKck(ctx), kKckBytes, kdv).has_value());
    return out;
}

void PrependApElements(const FourWayContext& ctx, std::vector<u8>* key_data)
{
    std::vector<u8> v(ctx.ap_rsn_ie, ctx.ap_rsn_ie + ctx.ap_rsn_ie_len);
    v.insert(v.end(), ctx.ap_rsnxe, ctx.ap_rsnxe + ctx.ap_rsnxe_len);
    key_data->insert(key_data->begin(), v.begin(), v.end());
}

void Connect(const std::vector<u8>& beacon)
{
    Must(WirelessDeliverBeacon(g_dev, Rx(beacon)).has_value());
    MlmeConnectRequest req{};
    std::strcpy(req.ssid, kSsid);
    req.ssid_len = sizeof(kSsid) - 1;
    std::strcpy(req.passphrase, kPass);
    Must(MlmeConnect(g_dev, req).has_value());
}

void ResetWorld()
{
    g_rng = 1;
    g_now_ms = 1000;
    g_last_tx.clear();
}

void BuildStartStates()
{
    WirelessDevice proto{};
    std::strcpy(proto.name, "fuzz0");
    std::memcpy(proto.mac, kSta, 6);
    proto.ops.SendMgmtFrame = SendMgmt;
    proto.ops.SendEapolFrame = SendEapol;
    proto.ops.InstallKey = InstallKey;
    proto.ops.Disconnect = Disconnect;
    auto id = WirelessDeviceRegister(proto);
    Must(id.has_value());
    g_dev = WirelessDeviceById(id.value());
    WirelessSetState(g_dev, WirelessOpState::Idle);
    g_start[kIdle] = *g_dev;

    ResetWorld();
    Connect(Beacon(kAkmPsk, 0));
    Must(g_dev->op_state == WirelessOpState::Handshaking);
    g_start[kPskM1] = *g_dev;

    *g_dev = g_start[kIdle];
    g_dev->ops.verifies_mgmt_protection = true;
    const WirelessDevice pmf_idle = *g_dev;
    Connect(Beacon(6, kRsnCapMfpc | kRsnCapMfpr));
    Must(g_dev->op_state == WirelessOpState::Handshaking && g_dev->active_akm == EapolAkmSuite::PskSha256);
    g_start[kPskPmfM1] = *g_dev;

    *g_dev = pmf_idle;
    Connect(Beacon(kAkmSae, kRsnCapMfpc | kRsnCapMfpr));
    Must(g_dev->sae_active && g_dev->op_state == WirelessOpState::Authenticating);
    g_start[kSaeCommit] = *g_dev;
    const std::vector<u8> sta_commit = g_last_tx;

    // The other side of the exchange.
    static SaeContext ap;
    SaeConfig cfg{};
    std::memcpy(cfg.own_mac, kAp, 6);
    std::memcpy(cfg.peer_mac, kSta, 6);
    cfg.ssid = reinterpret_cast<const u8*>(kSsid);
    cfg.ssid_len = sizeof(kSsid) - 1;
    cfg.password = reinterpret_cast<const u8*>(kPass);
    cfg.password_len = sizeof(kPass) - 1;
    cfg.method = SaePweMethod::HuntingAndPecking;
    Must(SaeInit(ap, cfg).has_value());
    const auto deliver_auth = [](const u8* body, u32 n)
    {
        std::vector<u8> f = MgmtHeader(11);
        f.insert(f.end(), body, body + n);
        (void)WirelessDeliverMgmt(g_dev, Rx(f));
    };
    u8 buf[512];
    u32 n = 0;
    Must(SaeBuildCommit(ap, nullptr, nullptr, buf, sizeof buf, &n).has_value());
    const std::vector<u8> ap_commit(buf, buf + n);
    SaeCommitAction act = SaeCommitAction::None;
    Must(sta_commit.size() > 24 &&
         SaeProcessCommit(ap, sta_commit.data() + 24, static_cast<u32>(sta_commit.size() - 24), &act).has_value());
    deliver_auth(ap_commit.data(), static_cast<u32>(ap_commit.size()));
    Must(g_dev->sae.state == SaeState::Confirmed);
    g_start[kSaeConfirm] = *g_dev;

    Must(SaeBuildConfirm(ap, buf, sizeof buf, &n).has_value());
    deliver_auth(buf, n);
    Must(g_dev->sae.state == SaeState::Accepted && g_dev->op_state == WirelessOpState::Associating);
    g_start[kSaeAssoc] = *g_dev;

    std::vector<u8> assoc = MgmtHeader(1);
    Put16(assoc, 0x0411);
    Put16(assoc, 0);
    Put16(assoc, 1);
    Must(WirelessDeliverMgmt(g_dev, Rx(assoc)).has_value());
    Must(g_dev->op_state == WirelessOpState::Handshaking);
    g_start[kSaeM1] = *g_dev;

    Must(WirelessDeliverEapol(g_dev, Rx(Handshake(g_dev->fw, {}, false))).has_value());
    std::vector<u8> gtk = {0xDD, 22, 0x00, 0x0F, 0xAC, 1, 1, 0};
    gtk.insert(gtk.end(), 16, 0xE0);
    PrependApElements(g_dev->fw, &gtk);
    Must(WirelessDeliverEapol(g_dev, Rx(Handshake(g_dev->fw, gtk, true))).has_value());
    Must(g_dev->op_state == WirelessOpState::Connected && g_dev->pmf_active && g_dev->fw.gtk_valid);
    g_start[kConnected] = *g_dev;
}

// --- Data frames ---------------------------------------------------------------

constexpr u8 kBroadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
constexpr u8 kSnap[6] = {0xAA, 0xAA, 0x03, 0, 0, 0};
constexpr u64 kPnMax = 0xFFFFFFFFFFFFull;

// What the station should hold: key 0 is the pairwise one, 1..3 the group keys.
struct Key
{
    bool valid;
    WNetifCipher cipher;
    u8 bytes[16];
    u64 floor; // highest packet number accepted (or named by the Key RSC)
};
struct Sealed
{
    std::vector<u8> frame;
    std::vector<u8> payload;
    Key key; // as it was when the frame was sealed
    u8 id;
    u64 pn;
    bool to_us;
};
struct Link
{
    WNetifCtx* ctx;
    Key keys[4];
    u8 group_id;
    Sealed last;
    u64 frames;
    u64 replays;
    u64 failures;
};
Link g_link;

void BindLink(WNetifCipher cipher)
{
    g_link = Link{};
    g_link.ctx = WNetifBind(g_dev, 0, kSta, kAp, kTk, cipher);
    Must(g_link.ctx != nullptr);
    g_link.keys[0] = Key{true, cipher, {}, 0};
    std::memcpy(g_link.keys[0].bytes, kTk, sizeof kTk);
}

void InstallGroupKey(const std::vector<u8>& v)
{
    if (g_link.ctx == nullptr)
        BindLink(WNetifCipher::Ccmp128);
    fuzzin::Cursor cur{v.data(), v.size()};
    const u8 id = cur.U8();
    Key k{true, (cur.U8() & 1u) != 0 ? WNetifCipher::Gcmp128 : WNetifCipher::Ccmp128, {}, 0};
    u8 rsc[8];
    for (u8& b : rsc)
        b = cur.U8();
    for (u32 i = 0; i < 6; ++i)
        k.floor |= static_cast<u64>(rsc[i]) << (8u * i);
    std::memset(k.bytes, cur.U8(), sizeof k.bytes);
    const bool ok = WNetifInstallGroupKey(g_link.ctx, id, k.bytes, k.cipher, rsc).has_value();
    FUZZ_ASSERT(ok == (id >= 1 && id <= 3));
    if (!ok)
        return;
    // A key that is held already keeps its floor and works under one ID only.
    for (u32 i = 1; i < 4; ++i)
    {
        Key& held = g_link.keys[i];
        if (!held.valid || std::memcmp(held.bytes, k.bytes, sizeof k.bytes) != 0)
            continue;
        k.floor = held.floor > k.floor ? held.floor : k.floor;
        held.valid = false;
    }
    g_link.keys[id] = k;
    g_link.group_id = id;
}

// Delivers `s` and compares what the station did with what it had to do.
void Expect(const Sealed& s)
{
    Key& k = g_link.keys[s.id];
    const usize n = s.payload.size();
    const bool opens =
        k.valid && k.cipher == s.key.cipher && std::memcmp(k.bytes, s.key.bytes, 16) == 0 && s.to_us == (s.id == 0);
    const bool msdu = n >= kWNetifSnapBytes && n - kWNetifSnapBytes + kWNetifEthHdr <= kWNetifMaxFrame &&
                      std::memcmp(s.payload.data(), kSnap, sizeof kSnap) == 0;
    const u32 before = net::g_deliveries;
    (void)WNetifInjectDecrypted(g_link.ctx, s.frame.data(), static_cast<u32>(s.frame.size()));
    if (!opens || !msdu)
        ++g_link.failures;
    else if (s.pn <= k.floor)
        ++g_link.replays;
    else
    {
        ++g_link.frames;
        k.floor = s.pn;
        std::vector<u8> eth(s.to_us ? kSta : kBroadcast, (s.to_us ? kSta : kBroadcast) + 6);
        eth.insert(eth.end(), kAp, kAp + 6);
        eth.insert(eth.end(), s.payload.begin() + sizeof kSnap, s.payload.end());
        FUZZ_ASSERT(net::g_deliveries == before + 1 && net::g_delivered == eth);
    }
    FUZZ_ASSERT(g_link.ctx->rx_frames == g_link.frames && net::g_deliveries - before <= 1);
    FUZZ_ASSERT(g_link.ctx->rx_replays == g_link.replays);
    FUZZ_ASSERT(g_link.ctx->rx_auth_fail == g_link.failures);
}

void DataFrame(u8 op, const std::vector<u8>& payload)
{
    const WNetifCipher cipher = (op & 0x08u) != 0 ? WNetifCipher::Gcmp128 : WNetifCipher::Ccmp128;
    const bool group = (op & 0x20u) != 0;
    if (g_link.ctx == nullptr || (!group && g_link.keys[0].cipher != cipher))
        BindLink(cipher);
    if (!group && (op & 0x10u) != 0)
    {
        (void)WNetifInjectDecrypted(g_link.ctx, payload.data(), static_cast<u32>(payload.size()));
        // Null is refused before it is counted.
        g_link.failures += payload.data() != nullptr;
        FUZZ_ASSERT(g_link.ctx->rx_auth_fail == g_link.failures && g_link.ctx->rx_frames == g_link.frames);
        return;
    }
    const u8 number = op >> 6u;
    if (number == 3)
    {
        if (!g_link.last.frame.empty())
            Expect(g_link.last);
        return;
    }
    Sealed s{};
    s.payload = payload;
    s.id = group ? g_link.group_id : u8(0);
    s.to_us = !group || (op & 0x10u) != 0;
    s.key = g_link.keys[s.id];
    s.pn = number == 0 ? s.key.floor + 1 : number == 1 ? s.key.floor : kPnMax;
    if ((group && s.id == 0) || s.pn == 0 || s.pn > kPnMax)
        return; // no group key yet, or no such packet number
    s.frame = {0x08, 0x42, 0, 0};
    const u8* a1 = s.to_us ? kSta : kBroadcast;
    s.frame.insert(s.frame.end(), a1, a1 + 6);
    s.frame.insert(s.frame.end(), kAp, kAp + 6);
    s.frame.insert(s.frame.end(), kAp, kAp + 6);
    s.frame.insert(s.frame.end(), {0, 0});
    std::vector<u8> body(payload.size() + 64);
    u32 n = 0;
    const u8* hdr = s.frame.data();
    const u8 none = 0;
    const u8* pt = payload.empty() ? &none : payload.data(); // GcmpProtect takes no null, not even for 0 bytes
    const u32 plen = static_cast<u32>(payload.size());
    const u32 cap = static_cast<u32>(body.size());
    Must(s.key.cipher == WNetifCipher::Ccmp128
             ? CcmpProtect(s.key.bytes, hdr, 24, s.pn, pt, plen, body.data(), cap, &n).has_value()
             : GcmpProtect(s.key.bytes, hdr + 10, s.pn, hdr, 24, pt, plen, body.data(), cap, &n).has_value());
    body[3] = static_cast<u8>(body[3] | (s.id << 6u)); // Key ID
    s.frame.insert(s.frame.end(), body.begin(), body.begin() + n);
    s.frame.shrink_to_fit();
    Expect(s);
    g_link.last = std::move(s);
}

void ElementParsers(const std::vector<u8>& p)
{
    const u32 n = static_cast<u32>(p.size());
    u16 caps = 0;
    (void)MlmeRsnIeCapabilities(p.data(), n, &caps);
    u8 pmkid[kEapolPmkidBytes];
    (void)EapolExtractPmkidKde(p.data(), n, pmkid);
    MlmeParsedSaeAuth auth{};
    if (MlmeParseAuthSaeFrame(p.data(), n, &auth).has_value())
    {
        fuzzin::Touch(auth.auth_body, auth.auth_body_len);
        FUZZ_ASSERT(auth.commit.anti_clogging_token_len <= sizeof auth.commit.anti_clogging_token);
    }
    SaeCommitFrame commit{};
    if (SaeDecodeCommit(p.data(), n, &commit).has_value())
        FUZZ_ASSERT(commit.anti_clogging_token_len <= sizeof commit.anti_clogging_token);
    SaeConfirmFrame confirm{};
    (void)SaeDecodeConfirm(p.data(), n, &confirm);
}

void CheckDevice()
{
    FUZZ_ASSERT(g_dev->scan_result_count <= kWdevMaxScanResults);
    FUZZ_ASSERT(g_dev->connected_ssid_len <= kSsidMaxBytes);
    FUZZ_ASSERT(g_dev->active_rsn_ie_len <= sizeof g_dev->active_rsn_ie);
    FUZZ_ASSERT(g_dev->bss_rsn_ie_len <= sizeof g_dev->bss_rsn_ie && g_dev->bss_rsnxe_len <= sizeof g_dev->bss_rsnxe);
    FUZZ_ASSERT(g_dev->fw.gtk_len <= kGtkMaxBytes);
    FUZZ_ASSERT(g_dev->sae.anti_clogging_token_len <= sizeof g_dev->sae.anti_clogging_token);
    FUZZ_ASSERT(g_dev->sa_query_trans_count <= kWdevSaQueryMaxTransIds);
    for (u32 i = 0; i < g_dev->scan_result_count; ++i)
        FUZZ_ASSERT(strnlen(g_dev->scan_results[i].ssid, sizeof g_dev->scan_results[i].ssid) <= kSsidMaxBytes);
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    MlmeSetClockForTest(&NowMs);
    BuildStartStates();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1 || size > 4096)
        return 0;
    ResetWorld();
    g_link = Link{}; // the first data frame binds the interface
    *g_dev = g_start[data[0] % kStartCount];
    fuzzin::Cursor cur{data + 1, size - 1};
    for (u32 step = 0; step < 24 && cur.n >= 3; ++step)
    {
        const u8 op = cur.U8();
        const u8* p = nullptr;
        const usize n = cur.Take(cur.U16(), &p);
        // Exact-size heap copy so a 1-byte over-read hits the ASan redzone.
        std::vector<u8> v(p, p + n);
        switch (op & 7u)
        {
        case 0:
            (void)WirelessDeliverBeacon(g_dev, Rx(v));
            break;
        case 1:
            if ((op & 0x08u) != 0 && v.size() >= 24)
            {
                std::memcpy(v.data() + 4, kSta, 6);
                std::memcpy(v.data() + 10, kAp, 6);
                std::memcpy(v.data() + 16, kAp, 6);
            }
            (void)WirelessDeliverMgmt(g_dev, Rx(v, (op & 0x10u) != 0));
            break;
        case 2:
            (void)WirelessDeliverEapol(g_dev, Rx(v));
            break;
        case 3:
        {
            const bool m3 = (op & 0x08u) != 0;
            if (m3 && (op & 0x10u) != 0)
                PrependApElements(g_dev->fw, &v);
            std::vector<u8> f = Handshake(g_dev->fw, v, m3);
            if ((op & 0x20u) != 0)
                f[kEapolHdrBytes + 77u] ^= 1u;
            (void)WirelessDeliverEapol(g_dev, Rx(f));
            break;
        }
        case 4:
            g_now_ms += n >= 2 ? static_cast<u64>(p[0] | (p[1] << 8)) : 10u;
            MlmeServiceTimers(g_dev, g_now_ms);
            break;
        case 5:
            // Only without a protection-verifying driver: that path never does
            // SAE, whose password derivation would dominate the run.
            if (!g_dev->ops.verifies_mgmt_protection && g_dev->scan_result_count != 0)
            {
                MlmeConnectRequest req{};
                const BeaconParsed& b = g_dev->scan_results[(op >> 3u) % g_dev->scan_result_count];
                req.ssid_len = static_cast<u8>(strnlen(b.ssid, kSsidMaxBytes));
                std::memcpy(req.ssid, b.ssid, req.ssid_len);
                if (n != 0)
                    std::strcpy(req.passphrase, kPass);
                (void)MlmeConnect(g_dev, req);
            }
            break;
        case 6:
            DataFrame(op, v);
            break;
        default:
            if ((op & 0x08u) != 0)
                InstallGroupKey(v);
            else
                ElementParsers(v);
            break;
        }
        CheckDevice();
    }
    return 0;
}
