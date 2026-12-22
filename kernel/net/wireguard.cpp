#include "net/wireguard.h"

#include "arch/x86_64/serial.h"
#include "crypto/blake2s.h"
#include "crypto/chacha20_poly1305.h"
#include "crypto/wipe.h"
#include "crypto/x25519.h"
#include "debug/probes.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "util/compiler.h"
#include "util/random.h"

namespace duetos::net::wireguard
{

namespace
{

// WireGuard protocol domain-separation strings (Donenfeld NDSS 2017 §5.4).
inline constexpr char kConstruction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
inline constexpr u64 kConstructionLen = sizeof(kConstruction) - 1;
inline constexpr char kIdentifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
inline constexpr u64 kIdentifierLen = sizeof(kIdentifier) - 1;
inline constexpr u8 kLabelMac1[8] = {'m', 'a', 'c', '1', '-', '-', '-', '-'};
inline constexpr u8 kLabelCookie[8] = {'c', 'o', 'o', 'k', 'i', 'e', '-', '-'};

inline u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline u64 LoadLe64(const u8* p)
{
    return static_cast<u64>(LoadLe32(p)) | (static_cast<u64>(LoadLe32(p + 4)) << 32);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

inline void StoreLe64(u8* p, u64 v)
{
    StoreLe32(p, static_cast<u32>(v & 0xFFFFFFFFu));
    StoreLe32(p + 4, static_cast<u32>((v >> 32) & 0xFFFFFFFFu));
}

inline void CopyBytes(u8* dst, const u8* src, u64 len)
{
    for (u64 i = 0; i < len; ++i)
        dst[i] = src[i];
}

inline void ZeroBytes(u8* dst, u64 len)
{
    for (u64 i = 0; i < len; ++i)
        dst[i] = 0;
}

inline u32 Ipv4ToHost(Ipv4Address a)
{
    return (static_cast<u32>(a.octets[0]) << 24) | (static_cast<u32>(a.octets[1]) << 16) |
           (static_cast<u32>(a.octets[2]) << 8) | static_cast<u32>(a.octets[3]);
}

DUETOS_NO_SANITIZE_WRAP inline u32 Ipv4Mask(u8 prefix_len)
{
    if (prefix_len == 0)
        return 0u;
    if (prefix_len >= 32u)
        return 0xFFFFFFFFu;
    return 0xFFFFFFFFu << (32u - prefix_len);
}

bool Ipv4PrefixMatch(Ipv4Address prefix, u8 prefix_len, Ipv4Address addr)
{
    if (prefix_len > 32u)
        return false;
    const u32 mask = Ipv4Mask(prefix_len);
    return (Ipv4ToHost(prefix) & mask) == (Ipv4ToHost(addr) & mask);
}

bool Ipv6PrefixMatchLocal(const Ipv6Address& prefix, u8 prefix_len, const Ipv6Address& addr)
{
    if (prefix_len > 128u)
        return false;
    const u32 full_bytes = static_cast<u32>(prefix_len) / 8u;
    const u32 rem_bits = static_cast<u32>(prefix_len) % 8u;
    for (u32 i = 0; i < full_bytes; ++i)
    {
        if (prefix.octets[i] != addr.octets[i])
            return false;
    }
    if (rem_bits != 0u)
    {
        const u8 mask = static_cast<u8>(0xFFu << (8u - rem_bits));
        if ((prefix.octets[full_bytes] & mask) != (addr.octets[full_bytes] & mask))
            return false;
    }
    return true;
}

void MixHash(u8 hash[kWgKeyBytes], const u8* data, u64 len)
{
    crypto::Blake2sCtx ctx{};
    (void)crypto::Blake2sInit(ctx, kWgKeyBytes);
    crypto::Blake2sUpdate(ctx, hash, kWgKeyBytes);
    if (data != nullptr && len > 0)
        crypto::Blake2sUpdate(ctx, data, len);
    crypto::Blake2sFinal(ctx, hash);
}

void InitialNoiseState(u8 ck[kWgKeyBytes], u8 hash[kWgKeyBytes])
{
    (void)crypto::Blake2sHash(reinterpret_cast<const u8*>(kConstruction), kConstructionLen, ck, kWgKeyBytes);
    CopyBytes(hash, ck, kWgKeyBytes);
    MixHash(hash, reinterpret_cast<const u8*>(kIdentifier), kIdentifierLen);
}

void DeriveLabelKey(const u8 label[8], const u8 pubkey[kWgKeyBytes], u8 out_key[kWgKeyBytes])
{
    crypto::Blake2sCtx ctx{};
    (void)crypto::Blake2sInit(ctx, kWgKeyBytes);
    crypto::Blake2sUpdate(ctx, label, 8u);
    crypto::Blake2sUpdate(ctx, pubkey, kWgKeyBytes);
    crypto::Blake2sFinal(ctx, out_key);
}

void ComputeMac1(const u8 peer_pub[kWgKeyBytes], const u8* msg, u64 msg_prefix_len, u8 mac1_out[kWgMacBytes])
{
    u8 mac1_key[kWgKeyBytes];
    crypto::ScopeWipe wipe_k{mac1_key, sizeof(mac1_key)};
    DeriveLabelKey(kLabelMac1, peer_pub, mac1_key);
    (void)crypto::Blake2sMac(mac1_key, kWgKeyBytes, msg, msg_prefix_len, mac1_out, kWgMacBytes);
}

void ComputeCookieForEndpoint(const u8 cookie_secret[kWgKeyBytes], Ipv4Address src_ip, u16 src_port,
                              u8 cookie_out[kWgCookieBytes])
{
    u8 ep[6];
    ep[0] = src_ip.octets[0];
    ep[1] = src_ip.octets[1];
    ep[2] = src_ip.octets[2];
    ep[3] = src_ip.octets[3];
    ep[4] = static_cast<u8>(src_port & 0xFFu);
    ep[5] = static_cast<u8>((src_port >> 8) & 0xFFu);
    (void)crypto::Blake2sMac(cookie_secret, kWgKeyBytes, ep, sizeof(ep), cookie_out, kWgCookieBytes);
}

void MakeCounterNonce(u64 counter, u8 nonce[crypto::kChaCha20NonceBytes])
{
    nonce[0] = 0;
    nonce[1] = 0;
    nonce[2] = 0;
    nonce[3] = 0;
    StoreLe64(nonce + 4, counter);
}

struct AllowedIp
{
    bool active;
    bool is_ipv6;
    u8 prefix_len;
    Ipv4Address addr4;
    Ipv6Address addr6;
};

struct HandshakeState
{
    bool valid;
    bool is_initiator;
    u32 local_index;
    u32 remote_index;
    u8 ephemeral_priv[kWgKeyBytes];
    u8 remote_ephemeral[kWgKeyBytes];
    u8 chaining_key[kWgKeyBytes];
    u8 hash[kWgKeyBytes];
    u64 created_ticks;
};

struct Keypair
{
    bool valid;
    bool is_initiator;
    u32 local_index;
    u32 remote_index;
    u8 send_key[kWgKeyBytes];
    u8 recv_key[kWgKeyBytes];
    u64 tx_counter;
    ReplayWindow rx_window;
    u64 created_ticks;
    u64 last_tx_ticks;
    u64 last_rx_ticks;
};

struct Peer
{
    bool active;
    u8 public_key[kWgKeyBytes];
    u8 preshared_key[kWgKeyBytes];
    Ipv4Address endpoint_ip;
    u16 endpoint_port;

    AllowedIp allowed_ips[kWgMaxAllowedIpsPerPeer];

    u8 last_handshake_tai64n[kWgTimestampBytes];
    bool has_last_tai64n;

    u8 cookie[kWgCookieBytes];
    bool cookie_valid;
    u64 cookie_expires_ticks;

    u8 last_mac1_sent[kWgMacBytes];
    bool has_last_mac1_sent;

    HandshakeState hs;
    Keypair current;
    Keypair previous;
    Keypair next;

    bool needs_rekey;
    u32 tai64n_sub_counter;
};

struct Interface
{
    bool active;
    u16 listen_port;
    bool under_load;
    u32 generation; ///< unique per CreateInterface; 0 while inactive
    u32 next_sender_index;
    u8 private_key[kWgKeyBytes];
    u8 public_key[kWgKeyBytes];
    u8 cookie_secret[kWgKeyBytes];
    u64 cookie_secret_ticks;
    bool cookie_secret_valid; ///< false until a secret was drawn from a seeded pool: no cookie is made or accepted
    Peer peers[kWgMaxPeersPerInterface];
};

constinit Interface g_ifaces[kWgMaxInterfaces] = {};
constinit WgStats g_stats = {};
constinit u32 g_next_generation = 0; // guarded by g_wg_lock
constinit sync::SpinLock g_wg_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

// Last tick an initiation left through the datagram seam, per peer (0 = never).
// Relaxed atomics: a racing double-send is harmless; this only bounds the rate.
constinit u64 g_last_init_tick[kWgMaxInterfaces][kWgMaxPeersPerInterface] = {};

void ClearInitTicks(u32 iface_id)
{
    for (u32 p = 0; p < kWgMaxPeersPerInterface; ++p)
    {
        __atomic_store_n(&g_last_init_tick[iface_id][p], 0ULL, __ATOMIC_RELAXED);
    }
}

void WipeHandshake(HandshakeState& hs)
{
    crypto::VolatileZero(&hs, sizeof(hs));
}

void WipeKeypair(Keypair& kp)
{
    crypto::VolatileZero(&kp, sizeof(kp));
}

void WipePeer(Peer& p)
{
    crypto::VolatileZero(&p, sizeof(p));
}

void WipeInterface(Interface& iface)
{
    crypto::VolatileZero(&iface, sizeof(iface));
}

u32 AllocSenderIndexLocked(Interface& iface)
{
    u32 idx = iface.next_sender_index;
    if (idx == 0)
        idx = 1;
    iface.next_sender_index = (idx + 1u == 0) ? 1u : (idx + 1u);
    return idx;
}

i32 LookupAllowedIp4Locked(const Interface& iface, Ipv4Address addr)
{
    i32 best_peer = -1;
    i32 best_prefix = -1;
    for (u32 p = 0; p < kWgMaxPeersPerInterface; ++p)
    {
        if (!iface.peers[p].active)
            continue;
        for (u32 a = 0; a < kWgMaxAllowedIpsPerPeer; ++a)
        {
            const AllowedIp& rule = iface.peers[p].allowed_ips[a];
            if (!rule.active || rule.is_ipv6)
                continue;
            if (Ipv4PrefixMatch(rule.addr4, rule.prefix_len, addr))
            {
                if (static_cast<i32>(rule.prefix_len) > best_prefix)
                {
                    best_prefix = static_cast<i32>(rule.prefix_len);
                    best_peer = static_cast<i32>(p);
                }
            }
        }
    }
    return best_peer;
}

i32 LookupAllowedIp6Locked(const Interface& iface, const Ipv6Address& addr)
{
    i32 best_peer = -1;
    i32 best_prefix = -1;
    for (u32 p = 0; p < kWgMaxPeersPerInterface; ++p)
    {
        if (!iface.peers[p].active)
            continue;
        for (u32 a = 0; a < kWgMaxAllowedIpsPerPeer; ++a)
        {
            const AllowedIp& rule = iface.peers[p].allowed_ips[a];
            if (!rule.active || !rule.is_ipv6)
                continue;
            if (Ipv6PrefixMatchLocal(rule.addr6, rule.prefix_len, addr))
            {
                if (static_cast<i32>(rule.prefix_len) > best_prefix)
                {
                    best_prefix = static_cast<i32>(rule.prefix_len);
                    best_peer = static_cast<i32>(p);
                }
            }
        }
    }
    return best_peer;
}

bool KeypairExpired(const Keypair& kp, u64 now_ticks)
{
    if (!kp.valid)
        return true;
    if (now_ticks >= kp.created_ticks && (now_ticks - kp.created_ticks) >= kRejectAfterTimeTicks)
        return true;
    return false;
}

WgStatus DecryptTransportLocked(Interface& iface, const u8* pkt, u64 pkt_len, u64 now_ticks, bool check_allowed_ips,
                                u8* out_pt, u64 out_cap, u64* out_pt_len, u32* out_peer_idx)
{
    if (pkt == nullptr || out_pt_len == nullptr)
        return WgStatus::InvalidArg;
    if (pkt_len < kWgMsgTransportHeaderBytes + kWgTagBytes)
        return WgStatus::InvalidArg;
    if (pkt[0] != kWgMsgTransport || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0)
        return WgStatus::InvalidArg;

    const u32 receiver_index = LoadLe32(pkt + 4);
    const u64 counter = LoadLe64(pkt + 8);
    const u64 ct_len = pkt_len - kWgMsgTransportHeaderBytes - kWgTagBytes;
    if (ct_len > out_cap)
        return WgStatus::BufferTooSmall;
    if (ct_len > 0 && out_pt == nullptr)
        return WgStatus::InvalidArg;

    // Locate peer and matching keypair (current, previous, or unconfirmed next).
    u32 found_peer = kWgMaxPeersPerInterface;
    u32 kp_slot = 0; // 0 = current, 1 = previous, 2 = next
    for (u32 p = 0; p < kWgMaxPeersPerInterface; ++p)
    {
        Peer& peer = iface.peers[p];
        if (!peer.active)
            continue;
        if (peer.current.valid && peer.current.local_index == receiver_index)
        {
            found_peer = p;
            kp_slot = 0;
            break;
        }
        if (peer.previous.valid && peer.previous.local_index == receiver_index)
        {
            found_peer = p;
            kp_slot = 1;
            break;
        }
        if (peer.next.valid && peer.next.local_index == receiver_index)
        {
            found_peer = p;
            kp_slot = 2;
            break;
        }
    }
    if (found_peer == kWgMaxPeersPerInterface)
        return WgStatus::NotFound;

    Peer& peer = iface.peers[found_peer];
    Keypair* kp = (kp_slot == 0) ? &peer.current : ((kp_slot == 1) ? &peer.previous : &peer.next);
    if (KeypairExpired(*kp, now_ticks))
        return WgStatus::KeyExpired;

    if (!ReplayWindowCheck(kp->rx_window, counter))
    {
        ++g_stats.replay_drops;
        return WgStatus::ReplayRejected;
    }

    u8 nonce[crypto::kChaCha20NonceBytes];
    crypto::ScopeWipe wipe_nonce{nonce, sizeof(nonce)};
    MakeCounterNonce(counter, nonce);

    const u8* ct = pkt + kWgMsgTransportHeaderBytes;
    const u8* tag = ct + ct_len;
    if (!crypto::ChaCha20Poly1305Open(kp->recv_key, nonce, nullptr, 0, ct, ct_len, tag, out_pt))
    {
        ++g_stats.auth_failures;
        return WgStatus::DecryptFailed;
    }

    // Authenticated — commit replay window immediately.
    if (!ReplayWindowAccept(kp->rx_window, counter))
    {
        ++g_stats.replay_drops;
        return WgStatus::ReplayRejected;
    }
    kp->last_rx_ticks = now_ticks;

    // Responder session confirmation (WireGuard §6.1): first authenticated
    // transport packet on `next` promotes `next -> current` and shifts
    // `current -> previous`.
    if (kp_slot == 2)
    {
        WipeKeypair(peer.previous);
        peer.previous = peer.current;
        peer.current = peer.next;
        WipeKeypair(peer.next);
    }

    if (check_allowed_ips && ct_len > 0)
    {
        const u8 version = static_cast<u8>(out_pt[0] >> 4);
        if (version == 4u)
        {
            if (ct_len < 20u)
            {
                ++g_stats.allowed_ip_drops;
                return WgStatus::AllowedIpRejected;
            }
            const Ipv4Address src_ip = {{out_pt[12], out_pt[13], out_pt[14], out_pt[15]}};
            if (LookupAllowedIp4Locked(iface, src_ip) != static_cast<i32>(found_peer))
            {
                ++g_stats.allowed_ip_drops;
                return WgStatus::AllowedIpRejected;
            }
        }
        else if (version == 6u)
        {
            if (ct_len < 40u)
            {
                ++g_stats.allowed_ip_drops;
                return WgStatus::AllowedIpRejected;
            }
            Ipv6Address src_ip6{};
            for (u32 i = 0; i < 16u; ++i)
                src_ip6.octets[i] = out_pt[8u + i];
            if (LookupAllowedIp6Locked(iface, src_ip6) != static_cast<i32>(found_peer))
            {
                ++g_stats.allowed_ip_drops;
                return WgStatus::AllowedIpRejected;
            }
        }
        else
        {
            ++g_stats.allowed_ip_drops;
            return WgStatus::AllowedIpRejected;
        }
    }

    ++g_stats.transport_rx;
    *out_pt_len = ct_len;
    if (out_peer_idx != nullptr)
        *out_peer_idx = found_peer;
    return WgStatus::Ok;
}

} // namespace

void ReplayWindowReset(ReplayWindow& w)
{
    w.top = 0;
    w.bitmap = 0;
    w.initialized = false;
}

bool ReplayWindowCheck(const ReplayWindow& w, u64 counter)
{
    if (counter >= kRejectAfterMessages)
        return false;
    if (!w.initialized)
        return true;
    if (counter > w.top)
        return true;
    const u64 diff = w.top - counter;
    if (diff >= 64ULL)
        return false;
    return (w.bitmap & (1ULL << diff)) == 0ULL;
}

bool ReplayWindowAccept(ReplayWindow& w, u64 counter)
{
    if (!ReplayWindowCheck(w, counter))
        return false;
    if (!w.initialized)
    {
        w.initialized = true;
        w.top = counter;
        w.bitmap = 1ULL;
        return true;
    }
    if (counter > w.top)
    {
        const u64 shift = counter - w.top;
        if (shift >= 64ULL)
            w.bitmap = 1ULL;
        else
            w.bitmap = (w.bitmap << shift) | 1ULL;
        w.top = counter;
    }
    else
    {
        const u64 diff = w.top - counter;
        w.bitmap |= (1ULL << diff);
    }
    return true;
}

void Tai64nNow(u64 now_ticks, u32 sub_counter, u8 out[kWgTimestampBytes])
{
    // TAI64 epoch offset (2^62) + synthetic Unix base + kernel ticks (100 Hz).
    const u64 secs = 0x4000000000000000ULL + 1700000000ULL + (now_ticks / 100ULL);
    const u32 nsec = static_cast<u32>((now_ticks % 100ULL) * 10'000'000ULL + (sub_counter % 10'000'000u));
    out[0] = static_cast<u8>((secs >> 56) & 0xFFu);
    out[1] = static_cast<u8>((secs >> 48) & 0xFFu);
    out[2] = static_cast<u8>((secs >> 40) & 0xFFu);
    out[3] = static_cast<u8>((secs >> 32) & 0xFFu);
    out[4] = static_cast<u8>((secs >> 24) & 0xFFu);
    out[5] = static_cast<u8>((secs >> 16) & 0xFFu);
    out[6] = static_cast<u8>((secs >> 8) & 0xFFu);
    out[7] = static_cast<u8>(secs & 0xFFu);
    out[8] = static_cast<u8>((nsec >> 24) & 0xFFu);
    out[9] = static_cast<u8>((nsec >> 16) & 0xFFu);
    out[10] = static_cast<u8>((nsec >> 8) & 0xFFu);
    out[11] = static_cast<u8>(nsec & 0xFFu);
}

bool Tai64nGreater(const u8 a[kWgTimestampBytes], const u8 b[kWgTimestampBytes])
{
    for (u32 i = 0; i < kWgTimestampBytes; ++i)
    {
        if (a[i] != b[i])
            return a[i] > b[i];
    }
    return false;
}

void Init()
{
    Reset();
}

void Reset()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    for (u32 i = 0; i < kWgMaxInterfaces; ++i)
        WipeInterface(g_ifaces[i]);
    g_stats = WgStats{};
    for (u32 i = 0; i < kWgMaxInterfaces; ++i)
    {
        ClearInitTicks(i);
    }
    sync::SpinLockRelease(g_wg_lock, flags);
}

i32 CreateInterface(const u8 private_key[kWgKeyBytes], u16 listen_port)
{
    if (private_key == nullptr)
        return -1;
    if (crypto::ConstTimeIsZero(private_key, kWgKeyBytes))
        return -1;

    u8 pub[kWgKeyBytes];
    u8 cookie_sec[kWgKeyBytes];
    crypto::ScopeWipe wipe_sec{cookie_sec, sizeof(cookie_sec)};
    crypto::X25519Base(pub, private_key);
    // Without a seeded pool the interface starts with no cookie secret; TimerTick draws it later.
    const bool have_cookie_sec = core::RandomFillKeyBytes(cookie_sec, sizeof(cookie_sec));

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    i32 slot = -1;
    for (u32 i = 0; i < kWgMaxInterfaces; ++i)
    {
        if (!g_ifaces[i].active)
        {
            WipeInterface(g_ifaces[i]);
            g_ifaces[i].active = true;
            g_ifaces[i].listen_port = listen_port;
            g_ifaces[i].under_load = false;
            if (++g_next_generation == 0)
                g_next_generation = 1;
            g_ifaces[i].generation = g_next_generation;
            g_ifaces[i].next_sender_index = 1u + (i << 24);
            CopyBytes(g_ifaces[i].private_key, private_key, kWgKeyBytes);
            CopyBytes(g_ifaces[i].public_key, pub, kWgKeyBytes);
            if (have_cookie_sec)
                CopyBytes(g_ifaces[i].cookie_secret, cookie_sec, kWgKeyBytes);
            g_ifaces[i].cookie_secret_valid = have_cookie_sec;
            g_ifaces[i].cookie_secret_ticks = 0;
            slot = static_cast<i32>(i);
            break;
        }
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return slot;
}

bool DestroyInterface(u32 iface_id)
{
    if (iface_id >= kWgMaxInterfaces)
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const bool was_active = g_ifaces[iface_id].active;
    if (was_active)
    {
        WipeInterface(g_ifaces[iface_id]);
        ClearInitTicks(iface_id);
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return was_active;
}

bool GetInterfacePublicKey(u32 iface_id, u8 out_pub[kWgKeyBytes])
{
    if (iface_id >= kWgMaxInterfaces || out_pub == nullptr)
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const bool ok = g_ifaces[iface_id].active;
    if (ok)
        CopyBytes(out_pub, g_ifaces[iface_id].public_key, kWgKeyBytes);
    sync::SpinLockRelease(g_wg_lock, flags);
    return ok;
}

bool SetUnderLoad(u32 iface_id, bool under_load)
{
    if (iface_id >= kWgMaxInterfaces)
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const bool ok = g_ifaces[iface_id].active;
    if (ok)
        g_ifaces[iface_id].under_load = under_load;
    sync::SpinLockRelease(g_wg_lock, flags);
    return ok;
}

bool RotateCookieSecret(u32 iface_id, u64 now_ticks)
{
    if (iface_id >= kWgMaxInterfaces)
        return false;
    u8 fresh[kWgKeyBytes];
    crypto::ScopeWipe wipe_fresh{fresh, sizeof(fresh)};
    if (!core::RandomFillKeyBytes(fresh, sizeof(fresh)))
        return false;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const bool ok = g_ifaces[iface_id].active;
    if (ok)
    {
        CopyBytes(g_ifaces[iface_id].cookie_secret, fresh, kWgKeyBytes);
        g_ifaces[iface_id].cookie_secret_ticks = now_ticks;
        g_ifaces[iface_id].cookie_secret_valid = true;
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return ok;
}

i32 AddPeer(u32 iface_id, const u8 peer_public_key[kWgKeyBytes], const u8* preshared_key, Ipv4Address endpoint_ip,
            u16 endpoint_port)
{
    if (iface_id >= kWgMaxInterfaces || peer_public_key == nullptr)
        return -1;
    if (crypto::ConstTimeIsZero(peer_public_key, kWgKeyBytes))
        return -1;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    i32 slot = -1;
    if (g_ifaces[iface_id].active)
    {
        for (u32 i = 0; i < kWgMaxPeersPerInterface; ++i)
        {
            if (!g_ifaces[iface_id].peers[i].active)
            {
                Peer& p = g_ifaces[iface_id].peers[i];
                WipePeer(p);
                p.active = true;
                CopyBytes(p.public_key, peer_public_key, kWgKeyBytes);
                if (preshared_key != nullptr)
                    CopyBytes(p.preshared_key, preshared_key, kWgKeyBytes);
                p.endpoint_ip = endpoint_ip;
                p.endpoint_port = endpoint_port;
                slot = static_cast<i32>(i);
                break;
            }
        }
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return slot;
}

bool RemovePeer(u32 iface_id, u32 peer_idx)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface)
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const bool ok = g_ifaces[iface_id].active && g_ifaces[iface_id].peers[peer_idx].active;
    if (ok)
    {
        WipePeer(g_ifaces[iface_id].peers[peer_idx]);
        __atomic_store_n(&g_last_init_tick[iface_id][peer_idx], 0ULL, __ATOMIC_RELAXED);
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return ok;
}

bool AddAllowedIp4(u32 iface_id, u32 peer_idx, Ipv4Address prefix, u8 prefix_len)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface || prefix_len > 32u)
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    bool ok = false;
    if (g_ifaces[iface_id].active && g_ifaces[iface_id].peers[peer_idx].active)
    {
        Peer& p = g_ifaces[iface_id].peers[peer_idx];
        for (u32 i = 0; i < kWgMaxAllowedIpsPerPeer; ++i)
        {
            if (!p.allowed_ips[i].active)
            {
                p.allowed_ips[i].active = true;
                p.allowed_ips[i].is_ipv6 = false;
                p.allowed_ips[i].prefix_len = prefix_len;
                p.allowed_ips[i].addr4 = prefix;
                p.allowed_ips[i].addr6 = Ipv6Address{};
                ok = true;
                break;
            }
        }
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return ok;
}

bool AddAllowedIp6(u32 iface_id, u32 peer_idx, const Ipv6Address& prefix, u8 prefix_len)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface || prefix_len > 128u)
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    bool ok = false;
    if (g_ifaces[iface_id].active && g_ifaces[iface_id].peers[peer_idx].active)
    {
        Peer& p = g_ifaces[iface_id].peers[peer_idx];
        for (u32 i = 0; i < kWgMaxAllowedIpsPerPeer; ++i)
        {
            if (!p.allowed_ips[i].active)
            {
                p.allowed_ips[i].active = true;
                p.allowed_ips[i].is_ipv6 = true;
                p.allowed_ips[i].prefix_len = prefix_len;
                p.allowed_ips[i].addr4 = Ipv4Address{};
                p.allowed_ips[i].addr6 = prefix;
                ok = true;
                break;
            }
        }
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return ok;
}

i32 LookupAllowedIp4(u32 iface_id, Ipv4Address addr)
{
    if (iface_id >= kWgMaxInterfaces)
        return -1;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const i32 res = g_ifaces[iface_id].active ? LookupAllowedIp4Locked(g_ifaces[iface_id], addr) : -1;
    sync::SpinLockRelease(g_wg_lock, flags);
    return res;
}

u32 CopyAllowedIp4(u32 iface_id, WgAllowedIp4* out, u32 cap)
{
    if (iface_id >= kWgMaxInterfaces || (out == nullptr && cap != 0))
        return 0;
    u32 total = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    if (g_ifaces[iface_id].active)
    {
        for (u32 p = 0; p < kWgMaxPeersPerInterface; ++p)
        {
            if (!g_ifaces[iface_id].peers[p].active)
                continue;
            for (u32 a = 0; a < kWgMaxAllowedIpsPerPeer; ++a)
            {
                const AllowedIp& rule = g_ifaces[iface_id].peers[p].allowed_ips[a];
                if (!rule.active || rule.is_ipv6)
                    continue;
                if (total < cap)
                {
                    out[total].prefix = rule.addr4;
                    out[total].prefix_len = rule.prefix_len;
                }
                ++total;
            }
        }
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return total;
}

i32 LookupAllowedIp6(u32 iface_id, const Ipv6Address& addr)
{
    if (iface_id >= kWgMaxInterfaces)
        return -1;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const i32 res = g_ifaces[iface_id].active ? LookupAllowedIp6Locked(g_ifaces[iface_id], addr) : -1;
    sync::SpinLockRelease(g_wg_lock, flags);
    return res;
}

bool PeerAllowsIp4(u32 iface_id, u32 peer_idx, Ipv4Address addr)
{
    if (peer_idx >= kWgMaxPeersPerInterface)
        return false;
    return LookupAllowedIp4(iface_id, addr) == static_cast<i32>(peer_idx);
}

bool PeerAllowsIp6(u32 iface_id, u32 peer_idx, const Ipv6Address& addr)
{
    if (peer_idx >= kWgMaxPeersPerInterface)
        return false;
    return LookupAllowedIp6(iface_id, addr) == static_cast<i32>(peer_idx);
}

WgStatus CreateInitiation(u32 iface_id, u32 peer_idx, u64 now_ticks, u8 out_pkt[kWgMsgInitiationBytes],
                          const u8* opt_ephemeral_priv, const u8* opt_tai64n)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface || out_pkt == nullptr)
        return WgStatus::InvalidArg;

    u8 eph_priv[kWgKeyBytes];
    crypto::ScopeWipe wipe_eph{eph_priv, sizeof(eph_priv)};
    if (opt_ephemeral_priv != nullptr)
        CopyBytes(eph_priv, opt_ephemeral_priv, kWgKeyBytes);
    else if (!core::RandomFillKeyBytes(eph_priv, kWgKeyBytes))
        return WgStatus::NoEntropy;

    u8 eph_pub[kWgKeyBytes];
    crypto::X25519Base(eph_pub, eph_priv);

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    if (!g_ifaces[iface_id].active || !g_ifaces[iface_id].peers[peer_idx].active)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::NotFound;
    }

    Interface& iface = g_ifaces[iface_id];
    Peer& peer = iface.peers[peer_idx];

    u8 ck[kWgKeyBytes];
    u8 h[kWgKeyBytes];
    u8 dh[kWgKeyBytes];
    u8 aead_key[kWgKeyBytes];
    u8 tai64n[kWgTimestampBytes];
    crypto::ScopeWipe wipe_ck{ck, sizeof(ck)};
    crypto::ScopeWipe wipe_h{h, sizeof(h)};
    crypto::ScopeWipe wipe_dh{dh, sizeof(dh)};
    crypto::ScopeWipe wipe_ak{aead_key, sizeof(aead_key)};

    InitialNoiseState(ck, h);
    MixHash(h, peer.public_key, kWgKeyBytes);

    // Ephemeral key contribution.
    crypto::Blake2sKdf1(ck, eph_pub, kWgKeyBytes, ck);
    MixHash(h, eph_pub, kWgKeyBytes);

    // DH(E_i^priv, S_r^pub).
    crypto::X25519(dh, eph_priv, peer.public_key);
    if (crypto::ConstTimeIsZero(dh, kWgKeyBytes))
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::ZeroSharedSecret;
    }
    crypto::Blake2sKdf2(ck, dh, kWgKeyBytes, ck, aead_key);

    ZeroBytes(out_pkt, kWgMsgInitiationBytes);
    out_pkt[0] = kWgMsgInitiation;
    const u32 sender_index = AllocSenderIndexLocked(iface);
    StoreLe32(out_pkt + 4, sender_index);
    CopyBytes(out_pkt + 8, eph_pub, kWgKeyBytes);

    const u8 zero_nonce[crypto::kChaCha20NonceBytes] = {};
    // encrypted_static: 32 bytes ct + 16 bytes tag at out_pkt[40..87].
    (void)crypto::ChaCha20Poly1305Seal(aead_key, zero_nonce, h, kWgKeyBytes, iface.public_key, kWgKeyBytes,
                                       out_pkt + 40, out_pkt + 72);
    MixHash(h, out_pkt + 40, kWgKeyBytes + kWgTagBytes);

    // DH(S_i^priv, S_r^pub).
    crypto::X25519(dh, iface.private_key, peer.public_key);
    if (crypto::ConstTimeIsZero(dh, kWgKeyBytes))
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::ZeroSharedSecret;
    }
    crypto::Blake2sKdf2(ck, dh, kWgKeyBytes, ck, aead_key);

    if (opt_tai64n != nullptr)
    {
        CopyBytes(tai64n, opt_tai64n, kWgTimestampBytes);
    }
    else
    {
        ++peer.tai64n_sub_counter;
        Tai64nNow(now_ticks, peer.tai64n_sub_counter, tai64n);
    }

    // encrypted_timestamp: 12 bytes ct + 16 bytes tag at out_pkt[88..115].
    (void)crypto::ChaCha20Poly1305Seal(aead_key, zero_nonce, h, kWgKeyBytes, tai64n, kWgTimestampBytes, out_pkt + 88,
                                       out_pkt + 100);
    MixHash(h, out_pkt + 88, kWgTimestampBytes + kWgTagBytes);

    // MAC1 covers bytes [0..115].
    ComputeMac1(peer.public_key, out_pkt, 116u, out_pkt + 116);
    CopyBytes(peer.last_mac1_sent, out_pkt + 116, kWgMacBytes);
    peer.has_last_mac1_sent = true;

    // MAC2 covers bytes [0..131] when a fresh cookie is cached; otherwise zero.
    if (peer.cookie_valid && now_ticks < peer.cookie_expires_ticks)
    {
        (void)crypto::Blake2sMac(peer.cookie, kWgCookieBytes, out_pkt, 132u, out_pkt + 132, kWgMacBytes);
    }
    else
    {
        ZeroBytes(out_pkt + 132, kWgMacBytes);
    }

    // Store initiator handshake state.
    WipeHandshake(peer.hs);
    peer.hs.valid = true;
    peer.hs.is_initiator = true;
    peer.hs.local_index = sender_index;
    peer.hs.remote_index = 0;
    CopyBytes(peer.hs.ephemeral_priv, eph_priv, kWgKeyBytes);
    CopyBytes(peer.hs.chaining_key, ck, kWgKeyBytes);
    CopyBytes(peer.hs.hash, h, kWgKeyBytes);
    peer.hs.created_ticks = now_ticks;

    ++g_stats.handshakes_init_tx;
    sync::SpinLockRelease(g_wg_lock, flags);
    return WgStatus::Ok;
}

WgStatus ConsumeInitiation(u32 iface_id, const u8* pkt, u64 pkt_len, Ipv4Address src_ip, u16 src_port, u64 now_ticks,
                           u32* out_peer_idx)
{
    if (iface_id >= kWgMaxInterfaces || pkt == nullptr || pkt_len != kWgMsgInitiationBytes)
        return WgStatus::InvalidArg;
    if (pkt[0] != kWgMsgInitiation || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0)
        return WgStatus::InvalidArg;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    if (!g_ifaces[iface_id].active)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::NotFound;
    }

    Interface& iface = g_ifaces[iface_id];

    // 1. Verify MAC1.
    u8 expected_mac1[kWgMacBytes];
    ComputeMac1(iface.public_key, pkt, 116u, expected_mac1);
    if (!crypto::ConstTimeEqual(expected_mac1, pkt + 116, kWgMacBytes))
    {
        ++g_stats.auth_failures;
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::BadMac1;
    }

    // 2. If under load, verify MAC2 against per-endpoint cookie.
    if (iface.under_load)
    {
        if (!iface.cookie_secret_valid || crypto::ConstTimeIsZero(pkt + 132, kWgMacBytes))
        {
            sync::SpinLockRelease(g_wg_lock, flags);
            return WgStatus::CookieRequired;
        }
        u8 cookie[kWgCookieBytes];
        u8 expected_mac2[kWgMacBytes];
        crypto::ScopeWipe wipe_cookie{cookie, sizeof(cookie)};
        ComputeCookieForEndpoint(iface.cookie_secret, src_ip, src_port, cookie);
        (void)crypto::Blake2sMac(cookie, kWgCookieBytes, pkt, 132u, expected_mac2, kWgMacBytes);
        if (!crypto::ConstTimeEqual(expected_mac2, pkt + 132, kWgMacBytes))
        {
            ++g_stats.auth_failures;
            sync::SpinLockRelease(g_wg_lock, flags);
            return WgStatus::BadMac2;
        }
    }

    // 3. Reconstruct Noise state and decrypt initiator static public key.
    u8 ck[kWgKeyBytes];
    u8 h[kWgKeyBytes];
    u8 dh[kWgKeyBytes];
    u8 aead_key[kWgKeyBytes];
    u8 peer_static[kWgKeyBytes];
    u8 timestamp[kWgTimestampBytes];
    crypto::ScopeWipe wipe_ck{ck, sizeof(ck)};
    crypto::ScopeWipe wipe_h{h, sizeof(h)};
    crypto::ScopeWipe wipe_dh{dh, sizeof(dh)};
    crypto::ScopeWipe wipe_ak{aead_key, sizeof(aead_key)};

    const u32 sender_index = LoadLe32(pkt + 4);
    const u8* eph_pub = pkt + 8;

    InitialNoiseState(ck, h);
    MixHash(h, iface.public_key, kWgKeyBytes);
    crypto::Blake2sKdf1(ck, eph_pub, kWgKeyBytes, ck);
    MixHash(h, eph_pub, kWgKeyBytes);

    crypto::X25519(dh, iface.private_key, eph_pub);
    if (crypto::ConstTimeIsZero(dh, kWgKeyBytes))
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::ZeroSharedSecret;
    }
    crypto::Blake2sKdf2(ck, dh, kWgKeyBytes, ck, aead_key);

    const u8 zero_nonce[crypto::kChaCha20NonceBytes] = {};
    if (!crypto::ChaCha20Poly1305Open(aead_key, zero_nonce, h, kWgKeyBytes, pkt + 40, kWgKeyBytes, pkt + 72,
                                      peer_static))
    {
        ++g_stats.auth_failures;
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::DecryptFailed;
    }
    MixHash(h, pkt + 40, kWgKeyBytes + kWgTagBytes);

    // 4. Match decrypted static public key against registered peers.
    u32 found_peer = kWgMaxPeersPerInterface;
    for (u32 i = 0; i < kWgMaxPeersPerInterface; ++i)
    {
        if (iface.peers[i].active && crypto::ConstTimeEqual(iface.peers[i].public_key, peer_static, kWgKeyBytes))
        {
            found_peer = i;
            break;
        }
    }
    if (found_peer == kWgMaxPeersPerInterface)
    {
        ++g_stats.auth_failures;
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::NotFound;
    }

    // 5. Static-static DH + decrypt and validate TAI64N timestamp.
    crypto::X25519(dh, iface.private_key, peer_static);
    if (crypto::ConstTimeIsZero(dh, kWgKeyBytes))
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::ZeroSharedSecret;
    }
    crypto::Blake2sKdf2(ck, dh, kWgKeyBytes, ck, aead_key);

    if (!crypto::ChaCha20Poly1305Open(aead_key, zero_nonce, h, kWgKeyBytes, pkt + 88, kWgTimestampBytes, pkt + 100,
                                      timestamp))
    {
        ++g_stats.auth_failures;
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::DecryptFailed;
    }
    MixHash(h, pkt + 88, kWgTimestampBytes + kWgTagBytes);

    Peer& peer = iface.peers[found_peer];
    if (peer.has_last_tai64n && !Tai64nGreater(timestamp, peer.last_handshake_tai64n))
    {
        ++g_stats.replay_drops;
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::BadTimestamp;
    }

    CopyBytes(peer.last_handshake_tai64n, timestamp, kWgTimestampBytes);
    peer.has_last_tai64n = true;
    peer.endpoint_ip = src_ip;
    peer.endpoint_port = src_port;

    WipeHandshake(peer.hs);
    peer.hs.valid = true;
    peer.hs.is_initiator = false;
    peer.hs.local_index = 0;
    peer.hs.remote_index = sender_index;
    CopyBytes(peer.hs.remote_ephemeral, eph_pub, kWgKeyBytes);
    CopyBytes(peer.hs.chaining_key, ck, kWgKeyBytes);
    CopyBytes(peer.hs.hash, h, kWgKeyBytes);
    peer.hs.created_ticks = now_ticks;

    ++g_stats.handshakes_init_rx;
    if (out_peer_idx != nullptr)
        *out_peer_idx = found_peer;
    sync::SpinLockRelease(g_wg_lock, flags);
    return WgStatus::Ok;
}

WgStatus CreateResponse(u32 iface_id, u32 peer_idx, u64 now_ticks, u8 out_pkt[kWgMsgResponseBytes],
                        const u8* opt_ephemeral_priv)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface || out_pkt == nullptr)
        return WgStatus::InvalidArg;

    u8 eph_priv[kWgKeyBytes];
    crypto::ScopeWipe wipe_eph{eph_priv, sizeof(eph_priv)};
    if (opt_ephemeral_priv != nullptr)
        CopyBytes(eph_priv, opt_ephemeral_priv, kWgKeyBytes);
    else if (!core::RandomFillKeyBytes(eph_priv, kWgKeyBytes))
        return WgStatus::NoEntropy;

    u8 eph_pub[kWgKeyBytes];
    crypto::X25519Base(eph_pub, eph_priv);

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    if (!g_ifaces[iface_id].active || !g_ifaces[iface_id].peers[peer_idx].active)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::NotFound;
    }
    Interface& iface = g_ifaces[iface_id];
    Peer& peer = iface.peers[peer_idx];
    if (!peer.hs.valid || peer.hs.is_initiator)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::InvalidArg;
    }

    u8 ck[kWgKeyBytes];
    u8 h[kWgKeyBytes];
    u8 dh[kWgKeyBytes];
    u8 tau[kWgKeyBytes];
    u8 aead_key[kWgKeyBytes];
    u8 t_recv[kWgKeyBytes];
    u8 t_send[kWgKeyBytes];
    crypto::ScopeWipe wipe_ck{ck, sizeof(ck)};
    crypto::ScopeWipe wipe_h{h, sizeof(h)};
    crypto::ScopeWipe wipe_dh{dh, sizeof(dh)};
    crypto::ScopeWipe wipe_tau{tau, sizeof(tau)};
    crypto::ScopeWipe wipe_ak{aead_key, sizeof(aead_key)};
    crypto::ScopeWipe wipe_tr{t_recv, sizeof(t_recv)};
    crypto::ScopeWipe wipe_ts{t_send, sizeof(t_send)};

    CopyBytes(ck, peer.hs.chaining_key, kWgKeyBytes);
    CopyBytes(h, peer.hs.hash, kWgKeyBytes);

    // Ephemeral contribution.
    crypto::Blake2sKdf1(ck, eph_pub, kWgKeyBytes, ck);
    MixHash(h, eph_pub, kWgKeyBytes);

    // ee = X25519(E_r^priv, E_i^pub).
    crypto::X25519(dh, eph_priv, peer.hs.remote_ephemeral);
    if (crypto::ConstTimeIsZero(dh, kWgKeyBytes))
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::ZeroSharedSecret;
    }
    crypto::Blake2sKdf1(ck, dh, kWgKeyBytes, ck);

    // es = X25519(E_r^priv, S_i^pub).
    crypto::X25519(dh, eph_priv, peer.public_key);
    if (crypto::ConstTimeIsZero(dh, kWgKeyBytes))
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::ZeroSharedSecret;
    }
    crypto::Blake2sKdf1(ck, dh, kWgKeyBytes, ck);

    // PSK mixing: (ck, tau, k) = KDF3(ck, Q).
    crypto::Blake2sKdf3(ck, peer.preshared_key, kWgKeyBytes, ck, tau, aead_key);
    MixHash(h, tau, kWgKeyBytes);

    ZeroBytes(out_pkt, kWgMsgResponseBytes);
    out_pkt[0] = kWgMsgResponse;
    const u32 sender_index = AllocSenderIndexLocked(iface);
    const u32 receiver_index = peer.hs.remote_index;
    StoreLe32(out_pkt + 4, sender_index);
    StoreLe32(out_pkt + 8, receiver_index);
    CopyBytes(out_pkt + 12, eph_pub, kWgKeyBytes);

    // encrypted_nothing (0 bytes ct + 16 bytes tag) at out_pkt[44..59].
    const u8 zero_nonce[crypto::kChaCha20NonceBytes] = {};
    (void)crypto::ChaCha20Poly1305Seal(aead_key, zero_nonce, h, kWgKeyBytes, nullptr, 0, nullptr, out_pkt + 44);
    MixHash(h, out_pkt + 44, kWgTagBytes);

    // MAC1 covers bytes [0..59].
    ComputeMac1(peer.public_key, out_pkt, 60u, out_pkt + 60);
    CopyBytes(peer.last_mac1_sent, out_pkt + 60, kWgMacBytes);
    peer.has_last_mac1_sent = true;

    if (peer.cookie_valid && now_ticks < peer.cookie_expires_ticks)
    {
        (void)crypto::Blake2sMac(peer.cookie, kWgCookieBytes, out_pkt, 76u, out_pkt + 76, kWgMacBytes);
    }
    else
    {
        ZeroBytes(out_pkt + 76, kWgMacBytes);
    }

    // Derive transport keys: (T_i^send == T_r^recv, T_i^recv == T_r^send) = KDF2(ck, "").
    crypto::Blake2sKdf2(ck, nullptr, 0, t_recv, t_send);

    // Install into `next` awaiting initiator's first transport message confirmation.
    WipeKeypair(peer.next);
    peer.next.valid = true;
    peer.next.is_initiator = false;
    peer.next.local_index = sender_index;
    peer.next.remote_index = receiver_index;
    CopyBytes(peer.next.send_key, t_send, kWgKeyBytes);
    CopyBytes(peer.next.recv_key, t_recv, kWgKeyBytes);
    peer.next.tx_counter = 0;
    ReplayWindowReset(peer.next.rx_window);
    peer.next.created_ticks = now_ticks;
    peer.next.last_tx_ticks = now_ticks;
    peer.next.last_rx_ticks = now_ticks;
    peer.needs_rekey = false;

    WipeHandshake(peer.hs);
    ++g_stats.handshakes_resp_tx;
    sync::SpinLockRelease(g_wg_lock, flags);
    return WgStatus::Ok;
}

WgStatus ConsumeResponse(u32 iface_id, const u8* pkt, u64 pkt_len, Ipv4Address src_ip, u16 src_port, u64 now_ticks,
                         u32* out_peer_idx)
{
    if (iface_id >= kWgMaxInterfaces || pkt == nullptr || pkt_len != kWgMsgResponseBytes)
        return WgStatus::InvalidArg;
    if (pkt[0] != kWgMsgResponse || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0)
        return WgStatus::InvalidArg;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    if (!g_ifaces[iface_id].active)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::NotFound;
    }

    Interface& iface = g_ifaces[iface_id];

    // 1. Verify MAC1.
    u8 expected_mac1[kWgMacBytes];
    ComputeMac1(iface.public_key, pkt, 60u, expected_mac1);
    if (!crypto::ConstTimeEqual(expected_mac1, pkt + 60, kWgMacBytes))
    {
        ++g_stats.auth_failures;
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::BadMac1;
    }

    // 2. If under load, verify MAC2.
    if (iface.under_load)
    {
        if (!iface.cookie_secret_valid || crypto::ConstTimeIsZero(pkt + 76, kWgMacBytes))
        {
            sync::SpinLockRelease(g_wg_lock, flags);
            return WgStatus::CookieRequired;
        }
        u8 cookie[kWgCookieBytes];
        u8 expected_mac2[kWgMacBytes];
        crypto::ScopeWipe wipe_cookie{cookie, sizeof(cookie)};
        ComputeCookieForEndpoint(iface.cookie_secret, src_ip, src_port, cookie);
        (void)crypto::Blake2sMac(cookie, kWgCookieBytes, pkt, 76u, expected_mac2, kWgMacBytes);
        if (!crypto::ConstTimeEqual(expected_mac2, pkt + 76, kWgMacBytes))
        {
            ++g_stats.auth_failures;
            sync::SpinLockRelease(g_wg_lock, flags);
            return WgStatus::BadMac2;
        }
    }

    // 3. Match receiver_index to a pending initiator handshake.
    const u32 sender_index = LoadLe32(pkt + 4);
    const u32 receiver_index = LoadLe32(pkt + 8);
    const u8* eph_pub = pkt + 12;

    u32 found_peer = kWgMaxPeersPerInterface;
    for (u32 i = 0; i < kWgMaxPeersPerInterface; ++i)
    {
        Peer& p = iface.peers[i];
        if (p.active && p.hs.valid && p.hs.is_initiator && p.hs.local_index == receiver_index)
        {
            found_peer = i;
            break;
        }
    }
    if (found_peer == kWgMaxPeersPerInterface)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::NotFound;
    }

    Peer& peer = iface.peers[found_peer];

    u8 ck[kWgKeyBytes];
    u8 h[kWgKeyBytes];
    u8 dh[kWgKeyBytes];
    u8 tau[kWgKeyBytes];
    u8 aead_key[kWgKeyBytes];
    u8 t_send[kWgKeyBytes];
    u8 t_recv[kWgKeyBytes];
    crypto::ScopeWipe wipe_ck{ck, sizeof(ck)};
    crypto::ScopeWipe wipe_h{h, sizeof(h)};
    crypto::ScopeWipe wipe_dh{dh, sizeof(dh)};
    crypto::ScopeWipe wipe_tau{tau, sizeof(tau)};
    crypto::ScopeWipe wipe_ak{aead_key, sizeof(aead_key)};
    crypto::ScopeWipe wipe_ts{t_send, sizeof(t_send)};
    crypto::ScopeWipe wipe_tr{t_recv, sizeof(t_recv)};

    CopyBytes(ck, peer.hs.chaining_key, kWgKeyBytes);
    CopyBytes(h, peer.hs.hash, kWgKeyBytes);

    crypto::Blake2sKdf1(ck, eph_pub, kWgKeyBytes, ck);
    MixHash(h, eph_pub, kWgKeyBytes);

    // ee = X25519(E_i^priv, E_r^pub).
    crypto::X25519(dh, peer.hs.ephemeral_priv, eph_pub);
    if (crypto::ConstTimeIsZero(dh, kWgKeyBytes))
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::ZeroSharedSecret;
    }
    crypto::Blake2sKdf1(ck, dh, kWgKeyBytes, ck);

    // se = X25519(S_i^priv, E_r^pub).
    crypto::X25519(dh, iface.private_key, eph_pub);
    if (crypto::ConstTimeIsZero(dh, kWgKeyBytes))
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::ZeroSharedSecret;
    }
    crypto::Blake2sKdf1(ck, dh, kWgKeyBytes, ck);

    // PSK mixing.
    crypto::Blake2sKdf3(ck, peer.preshared_key, kWgKeyBytes, ck, tau, aead_key);
    MixHash(h, tau, kWgKeyBytes);

    const u8 zero_nonce[crypto::kChaCha20NonceBytes] = {};
    if (!crypto::ChaCha20Poly1305Open(aead_key, zero_nonce, h, kWgKeyBytes, nullptr, 0, pkt + 44, nullptr))
    {
        ++g_stats.auth_failures;
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::DecryptFailed;
    }

    // Derive transport keys: (T_i^send, T_i^recv) = KDF2(ck, "").
    crypto::Blake2sKdf2(ck, nullptr, 0, t_send, t_recv);

    // Rotate sessions: previous <- current, current <- new.
    WipeKeypair(peer.previous);
    peer.previous = peer.current;
    WipeKeypair(peer.current);
    peer.current.valid = true;
    peer.current.is_initiator = true;
    peer.current.local_index = receiver_index;
    peer.current.remote_index = sender_index;
    CopyBytes(peer.current.send_key, t_send, kWgKeyBytes);
    CopyBytes(peer.current.recv_key, t_recv, kWgKeyBytes);
    peer.current.tx_counter = 0;
    ReplayWindowReset(peer.current.rx_window);
    peer.current.created_ticks = now_ticks;
    peer.current.last_tx_ticks = now_ticks;
    peer.current.last_rx_ticks = now_ticks;
    peer.needs_rekey = false;
    peer.endpoint_ip = src_ip;
    peer.endpoint_port = src_port;

    WipeHandshake(peer.hs);
    ++g_stats.handshakes_resp_rx;
    if (out_peer_idx != nullptr)
        *out_peer_idx = found_peer;
    sync::SpinLockRelease(g_wg_lock, flags);
    return WgStatus::Ok;
}

WgStatus CreateCookieReply(u32 iface_id, const u8* trigger_pkt, u64 trigger_len, Ipv4Address src_ip, u16 src_port,
                           u64 now_ticks, u8 out_pkt[kWgMsgCookieReplyBytes], const u8* opt_nonce24)
{
    (void)now_ticks;
    if (iface_id >= kWgMaxInterfaces || trigger_pkt == nullptr || out_pkt == nullptr)
        return WgStatus::InvalidArg;

    u64 mac1_offset = 0;
    if (trigger_len == kWgMsgInitiationBytes && trigger_pkt[0] == kWgMsgInitiation)
        mac1_offset = 116u;
    else if (trigger_len == kWgMsgResponseBytes && trigger_pkt[0] == kWgMsgResponse)
        mac1_offset = 60u;
    else
        return WgStatus::InvalidArg;

    u8 nonce[kWgCookieNonceBytes];
    if (opt_nonce24 != nullptr)
        CopyBytes(nonce, opt_nonce24, kWgCookieNonceBytes);
    else if (!core::RandomFillKeyBytes(nonce, kWgCookieNonceBytes))
        return WgStatus::NoEntropy;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    if (!g_ifaces[iface_id].active)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::NotFound;
    }

    const Interface& iface = g_ifaces[iface_id];
    if (!iface.cookie_secret_valid)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::NoEntropy;
    }
    u8 cookie[kWgCookieBytes];
    u8 cookie_key[kWgKeyBytes];
    crypto::ScopeWipe wipe_cookie{cookie, sizeof(cookie)};
    crypto::ScopeWipe wipe_ckey{cookie_key, sizeof(cookie_key)};

    ComputeCookieForEndpoint(iface.cookie_secret, src_ip, src_port, cookie);
    DeriveLabelKey(kLabelCookie, iface.public_key, cookie_key);

    ZeroBytes(out_pkt, kWgMsgCookieReplyBytes);
    out_pkt[0] = kWgMsgCookieReply;
    // Receiver index echoes the triggering message's sender_index.
    StoreLe32(out_pkt + 4, LoadLe32(trigger_pkt + 4));
    CopyBytes(out_pkt + 8, nonce, kWgCookieNonceBytes);

    // Encrypt 16-byte cookie with XChaCha20-Poly1305 (AAD = triggering msg's mac1).
    (void)crypto::XChaCha20Poly1305Seal(cookie_key, nonce, trigger_pkt + mac1_offset, kWgMacBytes, cookie,
                                        kWgCookieBytes, out_pkt + 32, out_pkt + 48);

    ++g_stats.cookie_replies_tx;
    sync::SpinLockRelease(g_wg_lock, flags);
    return WgStatus::Ok;
}

WgStatus ConsumeCookieReply(u32 iface_id, u32 peer_idx, const u8* pkt, u64 pkt_len, u64 now_ticks)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface || pkt == nullptr ||
        pkt_len != kWgMsgCookieReplyBytes)
        return WgStatus::InvalidArg;
    if (pkt[0] != kWgMsgCookieReply || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0)
        return WgStatus::InvalidArg;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    if (!g_ifaces[iface_id].active || !g_ifaces[iface_id].peers[peer_idx].active)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::NotFound;
    }

    Peer& peer = g_ifaces[iface_id].peers[peer_idx];
    if (!peer.has_last_mac1_sent)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::InvalidArg;
    }

    u8 cookie_key[kWgKeyBytes];
    u8 decrypted_cookie[kWgCookieBytes];
    crypto::ScopeWipe wipe_ckey{cookie_key, sizeof(cookie_key)};
    crypto::ScopeWipe wipe_dc{decrypted_cookie, sizeof(decrypted_cookie)};

    DeriveLabelKey(kLabelCookie, peer.public_key, cookie_key);
    if (!crypto::XChaCha20Poly1305Open(cookie_key, pkt + 8, peer.last_mac1_sent, kWgMacBytes, pkt + 32, kWgCookieBytes,
                                       pkt + 48, decrypted_cookie))
    {
        ++g_stats.auth_failures;
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::DecryptFailed;
    }

    CopyBytes(peer.cookie, decrypted_cookie, kWgCookieBytes);
    peer.cookie_valid = true;
    peer.cookie_expires_ticks = now_ticks + kCookieLifetimeTicks;
    ++g_stats.cookie_replies_rx;
    sync::SpinLockRelease(g_wg_lock, flags);
    return WgStatus::Ok;
}

WgStatus EncryptTransport(u32 iface_id, u32 peer_idx, const u8* plaintext, u64 pt_len, u64 now_ticks, u8* out_pkt,
                          u64 out_cap, u64* out_len)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface || out_pkt == nullptr || out_len == nullptr)
        return WgStatus::InvalidArg;
    if (pt_len > 0 && plaintext == nullptr)
        return WgStatus::InvalidArg;
    if (pt_len > kWgMaxPayloadBytes)
        return WgStatus::BufferTooSmall;
    const u64 needed = kWgMsgTransportHeaderBytes + pt_len + kWgTagBytes;
    if (needed > out_cap)
        return WgStatus::BufferTooSmall;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    if (!g_ifaces[iface_id].active || !g_ifaces[iface_id].peers[peer_idx].active)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::NotFound;
    }
    Peer& peer = g_ifaces[iface_id].peers[peer_idx];
    if (!peer.current.valid)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::KeyExpired;
    }
    if (KeypairExpired(peer.current, now_ticks) || peer.current.tx_counter >= kRejectAfterMessages)
    {
        sync::SpinLockRelease(g_wg_lock, flags);
        return WgStatus::KeyExpired;
    }

    const u64 counter = peer.current.tx_counter++;
    if (counter >= kRekeyAfterMessages ||
        (now_ticks >= peer.current.created_ticks && (now_ticks - peer.current.created_ticks) >= kRekeyAfterTimeTicks))
    {
        peer.needs_rekey = true;
    }

    out_pkt[0] = kWgMsgTransport;
    out_pkt[1] = 0;
    out_pkt[2] = 0;
    out_pkt[3] = 0;
    StoreLe32(out_pkt + 4, peer.current.remote_index);
    StoreLe64(out_pkt + 8, counter);

    u8 nonce[crypto::kChaCha20NonceBytes];
    crypto::ScopeWipe wipe_nonce{nonce, sizeof(nonce)};
    MakeCounterNonce(counter, nonce);

    u8* ct = out_pkt + kWgMsgTransportHeaderBytes;
    u8* tag = ct + pt_len;
    (void)crypto::ChaCha20Poly1305Seal(peer.current.send_key, nonce, nullptr, 0, plaintext, pt_len, ct, tag);
    peer.current.last_tx_ticks = now_ticks;
    ++g_stats.transport_tx;
    *out_len = needed;
    sync::SpinLockRelease(g_wg_lock, flags);
    return WgStatus::Ok;
}

WgStatus DecryptTransport(u32 iface_id, const u8* pkt, u64 pkt_len, u64 now_ticks, u8* out_pt, u64 out_cap,
                          u64* out_pt_len, u32* out_peer_idx)
{
    if (iface_id >= kWgMaxInterfaces)
        return WgStatus::InvalidArg;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    WgStatus st = WgStatus::NotFound;
    if (g_ifaces[iface_id].active)
        st = DecryptTransportLocked(g_ifaces[iface_id], pkt, pkt_len, now_ticks, false, out_pt, out_cap, out_pt_len,
                                    out_peer_idx);
    sync::SpinLockRelease(g_wg_lock, flags);
    return st;
}

WgStatus DecryptTransportRouted(u32 iface_id, const u8* pkt, u64 pkt_len, u64 now_ticks, u8* out_pt, u64 out_cap,
                                u64* out_pt_len, u32* out_peer_idx)
{
    if (iface_id >= kWgMaxInterfaces)
        return WgStatus::InvalidArg;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    WgStatus st = WgStatus::NotFound;
    if (g_ifaces[iface_id].active)
        st = DecryptTransportLocked(g_ifaces[iface_id], pkt, pkt_len, now_ticks, true, out_pt, out_cap, out_pt_len,
                                    out_peer_idx);
    sync::SpinLockRelease(g_wg_lock, flags);
    return st;
}

void TimerTick(u64 now_ticks)
{
    u8 fresh_secrets[kWgMaxInterfaces][kWgKeyBytes];
    crypto::ScopeWipe wipe_fresh{fresh_secrets, sizeof(fresh_secrets)};
    bool need_secret[kWgMaxInterfaces] = {};

    // Pre-generate random bytes outside lock if needed — generate eagerly only if due.
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
        for (u32 i = 0; i < kWgMaxInterfaces; ++i)
        {
            if (g_ifaces[i].active && (!g_ifaces[i].cookie_secret_valid ||
                                       (now_ticks >= g_ifaces[i].cookie_secret_ticks &&
                                        (now_ticks - g_ifaces[i].cookie_secret_ticks) >= kCookieLifetimeTicks)))
            {
                need_secret[i] = true;
            }
        }
        sync::SpinLockRelease(g_wg_lock, flags);
    }

    for (u32 i = 0; i < kWgMaxInterfaces; ++i)
    {
        if (need_secret[i])
            need_secret[i] = core::RandomFillKeyBytes(fresh_secrets[i], kWgKeyBytes);
    }

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    for (u32 i = 0; i < kWgMaxInterfaces; ++i)
    {
        Interface& iface = g_ifaces[i];
        if (!iface.active)
            continue;
        if (need_secret[i])
        {
            CopyBytes(iface.cookie_secret, fresh_secrets[i], kWgKeyBytes);
            iface.cookie_secret_ticks = now_ticks;
            iface.cookie_secret_valid = true;
        }
        for (u32 p = 0; p < kWgMaxPeersPerInterface; ++p)
        {
            Peer& peer = iface.peers[p];
            if (!peer.active)
                continue;
            if (peer.cookie_valid && now_ticks >= peer.cookie_expires_ticks)
            {
                crypto::VolatileZero(peer.cookie, sizeof(peer.cookie));
                peer.cookie_valid = false;
            }
            if (peer.current.valid)
            {
                const u64 age =
                    (now_ticks >= peer.current.created_ticks) ? (now_ticks - peer.current.created_ticks) : 0ULL;
                if (age >= kRejectAfterTimeTicks || peer.current.tx_counter >= kRejectAfterMessages)
                {
                    WipeKeypair(peer.current);
                    peer.needs_rekey = true;
                }
                else if (age >= kRekeyAfterTimeTicks || peer.current.tx_counter >= kRekeyAfterMessages)
                {
                    peer.needs_rekey = true;
                }
            }
            if (peer.previous.valid && KeypairExpired(peer.previous, now_ticks))
                WipeKeypair(peer.previous);
            if (peer.next.valid && KeypairExpired(peer.next, now_ticks))
                WipeKeypair(peer.next);
        }
    }
    sync::SpinLockRelease(g_wg_lock, flags);
}

bool PeerHasActiveSession(u32 iface_id, u32 peer_idx)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface)
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const bool active = g_ifaces[iface_id].active && g_ifaces[iface_id].peers[peer_idx].active &&
                        g_ifaces[iface_id].peers[peer_idx].current.valid;
    sync::SpinLockRelease(g_wg_lock, flags);
    return active;
}

bool PeerNeedsRekey(u32 iface_id, u32 peer_idx)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface)
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const bool needs = g_ifaces[iface_id].active && g_ifaces[iface_id].peers[peer_idx].active &&
                       g_ifaces[iface_id].peers[peer_idx].needs_rekey;
    sync::SpinLockRelease(g_wg_lock, flags);
    return needs;
}

bool PeerShouldInitiateRekey(u32 iface_id, u32 peer_idx, u64 now_ticks)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface)
        return false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const Peer& peer = g_ifaces[iface_id].peers[peer_idx];
    bool ok = g_ifaces[iface_id].active && peer.active && peer.needs_rekey && peer.current.valid;
    if (ok && !peer.current.is_initiator)
    {
        // Only the initiator rekeys on time; the responder steps in after a grace
        // period in case the initiator is gone.
        ok = now_ticks >= peer.current.created_ticks &&
             (now_ticks - peer.current.created_ticks) >= kRekeyAfterTimeTicks + kRekeyTimeoutTicks;
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return ok;
}

WgStats StatsRead()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const WgStats snap = g_stats;
    sync::SpinLockRelease(g_wg_lock, flags);
    return snap;
}

u32 InterfaceGeneration(u32 iface_id)
{
    if (iface_id >= kWgMaxInterfaces)
    {
        return 0;
    }
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const u32 gen = g_ifaces[iface_id].active ? g_ifaces[iface_id].generation : 0u;
    sync::SpinLockRelease(g_wg_lock, flags);
    return gen;
}

u16 InterfaceListenPort(u32 iface_id)
{
    if (iface_id >= kWgMaxInterfaces)
    {
        return 0;
    }
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const u16 port = g_ifaces[iface_id].active ? g_ifaces[iface_id].listen_port : u16{0};
    sync::SpinLockRelease(g_wg_lock, flags);
    return port;
}

bool GetPeerEndpoint(u32 iface_id, u32 peer_idx, Ipv4Address* out_ip, u16* out_port)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface || out_ip == nullptr || out_port == nullptr)
    {
        return false;
    }
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const auto& iface = g_ifaces[iface_id];
    const bool ok = iface.active && iface.peers[peer_idx].active;
    if (ok)
    {
        *out_ip = iface.peers[peer_idx].endpoint_ip;
        *out_port = iface.peers[peer_idx].endpoint_port;
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return ok;
}

bool AnyPeerActiveSession()
{
    for (u32 i = 0; i < kWgMaxInterfaces; ++i)
    {
        for (u32 p = 0; p < kWgMaxPeersPerInterface; ++p)
        {
            if (PeerHasActiveSession(i, p))
            {
                return true;
            }
        }
    }
    return false;
}

i32 CreateInterfaceGenerated(u16 listen_port)
{
    if (!core::RandomIsSeeded())
    {
        return -1;
    }
    u8 priv[kWgKeyBytes];
    core::RandomFillBytes(priv, sizeof(priv));
    const i32 id = CreateInterface(priv, listen_port);
    crypto::VolatileZero(priv, sizeof(priv));
    return id;
}

namespace
{

// Our pending initiation's local index -> peer. Used for cookie replies so a
// failed probe never inflates auth_failures.
i32 FindPeerByPendingLocalIndex(u32 iface_id, u32 receiver_index)
{
    if (iface_id >= kWgMaxInterfaces)
    {
        return -1;
    }
    i32 found = -1;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_wg_lock);
    const Interface& iface = g_ifaces[iface_id];
    for (u32 p = 0; iface.active && p < kWgMaxPeersPerInterface && found < 0; ++p)
    {
        const Peer& peer = iface.peers[p];
        if (peer.active && peer.hs.valid && peer.hs.is_initiator && peer.hs.local_index == receiver_index)
        {
            found = static_cast<i32>(p);
        }
    }
    sync::SpinLockRelease(g_wg_lock, flags);
    return found;
}

WgStatus SealAndSend(u32 iface_id, u32 peer_idx, const u8* pt, u64 pt_len, Ipv4Address dst_ip, u16 dst_port,
                     u64 now_ticks, const WgDatagramSink& sink)
{
    u8 out[kWgMsgTransportHeaderBytes + kWgMaxPayloadBytes + kWgTagBytes];
    u64 out_len = 0;
    const WgStatus st = EncryptTransport(iface_id, peer_idx, pt, pt_len, now_ticks, out, sizeof(out), &out_len);
    if (st != WgStatus::Ok)
    {
        return st;
    }
    return sink.send_udp(sink.ctx, iface_id, dst_ip, dst_port, out, out_len) ? WgStatus::Ok : WgStatus::TransportFailed;
}

void ReplyCookie(u32 iface_id, const u8* pkt, u64 pkt_len, Ipv4Address src_ip, u16 src_port, u64 now_ticks,
                 const WgDatagramSink& sink)
{
    u8 cookie[kWgMsgCookieReplyBytes];
    if (CreateCookieReply(iface_id, pkt, pkt_len, src_ip, src_port, now_ticks, cookie) == WgStatus::Ok)
    {
        (void)sink.send_udp(sink.ctx, iface_id, src_ip, src_port, cookie, sizeof(cookie));
    }
}

// Length the inner IP header claims, or 0 if the header is not a plausible IPv4/IPv6 packet.
u64 InnerIpLength(const u8* p, u64 n)
{
    if (n >= 20 && (p[0] >> 4) == 4)
    {
        // Fail closed: the header must be self-consistent before AllowedIPs-approved
        // bytes are handed on (IHL >= 20, total length covers the whole header).
        const u64 ihl = static_cast<u64>(p[0] & 0x0Fu) * 4u;
        const u64 total = (static_cast<u64>(p[2]) << 8) | p[3];
        if (ihl < 20u || ihl > n || total < ihl)
        {
            return 0;
        }
        return total;
    }
    if (n >= 40 && (p[0] >> 4) == 6)
    {
        return 40u + ((static_cast<u64>(p[4]) << 8) | p[5]);
    }
    return 0;
}

} // namespace

WgStatus InputDatagram(u32 iface_id, const u8* pkt, u64 pkt_len, Ipv4Address src_ip, u16 src_port, u64 now_ticks,
                       const WgDatagramSink& sink)
{
    if (pkt == nullptr || pkt_len < 8 || iface_id >= kWgMaxInterfaces || sink.send_udp == nullptr ||
        sink.deliver_inner == nullptr)
    {
        return WgStatus::InvalidArg;
    }
    if (pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0) // <type:1><reserved:3, zero>
    {
        return WgStatus::InvalidArg;
    }
    switch (pkt[0])
    {
    case kWgMsgInitiation:
    {
        u32 peer_idx = 0;
        const WgStatus st = ConsumeInitiation(iface_id, pkt, pkt_len, src_ip, src_port, now_ticks, &peer_idx);
        if (st == WgStatus::CookieRequired)
        {
            ReplyCookie(iface_id, pkt, pkt_len, src_ip, src_port, now_ticks, sink);
        }
        if (st != WgStatus::Ok)
        {
            return st;
        }
        u8 resp[kWgMsgResponseBytes];
        const WgStatus rs = CreateResponse(iface_id, peer_idx, now_ticks, resp);
        if (rs != WgStatus::Ok)
        {
            return rs;
        }
        return sink.send_udp(sink.ctx, iface_id, src_ip, src_port, resp, sizeof(resp)) ? WgStatus::Ok
                                                                                       : WgStatus::TransportFailed;
    }
    case kWgMsgResponse:
    {
        u32 peer_idx = 0;
        const WgStatus st = ConsumeResponse(iface_id, pkt, pkt_len, src_ip, src_port, now_ticks, &peer_idx);
        if (st == WgStatus::CookieRequired)
        {
            ReplyCookie(iface_id, pkt, pkt_len, src_ip, src_port, now_ticks, sink);
        }
        if (st != WgStatus::Ok)
        {
            return st;
        }
        // The responder promotes `next` only on an authenticated transport packet: confirm with a keepalive.
        static constexpr u8 kEmpty[1] = {0};
        return SealAndSend(iface_id, peer_idx, kEmpty, 0, src_ip, src_port, now_ticks, sink);
    }
    case kWgMsgCookieReply:
    {
        if (pkt_len != kWgMsgCookieReplyBytes)
        {
            return WgStatus::InvalidArg;
        }
        const u32 receiver = LoadLe32(pkt + 4);
        const i32 peer = FindPeerByPendingLocalIndex(iface_id, receiver);
        if (peer < 0)
        {
            return WgStatus::NotFound;
        }
        return ConsumeCookieReply(iface_id, static_cast<u32>(peer), pkt, pkt_len, now_ticks);
    }
    case kWgMsgTransport:
    {
        u8 inner[kWgMaxPayloadBytes];
        // Decrypted peer traffic: never leave it on this task's stack after the call.
        const crypto::ScopeWipe wipe_inner(inner, sizeof(inner));
        u64 inner_len = 0;
        u32 peer_idx = 0;
        const WgStatus st =
            DecryptTransportRouted(iface_id, pkt, pkt_len, now_ticks, inner, sizeof(inner), &inner_len, &peer_idx);
        if (st != WgStatus::Ok)
        {
            return st;
        }
        if (inner_len != 0) // zero-length = keepalive
        {
            // Senders may pad; deliver exactly the packet the IP header describes.
            const u64 ip_len = InnerIpLength(inner, inner_len);
            if (ip_len == 0 || ip_len > inner_len)
            {
                return WgStatus::InvalidArg;
            }
            sink.deliver_inner(sink.ctx, iface_id, peer_idx, inner, ip_len);
        }
        return WgStatus::Ok;
    }
    default:
        return WgStatus::InvalidArg;
    }
}

WgStatus StartHandshake(u32 iface_id, u32 peer_idx, u64 now_ticks, const WgDatagramSink& sink)
{
    if (iface_id >= kWgMaxInterfaces || peer_idx >= kWgMaxPeersPerInterface || sink.send_udp == nullptr)
    {
        return WgStatus::InvalidArg;
    }
    Ipv4Address ep{};
    u16 port = 0;
    if (!GetPeerEndpoint(iface_id, peer_idx, &ep, &port) || port == 0)
    {
        return WgStatus::NotFound;
    }
    const u64 last = __atomic_load_n(&g_last_init_tick[iface_id][peer_idx], __ATOMIC_RELAXED);
    if (last != 0 && now_ticks >= last && now_ticks - last < kRekeyTimeoutTicks)
    {
        return WgStatus::Ok; // REKEY_TIMEOUT: one initiation in flight is enough
    }
    u8 init[kWgMsgInitiationBytes];
    const WgStatus st = CreateInitiation(iface_id, peer_idx, now_ticks, init);
    if (st != WgStatus::Ok)
    {
        return st;
    }
    __atomic_store_n(&g_last_init_tick[iface_id][peer_idx], now_ticks != 0 ? now_ticks : 1ULL, __ATOMIC_RELAXED);
    return sink.send_udp(sink.ctx, iface_id, ep, port, init, sizeof(init)) ? WgStatus::Ok : WgStatus::TransportFailed;
}

WgStatus SendInner(u32 iface_id, const u8* ip_packet, u64 len, u64 now_ticks, const WgDatagramSink& sink,
                   u32* out_peer_idx)
{
    if (iface_id >= kWgMaxInterfaces || ip_packet == nullptr || len == 0 || len > kWgMaxPayloadBytes ||
        sink.send_udp == nullptr)
    {
        return WgStatus::InvalidArg;
    }
    i32 peer = -1;
    const u8 version = static_cast<u8>(ip_packet[0] >> 4);
    if (version == 4u && len >= 20u)
    {
        peer = LookupAllowedIp4(iface_id, Ipv4Address{{ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19]}});
    }
    else if (version == 6u && len >= 40u)
    {
        Ipv6Address dst6{};
        for (u32 i = 0; i < 16u; ++i)
        {
            dst6.octets[i] = ip_packet[24u + i];
        }
        peer = LookupAllowedIp6(iface_id, dst6);
    }
    else
    {
        return WgStatus::InvalidArg;
    }
    if (peer < 0)
    {
        return WgStatus::AllowedIpRejected;
    }
    const u32 peer_idx = static_cast<u32>(peer);
    if (out_peer_idx != nullptr)
    {
        *out_peer_idx = peer_idx;
    }
    if (!PeerHasActiveSession(iface_id, peer_idx))
    {
        const WgStatus hs = StartHandshake(iface_id, peer_idx, now_ticks, sink);
        return hs == WgStatus::Ok ? WgStatus::NoSession : hs;
    }
    Ipv4Address ep{};
    u16 port = 0;
    if (!GetPeerEndpoint(iface_id, peer_idx, &ep, &port) || port == 0)
    {
        return WgStatus::NotFound;
    }
    return SealAndSend(iface_id, peer_idx, ip_packet, len, ep, port, now_ticks, sink);
}

void ServiceTimers(u64 now_ticks, const WgDatagramSink& sink)
{
    TimerTick(now_ticks);
    for (u32 i = 0; i < kWgMaxInterfaces; ++i)
    {
        for (u32 p = 0; p < kWgMaxPeersPerInterface; ++p)
        {
            if (PeerHasActiveSession(i, p) && PeerShouldInitiateRekey(i, p, now_ticks))
            {
                (void)StartHandshake(i, p, now_ticks, sink);
            }
        }
    }
}

namespace
{

inline u16 LoadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | p[1]);
}

// Validates an IPv4 header; returns its length in bytes, or 0 if malformed / truncated.
u64 Ipv4HeaderLen(const u8* pkt, u64 len)
{
    if (pkt == nullptr || len < 20u || (pkt[0] >> 4) != 4)
    {
        return 0;
    }
    const u64 ihl = static_cast<u64>(pkt[0] & 0x0Fu) * 4u;
    if (ihl < 20u || ihl > len)
    {
        return 0;
    }
    const u64 total = LoadBe16(pkt + 2);
    if (total < ihl || total > len)
    {
        return 0;
    }
    return ihl;
}

} // namespace

bool ClampTcpSynMssIpv4(u8* pkt, u64 len, u16 max_mss)
{
    const u64 ihl = Ipv4HeaderLen(pkt, len);
    if (ihl == 0 || pkt[9] != 6 || (LoadBe16(pkt + 6) & 0x1FFFu) != 0)
    {
        return false;
    }
    const u64 total = LoadBe16(pkt + 2);
    if (total < ihl + 20u)
    {
        return false;
    }
    u8* tcp = pkt + ihl;
    const u64 tcp_len = total - ihl;
    const u64 doff = static_cast<u64>(tcp[12] >> 4) * 4u;
    if ((tcp[13] & 0x02u) == 0 || doff < 20u || doff > tcp_len)
    {
        return false;
    }
    u64 off = 20;
    while (off < doff)
    {
        const u8 kind = tcp[off];
        if (kind == 0)
        {
            break;
        }
        if (kind == 1)
        {
            ++off;
            continue;
        }
        if (off + 1u >= doff || tcp[off + 1] < 2u || off + tcp[off + 1] > doff)
        {
            return false;
        }
        if (kind == 2u && tcp[off + 1] == 4u)
        {
            const u16 old_mss = LoadBe16(tcp + off + 2);
            if (old_mss <= max_mss)
            {
                return false;
            }
            tcp[off + 2] = static_cast<u8>(max_mss >> 8);
            tcp[off + 3] = static_cast<u8>(max_mss & 0xFFu);
            // RFC 1624 eqn 3: HC' = ~(~HC + ~m + m')
            u32 sum = static_cast<u32>(static_cast<u16>(~LoadBe16(tcp + 16))) +
                      static_cast<u32>(static_cast<u16>(~old_mss)) + max_mss;
            sum = (sum & 0xFFFFu) + (sum >> 16);
            sum = (sum & 0xFFFFu) + (sum >> 16);
            const u16 hc = static_cast<u16>(~sum & 0xFFFFu);
            tcp[16] = static_cast<u8>(hc >> 8);
            tcp[17] = static_cast<u8>(hc & 0xFFu);
            return true;
        }
        off += tcp[off + 1];
    }
    return false;
}

bool IsTunnelExemptIpv4(const u8* pkt, u64 len)
{
    const u64 ihl = Ipv4HeaderLen(pkt, len);
    if (ihl == 0)
    {
        return false;
    }
    const bool dst_limited_bcast = pkt[16] == 255 && pkt[17] == 255 && pkt[18] == 255 && pkt[19] == 255;
    // Link-local multicast only (224.0.0.0/24): wider scopes could leak off-link.
    const bool dst_multicast = pkt[16] == 224 && pkt[17] == 0 && pkt[18] == 0;
    // Destination-only. A source of 0.0.0.0 is NOT an exemption by itself: a datagram socket uses
    // the interface address as its source, so while the carrier has no address every packet would
    // carry 0.0.0.0 and leave outside the tunnel. An unconfigured DHCP client broadcasts, which the
    // limited-broadcast case already covers; a bare port match would likewise let any local sender
    // bypass the tunnel to an arbitrary host.
    return dst_limited_bcast || dst_multicast;
}

bool IsUdpFromPort(const u8* pkt, u64 len, u16 port)
{
    const u64 ihl = Ipv4HeaderLen(pkt, len);
    if (ihl == 0 || pkt[9] != 17 || (LoadBe16(pkt + 6) & 0x1FFFu) != 0 || len < ihl + 8u)
    {
        return false;
    }
    return LoadBe16(pkt + ihl) == port;
}

void WireGuardSelfTest()
{
    using arch::SerialWrite;
    if (!core::RandomIsSeeded())
    {
        SerialWrite("[wireguard-selftest] SKIP (no secure random source)\n");
        return;
    }

    Reset();

    u8 priv_i[kWgKeyBytes];
    u8 priv_r[kWgKeyBytes];
    u8 psk[kWgKeyBytes];
    for (u32 i = 0; i < kWgKeyBytes; ++i)
    {
        priv_i[i] = static_cast<u8>(0x10u + i);
        priv_r[i] = static_cast<u8>(0x60u + i);
        psk[i] = static_cast<u8>(0xA0u + i);
    }

    const i32 if_i = CreateInterface(priv_i, 51820);
    const i32 if_r = CreateInterface(priv_r, 51821);
    if (if_i < 0 || if_r < 0)
    {
        SerialWrite("[wireguard-selftest] FAIL create-iface\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5701u);
        return;
    }

    u8 pub_i[kWgKeyBytes];
    u8 pub_r[kWgKeyBytes];
    (void)GetInterfacePublicKey(static_cast<u32>(if_i), pub_i);
    (void)GetInterfacePublicKey(static_cast<u32>(if_r), pub_r);

    const Ipv4Address ep_i = {{198, 51, 100, 10}};
    const Ipv4Address ep_r = {{198, 51, 100, 20}};
    const i32 peer_r_on_i = AddPeer(static_cast<u32>(if_i), pub_r, psk, ep_r, 51821);
    const i32 peer_i_on_r = AddPeer(static_cast<u32>(if_r), pub_i, psk, ep_i, 51820);
    if (peer_r_on_i < 0 || peer_i_on_r < 0)
    {
        SerialWrite("[wireguard-selftest] FAIL add-peer\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5702u);
        return;
    }

    (void)AddAllowedIp4(static_cast<u32>(if_r), static_cast<u32>(peer_i_on_r), {{10, 200, 0, 2}}, 32);
    (void)AddAllowedIp4(static_cast<u32>(if_i), static_cast<u32>(peer_r_on_i), {{10, 200, 0, 1}}, 32);

    // 1. Cookie challenge/reply under load.
    (void)SetUnderLoad(static_cast<u32>(if_r), true);
    u8 init_pkt[kWgMsgInitiationBytes];
    u8 resp_pkt[kWgMsgResponseBytes];
    u8 cookie_pkt[kWgMsgCookieReplyBytes];
    u32 peer_out = 0;

    if (CreateInitiation(static_cast<u32>(if_i), static_cast<u32>(peer_r_on_i), 100, init_pkt) != WgStatus::Ok ||
        ConsumeInitiation(static_cast<u32>(if_r), init_pkt, sizeof(init_pkt), ep_i, 51820, 100, &peer_out) !=
            WgStatus::CookieRequired)
    {
        SerialWrite("[wireguard-selftest] FAIL cookie-required\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5703u);
        return;
    }

    if (CreateCookieReply(static_cast<u32>(if_r), init_pkt, sizeof(init_pkt), ep_i, 51820, 100, cookie_pkt) !=
            WgStatus::Ok ||
        ConsumeCookieReply(static_cast<u32>(if_i), static_cast<u32>(peer_r_on_i), cookie_pkt, sizeof(cookie_pkt),
                           101) != WgStatus::Ok)
    {
        SerialWrite("[wireguard-selftest] FAIL cookie-reply\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5704u);
        return;
    }

    // 2. Full Noise_IKpsk2 handshake with MAC2 cookie.
    if (CreateInitiation(static_cast<u32>(if_i), static_cast<u32>(peer_r_on_i), 102, init_pkt) != WgStatus::Ok ||
        ConsumeInitiation(static_cast<u32>(if_r), init_pkt, sizeof(init_pkt), ep_i, 51820, 102, &peer_out) !=
            WgStatus::Ok ||
        peer_out != static_cast<u32>(peer_i_on_r))
    {
        SerialWrite("[wireguard-selftest] FAIL handshake-init\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5705u);
        return;
    }

    // Replaying the same initiation must fail TAI64N check.
    if (ConsumeInitiation(static_cast<u32>(if_r), init_pkt, sizeof(init_pkt), ep_i, 51820, 103, &peer_out) !=
        WgStatus::BadTimestamp)
    {
        SerialWrite("[wireguard-selftest] FAIL tai64n-replay\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5706u);
        return;
    }

    if (CreateResponse(static_cast<u32>(if_r), static_cast<u32>(peer_i_on_r), 103, resp_pkt) != WgStatus::Ok ||
        ConsumeResponse(static_cast<u32>(if_i), resp_pkt, sizeof(resp_pkt), ep_r, 51821, 104, &peer_out) !=
            WgStatus::Ok ||
        peer_out != static_cast<u32>(peer_r_on_i))
    {
        SerialWrite("[wireguard-selftest] FAIL handshake-resp\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5707u);
        return;
    }

    // 3. Bidirectional encrypted transport + replay + tamper + AllowedIPs check.
    u8 inner_v4[24] = {};
    inner_v4[0] = 0x45;
    inner_v4[3] = 24;
    inner_v4[12] = 10;
    inner_v4[13] = 200;
    inner_v4[14] = 0;
    inner_v4[15] = 2; // allowed src on responde
    inner_v4[16] = 10;
    inner_v4[17] = 200;
    inner_v4[18] = 0;
    inner_v4[19] = 1;
    inner_v4[20] = 'D';
    inner_v4[21] = 'U';
    inner_v4[22] = 'E';
    inner_v4[23] = 'T';

    u8 wire[128];
    u8 plain[128];
    u64 wire_len = 0;
    u64 plain_len = 0;
    if (EncryptTransport(static_cast<u32>(if_i), static_cast<u32>(peer_r_on_i), inner_v4, sizeof(inner_v4), 105, wire,
                         sizeof(wire), &wire_len) != WgStatus::Ok ||
        DecryptTransportRouted(static_cast<u32>(if_r), wire, wire_len, 105, plain, sizeof(plain), &plain_len,
                               &peer_out) != WgStatus::Ok ||
        plain_len != sizeof(inner_v4) || !crypto::ConstTimeEqual(plain, inner_v4, sizeof(inner_v4)))
    {
        SerialWrite("[wireguard-selftest] FAIL transport-i2r\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5708u);
        return;
    }

    // Replay of same transport packet must be rejected.
    if (DecryptTransportRouted(static_cast<u32>(if_r), wire, wire_len, 106, plain, sizeof(plain), &plain_len,
                               &peer_out) != WgStatus::ReplayRejected)
    {
        SerialWrite("[wireguard-selftest] FAIL transport-replay\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5709u);
        return;
    }

    // Tampered ciphertext must fail authentication.
    u8 reply_pt[24] = {};
    reply_pt[0] = 0x45;
    reply_pt[12] = 10;
    reply_pt[13] = 200;
    reply_pt[14] = 0;
    reply_pt[15] = 1;
    if (EncryptTransport(static_cast<u32>(if_r), static_cast<u32>(peer_i_on_r), reply_pt, sizeof(reply_pt), 106, wire,
                         sizeof(wire), &wire_len) != WgStatus::Ok)
    {
        SerialWrite("[wireguard-selftest] FAIL transport-r2i-enc\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x570Au);
        return;
    }
    wire[kWgMsgTransportHeaderBytes] ^= 0x55u;
    if (DecryptTransport(static_cast<u32>(if_i), wire, wire_len, 106, plain, sizeof(plain), &plain_len, &peer_out) !=
        WgStatus::DecryptFailed)
    {
        SerialWrite("[wireguard-selftest] FAIL transport-tamper\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x570Bu);
        return;
    }

    // Spoofed inner source IP must fail AllowedIPs check.
    inner_v4[15] = 99;
    if (EncryptTransport(static_cast<u32>(if_i), static_cast<u32>(peer_r_on_i), inner_v4, sizeof(inner_v4), 107, wire,
                         sizeof(wire), &wire_len) != WgStatus::Ok ||
        DecryptTransportRouted(static_cast<u32>(if_r), wire, wire_len, 107, plain, sizeof(plain), &plain_len,
                               &peer_out) != WgStatus::AllowedIpRejected)
    {
        SerialWrite("[wireguard-selftest] FAIL allowed-ip-reject\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x570Cu);
        return;
    }

    Reset();
    SerialWrite("[wireguard-selftest] PASS (Noise_IKpsk2 + cookie + transport + replay + tamper + AllowedIPs)\n");
}

} // namespace duetos::net::wireguard
