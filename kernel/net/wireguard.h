#pragma once

#include "net/stack.h"
#include "util/types.h"

/*
 * DuetOS — WireGuard Noise_IKpsk2 VPN Tunnel Engine.
 *
 * Implements the WireGuard protocol (Donenfeld, NDSS 2017):
 *   - Type 1 Handshake Initiation (148 bytes)
 *   - Type 2 Handshake Response   (92 bytes)
 *   - Type 3 Cookie Reply         (64 bytes, XChaCha20-Poly1305)
 *   - Type 4 Transport Data       (16-byte header + AEAD ciphertext + 16-byte tag)
 *   - Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s key schedule (with optional PSK)
 *   - TAI64N monotonic handshake timestamp anti-replay
 *   - 64-bit sliding anti-replay window for transport counters
 *   - AllowedIPs longest-prefix-match (LPM) cryptokey routing (IPv4 + IPv6)
 *   - Session key rotation (current/previous/next) and rekey/reject timers
 *   - Bounded static interface & peer tables guarded by an IRQ-safe spinlock
 *     (zero logging while holding spinlocks).
 */

namespace duetos::net::wireguard
{

inline constexpr u32 kWgKeyBytes = 32;
inline constexpr u32 kWgTagBytes = 16;
inline constexpr u32 kWgMacBytes = 16;
inline constexpr u32 kWgCookieBytes = 16;
inline constexpr u32 kWgCookieNonceBytes = 24;
inline constexpr u32 kWgTimestampBytes = 12;
inline constexpr u16 kWgDefaultPort = 51820;

inline constexpr u8 kWgMsgInitiation = 1;
inline constexpr u8 kWgMsgResponse = 2;
inline constexpr u8 kWgMsgCookieReply = 3;
inline constexpr u8 kWgMsgTransport = 4;

inline constexpr u32 kWgMsgInitiationBytes = 148;
inline constexpr u32 kWgMsgResponseBytes = 92;
inline constexpr u32 kWgMsgCookieReplyBytes = 64;
inline constexpr u32 kWgMsgTransportHeaderBytes = 16;

inline constexpr u32 kWgMaxInterfaces = 4;
inline constexpr u32 kWgMaxPeersPerInterface = 16;
inline constexpr u32 kWgMaxAllowedIpsPerPeer = 16;
inline constexpr u32 kWgMaxPayloadBytes = 1420;

// Protocol rekey / reject constants (WireGuard §6.1 / §6.2, 100 Hz kernel ticks).
inline constexpr u64 kRekeyAfterMessages = (1ULL << 60);
inline constexpr u64 kRejectAfterMessages = 0xFFFFFFFFFFFFFFFFULL - (1ULL << 13);
inline constexpr u64 kRekeyAfterTimeTicks = 120ULL * 100ULL;
inline constexpr u64 kRejectAfterTimeTicks = 180ULL * 100ULL;
inline constexpr u64 kRekeyTimeoutTicks = 5ULL * 100ULL;
inline constexpr u64 kKeepaliveTimeoutTicks = 10ULL * 100ULL;
inline constexpr u64 kCookieLifetimeTicks = 120ULL * 100ULL;

enum class WgStatus : u8
{
    Ok = 0,
    InvalidArg,
    NotFound,
    BadMac1,
    CookieRequired,
    BadMac2,
    BadTimestamp,
    DecryptFailed,
    ReplayRejected,
    KeyExpired,
    AllowedIpRejected,
    BufferTooSmall,
    ZeroSharedSecret,
    TransportFailed, // sink.send_udp refused the datagram
    NoSession,       // no live session; a rate-limited initiation was sent, packet dropped
    NoEntropy,       // the random pool is unseeded: no ephemeral key or cookie can be made
};

/// 64-bit sliding anti-replay window for 64-bit transport packet counters.
/// Rejects counters >= kRejectAfterMessages (near u64 wraparound), duplicates,
/// and packets older than 63 behind `top`.
struct ReplayWindow
{
    u64 top;
    u64 bitmap;
    bool initialized;
};

void ReplayWindowReset(ReplayWindow& w);
bool ReplayWindowCheck(const ReplayWindow& w, u64 counter);
bool ReplayWindowAccept(ReplayWindow& w, u64 counter);

/// Build a monotonic 12-byte TAI64N timestamp from kernel ticks and a sub-tick counter.
void Tai64nNow(u64 now_ticks, u32 sub_counter, u8 out[kWgTimestampBytes]);

/// Strict lexicographical comparison: returns true iff `a > b`.
bool Tai64nGreater(const u8 a[kWgTimestampBytes], const u8 b[kWgTimestampBytes]);

struct WgStats
{
    u64 handshakes_init_tx;
    u64 handshakes_init_rx;
    u64 handshakes_resp_tx;
    u64 handshakes_resp_rx;
    u64 cookie_replies_tx;
    u64 cookie_replies_rx;
    u64 transport_tx;
    u64 transport_rx;
    u64 replay_drops;
    u64 auth_failures;
    u64 allowed_ip_drops;
};

/// Initialize or reset all WireGuard interfaces, peers, and stats, wiping all key material.
void Init();
void Reset();

/// Create a WireGuard interface with the given 32-byte static X25519 private key.
/// Returns interface index in [0, kWgMaxInterfaces), or -1 if full/invalid.
i32 CreateInterface(const u8 private_key[kWgKeyBytes], u16 listen_port = kWgDefaultPort);

/// Destroy an interface and securely scrub all associated keys and peer state.
bool DestroyInterface(u32 iface_id);

/// Read the interface's derived 32-byte X25519 public key.
bool GetInterfacePublicKey(u32 iface_id, u8 out_pub[kWgKeyBytes]);

/// Toggle under-load DoS mitigation (requires valid MAC2 cookie on handshakes).
bool SetUnderLoad(u32 iface_id, bool under_load);

/// Force rotation of the interface's 32-byte cookie secret. False for an
/// inactive interface and while the random pool is unseeded.
bool RotateCookieSecret(u32 iface_id, u64 now_ticks);

/// Add a peer to `iface_id`. `preshared_key` may be nullptr (uses all-zero PSK).
/// Returns peer index in [0, kWgMaxPeersPerInterface), or -1 if full/invalid.
i32 AddPeer(u32 iface_id, const u8 peer_public_key[kWgKeyBytes], const u8* preshared_key, Ipv4Address endpoint_ip,
            u16 endpoint_port);

/// Remove a peer and scrub all of its keys and session state.
bool RemovePeer(u32 iface_id, u32 peer_idx);

/// Register an IPv4 AllowedIP prefix (`prefix_len` in 0..32) on a peer.
bool AddAllowedIp4(u32 iface_id, u32 peer_idx, Ipv4Address prefix, u8 prefix_len);

/// Register an IPv6 AllowedIP prefix (`prefix_len` in 0..128) on a peer.
bool AddAllowedIp6(u32 iface_id, u32 peer_idx, const Ipv6Address& prefix, u8 prefix_len);

/// Longest-prefix-match lookup across all peers on `iface_id`.
/// Returns matching peer index, or -1 if no AllowedIP matches.
i32 LookupAllowedIp4(u32 iface_id, Ipv4Address addr);
i32 LookupAllowedIp6(u32 iface_id, const Ipv6Address& addr);

/// One IPv4 AllowedIPs prefix.
struct WgAllowedIp4
{
    Ipv4Address prefix;
    u8 prefix_len;
};

/// Copy the IPv4 AllowedIPs prefixes of every live peer on `iface_id` into `out[0..cap)`.
/// Returns the total number of prefixes, which may exceed `cap` (the caller then knows its copy is
/// truncated); 0 when the interface is not live.
u32 CopyAllowedIp4(u32 iface_id, WgAllowedIp4* out, u32 cap);

/// Cryptokey-routing ingress check: returns true iff `addr`'s LPM owner on
/// `iface_id` is `peer_idx`.
bool PeerAllowsIp4(u32 iface_id, u32 peer_idx, Ipv4Address addr);
bool PeerAllowsIp6(u32 iface_id, u32 peer_idx, const Ipv6Address& addr);

/// Build a 148-byte Type 1 Handshake Initiation for `peer_idx`.
/// Optional `opt_ephemeral_priv` (32 bytes) and `opt_tai64n` (12 bytes) allow
/// deterministic test vectors; nullptr uses kernel CSPRNG / monotonic ticks.
WgStatus CreateInitiation(u32 iface_id, u32 peer_idx, u64 now_ticks, u8 out_pkt[kWgMsgInitiationBytes],
                          const u8* opt_ephemeral_priv = nullptr, const u8* opt_tai64n = nullptr);

/// Process an inbound 148-byte Type 1 Handshake Initiation on `iface_id`.
/// Returns `WgStatus::CookieRequired` when `under_load` is active and MAC2 is
/// missing or invalid. On `WgStatus::Ok`, writes the authenticated peer index.
WgStatus ConsumeInitiation(u32 iface_id, const u8* pkt, u64 pkt_len, Ipv4Address src_ip, u16 src_port, u64 now_ticks,
                           u32* out_peer_idx);

/// Build a 92-byte Type 2 Handshake Response for `peer_idx` after ConsumeInitiation.
WgStatus CreateResponse(u32 iface_id, u32 peer_idx, u64 now_ticks, u8 out_pkt[kWgMsgResponseBytes],
                        const u8* opt_ephemeral_priv = nullptr);

/// Process an inbound 92-byte Type 2 Handshake Response on `iface_id` and
/// promote the newly derived session keys to `current`.
WgStatus ConsumeResponse(u32 iface_id, const u8* pkt, u64 pkt_len, Ipv4Address src_ip, u16 src_port, u64 now_ticks,
                         u32* out_peer_idx);

/// Build a 64-byte Type 3 Cookie Reply in response to a Type 1 or Type 2 packet.
WgStatus CreateCookieReply(u32 iface_id, const u8* trigger_pkt, u64 trigger_len, Ipv4Address src_ip, u16 src_port,
                           u64 now_ticks, u8 out_pkt[kWgMsgCookieReplyBytes], const u8* opt_nonce24 = nullptr);

/// Process an inbound 64-byte Type 3 Cookie Reply for `peer_idx` and cache the
/// decrypted 16-byte cookie for subsequent MAC2 generation.
WgStatus ConsumeCookieReply(u32 iface_id, u32 peer_idx, const u8* pkt, u64 pkt_len, u64 now_ticks);

/// Encrypt a Type 4 Transport Data packet for `peer_idx` using its active send key.
WgStatus EncryptTransport(u32 iface_id, u32 peer_idx, const u8* plaintext, u64 pt_len, u64 now_ticks, u8* out_pkt,
                          u64 out_cap, u64* out_len);

/// Decrypt and authenticate an inbound Type 4 Transport Data packet, enforcing
/// the 64-bit sliding anti-replay window and promoting confirmed `next` sessions.
WgStatus DecryptTransport(u32 iface_id, const u8* pkt, u64 pkt_len, u64 now_ticks, u8* out_pt, u64 out_cap,
                          u64* out_pt_len, u32* out_peer_idx);

/// Decrypt a Type 4 Transport Data packet AND enforce AllowedIPs source-address
/// cryptokey routing on the inner IPv4/IPv6 header (zero-length keepalives pass).
WgStatus DecryptTransportRouted(u32 iface_id, const u8* pkt, u64 pkt_len, u64 now_ticks, u8* out_pt, u64 out_cap,
                                u64* out_pt_len, u32* out_peer_idx);

/// Advance rekey/reject/cookie timers across all interfaces and peers.
void TimerTick(u64 now_ticks);

bool PeerHasActiveSession(u32 iface_id, u32 peer_idx);
bool PeerNeedsRekey(u32 iface_id, u32 peer_idx);
/// PeerNeedsRekey, restricted to the session initiator (the responder only after a grace period).
bool PeerShouldInitiateRekey(u32 iface_id, u32 peer_idx, u64 now_ticks);
WgStats StatsRead();

// ---------------------------------------------------------------------------
// Datagram transport seam. The engine stays transport-agnostic: the kernel
// binding or a host-test loopback supplies UDP TX and inner-packet delivery.
// Callbacks are never invoked with the engine lock held.
// ---------------------------------------------------------------------------
struct WgDatagramSink
{
    bool (*send_udp)(void* ctx, u32 iface_id, Ipv4Address dst_ip, u16 dst_port, const u8* data, u64 len);
    void (*deliver_inner)(void* ctx, u32 iface_id, u32 peer_idx, const u8* ip_packet, u64 len);
    void* ctx;
};

/// Largest inner TCP MSS that fits one transport message without fragmentation.
inline constexpr u16 kWgTunnelMss = static_cast<u16>(kWgMaxPayloadBytes - 40u);

/// Listen port recorded by CreateInterface, or 0 when `iface_id` is not live.
u16 InterfaceListenPort(u32 iface_id);
/// Nonzero id unique to this incarnation of the interface (changes when the slot is
/// destroyed and re-created); 0 when the interface is not live.
u32 InterfaceGeneration(u32 iface_id);

/// Configured UDP endpoint of a live peer.
bool GetPeerEndpoint(u32 iface_id, u32 peer_idx, Ipv4Address* out_ip, u16* out_port);

/// True iff any live peer on any interface has an active transport session.
bool AnyPeerActiveSession();

/// Create an interface whose private key comes from the kernel CSPRNG and is
/// wiped before return. Returns -1 if the CSPRNG is not yet seeded.
i32 CreateInterfaceGenerated(u16 listen_port);

/// Consume one UDP datagram received on `iface_id`'s listen port.
WgStatus InputDatagram(u32 iface_id, const u8* pkt, u64 pkt_len, Ipv4Address src_ip, u16 src_port, u64 now_ticks,
                       const WgDatagramSink& sink);

/// Send a Type 1 initiation; at most one per kRekeyTimeoutTicks per peer (suppressed call returns Ok).
WgStatus StartHandshake(u32 iface_id, u32 peer_idx, u64 now_ticks, const WgDatagramSink& sink);

/// Encapsulate one plaintext IPv4/IPv6 packet for the AllowedIPs owner of its
/// destination. AllowedIpRejected = no owner; NoSession = handshake started, packet dropped.
WgStatus SendInner(u32 iface_id, const u8* ip_packet, u64 len, u64 now_ticks, const WgDatagramSink& sink,
                   u32* out_peer_idx = nullptr);

/// TimerTick + a rekey initiation for every peer with a live session that PeerNeedsRekey reports.
void ServiceTimers(u64 now_ticks, const WgDatagramSink& sink);

/// Pure: rewrite an IPv4 TCP SYN's MSS option down to `max_mss` (RFC 1624 checksum update).
/// Returns true iff the packet was modified.
bool ClampTcpSynMssIpv4(u8* pkt, u64 len, u16 max_mss);

/// Pure: IPv4 traffic that must never enter a tunnel, decided by destination only: limited
/// broadcast (255.255.255.255) and link-local multicast (224.0.0.0/24). A source of 0.0.0.0 is
/// not an exemption. False for anything that is not a well-formed IPv4 packet.
bool IsTunnelExemptIpv4(const u8* pkt, u64 len);

/// Pure: IPv4 UDP datagram (first fragment) whose source port is `port` (our own encapsulation).
bool IsUdpFromPort(const u8* pkt, u64 len, u16 port);

/// Boot-time self-test: full Noise_IKpsk2 initiator<->responder handshake,
/// bidirectional encrypted transport, tamper/replay/TAI64N/AllowedIPs/cookie
/// rejection. Emits "[wireguard-selftest] PASS ...".
void WireGuardSelfTest();

} // namespace duetos::net::wireguard
