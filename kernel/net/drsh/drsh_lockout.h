#pragma once

#include "net/drsh/drsh.h"
#include "util/types.h"

/*
 * DRSH brute-force lockout state machine (pure: no locks, no logging, no
 * events, no allocation). drsh_server.cpp owns one State inside DrshGlobal and
 * calls these under DrshGlobal::state_lock; tests/host/test_drsh_lockout.cpp
 * drives them directly.
 *
 * Keyed per peer IPv4 address (kDrshLockoutThreshold bad-credential handshakes
 * lock THAT peer for kDrshLockoutDurationNs) with a looser global cap
 * (kDrshGlobalLockoutThreshold bad credentials per kDrshGlobalWindowNs lock
 * every peer that has not yet authenticated successfully). A peer that
 * completed a good handshake is `trusted`: the global lock and global headroom
 * never apply to it, so a flood from other addresses cannot lock the admin out.
 *
 * Locked entries and entries with handshakes in flight are never evicted;
 * when no slot can be freed a new peer is refused (fail closed).
 *
 * GAP: trust and streaks are per boot and per IPv4 address - peers behind one
 * NAT / loopback share a slot, and an attacker with >= 4 addresses can keep
 * not-yet-trusted peers behind the global cap - revisit with per-client key
 * auth or a persisted trusted-peer list.
 */

namespace duetos::net::drsh::lockout
{

struct PeerEntry
{
    u32 ip;            // PackIp() of the peer address
    u32 failed_streak; // consecutive bad-credential handshakes from this peer
    u64 locked_until_ns;
    u64 last_event_ns; // LRU key for eviction
    u8 preauth_in_flight;
    bool in_use;
    bool trusted; // a handshake from this address succeeded under the current password
    u8 _pad[5];
};

struct State
{
    PeerEntry peers[kDrshLockoutPeerSlots];
    u32 global_failures;   // bad credentials in the current global window
    u32 preauth_in_flight; // all peers, trusted ones included
    u64 global_window_start_ns;
    u64 global_locked_until_ns; // 0 = not locked
};

enum class Admit : u8
{
    Ok = 0,
    PeerLocked,   // this peer crossed kDrshLockoutThreshold
    GlobalLocked, // global cap crossed and this peer is not trusted
    NoHeadroom,   // parallel handshakes would overshoot a threshold
    TableFull,    // no slot to track this peer (all locked or busy)
};

struct FailureResult
{
    u32 peer_streak;
    bool peer_locked_now;
    bool global_locked_now;
};

u32 PackIp(const u8 octets[4]);

/// Refusal check without reserving a handshake. Auto-thaws expired locks;
/// `*thawed_out` reports whether one thawed (caller publishes the event).
Admit Check(State& s, u32 ip, u64 now_ns, bool* thawed_out);

/// Check + headroom + reserve one in-flight pre-auth handshake for `ip`.
/// Every Ok must be paired with exactly one Leave(ip).
Admit TryEnter(State& s, u32 ip, u64 now_ns, bool* thawed_out);
void Leave(State& s, u32 ip);

FailureResult RegisterFailure(State& s, u32 ip, u64 now_ns);
void RegisterSuccess(State& s, u32 ip, u64 now_ns);

/// Clear every streak and lock (and trust when `forget_trust`). In-flight
/// counts survive so concurrent Leave() calls stay balanced. Returns true if
/// any lock was armed at call time.
bool Reset(State& s, bool forget_trust);

u32 LockedPeerCount(const State& s, u64 now_ns);

} // namespace duetos::net::drsh::lockout
