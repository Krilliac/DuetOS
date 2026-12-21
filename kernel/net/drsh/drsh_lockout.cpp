#include "net/drsh/drsh_lockout.h"

namespace duetos::net::drsh::lockout
{

namespace
{

PeerEntry* FindPeer(State& s, u32 ip)
{
    for (u32 i = 0; i < kDrshLockoutPeerSlots; ++i)
    {
        if (s.peers[i].in_use && s.peers[i].ip == ip)
            return &s.peers[i];
    }
    return nullptr;
}

bool PeerLockActive(const PeerEntry& p, u64 now_ns)
{
    return p.locked_until_ns != 0 && now_ns < p.locked_until_ns;
}

// Expired per-peer lock: clear streak + timer. True iff it thawed.
bool ThawPeer(PeerEntry& p, u64 now_ns)
{
    if (p.locked_until_ns == 0 || now_ns < p.locked_until_ns)
        return false;
    p.locked_until_ns = 0;
    p.failed_streak = 0;
    return true;
}

// Expired global lock thaws (true); an unlocked window older than
u64 SatAdd(u64 a, u64 b)
{
    constexpr u64 kMax = ~u64{0};
    return (b > (kMax - a)) ? kMax : (a + b);
}

// kDrshGlobalWindowNs restarts at now (false).
bool ThawGlobal(State& s, u64 now_ns)
{
    bool thawed = false;
    if (s.global_locked_until_ns != 0 && now_ns >= s.global_locked_until_ns)
    {
        s.global_locked_until_ns = 0;
        s.global_failures = 0;
        s.global_window_start_ns = now_ns;
        thawed = true;
    }
    // Fail safe if the clock moves backwards: keep the accumulated failure
    // count and window start rather than resetting the attacker's budget.
    if (s.global_locked_until_ns == 0 && now_ns >= s.global_window_start_ns &&
        now_ns - s.global_window_start_ns >= kDrshGlobalWindowNs)
    {
        s.global_failures = 0;
        s.global_window_start_ns = now_ns;
    }
    return thawed;
}

// Free slot, else the oldest idle unlocked untrusted entry, else the oldest
// idle unlocked trusted one. Never a locked or busy entry: evicting it would
// lift a lock or unbalance the in-flight accounting.
PeerEntry* AllocPeer(State& s, u32 ip, u64 now_ns)
{
    PeerEntry* victim = nullptr;
    for (u32 i = 0; i < kDrshLockoutPeerSlots && victim == nullptr; ++i)
    {
        if (!s.peers[i].in_use)
            victim = &s.peers[i];
    }
    for (u32 pass = 0; victim == nullptr && pass < 2; ++pass)
    {
        const bool want_trusted = (pass == 1);
        for (u32 i = 0; i < kDrshLockoutPeerSlots; ++i)
        {
            PeerEntry& p = s.peers[i];
            if (p.preauth_in_flight != 0 || p.trusted != want_trusted || PeerLockActive(p, now_ns))
                continue;
            if (victim == nullptr || p.last_event_ns < victim->last_event_ns)
                victim = &p;
        }
    }
    if (victim == nullptr)
        return nullptr;
    *victim = PeerEntry{};
    victim->in_use = true;
    victim->ip = ip;
    victim->last_event_ns = now_ns;
    return victim;
}

} // namespace

u32 PackIp(const u8 octets[4])
{
    return (static_cast<u32>(octets[0]) << 24) | (static_cast<u32>(octets[1]) << 16) |
           (static_cast<u32>(octets[2]) << 8) | static_cast<u32>(octets[3]);
}

Admit Check(State& s, u32 ip, u64 now_ns, bool* thawed_out)
{
    bool thawed = ThawGlobal(s, now_ns);
    PeerEntry* p = FindPeer(s, ip);
    if (p != nullptr && ThawPeer(*p, now_ns))
        thawed = true;
    if (thawed_out != nullptr)
        *thawed_out = thawed;
    if (p != nullptr && p->locked_until_ns != 0)
        return Admit::PeerLocked;
    const bool trusted = (p != nullptr && p->trusted);
    if (!trusted && s.global_locked_until_ns != 0)
        return Admit::GlobalLocked;
    return Admit::Ok;
}

Admit TryEnter(State& s, u32 ip, u64 now_ns, bool* thawed_out)
{
    const Admit verdict = Check(s, ip, now_ns, thawed_out);
    if (verdict != Admit::Ok)
        return verdict;
    PeerEntry* p = FindPeer(s, ip);
    const bool trusted = (p != nullptr && p->trusted);
    const u32 streak = (p != nullptr) ? p->failed_streak : 0u;
    const u32 in_flight = (p != nullptr) ? static_cast<u32>(p->preauth_in_flight) : 0u;
    // Parallel handshakes from one peer cannot overshoot its threshold ...
    if (streak + in_flight >= kDrshLockoutThreshold)
        return Admit::NoHeadroom;
    // ... nor can untrusted peers together overshoot the global cap.
    if (!trusted && s.global_failures + s.preauth_in_flight >= kDrshGlobalLockoutThreshold)
        return Admit::NoHeadroom;
    if (p == nullptr)
    {
        p = AllocPeer(s, ip, now_ns);
        if (p == nullptr)
            return Admit::TableFull;
    }
    ++p->preauth_in_flight;
    ++s.preauth_in_flight;
    p->last_event_ns = now_ns;
    return Admit::Ok;
}

void Leave(State& s, u32 ip)
{
    if (s.preauth_in_flight > 0)
        --s.preauth_in_flight;
    PeerEntry* p = FindPeer(s, ip);
    if (p != nullptr && p->preauth_in_flight > 0)
        --p->preauth_in_flight;
}

FailureResult RegisterFailure(State& s, u32 ip, u64 now_ns)
{
    FailureResult r{};
    (void)ThawGlobal(s, now_ns);
    if (s.global_failures < 0xFFFFFFFFu)
        ++s.global_failures;
    if (s.global_failures >= kDrshGlobalLockoutThreshold && s.global_locked_until_ns == 0)
    {
        s.global_locked_until_ns = SatAdd(now_ns, kDrshLockoutDurationNs);
        r.global_locked_now = true;
    }
    PeerEntry* p = FindPeer(s, ip);
    if (p == nullptr)
        p = AllocPeer(s, ip, now_ns); // untracked only when every slot is locked / busy
    if (p != nullptr)
    {
        (void)ThawPeer(*p, now_ns);
        if (p->failed_streak < 0xFFFFFFFFu)
            ++p->failed_streak;
        p->last_event_ns = now_ns;
        if (p->failed_streak >= kDrshLockoutThreshold && p->locked_until_ns == 0)
        {
            p->locked_until_ns = SatAdd(now_ns, kDrshLockoutDurationNs);
            r.peer_locked_now = true;
        }
        r.peer_streak = p->failed_streak;
    }
    return r;
}

void RegisterSuccess(State& s, u32 ip, u64 now_ns)
{
    PeerEntry* p = FindPeer(s, ip);
    if (p == nullptr)
        p = AllocPeer(s, ip, now_ns);
    if (p == nullptr)
        return;
    // Only this peer's streak: a success elsewhere must not refill an
    // attacker's global guessing budget.
    p->failed_streak = 0;
    p->locked_until_ns = 0;
    p->trusted = true;
    p->last_event_ns = now_ns;
}

bool Reset(State& s, bool forget_trust)
{
    bool was_locked = (s.global_locked_until_ns != 0);
    s.global_locked_until_ns = 0;
    s.global_failures = 0;
    for (u32 i = 0; i < kDrshLockoutPeerSlots; ++i)
    {
        PeerEntry& p = s.peers[i];
        if (p.locked_until_ns != 0)
            was_locked = true;
        p.locked_until_ns = 0;
        p.failed_streak = 0;
        if (forget_trust)
            p.trusted = false;
    }
    return was_locked;
}

u32 LockedPeerCount(const State& s, u64 now_ns)
{
    u32 n = 0;
    for (u32 i = 0; i < kDrshLockoutPeerSlots; ++i)
    {
        if (s.peers[i].in_use && PeerLockActive(s.peers[i], now_ns))
            ++n;
    }
    return n;
}

} // namespace duetos::net::drsh::lockout
