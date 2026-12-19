#pragma once

#include "shell/shell_line_owner.h"
#include "util/types.h"

/*
 * DuetOS - kernel shell: owner-filtered slot-table operations
 * (opus-sec-authz:1). The env table (g_env) and alias table (g_aliases)
 * both use these templates, so the host test
 * (tests/host/test_shell_line_owner.cpp) exercises the very code the kernel
 * runs, with an explicit ShellLineView instead of the live auth session.
 *
 * A Slot type provides: `bool in_use; u64 owner; char name[N];`. Payload
 * (value / expansion) is copied by the caller after a successful claim.
 *
 * Ordering rule (a claimed slot is never visible under a stale owner):
 * ShellCfgClaim stores owner = none, then payload is written by the caller
 * AFTER the claim returns, and the owner stamp is applied last via
 * ShellCfgPublish (release store). Until published the slot is invisible.
 *
 * Context: task context; no locks (the tables keep their documented
 * torn-read GAP, shell_state.cpp). No allocation.
 */

namespace duetos::core::shell::internal
{

/// The calling line, as the filters see it.
struct ShellLineView
{
    bool seed_window_open; // boot /etc/profile window still open
    bool line_is_local;    // line channel == Local
    bool session_active;   // a session is open
    bool owns_session;     // AuthSnapshotOwnedByLine(session, line)
    u64 session_generation;
    u8 channel; // raw AuthChannel of the line
};

constexpr u64 ShellViewWriteOwner(const ShellLineView& v)
{
    return ShellLineWriteOwner(v.seed_window_open, v.line_is_local, v.session_active, v.owns_session,
                               v.session_generation, v.channel);
}

constexpr bool ShellViewSlotVisible(const ShellLineView& v, u64 owner)
{
    return ShellConfigSlotVisible(owner, v.owns_session, v.session_generation, v.channel);
}

template <u32 Cap> constexpr bool ShellCfgNameEq(const char* a, const char* b)
{
    for (u32 i = 0; i < Cap; ++i)
    {
        if (a[i] != b[i])
            return false;
        if (a[i] == '\0')
            return true;
    }
    return true;
}

template <typename Slot> inline void ShellCfgZeroSlot(Slot& s)
{
    volatile unsigned char* p = reinterpret_cast<volatile unsigned char*>(&s);
    for (u64 i = 0; i < sizeof(Slot); ++i)
        p[i] = 0;
}

template <typename Slot, u32 N> inline u64 ShellCfgOwnerOf(const Slot (&t)[N], u32 i)
{
    return __atomic_load_n(&t[i].owner, __ATOMIC_ACQUIRE);
}

/// Slot the line sees under `name`: its own session slot shadows a seed.
template <typename Slot, u32 N> inline Slot* ShellCfgFind(Slot (&t)[N], const char* name, const ShellLineView& v)
{
    constexpr u32 kCap = sizeof(t[0].name);
    Slot* seed = nullptr;
    for (u32 i = 0; i < N; ++i)
    {
        if (!__atomic_load_n(&t[i].in_use, __ATOMIC_ACQUIRE) || !ShellCfgNameEq<kCap>(t[i].name, name))
            continue;
        const u64 owner = ShellCfgOwnerOf(t, i);
        if (!ShellViewSlotVisible(v, owner))
            continue;
        if (ShellOwnerIsSession(owner))
            return &t[i];
        seed = &t[i];
    }
    return seed;
}

/// Over-inclusive lookup for secret masking: any written slot, whatever the
/// calling task's line or session. Masking more never leaks; masking less
/// would (the klog redraw hook runs on whichever task logged).
template <typename Slot, u32 N> inline const Slot* ShellCfgFindAnyForMasking(const Slot (&t)[N], const char* name)
{
    constexpr u32 kCap = sizeof(t[0].name);
    for (u32 i = 0; i < N; ++i)
    {
        if (__atomic_load_n(&t[i].in_use, __ATOMIC_ACQUIRE) && ShellCfgOwnerOf(t, i) != kShellOwnerNone &&
            ShellCfgNameEq<kCap>(t[i].name, name))
            return &t[i];
    }
    return nullptr;
}

/// Zero every slot whose session is gone. Returns the number cleared.
template <typename Slot, u32 N> inline u32 ShellCfgSweepStale(Slot (&t)[N], const ShellLineView& v)
{
    u32 cleared = 0;
    for (u32 i = 0; i < N; ++i)
    {
        if (ShellOwnerIsStale(ShellCfgOwnerOf(t, i), v.session_active, v.session_generation))
        {
            __atomic_store_n(&t[i].in_use, false, __ATOMIC_RELEASE);
            ShellCfgZeroSlot(t[i]);
            ++cleared;
        }
    }
    return cleared;
}

/// Zero every session-owned slot (session end); system seeds stay.
template <typename Slot, u32 N> inline void ShellCfgWipeSessionOwned(Slot (&t)[N])
{
    for (u32 i = 0; i < N; ++i)
    {
        if (ShellOwnerIsSession(ShellCfgOwnerOf(t, i)))
        {
            __atomic_store_n(&t[i].in_use, false, __ATOMIC_RELEASE);
            ShellCfgZeroSlot(t[i]);
        }
    }
}

/// Slot the line may write for `name` (its own slot of the same owner is
/// reused; a seed is never rewritten by a session line, it is shadowed).
/// nullptr when the line may not write at all or the table is full.
/// The returned slot is invisible (owner none) until ShellCfgPublish.
template <typename Slot, u32 N>
inline Slot* ShellCfgClaim(Slot (&t)[N], const char* name, const ShellLineView& v, u64* out_owner)
{
    constexpr u32 kCap = sizeof(t[0].name);
    const u64 want = ShellViewWriteOwner(v);
    if (want == kShellOwnerNone)
        return nullptr;
    *out_owner = want;
    for (u32 i = 0; i < N; ++i)
    {
        if (__atomic_load_n(&t[i].in_use, __ATOMIC_ACQUIRE) && ShellCfgOwnerOf(t, i) == want &&
            ShellCfgNameEq<kCap>(t[i].name, name))
            return &t[i];
    }
    (void)ShellCfgSweepStale(t, v);
    for (u32 i = 0; i < N; ++i)
    {
        if (!__atomic_load_n(&t[i].in_use, __ATOMIC_ACQUIRE))
        {
            __atomic_store_n(&t[i].owner, kShellOwnerNone, __ATOMIC_RELEASE);
            __atomic_store_n(&t[i].in_use, true, __ATOMIC_RELEASE);
            return &t[i];
        }
    }
    return nullptr;
}

/// Make a claimed slot visible under `owner` (payload already written).
template <typename Slot> inline void ShellCfgPublish(Slot* s, u64 owner)
{
    __atomic_store_n(&s->owner, owner, __ATOMIC_RELEASE);
}

/// Remove the line's own slot for `name`. False if the line has none (a
/// seed or another session's slot is never removed by a session line).
template <typename Slot, u32 N> inline bool ShellCfgUnset(Slot (&t)[N], const char* name, const ShellLineView& v)
{
    constexpr u32 kCap = sizeof(t[0].name);
    const u64 want = ShellViewWriteOwner(v);
    if (want == kShellOwnerNone)
        return false;
    for (u32 i = 0; i < N; ++i)
    {
        if (__atomic_load_n(&t[i].in_use, __ATOMIC_ACQUIRE) && ShellCfgOwnerOf(t, i) == want &&
            ShellCfgNameEq<kCap>(t[i].name, name))
        {
            __atomic_store_n(&t[i].in_use, false, __ATOMIC_RELEASE);
            ShellCfgZeroSlot(t[i]);
            return true;
        }
    }
    return false;
}

} // namespace duetos::core::shell::internal
