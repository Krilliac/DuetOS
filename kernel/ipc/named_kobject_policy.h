#pragma once

#include "util/types.h"

/*
 * DuetOS — freestanding policy and scoped table for named IPC objects.
 *
 * Keeps named Mutex / Event / Semaphore namespace isolation, Win32
 * Global\ / Local\ prefix canonicalization, capability checks, and
 * per-domain name quotas pure and host-testable without SpinLock,
 * Process, or heap dependencies.
 */

namespace duetos::ipc
{

inline constexpr u32 kNamedKObjectSlots = 256;
inline constexpr u32 kNamedKObjectMaxNameLen = 64;
inline constexpr u32 kNamedKObjectPerDomainCap = 64;
// Places that only Global\ names (kCapDebug) may use, so that unprivileged
// process trees together cannot lock a service out of its name.
inline constexpr u32 kNamedKObjectGlobalReserve = 32;

struct NamedKObjectScope
{
    bool is_global;
    u32 domain_slot;
    u64 domain_generation;

    constexpr bool operator==(const NamedKObjectScope& other) const
    {
        if (is_global != other.is_global)
            return false;
        if (is_global)
            return true;
        return domain_slot == other.domain_slot && domain_generation == other.domain_generation;
    }
};

inline constexpr NamedKObjectScope MakeGlobalNamedScope()
{
    return NamedKObjectScope{true, 0u, 0ULL};
}

inline constexpr NamedKObjectScope MakeDomainNamedScope(u32 slot, u64 generation)
{
    return NamedKObjectScope{false, slot, generation};
}

inline constexpr NamedKObjectScope MakeProcessFallbackNamedScope(u64 process_identity)
{
    return NamedKObjectScope{false, 0xFFFFFFFFu, process_identity};
}

enum class NamedKObjectAuthStatus : u8
{
    Allowed = 0,
    InvalidName = 1,
    DeniedGlobalCap = 2,
    DeniedInitialOwnerCap = 3,
};

struct NamedKObjectAuthDecision
{
    NamedKObjectAuthStatus status;
    NamedKObjectScope effective_scope;
    char canonical_name[kNamedKObjectMaxNameLen];
};

namespace detail
{

inline constexpr char AsciiLower(char ch)
{
    if (ch >= 'A' && ch <= 'Z')
        return static_cast<char>(ch + ('a' - 'A'));
    return ch;
}

inline bool StartsWithCaseInsensitive(const char* str, const char* prefix, u32 prefix_len)
{
    for (u32 i = 0; i < prefix_len; ++i)
    {
        if (str[i] == '\0' || AsciiLower(str[i]) != AsciiLower(prefix[i]))
            return false;
    }
    return true;
}

inline u32 BoundedLen(const char* str, u32 max_len)
{
    if (str == nullptr)
        return max_len;
    u32 i = 0;
    for (; i < max_len && str[i] != '\0'; ++i)
    {
    }
    return i;
}

inline bool CStrEqBounded(const char* a, const char* b, u32 max_len)
{
    for (u32 i = 0; i < max_len; ++i)
    {
        if (a[i] != b[i])
            return false;
        if (a[i] == '\0')
            return true;
    }
    return false;
}

inline void CopyNameBounded(char* dst, const char* src, u32 max_len)
{
    u32 i = 0;
    for (; i + 1 < max_len && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

} // namespace detail

inline NamedKObjectAuthDecision ParseAndAuthorizeNamedKObject(const char* raw_name,
                                                              const NamedKObjectScope& caller_scope, bool is_mutex,
                                                              bool open_only, bool mutex_initial_owner,
                                                              bool has_global_cap, bool has_signal_cap)
{
    NamedKObjectAuthDecision out{};
    out.status = NamedKObjectAuthStatus::InvalidName;
    out.effective_scope = caller_scope;

    if (raw_name == nullptr || raw_name[0] == '\0')
        return out;
    if (detail::BoundedLen(raw_name, kNamedKObjectMaxNameLen) >= kNamedKObjectMaxNameLen)
        return out;

    bool requested_global = false;
    const char* leaf = raw_name;
    if (detail::StartsWithCaseInsensitive(raw_name, "Global\\", 7u))
    {
        requested_global = true;
        leaf = raw_name + 7u;
    }
    else if (detail::StartsWithCaseInsensitive(raw_name, "Local\\", 6u))
    {
        requested_global = false;
        leaf = raw_name + 6u;
    }

    if (leaf[0] == '\0')
        return out;

    // Disallow additional path separators inside the object leaf name so
    // callers cannot smuggle nested Global\/Local\ or directory-like names.
    for (u32 i = 0; i < kNamedKObjectMaxNameLen && leaf[i] != '\0'; ++i)
    {
        if (leaf[i] == '\\' || leaf[i] == '/')
            return out;
    }

    if (requested_global && !has_global_cap)
    {
        out.status = NamedKObjectAuthStatus::DeniedGlobalCap;
        return out;
    }

    if (is_mutex && !open_only && mutex_initial_owner && !has_signal_cap)
    {
        out.status = NamedKObjectAuthStatus::DeniedInitialOwnerCap;
        return out;
    }

    out.status = NamedKObjectAuthStatus::Allowed;
    out.effective_scope = requested_global
                              ? MakeGlobalNamedScope()
                              : MakeDomainNamedScope(caller_scope.domain_slot, caller_scope.domain_generation);
    detail::CopyNameBounded(out.canonical_name, leaf, kNamedKObjectMaxNameLen);
    return out;
}

template <typename ObjectPtr, u32 SlotCap = kNamedKObjectSlots, u32 PerDomainCap = kNamedKObjectPerDomainCap,
          u32 GlobalReserve = kNamedKObjectGlobalReserve>
struct NamedKObjectTable
{
    static_assert(PerDomainCap > 0 && GlobalReserve < SlotCap && PerDomainCap <= SlotCap - GlobalReserve,
                  "invalid PerDomainCap");

    struct Entry
    {
        NamedKObjectScope scope;
        u8 type;
        char name[kNamedKObjectMaxNameLen];
        ObjectPtr obj;
        bool valid;
    };

    Entry entries[SlotCap];

    static bool IsValidName(const char* name)
    {
        return name != nullptr && name[0] != '\0' &&
               detail::BoundedLen(name, kNamedKObjectMaxNameLen) < kNamedKObjectMaxNameLen;
    }

    static bool EntryMatches(const Entry& e, const NamedKObjectScope& scope, u8 type, const char* name)
    {
        if (!e.valid || e.type != type || !(e.scope == scope))
            return false;
        return detail::CStrEqBounded(e.name, name, kNamedKObjectMaxNameLen);
    }

    u32 FindSlotIndex(const NamedKObjectScope& scope, u8 type, const char* name) const
    {
        if (!IsValidName(name))
            return SlotCap;
        for (u32 i = 0; i < SlotCap; ++i)
        {
            if (EntryMatches(entries[i], scope, type, name))
                return i;
        }
        return SlotCap;
    }

    // The slot for a new entry under `scope`, or SlotCap when the name must be
    // refused. Every entry is a name in use (it goes when its last handle is
    // closed), so nothing is ever evicted: a dropped live name would let two
    // processes hold two different objects for "the same" lock.
    u32 PickSlotForScope(const NamedKObjectScope& scope) const
    {
        u32 same_scope_count = 0;
        u32 non_global_count = 0;
        u32 first_empty = SlotCap;
        for (u32 i = 0; i < SlotCap; ++i)
        {
            const Entry& e = entries[i];
            if (!e.valid)
            {
                if (first_empty == SlotCap)
                    first_empty = i;
                continue;
            }
            if (e.scope == scope)
                ++same_scope_count;
            if (!e.scope.is_global)
                ++non_global_count;
        }
        if (!scope.is_global && (same_scope_count >= PerDomainCap || non_global_count >= SlotCap - GlobalReserve))
            return SlotCap;
        return first_empty;
    }

    void CommitSlot(u32 slot, const NamedKObjectScope& scope, u8 type, const char* name, ObjectPtr obj)
    {
        entries[slot].scope = scope;
        entries[slot].type = type;
        detail::CopyNameBounded(entries[slot].name, name, kNamedKObjectMaxNameLen);
        entries[slot].obj = obj;
        entries[slot].valid = true;
    }
};

} // namespace duetos::ipc
