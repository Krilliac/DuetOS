#pragma once

#include "util/types.h"

/*
 * DuetOS — freestanding policy and scoped table for named IPC objects.
 *
 * Keeps named Mutex / Event / Semaphore namespace isolation, Win32
 * Global\ / Local\ prefix canonicalization, capability checks, and
 * per-domain slot quotas pure and host-testable without SpinLock,
 * Process, or heap dependencies.
 */

namespace duetos::ipc
{

inline constexpr u32 kNamedKObjectSlots = 32;
inline constexpr u32 kNamedKObjectMaxNameLen = 64;
inline constexpr u32 kNamedKObjectPerDomainCap = 8;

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

template <typename ObjectPtr, u32 SlotCap = kNamedKObjectSlots, u32 PerDomainCap = kNamedKObjectPerDomainCap>
struct NamedKObjectTable
{
    static_assert(PerDomainCap > 0 && PerDomainCap <= SlotCap, "invalid PerDomainCap");

    struct Entry
    {
        NamedKObjectScope scope;
        u8 type;
        char name[kNamedKObjectMaxNameLen];
        ObjectPtr obj;
        bool valid;
        u64 last_used_tick;
    };

    Entry entries[SlotCap];
    u64 next_tick;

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

    u32 FindSlotIndex(const NamedKObjectScope& scope, u8 type, const char* name)
    {
        if (!IsValidName(name))
            return SlotCap;
        for (u32 i = 0; i < SlotCap; ++i)
        {
            if (EntryMatches(entries[i], scope, type, name))
            {
                entries[i].last_used_tick = ++next_tick;
                return i;
            }
        }
        return SlotCap;
    }

    // Select a slot for a new entry under `scope`:
    //   1. Non-global scopes are capped at `PerDomainCap` active slots; once
    //      at quota they recycle only their own LRU slot so one domain can never
    //      starve or evict another domain or `Global\` entries.
    //   2. Otherwise, take the first empty slot.
    //   3. If the entire table is full:
    //      - `Global\` scopes may evict the LRU non-global slot (or LRU overall
    //        if every slot is global).
    //      - Non-global scopes evict their own LRU slot if they have one, or
    //        return `SlotCap` (fail closed) rather than evicting a sibling or
    //        `Global\` entry.
    u32 PickSlotForScope(const NamedKObjectScope& scope) const
    {
        u32 same_scope_count = 0;
        u32 same_scope_lru = SlotCap;
        u64 same_scope_oldest = static_cast<u64>(-1);
        u32 first_empty = SlotCap;
        u32 non_global_lru = SlotCap;
        u64 non_global_oldest = static_cast<u64>(-1);
        u32 any_lru = SlotCap;
        u64 any_oldest = static_cast<u64>(-1);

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
            {
                ++same_scope_count;
                if (e.last_used_tick < same_scope_oldest)
                {
                    same_scope_oldest = e.last_used_tick;
                    same_scope_lru = i;
                }
            }
            if (!e.scope.is_global && e.last_used_tick < non_global_oldest)
            {
                non_global_oldest = e.last_used_tick;
                non_global_lru = i;
            }
            if (e.last_used_tick < any_oldest)
            {
                any_oldest = e.last_used_tick;
                any_lru = i;
            }
        }

        if (!scope.is_global && same_scope_count >= PerDomainCap)
            return same_scope_lru;
        if (first_empty != SlotCap)
            return first_empty;
        if (scope.is_global)
            return (non_global_lru != SlotCap) ? non_global_lru : any_lru;
        return same_scope_lru;
    }

    void CommitSlot(u32 slot, const NamedKObjectScope& scope, u8 type, const char* name, ObjectPtr obj)
    {
        entries[slot].scope = scope;
        entries[slot].type = type;
        detail::CopyNameBounded(entries[slot].name, name, kNamedKObjectMaxNameLen);
        entries[slot].obj = obj;
        entries[slot].valid = true;
        entries[slot].last_used_tick = ++next_tick;
    }
};

} // namespace duetos::ipc
