/*
 * DuetOS - "log this once per host" memory.
 *
 * A bounded ring of host-name hashes. Once it is full the oldest host is
 * forgotten and may be reported again, so a hostile page cannot switch the
 * report off for a later host. The caller serialises access.
 */

#pragma once

#include "util/types.h"

namespace duetos::net
{

struct HostOnceTable
{
    static constexpr u32 kSlots = 32;
    u64 seen[kSlots];
    u32 next;

    /// True the first time `host` (ASCII case-insensitive) is presented.
    constexpr bool First(const char* host)
    {
        u64 h = 0xcbf29ce484222325ULL; // FNV-1a
        for (const char* p = (host != nullptr) ? host : ""; *p != '\0'; ++p)
        {
            const char c = (*p >= 'A' && *p <= 'Z') ? static_cast<char>(*p + ('a' - 'A')) : *p;
            h = (h ^ static_cast<u8>(c)) * 0x100000001b3ULL;
        }
        if (h == 0)
            h = 1; // 0 marks a free slot
        for (u32 i = 0; i < kSlots; ++i)
        {
            if (seen[i] == h)
                return false;
        }
        seen[next] = h;
        next = (next + 1) % kSlots;
        return true;
    }
};

} // namespace duetos::net
