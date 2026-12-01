#pragma once

#include "security/exception_id.h"
#include "util/types.h"

/*
 * DuetOS security guard — freestanding pre-authorisation allowlist &
 * boot-token parser.
 *
 * Extracted from `kernel/security/guard.cpp` so both the kernel guard
 * and `tests/host/test_image_guard_preauth.cpp` run the exact same
 * fail-closed `guard-allow=` parsing, deduplication, capacity cap,
 * and pre-authorisation predicate.
 *
 * Policy invariants:
 *   - Pre-authorisation is keyed strictly by SHA-256 image digest,
 *     never by path or wildcard.
 *   - Empty `guard-allow=` tokens, empty CSV fields, non-64-cha
 *     tokens, non-hex characters, path-like strings, and wildcards
 *     are all rejected without mutating the allowlist.
 *   - Capacity is bounded at `kMaxGuardAllowedDigests` (256); entries
 *     beyond the cap are dropped and counted in `dropped_full`, neve
 *     reported as installed.
 *   - Known-bad (`hash_denied`) images and byte-less descriptors
 *     (threads) are never pre-authorised.
 */

namespace duetos::security
{

inline constexpr u32 kMaxGuardAllowedDigests = 256;
inline constexpr const char* kCmdlineAllowKey = "guard-allow";

struct GuardAllowlist
{
    u8 digests[kMaxGuardAllowedDigests][kImageDigestBytes] = {};
    u32 count = 0;

    constexpr bool Contains(const u8 digest[kImageDigestBytes]) const
    {
        if (digest == nullptr)
            return false;
        for (u32 i = 0; i < count; ++i)
        {
            if (DigestEqual(digests[i], digest))
                return true;
        }
        return false;
    }

    constexpr bool Append(const u8 digest[kImageDigestBytes])
    {
        if (digest == nullptr || count >= kMaxGuardAllowedDigests)
            return false;
        for (u32 i = 0; i < kImageDigestBytes; ++i)
            digests[count][i] = digest[i];
        ++count;
        return true;
    }

    constexpr bool RemoveAt(u32 index)
    {
        if (index >= count)
            return false;
        for (u32 i = index; i + 1 < count; ++i)
        {
            for (u32 k = 0; k < kImageDigestBytes; ++k)
                digests[i][k] = digests[i + 1][k];
        }
        --count;
        for (u32 k = 0; k < kImageDigestBytes; ++k)
            digests[count][k] = 0;
        return true;
    }

    constexpr void Clear()
    {
        for (u32 i = 0; i < count; ++i)
        {
            for (u32 k = 0; k < kImageDigestBytes; ++k)
                digests[i][k] = 0;
        }
        count = 0;
    }
};

struct CmdlineSeedStats
{
    u32 installed = 0;
    u32 rejected = 0;
    u32 duplicates = 0;
    u32 dropped_full = 0;
};

using CmdlineSeedCallback = void (*)(const u8 digest[kImageDigestBytes], void* ctx);

/// Parse every `guard-allow=<hex64>[,<hex64>...]` token from `cmdline`
/// and insert valid, non-duplicate digests into `list`. Fail-closed:
/// an empty `guard-allow=` token or malformed CSV field increments
/// `rejected` and installs nothing for that entry.
inline CmdlineSeedStats SeedAllowlistFromCmdline(const char* cmdline, GuardAllowlist& list,
                                                 CmdlineSeedCallback on_installed = nullptr, void* ctx = nullptr)
{
    CmdlineSeedStats stats{};
    const char* value = nullptr;
    u32 value_len = 0;
    for (u32 tok = 0; CmdlineFindNthValue(cmdline, kCmdlineAllowKey, tok, &value, &value_len); ++tok)
    {
        if (value_len == 0)
        {
            ++stats.rejected;
            continue;
        }
        const u32 fields = CsvFieldCount(value, value_len);
        for (u32 f = 0; f < fields; ++f)
        {
            const char* field = nullptr;
            u32 field_len = 0;
            if (!CsvField(value, value_len, f, &field, &field_len))
                continue;
            u8 h[kImageDigestBytes];
            if (!ParseExactHexDigest(field, field_len, h))
            {
                ++stats.rejected;
                continue;
            }
            if (list.Contains(h))
            {
                ++stats.duplicates;
                continue;
            }
            if (!list.Append(h))
            {
                ++stats.dropped_full;
                continue;
            }
            ++stats.installed;
            if (on_installed != nullptr)
                on_installed(h, ctx);
        }
    }
    return stats;
}

/// Decide whether an image with SHA-256 `digest` is pre-authorised to
/// bypass heuristic prompts. Never authorises byte-less descriptors
/// (`has_bytes == false`) or explicit denylist matches (`hash_denied`).
constexpr bool GuardPreauthAllows(const GuardAllowlist& list, const u8 digest[kImageDigestBytes], bool has_bytes,
                                  bool hash_denied)
{
    if (!has_bytes || digest == nullptr || hash_denied)
        return false;
    return list.Contains(digest);
}

} // namespace duetos::security
