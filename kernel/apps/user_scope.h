#pragma once

#include "crypto/sha256.h"
#include "util/types.h"

/*
 * DuetOS - per-user FAT documents for desktop apps (Notes, Calendar,
 * Browser bookmarks).
 *
 * One file per (app, account): "<DIR>/<64 hex>.TXT" (temp: ".TMP", backup:
 * ".BAK"), where the hex is SHA-256 over the account name (FAT32 LFN). An
 * account name may contain '/', '\\' and ':' (auth.cpp IsValidAuthString), so
 * it is never a path component itself; its hex digest always is.
 *
 * Note: legacy FNV-1a 32 8-hex documents are intentionally not auto-migrated
 * because distinct usernames can share an FNV-1a 32 hash (e.g. "u2wzx" and
 * "ud6cd", "gwzx" and "16cd"). Notes and Bookmarks also embed a
 * "#duetos-owner:<user>\n" header and refuse to load or overwrite a document
 * carrying a different owner header.
 *
 * GAP: FAT32 still has no kernel-enforced per-file ACL/owner, so any desktop
 * user can browse another user's document directly from Files - revisit with
 * a native FS that carries owners.
 *
 * Context: task context. The path and owner-header helpers are pure (no locks,
 * no allocation); the session and FAT helpers take the auth lock / FAT locks
 * internally and are called with the compositor lock held, like the apps that
 * use them.
 */

namespace duetos::apps::user_scope
{

/// Big enough for an 8-char directory + '/' + 64 hex + ".TXT" + NUL (78).
inline constexpr u32 kUserScopePathCap = 80;

/// First-line owner tag written by Notes and Browser bookmarks.
inline constexpr char kOwnerHeaderPrefix[] = "#duetos-owner:";
inline constexpr u32 kOwnerHeaderPrefixLen = sizeof(kOwnerHeaderPrefix) - 1u;

/// Build "<dir>/<SHA256(user) 64-hex>.TXT" (or ".TMP" when `temp`) into
/// `out`. False on a null or empty argument, a directory longer than 8
/// characters, or a too-small `cap`. Pure.
inline bool UserScopedPath(const char* dir, const char* user, bool temp, char* out, u32 cap)
{
    if (dir == nullptr || dir[0] == '\0' || user == nullptr || user[0] == '\0' || out == nullptr)
        return false;
    u32 dir_len = 0;
    while (dir[dir_len] != '\0')
        ++dir_len;
    u32 user_len = 0;
    while (user[user_len] != '\0')
        ++user_len;
    if (dir_len > 8 || cap < dir_len + 1u + (duetos::crypto::kSha256DigestBytes * 2u) + 4u + 1u)
        return false;
    u8 digest[duetos::crypto::kSha256DigestBytes] = {};
    duetos::crypto::Sha256Hash(reinterpret_cast<const u8*>(user), user_len, digest);
    constexpr char kHex[] = "0123456789ABCDEF";
    u32 o = 0;
    for (u32 i = 0; i < dir_len; ++i)
        out[o++] = dir[i];
    out[o++] = '/';
    for (u32 i = 0; i < duetos::crypto::kSha256DigestBytes; ++i)
    {
        const u8 b = digest[i];
        out[o++] = kHex[(b >> 4u) & 0xFu];
        out[o++] = kHex[b & 0xFu];
    }
    const char* ext = temp ? ".TMP" : ".TXT";
    while (*ext != '\0')
        out[o++] = *ext++;
    out[o] = '\0';
    return true;
}

/// Verify an optional "#duetos-owner:<user>\n" leading line against
/// `expected_user` and return the body slice after it. Returns false when the
/// header is present but malformed or belongs to a different account. Pure.
inline bool VerifyAndStripDocOwner(const char* expected_user, const char* raw, u32 raw_len, const char** out_body,
                                   u32* out_body_len, bool* out_had_header)
{
    if (expected_user == nullptr || expected_user[0] == '\0' || out_body == nullptr || out_body_len == nullptr)
        return false;
    if (out_had_header != nullptr)
        *out_had_header = false;
    if (raw == nullptr || raw_len < kOwnerHeaderPrefixLen)
    {
        *out_body = raw;
        *out_body_len = raw_len;
        return true;
    }
    for (u32 i = 0; i < kOwnerHeaderPrefixLen; ++i)
    {
        if (raw[i] != kOwnerHeaderPrefix[i])
        {
            *out_body = raw;
            *out_body_len = raw_len;
            return true;
        }
    }
    u32 nl = kOwnerHeaderPrefixLen;
    while (nl < raw_len && raw[nl] != '\n')
        ++nl;
    if (nl >= raw_len)
        return false; // truncated/malformed owner line
    u32 owner_len = nl - kOwnerHeaderPrefixLen;
    if (owner_len > 0u && raw[kOwnerHeaderPrefixLen + owner_len - 1u] == '\r')
        --owner_len;
    u32 want_len = 0;
    while (expected_user[want_len] != '\0')
        ++want_len;
    if (owner_len != want_len)
        return false;
    for (u32 i = 0; i < want_len; ++i)
    {
        if (raw[kOwnerHeaderPrefixLen + i] != expected_user[i])
            return false;
    }
    if (out_had_header != nullptr)
        *out_had_header = true;
    *out_body = raw + nl + 1u;
    *out_body_len = raw_len - (nl + 1u);
    return true;
}

/// Copy the account name of the session opened at the local console into
/// `out` (one auth-lock hold, so the name and the console belong to one
/// session). False with an empty `out` when no Local session is open.
bool DesktopSessionUser(char* out, u32 cap);

/// DesktopSessionUser, and the session it named must also be the one the
/// desktop state is bound to (LoginDesktopBoundGeneration): a session switch
/// landing between LoginDesktopFollowSession and this call makes it fail
/// (empty `out`), so a save never writes the old table into the new user's
/// file. Use for every per-user save.
bool DesktopSessionUserBound(char* out, u32 cap);

/// If `dst` is missing while its ".BAK" sibling exists (interrupted save),
/// restore ".BAK" -> `dst`. Returns true if `dst` is present or no backup
/// needed restoring.
bool RecoverFatBackup(const char* dst);

/// Return false when `path` exists and carries a malformed or non-matching
/// "#duetos-owner:" header for `expected_user`. True otherwise.
bool CheckExistingDocOwner(const char* path, const char* expected_user);

/// Backup-rename document write on volume 0:
///   1. If `dst` is missing and `.BAK` exists, recover `.BAK` -> `dst` first.
///   2. If `dst` is missing and `tmp` exists, keep `tmp` and fail closed.
///   3. Write and verify `tmp` before touching `dst`.
///   4. Move `dst` -> `.BAK`, rename `tmp` -> `dst`, rolling `.BAK` -> `dst`
///      back on failure, and delete `.BAK` only once `dst` is confirmed live.
///      For documents larger than FAT32's 64 KiB rename bounce buffer, falls
///      back to `Fat32ReplaceAtPathPreservingOld`.
/// False (with a serial note) on any failure.
bool FatWriteAtomic(const char* tmp, const char* dst, const char* data, u32 len);

/// Lookup-or-mkdir of a root directory on volume 0.
bool EnsureFatDir(const char* dir);

} // namespace duetos::apps::user_scope
