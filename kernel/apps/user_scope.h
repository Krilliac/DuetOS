#pragma once

#include "util/types.h"

/*
 * DuetOS - per-user FAT documents for desktop apps (Notes, Calendar,
 * Browser bookmarks).
 *
 * One file per (app, account): "<DIR>/<8 hex>.TXT" (temp: ".TMP"), where the
 * hex is FNV-1a 32 over the account name. An account name may contain '/',
 * '\\' and ':' (auth.cpp IsValidAuthString), so it is never a path component
 * itself; its hash always is a valid 8.3 one.
 *
 * GAP: per-user files are separate, not private - FAT32 has no per-file
 * owner, so any desktop user can open another user's document from Files.
 * Two account names with the same FNV-1a 32 hash share one document,
 * undetected - revisit with a native FS that carries owners.
 *
 * Context: task context. The path builder is pure (no locks, no allocation);
 * the session and FAT helpers take the auth lock / FAT locks internally and
 * are called with the compositor lock held, like the apps that use them.
 */

namespace duetos::apps::user_scope
{

/// Big enough for an 8-char directory + '/' + 8 hex + ".TXT" + NUL (22).
inline constexpr u32 kUserScopePathCap = 24;

/// Build "<dir>/<FNV-1a32(user) hex>.TXT" (or ".TMP" when `temp`) into
/// `out`. False on a null or empty argument, a directory longer than 8
/// characters, or a too-small `cap`. Pure.
inline bool UserScopedPath(const char* dir, const char* user, bool temp, char* out, u32 cap)
{
    if (dir == nullptr || dir[0] == '\0' || user == nullptr || user[0] == '\0' || out == nullptr)
        return false;
    u32 dir_len = 0;
    while (dir[dir_len] != '\0')
        ++dir_len;
    if (dir_len > 8 || cap < dir_len + 1 + 8 + 4 + 1)
        return false;
    u32 h = 0x811C9DC5u;
    for (const char* p = user; *p != '\0'; ++p)
    {
        h ^= static_cast<u8>(*p);
        h *= 0x01000193u;
    }
    constexpr char kHex[] = "0123456789ABCDEF";
    u32 o = 0;
    for (u32 i = 0; i < dir_len; ++i)
        out[o++] = dir[i];
    out[o++] = '/';
    for (u32 shift = 32; shift != 0; shift -= 4)
        out[o++] = kHex[(h >> (shift - 4)) & 0xFu];
    const char* ext = temp ? ".TMP" : ".TXT";
    while (*ext != '\0')
        out[o++] = *ext++;
    out[o] = '\0';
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

/// Atomic document write on volume 0: delete a stale `tmp`, create `tmp`
/// with `data`, delete `dst` when present, rename `tmp` to `dst`. A failed
/// temp write leaves the old document. False (with a serial note) on any
/// failure.
bool FatWriteAtomic(const char* tmp, const char* dst, const char* data, u32 len);

/// Lookup-or-mkdir of a root directory on volume 0.
bool EnsureFatDir(const char* dir);

} // namespace duetos::apps::user_scope
