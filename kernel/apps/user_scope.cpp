#include "apps/user_scope.h"

#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
#include "security/auth.h"
#include "security/login.h"

namespace duetos::apps::user_scope
{

namespace
{

char AsciiUpper(char c)
{
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c;
}

bool StrEqCi(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    u32 i = 0;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (AsciiUpper(a[i]) != AsciiUpper(b[i]))
            return false;
        ++i;
    }
    return a[i] == b[i];
}

bool DeriveBakPath(const char* dst, char* out, u32 cap)
{
    if (dst == nullptr || dst[0] == '\0' || out == nullptr || cap < 6u)
        return false;
    u32 len = 0;
    u32 slash = 0;
    bool has_slash = false;
    u32 dot = 0;
    bool has_dot = false;
    while (dst[len] != '\0')
    {
        if (dst[len] == '/' || dst[len] == '\\')
        {
            slash = len + 1u;
            has_slash = true;
            has_dot = false;
        }
        else if (dst[len] == '.')
        {
            dot = len;
            has_dot = true;
        }
        ++len;
    }
    const u32 stem_end = (has_dot && (!has_slash || dot > slash)) ? dot : len;
    if (has_dot && (!has_slash || dot > slash) && StrEqCi(dst + dot, ".BAK"))
        return false;
    if (stem_end + 4u + 1u > cap)
        return false;
    for (u32 i = 0; i < stem_end; ++i)
        out[i] = dst[i];
    out[stem_end + 0u] = '.';
    out[stem_end + 1u] = 'B';
    out[stem_end + 2u] = 'A';
    out[stem_end + 3u] = 'K';
    out[stem_end + 4u] = '\0';
    return true;
}

struct EntryId
{
    u64 slot_pos;
    u64 slot_gen;
};

bool DeleteIfSameSlot(const duetos::fs::fat32::Volume* v, const char* path, const duetos::fs::fat32::DirEntry& e)
{
    if (e.slot_pos == 0u)
        return false;
    EntryId id{e.slot_pos, e.slot_gen};
    return duetos::fs::fat32::Fat32DeleteAtPathIf(
               v, path,
               [](const duetos::fs::fat32::Volume*, const duetos::fs::fat32::DirEntry& cur, void* ctx)
               {
                   const auto* want = static_cast<const EntryId*>(ctx);
                   return cur.slot_pos == want->slot_pos && cur.slot_gen == want->slot_gen;
               },
               &id) == duetos::fs::fat32::Fat32GuardedStatus::Ok;
}

} // namespace

bool DesktopSessionUser(char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return false;
    out[0] = '\0';
    const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSessionUser(out, cap);
    if (!duetos::core::AuthSnapshotOwnedByLine(session, duetos::core::AuthChannel::Local) || out[0] == '\0')
    {
        out[0] = '\0';
        return false;
    }
    return true;
}

bool DesktopSessionUserBound(char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return false;
    out[0] = '\0';
    const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSessionUser(out, cap);
    u64 bound_generation = 0;
    if (!duetos::core::AuthSnapshotOwnedByLine(session, duetos::core::AuthChannel::Local) || out[0] == '\0' ||
        !duetos::core::LoginDesktopBoundGeneration(&bound_generation) || bound_generation != session.generation)
    {
        out[0] = '\0';
        return false;
    }
    return true;
}

bool RecoverFatBackup(const char* dst)
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr || dst == nullptr || dst[0] == '\0')
        return false;
    fat::DirEntry dst_e{};
    if (fat::Fat32LookupPath(v, dst, &dst_e))
        return true;
    char bak[kUserScopePathCap + 8u];
    if (!DeriveBakPath(dst, bak, sizeof(bak)))
        return false;
    fat::DirEntry bak_e{};
    if (!fat::Fat32LookupPath(v, bak, &bak_e))
        return true;
    if (!fat::Fat32RenameAtPath(v, bak, dst))
    {
        SerialWrite("[user-scope] recovery: failed to restore backup to document path\n");
        return false;
    }
    SerialWrite("[user-scope] recovery: restored previous document from backup\n");
    return true;
}

bool CheckExistingDocOwner(const char* path, const char* expected_user)
{
    namespace fat = duetos::fs::fat32;
    if (path == nullptr || path[0] == '\0' || expected_user == nullptr || expected_user[0] == '\0')
        return false;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return true;
    fat::DirEntry e{};
    if (!fat::Fat32LookupPath(v, path, &e) || (e.attributes & 0x10u) != 0u)
        return true;
    char hdr[kOwnerHeaderPrefixLen + duetos::core::kAuthNameMax + 4u] = {};
    const u64 want = (e.size_bytes < sizeof(hdr)) ? e.size_bytes : sizeof(hdr);
    const i64 n = fat::Fat32ReadAt(v, &e, 0u, hdr, want);
    if (n < 0)
        return false;
    const char* body = nullptr;
    u32 body_len = 0u;
    bool had_hdr = false;
    return VerifyAndStripDocOwner(expected_user, hdr, static_cast<u32>(n), &body, &body_len, &had_hdr);
}

bool FatWriteAtomic(const char* tmp, const char* dst, const char* data, u32 len)
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        SerialWrite("[user-scope] save: no FAT32 volume mounted\n");
        return false;
    }
    if (tmp == nullptr || dst == nullptr || tmp[0] == '\0' || dst[0] == '\0' || StrEqCi(tmp, dst))
    {
        SerialWrite("[user-scope] save: invalid temp/destination path\n");
        return false;
    }
    char bak[kUserScopePathCap + 8u];
    if (!DeriveBakPath(dst, bak, sizeof(bak)) || StrEqCi(tmp, bak))
    {
        SerialWrite("[user-scope] save: cannot derive backup path\n");
        return false;
    }

    // Recover any interrupted prior save before touching tmp/bak.
    (void)RecoverFatBackup(dst);

    fat::DirEntry dst_e{};
    const bool dst_exists = fat::Fat32LookupPath(v, dst, &dst_e);
    fat::DirEntry tmp_e{};
    const bool tmp_exists = fat::Fat32LookupPath(v, tmp, &tmp_e);
    if (!dst_exists && tmp_exists)
    {
        SerialWrite("[user-scope] save: destination missing and staged temp exists; temp retained\n");
        return false;
    }

    // Large document (existing or new content > 64 KiB rename bounce cap): use
    // Fat32ReplaceAtPathPreservingOld so the old document (if present) stays
    // intact until the staged copy is verified.
    if ((dst_exists && dst_e.size_bytes > 65536u) || len > 65536u)
    {
        if (tmp_exists && !DeleteIfSameSlot(v, tmp, tmp_e))
        {
            SerialWrite("[user-scope] save: cannot clear stale temp\n");
            return false;
        }
        const fat::Fat32ReplaceStatus st = fat::Fat32ReplaceAtPathPreservingOld(v, dst, tmp, data, len);
        if (st == fat::Fat32ReplaceStatus::Committed || st == fat::Fat32ReplaceStatus::CommittedStagingRetained)
            return true;
        SerialWrite(st == fat::Fat32ReplaceStatus::RecoveryStaged
                        ? "[user-scope] save: replace failed; verified temp retained\n"
                        : "[user-scope] save: replace failed; previous document preserved\n");
        return false;
    }

    if (tmp_exists && !DeleteIfSameSlot(v, tmp, tmp_e))
    {
        SerialWrite("[user-scope] save: cannot clear stale temp\n");
        return false;
    }
    if (fat::Fat32CreateAtPath(v, tmp, data, len) != static_cast<i64>(len))
    {
        fat::DirEntry partial{};
        if (fat::Fat32LookupPath(v, tmp, &partial))
            (void)DeleteIfSameSlot(v, tmp, partial);
        SerialWrite("[user-scope] save: create temp failed; previous document preserved\n");
        return false;
    }
    fat::DirEntry staged{};
    if (!fat::Fat32LookupPath(v, tmp, &staged))
    {
        SerialWrite("[user-scope] save: staged temp disappeared\n");
        return false;
    }

    if (dst_exists)
    {
        fat::DirEntry stale_bak{};
        if (fat::Fat32LookupPath(v, bak, &stale_bak) && !DeleteIfSameSlot(v, bak, stale_bak))
        {
            (void)DeleteIfSameSlot(v, tmp, staged);
            SerialWrite("[user-scope] save: cannot clear stale backup; previous document preserved\n");
            return false;
        }
        // Move live dst -> .BAK (non-destructive rename: dst chain is never freed).
        if (!fat::Fat32RenameAtPath(v, dst, bak))
        {
            (void)DeleteIfSameSlot(v, tmp, staged);
            SerialWrite("[user-scope] save: backup rename failed; previous document preserved\n");
            return false;
        }
        if (!fat::Fat32RenameAtPath(v, tmp, dst))
        {
            // Restore the previous document back from .BAK immediately.
            if (fat::Fat32RenameAtPath(v, bak, dst))
                SerialWrite("[user-scope] save: rename temp -> document failed; backup restored\n");
            else
            {
                SerialWrite("[user-scope] save: rename failed AND rollback failed; recovery backup at: ");
                SerialWrite(bak);
                SerialWrite("\n");
            }
            return false;
        }
        fat::DirEntry dst_now{};
        fat::DirEntry bak_now{};
        if (fat::Fat32LookupPath(v, dst, &dst_now) && fat::Fat32LookupPath(v, bak, &bak_now))
            (void)DeleteIfSameSlot(v, bak, bak_now);
        return true;
    }

    if (!fat::Fat32RenameAtPath(v, tmp, dst))
    {
        SerialWrite("[user-scope] save: rename temp -> document failed; temp retained\n");
        return false;
    }
    return true;
}

bool EnsureFatDir(const char* dir)
{
    namespace fat = duetos::fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return false;
    fat::DirEntry probe;
    if (fat::Fat32LookupPath(v, dir, &probe))
        return true;
    return fat::Fat32MkdirAtPath(v, dir);
}

} // namespace duetos::apps::user_scope
