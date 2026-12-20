#include "apps/user_scope.h"

#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
#include "security/auth.h"
#include "security/login.h"

namespace duetos::apps::user_scope
{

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
    fat::DirEntry tmp_existing;
    if (fat::Fat32LookupPath(v, tmp, &tmp_existing))
        fat::Fat32DeleteAtPath(v, tmp); // stale temp from an interrupted save
    if (fat::Fat32CreateAtPath(v, tmp, data, len) < 0)
    {
        SerialWrite("[user-scope] save: create temp failed\n");
        return false;
    }
    fat::DirEntry existing;
    if (fat::Fat32LookupPath(v, dst, &existing) && !fat::Fat32DeleteAtPath(v, dst))
    {
        SerialWrite("[user-scope] save: delete-existing failed; temp retained\n");
        return false;
    }
    if (!fat::Fat32RenameAtPath(v, tmp, dst))
    {
        SerialWrite("[user-scope] save: rename temp -> document failed\n");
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
