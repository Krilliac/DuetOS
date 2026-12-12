#include "web/priv_fs_write.h"

namespace duetos::web::priv
{

namespace
{
namespace fat = duetos::fs::fat32;

// Holds the volume's FAT32 lock for the executor's whole sequence; nested
// Fat32* calls on the same volume re-enter it without re-locking.
class VolumeLockScope
{
  public:
    explicit VolumeLockScope(const fat::Volume* v)
        : m_v(v), m_held(fat::Fat32BeginBestEffortForVolume(v, kPrivFsWriteLockTicks))
    {
    }
    ~VolumeLockScope()
    {
        if (m_held)
            fat::Fat32EndBestEffortForVolume(m_v);
    }
    VolumeLockScope(const VolumeLockScope&) = delete;
    VolumeLockScope& operator=(const VolumeLockScope&) = delete;

    bool Held() const { return m_held; }

  private:
    const fat::Volume* m_v;
    bool m_held;
};

bool StrEq(const char* a, const char* b)
{
    duetos::u32 i = 0;
    for (; a[i] != '\0' && b[i] != '\0'; ++i)
        if (a[i] != b[i])
            return false;
    return a[i] == b[i];
}

bool IsRegularFile(const fat::Volume* v, const char* path, bool* exists)
{
    fat::DirEntry e;
    *exists = fat::Fat32LookupPath(v, path, &e);
    return *exists && (e.attributes & 0x10) == 0;
}
} // namespace

bool PrivFsStagingPath(const char* canon, char* out, duetos::u32 cap)
{
    if (canon == nullptr || out == nullptr || cap == 0)
        return false;
    duetos::u32 n = 0;
    while (canon[n] != '\0')
        ++n;
    if (n == 0 || canon[n - 1] == '/')
        return false; // empty, the root itself, or a directory-shaped path
    constexpr duetos::u32 kSuffixLen = sizeof(kPrivFsStagingSuffix) - 1;
    if (n + kSuffixLen + 1 > cap)
        return false;
    for (duetos::u32 i = 0; i < n; ++i)
        out[i] = canon[i];
    for (duetos::u32 i = 0; i < kSuffixLen; ++i)
        out[n + i] = kPrivFsStagingSuffix[i];
    out[n + kSuffixLen] = '\0';
    return true;
}

PrivFsWriteStatus PrivFsWriteReplace(const fat::Volume* v, const char* canon,
                                     const duetos::security::privilege::Roots& roots, const void* data, duetos::u32 len)
{
    if (v == nullptr)
        return PrivFsWriteStatus::NoVolume;
    if (canon == nullptr || (data == nullptr && len != 0))
        return PrivFsWriteStatus::Failed;

    // The staging copy is a second write: it must satisfy the same scope as
    // the target (a single-file root does not cover it, and then the write
    // fails closed instead of touching a path outside the armed scope).
    char staging[512];
    char staging_canon[512];
    if (!PrivFsStagingPath(canon, staging, sizeof(staging)) ||
        !duetos::security::privilege::CanonicalizeAndContain(staging, roots, staging_canon, sizeof(staging_canon)) ||
        !StrEq(staging, staging_canon))
        return PrivFsWriteStatus::BadPath;

    VolumeLockScope lock(v);
    if (!lock.Held())
        return PrivFsWriteStatus::Busy;

    bool final_exists = false;
    const bool final_is_file = IsRegularFile(v, canon, &final_exists);
    if (final_exists && !final_is_file)
        return PrivFsWriteStatus::NotFile;

    // A staging file left beside a live target is a stale duplicate from an
    // earlier write (CommittedStagingRetained, or a crash before cleanup):
    // the target is the authoritative copy, so drop it. With no live target
    // it may be the only copy of the last write; leave it to the replace,
    // which resumes it if it matches these bytes and refuses otherwise.
    bool staging_exists = false;
    if (IsRegularFile(v, staging, &staging_exists) && final_exists)
        (void)fat::Fat32DeleteAtPath(v, staging);

    const fat::Fat32ReplaceStatus st = fat::Fat32ReplaceAtPathPreservingOld(v, canon, staging, data, len);
    switch (st)
    {
    case fat::Fat32ReplaceStatus::Committed:
    case fat::Fat32ReplaceStatus::CommittedStagingRetained:
        return PrivFsWriteStatus::Ok;
    case fat::Fat32ReplaceStatus::OldPreserved:
        // The old target was never touched; a partial staging copy is junk.
        if (final_exists && IsRegularFile(v, staging, &staging_exists))
            (void)fat::Fat32DeleteAtPath(v, staging);
        return PrivFsWriteStatus::OldPreserved;
    case fat::Fat32ReplaceStatus::RecoveryStaged:
        return PrivFsWriteStatus::RecoveryStaged;
    case fat::Fat32ReplaceStatus::Invalid:
        break;
    }
    return PrivFsWriteStatus::Failed;
}

const char* PrivFsWriteError(PrivFsWriteStatus st)
{
    switch (st)
    {
    case PrivFsWriteStatus::Ok:
        return nullptr;
    case PrivFsWriteStatus::NoVolume:
        return "EIO: no volume";
    case PrivFsWriteStatus::Busy:
        return "EBUSY: volume busy";
    case PrivFsWriteStatus::BadPath:
        return "EPERM: staging path outside scope";
    case PrivFsWriteStatus::NotFile:
        return "EISDIR: target is a directory";
    case PrivFsWriteStatus::OldPreserved:
        return "EIO: write failed (old contents preserved)";
    case PrivFsWriteStatus::RecoveryStaged:
        return "EIO: write failed (new contents kept at staging copy)";
    case PrivFsWriteStatus::Failed:
        break;
    }
    return "EIO: write failed";
}

} // namespace duetos::web::priv
