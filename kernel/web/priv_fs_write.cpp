#include "web/priv_fs_write.h"

#include "drivers/storage/block.h"
#include "log/klog.h"
#include "mm/kheap.h"

namespace duetos::web::priv
{

namespace
{
namespace fat = duetos::fs::fat32;
namespace sp = duetos::security::privilege;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr char kLogSub[] = "web/priv-fs";
constexpr u8 kMagic[8] = {'D', 'P', 'W', 'S', 'T', 'G', '0', '1'};
constexpr u32 kPathCap = 512;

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

u32 StrLen(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

bool StrEq(const char* a, const char* b)
{
    u32 i = 0;
    for (; a[i] != '\0' && b[i] != '\0'; ++i)
        if (a[i] != b[i])
            return false;
    return a[i] == b[i];
}

bool EndsWith(const char* s, const char* suffix)
{
    const u32 n = StrLen(s);
    const u32 m = StrLen(suffix);
    return n >= m && StrEq(s + (n - m), suffix);
}

bool Contains(const char* s, const char* needle)
{
    const u32 m = StrLen(needle);
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        u32 j = 0;
        while (j < m && s[i + j] == needle[j])
            ++j;
        if (j == m)
            return true;
    }
    return false;
}

const char* Basename(const char* p)
{
    const char* b = p;
    for (u32 i = 0; p[i] != '\0'; ++i)
        if (p[i] == '/')
            b = &p[i + 1];
    return b;
}

// `base` + `suffix` (+ one digit when digit >= 0) into out[kPathCap], then
// require the result to stay inside `roots` unchanged by canonicalisation.
bool SiblingPath(const char* base, const char* suffix, int digit, const sp::Roots& roots, char* out)
{
    const u32 n = StrLen(base);
    const u32 m = StrLen(suffix);
    const u32 extra = (digit >= 0) ? 1u : 0u;
    if (n + m + extra + 1 > kPathCap)
        return false;
    for (u32 i = 0; i < n; ++i)
        out[i] = base[i];
    for (u32 i = 0; i < m; ++i)
        out[n + i] = suffix[i];
    if (digit >= 0)
        out[n + m] = static_cast<char>('0' + digit);
    out[n + m + extra] = '\0';
    char canon[kPathCap];
    return sp::CanonicalizeAndContain(out, roots, canon, sizeof(canon)) && StrEq(out, canon);
}

u64 Fnv1a64(const u8* p, u64 n)
{
    u64 h = 0xCBF29CE484222325ull;
    for (u64 i = 0; i < n; ++i)
    {
        h ^= p[i];
        h *= 0x100000001B3ull;
    }
    return h;
}

void PutLe(u8* p, u64 v, u32 bytes)
{
    for (u32 i = 0; i < bytes; ++i)
        p[i] = static_cast<u8>(v >> (8u * i));
}

u64 GetLe(const u8* p, u32 bytes)
{
    u64 v = 0;
    for (u32 i = 0; i < bytes; ++i)
        v |= static_cast<u64>(p[i]) << (8u * i);
    return v;
}

enum class Node : u8
{
    Absent,
    File,
    Dir,
};

Node Probe(const fat::Volume* v, const char* path, fat::DirEntry* e)
{
    if (!fat::Fat32LookupPath(v, path, e))
        return Node::Absent;
    return ((e->attributes & 0x10) != 0) ? Node::Dir : Node::File;
}

// True iff `path` is a regular file of exactly `len` bytes equal to `buf`.
bool FileMatches(const fat::Volume* v, const char* path, const u8* buf, u64 len)
{
    fat::DirEntry e;
    if (Probe(v, path, &e) != Node::File || e.size_bytes != len)
        return false;
    u8 chunk[256];
    u64 off = 0;
    while (off < len)
    {
        const u64 take = (len - off < sizeof(chunk)) ? (len - off) : sizeof(chunk);
        if (fat::Fat32ReadAt(v, &e, off, chunk, take) != static_cast<i64>(take))
            return false;
        for (u64 i = 0; i < take; ++i)
            if (chunk[i] != buf[off + i])
                return false;
        off += take;
    }
    return true;
}

// Create `path` (known absent) from buf/len, read it back, flush. A created
// file that does not read back is removed again; a verified one whose flush
// failed is left in place (it holds exactly `buf`) and false is returned.
bool CreateVerified(const fat::Volume* v, const char* path, const u8* buf, u64 len)
{
    fat::DirEntry e;
    if (fat::Fat32CreateAtPath(v, path, buf, len) != static_cast<i64>(len) || !FileMatches(v, path, buf, len))
    {
        if (Probe(v, path, &e) == Node::File)
            (void)fat::Fat32DeleteAtPath(v, path);
        return false;
    }
    return duetos::drivers::storage::BlockDeviceFlush(v->block_handle) == 0;
}

enum class Stage : u8
{
    Absent,     // no staging name
    NotFile,    // a directory sits at the staging name: not ours, untouched
    Unknown,    // could not be classified (I/O error, no memory): touch nothing
    Unverified, // read fine but the size / header / hash do not check out
    Verified,   // a complete staging copy; `buf` holds header + payload
};

struct StagingCopy
{
    Stage state = Stage::Absent;
    u8* buf = nullptr; // KMalloc'd whole file, only when Verified
    u32 payload_len = 0;
};

// Classify the staging file. Only a successful read whose content fails the
// checks is Unverified; anything that merely could not be read is Unknown,
// so a transient fault never makes recovery discard a verified copy.
StagingCopy ReadStaging(const fat::Volume* v, const char* staging)
{
    StagingCopy s;
    fat::DirEntry e;
    const Node n = Probe(v, staging, &e);
    if (n == Node::Absent)
        return s;
    if (n == Node::Dir)
    {
        s.state = Stage::NotFile;
        return s;
    }
    s.state = Stage::Unverified;
    if (e.size_bytes < kPrivFsStagingHeaderBytes || e.size_bytes - kPrivFsStagingHeaderBytes > kPrivFsMaxPayloadBytes)
        return s;
    u8* buf = static_cast<u8*>(mm::KMalloc(e.size_bytes));
    if (buf == nullptr)
    {
        s.state = Stage::Unknown;
        return s;
    }
    const i64 got = fat::Fat32ReadFile(v, &e, buf, e.size_bytes);
    if (got < 0)
    {
        mm::KFree(buf);
        s.state = Stage::Unknown;
        return s;
    }
    const u32 len = static_cast<u32>(GetLe(buf + 8, 4));
    bool ok = got == static_cast<i64>(e.size_bytes) && len == e.size_bytes - kPrivFsStagingHeaderBytes;
    for (u32 i = 0; ok && i < sizeof(kMagic); ++i)
        ok = buf[i] == kMagic[i];
    ok = ok && GetLe(buf + 12, 4) == 0 && GetLe(buf + 24, 8) == Fnv1a64(buf, 24) &&
         GetLe(buf + 16, 8) == Fnv1a64(buf + kPrivFsStagingHeaderBytes, len);
    if (!ok)
    {
        mm::KFree(buf);
        return s;
    }
    s.state = Stage::Verified;
    s.buf = buf;
    s.payload_len = len;
    return s;
}

// Steps 2-4: the verified staging copy exists; make the target hold its
// payload, then drop the staging copy. Never removes the staging copy unless
// the target verified.
PrivFsWriteStatus CommitLocked(const fat::Volume* v, const char* canon, const char* staging, const u8* payload, u32 len)
{
    fat::DirEntry e;
    const Node t = Probe(v, canon, &e);
    if (t == Node::Dir)
        return PrivFsWriteStatus::RecoveryStaged;
    if (t == Node::File && !fat::Fat32DeleteAtPath(v, canon) && Probe(v, canon, &e) != Node::Absent)
        return PrivFsWriteStatus::RecoveryStaged;
    if (!CreateVerified(v, canon, payload, len))
        return PrivFsWriteStatus::RecoveryStaged;
    if (!fat::Fat32DeleteAtPath(v, staging))
        KLOG_WARN_S(kLogSub, "committed; redundant staging copy left for the next recovery", "path", staging);
    return PrivFsWriteStatus::Ok;
}

// Rename an unverifiable staging copy (no target exists) to the first free
// quarantine name. Never deletes it.
bool QuarantineLocked(const fat::Volume* v, const char* canon, const char* staging, const sp::Roots& roots)
{
    char q[kPathCap];
    fat::DirEntry e;
    for (int d = 0; d <= 9; ++d)
    {
        if (!SiblingPath(canon, kPrivFsQuarantineSuffix, d, roots, q))
            return false;
        if (Probe(v, q, &e) != Node::Absent)
            continue;
        if (!fat::Fat32RenameAtPath(v, staging, q))
            return false;
        KLOG_WARN_S(kLogSub, "unverifiable staging copy with no target quarantined", "path", q);
        return true;
    }
    KLOG_WARN_S(kLogSub, "no free quarantine slot for unverifiable staging copy", "path", staging);
    return false;
}

// Step 0 (see the header for the case table). Caller holds the volume lock.
PrivFsRecoverStatus RecoverLocked(const fat::Volume* v, const char* canon, const char* staging, const sp::Roots& roots)
{
    StagingCopy s = ReadStaging(v, staging);
    if (s.state == Stage::Absent || s.state == Stage::NotFile)
        return PrivFsRecoverStatus::Clean;
    if (s.state == Stage::Unknown)
        return PrivFsRecoverStatus::Failed;
    fat::DirEntry e;
    const Node t = Probe(v, canon, &e);
    PrivFsRecoverStatus out = PrivFsRecoverStatus::Failed;
    if (t == Node::Dir)
    {
        // Nothing to promote onto; leave the staging copy alone.
    }
    else if (s.state == Stage::Verified)
    {
        const u8* payload = s.buf + kPrivFsStagingHeaderBytes;
        if (t == Node::File && FileMatches(v, canon, payload, s.payload_len))
        {
            KLOG_WARN_S(kLogSub, "redundant staging copy of a committed write removed", "path", staging);
            out = fat::Fat32DeleteAtPath(v, staging) ? PrivFsRecoverStatus::StaleRemoved : PrivFsRecoverStatus::Failed;
        }
        else
        {
            KLOG_WARN_S(kLogSub, "interrupted write rolled forward from its staging copy", "path", canon);
            out = (CommitLocked(v, canon, staging, payload, s.payload_len) == PrivFsWriteStatus::Ok)
                      ? PrivFsRecoverStatus::Promoted
                      : PrivFsRecoverStatus::Failed;
        }
    }
    else if (t == Node::File)
    {
        // Unverified with a live target: it never got past step 1 (or is a
        // torn step-4 delete after the target verified) - not a copy of
        // anything the target lacks.
        KLOG_WARN_S(kLogSub, "unverified staging copy beside a live target removed", "path", staging);
        out = fat::Fat32DeleteAtPath(v, staging) ? PrivFsRecoverStatus::StaleRemoved : PrivFsRecoverStatus::Failed;
    }
    else
    {
        out =
            QuarantineLocked(v, canon, staging, roots) ? PrivFsRecoverStatus::Quarantined : PrivFsRecoverStatus::Failed;
    }
    if (s.buf != nullptr)
        mm::KFree(s.buf);
    return out;
}

} // namespace

bool PrivFsStagingPath(const char* canon, char* out, u32 cap)
{
    if (canon == nullptr || out == nullptr || cap == 0)
        return false;
    const u32 n = StrLen(canon);
    if (n == 0 || canon[n - 1] == '/')
        return false; // empty, the root itself, or a directory-shaped path
    constexpr u32 kSuffixLen = sizeof(kPrivFsStagingSuffix) - 1;
    if (n + kSuffixLen + 1 > cap)
        return false;
    for (u32 i = 0; i < n; ++i)
        out[i] = canon[i];
    for (u32 i = 0; i < kSuffixLen; ++i)
        out[n + i] = kPrivFsStagingSuffix[i];
    out[n + kSuffixLen] = '\0';
    return true;
}

bool PrivFsEncodeStagingHeader(const void* data, u32 len, u8* out)
{
    if (out == nullptr || len > kPrivFsMaxPayloadBytes || (data == nullptr && len != 0))
        return false;
    for (u32 i = 0; i < sizeof(kMagic); ++i)
        out[i] = kMagic[i];
    PutLe(out + 8, len, 4);
    PutLe(out + 12, 0, 4);
    PutLe(out + 16, Fnv1a64(static_cast<const u8*>(data), len), 8);
    PutLe(out + 24, Fnv1a64(out, 24), 8);
    return true;
}

PrivFsWriteStatus PrivFsWriteReplace(const fat::Volume* v, const char* canon, const sp::Roots& roots, const void* data,
                                     u32 len)
{
    if (v == nullptr)
        return PrivFsWriteStatus::NoVolume;
    if (canon == nullptr || (data == nullptr && len != 0) || len > kPrivFsMaxPayloadBytes)
        return PrivFsWriteStatus::Failed;
    // Recovery copies are this module's alone: fs.write may not forge a
    // staging file or overwrite a quarantined one.
    if (EndsWith(canon, kPrivFsStagingSuffix) || Contains(Basename(canon), kPrivFsQuarantineSuffix))
        return PrivFsWriteStatus::BadPath;
    // The staging copy is a second write: it must satisfy the same scope as
    // the target (a single-file root does not cover it, and then the write
    // fails closed instead of touching a path outside the armed scope).
    char staging[kPathCap];
    if (!PrivFsStagingPath(canon, staging, sizeof(staging)) ||
        !SiblingPath(canon, kPrivFsStagingSuffix, -1, roots, staging))
        return PrivFsWriteStatus::BadPath;

    VolumeLockScope lock(v);
    if (!lock.Held())
        return PrivFsWriteStatus::Busy;

    fat::DirEntry e;
    if (Probe(v, canon, &e) == Node::Dir)
        return PrivFsWriteStatus::NotFile;
    if (RecoverLocked(v, canon, staging, roots) == PrivFsRecoverStatus::Failed)
        return PrivFsWriteStatus::RecoveryPending;
    const bool had_target = Probe(v, canon, &e) == Node::File;

    // Step 1: staging copy = header + payload, verified and flushed.
    const u64 total = static_cast<u64>(kPrivFsStagingHeaderBytes) + len;
    u8* buf = static_cast<u8*>(mm::KMalloc(total));
    if (buf == nullptr)
        return PrivFsWriteStatus::OldPreserved;
    (void)PrivFsEncodeStagingHeader(data, len, buf);
    const u8* src = static_cast<const u8*>(data);
    for (u32 i = 0; i < len; ++i)
        buf[kPrivFsStagingHeaderBytes + i] = src[i];
    if (!CreateVerified(v, staging, buf, total))
    {
        mm::KFree(buf);
        // The target was not touched in this call, and step 0 left it either
        // absent or complete; still re-check before claiming it survived.
        if (Probe(v, staging, &e) == Node::File)
            (void)fat::Fat32DeleteAtPath(v, staging);
        if (had_target && Probe(v, canon, &e) != Node::File)
            return PrivFsWriteStatus::Failed;
        return PrivFsWriteStatus::OldPreserved;
    }

    // Steps 2-4.
    const PrivFsWriteStatus st = CommitLocked(v, canon, staging, buf + kPrivFsStagingHeaderBytes, len);
    mm::KFree(buf);
    return st;
}

PrivFsRecoverStatus PrivFsRecover(const fat::Volume* v, const char* canon, const sp::Roots& roots)
{
    if (v == nullptr)
        return PrivFsRecoverStatus::NoVolume;
    char staging[kPathCap];
    if (canon == nullptr || !PrivFsStagingPath(canon, staging, sizeof(staging)) ||
        !SiblingPath(canon, kPrivFsStagingSuffix, -1, roots, staging))
        return PrivFsRecoverStatus::BadPath;
    VolumeLockScope lock(v);
    if (!lock.Held())
        return PrivFsRecoverStatus::Busy;
    return RecoverLocked(v, canon, staging, roots);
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
        return "EPERM: reserved name or staging path outside scope";
    case PrivFsWriteStatus::NotFile:
        return "EISDIR: target is a directory";
    case PrivFsWriteStatus::OldPreserved:
        return "EIO: write failed (old contents preserved)";
    case PrivFsWriteStatus::RecoveryStaged:
        return "EIO: write failed (new contents kept at staging copy)";
    case PrivFsWriteStatus::RecoveryPending:
        return "EIO: an interrupted earlier write could not be recovered";
    case PrivFsWriteStatus::Failed:
        break;
    }
    return "EIO: write failed";
}

} // namespace duetos::web::priv
