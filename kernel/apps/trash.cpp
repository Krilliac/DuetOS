#include "apps/trash.h"

#include "arch/x86_64/serial.h"
#include "mm/kheap.h"

namespace duetos::apps::trash
{

namespace
{

namespace fat = fs::fat32;

// "TRASH/" + the longest DirEntry name (127 bytes) + NUL fits.
constexpr u32 kPathCap = 160;

// Build "TRASH/<name>" into `out` (`kPathCap` bytes). Fails closed
// (returns false, `out[0] == '\0'`) when the path does not fit: a
// silently truncated path names a different file. The leading
// slash is omitted; Fat32 path APIs tolerate either form.
bool BuildTrashPath(char* out, const char* name)
{
    out[0] = '\0';
    if (name == nullptr || name[0] == '\0')
        return false;
    u32 i = 0;
    for (const char* p = kTrashDir; *p != '\0'; ++p)
        out[i++] = *p;
    out[i++] = '/';
    for (u32 j = 0; name[j] != '\0'; ++j)
    {
        if (i + 1 >= kPathCap)
        {
            out[0] = '\0';
            return false;
        }
        out[i++] = name[j];
    }
    out[i] = '\0';
    return true;
}

// Last component of a volume-relative path ("SUB/A.TXT" -> "A.TXT").
const char* LeafOf(const char* path)
{
    const char* leaf = path;
    for (const char* p = path; *p != '\0'; ++p)
    {
        if (*p == '/')
            leaf = p + 1;
    }
    return leaf;
}

// FNV-1a 64 over the copied bytes: the copy is verified by
// re-reading the destination and comparing digests before the
// source is deleted. Detects a wrong / zeroed / short copy; it is
// not a cryptographic check (nothing adversarial is in the loop).
constexpr u64 kFnvOffset = 0xCBF29CE484222325ULL;
constexpr u64 kFnvPrime = 0x100000001B3ULL;

u64 Fnv1a(u64 h, const u8* p, u64 n)
{
    for (u64 i = 0; i < n; ++i)
    {
        h ^= p[i];
        h *= kFnvPrime;
    }
    return h;
}

// Identity of one file incarnation (fat32.h DirEntry slot_pos /
// slot_gen). Used to delete only the file this operation created
// or copied, never "whatever now has that name".
struct FileIdentity
{
    u64 slot_pos;
    u64 slot_gen;
};

bool AllowIfSameIdentity(const fat::Volume* /*v*/, const fat::DirEntry& e, void* ctx)
{
    const auto* id = static_cast<const FileIdentity*>(ctx);
    return e.slot_pos == id->slot_pos && e.slot_gen == id->slot_gen;
}

// Delete `path` iff it is still the incarnation `id` (lookup, check
// and unlink under one FAT32 volume-guard hold).
bool DeleteIfSame(const fat::Volume* v, const char* path, const FileIdentity& id)
{
    FileIdentity copy = id;
    return fat::Fat32DeleteAtPathIf(v, path, AllowIfSameIdentity, &copy) == fat::Fat32GuardedStatus::Ok;
}

// One bounded hold of the volume lock across a whole move / restore.
// Every nested Fat32 call re-enters it (the guard is owner-recursive),
// so lookup, identity check, create (including the empty-file create +
// identity lookup, which no stream callback covers), copy, verify and
// delete form one critical section: no other task can create, rename
// or unlink a name in between. Bounded so a wedged FAT32 writer turns
// into a refused move, not a hung UI thread.
constexpr u64 kTrashLockTicks = 1000; // 10 s at 100 Hz

class VolumeHold
{
  public:
    explicit VolumeHold(const fat::Volume* v) : m_v(v), m_held(fat::Fat32BeginBestEffortForVolume(v, kTrashLockTicks))
    {
    }
    ~VolumeHold()
    {
        if (m_held)
            fat::Fat32EndBestEffortForVolume(m_v);
    }
    VolumeHold(const VolumeHold&) = delete;
    VolumeHold& operator=(const VolumeHold&) = delete;
    bool Held() const { return m_held; }

  private:
    const fat::Volume* m_v;
    bool m_held;
};

// Streaming-copy context for Fat32ReadFileStream.
//
// Fat32ReadFileStream hands the callback the volume's scratch
// buffer while it holds the (owner-recursive) volume guard. The
// Fat32 create / append calls below re-enter that guard and reuse
// the SAME scratch (CreateInDir zeroes it before filling it from
// `src`), so writing straight from `data` stored zeros. Every chunk
// is therefore copied into `bounce` (owned by StreamCopy, never
// touched by FAT32) before any FAT32 call.
struct CopyCtx
{
    const fat::Volume* v;
    const char* dst_path;
    u8* bounce;
    u64 bounce_cap;
    bool created; // this operation created dst_path (identity below is valid)
    bool failed;
    FileIdentity dst_id;
    u64 copied;
    u64 digest; // FNV-1a over the source bytes, as read
};

// Create the destination with the first chunk and record its
// identity. A failed create (e.g. something else took the name)
// leaves `created` false so the caller never deletes that file.
// Runs under the caller's VolumeHold, so create + lookup cannot be
// split by another task.
bool CreateDestination(CopyCtx* c, const u8* data, u64 len)
{
    if (fat::Fat32CreateAtPath(c->v, c->dst_path, data, len) != static_cast<i64>(len))
        return false;
    c->created = true;
    fat::DirEntry made;
    if (!fat::Fat32LookupPath(c->v, c->dst_path, &made))
        return false;
    c->dst_id = FileIdentity{made.slot_pos, made.slot_gen};
    return true;
}

bool CopyChunkCb(const u8* data, u64 len, void* ctx_v)
{
    auto* c = static_cast<CopyCtx*>(ctx_v);
    if (c->failed)
        return false;
    if (len > c->bounce_cap)
    {
        c->failed = true;
        return false;
    }
    for (u64 i = 0; i < len; ++i)
        c->bounce[i] = data[i];
    c->digest = Fnv1a(c->digest, c->bounce, len);

    bool ok = false;
    if (!c->created)
    {
        ok = CreateDestination(c, c->bounce, len);
    }
    else
    {
        // Identity-addressed append: lands in the file this copy
        // created even if its name was taken over meanwhile.
        ok = fat::Fat32AppendAtSlot(c->v, c->dst_id.slot_pos, c->dst_id.slot_gen, c->bounce, len) ==
             static_cast<i64>(len);
    }
    if (!ok)
    {
        c->failed = true;
        return false;
    }
    c->copied += len;
    return true;
}

struct DigestCtx
{
    u64 bytes;
    u64 digest;
};

// Read-only digest pass; never calls FAT32, so reading straight
// from the stream's scratch is safe here.
bool DigestChunkCb(const u8* data, u64 len, void* ctx_v)
{
    auto* d = static_cast<DigestCtx*>(ctx_v);
    d->digest = Fnv1a(d->digest, data, len);
    d->bytes += len;
    return true;
}

// Stream-copy the regular file `src` (already resolved from
// `src_path`) to `dst_path`, then verify the destination (same
// identity, size and FNV-1a digest as the bytes read). The
// destination MUST NOT exist (the caller screened collisions; a
// file that appears meanwhile makes the create fail). On any
// failure removes only a destination THIS call created (identity-
// checked) and returns false; the source is never touched.
bool StreamCopy(const fat::Volume* v, const fat::DirEntry& src, const char* dst_path, bool* verify_failed)
{
    if ((src.attributes & 0x10) != 0)
        return false; // refuse directory copy

    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    if (cluster_bytes == 0)
        return false;
    CopyCtx ctx{v, dst_path, nullptr, cluster_bytes, false, false, FileIdentity{0, 0}, 0, kFnvOffset};

    bool ok = false;
    if (src.size_bytes == 0)
    {
        // Zero-byte file: ReadFileStream fires no chunk.
        ok = CreateDestination(&ctx, nullptr, 0);
    }
    else
    {
        ctx.bounce = static_cast<u8*>(mm::KMalloc(cluster_bytes));
        if (ctx.bounce == nullptr)
            return false;
        const bool stream_ok = fat::Fat32ReadFileStream(v, &src, CopyChunkCb, &ctx);
        mm::KFree(ctx.bounce);
        ctx.bounce = nullptr;
        ok = stream_ok && !ctx.failed && ctx.copied == src.size_bytes;
    }

    if (ok)
    {
        fat::DirEntry dst;
        ok = fat::Fat32LookupPath(v, dst_path, &dst) && dst.slot_pos == ctx.dst_id.slot_pos &&
             dst.slot_gen == ctx.dst_id.slot_gen && dst.size_bytes == src.size_bytes;
        if (ok && src.size_bytes != 0)
        {
            DigestCtx check{0, kFnvOffset};
            ok = fat::Fat32ReadFileStream(v, &dst, DigestChunkCb, &check) && check.bytes == src.size_bytes &&
                 check.digest == ctx.digest;
        }
        if (!ok)
            *verify_failed = true; // logged by the caller after the volume hold is released
    }

    if (!ok && ctx.created)
        (void)DeleteIfSame(v, dst_path, ctx.dst_id);
    return ok;
}

// Why a move / restore ended the way it did. Everything that runs under
// the VolumeHold only records this; the log line is written after the
// hold is released (fat32.cpp: no SerialWrite / klog inside a FAT32
// mutex scope).
enum class Why : u8
{
    Busy,
    NoTrashDir,
    SourceMissing,
    NotRegularFile,
    IdentityMismatch,
    PathTooLong,
    Collision,
    CopyFailed,
    VerifyFailed,
    SourceDeleteFailed,
    OkRename,
    OkStream,
};

const char* WhyText(Why w)
{
    switch (w)
    {
    case Why::Busy:
        return "FAT32 volume busy";
    case Why::NoTrashDir:
        return "cannot ensure /TRASH";
    case Why::SourceMissing:
        return "source not found";
    case Why::NotRegularFile:
        return "source is not a regular file";
    case Why::IdentityMismatch:
        return "path names a different file than the listed entry";
    case Why::PathTooLong:
        return "path too long";
    case Why::Collision:
        return "name collision";
    case Why::CopyFailed:
        return "stream copy FAILED, source kept";
    case Why::VerifyFailed:
        return "copy verify FAILED (size / content mismatch), source kept";
    case Why::SourceDeleteFailed:
        return "copy verified but source delete FAILED (both live)";
    case Why::OkRename:
        return "OK (rename)";
    case Why::OkStream:
        return "OK (stream)";
    }
    return "?";
}

void LogOutcome(const char* op, Why why, const char* subject)
{
    using arch::SerialWrite;
    // Success keeps the historical "[trash] move OK (rename): X" shape.
    const bool ok = why == Why::OkRename || why == Why::OkStream;
    SerialWrite("[trash] ");
    SerialWrite(op);
    SerialWrite(ok ? " " : ": ");
    SerialWrite(WhyText(why));
    SerialWrite(": ");
    SerialWrite(subject);
    SerialWrite("\n");
}

// Copy `src_path` to `dst_path` and, only once the copy verified,
// delete the source incarnation that was copied. Caller holds the
// VolumeHold. A source-delete failure after a verified copy leaves both
// copies live, never neither.
Why CopyThenDeleteSource(const fat::Volume* v, const fat::DirEntry& src, const char* src_path, const char* dst_path)
{
    bool verify_failed = false;
    if (!StreamCopy(v, src, dst_path, &verify_failed))
        return verify_failed ? Why::VerifyFailed : Why::CopyFailed;
    if (!DeleteIfSame(v, src_path, FileIdentity{src.slot_pos, src.slot_gen}))
        return Why::SourceDeleteFailed;
    return Why::OkStream;
}

Why TrashMoveHeld(const fat::Volume* v, const char* src_path, const char* leaf, const fat::DirEntry* expect)
{
    if (!TrashEnsureDir(v))
        return Why::NoTrashDir;

    // Source must exist + be a regular file.
    fat::DirEntry src;
    if (!fat::Fat32LookupPath(v, src_path, &src))
        return Why::SourceMissing;
    if ((src.attributes & 0x10) != 0)
        return Why::NotRegularFile;
    if (expect != nullptr && expect->slot_pos != 0 &&
        (src.slot_pos != expect->slot_pos || src.slot_gen != expect->slot_gen))
        return Why::IdentityMismatch;

    char dst_path[kPathCap];
    if (!BuildTrashPath(dst_path, leaf))
        return Why::PathTooLong;

    // Collision check -- an existing trash entry with the same name is
    // the v0 "user must empty first" case.
    fat::DirEntry dst_probe;
    if (fat::Fat32LookupPath(v, dst_path, &dst_probe))
        return Why::Collision;

    // Cheap path first: Fat32RenameAtPath uses a 64 KiB bounce buffer.
    if (src.size_bytes <= 64 * 1024 && fat::Fat32RenameAtPath(v, src_path, dst_path))
        return Why::OkRename;

    // Streaming path. Required for files > 64 KiB (e.g. 1024x768
    // screenshots ~ 3 MiB) and as a fallback when the rename path's
    // bounce-buffer alloc fails. The source is deleted only after the
    // trash copy verified.
    return CopyThenDeleteSource(v, src, src_path, dst_path);
}

Why TrashRestoreHeld(const fat::Volume* v, const char* name)
{
    char src_path[kPathCap];
    if (!BuildTrashPath(src_path, name))
        return Why::PathTooLong;

    fat::DirEntry src;
    if (!fat::Fat32LookupPath(v, src_path, &src))
        return Why::SourceMissing;
    if ((src.attributes & 0x10) != 0)
        return Why::NotRegularFile;

    // Refuse if a file with the same name already exists in the root --
    // restore must be unambiguous.
    // GAP: no original-path record -- an item trashed from a
    // subdirectory restores into the volume root; revisit when /TRASH
    // grows a sidecar index of original paths.
    fat::DirEntry root_probe;
    if (fat::Fat32LookupPath(v, name, &root_probe))
        return Why::Collision;

    // Cheap path: small file -> rename.
    if (src.size_bytes <= 64 * 1024 && fat::Fat32RenameAtPath(v, src_path, name))
        return Why::OkRename;
    return CopyThenDeleteSource(v, src, src_path, name);
}

} // namespace

bool TrashEnsureDir(const fat::Volume* v)
{
    if (v == nullptr)
        return false;
    fat::DirEntry probe;
    if (fat::Fat32LookupPath(v, kTrashDir, &probe))
    {
        // Sanity: refuse to use a regular file as the trash dir.
        return (probe.attributes & 0x10) != 0;
    }
    return fat::Fat32MkdirAtPath(v, kTrashDir);
}

MoveResult TrashMove(const fat::Volume* v, const char* src_path, const fat::DirEntry* expect)
{
    if (v == nullptr || src_path == nullptr || src_path[0] == '\0')
        return MoveResult::Failed;
    const char* const leaf = LeafOf(src_path);
    if (leaf[0] == '\0')
        return MoveResult::Failed;
    Why why = Why::Busy;
    {
        const VolumeHold hold(v);
        if (hold.Held())
            why = TrashMoveHeld(v, src_path, leaf, expect);
    }
    LogOutcome("move", why, src_path); // after the hold is released
    if (why == Why::OkRename || why == Why::OkStream)
        return MoveResult::Ok;
    return why == Why::Collision ? MoveResult::Collision : MoveResult::Failed;
}

bool TrashRestore(const fat::Volume* v, const char* name)
{
    if (v == nullptr || name == nullptr || name[0] == '\0')
        return false;
    Why why = Why::Busy;
    {
        const VolumeHold hold(v);
        if (hold.Held())
            why = TrashRestoreHeld(v, name);
    }
    LogOutcome("restore", why, name); // after the hold is released
    return why == Why::OkRename || why == Why::OkStream;
}

bool TrashPermDelete(const fat::Volume* v, const char* name)
{
    if (v == nullptr || name == nullptr || name[0] == '\0')
        return false;
    char path[kPathCap];
    if (!BuildTrashPath(path, name))
        return false;
    return fat::Fat32DeleteAtPath(v, path);
}

u32 TrashList(const fat::Volume* v, fat::DirEntry* out, u32 cap)
{
    if (v == nullptr || out == nullptr || cap == 0)
        return 0;
    fat::DirEntry probe;
    if (!fat::Fat32LookupPath(v, kTrashDir, &probe))
        return 0;
    if ((probe.attributes & 0x10) == 0)
        return 0;
    fat::DirEntry tmp[fat::kMaxDirEntries];
    const u32 n = fat::Fat32ListDirByCluster(v, probe.first_cluster, tmp, fat::kMaxDirEntries);
    u32 written = 0;
    for (u32 i = 0; i < n && written < cap; ++i)
    {
        // Skip subdirectories. The trash should hold regular
        // files only in v0; if a future slice lets users put a
        // directory in the trash, this filter goes away.
        if ((tmp[i].attributes & 0x10) != 0)
            continue;
        out[written++] = tmp[i];
    }
    return written;
}

u32 TrashEmpty(const fat::Volume* v)
{
    fat::DirEntry list[fat::kMaxDirEntries];
    const u32 n = TrashList(v, list, fat::kMaxDirEntries);
    u32 deleted = 0;
    for (u32 i = 0; i < n; ++i)
    {
        char path[kPathCap];
        if (BuildTrashPath(path, list[i].name) && fat::Fat32DeleteAtPath(v, path))
            ++deleted;
    }
    return deleted;
}

namespace
{

// Streamed (> 64 KiB, so not the rename fast path) move + restore
// round trip whose content is checked by digest at every hop. This
// is the path that used to write zeros into /TRASH and then delete
// the original (E-B6). Returns true on success.
bool StreamedRoundTrip(const fat::Volume* v)
{
    constexpr const char kName[] = "TRSTRM.BIN";
    constexpr u64 kSize = 64 * 1024 + 3 * 4096 + 17;
    constexpr u64 kStep = 4096;
    char trash_path[kPathCap];
    if (!BuildTrashPath(trash_path, kName))
        return false;
    fat::Fat32DeleteAtPath(v, kName);
    fat::Fat32DeleteAtPath(v, trash_path);

    u8* const buf = static_cast<u8*>(mm::KMalloc(kStep));
    if (buf == nullptr)
        return false;
    u64 want = kFnvOffset;
    bool ok = true;
    for (u64 off = 0; ok && off < kSize; off += kStep)
    {
        const u64 n = (kSize - off < kStep) ? (kSize - off) : kStep;
        for (u64 i = 0; i < n; ++i)
            buf[i] = static_cast<u8>(((off + i) * 131u + 7u) ^ ((off + i) >> 8));
        want = Fnv1a(want, buf, n);
        const i64 w = (off == 0) ? fat::Fat32CreateAtPath(v, kName, buf, n) : fat::Fat32AppendAtPath(v, kName, buf, n);
        ok = (w == static_cast<i64>(n));
    }
    mm::KFree(buf);

    const auto digest_of = [v](const char* path, u64* out_size) -> u64
    {
        fat::DirEntry e;
        if (!fat::Fat32LookupPath(v, path, &e))
            return 0;
        DigestCtx d{0, kFnvOffset};
        if (!fat::Fat32ReadFileStream(v, &e, DigestChunkCb, &d))
            return 0;
        *out_size = d.bytes;
        return d.digest;
    };
    u64 size = 0;
    fat::DirEntry probe;
    ok = ok && TrashMove(v, kName) == MoveResult::Ok;
    ok = ok && !fat::Fat32LookupPath(v, kName, &probe);
    ok = ok && digest_of(trash_path, &size) == want && size == kSize;
    ok = ok && TrashRestore(v, kName);
    size = 0;
    ok = ok && digest_of(kName, &size) == want && size == kSize;

    fat::Fat32DeleteAtPath(v, kName);
    fat::Fat32DeleteAtPath(v, trash_path);
    return ok;
}

} // namespace

void TrashSelfTest()
{
    using arch::SerialWrite;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        SerialWrite("[trash] self-test SKIP: no FAT32 volume\n");
        return;
    }

    constexpr const char kTestName[] = "TRTEST.BIN";
    constexpr u8 kPayload[] = {0xDE, 0xAD, 0xBE, 0xEF, 0x55, 0xAA, 0x42, 0x00};
    constexpr u32 kPayloadLen = sizeof(kPayload);

    // Pre-clean any leftovers from a previous run (in either
    // location). Tests must be idempotent.
    fat::Fat32DeleteAtPath(v, kTestName);
    char trash_path[kPathCap];
    (void)BuildTrashPath(trash_path, kTestName); // fixed short name: always fits
    fat::Fat32DeleteAtPath(v, trash_path);

    // Plant the source file.
    if (fat::Fat32CreateAtPath(v, kTestName, kPayload, kPayloadLen) < 0)
    {
        SerialWrite("[trash] self-test FAILED (cannot plant source)\n");
        return;
    }

    // Move to trash.
    bool pass = (TrashMove(v, kTestName) == MoveResult::Ok);
    fat::DirEntry probe;
    if (pass && fat::Fat32LookupPath(v, kTestName, &probe))
        pass = false; // source still present after move
    if (pass && !fat::Fat32LookupPath(v, trash_path, &probe))
        pass = false; // dest missing after move

    // Restore.
    if (pass && !TrashRestore(v, kTestName))
        pass = false;
    if (pass && !fat::Fat32LookupPath(v, kTestName, &probe))
        pass = false; // source missing after restore
    if (pass && fat::Fat32LookupPath(v, trash_path, &probe))
        pass = false; // trash entry still present after restore

    // Verify the restored content matches the original payload.
    if (pass)
    {
        u8 read_buf[kPayloadLen + 4]{};
        const i64 got = fat::Fat32ReadFile(v, &probe, read_buf, sizeof(read_buf));
        if (got != static_cast<i64>(kPayloadLen))
            pass = false;
        for (u32 i = 0; pass && i < kPayloadLen; ++i)
        {
            if (read_buf[i] != kPayload[i])
                pass = false;
        }
    }

    // Re-delete (move to trash) + permanent-delete from trash.
    if (pass && TrashMove(v, kTestName) != MoveResult::Ok)
        pass = false;
    if (pass && !TrashPermDelete(v, kTestName))
        pass = false;
    if (pass && fat::Fat32LookupPath(v, trash_path, &probe))
        pass = false; // trash entry still there after PermDelete

    // Final cleanup — make sure neither name lingers if a step
    // bailed out partway.
    fat::Fat32DeleteAtPath(v, kTestName);
    fat::Fat32DeleteAtPath(v, trash_path);

    if (pass && !StreamedRoundTrip(v))
    {
        SerialWrite("[trash] self-test FAILED (streamed copy content)\n");
        pass = false;
    }

    SerialWrite(pass ? "[trash] self-test OK (move + restore + perm-delete round-trip, streamed)\n"
                     : "[trash] self-test FAILED\n");
}

} // namespace duetos::apps::trash
