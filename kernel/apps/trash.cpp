#include "apps/trash.h"
#include "util/compiler.h"

#include "apps/trash_origin.h"
#include "arch/x86_64/serial.h"
#include "mm/kheap.h"

namespace duetos::apps::trash
{

namespace
{

namespace fat = fs::fat32;
namespace origin = trash::origin;

// "TRASH/" + the longest DirEntry name (127 bytes) + NUL fits.
constexpr u32 kPathCap = 160;
static_assert(kPathCap == origin::kPathCap, "origin records hold a whole trash path");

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

DUETOS_NO_SANITIZE_WRAP u64 Fnv1a(u64 h, const u8* p, u64 n)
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
    NotDirectory,
    IdentityMismatch,
    PathTooLong,
    Collision,
    NotEmpty,
    CopyFailed,
    VerifyFailed,
    SourceDeleteFailed,
    RemoveIncomplete,
    BothNames,
    DirOpFailed,
    Blocked,
    TooBig,
    IntoItself,
    ListChanged,
    NoMemory,
    OkRename,
    OkStream,
    OkCopy,
    OkDir,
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
    case Why::NotDirectory:
        return "not a folder";
    case Why::NotEmpty:
        return "folder is not empty";
    case Why::DirOpFailed:
        return "folder operation FAILED";
    case Why::Blocked:
        return "refused: a protected entry is inside, or the folder is /TRASH";
    case Why::TooBig:
        return "folder tree too deep, or a folder holds too many entries";
    case Why::IntoItself:
        return "destination is inside the source folder";
    case Why::ListChanged:
        return "folder listing changed or could not be read";
    case Why::NoMemory:
        return "out of memory";
    case Why::OkCopy:
        return "OK (copy)";
    case Why::OkDir:
        return "OK (folder)";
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
    case Why::RemoveIncomplete:
        return "folder remove stopped part-way (some entries are gone)";
    case Why::BothNames:
        return "device error: the folder shows under both names, volume now read-only";
    case Why::OkRename:
        return "OK (rename)";
    case Why::OkStream:
        return "OK (stream)";
    }
    return "?";
}

bool IsOk(Why w)
{
    return w == Why::OkRename || w == Why::OkStream || w == Why::OkCopy || w == Why::OkDir;
}

MoveResult ResultOf(Why w)
{
    if (IsOk(w))
        return MoveResult::Ok;
    if (w == Why::Collision)
        return MoveResult::Collision;
    if (w == Why::NotEmpty)
        return MoveResult::NotEmpty;
    if (w == Why::Blocked)
        return MoveResult::Blocked;
    if (w == Why::TooBig)
        return MoveResult::TooBig;
    if (w == Why::PathTooLong)
        return MoveResult::PathTooLong;
    if (w == Why::IntoItself)
        return MoveResult::IntoItself;
    if (w == Why::RemoveIncomplete || w == Why::BothNames)
        return MoveResult::Partial;
    return MoveResult::Failed;
}

void LogOutcome(const char* op, Why why, const char* subject)
{
    using arch::SerialWrite;
    // Success keeps the historical "[trash] move OK (rename): X" shape.
    const bool ok = IsOk(why);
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

// ---- original-path records (trash_origin.h) ---------------------------
// Caller holds the VolumeHold for all three.
void DropOrigin(const fat::Volume* v, const char* name)
{
    char side[origin::kSidecarPathCap];
    if (origin::SidecarPath(name, side, sizeof(side)))
        (void)fat::Fat32DeleteAtPath(v, side);
}

// Best effort: a missing record only means the item restores into the
// volume root. The stale record of an earlier same-named item is dropped
// first and unconditionally, so a failed write can never leave this item
// pointing at the earlier item's folder.
bool WriteOriginHeld(const fat::Volume* v, const char* leaf, const char* src_path)
{
    DropOrigin(v, leaf);
    char side[origin::kSidecarPathCap];
    char rec[origin::kRecordCap];
    if (!origin::SidecarPath(leaf, side, sizeof(side)))
        return false;
    const u32 n = origin::EncodeRecord(leaf, src_path, rec, sizeof(rec));
    if (n == 0)
        return false;
    fat::DirEntry meta;
    if (!fat::Fat32LookupPath(v, origin::kMetaDir, &meta))
    {
        if (!fat::Fat32MkdirAtPath(v, origin::kMetaDir))
            return false;
    }
    else if ((meta.attributes & 0x10) == 0)
    {
        return false;
    }
    return fat::Fat32CreateAtPath(v, side, rec, n) == static_cast<i64>(n);
}

// Restore target of trash entry `name` into out[kPathCap]: its recorded
// original path when the record decodes and that folder still exists.
// False = no usable record.
bool ReadOriginHeld(const fat::Volume* v, const char* name, char* out)
{
    char side[origin::kSidecarPathCap];
    if (!origin::SidecarPath(name, side, sizeof(side)))
        return false;
    fat::DirEntry e;
    if (!fat::Fat32LookupPath(v, side, &e) || (e.attributes & 0x10) != 0 || e.size_bytes == 0 ||
        e.size_bytes > origin::kRecordCap)
        return false;
    char rec[origin::kRecordCap];
    if (fat::Fat32ReadFile(v, &e, rec, e.size_bytes) != static_cast<i64>(e.size_bytes))
        return false;
    if (!origin::DecodeRecord(rec, static_cast<u32>(e.size_bytes), name, out, kPathCap))
        return false;
    u32 len = 0;
    while (out[len] != '\0')
        ++len;
    const u32 ls = origin::LeafStart(out, len);
    if (ls == 0)
        return true; // came from the volume root
    char parent[kPathCap];
    for (u32 i = 0; i + 1 < ls; ++i)
        parent[i] = out[i];
    parent[ls - 1] = '\0';
    fat::DirEntry pd;
    return fat::Fat32LookupPath(v, parent, &pd) && (pd.attributes & 0x10) != 0;
}

// ---- regular-file move / copy ------------------------------------------
// Resolve the source (a regular file, the listed incarnation when
// `expect` carries an identity) and refuse an existing destination.
// Caller holds the VolumeHold.
bool ScreenRegularHeld(const fat::Volume* v, const char* src_path, const char* dst_path, const fat::DirEntry* expect,
                       fat::DirEntry* src, Why* why)
{
    if (!fat::Fat32LookupPath(v, src_path, src))
    {
        *why = Why::SourceMissing;
        return false;
    }
    if ((src->attributes & 0x10) != 0)
    {
        *why = Why::NotRegularFile;
        return false;
    }
    if (expect != nullptr && expect->slot_pos != 0 &&
        (src->slot_pos != expect->slot_pos || src->slot_gen != expect->slot_gen))
    {
        *why = Why::IdentityMismatch;
        return false;
    }
    fat::DirEntry dst_probe;
    if (fat::Fat32LookupPath(v, dst_path, &dst_probe))
    {
        *why = Why::Collision;
        return false;
    }
    return true;
}

Why MoveRegularHeld(const fat::Volume* v, const char* src_path, const char* dst_path, const fat::DirEntry* expect)
{
    fat::DirEntry src;
    Why why = Why::Busy;
    if (!ScreenRegularHeld(v, src_path, dst_path, expect, &src, &why))
        return why;
    // Cheap path first: Fat32RenameAtPath moves the record, the data stays put.
    if (src.size_bytes <= 64 * 1024 && fat::Fat32RenameAtPath(v, src_path, dst_path))
        return Why::OkRename;
    // Files over 64 KiB, and the fallback when the rename is refused. The
    // source is deleted only after the copy verified.
    // GAP: the rename has no size cap any more, so large files could move in
    // place too - revisit together with the self-test and host tests that
    // reach the streamed move through this limit.
    return CopyThenDeleteSource(v, src, src_path, dst_path);
}

// Verified copy; the source is never touched.
Why CopyRegularHeld(const fat::Volume* v, const char* src_path, const char* dst_path, const fat::DirEntry* expect)
{
    fat::DirEntry src;
    Why why = Why::Busy;
    if (!ScreenRegularHeld(v, src_path, dst_path, expect, &src, &why))
        return why;
    bool verify_failed = false;
    if (!StreamCopy(v, src, dst_path, &verify_failed))
        return verify_failed ? Why::VerifyFailed : Why::CopyFailed;
    return Why::OkCopy;
}

// ---- empty folders -------------------------------------------------------
// Remove folder `path` (the listed incarnation when `expect` has an
// identity) iff it is empty. The listing skips "." / "..", so any listed
// entry means NotEmpty. A listing that fails (I/O error, corrupt chain) is
// DirOpFailed, never empty; Fat32RmdirAtPath is a second backstop: it refuses
// a folder that has entries or whose chain cannot be read (fat32.h).
Why DirRemoveHeld(const fat::Volume* v, const char* path, const fat::DirEntry* expect)
{
    fat::DirEntry d;
    if (!fat::Fat32LookupPath(v, path, &d))
        return Why::SourceMissing;
    if ((d.attributes & 0x10) == 0)
        return Why::NotDirectory;
    if (expect != nullptr && expect->slot_pos != 0 &&
        (d.slot_pos != expect->slot_pos || d.slot_gen != expect->slot_gen))
        return Why::IdentityMismatch;
    fat::DirEntry first;
    u32 found = 0;
    if (!fat::Fat32ListDirByClusterChecked(v, d.first_cluster, &first, 1, &found))
        return Why::DirOpFailed; // unreadable folder: never treated as empty
    if (found != 0)
        return Why::NotEmpty;
    return fat::Fat32RmdirAtPath(v, path) ? Why::OkDir : Why::DirOpFailed;
}

// ---- folder trees --------------------------------------------------------
// GAP: a folder copy carries no timestamps or attribute bits - revisit when
// fs/fat32 can create an entry with them.
constexpr u32 kTreePathCap = 1280;
constexpr u32 kTreeRemoveBudget = 1u << 22; // steps; every step removes or descends
// A move only looks at the tree, so it takes any folder size and far deeper
// nesting; the entry bound ends the walk of a damaged, cyclic tree.
constexpr u32 kTreeScreenDepth = 128;
constexpr u32 kTreeScreenEntries = 1u << 20;

// Work area of one folder verb (KMalloc'd: too large for a task stack).
// `src` / `dst` hold the path of the entry being visited; the marks are
// the path lengths to cut back to when a level is left.
struct TreeWork
{
    char src[kTreePathCap];
    char dst[kTreePathCap];
    u32 src_len;
    u32 dst_len;
    bool has_dst;
    bool paged;                 // list folders in pages, bounds as for a move
    u64 page[kTreeScreenDepth]; // first record of the page being visited
    u32 idx[kTreeScreenDepth];
    u32 cluster[kTreeScreenDepth];
    u32 count[kTreeScreenDepth];
    u32 src_mark[kTreeScreenDepth];
    u32 dst_mark[kTreeScreenDepth];
    fat::DirEntry list[kTreeListCap];
};

// Copy `path` (trailing slashes dropped) into a kTreePathCap buffer.
bool TreeSetPath(char* out, u32* len, const char* path)
{
    u32 i = 0;
    for (; path[i] != '\0'; ++i)
    {
        if (i + 1 >= kTreePathCap)
            return false;
        out[i] = path[i];
    }
    while (i > 0 && out[i - 1] == '/')
        --i;
    out[i] = '\0';
    *len = i;
    return i != 0;
}

// Is `path` the volume root (empty, or slashes only)?
bool IsRootPath(const char* path)
{
    while (*path == '/')
        ++path;
    return *path == '\0';
}

// Append "/<name>"; false (path unchanged) when it does not fit.
bool TreeAppend(char* path, u32* len, const char* name)
{
    u32 n = 0;
    while (name[n] != '\0')
        ++n;
    if (n == 0 || u64(*len) + 1 + n + 1 > kTreePathCap)
        return false;
    path[(*len)++] = '/';
    for (u32 j = 0; j < n; ++j)
        path[(*len)++] = name[j];
    path[*len] = '\0';
    return true;
}

// Can the FAT32 calls still change an entry of the folder w->dst? They take a
// folder path of at most fat::kParentPathCap bytes, lookups take any: past the
// limit an entry would show but could not be written, renamed or deleted.
bool TreeDstChangeable(const TreeWork& w)
{
    u32 lead = 0;
    while (w.dst[lead] == '/')
        ++lead;
    return w.dst_len - lead < fat::kParentPathCap;
}

// A listed name is usable as a path component only when it is whole (one
// that fills the decoder buffer may be cut) and holds no separator (a
// crafted long name with one would resolve somewhere else).
bool TreeNameUsable(const fat::DirEntry& e)
{
    u32 n = 0;
    for (; n < sizeof(e.name) && e.name[n] != '\0'; ++n)
    {
        if (e.name[n] == '/' || e.name[n] == '\\')
            return false;
    }
    return n != 0 && n + 1 < sizeof(e.name);
}

void TreeCut(TreeWork* w, u32 d)
{
    w->src_len = w->src_mark[d];
    w->src[w->src_len] = '\0';
    if (w->has_dst)
    {
        w->dst_len = w->dst_mark[d];
        w->dst[w->dst_len] = '\0';
    }
}

// Depth-first, parents before children, over the folder whose first
// cluster is `root_cluster` and whose path is in w->src (and w->dst).
// `visit(entry, is_dir, &why)` sees each entry with both paths extended to
// it; returning false stops the walk with `why`. One listing buffer: a
// parent is listed again when its subfolder is done, which is sound
// because the caller holds the volume and never changes the source while
// walking it (a listing that changed size stops the walk). On Ok the
// paths are back at the root; on a stop they are left where it happened.
template <typename Visit> Why TreeWalkHeld(const fat::Volume* v, TreeWork* w, u32 root_cluster, Visit visit)
{
    const u32 max_depth = w->paged ? kTreeScreenDepth : kTreeMaxDepth;
    u32 d = 0;
    u32 n = 0;
    u32 seen = 0;
    u64 next_page = 0;
    bool last_page = true;
    bool relist = true;
    bool first_list = true;
    w->idx[0] = 0;
    w->page[0] = 0;
    w->cluster[0] = root_cluster;
    for (;;)
    {
        if (relist)
        {
            if (w->paged)
            {
                const i64 got = fat::Fat32ListDirWindow(v, w->cluster[d], w->page[d], w->list, kTreeListCap, &next_page,
                                                        &last_page);
                if (got < 0)
                    return Why::DirOpFailed;
                n = static_cast<u32>(got);
            }
            else
            {
                if (!fat::Fat32ListDirByClusterChecked(v, w->cluster[d], w->list, kTreeListCap, &n))
                    return Why::DirOpFailed; // unreadable folder: fail closed, never an end of listing
                if (n >= kTreeListCap)
                    return Why::TooBig; // a full buffer may be a cut listing
            }
            if (!first_list && n != w->count[d])
                return Why::ListChanged;
            w->count[d] = n;
            relist = false;
        }
        if (w->idx[d] >= n)
        {
            if (!last_page)
            {
                w->page[d] = next_page;
                w->idx[d] = 0;
                relist = true;
                first_list = true;
                continue;
            }
            if (d == 0)
                return Why::OkDir;
            --d;
            TreeCut(w, d);
            ++w->idx[d];
            relist = true;
            first_list = false;
            continue;
        }
        if (w->paged && ++seen > kTreeScreenEntries)
            return Why::TooBig;
        const fat::DirEntry& e = w->list[w->idx[d]];
        if (!TreeNameUsable(e) || (w->has_dst && !TreeDstChangeable(*w)))
            return Why::PathTooLong;
        w->src_mark[d] = w->src_len;
        w->dst_mark[d] = w->dst_len;
        if (!TreeAppend(w->src, &w->src_len, e.name) || (w->has_dst && !TreeAppend(w->dst, &w->dst_len, e.name)))
            return Why::PathTooLong;
        const bool is_dir = (e.attributes & 0x10) != 0;
        if (is_dir && (d + 1 >= max_depth || e.first_cluster < 2))
            return Why::TooBig;
        Why why = Why::OkDir;
        if (!visit(e, is_dir, &why))
            return why;
        if (is_dir)
        {
            ++d;
            w->idx[d] = 0;
            w->page[d] = 0;
            w->cluster[d] = e.first_cluster;
            relist = true;
            first_list = true;
        }
        else
        {
            TreeCut(w, d);
            ++w->idx[d];
        }
    }
}

// Remove the folder whose path fills path[0..base_len) and everything in
// it: take the folder's first entry, delete it (a file) or step into it (a
// folder), remove a folder once it lists empty, until the root is gone.
// Needs no listing buffer and no depth limit beyond the path buffer. A file
// is unlinked by identity.
// With `screen` every entry (and the folder itself) is offered to it once
// more right before it is removed; a refusal stops the pass (Blocked).
// On failure whatever was not yet removed stays. `attempts` (optional)
// counts the removals that were started, successful or not: while it is 0
// the pass has changed nothing on the volume.
Why TreeRemoveHeld(const fat::Volume* v, char* path, u32 base_len, TreeScreenFn screen = nullptr,
                   void* screen_ctx = nullptr, u32* attempts = nullptr)
{
    u32 len = base_len;
    for (u32 budget = kTreeRemoveBudget; budget != 0; --budget)
    {
        fat::DirEntry d;
        if (!fat::Fat32LookupPath(v, path, &d) || (d.attributes & 0x10) == 0 || d.first_cluster < 2)
            return Why::DirOpFailed;
        fat::DirEntry e;
        u32 found = 0;
        if (!fat::Fat32ListDirByClusterChecked(v, d.first_cluster, &e, 1, &found))
            return Why::DirOpFailed; // unreadable folder: never treated as empty
        if (found == 0)
        {
            if (screen != nullptr && screen(path, nullptr, screen_ctx))
                return Why::Blocked;
            if (attempts != nullptr)
                ++*attempts;
            if (!fat::Fat32RmdirAtPath(v, path)) // refuses a folder it cannot read or that has entries
                return Why::DirOpFailed;
            if (len == base_len)
                return Why::OkDir;
            while (path[len] != '/') // a '/' at or after base_len starts every appended name
                --len;
            path[len] = '\0';
            continue;
        }
        if (!TreeNameUsable(e))
            return Why::PathTooLong;
        const u32 mark = len;
        if (!TreeAppend(path, &len, e.name))
            return Why::PathTooLong;
        if ((e.attributes & 0x10) != 0)
            continue;
        if (screen != nullptr && screen(path, nullptr, screen_ctx))
            return Why::Blocked;
        if (attempts != nullptr)
            ++*attempts;
        if (!DeleteIfSame(v, path, FileIdentity{e.slot_pos, e.slot_gen}))
            return Why::DirOpFailed;
        len = mark;
        path[len] = '\0';
    }
    return Why::DirOpFailed;
}

// Does `path` spell /TRASH (any letter case, leading slashes)?
bool IsTrashDirPath(const char* path)
{
    while (*path == '/')
        ++path;
    u32 i = 0;
    for (; kTrashDir[i] != '\0'; ++i)
    {
        const char c = path[i];
        if ((c >= 'a' && c <= 'z' ? static_cast<char>(c - 32) : c) != kTrashDir[i])
            return false;
    }
    return path[i] == '\0';
}

// Resolve the folder (the listed incarnation when `expect` has an
// identity; never the volume root), load both paths into `w` and refuse a
// destination that exists or lies inside the source. The inside test
// compares records, not names, so a short-name alias cannot slip past.
// With `respell` the destination may be the folder itself under another
// spelling of its name (letter case).
Why TreeBeginHeld(const fat::Volume* v, TreeWork* w, const char* src_path, const fat::DirEntry* expect,
                  const char* dst_path, bool refuse_trash, fat::DirEntry* root, bool respell = false)
{
    w->paged = false;
    w->has_dst = dst_path != nullptr;
    w->dst_len = 0;
    w->dst[0] = '\0';
    if (IsRootPath(src_path) || (w->has_dst && IsRootPath(dst_path)))
        return Why::DirOpFailed;
    if (!TreeSetPath(w->src, &w->src_len, src_path) || (w->has_dst && !TreeSetPath(w->dst, &w->dst_len, dst_path)))
        return Why::PathTooLong;
    if (!fat::Fat32LookupPath(v, w->src, root))
        return Why::SourceMissing;
    if ((root->attributes & 0x10) == 0 || root->slot_pos == 0 || root->first_cluster < 2)
        return Why::NotDirectory;
    if (expect != nullptr && expect->slot_pos != 0 &&
        (root->slot_pos != expect->slot_pos || root->slot_gen != expect->slot_gen))
        return Why::IdentityMismatch;
    if (refuse_trash)
    {
        // By name first, so that a failed lookup does not let the plain
        // spelling through. Another spelling ("./TRASH", a short-name alias) is
        // caught by its record only, that is while the lookup below works;
        // Files builds its paths from listed names and never makes one.
        fat::DirEntry bin;
        if (IsTrashDirPath(w->src))
            return Why::Blocked;
        if (fat::Fat32LookupPath(v, kTrashDir, &bin) && bin.slot_pos == root->slot_pos)
            return Why::Blocked;
    }
    if (!w->has_dst)
        return Why::OkDir;
    for (u32 i = w->dst_len; i-- > 1;)
    {
        if (w->dst[i] != '/')
            continue;
        w->dst[i] = '\0';
        fat::DirEntry up;
        const bool found = fat::Fat32LookupPath(v, w->dst, &up);
        w->dst[i] = '/';
        if (!found)
            return Why::DirOpFailed; // missing, or unreadable: it could be the source
        if (up.slot_pos == root->slot_pos)
            return Why::IntoItself;
    }
    fat::DirEntry probe;
    if (!fat::Fat32LookupPath(v, w->dst, &probe))
        return Why::OkDir;
    if (probe.slot_pos != root->slot_pos)
        return Why::Collision;
    const char* const leaf = LeafOf(w->dst);
    u32 i = 0;
    while (leaf[i] != '\0' && leaf[i] == root->name[i])
        ++i;
    return respell && leaf[i] != root->name[i] ? Why::OkDir : Why::IntoItself;
}

// Check the whole tree before anything is changed: the screen veto, the
// depth / entry / path bounds (TreeWalkHeld), and the entry count the copy
// must reach.
Why TreeScreenHeld(const fat::Volume* v, TreeWork* w, u32 root_cluster, TreeScreenFn screen, void* ctx, u32* entries)
{
    *entries = 0;
    if (screen != nullptr && screen(w->src, w->has_dst ? w->dst : nullptr, ctx))
        return Why::Blocked;
    return TreeWalkHeld(v, w, root_cluster,
                        [&](const fat::DirEntry&, bool, Why* why)
                        {
                            ++*entries;
                            if (screen != nullptr && screen(w->src, w->has_dst ? w->dst : nullptr, ctx))
                            {
                                *why = Why::Blocked;
                                return false;
                            }
                            return true;
                        });
}

// Create w->dst and copy the tree into it. The destination did not exist
// (TreeBeginHeld) and the volume is held, so everything under it is this
// call's own: a failure removes it again.
Why TreeCopyHeld(const fat::Volume* v, TreeWork* w, u32 root_cluster, u32 expect_entries)
{
    const u32 src_root = w->src_len;
    const u32 dst_root = w->dst_len;
    if (!fat::Fat32MkdirAtPath(v, w->dst))
        return Why::CopyFailed; // nothing was created: nothing to remove
    u32 copied = 0;
    Why why = TreeWalkHeld(v, w, root_cluster,
                           [&](const fat::DirEntry& e, bool is_dir, Why* out)
                           {
                               if (is_dir)
                               {
                                   if (!fat::Fat32MkdirAtPath(v, w->dst))
                                   {
                                       *out = Why::CopyFailed;
                                       return false;
                                   }
                               }
                               else
                               {
                                   bool verify_failed = false;
                                   if (!StreamCopy(v, e, w->dst, &verify_failed))
                                   {
                                       *out = verify_failed ? Why::VerifyFailed : Why::CopyFailed;
                                       return false;
                                   }
                               }
                               ++copied;
                               return true;
                           });
    if (IsOk(why) && copied != expect_entries)
        why = Why::ListChanged;
    w->src_len = src_root;
    w->src[src_root] = '\0';
    w->dst_len = dst_root;
    w->dst[dst_root] = '\0';
    if (IsOk(why))
        return Why::OkCopy;
    // GAP: when this rollback fails as well (the same device fault, say)
    // the verb still reports the copy's failure, which Files takes as
    // "nothing changed" and does not list again, so a partial destination
    // folder can stay on disk unlisted until the next refresh. No source
    // entry and no freed cluster is involved - revisit with a MoveResult
    // that makes Files list again without saying the copy is complete.
    (void)TreeRemoveHeld(v, w->dst, dst_root);
    w->dst[dst_root] = '\0';
    return why;
}

// Allocate the work area, run `body(work)` under one bounded volume hold,
// log once the hold is released.
template <typename Body> MoveResult RunTree(const fat::Volume* v, const char* op, const char* subject, Body body)
{
    Why why = Why::NoMemory;
    auto* const w = static_cast<TreeWork*>(mm::KMalloc(sizeof(TreeWork)));
    if (w != nullptr)
    {
        why = Why::Busy;
        {
            const VolumeHold hold(v);
            if (hold.Held())
                why = body(w);
        }
        mm::KFree(w);
    }
    LogOutcome(op, why, subject);
    return ResultOf(why);
}

// ---- trash verbs ---------------------------------------------------------
Why TrashMoveHeld(const fat::Volume* v, const char* src_path, const char* leaf, const fat::DirEntry* expect,
                  TreeScreenFn screen, void* screen_ctx, bool* origin_saved)
{
    char dst_path[kPathCap];
    if (!BuildTrashPath(dst_path, leaf))
        return Why::PathTooLong;
    if (screen != nullptr && screen(src_path, dst_path, screen_ctx))
        return Why::Blocked;
    if (!TrashEnsureDir(v))
        return Why::NoTrashDir;
    // An existing trash entry with the same name is the v0 "user must
    // empty first" case (MoveRegularHeld reports it as Collision).
    const Why why = MoveRegularHeld(v, src_path, dst_path, expect);
    if (IsOk(why))
        *origin_saved = WriteOriginHeld(v, leaf, src_path);
    return why;
}

// `dest` (kPathCap bytes) receives the restore target. `screen` (optional)
// may refuse that target: the caller did not choose it, the record did.
Why TrashRestoreHeld(const fat::Volume* v, const char* name, char* dest, bool* to_origin, TreeScreenFn screen,
                     void* screen_ctx)
{
    char src_path[kPathCap];
    if (!BuildTrashPath(src_path, name))
        return Why::PathTooLong;
    *to_origin = ReadOriginHeld(v, name, dest);
    if (!*to_origin)
    {
        // GAP: an item with no usable origin record (trashed before records
        // existed, record lost, or its folder since removed) restores into
        // the volume root - revisit if Restore may recreate folders.
        u32 i = 0;
        for (; name[i] != '\0'; ++i)
        {
            if (i + 1 >= kPathCap)
            {
                dest[0] = '\0';
                return Why::PathTooLong;
            }
            dest[i] = name[i];
        }
        dest[i] = '\0';
    }
    if (screen != nullptr && screen(src_path, dest, screen_ctx))
        return Why::Blocked; // the item and its record stay in the trash
    // Restore never overwrites: an existing file at the target is a
    // Collision and the item stays in the trash, record intact.
    const Why why = MoveRegularHeld(v, src_path, dest, nullptr);
    if (IsOk(why))
        DropOrigin(v, name);
    return why;
}

// Run `body` under one bounded volume hold, log the outcome once the hold
// is released (no serial output inside a FAT32 mutex scope), map it.
template <typename Body> MoveResult RunHeld(const fat::Volume* v, const char* op, const char* subject, Body body)
{
    Why why = Why::Busy;
    {
        const VolumeHold hold(v);
        if (hold.Held())
            why = body();
    }
    LogOutcome(op, why, subject);
    return ResultOf(why);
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

MoveResult TrashMoveScreened(const fat::Volume* v, const char* src_path, const fat::DirEntry* expect,
                             TreeScreenFn screen, void* screen_ctx)
{
    if (v == nullptr || src_path == nullptr || src_path[0] == '\0')
        return MoveResult::Failed;
    const char* const leaf = LeafOf(src_path);
    if (leaf[0] == '\0')
        return MoveResult::Failed;
    bool origin_saved = false;
    const MoveResult rc =
        RunHeld(v, "move", src_path,
                [&] { return TrashMoveHeld(v, src_path, leaf, expect, screen, screen_ctx, &origin_saved); });
    if (rc == MoveResult::Ok && !origin_saved)
    {
        arch::SerialWrite("[trash] move: origin record not written, restore lands in the volume root: ");
        arch::SerialWrite(src_path);
        arch::SerialWrite("\n");
    }
    return rc;
}

MoveResult TrashMove(const fat::Volume* v, const char* src_path, const fat::DirEntry* expect)
{
    return TrashMoveScreened(v, src_path, expect, nullptr, nullptr);
}

MoveResult TrashRestoreScreened(const fat::Volume* v, const char* name, TreeScreenFn screen, void* screen_ctx)
{
    if (v == nullptr || name == nullptr || name[0] == '\0')
        return MoveResult::Failed;
    char dest[kPathCap];
    dest[0] = '\0';
    bool to_origin = false;
    Why why = Why::Busy;
    {
        const VolumeHold hold(v);
        if (hold.Held())
            why = TrashRestoreHeld(v, name, dest, &to_origin, screen, screen_ctx);
    }
    // After the hold is released.
    LogOutcome(to_origin ? "restore (origin)" : "restore", why, dest[0] != '\0' ? dest : name);
    return ResultOf(why);
}

bool TrashRestore(const fat::Volume* v, const char* name)
{
    return TrashRestoreScreened(v, name, nullptr) == MoveResult::Ok;
}

bool TrashPermDeleteIf(const fat::Volume* v, const char* name, const fat::DirEntry* expect)
{
    if (v == nullptr || name == nullptr || name[0] == '\0' || expect == nullptr || expect->slot_pos == 0u)
        return false;
    char path[kPathCap];
    if (!BuildTrashPath(path, name))
        return false;
    // Lookup, identity check, and unlink run under one FAT32 volume-guard hold.
    const bool ok = DeleteIfSame(v, path, FileIdentity{expect->slot_pos, expect->slot_gen});
    if (ok)
        DropOrigin(v, name);
    return ok;
}

bool TrashPermDelete(const fat::Volume* v, const char* name)
{
    if (v == nullptr || name == nullptr || name[0] == '\0')
        return false;
    char path[kPathCap];
    if (!BuildTrashPath(path, name))
        return false;
    fat::DirEntry e{};
    if (!fat::Fat32LookupPath(v, path, &e) || e.slot_pos == 0u)
        return false;
    return TrashPermDeleteIf(v, name, &e);
}

MoveResult FileCopy(const fat::Volume* v, const char* src_path, const fat::DirEntry* expect, const char* dst_path)
{
    if (v == nullptr || src_path == nullptr || dst_path == nullptr || src_path[0] == '\0' || dst_path[0] == '\0')
        return MoveResult::Failed;
    return RunHeld(v, "copy", dst_path, [&] { return CopyRegularHeld(v, src_path, dst_path, expect); });
}

MoveResult FileMove(const fat::Volume* v, const char* src_path, const fat::DirEntry* expect, const char* dst_path)
{
    if (v == nullptr || src_path == nullptr || dst_path == nullptr || src_path[0] == '\0' || dst_path[0] == '\0')
        return MoveResult::Failed;
    return RunHeld(v, "move-to", dst_path, [&] { return MoveRegularHeld(v, src_path, dst_path, expect); });
}

MoveResult DirRemoveIfEmpty(const fat::Volume* v, const char* path, const fat::DirEntry* expect)
{
    if (v == nullptr || path == nullptr || path[0] == '\0')
        return MoveResult::Failed;
    return RunHeld(v, "rmdir", path, [&] { return DirRemoveHeld(v, path, expect); });
}

MoveResult DirCopy(const fat::Volume* v, const char* src_path, const fat::DirEntry* expect, const char* dst_path,
                   TreeScreenFn screen, void* screen_ctx)
{
    if (v == nullptr || src_path == nullptr || dst_path == nullptr || src_path[0] == '\0' || dst_path[0] == '\0')
        return MoveResult::Failed;
    return RunTree(v, "copy folder", dst_path,
                   [&](TreeWork* w)
                   {
                       fat::DirEntry root;
                       u32 entries = 0;
                       Why why = TreeBeginHeld(v, w, src_path, expect, dst_path, false, &root);
                       if (IsOk(why))
                           why = TreeScreenHeld(v, w, root.first_cluster, screen, screen_ctx, &entries);
                       return IsOk(why) ? TreeCopyHeld(v, w, root.first_cluster, entries) : why;
                   });
}

MoveResult DirMove(const fat::Volume* v, const char* src_path, const fat::DirEntry* expect, const char* dst_path,
                   TreeScreenFn screen, void* screen_ctx)
{
    if (v == nullptr || src_path == nullptr || dst_path == nullptr || src_path[0] == '\0' || dst_path[0] == '\0')
        return MoveResult::Failed;
    return RunTree(v, "move folder", dst_path,
                   [&](TreeWork* w)
                   {
                       fat::DirEntry root;
                       u32 entries = 0;
                       Why why = TreeBeginHeld(v, w, src_path, expect, dst_path, true, &root, true);
                       w->paged = true;
                       if (IsOk(why))
                           why = TreeScreenHeld(v, w, root.first_cluster, screen, screen_ctx, &entries);
                       if (!IsOk(why))
                           return why;
                       if (fat::Fat32RenameDirAtPath(v, w->src, w->dst))
                           return Why::OkRename;
                       fat::DirEntry now;
                       const bool both = fat::Fat32LookupPath(v, w->dst, &now) && now.slot_pos != root.slot_pos &&
                                         now.first_cluster == root.first_cluster;
                       return both ? Why::BothNames : Why::DirOpFailed;
                   });
}

MoveResult DirRemoveTree(const fat::Volume* v, const char* path, const fat::DirEntry* expect, TreeScreenFn screen,
                         void* screen_ctx)
{
    if (v == nullptr || path == nullptr || path[0] == '\0')
        return MoveResult::Failed;
    return RunTree(v, "remove folder", path,
                   [&](TreeWork* w)
                   {
                       fat::DirEntry root;
                       u32 entries = 0;
                       Why why = TreeBeginHeld(v, w, path, expect, nullptr, true, &root);
                       if (IsOk(why))
                           why = TreeScreenHeld(v, w, root.first_cluster, screen, screen_ctx, &entries);
                       if (!IsOk(why))
                           return why; // refused before anything was changed
                       // From here entries go one by one. A stop before the
                       // first removal was started (the first entry refused by
                       // the screen, or its name unusable) changed nothing and
                       // keeps its own reason; any later stop is "part-way".
                       u32 attempts = 0;
                       why = TreeRemoveHeld(v, w->src, w->src_len, screen, screen_ctx, &attempts);
                       if (IsOk(why))
                           return Why::OkDir;
                       return attempts == 0 ? why : Why::RemoveIncomplete;
                   });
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
    u32 n = 0;
    if (!fat::Fat32ListDirByClusterChecked(v, probe.first_cluster, tmp, fat::kMaxDirEntries, &n))
        return 0; // unreadable /TRASH: report nothing rather than a partial set TrashEmpty would act on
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
        if (list[i].slot_pos != 0u && BuildTrashPath(path, list[i].name) &&
            DeleteIfSame(v, path, FileIdentity{list[i].slot_pos, list[i].slot_gen}))
        {
            DropOrigin(v, list[i].name); // FAT32 serialises each call itself
            ++deleted;
        }
    }
    return deleted;
}

namespace
{

// Streamed (> 64 KiB, so not the rename fast path) move + restore
// round trip whose content is checked by digest at every hop. This
// is the path that used to write zeros into /TRASH and then delete
// the original (E-B6). Returns true on success.
bool StreamedRoundTrip(const fat::Volume* v, bool* skipped)
{
    constexpr const char kName[] = "TRSTRM.BIN";
    constexpr u64 kSize = 64 * 1024 + 3 * 4096 + 17;
    constexpr u64 kStep = 4096;
    char trash_path[kPathCap];
    if (!BuildTrashPath(trash_path, kName))
        return false;
    fat::DirEntry pre;
    if (fat::Fat32LookupPath(v, kName, &pre) || fat::Fat32LookupPath(v, trash_path, &pre))
    {
        *skipped = true;
        return true;
    }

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

// Folder-aware verbs on the real volume: a file trashed from a subfolder
// restores into it (origin record), a copy reads back byte for byte and
// keeps its source, a move leaves no source, an empty folder is removed
// and one with entries is refused. *skipped is set (and true returned)
// when a scratch name already exists, so a user's file is never trampled.
bool SubdirAndOpsRoundTrip(const fat::Volume* v, bool* skipped)
{
    constexpr const char kDir[] = "TRSUBD";
    constexpr const char kFile[] = "TRSUBD/TRSUB.TXT";
    constexpr const char kLeaf[] = "TRSUB.TXT";
    constexpr const char kCopy[] = "TRSUBD/TRCPY.TXT";
    constexpr const char kMoved[] = "TRCPY.TXT";
    constexpr const char kEmptyDir[] = "TRDIRE";
    constexpr u8 kBody[] = {'s', 'u', 'b', '-', 'o', 'k', '\n'};
    char trash_path[kPathCap];
    (void)BuildTrashPath(trash_path, kLeaf); // fixed short name: always fits
    fat::DirEntry probe;
    *skipped = fat::Fat32LookupPath(v, kDir, &probe) || fat::Fat32LookupPath(v, kLeaf, &probe) ||
               fat::Fat32LookupPath(v, kMoved, &probe) || fat::Fat32LookupPath(v, kEmptyDir, &probe) ||
               fat::Fat32LookupPath(v, trash_path, &probe);
    if (*skipped)
        return true;
    bool ok = fat::Fat32MkdirAtPath(v, kDir);
    ok = ok && fat::Fat32CreateAtPath(v, kFile, kBody, sizeof(kBody)) == static_cast<i64>(sizeof(kBody));

    // Restore returns the file to the folder it was trashed from.
    ok = ok && TrashMove(v, kFile) == MoveResult::Ok;
    ok = ok && TrashRestore(v, kLeaf);
    ok = ok && fat::Fat32LookupPath(v, kFile, &probe) && !fat::Fat32LookupPath(v, kLeaf, &probe);

    // Copy keeps the source; the copy reads back byte for byte.
    ok = ok && FileCopy(v, kFile, nullptr, kCopy) == MoveResult::Ok;
    u8 got[sizeof(kBody) + 4]{};
    fat::DirEntry ce;
    ok = ok && fat::Fat32LookupPath(v, kCopy, &ce) &&
         fat::Fat32ReadFile(v, &ce, got, sizeof(got)) == static_cast<i64>(sizeof(kBody));
    for (u32 i = 0; ok && i < sizeof(kBody); ++i)
        ok = got[i] == kBody[i];
    ok = ok && fat::Fat32LookupPath(v, kFile, &probe);
    ok = ok && FileCopy(v, kFile, nullptr, kCopy) == MoveResult::Collision; // never overwrites

    // Move: present at the destination, gone from the source.
    ok = ok && FileMove(v, kCopy, nullptr, kMoved) == MoveResult::Ok;
    ok = ok && fat::Fat32LookupPath(v, kMoved, &probe) && !fat::Fat32LookupPath(v, kCopy, &probe);

    // Folders: one with entries is refused, an empty one is removed.
    ok = ok && DirRemoveIfEmpty(v, kDir, nullptr) == MoveResult::NotEmpty && fat::Fat32LookupPath(v, kFile, &probe);
    ok = ok && fat::Fat32MkdirAtPath(v, kEmptyDir);
    ok = ok && DirRemoveIfEmpty(v, kEmptyDir, nullptr) == MoveResult::Ok && !fat::Fat32LookupPath(v, kEmptyDir, &probe);

    // Only names this test created (the skip check above saw none of them).
    fat::Fat32DeleteAtPath(v, kFile);
    fat::Fat32DeleteAtPath(v, kCopy);
    fat::Fat32DeleteAtPath(v, kMoved);
    fat::Fat32DeleteAtPath(v, kLeaf);
    fat::Fat32DeleteAtPath(v, trash_path);
    DropOrigin(v, kLeaf);
    (void)fat::Fat32RmdirAtPath(v, kEmptyDir);
    (void)fat::Fat32RmdirAtPath(v, kDir);
    return ok;
}

// Screen for FolderTreeRoundTrip: lets `path` through the first time it is
// asked about (the check pass), refuses it from then on (the remove pass).
struct LateScreen
{
    const char* path;
    u32 asked;
};

bool LateScreenCb(const char* src, const char* /*dst*/, void* ctx)
{
    auto* late = static_cast<LateScreen*>(ctx);
    u32 i = 0;
    while (src[i] != '\0' && src[i] == late->path[i])
        ++i;
    if (src[i] != '\0' || late->path[i] != '\0')
        return false;
    return late->asked++ != 0;
}

// Folder trees on the real volume: a folder with a file and a subfolder is
// copied whole, the copy is renamed (a move within one parent), a copy
// into itself is refused, an entry refused only when its turn to be
// removed comes is kept (Blocked with nothing removed when it is the first
// entry, Partial after that), and a folder with entries is deleted.
// *skipped as for SubdirAndOpsRoundTrip.
bool FolderTreeRoundTrip(const fat::Volume* v, bool* skipped)
{
    constexpr const char kSrc[] = "TRTREE";
    constexpr const char kCopy[] = "TRTREC";
    constexpr const char kMoved[] = "TRTREM";
    constexpr u8 kBody[] = {'t', 'r', 'e', 'e', '\n'};
    fat::DirEntry probe;
    *skipped = fat::Fat32LookupPath(v, kSrc, &probe) || fat::Fat32LookupPath(v, kCopy, &probe) ||
               fat::Fat32LookupPath(v, kMoved, &probe);
    if (*skipped)
        return true;
    bool ok = fat::Fat32MkdirAtPath(v, kSrc) && fat::Fat32MkdirAtPath(v, "TRTREE/SUB");
    ok = ok && fat::Fat32CreateAtPath(v, "TRTREE/A.TXT", kBody, sizeof(kBody)) == static_cast<i64>(sizeof(kBody));
    ok = ok && fat::Fat32CreateAtPath(v, "TRTREE/SUB/B.TXT", kBody, sizeof(kBody)) == static_cast<i64>(sizeof(kBody));

    ok = ok && DirCopy(v, kSrc, nullptr, kCopy) == MoveResult::Ok;
    u8 got[sizeof(kBody) + 4]{};
    ok = ok && fat::Fat32LookupPath(v, "TRTREC/SUB/B.TXT", &probe) &&
         fat::Fat32ReadFile(v, &probe, got, sizeof(got)) == static_cast<i64>(sizeof(kBody));
    for (u32 i = 0; ok && i < sizeof(kBody); ++i)
        ok = got[i] == kBody[i];
    ok = ok && fat::Fat32LookupPath(v, "TRTREE/SUB/B.TXT", &probe); // source kept
    ok = ok && DirCopy(v, kSrc, nullptr, "TRTREE/SUB/IN") == MoveResult::IntoItself;
    ok = ok && DirCopy(v, kSrc, nullptr, kCopy) == MoveResult::Collision;

    ok = ok && DirMove(v, kCopy, nullptr, kMoved) == MoveResult::Ok;
    ok = ok && !fat::Fat32LookupPath(v, kCopy, &probe) && fat::Fat32LookupPath(v, "TRTREM/SUB/B.TXT", &probe) &&
         fat::Fat32LookupPath(v, "TRTREM/A.TXT", &probe);

    // A protected entry the check pass did not see must not be deleted.
    // SUB/B.TXT is the first entry the remove pass reaches: nothing has
    // been removed, so the delete is Blocked, not Partial.
    LateScreen late_first{"TRTREM/SUB/B.TXT", 0};
    ok = ok && DirRemoveTree(v, kMoved, nullptr, LateScreenCb, &late_first) == MoveResult::Blocked &&
         fat::Fat32LookupPath(v, "TRTREM/SUB/B.TXT", &probe) && fat::Fat32LookupPath(v, "TRTREM/A.TXT", &probe);
    // A.TXT comes after SUB is gone: it is kept, and the delete is Partial.
    LateScreen late{"TRTREM/A.TXT", 0};
    ok = ok && DirRemoveTree(v, kMoved, nullptr, LateScreenCb, &late) == MoveResult::Partial &&
         fat::Fat32LookupPath(v, "TRTREM/A.TXT", &probe) && !fat::Fat32LookupPath(v, "TRTREM/SUB", &probe);

    ok = ok && DirRemoveTree(v, kMoved, nullptr) == MoveResult::Ok && !fat::Fat32LookupPath(v, kMoved, &probe);

    // Only names this test created (the skip check above saw none of them).
    (void)DirRemoveTree(v, kSrc, nullptr);
    if (fat::Fat32LookupPath(v, kCopy, &probe))
        (void)DirRemoveTree(v, kCopy, nullptr);
    if (fat::Fat32LookupPath(v, kMoved, &probe))
        (void)DirRemoveTree(v, kMoved, nullptr);
    return ok && !fat::Fat32LookupPath(v, kSrc, &probe);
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

    char trash_path[kPathCap];
    (void)BuildTrashPath(trash_path, kTestName); // fixed short name: always fits
    fat::DirEntry pre;
    if (fat::Fat32LookupPath(v, kTestName, &pre) || fat::Fat32LookupPath(v, trash_path, &pre))
    {
        SerialWrite("[trash] self-test SKIP: scratch name exists\n");
        return;
    }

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

    bool stream_skipped = false;
    if (pass && !StreamedRoundTrip(v, &stream_skipped))
    {
        SerialWrite("[trash] self-test FAILED (streamed copy content)\n");
        pass = false;
    }

    bool ops_skipped = false;
    if (pass && !SubdirAndOpsRoundTrip(v, &ops_skipped))
    {
        SerialWrite("[trash] self-test FAILED (origin restore / copy / move / folder remove)\n");
        pass = false;
    }

    bool tree_skipped = false;
    if (pass && !FolderTreeRoundTrip(v, &tree_skipped))
    {
        SerialWrite("[trash] self-test FAILED (folder tree copy / move / remove)\n");
        pass = false;
    }

    if (!pass)
        SerialWrite("[trash] self-test FAILED\n");
    else if (stream_skipped || ops_skipped || tree_skipped)
        SerialWrite("[trash] self-test OK (move + restore + perm-delete round-trip; some legs "
                    "SKIP: scratch name exists)\n");
    else
        SerialWrite("[trash] self-test OK (move + restore + perm-delete round-trip, streamed, origin, copy, "
                    "folders, folder trees)\n");
}

} // namespace duetos::apps::trash
