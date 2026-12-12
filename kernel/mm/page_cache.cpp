/*
 * DuetOS — page cache for file-backed user mappings: implementation.
 *
 * See page_cache.h for the contract and page_cache_core.h for the index.
 *
 * Ownership
 *   - g_files: singly linked list of live PageCacheFile objects (KMalloc).
 *     A file stays on the list while refcount > 0 or while its last
 *     release is writing it back (`dying`); a concurrent open of the same
 *     identity resurrects it instead of creating a twin.
 *   - Teardown pins (`teardown_pins`, under g_lock): every writeback (the
 *     last release's flush and any PageCacheWriteback call) holds one while
 *     it runs unlocked. Only the holder that drops the LAST pin of a file
 *     with refcount 0 and `dying` set tears it down and frees it, so no
 *     writeback can ever be running on a freed file or on a slot being
 *     removed underneath it (a release racing a reopen + second release
 *     used to free the file mid-writeback).
 *   - Each occupied core slot holds exactly one page_ref reference on its
 *     frame. Removing a slot transfers that reference to the remover, who
 *     PageRefRelease()s it after dropping g_lock.
 *   - Retained files (`retained`): a teardown never removes a DIRTY slot. If
 *     the last release's flush failed (or left pages dirty), the file stays
 *     on g_files with refcount 0, its frames and ctx intact, and is retried:
 *     a reopen of the same identity resurrects it, and every later last
 *     release retries one retained file. After kMaxRetainRounds retries
 *     with dirty pages left the teardown drops them with a KLOG_ERROR and a
 *     stats count -- never silently (deep-pass B9). The bound keeps a file
 *     whose backend can no longer take writes (unlinked, device gone) from
 *     pinning cache slots forever.
 *
 * Hot path (fault hit): one mutex acquire, one hash probe sequence, one
 * PageRefShare CAS. No allocation. Miss: one AllocateFrame + one file read
 * with no lock held.
 */

#include "mm/page_cache.h"

#include "core/panic.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/page_cache_core.h"
#include "mm/page_ref.h"
#include "sched/sched.h"
#include "util/string.h"

namespace duetos::mm
{

struct PageCacheFile
{
    u64 id;       // core file id, unique for the boot, never 0
    u64 refcount; // under g_lock
    u64 size;     // bytes; under g_lock
    u64 dev;
    u64 ino;
    u64 gen; // backend generation of `ino` (see PageCacheFileIdentity)
    const PageCacheFileOps* ops;
    void* ctx;
    PageCacheFile* next;
    bool dying;                    // last release in progress (writeback running)
    bool retained;                 // refcount 0, dirty pages kept for a retry; under g_lock
    bool gone;                     // backing object unlinked / replaced: never matched, never written; under g_lock
    bool write_failed_permanently; // last writeback error says "backing gone": never retain; under g_lock
    u32 teardown_pins;             // writebacks in flight + the active teardown; under g_lock
    u32 retain_rounds;             // teardowns that met dirty pages since the last open; under g_lock
    u32 retained_pages;            // dirty pages counted in g_retained_pages while retained; under g_lock
    u64 retain_seq;                // retention order (oldest retried / dropped first); under g_lock
    char name[kPageCacheNameMax];
};

namespace
{

constexpr u32 kCacheCapacity = 8192; // 32 MiB of cached file pages
constexpr u32 kCacheTableSize = 16384;
constexpr u32 kWritebackBatch = 32;
// Eviction examines this many slots past the clock hand before settling on
// the least recently used eligible one (a full sweep only when none is).
constexpr u32 kVictimWindow = 64;
// Teardowns of one released file that may meet dirty pages (and keep the
// file for a retry) before the last one drops them loudly.
constexpr u32 kMaxRetainRounds = 8;
// Retention backlog caps. Retained dirty pages cannot be evicted, so an
// unbounded backlog would starve MAP_SHARED faults (require_cached ->
// NoMemory). Past either cap the OLDEST retained file is dropped loudly.
constexpr u64 kMaxRetainedFiles = 16;
constexpr u64 kMaxRetainedPages = kCacheCapacity / 4;

constinit sched::Mutex g_lock = {};
constinit bool g_core_ready = false;
constinit pagecache::Core g_core = {};
constinit PageCacheFile* g_files = nullptr;
constinit u64 g_next_file_id = 1;
constinit PageCacheStats g_stats = {};
constinit u64 g_retained_files = 0; // files with `retained` set; under g_lock
constinit u64 g_retained_pages = 0; // sum of retained_pages over retained files; under g_lock
constinit u64 g_retain_seq = 0;     // next retain_seq; under g_lock

class CacheLock
{
  public:
    CacheLock() { sched::MutexLock(&g_lock); }
    ~CacheLock() { sched::MutexUnlock(&g_lock); }
    CacheLock(const CacheLock&) = delete;
    CacheLock& operator=(const CacheLock&) = delete;
};

// Caller holds g_lock. Allocation under a sleepable mutex is legal.
bool EnsureCoreLocked()
{
    if (g_core_ready)
    {
        return true;
    }
    auto* slots = static_cast<pagecache::Slot*>(KMalloc(sizeof(pagecache::Slot) * kCacheCapacity));
    auto* keys = static_cast<u32*>(KMalloc(sizeof(u32) * kCacheTableSize));
    auto* frames = static_cast<u32*>(KMalloc(sizeof(u32) * kCacheTableSize));
    if (slots == nullptr || keys == nullptr || frames == nullptr ||
        !pagecache::CoreInit(g_core, slots, kCacheCapacity, keys, frames, kCacheTableSize))
    {
        KFree(slots);
        KFree(keys);
        KFree(frames);
        return false;
    }
    __atomic_store_n(&g_core_ready, true, __ATOMIC_RELEASE);
    return true;
}

bool NameEquals(const char* a, const char* b)
{
    const char* x = (a != nullptr) ? a : "";
    const char* y = (b != nullptr) ? b : "";
    for (u64 i = 0; i < kPageCacheNameMax; ++i)
    {
        if (x[i] != y[i])
        {
            return false;
        }
        if (x[i] == '\0')
        {
            return true;
        }
    }
    return true;
}

PageCacheFile* FindByIdentityLocked(const PageCacheFileIdentity& id)
{
    for (PageCacheFile* f = g_files; f != nullptr; f = f->next)
    {
        // A gone file's identity may name a NEW file now (path-keyed
        // backends: unlink + create at the same path): never match it.
        if (!f->gone && f->dev == id.dev && f->ino == id.ino && f->gen == id.gen && NameEquals(f->name, id.name))
        {
            return f;
        }
    }
    return nullptr;
}

void UnlinkLocked(PageCacheFile* file)
{
    PageCacheFile** link = &g_files;
    while (*link != nullptr)
    {
        if (*link == file)
        {
            *link = file->next;
            file->next = nullptr;
            return;
        }
        link = &(*link)->next;
    }
}

u32 DirtySlotsOfLocked(u64 file_id)
{
    u32 n = 0;
    for (u32 s = 0; s < g_core.capacity; ++s)
    {
        if (g_core.slots[s].file_id == file_id && g_core.slots[s].dirty != 0)
        {
            ++n;
        }
    }
    return n;
}

// Clear the dirty state of every idle slot of `file` (no writeback can
// deliver it). In-flight slots keep theirs; their writeback ends normally.
void DropDirtyLocked(PageCacheFile* file)
{
    for (u32 s = 0; s < g_core.capacity; ++s)
    {
        pagecache::Slot& slot = g_core.slots[s];
        if (slot.file_id != file->id || slot.dirty == 0 || slot.writeback != 0)
        {
            continue;
        }
        slot.dirty = 0;
        if (g_stats.dirty_pages != 0)
        {
            --g_stats.dirty_pages;
        }
    }
}

void ClearRetainedLocked(PageCacheFile* file)
{
    if (!file->retained)
    {
        return;
    }
    file->retained = false;
    --g_retained_files;
    g_retained_pages -= file->retained_pages;
    file->retained_pages = 0;
    g_stats.retained_files = g_retained_files;
}

void SetRetainedLocked(PageCacheFile* file)
{
    ClearRetainedLocked(file);
    file->retained = true;
    file->retained_pages = DirtySlotsOfLocked(file->id);
    file->retain_seq = g_retain_seq++;
    ++g_retained_files;
    g_retained_pages += file->retained_pages;
    g_stats.retained_files = g_retained_files;
}

// Oldest retained file that is idle (no pins, not resurrected), excluding
// `skip`. nullptr if none.
PageCacheFile* OldestRetainedLocked(const PageCacheFile* skip)
{
    PageCacheFile* oldest = nullptr;
    for (PageCacheFile* f = g_files; f != nullptr; f = f->next)
    {
        if (f == skip || !f->retained || f->refcount != 0 || !f->dying || f->teardown_pins != 0)
        {
            continue;
        }
        if (oldest == nullptr || f->retain_seq < oldest->retain_seq)
        {
            oldest = f;
        }
    }
    return oldest;
}

// errno values that mean the backing object is gone or will never take the
// write (no retry can succeed): ENOENT, EPERM, ENXIO, EBADF, EACCES,
// ENODEV, EROFS, ESTALE. Anything else (EIO, ENOSPC, EAGAIN, ...) is treated
// as transient and the data is retained for a retry.
bool WriteErrorIsPermanent(i64 err)
{
    switch (err)
    {
    case -1:
    case -2:
    case -6:
    case -9:
    case -13:
    case -19:
    case -30:
    case -116:
        return true;
    default:
        return false;
    }
}

bool FrameIsMapped(u64 frame)
{
    // The cache's own reference is the base; any sharer is a mapping (or a
    // transient fault-path pin, which must not be evicted either).
    return PageRefSharers(frame) != 0;
}

u64 PageBytesAt(u64 size, u64 index)
{
    const u64 off = index * kPageSize;
    if (off >= size)
    {
        return 0;
    }
    const u64 rem = size - off;
    return rem < kPageSize ? rem : kPageSize;
}

void RetryOneRetained(u64 skip_id);

} // namespace

PageCacheFile* PageCacheFileOpen(const PageCacheFileIdentity& id, u64 size, const PageCacheFileOps* ops, void* ctx)
{
    if (ops == nullptr || ops->read == nullptr || ops->destroy == nullptr)
    {
        if (ops != nullptr && ops->destroy != nullptr)
        {
            ops->destroy(ctx);
        }
        return nullptr;
    }
    auto* fresh = static_cast<PageCacheFile*>(KMalloc(sizeof(PageCacheFile)));
    PageCacheFile* result = nullptr;
    bool consumed_ctx = false;
    {
        CacheLock lock;
        if (!EnsureCoreLocked())
        {
            KFree(fresh);
            fresh = nullptr;
        }
        else if (PageCacheFile* existing = FindByIdentityLocked(id); existing != nullptr)
        {
            ++existing->refcount;
            existing->dying = false;
            // Resurrecting a retained file: its dirty pages (a failed final
            // flush) belong to the new reference now; its last release
            // retries them with a fresh retry budget.
            ClearRetainedLocked(existing);
            existing->retain_rounds = 0;
            // An open's size comes from its own description snapshot, which
            // can be stale (another description wrote or extended the file
            // since). Never LOWER the shared size here: only the write(2)
            // and truncate notes (PageCacheNoteFileWrite / ...Truncate) know
            // the file really shrank. Lowering it would make the other
            // opener's pages past it SIGBUS and drop their dirty data at
            // writeback.
            if (size > existing->size)
            {
                existing->size = size;
            }
            result = existing;
        }
        else if (fresh != nullptr)
        {
            memset(fresh, 0, sizeof(PageCacheFile));
            fresh->id = g_next_file_id++;
            fresh->refcount = 1;
            fresh->size = size;
            fresh->dev = id.dev;
            fresh->ino = id.ino;
            fresh->gen = id.gen;
            fresh->ops = ops;
            fresh->ctx = ctx;
            if (id.name != nullptr)
            {
                u64 i = 0;
                for (; i + 1 < kPageCacheNameMax && id.name[i] != '\0'; ++i)
                {
                    fresh->name[i] = id.name[i];
                }
                fresh->name[i] = '\0';
            }
            fresh->next = g_files;
            g_files = fresh;
            ++g_stats.files;
            result = fresh;
            consumed_ctx = true;
            fresh = nullptr;
        }
    }
    if (fresh != nullptr)
    {
        KFree(fresh);
    }
    if (!consumed_ctx)
    {
        ops->destroy(ctx);
    }
    // Opportunistic retry of one retained file (never the one just
    // resurrected: it is no longer retained).
    if (result != nullptr)
    {
        RetryOneRetained(0);
    }
    return result;
}

void PageCacheFileRetain(PageCacheFile* file)
{
    if (file == nullptr)
    {
        return;
    }
    CacheLock lock;
    KASSERT(file->refcount != 0, "mm/pagecache", "retain of dead page-cache file");
    ++file->refcount;
}

u64 PageCacheFileSize(const PageCacheFile* file)
{
    if (file == nullptr)
    {
        return 0;
    }
    CacheLock lock;
    return file->size;
}

bool PageCacheFileWritable(const PageCacheFile* file)
{
    return file != nullptr && file->ops != nullptr && file->ops->write != nullptr;
}

namespace
{

i64 WritebackPinned(PageCacheFile* file);
void DropTeardownPin(PageCacheFile* file);
void StartRetryWorkerIfNeeded();

// Tear `file` down. The caller owns the single remaining teardown pin of a
// file with refcount 0 and `dying` set. Gives up (dropping the pin) when the
// file is resurrected or another pin holder appears; that holder, or the
// next last release, finishes instead.
void TeardownPinned(PageCacheFile* file)
{
    u32 slots[kWritebackBatch];
    PhysAddr frames[kWritebackBatch];
    u64 dropped_dirty = 0;
    for (;;)
    {
        u32 n = 0;
        bool hand_over = false;
        bool inflight = false;
        bool retained_now = false;
        u32 rounds = 0;
        u64 file_id = 0;
        PageCacheFile* evict = nullptr; // oldest retained file pushed out by the caps
        {
            CacheLock lock;
            if (file->refcount != 0 || !file->dying || file->teardown_pins != 1)
            {
                hand_over = true;
            }
            else
            {
                const u32 found = pagecache::CoreCollectFile(g_core, file->id, slots, kWritebackBatch);
                bool has_dirty = false;
                for (u32 i = 0; i < found; ++i)
                {
                    // Every writeback holds a pin, so with ours the only one
                    // no slot can be in flight; never remove one regardless.
                    if (g_core.slots[slots[i]].writeback != 0)
                    {
                        hand_over = true;
                        inflight = true;
                        file_id = file->id;
                        break;
                    }
                    has_dirty = has_dirty || g_core.slots[slots[i]].dirty != 0;
                }
                // Retain only data that a retry can still deliver: not for a
                // gone backing object (its dirty state was dropped when it
                // went) nor after a permanent write error.
                if (!hand_over && has_dirty && !file->gone && !file->write_failed_permanently &&
                    file->retain_rounds < kMaxRetainRounds)
                {
                    // The only copy of this data: keep the file (frames and
                    // ctx) for a retry instead of destroying it (B9).
                    ++file->retain_rounds;
                    SetRetainedLocked(file);
                    hand_over = true;
                    retained_now = true;
                    rounds = file->retain_rounds;
                    file_id = file->id;
                    // Over a backlog cap: push the oldest other retained file
                    // out (its teardown below drops its dirty pages loudly).
                    if (g_retained_files > kMaxRetainedFiles || g_retained_pages > kMaxRetainedPages)
                    {
                        evict = OldestRetainedLocked(file);
                        if (evict != nullptr)
                        {
                            ClearRetainedLocked(evict);
                            evict->retain_rounds = kMaxRetainRounds; // budget spent: drop, don't retain
                            ++evict->teardown_pins;                  // owned by the DropTeardownPin below
                            ++g_stats.retained_evictions;
                        }
                    }
                }
                if (!hand_over)
                {
                    n = found;
                    for (u32 i = 0; i < n; ++i)
                    {
                        frames[i] = g_core.slots[slots[i]].frame;
                        if (g_core.slots[slots[i]].dirty != 0)
                        {
                            // Retry budget spent: counted and logged below.
                            ++dropped_dirty;
                            ++g_stats.dropped_dirty_pages;
                            if (g_stats.dirty_pages != 0)
                            {
                                --g_stats.dirty_pages;
                            }
                        }
                        pagecache::CoreRemove(g_core, slots[i]);
                        if (g_stats.pages != 0)
                        {
                            --g_stats.pages;
                        }
                    }
                    if (n == 0)
                    {
                        UnlinkLocked(file);
                        ClearRetainedLocked(file);
                        if (g_stats.files != 0)
                        {
                            --g_stats.files;
                        }
                    }
                }
            }
            if (hand_over)
            {
                // Resurrected (the next last release tears down) or another
                // pin holder is active (it finishes): drop ours.
                --file->teardown_pins;
            }
        }
        if (hand_over)
        {
            // `file` may already be freed by the holder we handed over to:
            // only the id captured under the lock is used here.
            if (inflight)
            {
                KLOG_WARN_V("mm/pagecache", "teardown met an in-flight slot; deferred, file id", file_id);
            }
            if (retained_now)
            {
                KLOG_WARN_V("mm/pagecache", "released file still has dirty pages; retained for retry, file id",
                            file_id);
                KLOG_DEBUG_V("mm/pagecache", "  retain round", static_cast<u64>(rounds));
                if (evict != nullptr)
                {
                    KLOG_ERROR_V("mm/pagecache", "retention backlog full; dropping the oldest retained file, id",
                                 evict->id);
                    DropTeardownPin(evict);
                }
                StartRetryWorkerIfNeeded();
            }
            return;
        }
        for (u32 i = 0; i < n; ++i)
        {
            PageRefRelease(frames[i]);
        }
        if (n == 0)
        {
            break;
        }
    }
    if (dropped_dirty != 0)
    {
        KLOG_ERROR_2V("mm/pagecache", "dirty pages dropped (retries exhausted, backlog full or write refused)",
                      "file id", file->id, "pages", dropped_dirty);
    }
    // Unlinked under g_lock with refcount 0 and ours the only pin: nothing
    // can reach `file` any more.
    file->ops->destroy(file->ctx);
    KFree(file);
}

// Drop one teardown pin. The holder that drops the LAST pin of a released
// (refcount 0, dying) file becomes the teardown owner.
void DropTeardownPin(PageCacheFile* file)
{
    bool owner = false;
    {
        CacheLock lock;
        KASSERT(file->teardown_pins != 0, "mm/pagecache", "teardown pin underflow");
        --file->teardown_pins;
        if (file->refcount == 0 && file->dying && file->teardown_pins == 0)
        {
            file->teardown_pins = 1; // the teardown's own pin
            owner = true;
        }
    }
    if (owner)
    {
        TeardownPinned(file);
    }
}

// Retry the final flush of one retained file other than `skip_id` (the file
// whose release just retained it: retrying it at once would fail the same
// way). Bounded: one file, one WritebackPinned pass per call.
void RetryOneRetained(u64 skip_id)
{
    PageCacheFile* pick = nullptr;
    {
        CacheLock lock;
        if (g_retained_files == 0)
        {
            return;
        }
        // Oldest first, so no retained file starves behind newer ones.
        for (PageCacheFile* f = g_files; f != nullptr; f = f->next)
        {
            if (f->retained && f->id != skip_id && f->refcount == 0 && f->dying && f->teardown_pins == 0 &&
                (pick == nullptr || f->retain_seq < pick->retain_seq))
            {
                pick = f;
            }
        }
        if (pick != nullptr)
        {
            ClearRetainedLocked(pick);
            ++pick->teardown_pins; // held across the unlocked flush below
        }
    }
    if (pick == nullptr)
    {
        return;
    }
    // Success tears the file down; dirty pages left retain it again (one
    // more round of its budget).
    (void)WritebackPinned(pick);
    DropTeardownPin(pick);
}

// Time-based retry, independent of unrelated releases / opens / msyncs: one
// kernel thread, started on the first retention, retries the oldest
// retained file once a second and exits when none is left. Host builds have
// no scheduler: they drive the release / open / writeback triggers.
constexpr u64 kRetryIntervalTicks = 100;       // 1 s at the 100 Hz tick
constinit bool g_retry_worker_running = false; // under g_lock

#if !defined(DUETOS_HOST_TEST)
void RetainedRetryWorker(void*)
{
    for (;;)
    {
        sched::SchedSleepTicks(kRetryIntervalTicks);
        {
            CacheLock lock;
            if (g_retained_files == 0)
            {
                g_retry_worker_running = false;
                break;
            }
        }
        RetryOneRetained(0);
    }
    sched::SchedExit();
}
#endif

void StartRetryWorkerIfNeeded()
{
    {
        CacheLock lock;
        if (g_retained_files == 0 || g_retry_worker_running)
        {
            return;
        }
        g_retry_worker_running = true;
    }
#if !defined(DUETOS_HOST_TEST)
    if (!sched::SchedCreate(RetainedRetryWorker, nullptr, "pagecache-retry").created)
    {
        CacheLock lock;
        g_retry_worker_running = false;
        KLOG_WARN("mm/pagecache", "could not start the retained-writeback retry thread; retries ride on releases");
    }
#else
    (void)kRetryIntervalTicks;
#endif
}

} // namespace

void PageCacheFileRelease(PageCacheFile* file)
{
    if (file == nullptr)
    {
        return;
    }
    u64 file_id = 0;
    {
        CacheLock lock;
        KASSERT(file->refcount != 0, "mm/pagecache", "release of dead page-cache file");
        if (--file->refcount != 0)
        {
            return;
        }
        file->dying = true;
        file_id = file->id;
        ++file->teardown_pins; // held across the unlocked flush below
    }

    // No mapping references the file any more; flush what the mappings
    // dirtied. A concurrent open may resurrect the object meanwhile, and a
    // second last-release may start its own flush: the pins make the last
    // one out do the teardown. A failed flush leaves its pages dirty, and
    // the teardown keeps a file with dirty pages (retained) instead of
    // destroying the only copy of the data.
    (void)WritebackPinned(file);
    DropTeardownPin(file);
    // `file` may be freed now; only its id is used.
    RetryOneRetained(file_id);
}

PageCacheGetStatus PageCacheGetPage(PageCacheFile* file, u64 index, bool require_cached, PhysAddr* out_frame,
                                    bool* out_cached)
{
    if (file == nullptr || out_frame == nullptr || out_cached == nullptr)
    {
        return PageCacheGetStatus::IoError;
    }
    *out_frame = kNullFrame;
    *out_cached = false;
    if (index > (~u64{0} >> kPageSizeLog2))
    {
        return PageCacheGetStatus::BeyondEof;
    }

    u64 size = 0;
    {
        CacheLock lock;
        size = file->size;
        if (index * kPageSize >= size)
        {
            return PageCacheGetStatus::BeyondEof;
        }
        const u32 hit = pagecache::CoreLookup(g_core, file->id, index);
        if (hit != pagecache::kNone)
        {
            const PhysAddr frame = g_core.slots[hit].frame;
            if (!PageRefShare(frame))
            {
                return PageCacheGetStatus::NoMemory;
            }
            pagecache::CoreTouch(g_core, hit);
            ++g_stats.hits;
            *out_frame = frame;
            *out_cached = true;
            return PageCacheGetStatus::Ok;
        }
        ++g_stats.misses;
    }

    // Miss: fill a fresh frame with no lock held.
    auto frame_r = AllocateFrame();
    if (!frame_r)
    {
        return PageCacheGetStatus::NoMemory;
    }
    const PhysAddr frame = frame_r.value();
    void* dst = PhysToVirt(frame);
    memset(dst, 0, kPageSize);
    const u64 want = PageBytesAt(size, index);
    if (want != 0)
    {
        const i64 got = file->ops->read(file->ctx, index * kPageSize, dst, want, size);
        if (got < 0)
        {
            FreeFrame(frame);
            return PageCacheGetStatus::IoError;
        }
    }

    PhysAddr victim_frame = kNullFrame;
    PageCacheGetStatus status = PageCacheGetStatus::Ok;
    bool keep_private = false;
    PhysAddr result_frame = kNullFrame;
    bool result_cached = false;
    {
        CacheLock lock;
        const u32 raced = pagecache::CoreLookup(g_core, file->id, index);
        if (raced != pagecache::kNone)
        {
            // Another fault filled the same page first; use its frame.
            const PhysAddr existing = g_core.slots[raced].frame;
            if (PageRefShare(existing))
            {
                pagecache::CoreTouch(g_core, raced);
                result_frame = existing;
                result_cached = true;
            }
            else
            {
                status = PageCacheGetStatus::NoMemory;
            }
            victim_frame = frame; // our copy is surplus
        }
        else
        {
            if (g_core.used >= g_core.capacity)
            {
                const u32 victim = pagecache::CorePickVictimWindowed(g_core, FrameIsMapped, kVictimWindow, nullptr);
                if (victim != pagecache::kNone)
                {
                    victim_frame = g_core.slots[victim].frame;
                    pagecache::CoreRemove(g_core, victim);
                    ++g_stats.evictions;
                    if (g_stats.pages != 0)
                    {
                        --g_stats.pages;
                    }
                }
            }
            u32 slot = pagecache::kNone;
            if (g_core.used < g_core.capacity)
            {
                slot = pagecache::CoreInsert(g_core, file->id, index, frame);
            }
            if (slot != pagecache::kNone && PageRefShare(frame))
            {
                ++g_stats.pages;
                result_frame = frame;
                result_cached = true;
            }
            else
            {
                if (slot != pagecache::kNone)
                {
                    pagecache::CoreRemove(g_core, slot);
                }
                keep_private = true;
            }
        }
    }

    if (victim_frame != kNullFrame)
    {
        // Either the evicted slot's reference or our surplus fill. Both are
        // the last reference held on the respective frame by the cache.
        PageRefRelease(victim_frame);
    }
    if (keep_private)
    {
        if (require_cached)
        {
            FreeFrame(frame);
            return PageCacheGetStatus::NoMemory;
        }
        // Cache full of pinned pages: hand the caller its own filled copy.
        *out_frame = frame;
        *out_cached = false;
        return PageCacheGetStatus::Ok;
    }
    if (status != PageCacheGetStatus::Ok)
    {
        return status;
    }
    *out_frame = result_frame;
    *out_cached = result_cached;
    return PageCacheGetStatus::Ok;
}

void PageCacheNoteFrameDirty(PhysAddr frame)
{
    if (frame == kNullFrame)
    {
        return;
    }
    CacheLock lock;
    if (!g_core_ready)
    {
        return;
    }
    const u32 slot = pagecache::CoreLookupFrame(g_core, frame);
    if (slot == pagecache::kNone)
    {
        return;
    }
    if (g_core.slots[slot].dirty == 0)
    {
        ++g_stats.dirty_pages;
    }
    pagecache::CoreMarkDirty(g_core, slot);
}

i64 PageCacheWriteback(PageCacheFile* file)
{
    if (file == nullptr)
    {
        return 0;
    }
    {
        CacheLock lock;
        ++file->teardown_pins;
    }
    const i64 r = WritebackPinned(file);
    DropTeardownPin(file);
    RetryOneRetained(0);
    return r;
}

namespace
{

// Write every dirty page of `file` back. The caller holds a teardown pin, so
// `file` and its in-flight slots stay valid across the unlocked I/O.
i64 WritebackPinned(PageCacheFile* file)
{
    constexpr i64 kEio = -5;
    i64 result = 0;
    // Bounded: each round retires up to kWritebackBatch pages; pages
    // re-dirtied during the round wait for the next msync/munmap.
    for (u32 round = 0; round <= kCacheCapacity / kWritebackBatch; ++round)
    {
        u32 slots[kWritebackBatch];
        u32 gens[kWritebackBatch];
        u64 indexes[kWritebackBatch];
        PhysAddr frames[kWritebackBatch];
        u32 n = 0;
        u64 size = 0;
        {
            CacheLock lock;
            if (!g_core_ready)
            {
                return 0;
            }
            size = file->size;
            if (file->gone)
            {
                // The backing object was unlinked / replaced: a path-keyed
                // write would land in whatever file holds the name now.
                // Pages a still-live mapping dirtied since are discarded.
                DropDirtyLocked(file);
                return 0;
            }
            n = pagecache::CoreCollectDirty(g_core, file->id, slots, kWritebackBatch);
            for (u32 i = 0; i < n; ++i)
            {
                (void)pagecache::CoreBeginWriteback(g_core, slots[i], &gens[i]);
                indexes[i] = g_core.slots[slots[i]].index;
                frames[i] = g_core.slots[slots[i]].frame;
                if (g_stats.dirty_pages != 0)
                {
                    --g_stats.dirty_pages;
                }
            }
        }
        if (n == 0)
        {
            break;
        }
        bool ok[kWritebackBatch];
        bool permanent = false; // a failure no retry can fix (see WriteErrorIsPermanent)
        for (u32 i = 0; i < n; ++i)
        {
            // In-flight slots are never evicted or removed (eviction skips
            // writeback slots; removal happens only after the last file
            // reference, which this caller or the dying release holds), so
            // the frame stays valid without an extra pin.
            const u64 bytes = PageBytesAt(size, indexes[i]);
            if (bytes == 0)
            {
                // A truncate clears the dirty bit of every page it puts past
                // the end, and an open never lowers the size, so a DIRTY page
                // wholly past the size snapshot is an accounting error:
                // report it instead of silently discarding its data.
                ok[i] = false;
                permanent = true;
                continue;
            }
            if (file->ops->write == nullptr)
            {
                ok[i] = false;
                permanent = true;
                continue;
            }
            const i64 wrote = file->ops->write(file->ctx, indexes[i] * kPageSize, PhysToVirt(frames[i]), bytes, size);
            ok[i] = (wrote == static_cast<i64>(bytes));
            if (wrote < 0 && WriteErrorIsPermanent(wrote))
            {
                permanent = true;
            }
        }
        bool any_failed = false;
        {
            CacheLock lock;
            file->write_failed_permanently = permanent;
            for (u32 i = 0; i < n; ++i)
            {
                const bool was_dirty_again = g_core.slots[slots[i]].dirty != 0;
                (void)pagecache::CoreEndWriteback(g_core, slots[i], gens[i], ok[i]);
                if (!ok[i])
                {
                    any_failed = true;
                    ++g_stats.writeback_errors;
                    if (!was_dirty_again)
                    {
                        ++g_stats.dirty_pages;
                    }
                }
                else
                {
                    ++g_stats.writebacks;
                }
            }
        }
        if (any_failed)
        {
            KLOG_WARN_V("mm/pagecache", "writeback failed for file id", file->id);
            result = kEio;
            break;
        }
        if (n < kWritebackBatch)
        {
            break;
        }
    }
    return result;
}

} // namespace

void PageCacheNoteFileWrite(const PageCacheFileIdentity& id, u64 offset, const void* src, u64 len)
{
    if (src == nullptr || len == 0 || offset > ~u64{0} - len)
    {
        return;
    }
    CacheLock lock;
    if (!g_core_ready)
    {
        return;
    }
    PageCacheFile* file = FindByIdentityLocked(id);
    if (file == nullptr)
    {
        return;
    }
    const u64 end = offset + len;
    if (end > file->size)
    {
        file->size = end;
    }
    const auto* bytes = static_cast<const u8*>(src);
    u64 cursor = offset;
    while (cursor < end)
    {
        const u64 index = cursor >> kPageSizeLog2;
        const u64 in_page = cursor & (kPageSize - 1);
        u64 chunk = kPageSize - in_page;
        if (chunk > end - cursor)
        {
            chunk = end - cursor;
        }
        const u32 slot = pagecache::CoreLookup(g_core, file->id, index);
        if (slot != pagecache::kNone)
        {
            auto* dst = static_cast<u8*>(PhysToVirt(g_core.slots[slot].frame)) + in_page;
            memcpy(dst, bytes + (cursor - offset), chunk);
            // The write reached the backend BEFORE this note. A writeback of
            // this page may be in flight with a snapshot taken before the
            // copy above, or may even have completed in between (backend
            // write, then a full msync of the older dirty page, then this
            // note): either way the old bytes are on disk now. Re-dirty the
            // page whenever it can be written back, so the next writeback
            // rewrites the current content. (Costs one redundant write when
            // there was no race.)
            if (g_core.slots[slot].writeback != 0 || file->ops->write != nullptr)
            {
                if (g_core.slots[slot].dirty == 0)
                {
                    ++g_stats.dirty_pages;
                }
                pagecache::CoreMarkDirty(g_core, slot);
            }
        }
        cursor += chunk;
    }
}

bool PageCacheFileIdentityInUse(u64 backing, u64 ino, u64 gen)
{
    CacheLock lock;
    if (!g_core_ready)
    {
        return false;
    }
    for (PageCacheFile* f = g_files; f != nullptr; f = f->next)
    {
        if ((f->dev >> 48) == backing && f->ino == ino && f->gen == gen)
        {
            return true;
        }
    }
    return false;
}

void PageCacheNoteFileTruncate(const PageCacheFileIdentity& id, u64 new_size)
{
    PhysAddr released[kWritebackBatch];
    u32 released_count = 0;
    {
        CacheLock lock;
        if (!g_core_ready)
        {
            return;
        }
        PageCacheFile* file = FindByIdentityLocked(id);
        if (file == nullptr)
        {
            return;
        }
        // A shrink discards everything past the new end; a grow exposes the
        // old tail, which must read as zeros (bytes a mapping stored past
        // the old EOF never became file data).
        const u64 zero_from = (new_size < file->size) ? new_size : file->size;
        file->size = new_size;
        // Bounded by the cache capacity: one pass over the slot array.
        for (u32 s = 0; s < g_core.capacity; ++s)
        {
            pagecache::Slot& slot = g_core.slots[s];
            if (slot.file_id != file->id)
            {
                continue;
            }
            const u64 page_start = slot.index * kPageSize;
            if (page_start + kPageSize <= zero_from)
            {
                continue; // untouched file data
            }
            auto* page = static_cast<u8*>(PhysToVirt(slot.frame));
            const u64 keep = (zero_from > page_start) ? (zero_from - page_start) : 0;
            memset(page + keep, 0, kPageSize - keep);
            if (page_start < new_size)
            {
                continue; // still (partly) inside the file: stays cached, dirty if it was
            }
            if (slot.dirty != 0)
            {
                if (g_stats.dirty_pages != 0)
                {
                    --g_stats.dirty_pages;
                }
                slot.dirty = 0;
            }
            // Drop idle pages past the end; mapped or in-flight ones stay
            // (zeroed) until their mapping goes away.
            if (slot.writeback == 0 && !FrameIsMapped(slot.frame) && released_count < kWritebackBatch)
            {
                released[released_count++] = slot.frame;
                pagecache::CoreRemove(g_core, s);
                if (g_stats.pages != 0)
                {
                    --g_stats.pages;
                }
            }
        }
    }
    for (u32 i = 0; i < released_count; ++i)
    {
        PageRefRelease(released[i]);
    }
}

namespace
{

// `name` lies strictly inside directory `dir` ("dir/..."), names compared
// as stored (the backend's canonical path).
bool NameInSubtree(const char* name, const char* dir)
{
    if (name == nullptr || dir == nullptr || dir[0] == '\0')
    {
        return false;
    }
    u64 i = 0;
    for (; i < kPageCacheNameMax && dir[i] != '\0'; ++i)
    {
        if (name[i] != dir[i])
        {
            return false;
        }
    }
    if (i >= kPageCacheNameMax)
    {
        return false;
    }
    // "/run/d" + "/x" matches, "/run/dx" does not; a root-like "/" prefix
    // already ends in the separator.
    return dir[i - 1] == '/' || name[i] == '/';
}

} // namespace

void PageCacheNoteFileGone(const PageCacheFileIdentity& id, bool subtree)
{
    // Cheap early-out before the cache mutex: tmpfs calls this from every
    // unlink / rename, including boot self-tests that run before the
    // scheduler, and no file can be cached before the core exists.
    if (!__atomic_load_n(&g_core_ready, __ATOMIC_ACQUIRE))
    {
        return;
    }
    // One object per pass, so the (unlocked) teardown of an idle retained
    // object never races the list walk. Terminates: every pass retires one.
    for (;;)
    {
        PageCacheFile* teardown = nullptr;
        u64 file_id = 0;
        {
            CacheLock lock;
            PageCacheFile* file = nullptr;
            if (!subtree)
            {
                file = FindByIdentityLocked(id);
            }
            else
            {
                for (PageCacheFile* f = g_files; f != nullptr; f = f->next)
                {
                    if (!f->gone && f->dev == id.dev && NameInSubtree(f->name, id.name))
                    {
                        file = f;
                        break;
                    }
                }
            }
            if (file == nullptr)
            {
                return;
            }
            file_id = file->id;
            // Retire the identity (a later open of the same name gets a
            // fresh object) and forget the dirty data: there is no file left
            // to write it to, and a path-keyed retry would write it into the
            // next file created under that name.
            file->gone = true;
            DropDirtyLocked(file);
            ClearRetainedLocked(file);
            // An idle released object has nothing left to wait for.
            if (file->refcount == 0 && file->dying && file->teardown_pins == 0)
            {
                file->teardown_pins = 1;
                teardown = file;
            }
        }
        KLOG_DEBUG_V("mm/pagecache", "backing object gone; cache identity retired, file id", file_id);
        if (teardown != nullptr)
        {
            TeardownPinned(teardown);
        }
        if (!subtree)
        {
            return;
        }
    }
}

PageCacheStats PageCacheStatsRead()
{
    CacheLock lock;
    return g_stats;
}

} // namespace duetos::mm
