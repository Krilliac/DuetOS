#include "fs/tmpfs.h"

#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "crypto/wipe.h"
#include "fs/quota_hooks.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sched/task_irq_window.h"
#include "sync/spinlock.h"
#include "util/string.h"

namespace duetos::fs
{

namespace
{

struct TmpFsSlot
{
    bool in_use;
    u32 length;
    u64 owner;      // 0 = public; else the caller key of a private file's creator
    u64 generation; // changes with every content change (TmpFsReadAt)
    char* body;     // private file with length > 0: its KMalloc'd bytes, owned here
    char name[kTmpFsNameMax];
    char content[kTmpFsContentMax];
};

constinit TmpFsSlot g_slots[kTmpFsSlotCount] = {};
constinit u64 g_generation = 0; // under g_flat_lock; 0 is never a file's

// Lock held.
const char* SlotBytes(const TmpFsSlot& s)
{
    return s.body != nullptr ? s.body : s.content;
}

// A private body holds a command's output. Never called under g_flat_lock.
void WipeAndFree(char* body, u32 len)
{
    if (body != nullptr)
    {
        duetos::crypto::VolatileZero(body, len);
        mm::KFree(body);
    }
}

bool NameEq(const char* a, const char* b)
{
    for (u32 i = 0; i < kTmpFsNameMax; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
        if (a[i] == '\0')
        {
            return true;
        }
    }
    // Both hit the cap without a NUL; treat as equal by length.
    return true;
}

// Permit only printable, path-safe characters in names. Rules out
// NULs, slashes (no nesting), and whitespace so names stay
// tokenizable by the shell. Empty names are rejected.
bool NameIsValid(const char* name)
{
    if (name == nullptr || name[0] == '\0')
    {
        return false;
    }
    for (u32 i = 0; i < kTmpFsNameMax; ++i)
    {
        const char c = name[i];
        if (c == '\0')
        {
            return i > 0;
        }
        if (c == '/' || c == ' ' || c == '\t')
        {
            return false;
        }
    }
    return false; // name too long (no NUL within cap)
}

void CopyName(const char* src, char* dst)
{
    u32 i = 0;
    for (; i + 1 < kTmpFsNameMax && src[i] != '\0'; ++i)
    {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

// Names in the private namespace (kTmpFsPrivatePrefix) exist only as
// private files: the public API never creates or renames into them.
bool IsPrivateName(const char* name)
{
    for (u32 i = 0; kTmpFsPrivatePrefix[i] != '\0'; ++i)
    {
        if (name[i] != kTmpFsPrivatePrefix[i])
        {
            return false;
        }
    }
    return true;
}

// Lock held. The file `name` as caller `me` sees it: public files, plus
// `me`'s own private files. Another caller's private file is invisible.
TmpFsSlot* Find(const char* name, u64 me)
{
    for (u32 i = 0; i < kTmpFsSlotCount; ++i)
    {
        TmpFsSlot& s = g_slots[i];
        if (s.in_use && (s.owner == 0 || s.owner == me) && NameEq(s.name, name))
        {
            return &s;
        }
    }
    return nullptr;
}

// Guards every field of every g_slots entry. Callers: the shell (several
// tasks at once: console input tasks, drsh, scripts; per-chain pipe files)
// and the klog line sink (boot_bringup.cpp appends each log line to
// /tmp/boot.log from whatever context logged it, possibly with IRQs off
// and other locks held). Hence an irqsave spinlock, and a LEAF lock:
// nothing is called while it is held (no klog, no callback), so normal
// code never takes it twice on one CPU or in an inverted order. Critical
// sections are bounded: a 16-slot scan plus at most a 512-byte copy
// (TmpFsReadCopy copies its caller's cap). Private bodies are allocated,
// filled, wiped and freed outside it.
constinit sync::SpinLock g_flat_lock{};

// Caller identity for private files (TmpFsSetCallerKeyFn). Read outside
// the lock: a word-sized pointer published once at shell init.
constinit TmpFsCallerKeyFn g_caller_key_fn = nullptr;

u64 CallerKey()
{
    const TmpFsCallerKeyFn fn = __atomic_load_n(&g_caller_key_fn, __ATOMIC_ACQUIRE);
    return fn != nullptr ? fn() : 0;
}

// g_flat_lock holder. An NMI (the NMI watchdog logs before it panics)
// that logs while its CPU already holds the lock reaches the boot.log
// sink with the lock self-held: a blocking acquire would spin forever.
// That re-entry is refused instead (Owned() false: the operation fails
// and the log line is not appended); contention from another CPU still
// waits FIFO.
class FlatLockGuard
{
  public:
    FlatLockGuard() : m_owned(false)
    {
        core::Result<sync::IrqFlags> r = sync::SpinLockTryAcquire(g_flat_lock);
        if (r.has_value())
        {
            m_flags = r.value();
            m_owned = true;
        }
        else if (r.error() != core::ErrorCode::Deadlock)
        {
            m_flags = sync::SpinLockAcquire(g_flat_lock);
            m_owned = true;
        }
    }
    ~FlatLockGuard()
    {
        if (m_owned)
        {
            sync::SpinLockRelease(g_flat_lock, m_flags);
        }
    }
    FlatLockGuard(const FlatLockGuard&) = delete;
    FlatLockGuard& operator=(const FlatLockGuard&) = delete;

    bool Owned() const { return m_owned; }

  private:
    sync::IrqFlags m_flags{};
    bool m_owned;
};

// Lock held. nullptr when the table is full (the caller warns after
// releasing the lock: a warning logged here would re-enter through the
// klog line sink).
TmpFsSlot* AllocSlot(const char* name, u64 owner)
{
    for (u32 i = 0; i < kTmpFsSlotCount; ++i)
    {
        if (!g_slots[i].in_use)
        {
            g_slots[i].in_use = true;
            g_slots[i].length = 0;
            g_slots[i].owner = owner;
            g_slots[i].generation = ++g_generation;
            g_slots[i].body = nullptr;
            CopyName(name, g_slots[i].name);
            g_slots[i].content[0] = '\0';
            return &g_slots[i];
        }
    }
    return nullptr;
}

// Lock held: the public file `name`, created when absent; nullptr (and
// *full set) when the slot table is exhausted. Callers have refused
// private names already, so a visible match is always public.
TmpFsSlot* FindOrAllocPublic(const char* name, u64 me, bool* full)
{
    TmpFsSlot* s = Find(name, me);
    if (s == nullptr)
    {
        s = AllocSlot(name, 0);
        *full = s == nullptr;
    }
    return s;
}

void WarnSlotTableFull()
{
    // Once per boot so sustained pressure does not flood; the caller's
    // false return is the actionable signal.
    KLOG_ONCE_WARN("fs/tmpfs", "slot table full; cannot allocate more files");
}

} // namespace

void TmpFsSetCallerKeyFn(TmpFsCallerKeyFn fn)
{
    __atomic_store_n(&g_caller_key_fn, fn, __ATOMIC_RELEASE);
}

bool TmpFsTouch(const char* name)
{
    if (!NameIsValid(name) || IsPrivateName(name))
    {
        return false;
    }
    const u64 me = CallerKey();
    bool full = false;
    {
        FlatLockGuard guard;
        if (!guard.Owned())
        {
            return false;
        }
        // Already present is a no-op success, matching coreutils touch.
        (void)FindOrAllocPublic(name, me, &full);
    }
    if (full)
    {
        WarnSlotTableFull();
    }
    return !full;
}

bool TmpFsWrite(const char* name, const char* bytes, u32 len)
{
    if (!NameIsValid(name) || IsPrivateName(name))
    {
        return false;
    }
    // Null bytes with a non-zero length is a caller bug; treat
    // zero-length writes as legitimate truncation.
    if (bytes == nullptr && len > 0)
    {
        return false;
    }
    if (len > kTmpFsContentMax)
    {
        len = kTmpFsContentMax; // truncate — matches fs write semantics on a full device
    }
    const u64 me = CallerKey();
    bool full = false;
    {
        FlatLockGuard guard;
        if (!guard.Owned())
        {
            return false;
        }
        TmpFsSlot* s = FindOrAllocPublic(name, me, &full);
        if (s != nullptr)
        {
            for (u32 i = 0; i < len; ++i)
            {
                s->content[i] = bytes[i];
            }
            s->length = len;
            s->generation = ++g_generation;
        }
    }
    if (full)
    {
        WarnSlotTableFull();
    }
    return !full;
}

namespace
{

// Lock held: `me`'s private file `name`, created when absent. nullptr when the
// name is not `me`'s to take, or (and *full set) the table is exhausted.
TmpFsSlot* FindOrAllocPrivate(const char* name, u64 me, bool* full)
{
    TmpFsSlot* s = Find(name, me); // never another caller's file
    if (s != nullptr)
    {
        return s->owner == me ? s : nullptr; // a public file under the prefix is not ours
    }
    for (u32 i = 0; i < kTmpFsSlotCount; ++i)
    {
        if (g_slots[i].in_use && NameEq(g_slots[i].name, name))
        {
            return nullptr; // the name is another caller's private file
        }
    }
    s = AllocSlot(name, me);
    *full = s == nullptr;
    return s;
}

} // namespace

bool TmpFsWritePrivate(const char* name, const char* bytes, u32 len)
{
    if (!NameIsValid(name) || !IsPrivateName(name) || (bytes == nullptr && len > 0) || len > kTmpFsPrivateContentMax)
    {
        return false;
    }
    const u64 me = CallerKey();
    if (me == 0)
    {
        return false; // no caller identity: a private file could not stay private
    }
    // The new body is built before the lock; `drop` is whichever block ends up
    // unowned (the new one on failure, the replaced one on success).
    char* body = nullptr;
    if (len > 0)
    {
        body = static_cast<char*>(mm::KMalloc(len));
        if (body == nullptr)
        {
            return false;
        }
        for (u32 i = 0; i < len; ++i)
        {
            body[i] = bytes[i];
        }
    }
    char* drop = body;
    u32 drop_len = len;
    bool stored = false;
    bool full = false;
    {
        FlatLockGuard guard;
        TmpFsSlot* s = guard.Owned() ? FindOrAllocPrivate(name, me, &full) : nullptr;
        if (s != nullptr)
        {
            drop = s->body;
            drop_len = s->length;
            s->body = body;
            s->length = len;
            s->generation = ++g_generation;
            stored = true;
        }
    }
    WipeAndFree(drop, drop_len);
    if (full)
    {
        WarnSlotTableFull();
    }
    return stored;
}

bool TmpFsAppend(const char* name, const char* bytes, u32 len)
{
    if (!NameIsValid(name) || IsPrivateName(name))
    {
        return false;
    }
    if (bytes == nullptr && len > 0)
    {
        return false;
    }
    const u64 me = CallerKey();
    bool full = false;
    u32 written = 0;
    {
        FlatLockGuard guard;
        if (!guard.Owned())
        {
            return false;
        }
        TmpFsSlot* s = FindOrAllocPublic(name, me, &full);
        while (s != nullptr && written < len && s->length < kTmpFsContentMax)
        {
            s->content[s->length++] = bytes[written++];
            s->generation = ++g_generation;
        }
    }
    if (full)
    {
        WarnSlotTableFull();
    }
    return written > 0;
}

bool TmpFsRead(const char* name, const char** bytes_out, u32* len_out)
{
    const u64 me = CallerKey();
    FlatLockGuard guard;
    TmpFsSlot* s = guard.Owned() ? Find(name, me) : nullptr;
    if (s == nullptr)
    {
        return false;
    }
    if (bytes_out != nullptr)
    {
        *bytes_out = SlotBytes(*s);
    }
    if (len_out != nullptr)
    {
        *len_out = s->length;
    }
    return true;
}

bool TmpFsReadCopy(const char* name, char* out, u32 out_cap, u32* len_out)
{
    const u64 me = CallerKey();
    FlatLockGuard guard;
    const TmpFsSlot* s = guard.Owned() ? Find(name, me) : nullptr;
    if (s == nullptr)
    {
        return false;
    }
    const u32 n = (out == nullptr) ? 0u : ((s->length < out_cap) ? s->length : out_cap);
    for (u32 i = 0; i < n; ++i)
    {
        out[i] = SlotBytes(*s)[i];
    }
    if (len_out != nullptr)
    {
        *len_out = n;
    }
    return true;
}

bool TmpFsReadAt(const char* name, u32 offset, char* out, u32 out_cap, u32* len_out, u64* generation)
{
    if (len_out == nullptr || generation == nullptr || (out == nullptr && out_cap > 0))
    {
        return false;
    }
    *len_out = 0;
    const u64 me = CallerKey();
    FlatLockGuard guard;
    const TmpFsSlot* s = guard.Owned() ? Find(name, me) : nullptr;
    if (s == nullptr || (*generation != 0 && *generation != s->generation))
    {
        return false;
    }
    *generation = s->generation;
    u32 n = offset < s->length ? s->length - offset : 0u;
    n = n < out_cap ? n : out_cap;
    n = n < kTmpFsContentMax ? n : kTmpFsContentMax;
    for (u32 i = 0; i < n; ++i)
    {
        out[i] = SlotBytes(*s)[offset + i];
    }
    *len_out = n;
    return true;
}

bool TmpFsUnlink(const char* name)
{
    const u64 me = CallerKey();
    char* body = nullptr;
    u32 body_len = 0;
    {
        FlatLockGuard guard;
        TmpFsSlot* s = guard.Owned() ? Find(name, me) : nullptr;
        if (s == nullptr)
        {
            return false;
        }
        body = s->body;
        body_len = s->length;
        // Clear the whole slot: the next file allocated here must not
        // inherit this one's bytes (pipe output, captured secrets).
        for (u32 i = 0; i < kTmpFsContentMax; ++i)
        {
            s->content[i] = '\0';
        }
        for (u32 i = 0; i < kTmpFsNameMax; ++i)
        {
            s->name[i] = '\0';
        }
        s->body = nullptr;
        s->length = 0;
        s->owner = 0;
        s->in_use = false;
    }
    WipeAndFree(body, body_len);
    return true;
}

bool TmpFsRename(const char* src, const char* dst)
{
    // Private files never move, and nothing moves into their namespace.
    if (!NameIsValid(src) || !NameIsValid(dst) || IsPrivateName(src) || IsPrivateName(dst))
    {
        return false;
    }
    const u64 me = CallerKey();
    FlatLockGuard guard;
    if (!guard.Owned() || Find(dst, me) != nullptr)
    {
        return false; // refuse implicit overwrite
    }
    TmpFsSlot* s = Find(src, me);
    if (s == nullptr)
    {
        return false;
    }
    // Stamp the new name into the slot in place. No content copy, no
    // metadata fix-ups: tmpfs has neither parent pointers nor link counts.
    // The dst check and the stamp are one critical section, so two
    // renames to the same dst cannot both succeed.
    u32 i = 0;
    for (; i + 1 < kTmpFsNameMax && dst[i] != '\0'; ++i)
    {
        s->name[i] = dst[i];
    }
    s->name[i] = '\0';
    return true;
}

void TmpFsEnumerate(TmpFsEnumCb cb, void* cookie)
{
    if (cb == nullptr)
    {
        return;
    }
    // Snapshot under the lock, call back outside it (the callbacks print
    // to the console, which must not run under a leaf irqsave lock).
    // Other callers' private files are not listed.
    const u64 me = CallerKey();
    char names[kTmpFsSlotCount][kTmpFsNameMax];
    u32 lengths[kTmpFsSlotCount];
    u32 count = 0;
    {
        FlatLockGuard guard;
        if (!guard.Owned())
        {
            return;
        }
        for (u32 i = 0; i < kTmpFsSlotCount; ++i)
        {
            const TmpFsSlot& s = g_slots[i];
            if (s.in_use && (s.owner == 0 || s.owner == me))
            {
                CopyName(s.name, names[count]);
                lengths[count] = s.length;
                ++count;
            }
        }
    }
    for (u32 i = 0; i < count; ++i)
    {
        cb(names[i], lengths[i], cookie);
    }
}

void TmpFsSelfTest()
{
    using duetos::arch::SerialWrite;

    // Walk every slot once, recording which slots were already
    // live before we ran so we can leave them untouched. The
    // self-test is intended to run at boot before the shell /
    // pipe path start populating tmpfs, but a stale slot from
    // a repeated self-test call shouldn't wedge the system.
    bool pre_in_use[kTmpFsSlotCount];
    u32 pre_live = 0;
    {
        FlatLockGuard guard;
        for (u32 i = 0; i < kTmpFsSlotCount; ++i)
        {
            pre_in_use[i] = g_slots[i].in_use;
            if (g_slots[i].in_use)
            {
                ++pre_live;
            }
        }
    }

    bool pass = true;
    u32 failed_step = 0;
    auto mark_fail = [&](u32 step)
    {
        if (pass)
        {
            pass = false;
            failed_step = step;
        }
    };

    // A stable set of names owned by this test. Chosen to not
    // collide with any well-known boot-time tmpfs user ("__pipe__").
    const char* const kNameA = "__selftest_a";
    const char* const kNameB = "__selftest_b";
    const char* kNameC = "__selftest_c";

    const char* out_bytes = nullptr;
    u32 out_len = 0;

    // 1. Touch on a fresh name creates an empty file.
    if (!TmpFsTouch(kNameA))
        mark_fail(1);
    if (pass && (!TmpFsRead(kNameA, &out_bytes, &out_len) || out_len != 0))
        mark_fail(1);

    // 2. Touch on an existing name is a no-op success.
    if (pass && !TmpFsTouch(kNameA))
        mark_fail(2);

    // 3. Write overwrites and sets length.
    if (pass)
    {
        const char payload[] = "hello";
        if (!TmpFsWrite(kNameA, payload, 5))
            mark_fail(3);
        if (pass &&
            (!TmpFsRead(kNameA, &out_bytes, &out_len) || out_len != 5 || out_bytes[0] != 'h' || out_bytes[4] != 'o'))
            mark_fail(3);
    }

    // 4. Append grows length and preserves the prefix.
    if (pass)
    {
        const char payload[] = "!world";
        if (!TmpFsAppend(kNameA, payload, 6))
            mark_fail(4);
        if (pass && (!TmpFsRead(kNameA, &out_bytes, &out_len) || out_len != 11 || out_bytes[5] != '!'))
            mark_fail(4);
    }

    // 5. Append truncates at kTmpFsContentMax and reports bytes_written>0
    // on partial writes; a fully-full file refuses further appends.
    if (pass)
    {
        if (!TmpFsWrite(kNameB, nullptr, 0))
            mark_fail(5);
        // Fill to cap in large chunks of a single byte pattern.
        char chunk[128];
        for (u32 i = 0; i < sizeof(chunk); ++i)
            chunk[i] = 'x';
        u32 filled = 0;
        while (filled < kTmpFsContentMax)
        {
            u32 want = kTmpFsContentMax - filled;
            if (want > sizeof(chunk))
                want = sizeof(chunk);
            if (!TmpFsAppend(kNameB, chunk, want))
            {
                mark_fail(5);
                break;
            }
            filled += want;
        }
        if (pass && (!TmpFsRead(kNameB, &out_bytes, &out_len) || out_len != kTmpFsContentMax))
            mark_fail(5);
        // Further append should return false (zero bytes written).
        if (pass && TmpFsAppend(kNameB, "overflow", 8))
            mark_fail(5);
    }

    // 6. Oversized Write truncates to the cap.
    if (pass)
    {
        // Use a stack-cap chunk sized so it doesn't blow the
        // kernel boot stack: kTmpFsContentMax is 512 bytes.
        char oversized[kTmpFsContentMax + 16];
        for (u32 i = 0; i < sizeof(oversized); ++i)
            oversized[i] = 'z';
        if (!TmpFsWrite(kNameC, oversized, sizeof(oversized)))
            mark_fail(6);
        if (pass && (!TmpFsRead(kNameC, &out_bytes, &out_len) || out_len != kTmpFsContentMax))
            mark_fail(6);
    }

    // 7. Enumerate sees each of our three files + whatever was
    // there pre-test. Use a small context cookie that counts
    // hits for the three known names.
    if (pass)
    {
        struct Ctx
        {
            const char* a;
            const char* b;
            const char* c;
            u32 hits_a;
            u32 hits_b;
            u32 hits_c;
            u32 total;
        };
        Ctx ctx = {kNameA, kNameB, kNameC, 0, 0, 0, 0};
        auto cb = [](const char* name, u32 /*len*/, void* cookie_v)
        {
            auto* c = static_cast<Ctx*>(cookie_v);
            ++c->total;
            if (NameEq(name, c->a))
                ++c->hits_a;
            if (NameEq(name, c->b))
                ++c->hits_b;
            if (NameEq(name, c->c))
                ++c->hits_c;
        };
        TmpFsEnumerate(cb, &ctx);
        if (ctx.hits_a != 1 || ctx.hits_b != 1 || ctx.hits_c != 1 || ctx.total != pre_live + 3)
            mark_fail(7);
    }

    // 8. Unlink removes the file; subsequent Read fails.
    if (pass)
    {
        if (!TmpFsUnlink(kNameA))
            mark_fail(8);
        if (pass && TmpFsRead(kNameA, nullptr, nullptr))
            mark_fail(8);
        // Double-unlink reports false.
        if (pass && TmpFsUnlink(kNameA))
            mark_fail(8);
    }

    // 9. Name validation — empty / slash / whitespace / null
    // are all rejected.
    if (pass)
    {
        if (TmpFsTouch("") || TmpFsTouch("a/b") || TmpFsTouch("with space") || TmpFsTouch(nullptr))
            mark_fail(9);
    }

    // Clean up our two remaining test files so pre_in_use ==
    // post state.
    TmpFsUnlink(kNameB);
    TmpFsUnlink(kNameC);

    // 10. Post-condition: no additional slots should be live.
    if (pass)
    {
        u32 post_live = 0;
        bool pre_kept = true;
        {
            FlatLockGuard guard;
            for (u32 i = 0; i < kTmpFsSlotCount; ++i)
            {
                if (g_slots[i].in_use)
                    ++post_live;
                // Every pre-existing slot must still be in use.
                if (pre_in_use[i] && !g_slots[i].in_use)
                    pre_kept = false;
            }
        }
        if (post_live != pre_live || !pre_kept)
            mark_fail(10);
    }

    if (pass)
    {
        SerialWrite("[tmpfs] self-test OK (touch+write+append+read+enum+unlink+validate)\n");
    }
    else
    {
        char msg[64] = "[tmpfs] self-test FAILED at step ";
        u32 o = 33;
        if (failed_step >= 10)
        {
            msg[o++] = static_cast<char>('0' + (failed_step / 10));
        }
        msg[o++] = static_cast<char>('0' + (failed_step % 10));
        msg[o++] = '\n';
        msg[o] = '\0';
        SerialWrite(msg);
    }
}

// ===========================================================================
// RamVol — frame-backed hierarchical sealable quota'd RAM volume.
// Additive; shares the module but touches none of the legacy state.
// ===========================================================================
namespace
{

constexpr u64 kRamFrameBytes = duetos::mm::kPageSize; // 4096

enum class RamKind : u8
{
    Dir,
    File,
    Symlink,
};

struct RamNode
{
    RamKind kind;
    bool sealed;
    char name[kRamVolNameMax];
    RamNode* parent;
    RamNode* sibling; // next child of `parent`
    RamNode* child;   // first child (Dir only)
    u64 size;         // logical bytes (File or Symlink length)
    mm::PhysAddr* frames;
    u32 frame_count;      // frames currently backing the file
    u32 frame_cap;        // capacity of the `frames` array
    char* symlink_target; // KMalloc'd NUL-terminated target (Symlink only)
    u64 id;               // never-reused node id (RamVolNodeIdOf); set at creation, kept across rename
    RamNode* id_next;     // next node in the same g_ram_id_index bucket
    u32 map_refs;         // mappings and open descriptions holding the id (RamVolNodeAcquireById / Release)
    bool orphan;          // unlinked while held: out of the tree, data kept until the last release
    u16 mode;             // permission bits (07777 mask); RamVolChmod / RamVolMode
    u32 child_count;      // immediate children count (Dir only)
    u64 charged_bytes;    // node (+ symlink target) quota bytes charged to g_ram_used_bytes
    u32 quota_uid;        // disk quota: who the inode was charged to (fs/quota_hooks.h)
};

static_assert(kRamVolNodeQuotaBytes >= sizeof(RamNode), "kRamVolNodeQuotaBytes must cover RamNode");

constinit RamNode* g_ram_root = nullptr;
constinit u64 g_ram_quota_bytes = 0;
constinit u64 g_ram_used_bytes = 0; // sum of backing-frame + node metadata bytes
constinit u32 g_ram_node_count = 0; // total live nodes (incl. orphans and bootstrap dirs)
constinit bool g_ram_inited = false;
constinit sync::SpinLock g_ram_lock{};
// Next RamNode::id. Under g_ram_lock. Starts at 1 (0 = "no node"); a u64
// incremented once per node never wraps in practice, so an id is never
// handed out twice and names exactly one file incarnation.
constinit u64 g_ram_next_node_id = 1;
// id -> node index (every live node, orphans included), so node-addressed
// I/O never walks the tree with IRQs off. Under g_ram_lock.
constexpr u32 kRamIdBuckets = 256;
constinit RamNode* g_ram_id_index[kRamIdBuckets] = {};

// Frames on their way into or out of RamVol files, so that allocating,
// zeroing and freeing them never happens with g_ram_lock held. The callers are
// syscalls, which run with interrupts off throughout, so Refill and the
// destructor also open a TaskIrqWindow for that work. A stack object, declared
// BEFORE the lock guard: the guard is gone when the destructor frees what is
// left.
//
// Growing is two-step. RamEnsureFrames charges the shortfall to the quota
// and fails; the caller drops the lock, calls Refill() and tries again.
// Charging first keeps concurrent callers from holding more memory than
// the quota between them. Single owner thread; not copyable.
class RamFramePool
{
  public:
    RamFramePool() = default;
    ~RamFramePool();
    RamFramePool(const RamFramePool&) = delete;
    RamFramePool& operator=(const RamFramePool&) = delete;

    // g_ram_lock NOT held. True when frames were added and the caller should
    // try again; false when nothing was missing or memory ran out.
    bool Refill();

    // g_ram_lock held: make `need` zeroed frames available. False when over
    // quota or when Refill() must run first.
    bool ReserveLocked(u32 need);
    // g_ram_lock held: move `n` reserved frames (and their quota charge) out.
    void TakeLocked(mm::PhysAddr* dst, u32 n);
    // g_ram_lock held: hand over a frame no file uses any more. It is freed
    // later; until then its first bytes link the list.
    void DiscardLocked(mm::PhysAddr frame);

  private:
    mm::PhysAddr* m_frames = nullptr; // m_count zeroed frames
    u32 m_count = 0;
    u32 m_cap = 0;
    u32 m_charged = 0; // frames charged to the quota: m_count plus those Refill still owes
    mm::PhysAddr m_dead = mm::kNullFrame;
};

RamNode*& RamIdBucket(u64 id)
{
    return g_ram_id_index[id % kRamIdBuckets];
}

u64 RamStrLen(const char* s)
{
    u64 n = 0;
    while (s != nullptr && s[n] != '\0')
    {
        ++n;
    }
    return n;
}

bool RamNameValid(const char* s, u64 n)
{
    return RamVolNameValid(s, n);
}

void RamCopyName(char* dst, const char* src, u64 n)
{
    for (u64 i = 0; i < n; ++i)
    {
        dst[i] = src[i];
    }
    dst[n] = '\0';
}

bool RamNameEq(const char* a, const char* b, u64 blen)
{
    if (RamStrLen(a) != blen)
    {
        return false;
    }
    for (u64 i = 0; i < blen; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

RamNode* RamChildLookup(RamNode* dir, const char* name, u64 name_len)
{
    if (dir == nullptr || dir->kind != RamKind::Dir)
    {
        return nullptr;
    }
    for (RamNode* c = dir->child; c != nullptr; c = c->sibling)
    {
        if (RamNameEq(c->name, name, name_len))
        {
            return c;
        }
    }
    return nullptr;
}

RamNode* RamAllocNode(RamKind kind, const char* name, u64 name_len, RamNode* parent, bool charge_quota = true,
                      u64 extra_quota_bytes = 0)
{
    if (g_ram_node_count >= kRamVolMaxNodes)
    {
        return nullptr;
    }
    if (parent != nullptr && parent->child_count >= kRamVolMaxDirChildren)
    {
        return nullptr;
    }
    u64 charge = 0;
    if (charge_quota)
    {
        if (extra_quota_bytes > (~u64(0)) - kRamVolNodeQuotaBytes)
        {
            return nullptr;
        }
        charge = kRamVolNodeQuotaBytes + extra_quota_bytes;
        if (g_ram_used_bytes > g_ram_quota_bytes || charge > g_ram_quota_bytes - g_ram_used_bytes)
        {
            return nullptr;
        }
    }
    // The boot skeleton (charge_quota false) belongs to nobody.
    const quota::QuotaHookTarget quota_vol{quota::QuotaHookBackend::RamVol, 0u, nullptr};
    u32 quota_uid = quota::kQuotaCallerUid;
    if (charge_quota && !quota::QuotaHookCharge(quota_vol, 1u, 0u, 0u, &quota_uid))
    {
        return nullptr;
    }
    auto* n = static_cast<RamNode*>(mm::KMalloc(sizeof(RamNode)));
    if (n == nullptr)
    {
        if (charge_quota)
        {
            quota::QuotaHookRelease(quota_vol, quota_uid, 1u, 0u, 0u);
        }
        return nullptr;
    }
    n->kind = kind;
    n->quota_uid = quota_uid;
    n->sealed = false;
    RamCopyName(n->name, name, name_len);
    n->parent = parent;
    n->sibling = nullptr;
    n->child = nullptr;
    n->size = 0;
    n->frames = nullptr;
    n->frame_count = 0;
    n->frame_cap = 0;
    n->symlink_target = nullptr;
    n->id = g_ram_next_node_id++; // every caller holds g_ram_lock
    n->map_refs = 0;
    n->orphan = false;
    n->mode = RamVolDefaultMode(kind == RamKind::Dir, kind == RamKind::Symlink);
    n->child_count = 0;
    n->charged_bytes = charge;
    n->id_next = RamIdBucket(n->id);
    RamIdBucket(n->id) = n;
    ++g_ram_node_count;
    if (charge_quota)
    {
        g_ram_used_bytes += charge;
    }
    if (parent != nullptr)
    {
        n->sibling = parent->child;
        parent->child = n;
        ++parent->child_count;
    }
    return n;
}

// Walk `path` from the root. When `want_parent` is set, stop at
// the last component and return its PARENT, writing the final
// component name + length to `leaf`/`leaf_len`. Otherwise return
// the node the whole path names. nullptr on any miss / bad path.
RamNode* RamWalk(const char* path, bool want_parent, const char** leaf, u64* leaf_len)
{
    if (path == nullptr || path[0] != '/' || g_ram_root == nullptr)
    {
        return nullptr;
    }
    RamNode* cur = g_ram_root;
    u64 i = 1; // skip leading '/'
    while (true)
    {
        while (path[i] == '/')
        {
            ++i; // collapse repeated slashes
        }
        if (path[i] == '\0')
        {
            return want_parent ? nullptr : cur; // path was "/" or trailing slashes
        }
        u64 start = i;
        while (path[i] != '\0' && path[i] != '/')
        {
            ++i;
        }
        const u64 seg_len = i - start;
        // Is this the last component?
        u64 j = i;
        while (path[j] == '/')
        {
            ++j;
        }
        const bool last = (path[j] == '\0');
        if (last && want_parent)
        {
            if (cur->kind != RamKind::Dir || !RamNameValid(&path[start], seg_len))
            {
                return nullptr;
            }
            *leaf = &path[start];
            *leaf_len = seg_len;
            return cur;
        }
        RamNode* next = RamChildLookup(cur, &path[start], seg_len);
        if (next == nullptr)
        {
            return nullptr;
        }
        cur = next;
        if (last)
        {
            return cur;
        }
    }
}

RamFramePool::~RamFramePool()
{
    if (m_frames == nullptr && m_charged == 0 && m_dead == mm::kNullFrame)
    {
        return;
    }
    const sched::TaskIrqWindow irqs_on;
    for (u32 k = 0; k < m_count; ++k)
    {
        mm::FreeFrame(m_frames[k]);
    }
    if (m_frames != nullptr)
    {
        mm::KFree(m_frames);
    }
    while (m_dead != mm::kNullFrame)
    {
        const mm::PhysAddr frame = m_dead;
        memcpy(&m_dead, mm::PhysToVirt(frame), sizeof(m_dead));
        mm::FreeFrame(frame);
    }
    if (m_charged != 0)
    {
        sync::SpinLockRecursiveGuard g(g_ram_lock);
        g_ram_used_bytes -= static_cast<u64>(m_charged) * kRamFrameBytes;
    }
}

bool RamFramePool::Refill()
{
    if (m_count >= m_charged)
    {
        return false;
    }
    const sched::TaskIrqWindow irqs_on;
    if (m_charged > m_cap)
    {
        auto* grown = static_cast<mm::PhysAddr*>(mm::KMalloc(sizeof(mm::PhysAddr) * m_charged));
        if (grown == nullptr)
        {
            return false;
        }
        if (m_frames != nullptr)
        {
            memcpy(grown, m_frames, sizeof(mm::PhysAddr) * m_count);
            mm::KFree(m_frames);
        }
        m_frames = grown;
        m_cap = m_charged;
    }
    while (m_count < m_charged)
    {
        const mm::PhysAddr p = mm::AllocateUserFrame().value_or(mm::kNullFrame);
        if (p == mm::kNullFrame)
        {
            return false; // the destructor gives back what was taken
        }
        memset(mm::PhysToVirt(p), 0, kRamFrameBytes);
        m_frames[m_count++] = p;
    }
    return true;
}

bool RamFramePool::ReserveLocked(u32 need)
{
    if (need > m_charged)
    {
        const u64 extra_bytes = static_cast<u64>(need - m_charged) * kRamFrameBytes;
        if (g_ram_used_bytes > g_ram_quota_bytes || extra_bytes > g_ram_quota_bytes - g_ram_used_bytes)
        {
            return false; // quota
        }
        g_ram_used_bytes += extra_bytes;
        m_charged = need;
    }
    return m_count >= need;
}

void RamFramePool::TakeLocked(mm::PhysAddr* dst, u32 n)
{
    m_count -= n;
    m_charged -= n;
    memcpy(dst, &m_frames[m_count], sizeof(mm::PhysAddr) * n);
}

void RamFramePool::DiscardLocked(mm::PhysAddr frame)
{
    memcpy(mm::PhysToVirt(frame), &m_dead, sizeof(m_dead));
    m_dead = frame;
}

// Ensure the file is backed by at least `need_frames` frames, taking them
// from `pool` (see RamFramePool: a false return may only mean that the pool
// needs a Refill). On failure the file keeps exactly the frames it had, so
// a failed write or grow never leaves capacity charged to a file whose size
// did not move. (The frame-pointer array may stay grown; it is heap, not
// quota.)
bool RamEnsureFrames(RamNode* f, u32 need_frames, RamFramePool& pool)
{
    if (need_frames <= f->frame_count)
    {
        return true;
    }
    if (need_frames > kRamVolMaxFrames)
    {
        return false;
    }
    const u32 add = need_frames - f->frame_count;
    if (!pool.ReserveLocked(add))
    {
        return false; // quota, or frames still to be zeroed
    }
    if (need_frames > f->frame_cap)
    {
        u32 new_cap = 0;
        if (!RamVolCheckedNextCap(f->frame_cap, need_frames, kRamVolMaxFrames, &new_cap))
        {
            return false;
        }
        auto* na = static_cast<mm::PhysAddr*>(mm::KMalloc(sizeof(mm::PhysAddr) * new_cap));
        if (na == nullptr)
        {
            return false;
        }
        for (u32 k = 0; k < f->frame_count; ++k)
        {
            na[k] = f->frames[k];
        }
        if (f->frames != nullptr)
        {
            mm::KFree(f->frames);
        }
        f->frames = na;
        f->frame_cap = new_cap;
    }
    pool.TakeLocked(&f->frames[f->frame_count], add); // the quota charge moves with them
    f->frame_count = need_frames;
    return true;
}

// Copy between `buf` and the file's frames, one frame run at a time. The
// caller has checked that [offset, offset + len) is backed.
void RamCopyFrames(const RamNode* f, u64 offset, void* out, const void* in, u64 len)
{
    for (u64 done = 0; done < len;)
    {
        const u64 pos = offset + done;
        const u64 in_frame = pos % kRamFrameBytes;
        const u64 run = (kRamFrameBytes - in_frame < len - done) ? kRamFrameBytes - in_frame : len - done;
        u8* const fv = static_cast<u8*>(mm::PhysToVirt(f->frames[pos / kRamFrameBytes])) + in_frame;
        if (in != nullptr)
        {
            memcpy(fv, static_cast<const u8*>(in) + done, run);
        }
        else
        {
            memcpy(static_cast<u8*>(out) + done, fv, run);
        }
        done += run;
    }
}

void RamFreeFrames(RamNode* f, RamFramePool& pool)
{
    for (u32 k = 0; k < f->frame_count; ++k)
    {
        pool.DiscardLocked(f->frames[k]);
        g_ram_used_bytes -= kRamFrameBytes;
    }
    if (f->frames != nullptr)
    {
        mm::KFree(f->frames);
    }
    if (f->symlink_target != nullptr)
    {
        mm::KFree(f->symlink_target);
    }
    f->frames = nullptr;
    f->frame_count = 0;
    f->frame_cap = 0;
    f->symlink_target = nullptr;
}

void RamUnlinkChild(RamNode* parent, RamNode* victim)
{
    RamNode** pp = &parent->child;
    while (*pp != nullptr && *pp != victim)
    {
        pp = &(*pp)->sibling;
    }
    if (*pp == victim)
    {
        *pp = victim->sibling;
        if (parent->child_count > 0)
        {
            --parent->child_count;
        }
    }
}

// Resolve-or-create a regular file at `path` (parent must exist).
// `created_out` (optional): true iff this call created the node.
RamNode* RamFileForWrite(const char* path, bool* created_out = nullptr)
{
    if (created_out != nullptr)
    {
        *created_out = false;
    }
    RamNode* existing = RamWalk(path, false, nullptr, nullptr);
    if (existing != nullptr)
    {
        return (existing->kind == RamKind::File) ? existing : nullptr;
    }
    const char* leaf = nullptr;
    u64 leaf_len = 0;
    RamNode* parent = RamWalk(path, true, &leaf, &leaf_len);
    if (parent == nullptr)
    {
        return nullptr;
    }
    RamNode* created = RamAllocNode(RamKind::File, leaf, leaf_len, parent);
    if (created_out != nullptr)
    {
        *created_out = (created != nullptr);
    }
    return created;
}

// The node with id `id` (g_ram_lock held), orphans included; nullptr once
// the id was retired. One bucket walk, no tree walk.
RamNode* RamFindNodeById(u64 id)
{
    for (RamNode* n = RamIdBucket(id); n != nullptr; n = n->id_next)
    {
        if (n->id == id)
        {
            return n;
        }
    }
    return nullptr;
}

// The live regular file with node id `id` (g_ram_lock held), wherever it
// is now: renamed, or unlinked but still mapped (orphan). nullptr when the
// id was retired -- whatever holds its old name now is another file and
// must not be touched.
RamNode* RamResolveNode(u64 id)
{
    RamNode* n = (id != 0) ? RamFindNodeById(id) : nullptr;
    return (n != nullptr && n->kind == RamKind::File) ? n : nullptr;
}

// Final release of a node already detached from its parent (g_ram_lock
// held): retire its id, hand its frames to `pool` and free the node itself.
void RamDestroyNodeLocked(RamNode* n, RamFramePool& pool)
{
    for (RamNode** link = &RamIdBucket(n->id); *link != nullptr; link = &(*link)->id_next)
    {
        if (*link == n)
        {
            *link = n->id_next;
            break;
        }
    }
    // Refunded to the creator. The boot skeleton has no inode charge, and only
    // a file's size is charged blocks (a symlink's is its target length).
    quota::QuotaHookRelease({quota::QuotaHookBackend::RamVol, 0u, nullptr}, n->quota_uid,
                            (n->charged_bytes != 0u) ? 1u : 0u, (n->kind == RamKind::File) ? n->size : 0u, 0u);
    RamFreeFrames(n, pool);
    if (n->charged_bytes <= g_ram_used_bytes)
    {
        g_ram_used_bytes -= n->charged_bytes;
    }
    else
    {
        g_ram_used_bytes = 0;
    }
    if (g_ram_node_count > 0)
    {
        --g_ram_node_count;
    }
    mm::KFree(n);
}

// A node left the namespace (unlink, or replaced by a rename; g_ram_lock
// held, already detached from its parent). POSIX: while a mapping or an open
// descriptor still holds it, its data stays reachable through it -- keep it as an
// orphan (frames still charged to the quota) until the last
// RamVolNodeRelease; otherwise free it now.
void RamDropNodeLocked(RamNode* n, RamFramePool& pool)
{
    n->parent = nullptr;
    n->sibling = nullptr;
    if (n->map_refs != 0)
    {
        n->orphan = true;
        return;
    }
    RamDestroyNodeLocked(n, pool);
}

// Undo a create (g_ram_lock held): a file this lock hold created and then
// failed to write leaves the namespace again, so a failed RamVolWrite /
// RamVolAppend never leaves an empty file behind. Nothing can have mapped
// it (it never existed outside this hold), so it is freed outright.
void RamUndoCreateLocked(RamNode* n, RamFramePool& pool)
{
    if (n->parent != nullptr)
    {
        RamUnlinkChild(n->parent, n);
    }
    RamDestroyNodeLocked(n, pool);
}

// Positioned write into regular file `f` (g_ram_lock held), growing it as
// needed. Returns bytes written or -1 (sealed / overflow / quota / OOM).
i64 RamWriteFileLocked(RamNode* f, u64 offset, const void* buf, u64 len, RamFramePool& pool)
{
    if (f->sealed || buf == nullptr)
    {
        return -1;
    }
    if (len == 0)
    {
        return 0;
    }
    u32 need = 0;
    u64 end = 0;
    if (!RamVolCheckedWriteRange(offset, len, g_ram_quota_bytes, &need, &end))
    {
        return -1; // overflow / over-quota
    }
    if (!RamEnsureFrames(f, need, pool))
    {
        return -1; // quota / OOM / the pool needs a Refill
    }
    RamCopyFrames(f, offset, nullptr, buf, len);
    if (end > f->size)
    {
        f->size = end;
    }
    return static_cast<i64>(len);
}

// Positioned read from regular file `f` (g_ram_lock held). Returns bytes
// read (0 at/after EOF) or -1.
i64 RamReadFileLocked(const RamNode* f, u64 offset, void* buf, u64 len)
{
    if (buf == nullptr)
    {
        return -1;
    }
    if (offset >= f->size || len == 0)
    {
        return 0;
    }
    u64 n = f->size - offset;
    if (n > len)
    {
        n = len;
    }
    if (offset + n > static_cast<u64>(f->frame_count) * kRamFrameBytes)
    {
        return -1;
    }
    RamCopyFrames(f, offset, buf, nullptr, n);
    return static_cast<i64>(n);
}

u64 ParseRamfsMib(uptr mb_info_phys)
{
    const char* cl = core::FindBootCmdline(mb_info_phys);
    if (cl == nullptr)
    {
        return kRamVolDefaultQuotaMib;
    }
    const char key[] = "ramfs-mib=";
    const u64 klen = sizeof(key) - 1;
    for (u64 i = 0; cl[i] != '\0'; ++i)
    {
        bool hit = (i == 0 || cl[i - 1] == ' ');
        for (u64 k = 0; hit && k < klen; ++k)
        {
            if (cl[i + k] != key[k])
            {
                hit = false;
            }
        }
        if (!hit)
        {
            continue;
        }
        u64 v = 0;
        u64 p = i + klen;
        bool any = false;
        while (cl[p] >= '0' && cl[p] <= '9')
        {
            v = v * 10 + static_cast<u64>(cl[p] - '0');
            ++p;
            any = true;
        }
        if (any && v > 0)
        {
            return v;
        }
        break;
    }
    return kRamVolDefaultQuotaMib;
}

} // namespace

void RamVolInit(uptr mb_info_phys)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    if (g_ram_inited)
    {
        return;
    }
    u64 mib = ParseRamfsMib(mb_info_phys);
    u64 quota = mib * 1024ull * 1024ull;
    // Clamp to <= 25% of free physical RAM so a tiny box scales
    // down and the volume can never over-commit the kernel.
    const u64 free_bytes = mm::FreeFramesCount() * kRamFrameBytes;
    const u64 cap = free_bytes / 4;
    if (quota > cap)
    {
        quota = cap;
    }
    g_ram_quota_bytes = quota;
    g_ram_used_bytes = 0;
    g_ram_node_count = 0;
    g_ram_root = RamAllocNode(RamKind::Dir, "", 0, nullptr, false);
    g_ram_inited = (g_ram_root != nullptr);
    if (g_ram_inited)
    {
        // Directory skeleton for services (exempt from byte quota so init
        // still succeeds if ramfs-mib clamps to 0 on a tiny box).
        RamNode* run = RamAllocNode(RamKind::Dir, "run", 3, g_ram_root, false);
        if (run != nullptr)
        {
            RamAllocNode(RamKind::Dir, "lock", 4, run, false);
        }
        RamAllocNode(RamKind::Dir, "tmp", 3, g_ram_root, false);
        KLOG_INFO_2V("fs/ramvol", "online", "quota_mib", quota / (1024ull * 1024ull), "free_mib",
                     free_bytes / (1024ull * 1024ull));
    }
}

bool RamVolMkdir(const char* path)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    if (RamWalk(path, false, nullptr, nullptr) != nullptr)
    {
        return false; // exists
    }
    const char* leaf = nullptr;
    u64 leaf_len = 0;
    RamNode* parent = RamWalk(path, true, &leaf, &leaf_len);
    if (parent == nullptr)
    {
        return false;
    }
    return RamAllocNode(RamKind::Dir, leaf, leaf_len, parent) != nullptr;
}

bool RamVolCreate(const char* path, u64* node_out)
{
    if (node_out != nullptr)
    {
        *node_out = 0;
    }
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* f = RamFileForWrite(path);
    if (f == nullptr)
    {
        return false;
    }
    if (node_out != nullptr)
    {
        *node_out = f->id;
    }
    return true;
}

RamVolCreateStatus RamVolCreateExclusive(const char* path, u64* node_out)
{
    if (node_out != nullptr)
    {
        *node_out = 0;
    }
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    // The existence check and the create are this one lock hold: of two
    // racing exclusive creates exactly one sees the name free.
    if (RamWalk(path, false, nullptr, nullptr) != nullptr)
    {
        return RamVolCreateStatus::Exists; // any kind, including the root
    }
    const char* leaf = nullptr;
    u64 leaf_len = 0;
    RamNode* parent = RamWalk(path, true, &leaf, &leaf_len);
    if (parent == nullptr)
    {
        return RamVolCreateStatus::NotFound;
    }
    RamNode* f = RamAllocNode(RamKind::File, leaf, leaf_len, parent);
    if (f == nullptr)
    {
        return RamVolCreateStatus::NoMemory;
    }
    if (node_out != nullptr)
    {
        *node_out = f->id;
    }
    return RamVolCreateStatus::Created;
}

bool RamVolChmod(const char* path, u32 mode)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* n = RamWalk(path, false, nullptr, nullptr);
    if (n == nullptr || n->kind == RamKind::Symlink || n->sealed)
    {
        return false;
    }
    n->mode = static_cast<u16>(mode & kRamVolModePermMask);
    return true;
}

bool RamVolMode(const char* path, u32* mode_out)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    const RamNode* n = RamWalk(path, false, nullptr, nullptr);
    if (n == nullptr)
    {
        return false;
    }
    if (mode_out != nullptr)
    {
        *mode_out = n->mode;
    }
    return true;
}

namespace
{
i64 RamVolWriteOnce(const char* path, u64 offset, const void* buf, u64 len, u64* node_out, RamFramePool& pool)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    bool created = false;
    RamNode* f = RamFileForWrite(path, &created);
    if (f == nullptr)
    {
        return -1;
    }
    const i64 wrote = RamWriteFileLocked(f, offset, buf, len, pool);
    if (wrote < 0 && created)
    {
        RamUndoCreateLocked(f, pool);
        return wrote;
    }
    if (node_out != nullptr && wrote >= 0)
    {
        *node_out = f->id;
    }
    return wrote;
}
} // namespace

i64 RamVolWrite(const char* path, u64 offset, const void* buf, u64 len, u64* node_out)
{
    RamFramePool pool;
    i64 wrote = 0;
    do
    {
        wrote = RamVolWriteOnce(path, offset, buf, len, node_out, pool);
    } while (wrote < 0 && pool.Refill());
    return wrote;
}

u64 RamVolNodeIdOf(const char* path)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    const RamNode* n = RamWalk(path, false, nullptr, nullptr);
    return (n != nullptr && n->kind == RamKind::File) ? n->id : 0;
}

bool RamVolNodeAcquireById(u64 node_id)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* n = RamResolveNode(node_id);
    if (n == nullptr || n->map_refs == ~u32{0})
    {
        return false;
    }
    ++n->map_refs;
    return true;
}

void RamVolNodeRelease(u64 node_id)
{
    RamFramePool pool;
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* n = (node_id != 0) ? RamFindNodeById(node_id) : nullptr;
    if (n == nullptr || n->map_refs == 0)
    {
        KLOG_WARN_V("fs/ramvol", "node release without a matching acquire, id", node_id);
        return;
    }
    if (--n->map_refs == 0 && n->orphan)
    {
        RamDestroyNodeLocked(n, pool); // last mapping of an unlinked file: its data goes now
    }
}

i64 RamVolWriteNode(const char* path_hint, u64 node_id, u64 offset, const void* buf, u64 len)
{
    if (buf == nullptr)
    {
        return -1;
    }
    (void)path_hint;   // the id index finds the node wherever it is now
    RamFramePool pool; // stays empty: this never extends the file
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* f = RamResolveNode(node_id);
    if (f == nullptr)
    {
        return kRamVolNodeGone;
    }
    if (f->sealed)
    {
        return kRamVolNodeSealed;
    }
    // In place only: a mapping's writeback never extends the file (a
    // truncate since the page was dirtied must not be undone).
    if (offset >= f->size || len == 0)
    {
        return 0;
    }
    if (len > f->size - offset)
    {
        len = f->size - offset;
    }
    return RamWriteFileLocked(f, offset, buf, len, pool);
}

i64 RamVolReadNode(const char* path_hint, u64 node_id, u64 offset, void* buf, u64 len)
{
    (void)path_hint;
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    const RamNode* f = RamResolveNode(node_id);
    if (f == nullptr)
    {
        return kRamVolNodeGone;
    }
    return RamReadFileLocked(f, offset, buf, len);
}

namespace
{
i64 RamVolWriteFileNodeOnce(u64 node_id, u64 offset, const void* buf, u64 len, bool append, u64* end_out,
                            u64* old_size_out, RamFramePool& pool)
{
    if (end_out != nullptr)
    {
        *end_out = 0;
    }
    if (old_size_out != nullptr)
    {
        *old_size_out = 0;
    }
    if (len > 0 && buf == nullptr)
    {
        return -1;
    }
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* f = RamResolveNode(node_id);
    if (f == nullptr)
    {
        return kRamVolNodeGone;
    }
    if (f->sealed)
    {
        return kRamVolNodeSealed;
    }
    if (old_size_out != nullptr)
    {
        *old_size_out = f->size;
    }
    if (len == 0)
    {
        if (end_out != nullptr)
        {
            *end_out = append ? f->size : offset;
        }
        return 0;
    }
    const u64 write_off = append ? f->size : offset;
    const i64 wrote = RamWriteFileLocked(f, write_off, buf, len, pool);
    if (wrote >= 0 && end_out != nullptr)
    {
        *end_out = write_off + static_cast<u64>(wrote);
    }
    return wrote;
}
} // namespace

i64 RamVolWriteFileNode(u64 node_id, u64 offset, const void* buf, u64 len, bool append, u64* end_out, u64* old_size_out)
{
    RamFramePool pool;
    i64 wrote = 0;
    do
    {
        // An append re-reads the end of file under each attempt's own lock.
        wrote = RamVolWriteFileNodeOnce(node_id, offset, buf, len, append, end_out, old_size_out, pool);
    } while (wrote < 0 && pool.Refill());
    return wrote;
}

namespace
{
bool RamTruncateFileLocked(RamNode* f, u64 new_size, RamFramePool& pool)
{
    u32 need = 0;
    u64 checked_size = 0;
    if (!RamVolCheckedWriteRange(0, new_size, g_ram_quota_bytes, &need, &checked_size))
    {
        return false;
    }
    if (need < f->frame_count)
    {
        for (u32 k = need; k < f->frame_count; ++k)
        {
            pool.DiscardLocked(f->frames[k]);
            g_ram_used_bytes -= kRamFrameBytes;
        }
        f->frame_count = need;
    }
    else if (need > f->frame_count)
    {
        if (!RamEnsureFrames(f, need, pool))
        {
            return false;
        }
    }
    if (new_size < f->size && need > 0)
    {
        const u64 tail = new_size % kRamFrameBytes;
        if (tail != 0 && need - 1 < f->frame_count)
        {
            auto* fv = static_cast<u8*>(mm::PhysToVirt(f->frames[need - 1]));
            if (fv != nullptr)
            {
                memset(fv + tail, 0, kRamFrameBytes - tail);
            }
        }
    }
    f->size = new_size;
    return true;
}

bool RamVolTruncateNodeOnce(u64 node_id, u64 new_size, i64* err_out, u64* old_size_out, RamFramePool& pool)
{
    if (err_out != nullptr)
    {
        *err_out = 0;
    }
    if (old_size_out != nullptr)
    {
        *old_size_out = 0;
    }
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* f = RamResolveNode(node_id);
    if (f == nullptr)
    {
        if (err_out != nullptr)
        {
            *err_out = kRamVolNodeGone;
        }
        return false;
    }
    if (f->sealed)
    {
        if (err_out != nullptr)
        {
            *err_out = kRamVolNodeSealed;
        }
        return false;
    }
    if (old_size_out != nullptr)
    {
        *old_size_out = f->size;
    }
    if (!RamTruncateFileLocked(f, new_size, pool))
    {
        if (err_out != nullptr)
        {
            *err_out = -1;
        }
        return false;
    }
    return true;
}
} // namespace

bool RamVolTruncateNode(u64 node_id, u64 new_size, i64* err_out, u64* old_size_out)
{
    RamFramePool pool;
    bool ok = false;
    do
    {
        ok = RamVolTruncateNodeOnce(node_id, new_size, err_out, old_size_out, pool);
    } while (!ok && pool.Refill());
    return ok;
}

bool RamVolStatNode(u64 node_id, u64* size_out, bool* is_dir_out, bool* sealed_out, u32* mode_out)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    const RamNode* f = RamResolveNode(node_id);
    if (f == nullptr)
    {
        return false;
    }
    if (size_out != nullptr)
    {
        *size_out = f->size;
    }
    if (is_dir_out != nullptr)
    {
        *is_dir_out = false;
    }
    if (sealed_out != nullptr)
    {
        *sealed_out = f->sealed;
    }
    if (mode_out != nullptr)
    {
        *mode_out = f->mode;
    }
    return true;
}

bool RamVolChmodNode(u64 node_id, u32 mode, i64* err_out)
{
    if (err_out != nullptr)
    {
        *err_out = 0;
    }
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* f = RamResolveNode(node_id);
    if (f == nullptr)
    {
        if (err_out != nullptr)
        {
            *err_out = kRamVolNodeGone;
        }
        return false;
    }
    if (f->sealed)
    {
        if (err_out != nullptr)
        {
            *err_out = kRamVolNodeSealed;
        }
        return false;
    }
    f->mode = static_cast<u16>(mode & kRamVolModePermMask);
    return true;
}

namespace
{
i64 RamVolAppendOnce(const char* path, const void* buf, u64 len, RamFramePool& pool)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    bool created = false;
    RamNode* f = RamFileForWrite(path, &created);
    if (f == nullptr)
    {
        return -1;
    }
    const i64 wrote = RamWriteFileLocked(f, f->size, buf, len, pool);
    if (wrote < 0 && created)
    {
        RamUndoCreateLocked(f, pool);
    }
    return wrote;
}
} // namespace

i64 RamVolAppend(const char* path, const void* buf, u64 len)
{
    RamFramePool pool;
    i64 wrote = 0;
    do
    {
        wrote = RamVolAppendOnce(path, buf, len, pool);
    } while (wrote < 0 && pool.Refill());
    return wrote;
}

i64 RamVolRead(const char* path, u64 offset, void* buf, u64 len)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    const RamNode* f = RamWalk(path, false, nullptr, nullptr);
    if (f == nullptr || f->kind != RamKind::File)
    {
        return -1;
    }
    return RamReadFileLocked(f, offset, buf, len);
}

namespace
{
bool RamVolTruncateOnce(const char* path, u64 new_size, u64* node_out, RamFramePool& pool)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* f = RamWalk(path, false, nullptr, nullptr);
    if (f == nullptr || f->kind != RamKind::File || f->sealed)
    {
        return false;
    }
    if (!RamTruncateFileLocked(f, new_size, pool))
    {
        return false;
    }
    if (node_out != nullptr)
    {
        *node_out = f->id;
    }
    return true;
}
} // namespace

bool RamVolTruncate(const char* path, u64 new_size, u64* node_out)
{
    RamFramePool pool;
    bool ok = false;
    do
    {
        ok = RamVolTruncateOnce(path, new_size, node_out, pool);
    } while (!ok && pool.Refill());
    return ok;
}

bool RamVolUnlink(const char* path)
{
    // The name goes now; the node keeps its id until it is freed (at once,
    // or at the last mapping's release), and an id is never handed out
    // again: a file created later under the same name never matches the
    // page cache's object for this one, nor receives its writeback.
    RamFramePool pool;
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* f = RamWalk(path, false, nullptr, nullptr);
    if (f == nullptr || (f->kind != RamKind::File && f->kind != RamKind::Symlink) || f->sealed)
    {
        return false;
    }
    if (f->parent != nullptr)
    {
        RamUnlinkChild(f->parent, f);
    }
    RamDropNodeLocked(f, pool);
    return true;
}

bool RamVolRmdir(const char* path)
{
    RamFramePool pool;
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* d = RamWalk(path, false, nullptr, nullptr);
    if (d == nullptr || d->kind != RamKind::Dir || d->child != nullptr || d == g_ram_root)
    {
        return false;
    }
    if (d->parent != nullptr)
    {
        RamUnlinkChild(d->parent, d);
    }
    RamDestroyNodeLocked(d, pool); // directories are never mapped
    return true;
}

namespace
{

bool RamIsAncestorOf(const RamNode* maybe_ancestor, const RamNode* node)
{
    for (const RamNode* cur = node; cur != nullptr; cur = cur->parent)
    {
        if (cur == maybe_ancestor)
        {
            return true;
        }
    }
    return false;
}

// RENAME_EXCHANGE body (g_ram_lock held): `a` and `b` trade parent + name.
// Neither node's contents, frames or children move, so the swap is a pure
// relink and cannot fail half-way.
RamVolRenameStatus RamExchangeLocked(RamNode* a, RamNode* b)
{
    if (b == g_ram_root)
    {
        return RamVolRenameStatus::Busy;
    }
    if (b->sealed)
    {
        return RamVolRenameStatus::Sealed;
    }
    // Swapping a directory with something inside its own subtree would
    // detach both from the tree (Linux: EINVAL).
    if (RamIsAncestorOf(a, b) || RamIsAncestorOf(b, a))
    {
        return RamVolRenameStatus::Invalid;
    }
    RamNode* const a_parent = a->parent;
    RamNode* const b_parent = b->parent;
    RamUnlinkChild(a_parent, a);
    RamUnlinkChild(b_parent, b);
    char a_name[kRamVolNameMax];
    RamCopyName(a_name, a->name, RamStrLen(a->name));
    RamCopyName(a->name, b->name, RamStrLen(b->name));
    RamCopyName(b->name, a_name, RamStrLen(a_name));
    a->parent = b_parent;
    a->sibling = b_parent->child;
    b_parent->child = a;
    ++b_parent->child_count;
    b->parent = a_parent;
    b->sibling = a_parent->child;
    a_parent->child = b;
    ++a_parent->child_count;
    return RamVolRenameStatus::Ok;
}

} // namespace

bool RamVolRename(const char* src_path, const char* dst_path)
{
    return RamVolRenameEx(src_path, dst_path, RamVolRenameMode::Replace) == RamVolRenameStatus::Ok;
}

namespace
{
RamVolRenameStatus RamVolRenameExLocked(const char* src_path, const char* dst_path, RamVolRenameMode mode,
                                        RamFramePool& pool);
} // namespace

RamVolRenameStatus RamVolRenameEx(const char* src_path, const char* dst_path, RamVolRenameMode mode)
{
    if (src_path == nullptr || dst_path == nullptr)
    {
        return RamVolRenameStatus::NotFound;
    }
    // Node ids make the page cache follow the move with no note: the moved
    // node (or each exchanged one, or every file under a moved directory)
    // keeps its id and so its cached object, dirty pages included; a
    // replaced destination node is freed and its id retired.
    RamFramePool pool;
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    return RamVolRenameExLocked(src_path, dst_path, mode, pool);
}

namespace
{
// RamVolRenameEx body; g_ram_lock held by the caller.
RamVolRenameStatus RamVolRenameExLocked(const char* src_path, const char* dst_path, RamVolRenameMode mode,
                                        RamFramePool& pool)
{
    RamNode* src = RamWalk(src_path, false, nullptr, nullptr);
    if (src == nullptr)
    {
        return RamVolRenameStatus::NotFound;
    }
    if (src == g_ram_root)
    {
        return RamVolRenameStatus::Busy;
    }
    if (src->sealed)
    {
        return RamVolRenameStatus::Sealed;
    }
    RamNode* dst_existing = RamWalk(dst_path, false, nullptr, nullptr);
    if (mode == RamVolRenameMode::NoReplace && dst_existing != nullptr)
    {
        return RamVolRenameStatus::Exists; // even when it names `src` itself
    }
    if (mode == RamVolRenameMode::Exchange)
    {
        if (dst_existing == nullptr)
        {
            return RamVolRenameStatus::NotFound;
        }
        if (dst_existing == src)
        {
            return RamVolRenameStatus::Ok;
        }
        return RamExchangeLocked(src, dst_existing);
    }
    if (dst_existing == src)
    {
        return RamVolRenameStatus::Ok;
    }
    const char* dst_leaf = nullptr;
    u64 dst_leaf_len = 0;
    RamNode* dst_parent = RamWalk(dst_path, true, &dst_leaf, &dst_leaf_len);
    if (dst_parent == nullptr)
    {
        return RamVolRenameStatus::NotFound;
    }
    if (src->kind == RamKind::Dir && RamIsAncestorOf(src, dst_parent))
    {
        return RamVolRenameStatus::Invalid; // cannot move directory into its own subtree
    }
    if (dst_existing == nullptr && dst_parent != src->parent && dst_parent->child_count >= kRamVolMaxDirChildren)
    {
        return RamVolRenameStatus::NoSpace;
    }
    if (dst_existing != nullptr)
    {
        if (dst_existing == g_ram_root)
        {
            return RamVolRenameStatus::Busy;
        }
        if (dst_existing->sealed)
        {
            return RamVolRenameStatus::Sealed;
        }
        if (src->kind == RamKind::Dir)
        {
            if (dst_existing->kind != RamKind::Dir)
            {
                return RamVolRenameStatus::NotDir;
            }
            if (dst_existing->child != nullptr)
            {
                return RamVolRenameStatus::NotEmpty;
            }
        }
        else if (dst_existing->kind == RamKind::Dir)
        {
            return RamVolRenameStatus::IsDir;
        }
        if (dst_existing->parent != nullptr)
        {
            RamUnlinkChild(dst_existing->parent, dst_existing);
        }
        RamDropNodeLocked(dst_existing, pool); // orphaned while still mapped
    }
    if (src->parent != nullptr)
    {
        RamUnlinkChild(src->parent, src);
    }
    RamCopyName(src->name, dst_leaf, dst_leaf_len);
    src->parent = dst_parent;
    src->sibling = dst_parent->child;
    dst_parent->child = src;
    ++dst_parent->child_count;
    return RamVolRenameStatus::Ok;
}
} // namespace

bool RamVolSymlink(const char* path, const char* target)
{
    if (path == nullptr || target == nullptr || target[0] == '\0')
    {
        return false;
    }
    constexpr u64 kMaxTarget = 1023;
    const u64 tlen = RamStrLen(target);
    if (tlen == 0 || tlen > kMaxTarget)
    {
        return false;
    }
    RamFramePool pool;
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    if (RamWalk(path, false, nullptr, nullptr) != nullptr)
    {
        return false;
    }
    const char* leaf = nullptr;
    u64 leaf_len = 0;
    RamNode* parent = RamWalk(path, true, &leaf, &leaf_len);
    if (parent == nullptr)
    {
        return false;
    }
    RamNode* n = RamAllocNode(RamKind::Symlink, leaf, leaf_len, parent, true, tlen + 1);
    if (n == nullptr)
    {
        return false;
    }
    auto* copy = static_cast<char*>(mm::KMalloc(tlen + 1));
    if (copy == nullptr)
    {
        RamUndoCreateLocked(n, pool);
        return false;
    }
    for (u64 i = 0; i < tlen; ++i)
    {
        copy[i] = target[i];
    }
    copy[tlen] = '\0';
    n->symlink_target = copy;
    n->size = tlen;
    return true;
}

i64 RamVolReadlink(const char* path, char* out, u64 out_cap)
{
    if (path == nullptr || out == nullptr || out_cap == 0)
    {
        return -1;
    }
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* n = RamWalk(path, false, nullptr, nullptr);
    if (n == nullptr || n->kind != RamKind::Symlink || n->symlink_target == nullptr)
    {
        return -1;
    }
    const u64 to_copy = (n->size < out_cap - 1) ? n->size : (out_cap - 1);
    for (u64 i = 0; i < to_copy; ++i)
    {
        out[i] = n->symlink_target[i];
    }
    out[to_copy] = '\0';
    return static_cast<i64>(to_copy);
}

bool RamVolIsSymlink(const char* path)
{
    if (path == nullptr)
    {
        return false;
    }
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* n = RamWalk(path, false, nullptr, nullptr);
    return n != nullptr && n->kind == RamKind::Symlink;
}

bool RamVolSeal(const char* path)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* f = RamWalk(path, false, nullptr, nullptr);
    if (f == nullptr || f->kind != RamKind::File)
    {
        return false;
    }
    f->sealed = true; // one-way
    return true;
}

bool RamVolStat(const char* path, u64* size_out, bool* is_dir_out, bool* sealed_out)
{
    return RamVolStatWithNode(path, size_out, is_dir_out, sealed_out, nullptr);
}

bool RamVolStatWithNode(const char* path, u64* size_out, bool* is_dir_out, bool* sealed_out, u64* node_out)
{
    if (node_out != nullptr)
    {
        *node_out = 0;
    }
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* n = RamWalk(path, false, nullptr, nullptr);
    if (n == nullptr)
    {
        return false;
    }
    if (size_out != nullptr)
    {
        *size_out = n->size;
    }
    if (is_dir_out != nullptr)
    {
        *is_dir_out = (n->kind == RamKind::Dir);
    }
    if (sealed_out != nullptr)
    {
        *sealed_out = n->sealed;
    }
    if (node_out != nullptr)
    {
        *node_out = (n->kind == RamKind::File) ? n->id : 0;
    }
    return true;
}

bool RamVolLstat(const char* path, RamVolNodeInfo* out)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    const RamNode* n = RamWalk(path, false, nullptr, nullptr);
    if (n == nullptr)
    {
        return false;
    }
    *out = {n->id, n->size, n->mode, n->kind == RamKind::Dir, n->kind == RamKind::Symlink};
    return true;
}

void RamVolReaddir(const char* path, RamVolEnumCb cb, void* cookie)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    RamNode* d = RamWalk(path, false, nullptr, nullptr);
    if (d == nullptr || d->kind != RamKind::Dir || cb == nullptr)
    {
        return;
    }
    for (RamNode* c = d->child; c != nullptr; c = c->sibling)
    {
        cb(c->name, c->size, c->kind == RamKind::Dir, c->sealed, cookie);
    }
}

void RamVolStats(u64* used_bytes_out, u64* quota_bytes_out)
{
    sync::SpinLockRecursiveGuard g(g_ram_lock);
    if (used_bytes_out != nullptr)
    {
        *used_bytes_out = g_ram_used_bytes;
    }
    if (quota_bytes_out != nullptr)
    {
        *quota_bytes_out = g_ram_quota_bytes;
    }
}

void RamVolSelfTest()
{
    using arch::SerialWrite;
    if (!g_ram_inited)
    {
        SerialWrite("[ramvol] self-test: SKIP (not initialised)\n");
        return;
    }

    auto fail = [&](const char* why)
    {
        SerialWrite("[ramvol] self-test: FAIL (");
        SerialWrite(why);
        SerialWrite(")\n");
    };

    // mkdir + create + write + read round-trip across a frame
    // boundary (write 5000 bytes => 2 frames).
    if (!RamVolMkdir("/run/selftest"))
    {
        return fail("mkdir");
    }
    static u8 src[5000];
    for (u32 i = 0; i < sizeof(src); ++i)
    {
        src[i] = static_cast<u8>(i * 7u + 3u);
    }
    if (RamVolWrite("/run/selftest/a", 0, src, sizeof(src)) != static_cast<i64>(sizeof(src)))
    {
        return fail("write");
    }
    static u8 back[5000];
    if (RamVolRead("/run/selftest/a", 0, back, sizeof(back)) != static_cast<i64>(sizeof(back)))
    {
        return fail("read len");
    }
    for (u32 i = 0; i < sizeof(src); ++i)
    {
        if (back[i] != src[i])
        {
            return fail("read mismatch");
        }
    }

    // append extends size; read picks up the tail.
    const char tail[] = "TAIL";
    if (RamVolAppend("/run/selftest/a", tail, 4) != 4)
    {
        return fail("append");
    }
    u64 sz = 0;
    if (!RamVolStat("/run/selftest/a", &sz, nullptr, nullptr) || sz != sizeof(src) + 4)
    {
        return fail("append size");
    }

    // truncate shrinks (and frees frames); stat reflects it.
    if (!RamVolTruncate("/run/selftest/a", 10) || !RamVolStat("/run/selftest/a", &sz, nullptr, nullptr) || sz != 10)
    {
        return fail("truncate");
    }

    // SEAL => write / truncate / unlink all rejected (Static mode).
    bool sealed = false;
    if (!RamVolSeal("/run/selftest/a") || !RamVolStat("/run/selftest/a", nullptr, nullptr, &sealed) || !sealed)
    {
        return fail("seal");
    }
    if (RamVolWrite("/run/selftest/a", 0, src, 4) != -1)
    {
        return fail("sealed write accepted");
    }
    if (RamVolTruncate("/run/selftest/a", 0) || RamVolUnlink("/run/selftest/a"))
    {
        return fail("sealed mutate accepted");
    }

    // quota rejection: a write past the quota is refused WITHOUT
    // allocating (pre-check), and the volume stays consistent.
    u64 used = 0, quota = 0;
    RamVolStats(&used, &quota);
    if (RamVolWrite("/run/selftest/big", 0, src, quota + 1) != -1)
    {
        return fail("quota not enforced");
    }
    u64 used_after = 0;
    RamVolStats(&used_after, nullptr);
    if (used_after != used)
    {
        return fail("quota reject leaked frames");
    }

    // Node ids: a rename keeps the id (node-addressed I/O follows the
    // file), an unlink retires it, and a file recreated under the same name
    // gets a fresh one that the old id never reaches.
    if (!RamVolCreate("/run/selftest/n") || RamVolWrite("/run/selftest/n", 0, "abcd", 4) != 4)
    {
        return fail("node create");
    }
    const u64 node_id = RamVolNodeIdOf("/run/selftest/n");
    if (node_id == 0 || !RamVolRename("/run/selftest/n", "/run/selftest/m") ||
        RamVolNodeIdOf("/run/selftest/m") != node_id || RamVolWriteNode("/run/selftest/n", node_id, 0, "XY", 2) != 2)
    {
        return fail("node id across rename");
    }
    char node_back[4] = {};
    if (RamVolRead("/run/selftest/m", 0, node_back, 4) != 4 || node_back[0] != 'X' || node_back[2] != 'c')
    {
        return fail("node write landed elsewhere");
    }
    if (!RamVolUnlink("/run/selftest/m") || !RamVolCreate("/run/selftest/m") ||
        RamVolNodeIdOf("/run/selftest/m") == node_id ||
        RamVolWriteNode("/run/selftest/m", node_id, 0, "XY", 2) != kRamVolNodeGone ||
        RamVolReadNode("/run/selftest/m", node_id, 0, node_back, 4) != kRamVolNodeGone)
    {
        return fail("retired node id still reachable");
    }

    // A mapped file unlinked stays reachable by id (orphan) until the last
    // mapping reference goes; then its id is retired and its frames freed.
    u64 used_before_orphan = 0;
    RamVolStats(&used_before_orphan, nullptr);
    if (RamVolWrite("/run/selftest/o", 0, "efgh", 4) != 4)
    {
        return fail("orphan create");
    }
    const u64 orphan_id = RamVolNodeIdOf("/run/selftest/o");
    if (!RamVolNodeAcquireById(orphan_id) || !RamVolUnlink("/run/selftest/o") ||
        RamVolNodeIdOf("/run/selftest/o") != 0 || RamVolReadNode(nullptr, orphan_id, 0, node_back, 4) != 4 ||
        node_back[0] != 'e')
    {
        return fail("orphan not reachable by id");
    }
    RamVolNodeRelease(orphan_id);
    u64 used_after_orphan = 0;
    RamVolStats(&used_after_orphan, nullptr);
    if (RamVolReadNode(nullptr, orphan_id, 0, node_back, 4) != kRamVolNodeGone ||
        used_after_orphan != used_before_orphan)
    {
        return fail("orphan not freed at last release");
    }

    // Exclusive create: a free name is Created with its node id, a taken
    // one is Exists (left untouched), a missing parent NotFound.
    u64 excl_id = 0;
    if (RamVolCreateExclusive("/run/selftest/x", &excl_id) != RamVolCreateStatus::Created || excl_id == 0 ||
        RamVolNodeIdOf("/run/selftest/x") != excl_id ||
        RamVolCreateExclusive("/run/selftest/x", nullptr) != RamVolCreateStatus::Exists ||
        RamVolCreateExclusive("/run/selftest", nullptr) != RamVolCreateStatus::Exists ||
        RamVolCreateExclusive("/run/selftest-none/x", nullptr) != RamVolCreateStatus::NotFound)
    {
        return fail("exclusive create");
    }

    // chmod stores the permission bits (the file-type bits are dropped);
    // a sealed file refuses.
    u32 mode_back = 0;
    if (!RamVolMode("/run/selftest/x", &mode_back) || mode_back != 0644 || !RamVolChmod("/run/selftest/x", 0100755) ||
        !RamVolMode("/run/selftest/x", &mode_back) || mode_back != 0755 || RamVolChmod("/run/selftest/a", 0600) ||
        !RamVolUnlink("/run/selftest/x"))
    {
        return fail("chmod");
    }

    // An unsealed sibling still unlinks; rmdir needs it empty.
    if (!RamVolUnlink("/run/selftest/m") || !RamVolCreate("/run/selftest/b") || !RamVolUnlink("/run/selftest/b"))
    {
        return fail("unlink");
    }
    if (RamVolRmdir("/run/selftest"))
    {
        return fail("rmdir non-empty accepted"); // /a (sealed) still present
    }

    SerialWrite("[ramvol] self-test: PASS\n");
}

} // namespace duetos::fs
