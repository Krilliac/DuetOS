#pragma once

#include "util/string.h"
#include "util/types.h"

/*
 * DuetOS — kernel/web/js: bump arena for the JS engine.
 *
 * The "scripts" engine allocates a lot of small short-lived nodes
 * (AST nodes, environments, property slots, string copies). The
 * kernel has no `malloc`/`new` available to portable subsystem code,
 * and the JS engine's lifetime is "one JsEval call". A bump arena is
 * the natural fit: every allocation comes off a single contiguous
 * buffer; the whole thing is reclaimed when the eval finishes.
 *
 * The arena does NOT own its backing memory — the caller hands it a
 * buffer (typically a static array in the self-test, or a kheap slab
 * from a real caller). When the buffer is exhausted, Alloc returns
 * nullptr and the engine surfaces ErrorCode::OutOfMemory rather than
 * faulting. This keeps the engine freestanding and bounded: a hostile
 * script cannot grow kernel memory without limit.
 *
 * Every node type allocated through the arena is trivially
 * constructible; Alloc zero-fills, which is the correct initial state
 * for all of them. No placement-new, no global operator new — we stay
 * inside the "no naked new" rule.
 *
 * Per-call scopes (DP-13). A bump arena alone never frees the Env,
 * argument copies, string and object temporaries a JS call produces, so
 * a script that calls a function in a loop exhausts the arena. A call
 * therefore runs inside a SCOPE: Mark() at entry, ScopeEnd() at exit
 * rewinds the bump pointer, but only when the call provably left no
 * pointer into the released range:
 *   - every mutation of a container that stores a pointer (or allocates)
 *     calls NoteMutation(); the lowest mutated offset is tracked (nested
 *     scopes save/restore it) and a scope is released only if that
 *     offset is >= its mark, i.e. only containers born inside the scope
 *     were touched;
 *   - a host callback / host property hook that retains JsValues in C++
 *     state calls Poison() (the scope and every enclosing scope are kept).
 *     The interpreter does it for every callback that has not promised to do
 *     it itself (JsFunction::hostNotes, HostKindNotes in object.h);
 *   - the embedder runs one timer callback or event dispatch as a TURN
 *     (TurnBegin / TurnEnd), a scope around everything else. RetainOutside
 *     and RetainForTurn are the cheaper forms of Poison() inside a turn;
 *   - allocations the interpreter keeps for good (frame/arg stack
 *     chunks, RegExp scratch) call Pin(); ScopeEnd never rewinds below
 *     the pin watermark;
 *   - a scope that did not return normally is closed with ScopeAbandon
 *     (kept), and a returned string is moved down with ScopeEndKeeping;
 *   - a returned pointer that lies anywhere in [mark, Used()) keeps the
 *     scope (InScope). Testing only the releasable range would be wrong: a
 *     Pin() taken mid-call can leave the result below the pin while the
 *     property tables / strings written into it later sit above it.
 * Anything the checks above cannot prove safe stays allocated, exactly as
 * before. In particular, reassigning a pointer-bearing `var` (hoisted to an
 * enclosing var scope) or a pointer-bearing `for (let ...)` header binding
 * inside a loop triggers NoteMutation on that outer slot so the surviving
 * value stays live after the loop; use block-scoped `let`/`const` (or
 * unchanged pointer bindings) for O(1) per-iteration reclamation. The proof
 * rests on the write-barrier audit (see the wiki GAP): a future writer that
 * bypasses the object.cpp primitives without calling NoteMutation could cause
 * a dangling read, so the guarantee is "audited safe", not "safe by
 * construction".
 *
 * Context: kernel, single-threaded per eval. No locking — one Arena
 * belongs to one JsEval invocation.
 */

namespace duetos::web::js
{

class Arena
{
  public:
    Arena(u8* buffer, u64 capacity) : m_base(buffer), m_cap(capacity), m_end(capacity), m_used(0) {}

    /// Allocate `bytes` zero-filled with the given alignment. Returns
    /// nullptr on exhaustion (the caller turns that into OutOfMemory).
    /// Alignment must be a power of two; the engine only needs 8/16.
    void* Alloc(u64 bytes, u64 align = 16)
    {
        const u64 mask = align - 1;
        const u64 aligned = (m_used + mask) & ~mask;
        if (aligned > m_end || bytes > m_end - aligned)
        {
            m_oom = true;
            return nullptr;
        }
        u8* p = m_base + aligned;
        m_used = aligned + bytes;
        if (m_used > m_peak)
            m_peak = m_used;
        memset(p, 0, bytes);
        return p;
    }

    /// Typed convenience: allocate one zero-filled T. All engine node
    /// types are trivially constructible, so a zeroed T is valid.
    template <typename T> T* New()
    {
        const u64 al = alignof(T) > 16 ? alignof(T) : 16;
        return static_cast<T*>(Alloc(sizeof(T), al));
    }

    /// Allocate a zero-filled array of `count` T.
    template <typename T> T* NewArray(u64 count)
    {
        if (count == 0)
            return nullptr;
        const u64 al = alignof(T) > 16 ? alignof(T) : 16;
        return static_cast<T*>(Alloc(sizeof(T) * count, al));
    }

    // ---- temporary block at the top end ----
    //
    // Memory that must go away while what was allocated after it stays (the
    // token array: the parser reads it while it builds the tree). Alloc and
    // AllocTop grow towards each other. Not zero-filled.

    /// End of the usable range, to hand back to ReleaseTop.
    u64 TopMark() const { return m_end; }

    /// Take `bytes` from the top end; nullptr on exhaustion.
    void* AllocTop(u64 bytes, u64 align = 16)
    {
        if (bytes > m_end || ((m_end - bytes) & ~(align - 1)) < m_used)
        {
            m_oom = true;
            return nullptr;
        }
        m_end = (m_end - bytes) & ~(align - 1);
        return m_base + m_end;
    }

    /// Give back everything taken from the top end since `mark`.
    void ReleaseTop(u64 mark)
    {
        if (m_poison && mark > m_end)
            memset(m_base + m_end, 0xDD, mark - m_end);
        m_end = mark;
    }

    // ---- per-call scopes (see the block comment at the top) ----

    /// Bump offset to hand back to ScopeEnd / ScopeEndKeeping.
    u64 Mark() const { return m_used; }

    /// Keep everything allocated so far: a scope end never rewinds below it.
    void Pin()
    {
        if (m_used > m_pinned)
            m_pinned = m_used;
    }

    /// Record that the container at `container` (nullptr or an address
    /// outside the buffer = unattributable state) now holds a pointer that
    /// may reach a later allocation, or grew. One subtraction, one compare.
    void NoteMutation(const void* container)
    {
        u64 off = 0;
        if (container)
        {
            // Integer compare: the pointer may lie outside the buffer, and
            // subtracting unrelated pointers is undefined behaviour.
            const uptr a = reinterpret_cast<uptr>(container);
            const uptr b = reinterpret_cast<uptr>(m_base);
            off = (a >= b && a - b < m_cap) ? static_cast<u64>(a - b) : 0;
        }
        if (off < m_minDirty)
            m_minDirty = off;
    }

    /// State outside the arena retained a JsValue: nothing allocated so far
    /// in this or any enclosing scope may be released.
    void Poison() { m_minDirty = 0; }

    /// State outside the arena retained `p` for good. Something allocated
    /// before the current turn began is in no open scope, so only a younger
    /// (or unattributable) `p` keeps the scopes.
    void RetainOutside(const void* p)
    {
        const uptr a = reinterpret_cast<uptr>(p);
        const uptr b = reinterpret_cast<uptr>(m_base);
        if (a < b || a - b >= m_turnBase)
            Poison();
    }

    /// State outside the arena retained a value until the turn ends: every open
    /// scope is kept, except the turn itself. Outside a turn this is Poison().
    /// The embedder calls Poison() before TurnEnd if the value is still held.
    void RetainForTurn()
    {
        if (m_turnBase < m_minDirty)
            m_minDirty = m_turnBase;
    }

    /// One turn of the embedder's event loop. PRECONDITION: no scope is open
    /// and no script is running on this arena.
    struct Turn
    {
        u64 mark;
        u64 saved;
    };
    Turn TurnBegin()
    {
        const Turn t{m_used, ScopeBegin()};
        m_turnBase = t.mark;
        // Keep the marks of the scopes inside above the turn's own: with equal
        // marks RetainForTurn could not tell them apart. A full arena is fine:
        // then nothing inside can allocate either.
        if (Available() >= kTurnPad)
            (void)Alloc(kTurnPad, 1);
        return t;
    }
    void TurnEnd(const Turn& t)
    {
        m_turnBase = 0;
        ScopeEnd(t.mark, t.saved);
    }

    /// Open a scope. Returns the enclosing scope's dirty offset, to be
    /// handed back to ScopeEnd / ScopeEndKeeping / ScopeAbandon.
    u64 ScopeBegin()
    {
        const u64 saved = m_minDirty;
        m_minDirty = kClean;
        return saved;
    }

    /// Close a scope without releasing it (error unwind, or it was dirty).
    /// Merges the scope's dirt into the enclosing scope.
    void ScopeAbandon(u64 saved)
    {
        if (saved < m_minDirty)
            m_minDirty = saved;
    }

    /// True when a scope opened at `mark` is currently clean (ScopeEnd /
    /// ScopeEndKeeping would release it).
    bool CanRelease(u64 mark) const { return m_minDirty >= mark && mark <= m_used; }

    /// Close a scope opened at `mark`; rewinds when it is clean. Returns
    /// true when memory was released.
    bool ScopeEnd(u64 mark, u64 saved)
    {
        if (m_minDirty < mark || mark > m_used)
        {
            ScopeAbandon(saved);
            return false;
        }
        m_minDirty = saved;
        Rewind(mark);
        return true;
    }

    /// First offset a ScopeEnd of a scope opened at `mark` would reuse.
    u64 ReleaseFloor(u64 mark) const { return mark > m_pinned ? mark : m_pinned; }

    /// True when `p` points into the buffer at or above ReleaseFloor(mark),
    /// i.e. a ScopeEnd would reuse it.
    bool InReleasable(const void* p, u64 mark) const
    {
        const uptr a = reinterpret_cast<uptr>(p);
        const uptr b = reinterpret_cast<uptr>(m_base);
        return a >= b && a - b < m_cap && a - b >= ReleaseFloor(mark);
    }

    /// True when `p` lies anywhere in the scope's allocated range
    /// [mark, Used()), including below the pin watermark. A result that is
    /// in scope keeps its whole scope: parts of it may sit above a pin
    /// taken mid-call and would be rewound.
    bool InScope(const void* p, u64 mark) const
    {
        const uptr a = reinterpret_cast<uptr>(p);
        const uptr b = reinterpret_cast<uptr>(m_base);
        return a >= b && a - b >= mark && a - b < m_used;
    }

    /// ScopeEnd for a scope whose result owns the blob [src, src+bytes)
    /// (inside the scope): on a clean scope, rewinds and moves the blob to
    /// the new top (overlap-safe) and returns its new address; on a dirty
    /// scope keeps everything and returns nullptr.
    u8* ScopeEndKeeping(u64 mark, u64 saved, const u8* src, u64 bytes, u64 align)
    {
        if (m_minDirty < mark || mark > m_used)
        {
            ScopeAbandon(saved);
            return nullptr;
        }
        const u64 dst = (ReleaseFloor(mark) + (align - 1)) & ~(align - 1);
        if (dst > m_cap || bytes > m_cap - dst)
        {
            ScopeAbandon(saved);
            return nullptr;
        }
        m_minDirty = saved;
        memmove(m_base + dst, src, bytes);
        const u64 end = dst + bytes;
        if (m_poison && m_used > end)
            memset(m_base + end, 0xDD, m_used - end);
        m_used = end;
        return m_base + dst;
    }

    /// Test hook: fill released bytes with 0xDD so a dangling read is loud.
    /// Off by default (Alloc zero-fills on reuse anyway). Compile with
    /// -DDUETOS_JS_ARENA_POISON_RELEASE to default it on.
    void SetPoisonOnRelease(bool on) { m_poison = on; }

    u64 Used() const { return m_used; }
    /// High-water mark of Used() over the arena lifetime (tests / debug).
    u64 Peak() const { return m_peak; }
    u64 Capacity() const { return m_cap; }
    /// Bytes Alloc can still hand out.
    u64 Available() const { return m_end - m_used; }
    bool OutOfMemory() const { return m_oom; }
    const u8* Base() const { return m_base; }

  private:
    static constexpr u64 kClean = ~0ULL;
    static constexpr u64 kTurnPad = 1;

    void Rewind(u64 mark)
    {
        const u64 to = ReleaseFloor(mark);
        if (to >= m_used)
            return;
        if (m_poison)
            memset(m_base + to, 0xDD, m_used - to);
        m_used = to;
    }

    u8* m_base;
    u64 m_cap;
    u64 m_end; // m_cap, less what AllocTop holds
    u64 m_used;
    u64 m_peak = 0;
    bool m_oom = false;
    u64 m_pinned = 0;
    u64 m_minDirty = kClean;
    u64 m_turnBase = 0; // mark of the open turn, 0 = none
#ifdef DUETOS_JS_ARENA_POISON_RELEASE
    bool m_poison = true;
#else
    bool m_poison = false;
#endif
};

} // namespace duetos::web::js
