#pragma once

#include "util/compiler.h"
#include "util/types.h"

/*
 * DuetOS — page-cache index core (pure, header-only).
 *
 * A fixed-capacity table of cached file pages keyed by (file id, page
 * index), with a second index keyed by physical frame so an unmapped
 * dirty MAP_SHARED PTE can find its cache slot. Both indexes are
 * open-addressed, linear-probed hash tables with backward-shift deletion
 * (no tombstones, so lookups stay bounded by the cluster length).
 *
 * The core owns no memory and takes no locks: kernel/mm/page_cache.cpp
 * supplies the storage, serializes every call under its page-cache mutex,
 * and performs the frame allocation / refcounting / file I/O. The host
 * test drives the same code for lookup, LRU eviction and the dirty
 * writeback protocol.
 *
 * Dirty writeback protocol (ordering is the point):
 *   1. CoreCollectDirty() returns dirty, not-in-flight slots of one file in
 *      ascending page order (sequential I/O).
 *   2. CoreBeginWriteback() clears `dirty` BEFORE the I/O starts and
 *      records the dirty generation. A store that dirties the page again
 *      while the write is in flight sets `dirty` again via CoreMarkDirty().
 *   3. CoreEndWriteback() never clears `dirty`; a failed write sets it
 *      again so the data is not lost. Eviction skips dirty and in-flight
 *      slots, and callers skip slots whose frame is still mapped.
 */

namespace duetos::mm::pagecache
{

inline constexpr u32 kNone = 0xFFFFFFFFu;

struct Slot
{
    u64 file_id;  // 0 = free slot
    u64 index;    // page index inside the file
    u64 frame;    // physical frame (the cache's own reference)
    u64 last_use; // LRU tick
    u32 dirty_gen;
    u8 dirty;
    u8 writeback;
    u8 pad[2];
};

struct Core
{
    Slot* slots;
    u32 capacity;
    u32 used;
    u32* key_table;   // table_size entries, slot index or kNone
    u32* frame_table; // table_size entries, slot index or kNone
    u32 table_size;   // power of two, >= 2 * capacity
    u32 hand;         // eviction clock hand (CorePickVictimWindowed)
    u64 tick;
};

namespace detail
{

DUETOS_NO_SANITIZE_WRAP constexpr u64 Mix64(u64 x)
{
    // splitmix64 finalizer: cheap, full-avalanche.
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

DUETOS_NO_SANITIZE_WRAP constexpr u32 KeyHome(const Core& c, u64 file_id, u64 index)
{
    return static_cast<u32>(Mix64(file_id * 0x9E3779B97F4A7C15ULL ^ index) & (c.table_size - 1u));
}

constexpr u32 FrameHome(const Core& c, u64 frame)
{
    return static_cast<u32>(Mix64(frame) & (c.table_size - 1u));
}

constexpr u32 Next(const Core& c, u32 pos)
{
    return (pos + 1u) & (c.table_size - 1u);
}

// Backward-shift delete of `pos` from `table`. `home_of(slot)` recomputes
// the home bucket of the slot stored in a table entry.
template <typename HomeOf> constexpr void TableErase(const Core& c, u32* table, u32 pos, HomeOf home_of)
{
    u32 hole = pos;
    u32 probe = Next(c, pos);
    while (table[probe] != kNone)
    {
        const u32 home = home_of(table[probe]);
        // Move the entry into the hole when its home lies cyclically
        // outside (hole, probe].
        const bool between = (hole <= probe) ? (home > hole && home <= probe) : (home > hole || home <= probe);
        if (!between)
        {
            table[hole] = table[probe];
            hole = probe;
        }
        probe = Next(c, probe);
    }
    table[hole] = kNone;
}

} // namespace detail

/// Bind storage. `table_size` must be a power of two >= 2 * capacity so the
/// load factor stays <= 0.5. Returns false on a bad shape.
constexpr bool CoreInit(Core& c, Slot* slots, u32 capacity, u32* key_table, u32* frame_table, u32 table_size)
{
    if (slots == nullptr || key_table == nullptr || frame_table == nullptr || capacity == 0 || table_size == 0 ||
        (table_size & (table_size - 1u)) != 0 || table_size / 2u < capacity)
    {
        return false;
    }
    c.slots = slots;
    c.capacity = capacity;
    c.used = 0;
    c.key_table = key_table;
    c.frame_table = frame_table;
    c.table_size = table_size;
    c.hand = 0;
    c.tick = 0;
    for (u32 i = 0; i < capacity; ++i)
    {
        slots[i] = Slot{};
    }
    for (u32 i = 0; i < table_size; ++i)
    {
        key_table[i] = kNone;
        frame_table[i] = kNone;
    }
    return true;
}

constexpr u32 CoreLookup(const Core& c, u64 file_id, u64 index)
{
    if (file_id == 0)
        return kNone;
    for (u32 pos = detail::KeyHome(c, file_id, index);; pos = detail::Next(c, pos))
    {
        const u32 s = c.key_table[pos];
        if (s == kNone)
            return kNone;
        if (c.slots[s].file_id == file_id && c.slots[s].index == index)
            return s;
    }
}

constexpr u32 CoreLookupFrame(const Core& c, u64 frame)
{
    if (frame == 0)
        return kNone;
    for (u32 pos = detail::FrameHome(c, frame);; pos = detail::Next(c, pos))
    {
        const u32 s = c.frame_table[pos];
        if (s == kNone)
            return kNone;
        if (c.slots[s].frame == frame && c.slots[s].file_id != 0)
            return s;
    }
}

/// Insert a clean page. Returns the slot, or kNone when the table is full,
/// the key already exists, or the arguments are invalid.
constexpr u32 CoreInsert(Core& c, u64 file_id, u64 index, u64 frame)
{
    if (file_id == 0 || frame == 0 || c.used >= c.capacity || CoreLookup(c, file_id, index) != kNone ||
        CoreLookupFrame(c, frame) != kNone)
    {
        return kNone;
    }
    u32 s = kNone;
    for (u32 i = 0; i < c.capacity; ++i)
    {
        if (c.slots[i].file_id == 0)
        {
            s = i;
            break;
        }
    }
    if (s == kNone)
        return kNone;
    c.slots[s] = Slot{};
    c.slots[s].file_id = file_id;
    c.slots[s].index = index;
    c.slots[s].frame = frame;
    c.slots[s].last_use = ++c.tick;
    u32 pos = detail::KeyHome(c, file_id, index);
    while (c.key_table[pos] != kNone)
        pos = detail::Next(c, pos);
    c.key_table[pos] = s;
    pos = detail::FrameHome(c, frame);
    while (c.frame_table[pos] != kNone)
        pos = detail::Next(c, pos);
    c.frame_table[pos] = s;
    ++c.used;
    return s;
}

/// Remove slot `s` from both indexes and free it. The caller owns the
/// frame reference the slot held from this point on.
constexpr void CoreRemove(Core& c, u32 s)
{
    if (s >= c.capacity || c.slots[s].file_id == 0)
        return;
    const Slot& victim = c.slots[s];
    for (u32 pos = detail::KeyHome(c, victim.file_id, victim.index);; pos = detail::Next(c, pos))
    {
        if (c.key_table[pos] == s)
        {
            detail::TableErase(c, c.key_table, pos, [&c](u32 slot)
                               { return detail::KeyHome(c, c.slots[slot].file_id, c.slots[slot].index); });
            break;
        }
        if (c.key_table[pos] == kNone)
            break; // corrupt index; leave the frame index consistent below
    }
    for (u32 pos = detail::FrameHome(c, victim.frame);; pos = detail::Next(c, pos))
    {
        if (c.frame_table[pos] == s)
        {
            detail::TableErase(c, c.frame_table, pos,
                               [&c](u32 slot) { return detail::FrameHome(c, c.slots[slot].frame); });
            break;
        }
        if (c.frame_table[pos] == kNone)
            break;
    }
    c.slots[s] = Slot{};
    --c.used;
}

constexpr void CoreTouch(Core& c, u32 s)
{
    if (s < c.capacity && c.slots[s].file_id != 0)
        c.slots[s].last_use = ++c.tick;
}

/// True for a used slot that is clean, not under writeback, and whose frame
/// `is_mapped(frame)` reports as unmapped.
template <typename IsMapped> constexpr bool CoreIsEvictable(const Slot& s, IsMapped is_mapped)
{
    return s.file_id != 0 && s.dirty == 0 && s.writeback == 0 && !is_mapped(s.frame);
}

/// Least-recently-used slot that is clean, not under writeback, and whose
/// frame `is_mapped(frame)` reports as unmapped. kNone when none qualifies.
template <typename IsMapped> constexpr u32 CorePickVictim(const Core& c, IsMapped is_mapped)
{
    u32 best = kNone;
    for (u32 i = 0; i < c.capacity; ++i)
    {
        const Slot& s = c.slots[i];
        if (!CoreIsEvictable(s, is_mapped))
            continue;
        if (best == kNone || s.last_use < c.slots[best].last_use)
            best = i;
    }
    return best;
}

/// Bounded-scan variant for the hot fill path: starting at the clock hand
/// (`Core::hand`, advanced past every examined slot), return the least
/// recently used eligible slot among the first `window` examined ones that
/// contain at least one eligible slot. Keeps scanning only while nothing
/// eligible has been seen, so a victim is found whenever CorePickVictim
/// would find one, and the common case costs `window` probes instead of a
/// full sweep. `scanned` (nullable) receives the number of slots examined.
template <typename IsMapped> constexpr u32 CorePickVictimWindowed(Core& c, IsMapped is_mapped, u32 window, u32* scanned)
{
    u32 best = kNone;
    u32 examined = 0;
    if (c.capacity == 0)
    {
        if (scanned != nullptr)
            *scanned = 0;
        return kNone;
    }
    if (window == 0)
        window = 1;
    u32 pos = c.hand % c.capacity;
    while (examined < c.capacity)
    {
        const Slot& s = c.slots[pos];
        ++examined;
        if (CoreIsEvictable(s, is_mapped) && (best == kNone || s.last_use < c.slots[best].last_use))
            best = pos;
        pos = (pos + 1u == c.capacity) ? 0u : pos + 1u;
        if (best != kNone && examined >= window)
            break;
    }
    c.hand = pos;
    if (scanned != nullptr)
        *scanned = examined;
    return best;
}

constexpr void CoreMarkDirty(Core& c, u32 s)
{
    if (s >= c.capacity || c.slots[s].file_id == 0)
        return;
    c.slots[s].dirty = 1;
    ++c.slots[s].dirty_gen;
}

/// Dirty, not-in-flight slots of `file_id`, ascending by page index. Returns
/// the number written to `out` (at most `max`; lowest indexes first).
constexpr u32 CoreCollectDirty(const Core& c, u64 file_id, u32* out, u32 max)
{
    u32 n = 0;
    for (u32 i = 0; i < c.capacity; ++i)
    {
        const Slot& s = c.slots[i];
        if (s.file_id != file_id || file_id == 0 || s.dirty == 0 || s.writeback != 0)
            continue;
        // Insertion into the sorted prefix; when full, keep the lowest
        // `max` indexes so repeated calls make forward progress in order.
        u32 pos = n;
        while (pos > 0 && c.slots[out[pos - 1u]].index > s.index)
            --pos;
        if (pos >= max)
            continue;
        const u32 last = (n < max) ? n : (max - 1u);
        for (u32 k = last; k > pos; --k)
            out[k] = out[k - 1u];
        out[pos] = i;
        if (n < max)
            ++n;
    }
    return n;
}

/// True when some slot of `file_id` is being written back right now.
constexpr bool CoreAnyWriteback(const Core& c, u64 file_id)
{
    for (u32 i = 0; i < c.capacity; ++i)
    {
        if (c.slots[i].file_id == file_id && file_id != 0 && c.slots[i].writeback != 0)
            return true;
    }
    return false;
}

/// Every slot of `file_id` (any state). Used when a file object dies.
constexpr u32 CoreCollectFile(const Core& c, u64 file_id, u32* out, u32 max)
{
    u32 n = 0;
    for (u32 i = 0; i < c.capacity && n < max; ++i)
    {
        if (c.slots[i].file_id == file_id && file_id != 0)
            out[n++] = i;
    }
    return n;
}

/// Start writing slot `s`. Clears `dirty` first (see header comment).
constexpr bool CoreBeginWriteback(Core& c, u32 s, u32* gen_out)
{
    if (s >= c.capacity || c.slots[s].file_id == 0 || c.slots[s].dirty == 0 || c.slots[s].writeback != 0)
        return false;
    c.slots[s].dirty = 0;
    c.slots[s].writeback = 1;
    if (gen_out != nullptr)
        *gen_out = c.slots[s].dirty_gen;
    return true;
}

/// Finish writing slot `s`. On failure the page is dirty again. Returns true
/// when the page is clean afterwards (written and not re-dirtied).
constexpr bool CoreEndWriteback(Core& c, u32 s, u32 gen, bool ok)
{
    if (s >= c.capacity || c.slots[s].file_id == 0)
        return false;
    c.slots[s].writeback = 0;
    if (!ok)
    {
        c.slots[s].dirty = 1;
        return false;
    }
    return c.slots[s].dirty == 0 && c.slots[s].dirty_gen == gen;
}

} // namespace duetos::mm::pagecache
