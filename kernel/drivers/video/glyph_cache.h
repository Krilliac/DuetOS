#pragma once

#include "util/types.h"

/*
 * DuetOS -- glyph coverage cache.
 *
 * The TrueType rasteriser turns an outline into an 8-bit coverage bitmap:
 * decode the glyph, flatten its curves, scan-convert at 8 sub-scanlines per
 * row with every edge tested on every sub-scanline. The compositor repaints
 * every string on every compose, so without a cache each visible letter
 * pays that again each time. This cache keeps the finished bitmap, and a
 * repaint becomes a lookup plus a blit.
 *
 * Key: the face (the address and length of its font bytes), the pixel
 * height, the glyph index and the horizontal sub-pixel phase the outline
 * was rasterised at (string draws place a glyph to a quarter pixel, so one
 * glyph can be held as up to four bitmaps).
 *
 * Memory: fixed, inside the object. One arena of coverage bytes used as a
 * ring, a fixed ring of entry records and a small hash index. Nothing is
 * allocated. When a new bitmap does not fit, the oldest entries are dropped
 * until it does (first in, first out), so the bytes in use never exceed
 * `kArenaBytes` and the entries never exceed `kMaxEntries`. A bitmap larger
 * than `kMaxGlyphBytes` is refused and its caller draws it uncached.
 *
 * A stale entry would draw the wrong letter, so the owner must `Clear()`
 * whenever the bytes behind a face may have changed. `ttf_raster.cpp` does
 * that when the font registry's generation moves.
 *
 * Thread affinity: none of its own. The object is not safe for concurrent
 * use and takes no lock; its one owner (`ttf_raster.cpp`) lets a single
 * context in at a time and sends every other caller down the uncached path.
 * Pure data structure with no kernel dependencies, so the hosted tests can
 * drive it directly.
 */

namespace duetos::drivers::video
{

/// Identity of one rasterised glyph.
struct GlyphCacheKey
{
    const u8* face_bytes; // TtfFont::bytes of the face that owns the glyph
    u32 face_size;        // TtfFont::size
    u32 pixel_height;     // em height the glyph was rasterised at
    u16 glyph_index;      // glyph id inside the face (not a code point)
    u16 phase = 0;        // horizontal shift of the outline, in quarter pixels
};

/// A cached glyph. `pixels` points into the cache's arena and is valid only
/// until the next `Insert` or `Clear`: blit it before touching the cache
/// again.
struct GlyphCacheBitmap
{
    const u8* pixels; // width * height coverage bytes, row-major
    u32 width;
    u32 height;
    i32 ascent;  // bitmap row of the baseline (TtfRenderedGlyph::ascent)
    i32 descent; // pixel depth below the baseline
    u32 advance; // pen advance in pixels
};

/// Monotonic counters plus the current fill. Observability only.
struct GlyphCacheCounters
{
    u64 hits;      // Find found the glyph
    u64 misses;    // Find did not
    u64 evictions; // entries dropped to make room
    u64 clears;    // whole-cache invalidations
    u32 entries;   // entries held now
    u32 bytes;     // coverage bytes held now
};

class GlyphCache
{
  public:
    /// Coverage bytes the cache may hold.
    static constexpr u32 kArenaBytes = 1024u * 1024u;
    /// Entry records. Small glyphs run out of these before the arena fills.
    static constexpr u32 kMaxEntries = 2048u;
    /// Largest single bitmap accepted: the rasteriser's own scratch size.
    static constexpr u32 kMaxGlyphBytes = 128u * 128u;

    constexpr GlyphCache() = default;
    GlyphCache(const GlyphCache&) = delete;
    GlyphCache& operator=(const GlyphCache&) = delete;

    /// Look `key` up. On a hit fills `*out` and returns true.
    bool Find(const GlyphCacheKey& key, GlyphCacheBitmap* out);

    /// Store a copy of `glyph` (its `pixels` are read, `width * height`
    /// bytes) under `key`, dropping the oldest entries as needed. Returns
    /// false, storing nothing, when the bitmap is larger than
    /// `kMaxGlyphBytes` or a dimension does not fit the record. The caller
    /// has just missed on `key`; inserting a key that is already present
    /// leaves the older copy unreachable until it ages out.
    bool Insert(const GlyphCacheKey& key, const GlyphCacheBitmap& glyph);

    /// Forget every entry.
    void Clear();

    /// Snapshot the counters.
    GlyphCacheCounters Counters() const;

    /// Zero the monotonic counters (`gfx reset`); the entries stay.
    void ResetCounters();

  private:
    static constexpr u32 kBuckets = 1024u; // power of two
    // Links are slot index + 1, so zeroed storage is an empty cache.
    static constexpr u16 kNoSlot = 0u;

    struct Slot
    {
        GlyphCacheKey key;
        u32 offset;  // first coverage byte in the arena
        u32 lap;     // arena lap the bytes were written on
        u32 advance; // pen advance in pixels
        u16 width;
        u16 height;
        i16 ascent;
        i16 descent;
        u16 next; // next slot in the same bucket, or kNoSlot
    };

    static u32 BucketOf(const GlyphCacheKey& key);
    static bool SameKey(const GlyphCacheKey& a, const GlyphCacheKey& b);
    void EvictOldest();
    u32 Reserve(u32 bytes);

    // Live slots are m_slots[m_oldest .. m_oldest + m_count) modulo
    // kMaxEntries, oldest first, which is also the order their bytes were
    // laid down in the arena.
    Slot m_slots[kMaxEntries]{};
    u16 m_buckets[kBuckets]{};
    u8 m_arena[kArenaBytes]{};
    u32 m_oldest = 0;
    u32 m_count = 0;
    u32 m_cursor = 0;     // next free arena byte on the current lap
    u32 m_lap = 0;        // bumped each time the cursor returns to byte 0
    u32 m_live_bytes = 0; // coverage bytes owned by live slots
    u64 m_hits = 0;
    u64 m_misses = 0;
    u64 m_evictions = 0;
    u64 m_clears = 0;
};

} // namespace duetos::drivers::video
