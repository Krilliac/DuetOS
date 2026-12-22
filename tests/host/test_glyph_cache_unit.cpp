// The glyph cache data structure on its own
// (kernel/drivers/video/glyph_cache.{h,cpp}): bounded memory, first-in
// first-out eviction through a ring arena, exact contents after any number
// of wraps. test_glyph_cache.cpp covers the same cache from the text entry
// points with real fonts.

#include "host_test_helper.h"

#include "drivers/video/glyph_cache.h"

#include <cstdint>
#include <deque>
#include <memory>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;

// Distinct, checkable contents for glyph number `id`.
std::vector<u8> Pattern(u32 id, u32 bytes)
{
    std::vector<u8> out(bytes);
    u32 state = id * 2654435761u + 12345u;
    for (u32 i = 0; i < bytes; ++i)
    {
        state = state * 1664525u + 1013904223u;
        out[i] = static_cast<u8>(state >> 24);
    }
    return out;
}

const u8 kFaceA[4] = {0, 1, 2, 3};
const u8 kFaceB[4] = {4, 5, 6, 7};

GlyphCacheKey KeyFor(u32 id)
{
    // Spread ids over faces, sizes and glyph indices so every key field
    // takes part in the lookups.
    return GlyphCacheKey{(id % 3u == 0u) ? kFaceA : kFaceB, 1000u + (id % 5u), 8u + (id / 65536u),
                         static_cast<u16>(id % 65536u)};
}

struct Made
{
    u32 id;
    u32 width;
    u32 height;
};

bool InsertGlyph(GlyphCache& cache, const Made& g)
{
    const std::vector<u8> pixels = Pattern(g.id, g.width * g.height);
    GlyphCacheBitmap bitmap{};
    bitmap.pixels = pixels.data();
    bitmap.width = g.width;
    bitmap.height = g.height;
    bitmap.ascent = static_cast<i32>(g.id % 100u) - 20;
    bitmap.descent = static_cast<i32>(g.id % 7u);
    bitmap.advance = g.id % 300u;
    return cache.Insert(KeyFor(g.id), bitmap);
}

// True when the cache returns exactly what InsertGlyph stored for `g`.
bool HoldsExactly(GlyphCache& cache, const Made& g)
{
    GlyphCacheBitmap got{};
    if (!cache.Find(KeyFor(g.id), &got))
    {
        return false;
    }
    if (got.width != g.width || got.height != g.height || got.ascent != static_cast<i32>(g.id % 100u) - 20 ||
        got.descent != static_cast<i32>(g.id % 7u) || got.advance != g.id % 300u)
    {
        return false;
    }
    const std::vector<u8> want = Pattern(g.id, g.width * g.height);
    for (u32 i = 0; i < g.width * g.height; ++i)
    {
        if (got.pixels[i] != want[i])
        {
            return false;
        }
    }
    return true;
}

bool Holds(GlyphCache& cache, u32 id)
{
    GlyphCacheBitmap got{};
    return cache.Find(KeyFor(id), &got);
}

} // namespace

int main()
{
    // About 1.1 MiB: on the heap, where ASan fences it.
    auto owner = std::make_unique<GlyphCache>();
    GlyphCache& cache = *owner;

    // ---- Empty, one glyph, key separation -------------------------------
    {
        EXPECT_TRUE(!Holds(cache, 1u));
        EXPECT_EQ(cache.Counters().entries, 0u);
        EXPECT_TRUE(InsertGlyph(cache, Made{1u, 9u, 14u}));
        EXPECT_TRUE(HoldsExactly(cache, Made{1u, 9u, 14u}));
        EXPECT_EQ(cache.Counters().entries, 1u);
        EXPECT_EQ(cache.Counters().bytes, 126u);

        // Same glyph index under another face, face length or pixel height
        // is a different glyph.
        const GlyphCacheKey base = KeyFor(1u);
        GlyphCacheBitmap got{};
        GlyphCacheKey other = base;
        other.face_bytes = (base.face_bytes == kFaceA) ? kFaceB : kFaceA;
        EXPECT_TRUE(!cache.Find(other, &got));
        other = base;
        other.face_size += 1u;
        EXPECT_TRUE(!cache.Find(other, &got));
        other = base;
        other.pixel_height += 1u;
        EXPECT_TRUE(!cache.Find(other, &got));
        other = base;
        other.glyph_index = static_cast<u16>(base.glyph_index + 1u);
        EXPECT_TRUE(!cache.Find(other, &got));
        EXPECT_TRUE(cache.Find(base, &got));

        const GlyphCacheCounters c = cache.Counters();
        EXPECT_EQ(c.hits, 2u);
        EXPECT_EQ(c.misses, 5u);
    }

    // ---- A space has no pixels and is still remembered ------------------
    {
        GlyphCacheBitmap space{};
        space.advance = 4u;
        const GlyphCacheKey key{kFaceA, 77u, 13u, 3u};
        EXPECT_TRUE(cache.Insert(key, space));
        GlyphCacheBitmap got{};
        got.width = 99u;
        EXPECT_TRUE(cache.Find(key, &got));
        EXPECT_EQ(got.width, 0u);
        EXPECT_EQ(got.height, 0u);
        EXPECT_EQ(got.advance, 4u);
    }

    // ---- What does not fit a record is refused --------------------------
    {
        const u32 before = cache.Counters().entries;
        const std::vector<u8> big(200u * 200u, u8{7});
        GlyphCacheBitmap bitmap{};
        bitmap.pixels = big.data();
        bitmap.width = 129u;
        bitmap.height = 128u; // one row over the per-glyph limit
        EXPECT_TRUE(!cache.Insert(GlyphCacheKey{kFaceA, 1u, 1u, 1u}, bitmap));
        bitmap.width = 128u;
        bitmap.height = 128u;
        bitmap.ascent = 40000; // does not fit the record
        EXPECT_TRUE(!cache.Insert(GlyphCacheKey{kFaceA, 1u, 1u, 2u}, bitmap));
        bitmap.ascent = 0;
        bitmap.pixels = nullptr; // pixels promised but not given
        EXPECT_TRUE(!cache.Insert(GlyphCacheKey{kFaceA, 1u, 1u, 3u}, bitmap));
        EXPECT_EQ(cache.Counters().entries, before);
    }

    // ---- Clear forgets everything ---------------------------------------
    {
        cache.Clear();
        EXPECT_EQ(cache.Counters().entries, 0u);
        EXPECT_EQ(cache.Counters().bytes, 0u);
        EXPECT_TRUE(!Holds(cache, 1u));
        EXPECT_EQ(cache.Counters().clears, 1u);
    }

    // ---- More glyphs than records: the oldest go first ------------------
    {
        cache.Clear();
        cache.ResetCounters();
        const u32 total = GlyphCache::kMaxEntries + 100u;
        for (u32 id = 0; id < total; ++id)
        {
            EXPECT_TRUE(InsertGlyph(cache, Made{id, 2u, 2u}));
        }
        const GlyphCacheCounters c = cache.Counters();
        EXPECT_EQ(c.entries, GlyphCache::kMaxEntries);
        EXPECT_EQ(c.evictions, 100u);
        EXPECT_EQ(c.bytes, GlyphCache::kMaxEntries * 4u);
        u32 wrong = 0;
        for (u32 id = 0; id < total; ++id)
        {
            const bool should_hold = (id >= 100u);
            if (should_hold ? !HoldsExactly(cache, Made{id, 2u, 2u}) : Holds(cache, id))
            {
                ++wrong;
            }
        }
        EXPECT_EQ(wrong, 0u);
    }

    // ---- The largest glyphs: the arena fills and wraps ------------------
    {
        cache.Clear();
        cache.ResetCounters();
        const u32 per_arena = GlyphCache::kArenaBytes / GlyphCache::kMaxGlyphBytes;
        u32 wrong = 0;
        for (u32 id = 0; id < per_arena * 5u; ++id)
        {
            EXPECT_TRUE(InsertGlyph(cache, Made{id, 128u, 128u}));
            const u32 held = cache.Counters().entries;
            EXPECT_TRUE(held >= 1u && held <= per_arena);
            EXPECT_TRUE(cache.Counters().bytes <= GlyphCache::kArenaBytes);
            // Exactly the newest `held` glyphs are there, byte for byte: the
            // newest and the oldest survivor every time, all of them now and
            // then.
            const u32 stride = (id % 7u == 0u) ? 1u : (held > 1u ? held - 1u : 1u);
            for (u32 back = 0; back < held; back += stride)
            {
                if (!HoldsExactly(cache, Made{id - back, 128u, 128u}))
                {
                    ++wrong;
                }
            }
            if (id >= held && Holds(cache, id - held))
            {
                ++wrong;
            }
        }
        EXPECT_EQ(wrong, 0u);
        // A full arena of the largest glyphs really is in use.
        EXPECT_TRUE(cache.Counters().entries >= per_arena - 1u);
        EXPECT_TRUE(cache.Counters().evictions >= per_arena * 4u - 1u);
    }

    // ---- Mixed sizes for many laps of the arena -------------------------
    // First in, first out means the cache always holds exactly the newest
    // N glyphs. Check that, and their bytes, all the way through.
    {
        cache.Clear();
        cache.ResetCounters();
        std::deque<Made> history;
        u32 state = 99u;
        u32 wrong = 0;
        u64 inserted_bytes = 0;
        for (u32 id = 0; id < 40000u; ++id)
        {
            state = state * 1103515245u + 12345u;
            // Mostly chrome-sized glyphs, now and then a big one or a space.
            u32 width = 4u + ((state >> 8) % 14u);
            u32 height = 10u + ((state >> 16) % 14u);
            if (id % 53u == 0u)
            {
                width = 60u + ((state >> 12) % 60u);
                height = 70u + ((state >> 20) % 50u);
            }
            if (id % 17u == 0u)
            {
                width = 0u;
                height = 0u;
            }
            const Made made{id, width, height};
            EXPECT_TRUE(InsertGlyph(cache, made));
            history.push_back(made);
            inserted_bytes += static_cast<u64>(width) * height;

            const GlyphCacheCounters c = cache.Counters();
            EXPECT_TRUE(c.entries >= 1u && c.entries <= GlyphCache::kMaxEntries);
            EXPECT_TRUE(c.bytes <= GlyphCache::kArenaBytes);
            while (history.size() > c.entries)
            {
                history.pop_front();
            }
            u64 model_bytes = 0;
            for (const Made& m : history)
            {
                model_bytes += static_cast<u64>(m.width) * m.height;
            }
            if (model_bytes != c.bytes)
            {
                ++wrong;
            }
            // Newest, oldest survivor, a middle one, and the one just dropped.
            if (!HoldsExactly(cache, history.back()) || !HoldsExactly(cache, history.front()) ||
                !HoldsExactly(cache, history[history.size() / 2u]))
            {
                ++wrong;
            }
            if (id >= c.entries && Holds(cache, id - c.entries))
            {
                ++wrong;
            }
            // Every so often, everything that should be there.
            if (id % 4001u == 0u)
            {
                for (const Made& m : history)
                {
                    if (!HoldsExactly(cache, m))
                    {
                        ++wrong;
                    }
                }
            }
        }
        EXPECT_EQ(wrong, 0u);
        // The run really went round the arena several times.
        EXPECT_TRUE(inserted_bytes > static_cast<u64>(GlyphCache::kArenaBytes) * 3u);
        EXPECT_TRUE(cache.Counters().evictions > 20000u);
    }

    return ::duetos_host_test::finish_main(__FILE__);
}
