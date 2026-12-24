#include "drivers/video/glyph_cache.h"

#include "util/compiler.h"

namespace duetos::drivers::video
{

DUETOS_NO_SANITIZE_WRAP u32 GlyphCache::BucketOf(const GlyphCacheKey& key)
{
    // One multiplicative mix over the whole key; the high bits are the well
    // mixed ones. Faces differ in their high address bits, glyphs in the low
    // bits, so both ends have to reach the bucket index.
    u64 h = static_cast<u64>(reinterpret_cast<uptr>(key.face_bytes));
    h ^= static_cast<u64>(key.face_size) << 20;
    h ^= static_cast<u64>(key.pixel_height) << 44;
    h ^= static_cast<u64>(key.glyph_index);
    h ^= static_cast<u64>(key.phase) << 16;
    h *= 0x9E3779B97F4A7C15ULL;
    return static_cast<u32>(h >> 40) & (kBuckets - 1u);
}

bool GlyphCache::SameKey(const GlyphCacheKey& a, const GlyphCacheKey& b)
{
    return a.glyph_index == b.glyph_index && a.phase == b.phase && a.pixel_height == b.pixel_height &&
           a.face_bytes == b.face_bytes && a.face_size == b.face_size;
}

bool GlyphCache::Find(const GlyphCacheKey& key, GlyphCacheBitmap* out)
{
    // The walk is bounded by the slot count, so even a damaged chain ends.
    u16 link = m_buckets[BucketOf(key)];
    for (u32 guard = 0; link != kNoSlot && guard < kMaxEntries; ++guard)
    {
        const Slot& slot = m_slots[link - 1u];
        if (SameKey(slot.key, key))
        {
            if (out != nullptr)
            {
                out->pixels = &m_arena[slot.offset];
                out->width = slot.width;
                out->height = slot.height;
                out->ascent = slot.ascent;
                out->descent = slot.descent;
                out->advance = slot.advance;
            }
            ++m_hits;
            return true;
        }
        link = slot.next;
    }
    ++m_misses;
    return false;
}

void GlyphCache::EvictOldest()
{
    if (m_count == 0)
    {
        return;
    }
    const u16 victim = static_cast<u16>(m_oldest + 1u);
    const Slot& slot = m_slots[m_oldest];

    // Unlink the victim from its bucket chain.
    u16* link = &m_buckets[BucketOf(slot.key)];
    for (u32 guard = 0; *link != kNoSlot && guard < kMaxEntries; ++guard)
    {
        if (*link == victim)
        {
            *link = slot.next;
            break;
        }
        link = &m_slots[*link - 1u].next;
    }

    m_live_bytes -= static_cast<u32>(slot.width) * static_cast<u32>(slot.height);
    m_oldest = (m_oldest + 1u) % kMaxEntries;
    --m_count;
    ++m_evictions;
}

// Find `bytes` contiguous free arena bytes, dropping the oldest entries
// until they exist, and return the offset. `bytes <= kMaxGlyphBytes`, far
// below the arena size, so this always ends.
//
// The cursor runs forward through the arena. While the oldest entry was
// written on the current lap, everything from the cursor to the end of the
// arena is free. When that tail is too short the cursor goes back to byte 0
// and a new lap starts: from then on the free run ends where the oldest
// entry (written on the lap before) begins, and room is made by dropping
// entries from that end.
u32 GlyphCache::Reserve(u32 bytes)
{
    for (;;)
    {
        if (m_count == 0)
        {
            m_cursor = 0;
            return 0;
        }
        if (m_count == kMaxEntries)
        {
            EvictOldest();
            continue;
        }
        const Slot& oldest = m_slots[m_oldest];
        if (oldest.lap == m_lap)
        {
            if (bytes <= kArenaBytes - m_cursor)
            {
                return m_cursor;
            }
            ++m_lap;
            m_cursor = 0;
            continue;
        }
        if (bytes <= oldest.offset - m_cursor)
        {
            return m_cursor;
        }
        EvictOldest();
    }
}

bool GlyphCache::Insert(const GlyphCacheKey& key, const GlyphCacheBitmap& glyph)
{
    const u64 bytes64 = static_cast<u64>(glyph.width) * glyph.height;
    if (bytes64 > kMaxGlyphBytes || glyph.width > 0xFFFFu || glyph.height > 0xFFFFu)
    {
        return false;
    }
    if (glyph.ascent < -0x8000 || glyph.ascent > 0x7FFF || glyph.descent < -0x8000 || glyph.descent > 0x7FFF)
    {
        return false;
    }
    const u32 bytes = static_cast<u32>(bytes64);
    if (bytes != 0u && glyph.pixels == nullptr)
    {
        return false;
    }

    const u32 offset = Reserve(bytes);
    for (u32 i = 0; i < bytes; ++i)
    {
        m_arena[offset + i] = glyph.pixels[i];
    }
    m_cursor = offset + bytes;
    m_live_bytes += bytes;

    const u32 index = (m_oldest + m_count) % kMaxEntries;
    Slot& slot = m_slots[index];
    slot.key = key;
    slot.offset = offset;
    slot.lap = m_lap;
    slot.advance = glyph.advance;
    slot.width = static_cast<u16>(glyph.width);
    slot.height = static_cast<u16>(glyph.height);
    slot.ascent = static_cast<i16>(glyph.ascent);
    slot.descent = static_cast<i16>(glyph.descent);
    u16& head = m_buckets[BucketOf(key)];
    slot.next = head;
    head = static_cast<u16>(index + 1u);
    ++m_count;
    return true;
}

void GlyphCache::Clear()
{
    for (u32 i = 0; i < kBuckets; ++i)
    {
        m_buckets[i] = kNoSlot;
    }
    m_oldest = 0;
    m_count = 0;
    m_cursor = 0;
    m_live_bytes = 0;
    ++m_clears;
}

GlyphCacheCounters GlyphCache::Counters() const
{
    return GlyphCacheCounters{m_hits, m_misses, m_evictions, m_clears, m_count, m_live_bytes};
}

void GlyphCache::ResetCounters()
{
    m_hits = 0;
    m_misses = 0;
    m_evictions = 0;
    m_clears = 0;
}

} // namespace duetos::drivers::video
