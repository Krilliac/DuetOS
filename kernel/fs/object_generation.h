#pragma once

#include "mm/kheap.h"
#include "util/compiler.h"
#include "util/types.h"

#ifdef DUETOS_HOST_TEST
#include <atomic>
#endif

/*
 * DuetOS -- in-memory generation map for filesystem objects whose on-disk id
 * is reused (FAT32 directory slots, DuetFS node ids).
 *
 * WHAT
 *   An open-addressed u64 key -> u64 generation map. A key absent from the
 *   map reads as the caller's `absent` value (the per-mount base). Keys are
 *   never removed; the map grows (KMalloc) with the number of distinct
 *   objects mutated since mount. Key 0 is reserved as "empty"; callers never
 *   store it.
 *
 *   NextObjectGeneration() hands out kernel-wide unique, never-0 values: a
 *   generation issued once (any filesystem, any volume, any mount) is never
 *   issued again, so a stale identity can never match a live object again.
 *
 * Ownership / threading
 *   Not synchronized: the owner serializes every call (FAT32: the volume
 *   lock; DuetFS: its generation mutex). Owns its two KMalloc'd arrays;
 *   Clear() releases them (no destructor: kernel globals). Not copyable or
 *   movable. Task context (KMalloc).
 *
 * Cost
 *   Get: one hash + a short linear probe (load factor <= 1/2), no
 *   allocation. Set of a new key may allocate (doubling, 64 initial).
 */

namespace duetos::fs
{

namespace object_generation_detail
{
inline constinit u64 g_counter = 0;
} // namespace object_generation_detail

/// Kernel-wide unique generation (monotonic, never 0; a u64 does not wrap
/// in practice -- 2^64 mutations).
inline u64 NextObjectGeneration()
{
#ifdef DUETOS_HOST_TEST
    return std::atomic_ref<u64>(object_generation_detail::g_counter).fetch_add(1, std::memory_order_relaxed) + 1;
#else
    return __atomic_add_fetch(&object_generation_detail::g_counter, 1, __ATOMIC_RELAXED);
#endif
}

class ObjectGenerationMap
{
  public:
    static constexpr u32 kInitialCap = 64;
    static constexpr u32 kMaxCap = 1u << 24;

    // Trivially destructible on purpose (lives in kernel globals, which have
    // no static destructors): the owner calls Clear() to release storage.
    constexpr ObjectGenerationMap() = default;
    ObjectGenerationMap(const ObjectGenerationMap&) = delete;
    ObjectGenerationMap& operator=(const ObjectGenerationMap&) = delete;

    u32 Count() const { return count_; }

    /// Generation recorded for `key`, or `absent` if none.
    u64 Get(u64 key, u64 absent) const
    {
        const u32 i = Find(key);
        return (i < cap_) ? gens_[i] : absent;
    }

    /// Record `gen` for `key` (key != 0). False if a new key could not be
    /// stored (OOM / cap limit); the map is then unchanged.
    bool Set(u64 key, u64 gen)
    {
        if (key == 0)
            return false;
        const u32 i = Find(key);
        if (i < cap_)
        {
            gens_[i] = gen;
            return true;
        }
        if ((u64(count_) + 1u) * 2u > u64(cap_) && !Grow())
            return false;
        InsertFresh(key, gen);
        return true;
    }

    /// Drop every entry and release the storage.
    void Clear()
    {
        if (keys_ != nullptr)
            mm::KFree(keys_);
        if (gens_ != nullptr)
            mm::KFree(gens_);
        keys_ = nullptr;
        gens_ = nullptr;
        cap_ = 0;
        count_ = 0;
    }

    /// Forget every entry but keep the storage (cheap retire-all).
    void Reset()
    {
        for (u32 i = 0; i < cap_; ++i)
        {
            keys_[i] = 0;
            gens_[i] = 0;
        }
        count_ = 0;
    }

  private:
    // Multiplicative hash: the 64-bit product wraps by design.
    DUETOS_NO_SANITIZE_WRAP static u32 Hash(u64 key, u32 cap)
    {
        const u64 h = key * 0x9E3779B97F4A7C15ull;
        return static_cast<u32>(h >> 32) & (cap - 1);
    }

    // Index of `key`, or cap_ when absent.
    u32 Find(u64 key) const
    {
        if (cap_ == 0 || key == 0)
            return cap_;
        u32 i = Hash(key, cap_);
        for (u32 probes = 0; probes < cap_; ++probes)
        {
            if (keys_[i] == key)
                return i;
            if (keys_[i] == 0)
                return cap_;
            i = (i + 1) & (cap_ - 1);
        }
        return cap_;
    }

    // Caller guarantees a free bucket (load factor <= 1/2).
    void InsertFresh(u64 key, u64 gen)
    {
        u32 i = Hash(key, cap_);
        while (keys_[i] != 0)
            i = (i + 1) & (cap_ - 1);
        keys_[i] = key;
        gens_[i] = gen;
        ++count_;
    }

    bool Grow()
    {
        const u32 new_cap = (cap_ == 0) ? kInitialCap : cap_ * 2u;
        if (new_cap <= cap_ || new_cap > kMaxCap)
            return false;
        auto* new_keys = static_cast<u64*>(mm::KMalloc(u64(new_cap) * sizeof(u64)));
        auto* new_gens = static_cast<u64*>(mm::KMalloc(u64(new_cap) * sizeof(u64)));
        if (new_keys == nullptr || new_gens == nullptr)
        {
            if (new_keys != nullptr)
                mm::KFree(new_keys);
            if (new_gens != nullptr)
                mm::KFree(new_gens);
            return false;
        }
        for (u32 i = 0; i < new_cap; ++i)
        {
            new_keys[i] = 0;
            new_gens[i] = 0;
        }
        u64* old_keys = keys_;
        u64* old_gens = gens_;
        const u32 old_cap = cap_;
        keys_ = new_keys;
        gens_ = new_gens;
        cap_ = new_cap;
        count_ = 0;
        for (u32 i = 0; i < old_cap; ++i)
        {
            if (old_keys[i] != 0)
                InsertFresh(old_keys[i], old_gens[i]);
        }
        if (old_keys != nullptr)
            mm::KFree(old_keys);
        if (old_gens != nullptr)
            mm::KFree(old_gens);
        return true;
    }

    u64* keys_ = nullptr;
    u64* gens_ = nullptr;
    u32 cap_ = 0;
    u32 count_ = 0;
};

} // namespace duetos::fs
