#pragma once

#include "drivers/storage/block.h"
#include "fs/ntfs.h"
#include "sched/sched.h"

namespace duetos::fs::ntfs::internal
{

inline constexpr u32 kFileAttrDirectory = 0x10000000u;
inline constexpr u16 kIndexEntryHasSubNode = 0x0001;
inline constexpr u16 kIndexEntryLast = 0x0002;
// NTFS attribute header flags @ +0x0C: compressed (0x0001) | encrypted (0x4000).
inline constexpr u16 kAttrFlagUnsupportedMask = 0x4001;

struct IndexStream
{
    DataRun runs[kMaxIndexRuns];
    u32 run_count;
    u64 total_bytes;
};

// Shared module-wide scratch & mutex defined in `fs/ntfs.cpp`.
extern sched::Mutex g_ntfs_mutex;
extern u8 g_scratch[4096];
extern u8 g_mft_scratch[4096];
extern u8 g_rec_scratch[kMaxMftRecordSize];
extern u8 g_data_scratch[kMaxFileReadBytes];
extern u8 g_indx_scratch[kMaxIndexBlockSize];
extern u8 g_bitmap_scratch[kMaxIndexBitmapBytes];
extern IndexStream g_index_stream;
extern IndexStream g_bitmap_stream;

// Driver-wide recursive mutex guard. Single-threaded boot / host tests see
// CurrentTask() == nullptr and skip locking cleanly.
class NtfsGuard
{
  public:
    NtfsGuard()
    {
        sched::Task* me = sched::CurrentTask();
        // Read without the lock: another task may be storing its own owner
        // word, but only this task can store or clear `me`.
        if (me == nullptr || __atomic_load_n(&g_ntfs_mutex.owner, __ATOMIC_RELAXED) == me)
        {
            owns_ = false;
            return;
        }
        sched::MutexLock(&g_ntfs_mutex);
        owns_ = true;
    }
    ~NtfsGuard()
    {
        if (owns_)
            sched::MutexUnlock(&g_ntfs_mutex);
    }
    NtfsGuard(const NtfsGuard&) = delete;
    NtfsGuard& operator=(const NtfsGuard&) = delete;

  private:
    bool owns_ = false;
};

void ByteZero(void* dst, u64 n);
void ByteCopy(void* dst, const void* src, u64 n);

inline u16 LoadLe16(const u8* p)
{
    return u16(u16(p[0]) | (u16(p[1]) << 8));
}

inline u32 LoadLe32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

inline u64 LoadLe64(const u8* p)
{
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i)
        v |= u64(p[i]) << (i * 8);
    return v;
}

inline void StoreLe16(u8* p, u16 v)
{
    p[0] = u8(v & 0xFF);
    p[1] = u8((v >> 8) & 0xFF);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = u8(v & 0xFF);
    p[1] = u8((v >> 8) & 0xFF);
    p[2] = u8((v >> 16) & 0xFF);
    p[3] = u8((v >> 24) & 0xFF);
}

inline void StoreLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        p[i] = u8((v >> (i * 8)) & 0xFF);
}

inline bool AddOverflowU64(u64 a, u64 b, u64* out)
{
    if (a > (~0ull) - b)
        return true;
    *out = a + b;
    return false;
}

inline bool MulOverflowU64(u64 a, u64 b, u64* out)
{
    if (a != 0 && b > (~0ull) / a)
        return true;
    *out = a * b;
    return false;
}

inline bool IsPowerOfTwoU32(u32 v)
{
    return v != 0 && (v & (v - 1)) == 0;
}

inline u16 FoldAsciiUpper(u16 cp)
{
    if (cp >= u16('a') && cp <= u16('z'))
        return u16(cp - u16('a') + u16('A'));
    return cp;
}

bool ApplyUsaFixup(u8* rec, u32 rec_size, u32 bytes_per_sector);
u32 FindAttribute(const u8* rec, u32 rec_size, u32 want_type);
u32 FindIndexAttribute(const u8* rec, u32 rec_size, u32 want_type);
::duetos::core::Result<void> DecodeRunlist(const u8* rec, u32 rec_size, u32 attr_off, u32 bytes_per_cluster,
                                           DataRun* out_runs, u32 max_runs, u32* out_count, u64* out_total_bytes);
::duetos::core::Result<void> ReadRunStreamBytes(const Volume& v, const DataRun* runs, u32 run_count, u64 stream_off,
                                                u64 len, u8* dst, bool allow_sparse);
void WalkSystemRecords(Volume& v);

// Whether fixed-up record `rec` (number `record_num`) is in use and holds the
// file that a reference with `sequence` names. The root directory is never
// freed, and lookups synthesize its entry without a sequence.
inline bool RecordIsLive(const Volume& v, const u8* rec, u64 record_num, u32 sequence)
{
    if ((LoadLe16(rec + 0x16) & 0x0001u) == 0)
        return false;
    if (sequence == kAnySequence || record_num == kMftRecordRoot || LoadLe16(rec + 0x10) == sequence)
        return true;
    return sequence == 0 && !NtfsVolumeIsWritable(&v);
}

// Smallest attribute header: the resident one, 0x18 bytes. A shorter attribute
// has no room for the fields that every reader of an attribute loads.
inline constexpr u32 kMinAttributeBytes = 0x18;

} // namespace duetos::fs::ntfs::internal
