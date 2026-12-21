#include "fs/file_times.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "sync/spinlock.h"

namespace duetos::fs::file_times
{

namespace
{

struct Row
{
    bool in_use;
    u8 _pad[7];
    u64 stamp; // monotonically increasing write sequence (LRU)
    FileTimesKey key;
    FileTimes times;
};

constinit sync::SpinLock g_lock{};
constinit Row g_rows[kFileTimesCap] = {};
constinit u64 g_stamp = 0;

bool PathEq(const char* a, const char* b, bool case_sensitive)
{
    for (u32 i = 0; i < kFileTimesPathCap; ++i)
    {
        // FAT32 and the Win32 surface are case-insensitive; RamVol
        // paths are compared the same way so two spellings of one
        // file never get two rows.
        char ca = a[i];
        char cb = b[i];
        if (!case_sensitive && ca >= 'A' && ca <= 'Z')
            ca = static_cast<char>(ca + ('a' - 'A'));
        if (!case_sensitive && cb >= 'A' && cb <= 'Z')
            cb = static_cast<char>(cb + ('a' - 'A'));
        if (ca != cb)
            return false;
        if (ca == '\0')
            return true;
    }
    return true;
}

bool KeyWellFormed(const FileTimesKey& key)
{
    if (key.kind == 0)
        return false;
    for (u32 i = 0; i < kFileTimesPathCap; ++i)
    {
        if (key.path[i] == '\0')
            return true;
    }
    return false; // unterminated path
}

bool KeyEq(const FileTimesKey& a, const FileTimesKey& b)
{
    return a.kind == b.kind && a.volume == b.volume && a.id == b.id && PathEq(a.path, b.path, a.kind == kKindLinuxPath);
}

u32 FindLocked(const FileTimesKey& key)
{
    for (u32 i = 0; i < kFileTimesCap; ++i)
    {
        if (g_rows[i].in_use && KeyEq(g_rows[i].key, key))
            return i;
    }
    return kFileTimesCap;
}

void CopyKey(FileTimesKey& dst, const FileTimesKey& src)
{
    dst.kind = src.kind;
    dst.volume = src.volume;
    dst.id = src.id;
    u32 i = 0;
    for (; i + 1 < kFileTimesPathCap && src.path[i] != '\0'; ++i)
        dst.path[i] = src.path[i];
    for (; i < kFileTimesPathCap; ++i)
        dst.path[i] = '\0';
}

bool IsKeep(u64 v)
{
    return v == kKeep || v == kKeepAlt;
}

} // namespace

bool Set(const FileTimesKey& key, const FileTimes& in, const FileTimes& base)
{
    if (!KeyWellFormed(key))
        return false;
    sync::SpinLockGuard guard(g_lock);
    u32 slot = FindLocked(key);
    if (slot == kFileTimesCap)
    {
        // Free row first, else evict the least recently written one.
        u64 oldest = ~0ULL;
        for (u32 i = 0; i < kFileTimesCap; ++i)
        {
            if (!g_rows[i].in_use)
            {
                slot = i;
                break;
            }
            if (g_rows[i].stamp < oldest)
            {
                oldest = g_rows[i].stamp;
                slot = i;
            }
        }
        Row& fresh = g_rows[slot];
        fresh.in_use = true;
        CopyKey(fresh.key, key);
        fresh.times = base;
    }
    Row& row = g_rows[slot];
    if (!IsKeep(in.creation))
        row.times.creation = in.creation;
    if (!IsKeep(in.last_access))
        row.times.last_access = in.last_access;
    if (!IsKeep(in.last_write))
        row.times.last_write = in.last_write;
    row.stamp = ++g_stamp;
    return true;
}

bool Replace(const FileTimesKey& key, const FileTimes& all)
{
    if (!KeyWellFormed(key))
        return false;
    sync::SpinLockGuard guard(g_lock);
    u32 slot = FindLocked(key);
    if (slot == kFileTimesCap)
    {
        u64 oldest = ~0ULL;
        for (u32 i = 0; i < kFileTimesCap; ++i)
        {
            if (!g_rows[i].in_use)
            {
                slot = i;
                break;
            }
            if (g_rows[i].stamp < oldest)
            {
                oldest = g_rows[i].stamp;
                slot = i;
            }
        }
        g_rows[slot].in_use = true;
        CopyKey(g_rows[slot].key, key);
    }
    g_rows[slot].times = all;
    g_rows[slot].stamp = ++g_stamp;
    return true;
}

void Rename(const FileTimesKey& from, const FileTimesKey& to, bool exchange, u64 ctime_now)
{
    if (!KeyWellFormed(from) || !KeyWellFormed(to))
        return;
    sync::SpinLockGuard guard(g_lock);
    if (KeyEq(from, to))
    {
        const u32 slot = FindLocked(from);
        if (slot != kFileTimesCap && ctime_now != 0)
        {
            g_rows[slot].times.creation = ctime_now;
            g_rows[slot].stamp = ++g_stamp;
        }
        return;
    }
    const u32 from_slot = FindLocked(from);
    const u32 to_slot = FindLocked(to);
    if (exchange)
    {
        if (from_slot != kFileTimesCap && to_slot != kFileTimesCap)
        {
            FileTimes tmp = g_rows[from_slot].times;
            g_rows[from_slot].times = g_rows[to_slot].times;
            g_rows[to_slot].times = tmp;
            if (ctime_now != 0)
            {
                g_rows[from_slot].times.creation = ctime_now;
                g_rows[to_slot].times.creation = ctime_now;
            }
            g_rows[from_slot].stamp = ++g_stamp;
            g_rows[to_slot].stamp = ++g_stamp;
        }
        else if (from_slot != kFileTimesCap)
        {
            CopyKey(g_rows[from_slot].key, to);
            if (ctime_now != 0)
                g_rows[from_slot].times.creation = ctime_now;
            g_rows[from_slot].stamp = ++g_stamp;
        }
        else if (to_slot != kFileTimesCap)
        {
            CopyKey(g_rows[to_slot].key, from);
            if (ctime_now != 0)
                g_rows[to_slot].times.creation = ctime_now;
            g_rows[to_slot].stamp = ++g_stamp;
        }
        return;
    }
    if (from_slot != kFileTimesCap)
    {
        if (to_slot != kFileTimesCap)
            g_rows[to_slot].in_use = false;
        CopyKey(g_rows[from_slot].key, to);
        if (ctime_now != 0)
            g_rows[from_slot].times.creation = ctime_now;
        g_rows[from_slot].stamp = ++g_stamp;
    }
    else if (to_slot != kFileTimesCap)
    {
        g_rows[to_slot].in_use = false;
    }
}

bool Get(const FileTimesKey& key, FileTimes* out)
{
    if (out == nullptr || !KeyWellFormed(key))
        return false;
    sync::SpinLockGuard guard(g_lock);
    const u32 slot = FindLocked(key);
    if (slot == kFileTimesCap)
        return false;
    *out = g_rows[slot].times;
    return true;
}

void Forget(const FileTimesKey& key)
{
    if (!KeyWellFormed(key))
        return;
    sync::SpinLockGuard guard(g_lock);
    const u32 slot = FindLocked(key);
    if (slot != kFileTimesCap)
        g_rows[slot].in_use = false;
}

u64 FatDateTimeToFiletime(u16 fat_date, u16 fat_time)
{
    if (fat_date == 0)
        return 0;
    const u32 year = 1980u + ((fat_date >> 9) & 0x7Fu);
    const u32 month = (fat_date >> 5) & 0x0Fu;
    const u32 day = fat_date & 0x1Fu;
    const u32 hour = (fat_time >> 11) & 0x1Fu;
    const u32 minute = (fat_time >> 5) & 0x3Fu;
    const u32 second = (fat_time & 0x1Fu) * 2u;
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59)
        return 0;
    // Days from 1601-01-01 to `year`-01-01 (proleptic Gregorian).
    const u64 y = year - 1601u;
    u64 days = y * 365u + y / 4u - y / 100u + y / 400u;
    static constexpr u16 kCumDays[12] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    days += kCumDays[month - 1];
    const bool leap = (year % 4u == 0 && year % 100u != 0) || year % 400u == 0;
    if (leap && month > 2)
        days += 1;
    days += day - 1u;
    const u64 secs = days * 86400ULL + hour * 3600ULL + minute * 60ULL + second;
    return secs * 10000000ULL;
}

void SelfTest()
{
    FileTimesKey a{};
    a.kind = 5;
    a.volume = 1;
    a.path[0] = '/';
    a.path[1] = 'A';
    FileTimesKey a_lower = a;
    a_lower.path[1] = 'a';
    const FileTimes base{100, 200, 300};
    if (!Set(a, FileTimes{kKeep, kKeep, 777}, base))
        core::Panic("fs/file_times", "self-test: set failed");
    FileTimes got{};
    if (!Get(a_lower, &got) || got.creation != 100 || got.last_access != 200 || got.last_write != 777)
        core::Panic("fs/file_times", "self-test: merge/case-insensitive lookup mismatch");
    if (!Set(a, FileTimes{555, kKeepAlt, kKeep}, base) || !Get(a, &got) || got.creation != 555 || got.last_write != 777)
        core::Panic("fs/file_times", "self-test: second merge mismatch");
    Forget(a);
    if (Get(a, &got))
        core::Panic("fs/file_times", "self-test: forget left a row");
    // 1980-01-01 00:00:00 -> 119600064000000000 (known constant).
    if (FatDateTimeToFiletime(static_cast<u16>((0u << 9) | (1u << 5) | 1u), 0) != 119600064000000000ULL)
        core::Panic("fs/file_times", "self-test: FAT date conversion");
    arch::SerialWrite("[fs/file_times] self-test OK\n");
}

} // namespace duetos::fs::file_times
