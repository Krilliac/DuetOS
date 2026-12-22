#pragma once

#include "util/types.h"

/*
 * DuetOS - per-task wake-up rate between two scheduler snapshots.
 *
 * The heartbeat feeds every task's cumulative wake count in once per beat and
 * logs the busiest tasks. On an idle machine each wake is a poller that ended
 * a core's sleep, so this line is how a poller regression shows up.
 *
 * Pure and host-tested (tests/host/test_wake_rate.cpp). Not thread-safe: one
 * owner (the heartbeat thread). `Feed` neither allocates nor blocks, so it may
 * run from the SchedEnumerate callback under the scheduler lock.
 */

namespace duetos::diag::wake_rate
{

inline constexpr u32 kMaxTasks = 256;
inline constexpr u32 kNameBytes = 24;
inline constexpr u32 kTopTasks = 16;

struct Row
{
    u64 id;
    u64 total; // cumulative wakes at the last Feed
    u64 delta; // wakes between the last two passes
    char name[kNameBytes];
    bool seen; // fed during the current pass
};

struct Table
{
    Row rows[kMaxTasks];
    u32 count;
    u32 dropped; // tasks that did not fit this pass
};

inline void Begin(Table& t)
{
    for (u32 i = 0; i < t.count; ++i)
        t.rows[i].seen = false;
    t.dropped = 0;
}

inline void Feed(Table& t, u64 id, const char* name, u64 total)
{
    for (u32 i = 0; i < t.count; ++i)
    {
        Row& r = t.rows[i];
        if (r.id != id)
            continue;
        r.delta = (total >= r.total) ? total - r.total : 0;
        r.total = total;
        r.seen = true;
        return;
    }
    if (t.count == kMaxTasks)
    {
        ++t.dropped;
        return;
    }
    Row& r = t.rows[t.count++];
    r.id = id;
    r.total = total;
    // First sight: there is no earlier sample to subtract, so no rate yet.
    r.delta = 0;
    u32 n = 0;
    for (; name != nullptr && name[n] != 0 && n + 1 < kNameBytes; ++n)
        r.name[n] = name[n];
    r.name[n] = 0;
    r.seen = true;
}

/// Forget tasks that were not fed this pass and return the summed delta.
inline u64 End(Table& t)
{
    u64 sum = 0;
    u32 kept = 0;
    for (u32 i = 0; i < t.count; ++i)
    {
        if (!t.rows[i].seen)
            continue;
        sum += t.rows[i].delta;
        if (kept != i)
            t.rows[kept] = t.rows[i];
        ++kept;
    }
    t.count = kept;
    return sum;
}

/// Write "name=delta name=delta ..." for the busiest tasks, most wakes first,
/// always NUL-terminated and never cutting an entry in half.
inline void FormatTop(const Table& t, char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return;
    out[0] = 0;
    u32 used = 0;
    u32 picked[kTopTasks] = {};
    for (u32 k = 0; k < kTopTasks; ++k)
    {
        u32 best = kMaxTasks;
        for (u32 i = 0; i < t.count; ++i)
        {
            bool taken = false;
            for (u32 p = 0; p < k; ++p)
                taken = taken || picked[p] == i;
            if (!taken && t.rows[i].delta != 0 && (best == kMaxTasks || t.rows[i].delta > t.rows[best].delta))
                best = i;
        }
        if (best == kMaxTasks)
            return;
        picked[k] = best;

        char digits[20];
        u32 nd = 0;
        for (u64 v = t.rows[best].delta; v != 0; v /= 10)
            digits[nd++] = static_cast<char>('0' + v % 10);
        u32 name_len = 0;
        while (t.rows[best].name[name_len] != 0)
            ++name_len;
        const u32 need = (used != 0 ? 1u : 0u) + name_len + 1u + nd;
        if (used + need + 1u > cap)
            return;
        if (used != 0)
            out[used++] = ' ';
        for (u32 i = 0; i < name_len; ++i)
            out[used++] = t.rows[best].name[i];
        out[used++] = '=';
        while (nd != 0)
            out[used++] = digits[--nd];
        out[used] = 0;
    }
}

} // namespace duetos::diag::wake_rate
