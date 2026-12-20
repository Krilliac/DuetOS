// test_dir_snapshot.cpp — hosted unit test for the freestanding
// kernel directory-snapshot core (kernel/fs/dir_snapshot_core.h).

#include "host_test_helper.h"

#include "fs/dir_snapshot_core.h"

#include <cstdio>

using namespace duetos_host_test;
namespace fs = duetos::fs;
namespace fat32 = duetos::fs::fat32;

using duetos::i32;
using duetos::u32;
using duetos::u8;

namespace
{

void TestStripDiskPrefix()
{
    u32 vol = 999u;
    bool is_disk = true;

    EXPECT_STREQ(fs::StripDiskPrefix("/disk/0/bin", vol, is_disk), "bin");
    EXPECT_TRUE(is_disk);
    EXPECT_EQ(vol, 0u);

    EXPECT_STREQ(fs::StripDiskPrefix("/disk/12/", vol, is_disk), "");
    EXPECT_TRUE(is_disk);
    EXPECT_EQ(vol, 12u);

    EXPECT_STREQ(fs::StripDiskPrefix("/disk/3", vol, is_disk), "");
    EXPECT_TRUE(is_disk);
    EXPECT_EQ(vol, 3u);

    vol = 77u;
    EXPECT_STREQ(fs::StripDiskPrefix("/disk/", vol, is_disk), "/disk/");
    EXPECT_FALSE(is_disk);
    EXPECT_EQ(vol, 77u);

    EXPECT_STREQ(fs::StripDiskPrefix("/disk/0abc", vol, is_disk), "/disk/0abc");
    EXPECT_FALSE(is_disk);

    EXPECT_STREQ(fs::StripDiskPrefix("/etc/passwd", vol, is_disk), "/etc/passwd");
    EXPECT_FALSE(is_disk);

    EXPECT_EQ(fs::StripDiskPrefix(nullptr, vol, is_disk), nullptr);
    EXPECT_FALSE(is_disk);
}

void TestRamfsResolveAndPopulate()
{
    static constexpr u8 kCfgPayload[] = {'a', '=', '1'};
    static constexpr u8 kHelloPayload[] = {'h', 'e', 'l', 'l', 'o'};
    const fs::RamfsNode cfg_node{"cfg", fs::RamfsNodeType::kFile, nullptr, kCfgPayload, sizeof(kCfgPayload)};
    const fs::RamfsNode* const etc_children[] = {&cfg_node, nullptr};
    const fs::RamfsNode etc_node{"etc", fs::RamfsNodeType::kDir, etc_children, nullptr, 0};
    const fs::RamfsNode hello_node{"hello", fs::RamfsNodeType::kFile, nullptr, kHelloPayload, sizeof(kHelloPayload)};
    const fs::RamfsNode* const root_children[] = {&etc_node, &hello_node, nullptr};
    const fs::RamfsNode root_node{"", fs::RamfsNodeType::kDir, root_children, nullptr, 0};

    EXPECT_EQ(fs::RamfsResolvePath(&root_node, ""), &root_node);
    EXPECT_EQ(fs::RamfsResolvePath(&root_node, "/"), &root_node);
    EXPECT_EQ(fs::RamfsResolvePath(&root_node, "/etc"), &etc_node);
    EXPECT_EQ(fs::RamfsResolvePath(&root_node, "etc/"), &etc_node);
    EXPECT_EQ(fs::RamfsResolvePath(&root_node, "/etc/cfg"), &cfg_node);
    EXPECT_EQ(fs::RamfsResolvePath(&root_node, "/missing"), nullptr);
    EXPECT_EQ(fs::RamfsResolvePath(nullptr, "/"), nullptr);

    fat32::DirEntry entries[4]{};
    u32 count = 0u;
    EXPECT_TRUE(fs::PopulateRamfsEntries(&root_node, entries, 4u, count));
    EXPECT_EQ(count, 2u);
    EXPECT_STREQ(entries[0].name, "etc");
    EXPECT_EQ(entries[0].attributes, static_cast<u8>(0x10u));
    EXPECT_STREQ(entries[1].name, "hello");
    EXPECT_EQ(entries[1].attributes, static_cast<u8>(0x20u));
    EXPECT_EQ(entries[1].size_bytes, 5u);

    EXPECT_FALSE(fs::PopulateRamfsEntries(&cfg_node, entries, 4u, count));
    EXPECT_FALSE(fs::PopulateRamfsEntries(&root_node, entries, 0u, count));
    EXPECT_FALSE(fs::PopulateRamfsEntries(&root_node, nullptr, 4u, count));
}

void TestSnapshotSlotLifecycle()
{
    constexpr u32 kCap = 4u;
    fs::DirSnapshotSlot slots[kCap]{};

    const i32 s0 = fs::DirSnapshotSlotReserve(slots, kCap);
    const i32 s1 = fs::DirSnapshotSlotReserve(slots, kCap);
    const i32 s2 = fs::DirSnapshotSlotReserve(slots, kCap);
    const i32 s3 = fs::DirSnapshotSlotReserve(slots, kCap);
    EXPECT_EQ(s0, 0);
    EXPECT_EQ(s1, 1);
    EXPECT_EQ(s2, 2);
    EXPECT_EQ(s3, 3);
    EXPECT_EQ(fs::DirSnapshotSlotReserve(slots, kCap), -1);

    // Abort releases an unpublished reservation without touching published slots.
    fs::DirSnapshotSlotAbort(slots, kCap, static_cast<u32>(s1));
    EXPECT_EQ(fs::DirSnapshotSlotReserve(slots, kCap), 1);

    fat32::DirEntry backing[2]{};
    std::memcpy(backing[0].name, "alpha", 6);
    backing[0].attributes = 0x20u;
    backing[0].size_bytes = 42u;
    std::memcpy(backing[1].name, "beta", 5);
    backing[1].attributes = 0x10u;
    backing[1].size_bytes = 0u;

    fs::DirSnapshotSlotPublish(slots, kCap, 0u, backing, 2u, "/disk/0");
    EXPECT_STREQ(slots[0].path, "/disk/0");

    // Abort must be a no-op once entries are published.
    fs::DirSnapshotSlotAbort(slots, kCap, 0u);
    EXPECT_TRUE(slots[0].in_use);

    fs::DirSnapshotEntry out{};
    u32 expected_idx = 99u;
    void* entries_tok = nullptr;
    EXPECT_EQ(fs::DirSnapshotSlotPeek(slots, kCap, 0u, &out, &expected_idx, &entries_tok), 1);
    EXPECT_STREQ(out.name, "alpha");
    EXPECT_EQ(out.attributes, 0x20u);
    EXPECT_EQ(out.size_bytes, 42u);
    EXPECT_EQ(expected_idx, 0u);
    EXPECT_EQ(entries_tok, static_cast<void*>(backing));

    // Stale CommitAdvance (wrong index or wrong backing token) must fail cleanly.
    EXPECT_FALSE(fs::DirSnapshotSlotCommitAdvance(slots, kCap, 0u, 1u, entries_tok));
    EXPECT_FALSE(fs::DirSnapshotSlotCommitAdvance(slots, kCap, 0u, 0u, &out));
    EXPECT_TRUE(fs::DirSnapshotSlotCommitAdvance(slots, kCap, 0u, expected_idx, entries_tok));

    EXPECT_EQ(fs::DirSnapshotSlotNext(slots, kCap, 0u, &out), 1);
    EXPECT_STREQ(out.name, "beta");
    EXPECT_EQ(out.attributes, 0x10u);

    // EOF returns 0, Rewind resets cursor back to 0.
    EXPECT_EQ(fs::DirSnapshotSlotNext(slots, kCap, 0u, &out), 0);
    EXPECT_EQ(fs::DirSnapshotSlotRewind(slots, kCap, 0u), 0);
    EXPECT_EQ(fs::DirSnapshotSlotNext(slots, kCap, 0u, &out), 1);
    EXPECT_STREQ(out.name, "alpha");

    // Concurrent-close contract: Detach clears the slot so later operations fail.
    EXPECT_EQ(fs::DirSnapshotSlotDetach(slots, kCap, 0u), static_cast<void*>(backing));
    EXPECT_FALSE(slots[0].in_use);
    EXPECT_EQ(fs::DirSnapshotSlotDetach(slots, kCap, 0u), nullptr);
    EXPECT_EQ(fs::DirSnapshotSlotNext(slots, kCap, 0u, &out), -1);
    EXPECT_EQ(fs::DirSnapshotSlotRewind(slots, kCap, 0u), -1);
    EXPECT_FALSE(fs::DirSnapshotSlotCommitAdvance(slots, kCap, 0u, 1u, entries_tok));
}

// Fake capacity-bounded backend: a directory of `total` entries named
// "e<index>", filled like every real backend (at most `cap`, in order).
struct FakeDir
{
    u32 total = 0;
    u32 fills = 0;
    u32 live_buffers = 0;
    bool fail = false;
};

void TestCollectGrowsUntilComplete()
{
    auto collect = [](FakeDir& dir, fat32::DirEntry*& out, u32& count)
    {
        return fs::DirSnapshotCollect(
            [&dir](u32 cap, fat32::DirEntry*& entries, u32& n) -> duetos::i64
            {
                ++dir.fills;
                if (dir.fail)
                    return -1;
                entries = new fat32::DirEntry[cap]{};
                ++dir.live_buffers;
                n = (dir.total < cap) ? dir.total : cap;
                for (u32 i = 0; i < n; ++i)
                    std::snprintf(entries[i].name, sizeof(entries[i].name), "e%u", static_cast<unsigned>(i));
                return 0;
            },
            [&dir](fat32::DirEntry* entries)
            {
                if (entries != nullptr)
                    --dir.live_buffers;
                delete[] entries;
            },
            out, count);
    };

    // B43: a 300-entry directory lists all 300 entries, the last one included.
    {
        FakeDir dir{300u};
        fat32::DirEntry* out = nullptr;
        u32 count = 0;
        EXPECT_EQ(collect(dir, out, count), fs::kDirSnapshotOk);
        EXPECT_EQ(count, 300u);
        EXPECT_TRUE(out != nullptr);
        if (out != nullptr && count == 300u)
        {
            EXPECT_STREQ(out[255].name, "e255");
            EXPECT_STREQ(out[256].name, "e256");
            EXPECT_STREQ(out[299].name, "e299");
        }
        EXPECT_EQ(dir.live_buffers, 1u);
        delete[] out;
    }
    // A small directory takes one fill.
    {
        FakeDir dir{3u};
        fat32::DirEntry* out = nullptr;
        u32 count = 0;
        EXPECT_EQ(collect(dir, out, count), fs::kDirSnapshotOk);
        EXPECT_EQ(count, 3u);
        EXPECT_EQ(dir.fills, 1u);
        delete[] out;
    }
    // Exactly the initial capacity: the full buffer may hide more, so it
    // re-reads once and then knows the listing is complete.
    {
        FakeDir dir{fs::kDirSnapshotInitialCap};
        fat32::DirEntry* out = nullptr;
        u32 count = 0;
        EXPECT_EQ(collect(dir, out, count), fs::kDirSnapshotOk);
        EXPECT_EQ(count, fs::kDirSnapshotInitialCap);
        EXPECT_EQ(dir.fills, 2u);
        delete[] out;
    }
    // The largest directory a snapshot holds lists in full.
    {
        FakeDir dir{fs::kDirSnapshotEntryMax};
        fat32::DirEntry* out = nullptr;
        u32 count = 0;
        EXPECT_EQ(collect(dir, out, count), fs::kDirSnapshotOk);
        EXPECT_EQ(count, fs::kDirSnapshotEntryMax);
        EXPECT_EQ(dir.live_buffers, 1u);
        delete[] out;
    }
    // One entry more is refused, not truncated, and nothing leaks.
    {
        FakeDir dir{fs::kDirSnapshotEntryMax + 1u};
        fat32::DirEntry* out = nullptr;
        u32 count = 77u;
        EXPECT_EQ(collect(dir, out, count), fs::kDirSnapshotOverflow);
        EXPECT_TRUE(out == nullptr);
        EXPECT_EQ(count, 0u);
        EXPECT_EQ(dir.live_buffers, 0u);
    }
    // A backend failure is a failure.
    {
        FakeDir dir{10u};
        dir.fail = true;
        fat32::DirEntry* out = nullptr;
        u32 count = 0;
        EXPECT_EQ(collect(dir, out, count), fs::kDirSnapshotFailed);
        EXPECT_TRUE(out == nullptr);
    }
    // A fill claiming more entries than its capacity is rejected and freed.
    {
        u32 live = 0;
        fat32::DirEntry* out = nullptr;
        u32 count = 0;
        const duetos::i64 rc = fs::DirSnapshotCollect(
            [&live](u32 cap, fat32::DirEntry*& entries, u32& n) -> duetos::i64
            {
                entries = new fat32::DirEntry[cap]{};
                ++live;
                n = cap + 1u;
                return 0;
            },
            [&live](fat32::DirEntry* entries)
            {
                if (entries != nullptr)
                    --live;
                delete[] entries;
            },
            out, count);
        EXPECT_EQ(rc, fs::kDirSnapshotFailed);
        EXPECT_EQ(live, 0u);
    }
}


// ---- Windowed (cursor-backed) listings ----

constexpr u32 kFakeTotal = 5000;
constexpr u32 kFakeWindow = 256;

// A fake backend of kFakeTotal records: window(start) = records [start, start+256).
// Returns a new[] buffer whose entries carry their record index in size_bytes.
fat32::DirEntry* FakeWindow(duetos::u64 start, u32& count, duetos::u64& next, bool& more)
{
    auto* buf = new fat32::DirEntry[kFakeWindow]();
    count = 0;
    duetos::u64 i = start;
    for (; i < kFakeTotal && count < kFakeWindow; ++i)
    {
        buf[count].name[0] = 'f';
        buf[count].name[1] = '\0';
        buf[count].size_bytes = static_cast<u32>(i);
        ++count;
    }
    next = i;
    more = i < kFakeTotal;
    return buf;
}

// Drives Peek/refill/Install/CommitAdvance exactly as DirSnapshotPeek does,
// minus the lock. Returns Peek's final result; `*refills` counts installs.
duetos::i32 PeekWithRefill(fs::DirSnapshotSlot* slots, u32 slot, fs::DirSnapshotEntry* out, u32* idx, void** tok,
                           u32* refills)
{
    for (u32 attempt = 0; attempt < 4; ++attempt)
    {
        const duetos::i32 rc = fs::DirSnapshotSlotPeek(slots, 2, slot, out, idx, tok);
        if (rc != fs::kDirSnapshotPeekRefill)
            return rc;
        const fs::DirSnapshotSlot& dh = slots[slot];
        u32 count = 0;
        duetos::u64 next = 0;
        bool more = false;
        fat32::DirEntry* win = FakeWindow(dh.cursor_next, count, next, more);
        bool installed = false;
        void* old = fs::DirSnapshotSlotInstallWindow(slots, 2, slot, dh.epoch, dh.entries, dh.cursor_next, win, count,
                                                     next, more, &installed);
        delete[] static_cast<fat32::DirEntry*>(old);
        if (installed)
            ++*refills;
        else
            delete[] win;
    }
    return -1;
}

void TestWindowedListingSeesEverything()
{
    fs::DirSnapshotSlot slots[2] = {};
    const duetos::i32 slot = fs::DirSnapshotSlotReserve(slots, 2);
    EXPECT_EQ(slot, 0);
    u32 count = 0;
    duetos::u64 next = 0;
    bool more = false;
    fat32::DirEntry* first = FakeWindow(0, count, next, more);
    EXPECT_TRUE(fs::DirSnapshotSlotPublishWindow(slots, 2, 0, first, count, "/big", 0, 7, 0, 0, next, more));

    u32 refills = 0;
    u32 seen = 0;
    bool in_order = true;
    for (;;)
    {
        fs::DirSnapshotEntry e{};
        u32 idx = 0;
        void* tok = nullptr;
        const duetos::i32 rc = PeekWithRefill(slots, 0, &e, &idx, &tok, &refills);
        if (rc != 1)
        {
            EXPECT_EQ(rc, 0);
            break;
        }
        in_order = in_order && e.size_bytes == seen;
        EXPECT_TRUE(fs::DirSnapshotSlotCommitAdvance(slots, 2, 0, idx, tok));
        ++seen;
    }
    EXPECT_EQ(seen, kFakeTotal);
    EXPECT_TRUE(in_order);
    EXPECT_EQ(refills, (kFakeTotal + kFakeWindow - 1) / kFakeWindow - 1);
    delete[] static_cast<fat32::DirEntry*>(fs::DirSnapshotSlotDetach(slots, 2, 0));
}

void TestWindowRewindRestartsAtRecordZero()
{
    fs::DirSnapshotSlot slots[2] = {};
    EXPECT_EQ(fs::DirSnapshotSlotReserve(slots, 2), 0);
    u32 count = 0;
    duetos::u64 next = 0;
    bool more = false;
    fat32::DirEntry* first = FakeWindow(0, count, next, more);
    EXPECT_TRUE(fs::DirSnapshotSlotPublishWindow(slots, 2, 0, first, count, "/big", 0, 7, 0, 0, next, more));
    u32 refills = 0;
    // Consume into window 3 (record 700).
    for (u32 i = 0; i < 700; ++i)
    {
        fs::DirSnapshotEntry e{};
        u32 idx = 0;
        void* tok = nullptr;
        EXPECT_EQ(PeekWithRefill(slots, 0, &e, &idx, &tok, &refills), 1);
        EXPECT_EQ(e.size_bytes, i);
        EXPECT_TRUE(fs::DirSnapshotSlotCommitAdvance(slots, 2, 0, idx, tok));
    }
    EXPECT_EQ(fs::DirSnapshotSlotRewind(slots, 2, 0), 0);
    fs::DirSnapshotEntry e{};
    u32 idx = 0;
    void* tok = nullptr;
    EXPECT_EQ(PeekWithRefill(slots, 0, &e, &idx, &tok, &refills), 1);
    EXPECT_EQ(e.size_bytes, 0u);
    // Rewind on the first window just resets the index.
    EXPECT_EQ(fs::DirSnapshotSlotRewind(slots, 2, 0), 0);
    EXPECT_EQ(PeekWithRefill(slots, 0, &e, &idx, &tok, &refills), 1);
    EXPECT_EQ(e.size_bytes, 0u);
    delete[] static_cast<fat32::DirEntry*>(fs::DirSnapshotSlotDetach(slots, 2, 0));
}

void TestStaleRefillNeverInstalls()
{
    fs::DirSnapshotSlot slots[2] = {};
    EXPECT_EQ(fs::DirSnapshotSlotReserve(slots, 2), 0);
    u32 count = 0;
    duetos::u64 next = 0;
    bool more = false;
    fat32::DirEntry* first = FakeWindow(0, count, next, more);
    EXPECT_TRUE(fs::DirSnapshotSlotPublishWindow(slots, 2, 0, first, count, "/a", 0, 7, 0, 0, next, more));
    slots[0].next_index = slots[0].entry_count; // drained: a refill is due
    const duetos::u64 epoch = slots[0].epoch;
    void* const token = slots[0].entries;
    const duetos::u64 start = slots[0].cursor_next;

    // The refill was prepared against this incarnation; the handle is then
    // closed and reopened (the allocator may hand back the same pointer, which
    // the test forces by reusing the buffer).
    delete[] static_cast<fat32::DirEntry*>(fs::DirSnapshotSlotDetach(slots, 2, 0));
    EXPECT_EQ(fs::DirSnapshotSlotReserve(slots, 2), 0);
    auto* reused = new fat32::DirEntry[kFakeWindow]();
    EXPECT_TRUE(fs::DirSnapshotSlotPublishWindow(slots, 2, 0, reused, kFakeWindow, "/b", 0, 7, 0, 0, start, true));
    slots[0].next_index = slots[0].entry_count;
    slots[0].entries = token; // pointer-equal "reopen": only the epoch tells them apart
    u32 c2 = 0;
    duetos::u64 n2 = 0;
    bool m2 = false;
    fat32::DirEntry* win = FakeWindow(start, c2, n2, m2);
    bool installed = true;
    void* old = fs::DirSnapshotSlotInstallWindow(slots, 2, 0, epoch, token, start, win, c2, n2, m2, &installed);
    EXPECT_FALSE(installed);
    EXPECT_EQ(old, nullptr);
    delete[] win;
    slots[0].entries = reused;
    delete[] static_cast<fat32::DirEntry*>(fs::DirSnapshotSlotDetach(slots, 2, 0));

    // A wrong cursor (another refill got in first) is refused too.
    EXPECT_EQ(fs::DirSnapshotSlotReserve(slots, 2), 0);
    first = FakeWindow(0, count, next, more);
    EXPECT_TRUE(fs::DirSnapshotSlotPublishWindow(slots, 2, 0, first, count, "/a", 0, 7, 0, 0, next, more));
    slots[0].next_index = slots[0].entry_count;
    win = FakeWindow(next, c2, n2, m2);
    old = fs::DirSnapshotSlotInstallWindow(slots, 2, 0, slots[0].epoch, slots[0].entries, next + 1, win, c2, n2, m2,
                                           &installed);
    EXPECT_FALSE(installed);
    delete[] win;
    // Not drained: refused.
    slots[0].next_index = 0;
    win = FakeWindow(next, c2, n2, m2);
    old = fs::DirSnapshotSlotInstallWindow(slots, 2, 0, slots[0].epoch, slots[0].entries, next, win, c2, n2, m2,
                                           &installed);
    EXPECT_FALSE(installed);
    delete[] win;
    delete[] static_cast<fat32::DirEntry*>(fs::DirSnapshotSlotDetach(slots, 2, 0));
}
} // namespace

int main()
{
    TestStripDiskPrefix();
    TestRamfsResolveAndPopulate();
    TestSnapshotSlotLifecycle();
    TestCollectGrowsUntilComplete();
    TestWindowedListingSeesEverything();
    TestWindowRewindRestartsAtRecordZero();
    TestStaleRefillNeverInstalls();
    return finish_main("dir_snapshot");
}
