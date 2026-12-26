/*
 * DuetOS - high-memory boot probe: implementation. See high_memory_probe.h.
 *
 * Runs in its own kernel task and owns every address space and frame it
 * creates. Prints one `[high-memory-probe]` line per step and exactly one
 * verdict line, PASS or FAIL.
 */

#include "diag/high_memory_probe.h"

#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "sched/sched.h"

namespace duetos::diag
{

namespace
{

using arch::SerialWrite;
using arch::SerialWriteHex;

constexpr u32 kSpaces = 8;
constexpr u64 kProbeVa = 0x0000001000000000ULL;
constexpr u64 kWordsPerPage = mm::kPageSize / sizeof(u64);
constexpr u64 kStrideWords = 73;         // touches every part of the page without filling it
constexpr u64 kMaxPagesPerSpace = 65000; // below the region-ledger cap of one address space

struct Counts
{
    u64 committed;
    u64 high;
    u64 above_4g;
    u64 highest;
    u64 mismatched;
};

constinit u64 g_probe_mib = 0;

constexpr u64 Pattern(u64 page, u64 word)
{
    return (page << 20) ^ (word << 4) ^ 0x5AA5C33C0FF0E11EULL;
}

void Line(const char* name, u64 value)
{
    arch::SerialLineGuard guard;
    SerialWrite("[high-memory-probe] ");
    SerialWrite(name);
    SerialWrite("=");
    SerialWriteHex(value);
    SerialWrite("\n");
}

void Verdict(const char* fail, u64 value)
{
    arch::SerialLineGuard guard;
    if (fail == nullptr)
    {
        SerialWrite("[high-memory-probe] PASS\n");
        return;
    }
    SerialWrite("[high-memory-probe] FAIL ");
    SerialWrite(fail);
    SerialWrite(" value=");
    SerialWriteHex(value);
    SerialWrite("\n");
}

// Commit `pages` pages at kProbeVa of `as` and stamp each with its number.
bool Commit(mm::AddressSpace* as, u64 first_page, u64 pages, Counts* counts)
{
    for (u64 i = 0; i < pages; ++i)
    {
        const mm::PhysAddr frame = mm::AllocateUserFrame().value_or(mm::kNullFrame);
        if (frame == mm::kNullFrame)
        {
            return false;
        }
        if (!mm::AddressSpaceMapUserPage(as, kProbeVa + i * mm::kPageSize, frame,
                                         mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute))
        {
            mm::FreeFrame(frame);
            return false;
        }
        auto* words = static_cast<u64*>(mm::PhysToVirt(frame));
        for (u64 w = 0; w < kWordsPerPage; w += kStrideWords)
        {
            words[w] = Pattern(first_page + i, w);
        }
        ++counts->committed;
        counts->high += (frame >= mm::kDirectMapBytes) ? 1 : 0;
        counts->above_4g += (frame >= 4 * mm::kDirectMapBytes) ? 1 : 0;
        counts->highest = (frame > counts->highest) ? frame : counts->highest;
    }
    return true;
}

void Verify(mm::AddressSpace* as, u64 first_page, u64 pages, Counts* counts)
{
    for (u64 i = 0; i < pages; ++i)
    {
        const mm::PhysAddr frame = mm::AddressSpaceProbePte(as, kProbeVa + i * mm::kPageSize);
        if (frame == mm::kNullFrame)
        {
            ++counts->mismatched;
            continue;
        }
        const auto* words = static_cast<const u64*>(mm::PhysToVirt(frame));
        for (u64 w = 0; w < kWordsPerPage; w += kStrideWords)
        {
            if (words[w] != Pattern(first_page + i, w))
            {
                ++counts->mismatched;
                break;
            }
        }
    }
}

void ProbeTask(void*)
{
    const u64 pages = (g_probe_mib << 20) / mm::kPageSize / kSpaces;
    Line("ram-total-frames", mm::TotalFrames());
    Line("ram-installed-frames", mm::InstalledFrames());
    if (pages == 0 || pages > kMaxPagesPerSpace)
    {
        Verdict("size out of range, MiB", g_probe_mib);
        return;
    }
    if (!mm::FrameAllocatorTaskAccountingBegin())
    {
        Verdict("frame accounting window is taken", 0);
        return;
    }

    Counts counts{};
    mm::AddressSpace* spaces[kSpaces] = {};
    bool committed = true;
    for (u32 s = 0; committed && s < kSpaces; ++s)
    {
        auto as = mm::AddressSpaceCreate(mm::kFrameBudgetTrusted);
        committed = as.has_value();
        if (committed)
        {
            spaces[s] = as.value();
            committed = Commit(spaces[s], s * pages, pages, &counts);
        }
    }
    // Read back only after everything is committed, so that a page two owners
    // share shows the later owner's number.
    for (u32 s = 0; committed && s < kSpaces; ++s)
    {
        Verify(spaces[s], s * pages, pages, &counts);
    }
    for (mm::AddressSpace* as : spaces)
    {
        if (as != nullptr)
        {
            mm::AddressSpaceRelease(as);
        }
    }
    const mm::FrameTaskAccounting acct = mm::FrameAllocatorTaskAccountingEnd();

    Line("committed-pages", counts.committed);
    Line("high-pages", counts.high);
    Line("pages-above-4g", counts.above_4g);
    Line("highest-frame", counts.highest);
    Line("frames-allocated", acct.task_allocated);
    Line("frames-freed", acct.task_freed);
    Line("free-before", acct.free_frames_begin);
    Line("free-after", acct.free_frames_end);
    if (!committed)
    {
        Verdict("physical OOM after pages", counts.committed);
    }
    else if (counts.mismatched != 0)
    {
        Verdict("pages read back wrong", counts.mismatched);
    }
    else if (acct.task_allocated != acct.task_freed)
    {
        Verdict("frames not returned", acct.task_allocated - acct.task_freed);
    }
    else
    {
        Verdict(nullptr, 0);
    }
}

} // namespace

void HighMemoryProbeStartIfRequested()
{
    char value[8] = {};
    if (!core::CmdlineValue(core::FindBootCmdline(0), "high-memory-probe", value, sizeof(value)))
    {
        return;
    }
    u64 mib = 0;
    for (const char* p = value; *p >= '0' && *p <= '9'; ++p)
    {
        mib = mib * 10 + static_cast<u64>(*p - '0');
    }
    g_probe_mib = mib;
    if (!sched::SchedCreate(ProbeTask, nullptr, "high-memory-probe").created)
    {
        Verdict("could not start the probe task", 0);
    }
}

} // namespace duetos::diag
