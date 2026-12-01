/*
 * Boot self-test for the Win32 multi-heap allocator (T5-02).
 *
 * Exercises first-fit placement, aligned splits and free-list reuse in a
 * small byte-array model. The production allocator accesses user pages
 * through address-space transactions.
 */

#include "subsystems/win32/heap_selftest.h"

#include "arch/x86_64/serial.h"
#include "subsystems/win32/heap.h"

namespace duetos::subsystems::win32
{

namespace
{

constexpr u64 kHdrSize = 16;
constexpr u64 kHeapBytes = 4096;

// Stand-in heap memory + header poke/peek helpers. We model the
// 16-byte block header as { size, next } at byte offsets 0 / 8.
static u8 g_heap_buf[kHeapBytes];
static u64 g_free_head;

void HeapPoke(u64 off, u64 v)
{
    for (u64 b = 0; b < 8; ++b)
        g_heap_buf[off + b] = static_cast<u8>((v >> (b * 8)) & 0xFF);
}

u64 HeapPeek(u64 off)
{
    u64 v = 0;
    for (u64 b = 0; b < 8; ++b)
        v |= static_cast<u64>(g_heap_buf[off + b]) << (b * 8);
    return v;
}

// Model offsets relative to the start of g_heap_buf.
u64 MiniAlloc(u64 size)
{
    if (g_free_head == ~u64(0))
        return 0;
    if (size == 0)
        size = 1;
    u64 payload = size < kHdrSize ? kHdrSize : size;
    constexpr u64 mask = ::duetos::win32::kWin32HeapAlignment - 1;
    if (payload > kHeapBytes - kHdrSize)
        return 0;
    payload = (payload + mask) & ~mask;
    const u64 needed = payload + kHdrSize;

    u64 prev = ~u64(0);
    u64 cur = g_free_head;
    while (cur != ~u64(0))
    {
        const u64 block_size = HeapPeek(cur + 0);
        const u64 block_next = HeapPeek(cur + 8);
        if (block_size >= needed)
        {
            const u64 leftover = block_size - needed;
            if (leftover >= kHdrSize + 16)
            {
                const u64 split = cur + needed;
                HeapPoke(split + 0, leftover);
                HeapPoke(split + 8, block_next);
                HeapPoke(cur + 0, needed);
                if (prev == ~u64(0))
                    g_free_head = split;
                else
                    HeapPoke(prev + 8, split);
            }
            else
            {
                if (prev == ~u64(0))
                    g_free_head = block_next;
                else
                    HeapPoke(prev + 8, block_next);
            }
            return cur + kHdrSize;
        }
        prev = cur;
        cur = block_next;
    }
    return 0;
}

void MiniFree(u64 user_ptr)
{
    if (user_ptr == 0)
        return;
    const u64 hdr = user_ptr - kHdrSize;
    HeapPoke(hdr + 8, g_free_head);
    g_free_head = hdr;
}

void SeedHeap()
{
    for (u64 i = 0; i < kHeapBytes; ++i)
        g_heap_buf[i] = 0;
    HeapPoke(0, kHeapBytes);
    HeapPoke(8, ~u64(0)); // sentinel for "no next" (we use ~0 instead of 0 here)
    g_free_head = 0;
}

} // namespace

void Win32HeapSelfTest()
{
    SeedHeap();

    if (MiniAlloc(17) != kHdrSize || MiniAlloc(1) != kHdrSize + 32 + kHdrSize)
    {
        arch::SerialWrite("[selftest:w32-heap] FAIL split alignment\n");
        return;
    }
    SeedHeap();

    // 1. Single alloc + free + re-alloc returns the same address
    //    (LIFO on a single-block heap).
    const u64 a = MiniAlloc(64);
    if (a == 0)
    {
        arch::SerialWrite("[selftest:w32-heap] FAIL first alloc\n");
        return;
    }
    MiniFree(a);
    const u64 b = MiniAlloc(64);
    if (b != a)
    {
        arch::SerialWrite("[selftest:w32-heap] FAIL realloc address drift\n");
        return;
    }

    // 2. Two allocs return distinct, non-overlapping addresses.
    const u64 c = MiniAlloc(128);
    if (c == 0 || c == b)
    {
        arch::SerialWrite("[selftest:w32-heap] FAIL second alloc\n");
        return;
    }

    // 3. Sized writes don't overlap. Stamp a sentinel into block c
    //    and confirm block b's bytes are unaffected.
    auto* bp = &g_heap_buf[b];
    auto* cp = &g_heap_buf[c];
    for (int i = 0; i < 64; ++i)
        bp[i] = 0xAA;
    for (int i = 0; i < 128; ++i)
        cp[i] = 0xBB;
    for (int i = 0; i < 64; ++i)
    {
        if (bp[i] != 0xAA)
        {
            arch::SerialWrite("[selftest:w32-heap] FAIL block isolation\n");
            return;
        }
    }

    // 4. Free both, re-alloc in opposite order — must succeed.
    MiniFree(b);
    MiniFree(c);
    const u64 d = MiniAlloc(128);
    const u64 e = MiniAlloc(64);
    if (d == 0 || e == 0)
    {
        arch::SerialWrite("[selftest:w32-heap] FAIL repeated alloc\n");
        return;
    }

    // 5. Out-of-memory: keep allocating until we exhaust the heap
    //    and verify the next call returns 0.
    SeedHeap();
    for (int i = 0; i < 1000; ++i)
    {
        if (MiniAlloc(256) == 0)
        {
            arch::SerialWrite("[selftest:w32-heap] ok; alloc/free/isolation/oom\n");
            return;
        }
    }
    arch::SerialWrite("[selftest:w32-heap] FAIL never exhausted\n");
}

} // namespace duetos::subsystems::win32
