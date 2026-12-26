#include "subsystems/win32/heap.h"

#include "arch/x86_64/serial.h"
#include "loader/loader_trace.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/win32/custom.h"

namespace duetos::win32
{

namespace
{

// Header layout for every block, free or allocated. The header is stored in
// user-writable memory, so every field is hostile input when read back.
struct BlockHeader
{
    u64 size;
    u64 next;
};

constexpr u64 kHeaderSize = sizeof(BlockHeader);
constexpr u64 kAlignmentMask = kWin32HeapAlignment - 1;
static_assert(kHeaderSize == kWin32HeapAlignment);
static_assert(kWin32HeapVa + kWin32MaxDefaultHeapPages * duetos::mm::kPageSize <=
              duetos::core::Process::kWin32ExtraHeapArenaBase);

constexpr bool IsHeapAligned(u64 value)
{
    return (value & kAlignmentMask) == 0;
}

constexpr u64 kMinBlockSize = kHeaderSize + kWin32HeapAlignment;
constexpr u64 kReallocCopyChunk = 256;

// Process::win32_heap_lock is a sleeping mutex because all heap operations
// enter the address-space transaction API, which may itself sleep. Lock order:
//
//   Process::win32_heap_lock
//     -> AddressSpace::mutation_lock
//       -> AddressSpace::regions_lock
//
// No heap path may hold a spinlock while acquiring either mutex or while
// allocating/freeing frames. The heap mutex is process-owned and covers the
// default metadata, every extra_heaps[] row, and every in-band free-list
// traversal or mutation.
class HeapLockGuard
{
  public:
    explicit HeapLockGuard(duetos::core::Process& process) : m_process(process)
    {
        duetos::sched::MutexLock(&m_process.win32_heap_lock);
    }

    ~HeapLockGuard() { duetos::sched::MutexUnlock(&m_process.win32_heap_lock); }

    HeapLockGuard(const HeapLockGuard&) = delete;
    HeapLockGuard& operator=(const HeapLockGuard&) = delete;

  private:
    duetos::core::Process& m_process;
};

// A pointer to the kernel-owned head is useful only inside a heap-lock critical
// section. Unlike the public Win32HeapBinding receipt, HeapView never escapes
// this translation unit or the lock that protects the pointed-to metadata.
struct HeapView
{
    u64 base_va;
    u64 pages;
    u64* free_head;
};

struct HeapFreeNotice
{
    u64 user_ptr;
    u64 payload_size;
    bool valid;
};

struct HeapReallocOutcome
{
    u64 result;
    HeapFreeNotice notice;
};

bool TryHeapEnd(const HeapView& view, u64* end_out)
{
    if (end_out == nullptr || view.base_va == 0 || view.pages == 0 || view.free_head == nullptr ||
        view.pages > (~u64{0} - view.base_va) / duetos::mm::kPageSize)
    {
        return false;
    }
    *end_out = view.base_va + view.pages * duetos::mm::kPageSize;
    return *end_out > view.base_va;
}

bool IsHeaderVaInHeap(const HeapView& view, u64 heap_end, u64 header_va)
{
    return header_va >= view.base_va && header_va <= heap_end - kHeaderSize && IsHeapAligned(header_va);
}

bool IsFreeLinkInHeap(const HeapView& view, u64 heap_end, u64 link)
{
    return link == 0 || IsHeaderVaInHeap(view, heap_end, link);
}

bool ReadHeapU64(duetos::core::Process* proc, u64 user_va, u64* value_out)
{
    if (proc == nullptr || proc->as == nullptr || value_out == nullptr)
        return false;
    *value_out = 0;
    return duetos::mm::AddressSpaceReadUserMemory(proc->as, user_va, value_out, sizeof(*value_out));
}

bool WriteHeapU64(duetos::core::Process* proc, u64 user_va, u64 value)
{
    return proc != nullptr && proc->as != nullptr &&
           duetos::mm::AddressSpaceWriteUserMemory(proc->as, user_va, &value, sizeof(value));
}

// Requires proc->win32_heap_lock. Enforces in-arena bounds, 16-byte alignment,
// valid block extent, and strictly ascending non-overlapping next links.
bool ReadAndValidateFreeNodeLocked(duetos::core::Process* proc, const HeapView& view, u64 heap_end, u64 node_va,
                                   u64* size_out, u64* next_out)
{
    if (!IsHeaderVaInHeap(view, heap_end, node_va))
        return false;
    u64 node_size = 0;
    u64 node_next = 0;
    if (!ReadHeapU64(proc, node_va, &node_size) || !ReadHeapU64(proc, node_va + sizeof(u64), &node_next))
        return false;
    if (node_size < kMinBlockSize || node_size > heap_end - node_va || !IsHeapAligned(node_size) ||
        !IsFreeLinkInHeap(view, heap_end, node_next) ||
        (node_next != 0 && (node_next <= node_va || node_next - node_va < node_size)))
    {
        return false;
    }
    *size_out = node_size;
    *next_out = node_next;
    return true;
}

bool RoundRequestToBlockSize(u64 requested, u64* block_size_out)
{
    if (block_size_out == nullptr)
        return false;
    // Align payloads to 16 bytes (MEMORY_ALLOCATION_ALIGNMENT) so every
    // user pointer is naturally aligned for SSE/XMM operations.
    u64 payload = requested < kHeaderSize ? kHeaderSize : requested;
    if (payload > ~u64{0} - kAlignmentMask)
        return false;
    payload = (payload + kAlignmentMask) & ~kAlignmentMask;
    if (payload > ~u64{0} - kHeaderSize)
        return false;
    *block_size_out = payload + kHeaderSize;
    return true;
}

// Requires proc->win32_heap_lock.
bool ResolveDefaultViewLocked(duetos::core::Process* proc, HeapView* view_out)
{
    if (proc == nullptr || view_out == nullptr || proc->heap_base == 0 || proc->heap_pages == 0)
        return false;
    HeapView view{proc->heap_base, proc->heap_pages, &proc->heap_free_head};
    u64 heap_end = 0;
    if (!TryHeapEnd(view, &heap_end))
        return false;
    *view_out = view;
    return true;
}

// Requires proc->win32_heap_lock. The default arena can grow between
// handle resolution and use. Extra heaps have fixed, recyclable extents.
bool ResolveBindingLocked(duetos::core::Process* proc, const Win32HeapBinding& binding, HeapView* view_out)
{
    if (proc == nullptr || view_out == nullptr)
        return false;

    if (binding.slot == kWin32DefaultHeapBindingSlot)
    {
        if (binding.base_va != proc->heap_base || binding.generation != 1)
            return false;
        return ResolveDefaultViewLocked(proc, view_out);
    }

    using duetos::core::Process;
    if (binding.slot >= Process::kWin32ExtraHeapCap)
        return false;
    Process::Win32ExtraHeap& row = proc->extra_heaps[binding.slot];
    if (!row.in_use || row.base_va != binding.base_va || row.pages != binding.pages ||
        row.generation != binding.generation)
        return false;

    HeapView view{row.base_va, row.pages, &row.free_head};
    u64 heap_end = 0;
    if (!TryHeapEnd(view, &heap_end))
        return false;
    *view_out = view;
    return true;
}

// Requires proc->win32_heap_lock.
bool ResolveHandleLocked(duetos::core::Process* proc, u64 heap_handle, Win32HeapBinding* out)
{
    if (proc == nullptr || out == nullptr)
        return false;

    if (proc->heap_base != 0 && proc->heap_pages != 0 &&
        (heap_handle == proc->heap_base || heap_handle == 0 || heap_handle == kWin32HeapVa))
    {
        *out = Win32HeapBinding{proc->heap_base, proc->heap_pages, 1, kWin32DefaultHeapBindingSlot, 0};
        return true;
    }

    using duetos::core::Process;
    for (u32 slot = 0; slot < Process::kWin32ExtraHeapCap; ++slot)
    {
        const Process::Win32ExtraHeap& row = proc->extra_heaps[slot];
        if (row.in_use && row.base_va == heap_handle && row.pages != 0 && row.generation != 0)
        {
            *out = Win32HeapBinding{row.base_va, row.pages, row.generation, slot, 0};
            return true;
        }
    }
    return false;
}

enum class AllocStatus
{
    Allocated,
    Exhausted,
    Fault,
};

// Requires proc->win32_heap_lock. Only reaching the null list terminator
// without finding a fit permits the caller to grow the arena.
AllocStatus HeapAllocLocked(duetos::core::Process* proc, const HeapView& view, u64 needed, u64* result)
{
    u64 heap_end = 0;
    if (!TryHeapEnd(view, &heap_end))
        return AllocStatus::Fault;
    const u64 heap_bytes = heap_end - view.base_va;

    u64 prev = 0;
    u64 cur = *view.free_head;
    // Hostile next pointers can form a cycle. A valid arena cannot contain
    // more distinct headers than heap_bytes / kHeaderSize, so this bound turns
    // a guest-created cycle into ordinary allocation failure.
    const u64 max_hops = heap_bytes / kHeaderSize + 1;
    for (u64 hop = 0; cur != 0 && hop < max_hops; ++hop)
    {
        if (!IsHeaderVaInHeap(view, heap_end, cur))
            return AllocStatus::Fault;

        u64 block_size = 0;
        u64 block_next = 0;
        if (!ReadHeapU64(proc, cur, &block_size) || !ReadHeapU64(proc, cur + sizeof(u64), &block_next))
            return AllocStatus::Fault;
        if (block_size < kMinBlockSize || block_size > heap_end - cur || !IsHeapAligned(block_size) ||
            !IsFreeLinkInHeap(view, heap_end, block_next) ||
            (block_next != 0 && (block_next <= cur || block_next - cur < block_size)))
        {
            return AllocStatus::Fault;
        }

        if (block_size >= needed && !duetos::subsystems::win32::custom::IsQuarantined(proc, cur + kHeaderSize))
        {
            const u64 leftover = block_size - needed;
            if (leftover >= kMinBlockSize)
            {
                const u64 split_va = cur + needed;
                // Publish the replacement link last. If a VM mutation makes
                // an intermediate write fail, the old list remains reachable
                // and at worst loses reusable tail capacity; no out-of-arena
                // pointer or raw frame survives the failed transaction.
                if (!WriteHeapU64(proc, split_va, leftover) ||
                    !WriteHeapU64(proc, split_va + sizeof(u64), block_next) || !WriteHeapU64(proc, cur, needed))
                {
                    return AllocStatus::Fault;
                }
                if (prev == 0)
                    *view.free_head = split_va;
                else if (!WriteHeapU64(proc, prev + sizeof(u64), split_va))
                    return AllocStatus::Fault;
            }
            else
            {
                if (prev == 0)
                    *view.free_head = block_next;
                else if (!WriteHeapU64(proc, prev + sizeof(u64), block_next))
                    return AllocStatus::Fault;
            }
            *result = cur + kHeaderSize;
            return AllocStatus::Allocated;
        }

        prev = cur;
        cur = block_next;
    }
    return cur == 0 ? AllocStatus::Exhausted : AllocStatus::Fault;
}

// Requires proc->win32_heap_lock. Inserts in strictly ascending VA order,
// rejects double-free / overlapping blocks fail-closed, and coalesces with
// adjacent unquarantined prev/next free blocks.
bool HeapFreeLocked(duetos::core::Process* proc, const HeapView& view, u64 user_ptr, HeapFreeNotice* notice_out)
{
    if (notice_out != nullptr)
        *notice_out = HeapFreeNotice{};
    if (user_ptr == 0 || user_ptr < kHeaderSize || !IsHeapAligned(user_ptr))
        return false;

    u64 heap_end = 0;
    if (!TryHeapEnd(view, &heap_end))
        return false;
    const u64 block_header = user_ptr - kHeaderSize;
    if (!IsHeaderVaInHeap(view, heap_end, block_header) || !IsFreeLinkInHeap(view, heap_end, *view.free_head))
    {
        return false;
    }

    u64 block_size = 0;
    if (!ReadHeapU64(proc, block_header, &block_size) || block_size < kMinBlockSize ||
        block_size > heap_end - block_header || !IsHeapAligned(block_size))
    {
        return false;
    }
    const u64 block_end = block_header + block_size;
    const u64 heap_bytes = heap_end - view.base_va;
    const u64 max_hops = heap_bytes / kHeaderSize + 1;

    u64 prev = 0;
    u64 prev_size = 0;
    u64 next = 0;
    u64 next_size = 0;
    u64 next_next = 0;
    bool found_next = false;

    u64 cur = *view.free_head;
    for (u64 hop = 0; cur != 0 && hop < max_hops; ++hop)
    {
        u64 cur_size = 0;
        u64 cur_next = 0;
        if (!ReadAndValidateFreeNodeLocked(proc, view, heap_end, cur, &cur_size, &cur_next))
            return false;

        if (cur == block_header)
            return false;
        if (cur < block_header)
        {
            if (cur + cur_size > block_header)
                return false;
            prev = cur;
            prev_size = cur_size;
        }
        else if (!found_next)
        {
            if (block_end > cur)
                return false;
            next = cur;
            next_size = cur_size;
            next_next = cur_next;
            found_next = true;
        }
        cur = cur_next;
    }
    if (cur != 0)
        return false;

    const bool merge_prev = (prev != 0) && (prev + prev_size == block_header) &&
                            !duetos::subsystems::win32::custom::IsQuarantined(proc, prev + kHeaderSize);
    const bool merge_next = found_next && (block_end == next) &&
                            !duetos::subsystems::win32::custom::IsQuarantined(proc, next + kHeaderSize);

    if (merge_prev && merge_next)
    {
        const u64 merged_size = prev_size + block_size + next_size;
        if (!WriteHeapU64(proc, prev + sizeof(u64), next_next))
            return false;
        if (!WriteHeapU64(proc, prev, merged_size))
        {
            (void)WriteHeapU64(proc, prev + sizeof(u64), next);
            return false;
        }
    }
    else if (merge_prev)
    {
        if (!WriteHeapU64(proc, prev, prev_size + block_size))
            return false;
    }
    else if (merge_next)
    {
        const u64 merged_size = block_size + next_size;
        if (!WriteHeapU64(proc, block_header, merged_size) ||
            !WriteHeapU64(proc, block_header + sizeof(u64), next_next))
        {
            (void)WriteHeapU64(proc, block_header, block_size);
            return false;
        }
        if (prev == 0)
            *view.free_head = block_header;
        else if (!WriteHeapU64(proc, prev + sizeof(u64), block_header))
        {
            (void)WriteHeapU64(proc, block_header, block_size);
            return false;
        }
    }
    else
    {
        if (!WriteHeapU64(proc, block_header + sizeof(u64), found_next ? next : 0))
            return false;
        if (prev == 0)
            *view.free_head = block_header;
        else if (!WriteHeapU64(proc, prev + sizeof(u64), block_header))
            return false;
    }

    if (notice_out != nullptr)
        *notice_out = HeapFreeNotice{user_ptr, block_size - kHeaderSize, true};
    return true;
}

// Requires proc->win32_heap_lock.
u64 HeapSizeLocked(duetos::core::Process* proc, const HeapView& view, u64 user_ptr)
{
    if (user_ptr == 0 || user_ptr < kHeaderSize || !IsHeapAligned(user_ptr))
        return 0;
    u64 heap_end = 0;
    if (!TryHeapEnd(view, &heap_end))
        return 0;
    const u64 block_header = user_ptr - kHeaderSize;
    if (!IsHeaderVaInHeap(view, heap_end, block_header) || !IsFreeLinkInHeap(view, heap_end, *view.free_head))
        return 0;

    u64 block_size = 0;
    if (!ReadHeapU64(proc, block_header, &block_size) || block_size < kMinBlockSize ||
        block_size > heap_end - block_header || !IsHeapAligned(block_size))
    {
        return 0;
    }

    const u64 block_end = block_header + block_size;
    const u64 heap_bytes = heap_end - view.base_va;
    const u64 max_hops = heap_bytes / kHeaderSize + 1;
    u64 cur = *view.free_head;
    u64 hop = 0;
    for (; cur != 0 && hop < max_hops; ++hop)
    {
        u64 cur_size = 0;
        u64 cur_next = 0;
        if (!ReadAndValidateFreeNodeLocked(proc, view, heap_end, cur, &cur_size, &cur_next))
            return 0;
        if (cur < block_end && cur + cur_size > block_header)
            return 0;
        if (cur >= block_end)
            break;
        cur = cur_next;
    }
    if (cur != 0 && hop >= max_hops)
        return 0;

    return block_size - kHeaderSize;
}

// Requires proc->win32_heap_lock. Every transaction stays within one source
// page and one destination page; the fixed stack buffer bounds kernel stack
// use and no allocation occurs while the heap mutex is held.
bool CopyHeapPayloadLocked(duetos::core::Process* proc, u64 source_va, u64 destination_va, u64 length)
{
    u8 buffer[kReallocCopyChunk];
    while (length != 0)
    {
        const u64 source_room = duetos::mm::kPageSize - (source_va & (duetos::mm::kPageSize - 1));
        const u64 destination_room = duetos::mm::kPageSize - (destination_va & (duetos::mm::kPageSize - 1));
        u64 chunk = length;
        if (chunk > source_room)
            chunk = source_room;
        if (chunk > destination_room)
            chunk = destination_room;
        if (chunk > sizeof(buffer))
            chunk = sizeof(buffer);

        if (!duetos::mm::AddressSpaceReadUserMemory(proc->as, source_va, buffer, chunk) ||
            !duetos::mm::AddressSpaceWriteUserMemory(proc->as, destination_va, buffer, chunk))
        {
            return false;
        }
        source_va += chunk;
        destination_va += chunk;
        length -= chunk;
    }
    return true;
}

// Forward-declared so HeapAllocMaybeGrowLocked and HeapReallocLocked can expand
// the default heap without reordering free/realloc helpers.
void UnmapHeapPrefix(duetos::core::Process* proc, u64 base_va, u64 pages);

bool MapHeapPages(duetos::core::Process* proc, u64 base_va, u64 pages)
{
    using namespace duetos::mm;
    if (proc == nullptr || proc->as == nullptr || pages == 0)
        return false;
    u64 mapped = 0;
    for (; mapped < pages; ++mapped)
    {
        auto frame_result = AllocateUserFrame();
        if (!frame_result)
            break;
        const PhysAddr frame = frame_result.value();
        if (!AddressSpaceMapUserPage(proc->as, base_va + mapped * kPageSize, frame,
                                     kPagePresent | kPageUser | kPageWritable | kPageNoExecute))
        {
            FreeFrame(frame);
            break;
        }
    }
    if (mapped != pages)
    {
        UnmapHeapPrefix(proc, base_va, mapped);
        return false;
    }
    return true;
}

// Satisfy this allocation in the new extent before publishing any growth.
// Merges grow_bytes into a trailing unquarantined free block at old_end when
// present, or appends any leftover tail block at the end of the ascending
// free list. Requires proc->win32_heap_lock and a view backed by proc's
// default heap.
u64 TryGrowDefaultHeapLocked(duetos::core::Process* proc, HeapView* view, u64 needed)
{
    using namespace duetos::mm;
    using duetos::core::Process;
    if (proc == nullptr || proc->as == nullptr || view == nullptr || view->base_va == 0 ||
        view->base_va != proc->heap_base || view->free_head != &proc->heap_free_head)
    {
        return 0;
    }

    u64 old_end = 0;
    if (!TryHeapEnd(*view, &old_end) || !IsFreeLinkInHeap(*view, old_end, *view->free_head))
        return 0;

    if (proc->heap_pages >= kWin32MaxDefaultHeapPages || needed == 0)
        return 0;

    const u64 heap_bytes = old_end - view->base_va;
    const u64 max_hops = heap_bytes / kHeaderSize + 1;
    u64 last_prev = 0;
    u64 last_free = 0;
    u64 last_size = 0;
    u64 cur = *view->free_head;
    for (u64 hop = 0; cur != 0 && hop < max_hops; ++hop)
    {
        u64 cur_size = 0;
        u64 cur_next = 0;
        if (!ReadAndValidateFreeNodeLocked(proc, *view, old_end, cur, &cur_size, &cur_next))
            return 0;
        last_prev = last_free;
        last_free = cur;
        last_size = cur_size;
        cur = cur_next;
    }
    if (cur != 0)
        return 0;

    const bool merge_last = (last_free != 0) && (last_free + last_size == old_end) &&
                            !duetos::subsystems::win32::custom::IsQuarantined(proc, last_free + kHeaderSize);
    const u64 deficit = merge_last ? (needed > last_size ? needed - last_size : 0) : needed;
    const u64 min_pages = deficit > 0 ? (1 + (deficit - 1) / kPageSize) : 1;
    const u64 remaining_pages = kWin32MaxDefaultHeapPages - proc->heap_pages;
    if (min_pages > remaining_pages)
        return 0;
    u64 grow_pages = min_pages < kWin32DefaultHeapGrowStepPages ? kWin32DefaultHeapGrowStepPages : min_pages;
    if (grow_pages > remaining_pages)
        grow_pages = remaining_pages;
    if (old_end >= Process::kWin32ExtraHeapArenaBase ||
        grow_pages > (Process::kWin32ExtraHeapArenaBase - old_end) / kPageSize)
    {
        return 0;
    }

    if (!MapHeapPages(proc, old_end, grow_pages))
        return 0;

    const u64 grow_bytes = grow_pages * kPageSize;
    bool committed = false;
    u64 alloc_header = old_end;
    u64 new_tail = 0;
    bool has_tail = false;

    if (merge_last)
    {
        const u64 combined = last_size + grow_bytes;
        const u64 tail_bytes = combined - needed;
        has_tail = tail_bytes >= kMinBlockSize;
        new_tail = last_free + needed;
        alloc_header = last_free;
        const u64 alloc_size = has_tail ? needed : combined;
        const u64 new_next = has_tail ? new_tail : 0;
        if ((!has_tail ||
             (WriteHeapU64(proc, new_tail, tail_bytes) && WriteHeapU64(proc, new_tail + sizeof(u64), 0))) &&
            WriteHeapU64(proc, last_free, alloc_size))
        {
            if (last_prev == 0 || WriteHeapU64(proc, last_prev + sizeof(u64), new_next))
            {
                committed = true;
            }
            else
            {
                (void)WriteHeapU64(proc, last_free, last_size);
            }
        }
    }
    else
    {
        const u64 tail_bytes = grow_bytes - needed;
        has_tail = tail_bytes >= kMinBlockSize;
        new_tail = old_end + needed;
        if (WriteHeapU64(proc, old_end, has_tail ? needed : grow_bytes) &&
            (!has_tail || (WriteHeapU64(proc, new_tail, tail_bytes) && WriteHeapU64(proc, new_tail + sizeof(u64), 0) &&
                           (last_free == 0 || WriteHeapU64(proc, last_free + sizeof(u64), new_tail)))))
        {
            committed = true;
        }
    }

    if (!committed)
    {
        UnmapHeapPrefix(proc, old_end, grow_pages);
        return 0;
    }

    proc->heap_pages += grow_pages;
    if (merge_last)
    {
        if (last_prev == 0)
            proc->heap_free_head = has_tail ? new_tail : 0;
    }
    else if (has_tail && last_free == 0)
    {
        proc->heap_free_head = new_tail;
    }
    view->pages = proc->heap_pages;
    return alloc_header + kHeaderSize;
}

// Requires proc->win32_heap_lock.
u64 HeapAllocMaybeGrowLocked(duetos::core::Process* proc, HeapView* view, u64 size, bool allow_default_grow)
{
    u64 needed = 0;
    if (view == nullptr || !RoundRequestToBlockSize(size, &needed))
        return 0;
    u64 ptr = 0;
    const AllocStatus status = HeapAllocLocked(proc, *view, needed, &ptr);
    if (status == AllocStatus::Exhausted && allow_default_grow)
        return TryGrowDefaultHeapLocked(proc, view, needed);
    return ptr;
}

// Requires proc->win32_heap_lock.
HeapReallocOutcome HeapReallocLocked(duetos::core::Process* proc, HeapView* view, u64 user_ptr, u64 new_size,
                                     bool allow_default_grow)
{
    HeapReallocOutcome outcome{};
    if (view == nullptr)
        return outcome;
    if (user_ptr == 0)
    {
        outcome.result = HeapAllocMaybeGrowLocked(proc, view, new_size, allow_default_grow);
        return outcome;
    }
    if (new_size == 0)
    {
        (void)HeapFreeLocked(proc, *view, user_ptr, &outcome.notice);
        return outcome;
    }

    const u64 old_payload = HeapSizeLocked(proc, *view, user_ptr);
    if (old_payload == 0)
        return outcome;
    if (new_size <= old_payload)
    {
        outcome.result = user_ptr;
        return outcome;
    }

    u64 needed = 0;
    if (!RoundRequestToBlockSize(new_size, &needed))
        return outcome;

    u64 heap_end = 0;
    if (!TryHeapEnd(*view, &heap_end) || !IsFreeLinkInHeap(*view, heap_end, *view->free_head))
        return outcome;

    const u64 block_header = user_ptr - kHeaderSize;
    const u64 cur_block_size = old_payload + kHeaderSize;
    const u64 adj_va = block_header + cur_block_size;
    const u64 heap_bytes = heap_end - view->base_va;
    const u64 max_hops = heap_bytes / kHeaderSize + 1;

    u64 prev = 0;
    u64 cur = *view->free_head;
    u64 hop = 0;
    for (; cur != 0 && hop < max_hops; ++hop)
    {
        u64 cur_size = 0;
        u64 cur_next = 0;
        if (!ReadAndValidateFreeNodeLocked(proc, *view, heap_end, cur, &cur_size, &cur_next))
            return outcome;

        if (cur < adj_va && cur + cur_size > block_header)
            return outcome;

        if (cur == adj_va)
        {
            if (!duetos::subsystems::win32::custom::IsQuarantined(proc, adj_va + kHeaderSize) &&
                cur_block_size + cur_size >= needed)
            {
                const u64 combined = cur_block_size + cur_size;
                const u64 leftover = combined - needed;
                if (leftover >= kMinBlockSize)
                {
                    const u64 split_va = block_header + needed;
                    if (!WriteHeapU64(proc, split_va, leftover) ||
                        !WriteHeapU64(proc, split_va + sizeof(u64), cur_next) ||
                        !WriteHeapU64(proc, block_header, needed))
                    {
                        (void)WriteHeapU64(proc, block_header, cur_block_size);
                        return outcome;
                    }
                    if (prev == 0)
                    {
                        *view->free_head = split_va;
                    }
                    else if (!WriteHeapU64(proc, prev + sizeof(u64), split_va))
                    {
                        (void)WriteHeapU64(proc, block_header, cur_block_size);
                        return outcome;
                    }
                }
                else
                {
                    if (!WriteHeapU64(proc, block_header, combined))
                        return outcome;
                    if (prev == 0)
                    {
                        *view->free_head = cur_next;
                    }
                    else if (!WriteHeapU64(proc, prev + sizeof(u64), cur_next))
                    {
                        (void)WriteHeapU64(proc, block_header, cur_block_size);
                        return outcome;
                    }
                }
                outcome.result = user_ptr;
                return outcome;
            }
            break;
        }
        if (cur > adj_va)
            break;

        prev = cur;
        cur = cur_next;
    }
    if (cur != 0 && hop >= max_hops)
        return outcome;

    const u64 new_ptr = HeapAllocMaybeGrowLocked(proc, view, new_size, allow_default_grow);
    if (new_ptr == 0)
        return outcome;
    if (!CopyHeapPayloadLocked(proc, user_ptr, new_ptr, old_payload))
    {
        (void)HeapFreeLocked(proc, *view, new_ptr, &outcome.notice);
        return outcome;
    }

    (void)HeapFreeLocked(proc, *view, user_ptr, &outcome.notice);
    outcome.result = new_ptr;
    return outcome;
}

void PublishHeapFreeNotice(duetos::core::Process* proc, const HeapFreeNotice& notice)
{
    if (notice.valid)
        duetos::subsystems::win32::custom::OnHeapFree(proc, notice.user_ptr, notice.payload_size);
}

void UnmapHeapPrefix(duetos::core::Process* proc, u64 base_va, u64 pages)
{
    for (u64 page = 0; page < pages; ++page)
        (void)duetos::mm::AddressSpaceUnmapUserPage(proc->as, base_va + page * duetos::mm::kPageSize);
}

} // namespace

bool Win32HeapInit(duetos::core::Process* proc)
{
    KLOG_TRACE_SCOPE("win32/heap", "Win32HeapInit");
    using namespace duetos::mm;
    if (proc == nullptr || proc->as == nullptr)
        return false;

    const u64 heap_bytes = kWin32HeapPages * kPageSize;
    {
        HeapLockGuard guard(*proc);
        if (proc->heap_base != 0 || proc->heap_pages != 0 || proc->heap_free_head != 0)
            return false;

        if (!MapHeapPages(proc, kWin32HeapVa, kWin32HeapPages))
            return false;

        // Publish kernel metadata only after both hostile-user-memory writes
        // succeed. A failed seed is fully unmapped and remains invisible.
        if (!WriteHeapU64(proc, kWin32HeapVa, heap_bytes) || !WriteHeapU64(proc, kWin32HeapVa + sizeof(u64), 0))
        {
            UnmapHeapPrefix(proc, kWin32HeapVa, kWin32HeapPages);
            return false;
        }
        proc->heap_base = kWin32HeapVa;
        proc->heap_pages = kWin32HeapPages;
        proc->heap_free_head = kWin32HeapVa;
    }

    if (core::g_loader_trace)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[w32-heap] init pid=");
        arch::SerialWriteHex(proc->pid);
        arch::SerialWrite(" base=");
        arch::SerialWriteHex(kWin32HeapVa);
        arch::SerialWrite(" size=");
        arch::SerialWriteHex(heap_bytes);
        arch::SerialWrite("\n");
    }

    // This allocation-capable policy hook intentionally runs after releasing
    // win32_heap_lock.
    duetos::subsystems::win32::custom::ApplySystemDefaultPolicy(proc);
    return true;
}

u64 Win32HeapAllocOnBinding(duetos::core::Process* proc, const Win32HeapBinding& binding, u64 size)
{
    u64 result = 0;
    if (proc != nullptr)
    {
        HeapLockGuard guard(*proc);
        HeapView view{};
        if (ResolveBindingLocked(proc, binding, &view))
            result = HeapAllocMaybeGrowLocked(proc, &view, size, binding.slot == kWin32DefaultHeapBindingSlot);
    }
    if (result == 0)
        KLOG_ONCE_WARN("win32/heap", "heap exhausted or corrupt (HeapAlloc returned NULL)");
    return result;
}

u64 Win32HeapAlloc(duetos::core::Process* proc, u64 size)
{
    u64 result = 0;
    if (proc != nullptr)
    {
        HeapLockGuard guard(*proc);
        HeapView view{};
        if (ResolveDefaultViewLocked(proc, &view))
            result = HeapAllocMaybeGrowLocked(proc, &view, size, /*allow_default_grow=*/true);
    }
    if (result == 0)
        KLOG_ONCE_WARN("win32/heap", "heap exhausted or corrupt (HeapAlloc returned NULL)");
    return result;
}

void Win32HeapFreeOnBinding(duetos::core::Process* proc, const Win32HeapBinding& binding, u64 user_ptr)
{
    if (proc == nullptr)
        return;
    HeapLockGuard guard(*proc);
    HeapView view{};
    HeapFreeNotice notice{};
    if (ResolveBindingLocked(proc, binding, &view))
        (void)HeapFreeLocked(proc, view, user_ptr, &notice);
    // Keep quarantine publication ordered before another thread can reuse the
    // just-freed block. This hook is bounded and non-allocating.
    PublishHeapFreeNotice(proc, notice);
}

void Win32HeapFree(duetos::core::Process* proc, u64 user_ptr)
{
    if (proc == nullptr)
        return;
    HeapLockGuard guard(*proc);
    HeapView view{};
    HeapFreeNotice notice{};
    if (ResolveDefaultViewLocked(proc, &view))
        (void)HeapFreeLocked(proc, view, user_ptr, &notice);
    PublishHeapFreeNotice(proc, notice);
}

u64 Win32HeapSizeOnBinding(duetos::core::Process* proc, const Win32HeapBinding& binding, u64 user_ptr)
{
    if (proc == nullptr)
        return 0;
    HeapLockGuard guard(*proc);
    HeapView view{};
    return ResolveBindingLocked(proc, binding, &view) ? HeapSizeLocked(proc, view, user_ptr) : 0;
}

u64 Win32HeapSize(duetos::core::Process* proc, u64 user_ptr)
{
    if (proc == nullptr)
        return 0;
    HeapLockGuard guard(*proc);
    HeapView view{};
    return ResolveDefaultViewLocked(proc, &view) ? HeapSizeLocked(proc, view, user_ptr) : 0;
}

u64 Win32HeapReallocOnBinding(duetos::core::Process* proc, const Win32HeapBinding& binding, u64 user_ptr, u64 new_size)
{
    if (proc == nullptr)
        return 0;
    HeapLockGuard guard(*proc);
    HeapView view{};
    HeapReallocOutcome outcome{};
    if (ResolveBindingLocked(proc, binding, &view))
    {
        outcome = HeapReallocLocked(proc, &view, user_ptr, new_size, binding.slot == kWin32DefaultHeapBindingSlot);
    }
    PublishHeapFreeNotice(proc, outcome.notice);
    return outcome.result;
}

u64 Win32HeapRealloc(duetos::core::Process* proc, u64 user_ptr, u64 new_size)
{
    if (proc == nullptr)
        return 0;
    HeapLockGuard guard(*proc);
    HeapView view{};
    HeapReallocOutcome outcome{};
    if (ResolveDefaultViewLocked(proc, &view))
        outcome = HeapReallocLocked(proc, &view, user_ptr, new_size, /*allow_default_grow=*/true);
    PublishHeapFreeNotice(proc, outcome.notice);
    return outcome.result;
}

bool Win32HeapResolveHandle(duetos::core::Process* proc, u64 heap_handle, Win32HeapBinding* out)
{
    if (out != nullptr)
        *out = Win32HeapBinding{};
    if (proc == nullptr || out == nullptr)
        return false;
    HeapLockGuard guard(*proc);
    return ResolveHandleLocked(proc, heap_handle, out);
}

u64 Win32HeapExCreate(duetos::core::Process* proc, u64 pages)
{
    using namespace duetos::mm;
    using duetos::core::Process;
    if (proc == nullptr || proc->as == nullptr)
        return 0;
    if (pages == 0)
        pages = 1;
    if (pages > Process::kWin32ExtraHeapPagesMax)
        pages = Process::kWin32ExtraHeapPagesMax;

    u64 created_base = 0;
    u64 created_slot = Process::kWin32ExtraHeapCap;
    bool table_full = false;
    {
        HeapLockGuard guard(*proc);
        for (u64 slot = 0; slot < Process::kWin32ExtraHeapCap; ++slot)
        {
            if (!proc->extra_heaps[slot].in_use && proc->extra_heaps[slot].generation != ~u64{0})
            {
                created_slot = slot;
                break;
            }
        }
        if (created_slot == Process::kWin32ExtraHeapCap)
        {
            table_full = true;
        }
        else
        {
            const u64 base_va = Process::kWin32ExtraHeapArenaBase + created_slot * Process::kWin32ExtraHeapStride;
            if (MapHeapPages(proc, base_va, pages))
            {
                const u64 heap_bytes = pages * kPageSize;
                if (!WriteHeapU64(proc, base_va, heap_bytes) || !WriteHeapU64(proc, base_va + sizeof(u64), 0))
                {
                    UnmapHeapPrefix(proc, base_va, pages);
                }
                else
                {
                    Process::Win32ExtraHeap& row = proc->extra_heaps[created_slot];
                    ++row.generation;
                    row.in_use = true;
                    row.base_va = base_va;
                    row.pages = pages;
                    row.free_head = base_va;
                    created_base = base_va;
                }
            }
        }
    }

    if (table_full)
        KLOG_ONCE_WARN("win32/heap", "HeapCreate: no free extra-heap slot");
    if (created_base != 0)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[w32-heap] ex-create pid=");
        arch::SerialWriteHex(proc->pid);
        arch::SerialWrite(" slot=");
        arch::SerialWriteHex(created_slot);
        arch::SerialWrite(" base=");
        arch::SerialWriteHex(created_base);
        arch::SerialWrite(" pages=");
        arch::SerialWriteHex(pages);
        arch::SerialWrite("\n");
    }
    return created_base;
}

bool Win32HeapExDestroy(duetos::core::Process* proc, u64 heap_handle)
{
    using duetos::core::Process;
    if (proc == nullptr || proc->as == nullptr)
        return false;

    bool destroyed = false;
    u64 destroyed_slot = Process::kWin32ExtraHeapCap;
    {
        HeapLockGuard guard(*proc);
        // Preserve the existing ABI: destroying the process heap succeeds but
        // is a no-op, so CRT cleanup cannot dismantle its own allocator.
        if (proc->heap_base != 0 && heap_handle == proc->heap_base)
        {
            destroyed = true;
        }
        else
        {
            for (u64 slot = 0; slot < Process::kWin32ExtraHeapCap; ++slot)
            {
                Process::Win32ExtraHeap& row = proc->extra_heaps[slot];
                if (!row.in_use || row.base_va != heap_handle)
                    continue;
                UnmapHeapPrefix(proc, row.base_va, row.pages);
                row.in_use = false;
                row.base_va = 0;
                row.pages = 0;
                row.free_head = 0;
                destroyed = true;
                destroyed_slot = slot;
                break;
            }
        }
    }

    if (destroyed_slot != Process::kWin32ExtraHeapCap)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[w32-heap] ex-destroy slot=");
        arch::SerialWriteHex(destroyed_slot);
        arch::SerialWrite("\n");
    }
    return destroyed;
}

} // namespace duetos::win32
