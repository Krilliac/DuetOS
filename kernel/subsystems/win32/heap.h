#pragma once

#include "util/types.h"

/*
 * DuetOS Win32 process heap — v0.
 *
 * Per-process free-list allocator. Allocations are served out
 * of a user-VA region mapped RW+NX when a PE with
 * imports is loaded. Every block has a 16-byte header with its
 * size; free blocks chain into a singly-linked free list whose
 * head is stored on the Process struct (kernel-side).
 *
 * Invoked from the SYS_HEAP_ALLOC / SYS_HEAP_FREE syscalls;
 * the user-mode kernel32 stubs (HeapAlloc, HeapFree, malloc,
 * free, calloc, ...) trampoline through those.
 *
 * The kernel manipulates the free list through the bounded
 * AddressSpaceReadUserMemory / AddressSpaceWriteUserMemory transaction
 * APIs. No backing-frame or direct-map pointer escapes the address-space
 * mutation lock.
 *
 *   - First-fit allocation on an ascending VA-ordered free list.
 *   - Adjacent prev/next unquarantined coalescing on free, trailing
 *     unquarantined merge on default-heap growth, and zero-copy
 *     in-place growth on realloc when the immediately following
 *     unquarantined free block satisfies the request.
 *   - The default heap starts at kWin32HeapPages pages and can grow
 *     up to kWin32MaxDefaultHeapPages on exhaustion. Extra heaps
 *     keep their original extent.
 *   - One default heap plus bounded HeapCreate arenas (Process::kWin32ExtraHeapCap).
 *   - HeapFree(ptr) is idempotent iff ptr == 0 (Win32 contract).
 *     Double-free, interior, or overlapping frees fail closed.
 *
 * Future work: HEAP_ZERO_MEMORY flag handling in kernel (currently
 * calloc does the zeroing itself in the stub).
 */

namespace duetos::core
{
struct Process;
}

namespace duetos::win32
{

// Fixed user VA for the heap region. Chosen to sit between the
// Win32 stubs page (0x60000000) and the PE's typical ImageBase
// (0x400000 / 0x140000000). Every process with imports gets
// its heap mapped here; the two never conflict because they're
// in separate address spaces.
inline constexpr u64 kWin32HeapVa = 0x50000000ULL;
inline constexpr u64 kWin32HeapAlignment = 16;

// Pages mapped at process load. 64 × 4 KiB = 256 KiB total
// heap. Was 16 pages (64 KiB) for the hello_winapi / windowed_hello
// generation; bumped 4× to 64 in 2026-05-04 because NASM 2.16.03
// prints "critical: nasm: out of memory!" and exits with rc=2
// when its internal pool allocator can't fit. 256 KiB is enough
// for the no-args usage path of NASM and 7-Zip without exceeding
// the kFrameBudgetTrusted = 1024 frame ceiling once a 1.29 MiB
// PE's section + DLL preload pages are also accounted for.
//
// HISTORICAL: this number used to be capped by the u8-typed
// region_count, which silently wrapped past 255 mappings and
// overwrote earlier rows in the AS region table. region_count
// was widened to u16 in 2026-05-04 (the slice that landed
// 7za.exe under DuetOS), removing the implicit cap.
inline constexpr u64 kWin32HeapPages = 64;
inline constexpr u64 kWin32DefaultHeapGrowStepPages = 64; // 256 KiB growth granularity
inline constexpr u64 kWin32MaxDefaultHeapPages = 20480;   // 80 MiB cap [0x50000000, 0x55000000) below extra heap arena

/// Stand up the per-process heap: allocate kWin32HeapPages
/// frames, map them RW+NX at kWin32HeapVa, seed the free list
/// as one giant free block covering the whole region, and
/// record the resulting state on `proc`. Called from PeLoad
/// after MapSection/MapHeaders for any PE with imports.
///
/// Returns true on success. On failure (frame alloc OOM or
/// mapping fails), leaves proc->heap_* at zero and returns
/// false — the caller (PeLoad) treats this as a fatal load
/// error and tears down the AS.
bool Win32HeapInit(duetos::core::Process* proc);

/// Allocate `size` bytes from `proc`'s heap. Returns a user VA
/// or 0 on failure. The returned VA is 16-byte aligned. The header
/// immediately before it records the size of the block including its header.
u64 Win32HeapAlloc(duetos::core::Process* proc, u64 size);

/// Free a pointer previously returned by Win32HeapAlloc.
/// Silent on a null pointer (Win32 contract). Rejects out-of-range,
/// misaligned, overlapping, or double-freed pointers fail-closed;
/// inserts in ascending VA order and coalesces adjacent unquarantined
/// blocks.
void Win32HeapFree(duetos::core::Process* proc, u64 user_ptr);

/// Report the payload capacity in bytes of a block previously
/// returned by Win32HeapAlloc. Returns 0 for a null pointer
/// or a pointer outside the heap region. The capacity
/// reported is the rounded-up block size minus the 16-byte
/// header — callers observe the full space the allocator
/// reserved, not the original requested size. Backs Win32
/// HeapSize.
u64 Win32HeapSize(duetos::core::Process* proc, u64 user_ptr);

/// Resize a heap block. Semantics mirror ucrt realloc:
///   * user_ptr == 0         -> equivalent to Win32HeapAlloc(new_size).
///   * new_size == 0         -> frees user_ptr, returns 0.
///   * new_size <= existing  -> returns user_ptr unchanged.
///   * otherwise             -> expands in place without copying if an
///                              unquarantined free block immediately
///                              follows and satisfies new_size; else
///                              allocates a new block, copies the old
///                              payload across, frees the old block, and
///                              returns the new user VA (or 0 on alloc
///                              failure, leaving user_ptr unchanged).
///
/// The copy fallback walks the heap one page-chunk at a time through
/// bounded address-space read/write transactions.
u64 Win32HeapRealloc(duetos::core::Process* proc, u64 user_ptr, u64 new_size);

/// HeapCreate — allocate a fresh secondary heap inside the
/// process's extra-heap arena. `pages` is clamped to
/// kWin32ExtraHeapPagesMax (256 pages = 1 MiB). Returns a
/// non-zero base VA on success (also serves as the heap
/// handle) or 0 on table-full / OOM. The returned handle is
/// disjoint from the default heap sentinel
/// (Process::heap_base = kWin32HeapVa = 0x50000000) so
/// HeapAlloc / HeapFree dispatch by handle value.
u64 Win32HeapExCreate(duetos::core::Process* proc, u64 pages);

/// HeapDestroy — unmap the secondary heap's pages, mark the
/// slot free. Returns true on success, false on bad handle.
/// The default heap (handle == proc->heap_base) is non-
/// destroyable; HeapDestroy on it returns false.
bool Win32HeapExDestroy(duetos::core::Process* proc, u64 heap_handle);

/// Resolve a heap handle (the base VA returned by HeapCreate or the
/// default-heap sentinel) into a value receipt. The receipt never exposes a
/// pointer into Process metadata. Binding-consuming operations revalidate it
/// while holding Process::win32_heap_lock, so concurrent HeapDestroy cannot
/// leave a dangling free-list-head pointer.
inline constexpr u32 kWin32DefaultHeapBindingSlot = ~u32{0};
struct Win32HeapBinding
{
    u64 base_va;
    u64 pages;
    u64 generation;
    u32 slot;
    u32 _reserved;
};
bool Win32HeapResolveHandle(duetos::core::Process* proc, u64 heap_handle, Win32HeapBinding* out);

/// Allocate / free / size / realloc on an arbitrary heap
/// binding. Same semantics as the default-heap variants
/// above; these accept any binding produced by
/// Win32HeapResolveHandle.
u64 Win32HeapAllocOnBinding(duetos::core::Process* proc, const Win32HeapBinding& b, u64 size);
void Win32HeapFreeOnBinding(duetos::core::Process* proc, const Win32HeapBinding& b, u64 user_ptr);
u64 Win32HeapSizeOnBinding(duetos::core::Process* proc, const Win32HeapBinding& b, u64 user_ptr);
u64 Win32HeapReallocOnBinding(duetos::core::Process* proc, const Win32HeapBinding& b, u64 user_ptr, u64 new_size);

} // namespace duetos::win32
