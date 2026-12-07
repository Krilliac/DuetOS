// SPDX-License-Identifier: MIT
//
// Host tests for Wave 13 Slice 1 (`w13-mm-as-lifetime`):
//   - `kernel/mm/address_space.{h,cpp}`: sticky W^X helpers, O(1) indexed
//     region copy (`AddressSpaceCopyUserRegionPageByIndex`), atomic exact-frame
//     unmap (`AddressSpaceUnmapUserPageIfFrame`), exclusive pre-publication
//     check, and allocation-failure injection across map/fork.
//   - `kernel/subsystems/win32/section.{h,cpp}` + `kernel/proc/process.{h,cpp}`:
//     concurrent section pin vs close/map/unmap races, active-view accounting,
//     sticky W^X across views & generation recycling, and process handle/view
//     state-machine hardening.
//   - `kernel/sched/sched.{h,cpp}` + `kernel/subsystems/linux/syscall_clone.cpp`:
//     coherent multi-threaded `fork()` sibling quiescence, lock-order safety,
//     and bounded fail-closed `-EAGAIN` timeout with suspend-count restoration.
//   - Source-wiring audit: raw `AddressSpaceLookupUserFrame` callers migrated /
//     classified across `dbg_core.cpp`, `service_bootstrap_activation.cpp`,
//     `elf_loader.cpp`, `pe_loader.cpp`, `dll_loader.cpp`, and `image_patch.h`.

#include "host_test_helper.h"

#include "mm/address_space.h"
#include "mm/paging.h"
#include "sched/sched.h"
#include "subsystems/win32/section.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u64 kPageSize = 4096ULL;
constexpr u64 kUserLastPage = 0x00007FFFFFFFF000ULL;

std::string ResolveRepoRoot()
{
#ifdef DUETOS_SOURCE_DIR
    return std::string(DUETOS_SOURCE_DIR);
#else
    std::string path(__FILE__);
    for (char& ch : path)
    {
        if (ch == '\\')
        {
            ch = '/';
        }
    }
    const std::string suffix = "/tests/host/test_as_lifetime_wave13.cpp";
    if (path.size() > suffix.size() && path.compare(path.size() - suffix.size(), suffix.size(), suffix) == 0)
    {
        return path.substr(0, path.size() - suffix.size());
    }
    return ".";
#endif
}

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full_path = ResolveRepoRoot() + "/" + rel_path;
    std::ifstream ifs(full_path, std::ios::binary);
    EXPECT_TRUE(ifs.good());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

// ============================================================================
// Fault-injecting physical frame + heap allocator model
// ============================================================================

struct FaultInjectedAllocator
{
    std::mutex lock;
    u64 next_paddr = 0x100000ULL;
    std::unordered_map<u64, std::vector<u8>> live_frames;
    u64 live_heap_allocs = 0;

    bool fail_frame_enabled = false;
    u64 fail_frame_after = 0;
    u64 frame_alloc_calls = 0;

    bool fail_heap_enabled = false;
    u64 fail_heap_after = 0;
    u64 heap_alloc_calls = 0;

    void ResetFaults()
    {
        std::lock_guard<std::mutex> guard(lock);
        fail_frame_enabled = false;
        fail_frame_after = 0;
        frame_alloc_calls = 0;
        fail_heap_enabled = false;
        fail_heap_after = 0;
        heap_alloc_calls = 0;
    }

    void SetFailFrameAfter(u64 n)
    {
        std::lock_guard<std::mutex> guard(lock);
        fail_frame_enabled = true;
        fail_frame_after = n;
        frame_alloc_calls = 0;
    }

    void SetFailHeapAfter(u64 n)
    {
        std::lock_guard<std::mutex> guard(lock);
        fail_heap_enabled = true;
        fail_heap_after = n;
        heap_alloc_calls = 0;
    }

    u64 AllocateFrame()
    {
        std::lock_guard<std::mutex> guard(lock);
        if (fail_frame_enabled && frame_alloc_calls >= fail_frame_after)
        {
            ++frame_alloc_calls;
            return duetos::mm::kNullFrame;
        }
        ++frame_alloc_calls;
        const u64 paddr = next_paddr;
        next_paddr += kPageSize;
        live_frames.emplace(paddr, std::vector<u8>(static_cast<std::size_t>(kPageSize), 0u));
        return paddr;
    }

    bool FreeFrame(u64 paddr)
    {
        std::lock_guard<std::mutex> guard(lock);
        return live_frames.erase(paddr) == 1u;
    }

    u8* PhysToVirt(u64 paddr)
    {
        std::lock_guard<std::mutex> guard(lock);
        auto it = live_frames.find(paddr);
        if (it == live_frames.end())
        {
            return nullptr;
        }
        return it->second.data();
    }

    bool TryHeapAlloc()
    {
        std::lock_guard<std::mutex> guard(lock);
        if (fail_heap_enabled && heap_alloc_calls >= fail_heap_after)
        {
            ++heap_alloc_calls;
            return false;
        }
        ++heap_alloc_calls;
        ++live_heap_allocs;
        return true;
    }

    void HeapFree()
    {
        std::lock_guard<std::mutex> guard(lock);
        EXPECT_TRUE(live_heap_allocs > 0);
        if (live_heap_allocs > 0)
        {
            --live_heap_allocs;
        }
    }

    u64 LiveFrameCount()
    {
        std::lock_guard<std::mutex> guard(lock);
        return static_cast<u64>(live_frames.size());
    }

    u64 LiveHeapCount()
    {
        std::lock_guard<std::mutex> guard(lock);
        return live_heap_allocs;
    }
};

// ============================================================================
// Host AddressSpace model mirroring kernel/mm/address_space.cpp contracts
// ============================================================================

struct ModelRegion
{
    u64 vaddr = 0;
    u64 frame = 0;
    u64 reservation_token = 0;
};

struct ModelAddressSpace
{
    FaultInjectedAllocator* alloc = nullptr;
    u64 pml4_frame = duetos::mm::kNullFrame;
    u64 frame_budget = 64;
    u16 region_capacity = 4;
    std::vector<ModelRegion> regions;
    std::unordered_map<u64, u64> ptes; // page_va -> raw PTE (frame | flags)
    std::atomic<u64> refcount{1};
    std::atomic<u32> active_cpu_mask{0};
    std::mutex mutation_lock;
    std::mutex regions_lock;
    bool reserved_va_active = false;
    u64 reserved_lo = 0;
    u64 reserved_hi = 0;
    bool leased_va_active = false;
    u64 leased_lo = 0;
    u64 leased_hi = 0;
};

std::unique_ptr<ModelAddressSpace> CreateModelAs(FaultInjectedAllocator* alloc, u64 frame_budget)
{
    if (!alloc->TryHeapAlloc()) // AS struct
    {
        return nullptr;
    }
    if (!alloc->TryHeapAlloc()) // regions table
    {
        alloc->HeapFree();
        return nullptr;
    }
    if (!alloc->TryHeapAlloc()) // reservations table
    {
        alloc->HeapFree();
        alloc->HeapFree();
        return nullptr;
    }
    const u64 pml4 = alloc->AllocateFrame();
    if (pml4 == duetos::mm::kNullFrame)
    {
        alloc->HeapFree();
        alloc->HeapFree();
        alloc->HeapFree();
        return nullptr;
    }
    auto as = std::make_unique<ModelAddressSpace>();
    as->alloc = alloc;
    as->pml4_frame = pml4;
    as->frame_budget = frame_budget;
    as->region_capacity = static_cast<u16>(frame_budget < 4 ? frame_budget : 4);
    return as;
}

void DestroyModelAs(std::unique_ptr<ModelAddressSpace>& as)
{
    if (!as)
    {
        return;
    }
    FaultInjectedAllocator* alloc = as->alloc;
    {
        std::lock_guard<std::mutex> mguard(as->mutation_lock);
        std::lock_guard<std::mutex> rguard(as->regions_lock);
        for (const ModelRegion& r : as->regions)
        {
            EXPECT_TRUE(alloc->FreeFrame(r.frame));
        }
        as->regions.clear();
        as->ptes.clear();
        EXPECT_TRUE(alloc->FreeFrame(as->pml4_frame));
    }
    alloc->HeapFree(); // reservations
    alloc->HeapFree(); // regions
    alloc->HeapFree(); // struct
    as.reset();
}

bool ModelMapUserPage(ModelAddressSpace* as, u64 virt, u64 frame, u64 flags)
{
    if (as == nullptr || (virt & 0xFFFULL) != 0 || virt > kUserLastPage || (frame & 0xFFFULL) != 0)
    {
        return false;
    }
    if ((flags & (duetos::mm::kPageWritable | duetos::mm::kPageUserEverWritable)) != 0 &&
        (flags & duetos::mm::kPageNoExecute) == 0)
    {
        return false; // W^X
    }

    std::lock_guard<std::mutex> mguard(as->mutation_lock);
    if (as->reserved_va_active && virt < as->reserved_hi && virt + kPageSize > as->reserved_lo)
    {
        return false;
    }

    bool need_grow = false;
    u16 next_cap = as->region_capacity;
    {
        std::lock_guard<std::mutex> rguard(as->regions_lock);
        if (as->regions.size() >= as->frame_budget)
        {
            return false;
        }
        if (as->ptes.find(virt) != as->ptes.end())
        {
            return false;
        }
        if (as->regions.size() == as->region_capacity)
        {
            need_grow = true;
            u32 cap = static_cast<u32>(as->region_capacity) * 2u;
            if (cap > as->frame_budget)
            {
                cap = static_cast<u32>(as->frame_budget);
            }
            next_cap = static_cast<u16>(cap);
        }
    }

    if (need_grow && !as->alloc->TryHeapAlloc())
    {
        return false;
    }
    // Simulate intermediate PT allocation on first mapping in a 2 MiB window.
    const u64 pt_frame = as->alloc->AllocateFrame();
    if (pt_frame == duetos::mm::kNullFrame)
    {
        if (need_grow)
        {
            as->alloc->HeapFree();
        }
        return false;
    }

    {
        std::lock_guard<std::mutex> rguard(as->regions_lock);
        if (need_grow)
        {
            as->region_capacity = next_cap;
        }
        const u64 pte =
            (frame & 0x000FFFFFFFFFF000ULL) | duetos::mm::UserPteStickyFlagsForMap(flags) | duetos::mm::kPagePresent;
        as->ptes[virt] = pte;
        as->regions.push_back(ModelRegion{virt, frame, 0});
    }
    // Release simulated scratch PT frame cleanly and retire old regions array if grown.
    EXPECT_TRUE(as->alloc->FreeFrame(pt_frame));
    if (need_grow)
    {
        as->alloc->HeapFree();
    }
    return true;
}

bool ModelUnmapUserPageIfFrame(ModelAddressSpace* as, u64 virt, u64 expected_frame)
{
    if (as == nullptr || expected_frame == duetos::mm::kNullFrame || (expected_frame & 0xFFFULL) != 0 ||
        (virt & 0xFFFULL) != 0 || virt > kUserLastPage)
    {
        return false;
    }
    std::lock_guard<std::mutex> mguard(as->mutation_lock);
    if ((as->reserved_va_active && virt < as->reserved_hi && virt + kPageSize > as->reserved_lo) ||
        (as->leased_va_active && virt < as->leased_hi && virt + kPageSize > as->leased_lo))
    {
        return false;
    }
    u64 retired_frame = duetos::mm::kNullFrame;
    {
        std::lock_guard<std::mutex> rguard(as->regions_lock);
        std::size_t found = as->regions.size();
        for (std::size_t i = 0; i < as->regions.size(); ++i)
        {
            if (as->regions[i].vaddr == virt)
            {
                found = i;
                break;
            }
        }
        if (found == as->regions.size() || as->regions[found].frame != expected_frame)
        {
            return false;
        }
        auto it = as->ptes.find(virt);
        if (it == as->ptes.end() || (it->second & 0x000FFFFFFFFFF000ULL) != expected_frame)
        {
            return false;
        }
        retired_frame = as->regions[found].frame;
        as->ptes.erase(it);
        as->regions[found] = as->regions.back();
        as->regions.pop_back();
    }
    EXPECT_TRUE(as->alloc->FreeFrame(retired_frame));
    return true;
}

duetos::mm::AddressSpaceRegionCopyStatus ModelCopyRegionPageByIndex(ModelAddressSpace* as, u16 index, u64* vaddr_out,
                                                                    void* kernel_dst)
{
    if (vaddr_out != nullptr)
    {
        *vaddr_out = 0;
    }
    if (as == nullptr || vaddr_out == nullptr || kernel_dst == nullptr)
    {
        return duetos::mm::AddressSpaceRegionCopyStatus::InvalidArgument;
    }
    std::lock_guard<std::mutex> mguard(as->mutation_lock);
    u64 vaddr = 0;
    u64 frame = duetos::mm::kNullFrame;
    {
        std::lock_guard<std::mutex> rguard(as->regions_lock);
        if (index >= as->regions.size())
        {
            return duetos::mm::AddressSpaceRegionCopyStatus::EndOfTable;
        }
        const ModelRegion& region = as->regions[index];
        auto it = as->ptes.find(region.vaddr);
        constexpr u64 kReadable = duetos::mm::kPagePresent | duetos::mm::kPageUser;
        if (it == as->ptes.end() || (it->second & kReadable) != kReadable ||
            (it->second & 0x000FFFFFFFFFF000ULL) != region.frame)
        {
            return duetos::mm::AddressSpaceRegionCopyStatus::CorruptLedger;
        }
        vaddr = region.vaddr;
        frame = region.frame;
    }
    const u8* src = as->alloc->PhysToVirt(frame);
    if (src == nullptr)
    {
        return duetos::mm::AddressSpaceRegionCopyStatus::CorruptLedger;
    }
    std::memcpy(kernel_dst, src, static_cast<std::size_t>(kPageSize));
    *vaddr_out = vaddr;
    return duetos::mm::AddressSpaceRegionCopyStatus::Ok;
}

std::unique_ptr<ModelAddressSpace> ModelForkLocked(ModelAddressSpace* parent)
{
    auto child = CreateModelAs(parent->alloc, parent->frame_budget);
    if (!child)
    {
        return nullptr;
    }
    u16 count = 0;
    {
        std::lock_guard<std::mutex> rguard(parent->regions_lock);
        count = static_cast<u16>(parent->regions.size());
    }
    for (u16 i = 0; i < count; ++i)
    {
        ModelRegion reg{};
        u64 parent_pte = 0;
        {
            std::lock_guard<std::mutex> rguard(parent->regions_lock);
            reg = parent->regions[i];
            auto it = parent->ptes.find(reg.vaddr);
            parent_pte = (it != parent->ptes.end()) ? it->second : 0;
        }
        if (parent_pte == 0 || (parent_pte & 0x000FFFFFFFFFF000ULL) != reg.frame)
        {
            DestroyModelAs(child);
            return nullptr;
        }
        const u64 flags = duetos::mm::UserPteFlagsForFork(parent_pte & ~0x000FFFFFFFFFF000ULL);
        const u64 child_frame = parent->alloc->AllocateFrame();
        if (child_frame == duetos::mm::kNullFrame)
        {
            DestroyModelAs(child);
            return nullptr;
        }
        std::memcpy(parent->alloc->PhysToVirt(child_frame), parent->alloc->PhysToVirt(reg.frame),
                    static_cast<std::size_t>(kPageSize));
        if (!ModelMapUserPage(child.get(), reg.vaddr, child_frame, flags))
        {
            EXPECT_TRUE(parent->alloc->FreeFrame(child_frame));
            DestroyModelAs(child);
            return nullptr;
        }
    }
    return child;
}

bool ModelMapBorrowedRange(ModelAddressSpace* as, u64 virt, const u64* frames, u64 count, u64 flags)
{
    if (as == nullptr || frames == nullptr || count == 0 || count > duetos::mm::kMaxBorrowedRangePages ||
        (virt & 0xFFFULL) != 0)
    {
        return false;
    }
    const u64 last_off = (count - 1) * kPageSize;
    if (virt > kUserLastPage || last_off > kUserLastPage - virt)
    {
        return false;
    }
    if ((flags & (duetos::mm::kPageWritable | duetos::mm::kPageUserEverWritable)) != 0 &&
        (flags & duetos::mm::kPageNoExecute) == 0)
    {
        return false;
    }
    std::lock_guard<std::mutex> mguard(as->mutation_lock);
    std::lock_guard<std::mutex> rguard(as->regions_lock);
    for (u64 i = 0; i < count; ++i)
    {
        if (as->ptes.find(virt + i * kPageSize) != as->ptes.end())
        {
            return false;
        }
    }
    for (u64 i = 0; i < count; ++i)
    {
        as->ptes[virt + i * kPageSize] = (frames[i] & 0x000FFFFFFFFFF000ULL) |
                                         duetos::mm::UserPteStickyFlagsForMap(flags) | duetos::mm::kPagePresent;
    }
    return true;
}

bool ModelUnmapBorrowedRangeExpected(ModelAddressSpace* as, u64 virt, const u64* expected_frames, u64 count)
{
    if (as == nullptr || expected_frames == nullptr || count == 0 || count > duetos::mm::kMaxBorrowedRangePages ||
        (virt & 0xFFFULL) != 0)
    {
        return false;
    }
    const u64 last_off = (count - 1) * kPageSize;
    if (virt > kUserLastPage || last_off > kUserLastPage - virt)
    {
        return false;
    }
    std::lock_guard<std::mutex> mguard(as->mutation_lock);
    std::lock_guard<std::mutex> rguard(as->regions_lock);
    for (u64 i = 0; i < count; ++i)
    {
        auto it = as->ptes.find(virt + i * kPageSize);
        if (it == as->ptes.end() || (it->second & 0x000FFFFFFFFFF000ULL) != expected_frames[i])
        {
            return false;
        }
    }
    for (u64 i = 0; i < count; ++i)
    {
        as->ptes.erase(virt + i * kPageSize);
    }
    return true;
}

// ============================================================================
// Host Win32 Section Pool + Process Handle/View Ledger model
// ============================================================================

enum class ModelSectionState : u8
{
    Free,
    Constructing,
    Live,
    Retiring,
};

struct ModelDecodedProtect
{
    u64 pte_flags = 0;
    u8 access = 0;
};

bool ModelDecodeProtect(u32 win32_protect, ModelDecodedProtect* out)
{
    constexpr u32 kRo = 0x02u;
    constexpr u32 kRw = 0x04u;
    constexpr u32 kExec = 0x10u;
    constexpr u32 kExecRead = 0x20u;
    ModelDecodedProtect d{duetos::mm::kPagePresent | duetos::mm::kPageUser, 0u};
    switch (win32_protect)
    {
    case kRo:
        d.pte_flags |= duetos::mm::kPageNoExecute;
        d.access = 1u;
        break;
    case kRw:
        d.pte_flags |= duetos::mm::kPageWritable | duetos::mm::kPageNoExecute;
        d.access = 3u;
        break;
    case kExec:
        d.access = 4u;
        break;
    case kExecRead:
        d.access = 5u;
        break;
    default:
        return false;
    }
    *out = d;
    return true;
}

struct ModelSectionSlot
{
    ModelSectionState state = ModelSectionState::Free;
    u32 generation = 0;
    u32 num_pages = 0;
    u32 refcount = 0;
    u32 max_page_protect = 0;
    u32 active_views = 0;
    std::vector<u64> frames;
    bool has_writable_view = false;
    bool has_executable_view = false;
    std::mutex map_mutex;
};

struct ModelSectionPool
{
    FaultInjectedAllocator* alloc = nullptr;
    std::mutex lock;
    ModelSectionSlot pool[duetos::subsystems::win32::section::kSectionPoolCap];
    u64 charged_objects = 0;
    u64 charged_pages = 0;

    bool Create(u64 size_bytes, u32 page_protect, duetos::subsystems::win32::section::SectionKey* key_out)
    {
        using duetos::subsystems::win32::section::kInvalidSectionKey;
        using duetos::subsystems::win32::section::kSectionMaxBytes;
        using duetos::subsystems::win32::section::kSectionMaxGeneration;
        using duetos::subsystems::win32::section::kSectionPoolCap;
        using duetos::subsystems::win32::section::SectionKey;

        *key_out = kInvalidSectionKey;
        ModelDecodedProtect max_p{};
        if (size_bytes == 0 || size_bytes > kSectionMaxBytes || !ModelDecodeProtect(page_protect, &max_p))
        {
            return false;
        }
        const u32 num_pages = static_cast<u32>((size_bytes + kPageSize - 1) / kPageSize);
        SectionKey key = kInvalidSectionKey;
        {
            std::lock_guard<std::mutex> guard(lock);
            for (u32 slot = 0; slot < kSectionPoolCap; ++slot)
            {
                ModelSectionSlot& s = pool[slot];
                if (s.state != ModelSectionState::Free || s.generation >= kSectionMaxGeneration)
                {
                    continue;
                }
                ++s.generation;
                s.state = ModelSectionState::Constructing;
                s.num_pages = 0;
                s.refcount = 0;
                s.max_page_protect = 0;
                s.active_views = 0;
                s.frames.clear();
                s.has_writable_view = false;
                s.has_executable_view = false;
                ++charged_objects;
                charged_pages += num_pages;
                key = SectionKey{slot, s.generation};
                break;
            }
        }
        if (!duetos::subsystems::win32::section::SectionKeyIsValid(key))
        {
            return false;
        }

        if (!alloc->TryHeapAlloc())
        {
            std::lock_guard<std::mutex> guard(lock);
            pool[key.slot].state = ModelSectionState::Free;
            --charged_objects;
            charged_pages -= num_pages;
            return false;
        }

        std::vector<u64> frames(num_pages, duetos::mm::kNullFrame);
        for (u32 i = 0; i < num_pages; ++i)
        {
            const u64 f = alloc->AllocateFrame();
            if (f == duetos::mm::kNullFrame)
            {
                for (u32 j = 0; j < i; ++j)
                {
                    EXPECT_TRUE(alloc->FreeFrame(frames[j]));
                }
                alloc->HeapFree();
                std::lock_guard<std::mutex> guard(lock);
                pool[key.slot].state = ModelSectionState::Free;
                --charged_objects;
                charged_pages -= num_pages;
                return false;
            }
            frames[i] = f;
        }

        {
            std::lock_guard<std::mutex> guard(lock);
            ModelSectionSlot& s = pool[key.slot];
            s.frames = std::move(frames);
            s.num_pages = num_pages;
            s.max_page_protect = page_protect;
            s.active_views = 0;
            s.refcount = 1;
            s.has_writable_view = false;
            s.has_executable_view = false;
            s.state = ModelSectionState::Live;
        }
        *key_out = key;
        return true;
    }

    bool Retain(duetos::subsystems::win32::section::SectionKey key)
    {
        if (!duetos::subsystems::win32::section::SectionKeyIsValid(key))
        {
            return false;
        }
        std::lock_guard<std::mutex> guard(lock);
        ModelSectionSlot& s = pool[key.slot];
        if (s.state != ModelSectionState::Live || s.generation != key.generation || s.refcount == 0 ||
            s.refcount == ~0u)
        {
            return false;
        }
        ++s.refcount;
        return true;
    }

    void Release(duetos::subsystems::win32::section::SectionKey key)
    {
        if (!duetos::subsystems::win32::section::SectionKeyIsValid(key))
        {
            return;
        }
        std::vector<u64> doomed;
        u32 doomed_pages = 0;
        {
            std::lock_guard<std::mutex> guard(lock);
            ModelSectionSlot& s = pool[key.slot];
            if (s.state != ModelSectionState::Live || s.generation != key.generation || s.refcount == 0)
            {
                return;
            }
            --s.refcount;
            if (s.refcount != 0)
            {
                return;
            }
            s.state = ModelSectionState::Retiring;
            doomed = std::move(s.frames);
            doomed_pages = s.num_pages;
            s.num_pages = 0;
            s.max_page_protect = 0;
            s.active_views = 0;
            s.has_writable_view = false;
            s.has_executable_view = false;
        }
        for (u64 f : doomed)
        {
            EXPECT_TRUE(alloc->FreeFrame(f));
        }
        alloc->HeapFree();
        {
            std::lock_guard<std::mutex> guard(lock);
            --charged_objects;
            charged_pages -= doomed_pages;
            ModelSectionSlot& s = pool[key.slot];
            if (s.state == ModelSectionState::Retiring && s.generation == key.generation)
            {
                s.state = ModelSectionState::Free;
            }
        }
    }

    bool ViewProtectCompatible(duetos::subsystems::win32::section::SectionKey key, u32 view_protect)
    {
        ModelDecodedProtect view{};
        if (!duetos::subsystems::win32::section::SectionKeyIsValid(key) || !ModelDecodeProtect(view_protect, &view))
        {
            return false;
        }
        const bool grants_write = (view.pte_flags & duetos::mm::kPageWritable) != 0;
        const bool grants_exec = (view.pte_flags & duetos::mm::kPageNoExecute) == 0;
        std::lock_guard<std::mutex> guard(lock);
        const ModelSectionSlot& s = pool[key.slot];
        ModelDecodedProtect max_p{};
        return s.state == ModelSectionState::Live && s.generation == key.generation && s.refcount != 0 &&
               ModelDecodeProtect(s.max_page_protect, &max_p) && (view.access & static_cast<u8>(~max_p.access)) == 0 &&
               !(grants_exec && s.has_writable_view) && !(grants_write && s.has_executable_view);
    }

    bool MapAndRetainView(duetos::subsystems::win32::section::SectionKey key, ModelAddressSpace* target_as, u64 base_va,
                          u32 view_protect)
    {
        ModelDecodedProtect view{};
        if (!duetos::subsystems::win32::section::SectionKeyIsValid(key) || target_as == nullptr ||
            (base_va & 0xFFFULL) != 0 || !ModelDecodeProtect(view_protect, &view))
        {
            return false;
        }
        if (!Retain(key))
        {
            return false;
        }
        bool mapped = false;
        {
            ModelSectionSlot& slot = pool[key.slot];
            std::lock_guard<std::mutex> map_guard(slot.map_mutex);
            std::vector<u64> frames_copy;
            u32 max_prot = 0;
            bool has_w = false;
            bool has_x = false;
            bool live = false;
            {
                std::lock_guard<std::mutex> guard(lock);
                if (slot.state == ModelSectionState::Live && slot.generation == key.generation && slot.refcount != 0 &&
                    slot.num_pages != 0)
                {
                    frames_copy = slot.frames;
                    max_prot = slot.max_page_protect;
                    has_w = slot.has_writable_view;
                    has_x = slot.has_executable_view;
                    live = true;
                }
            }
            ModelDecodedProtect max_p{};
            if (live && ModelDecodeProtect(max_prot, &max_p) && (view.access & static_cast<u8>(~max_p.access)) == 0)
            {
                u64 flags = view.pte_flags;
                const bool grants_w = (flags & duetos::mm::kPageWritable) != 0;
                const bool grants_x = (flags & duetos::mm::kPageNoExecute) == 0;
                const u64 last_off = static_cast<u64>(frames_copy.size() - 1) * kPageSize;
                if (base_va <= kUserLastPage && last_off <= kUserLastPage - base_va && !(grants_x && has_w) &&
                    !(grants_w && has_x))
                {
                    if (has_w)
                    {
                        flags |= duetos::mm::kPageUserEverWritable;
                    }
                    mapped = ModelMapBorrowedRange(target_as, base_va, frames_copy.data(), frames_copy.size(), flags);
                    if (mapped)
                    {
                        std::lock_guard<std::mutex> guard(lock);
                        EXPECT_TRUE(slot.state == ModelSectionState::Live && slot.generation == key.generation);
                        slot.has_writable_view = slot.has_writable_view || grants_w;
                        slot.has_executable_view = slot.has_executable_view || grants_x;
                        ++slot.active_views;
                    }
                }
            }
        }
        if (!mapped)
        {
            Release(key);
        }
        return mapped;
    }

    bool UnmapAndReleaseView(duetos::subsystems::win32::section::SectionKey key, ModelAddressSpace* target_as,
                             u64 base_va)
    {
        if (!duetos::subsystems::win32::section::SectionKeyIsValid(key) || target_as == nullptr ||
            (base_va & 0xFFFULL) != 0)
        {
            return false;
        }
        if (!Retain(key))
        {
            return false;
        }
        bool unmapped = false;
        {
            ModelSectionSlot& slot = pool[key.slot];
            std::lock_guard<std::mutex> map_guard(slot.map_mutex);
            std::vector<u64> frames_copy;
            bool eligible = false;
            {
                std::lock_guard<std::mutex> guard(lock);
                if (slot.state == ModelSectionState::Live && slot.generation == key.generation && slot.refcount != 0 &&
                    slot.active_views != 0 && slot.num_pages != 0)
                {
                    frames_copy = slot.frames;
                    eligible = true;
                }
            }
            if (eligible)
            {
                const u64 last_off = static_cast<u64>(frames_copy.size() - 1) * kPageSize;
                if (base_va <= kUserLastPage && last_off <= kUserLastPage - base_va)
                {
                    unmapped =
                        ModelUnmapBorrowedRangeExpected(target_as, base_va, frames_copy.data(), frames_copy.size());
                    if (unmapped)
                    {
                        std::lock_guard<std::mutex> guard(lock);
                        EXPECT_TRUE(slot.active_views > 0);
                        --slot.active_views;
                    }
                }
            }
        }
        Release(key);
        if (unmapped)
        {
            Release(key);
        }
        return unmapped;
    }
};

// ============================================================================
// Host Multi-Threaded fork() Sibling Quiescence Model
// ============================================================================

struct ModelTask
{
    u64 tid = 0;
    bool dead = false;
    u32 suspend_count = 0;
    std::atomic<u32> on_cpu{0};
    bool stuck_unquiesceable = false;

    ModelTask(u64 t, bool d, u32 sc, u32 oc, bool stuck)
        : tid(t), dead(d), suspend_count(sc), on_cpu(oc), stuck_unquiesceable(stuck)
    {
    }
};

struct ModelForkScheduler
{
    std::mutex sched_lock;
    std::vector<ModelTask*> tasks;
    u64 yield_count = 0;
    u64 resched_ipi_count = 0;

    duetos::sched::ForkQuiesceStatus QuiesceSiblings(u64 self_tid, duetos::sched::ForkSiblingQuiesceSet* out_set,
                                                     u32 max_yields = 256)
    {
        *out_set = duetos::sched::ForkSiblingQuiesceSet{};
        {
            std::lock_guard<std::mutex> guard(sched_lock);
            for (ModelTask* t : tasks)
            {
                if (t->tid == self_tid || t->dead)
                {
                    continue;
                }
                if (out_set->count >= duetos::sched::ForkSiblingQuiesceSet::kMaxSiblings)
                {
                    for (u32 i = 0; i < out_set->count; ++i)
                    {
                        for (ModelTask* rb : tasks)
                        {
                            if (rb->tid == out_set->tids[i] && rb->suspend_count > 0)
                            {
                                --rb->suspend_count;
                            }
                        }
                    }
                    *out_set = duetos::sched::ForkSiblingQuiesceSet{};
                    return duetos::sched::ForkQuiesceStatus::TooManySiblings;
                }
                if (t->suspend_count == ~0u)
                {
                    for (u32 i = 0; i < out_set->count; ++i)
                    {
                        for (ModelTask* rb : tasks)
                        {
                            if (rb->tid == out_set->tids[i] && rb->suspend_count > 0)
                            {
                                --rb->suspend_count;
                            }
                        }
                    }
                    *out_set = duetos::sched::ForkSiblingQuiesceSet{};
                    return duetos::sched::ForkQuiesceStatus::SuspendOverflow;
                }
                out_set->tids[out_set->count++] = t->tid;
                ++t->suspend_count;
                if (t->on_cpu.load(std::memory_order_acquire) != 0)
                {
                    ++resched_ipi_count;
                }
            }
            out_set->active = true;
        }
        if (out_set->count == 0)
        {
            return duetos::sched::ForkQuiesceStatus::Ok;
        }

        for (u32 attempt = 0; attempt < max_yields; ++attempt)
        {
            bool any_on_cpu = false;
            {
                std::lock_guard<std::mutex> guard(sched_lock);
                for (u32 i = 0; i < out_set->count; ++i)
                {
                    for (ModelTask* t : tasks)
                    {
                        if (t->tid == out_set->tids[i] && !t->dead && t->on_cpu.load(std::memory_order_acquire) != 0)
                        {
                            any_on_cpu = true;
                        }
                    }
                }
            }
            if (!any_on_cpu)
            {
                return duetos::sched::ForkQuiesceStatus::Ok;
            }
            if ((attempt & 7u) == 0)
            {
                ++resched_ipi_count;
            }
            ++yield_count;
            if (max_yields > 32u && (attempt & 15u) == 15u)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            else
            {
                std::this_thread::yield();
            }
        }
        ResumeSiblings(out_set);
        return duetos::sched::ForkQuiesceStatus::TimedOut;
    }

    void ResumeSiblings(duetos::sched::ForkSiblingQuiesceSet* set)
    {
        if (set == nullptr || !set->active)
        {
            return;
        }
        std::lock_guard<std::mutex> guard(sched_lock);
        for (u32 i = 0; i < set->count; ++i)
        {
            for (ModelTask* t : tasks)
            {
                if (t->tid == set->tids[i] && !t->dead && t->suspend_count > 0)
                {
                    --t->suspend_count;
                }
            }
        }
        *set = duetos::sched::ForkSiblingQuiesceSet{};
    }
};

// ============================================================================
// Test 1: Kernel header sticky W^X, SectionKey, and ForkQuiesce invariants
// ============================================================================

void TestHeaderInvariants()
{
    using namespace duetos::mm;
    using namespace duetos::subsystems::win32::section;

    const u64 rw_flags = UserPteStickyFlagsForMap(kPagePresent | kPageUser | kPageWritable | kPageNoExecute);
    EXPECT_NE(rw_flags & kPageUserEverWritable, 0ULL);

    const u64 ro_after_rw = UserPteMergedFlagsForProtect(rw_flags, kPagePresent | kPageUser | kPageNoExecute);
    EXPECT_NE(ro_after_rw & kPageUserEverWritable, 0ULL);
    EXPECT_TRUE(UserProtectGrantsExecOnEverWritable(ro_after_rw, kPagePresent | kPageUser));

    const u64 clean_rx = UserPteStickyFlagsForMap(kPagePresent | kPageUser);
    EXPECT_EQ(clean_rx & kPageUserEverWritable, 0ULL);
    const u64 ro_after_rx = UserPteMergedFlagsForProtect(clean_rx, kPagePresent | kPageUser | kPageNoExecute);
    EXPECT_FALSE(UserProtectGrantsExecOnEverWritable(ro_after_rx, kPagePresent | kPageUser));

    const u64 jit_rx = UserPteFlagsForJitFlip(0x200000ULL, true);
    EXPECT_TRUE(UserPteIsJit(jit_rx));
    EXPECT_EQ(jit_rx & kPageWritable, 0ULL);
    EXPECT_EQ(jit_rx & kPageNoExecute, 0ULL);
    const u64 forked_jit = UserPteFlagsForFork(jit_rx);
    EXPECT_EQ(forked_jit & kPageUserJit, 0ULL);
    EXPECT_NE(forked_jit & kPageNoExecute, 0ULL);
    EXPECT_NE(forked_jit & kPageUserEverWritable, 0ULL);

    EXPECT_FALSE(SectionKeyIsValid(kInvalidSectionKey));
    EXPECT_FALSE(SectionKeyIsValid(SectionKey{0, 0}));
    EXPECT_FALSE(SectionKeyIsValid(SectionKey{kSectionPoolCap, 1}));
    EXPECT_FALSE(SectionKeyIsValid(SectionKey{0, kSectionMaxGeneration + 1}));
    EXPECT_TRUE(SectionKeyIsValid(SectionKey{0, 1}));
    EXPECT_TRUE(SectionKeyIsValid(SectionKey{kSectionPoolCap - 1, kSectionMaxGeneration}));

    EXPECT_EQ(duetos::sched::ForkSiblingQuiesceSet::kMaxSiblings, 32u);
}

// ============================================================================
// Test 2: Allocation-failure injection during MapUserPage / Fork / SectionCreate
// ============================================================================

void TestAllocationFailureInjection()
{
    FaultInjectedAllocator alloc;
    constexpr u64 kRwNx =
        duetos::mm::kPagePresent | duetos::mm::kPageUser | duetos::mm::kPageWritable | duetos::mm::kPageNoExecute;

    // 2a. Sweep every heap and frame failure point during CreateModelAs + MapUserPage (incl. table growth).
    for (u64 fail_at = 0; fail_at < 8; ++fail_at)
    {
        alloc.SetFailHeapAfter(fail_at);
        auto as = CreateModelAs(&alloc, 16);
        if (as)
        {
            for (u64 i = 0; i < 6; ++i)
            {
                const u64 f = alloc.AllocateFrame();
                if (f != duetos::mm::kNullFrame)
                {
                    if (!ModelMapUserPage(as.get(), 0x10000000ULL + i * kPageSize, f, kRwNx))
                    {
                        EXPECT_TRUE(alloc.FreeFrame(f));
                    }
                }
            }
            DestroyModelAs(as);
        }
        alloc.ResetFaults();
        EXPECT_EQ(alloc.LiveFrameCount(), 0ULL);
        EXPECT_EQ(alloc.LiveHeapCount(), 0ULL);
    }

    for (u64 fail_at = 0; fail_at < 14; ++fail_at)
    {
        alloc.SetFailFrameAfter(fail_at);
        auto as = CreateModelAs(&alloc, 8);
        if (as)
        {
            for (u64 i = 0; i < 6; ++i)
            {
                const u64 f = alloc.AllocateFrame();
                if (f != duetos::mm::kNullFrame)
                {
                    if (!ModelMapUserPage(as.get(), 0x20000000ULL + i * kPageSize, f, kRwNx))
                    {
                        EXPECT_TRUE(alloc.FreeFrame(f));
                    }
                }
            }
            DestroyModelAs(as);
        }
        alloc.ResetFaults();
        EXPECT_EQ(alloc.LiveFrameCount(), 0ULL);
        EXPECT_EQ(alloc.LiveHeapCount(), 0ULL);
    }

    // 2b. Sweep every frame & heap failure point during AddressSpaceFork of a 6-page parent.
    auto parent = CreateModelAs(&alloc, 16);
    EXPECT_TRUE(parent != nullptr);
    if (!parent)
    {
        return;
    }
    for (u64 i = 0; i < 6; ++i)
    {
        const u64 f = alloc.AllocateFrame();
        EXPECT_TRUE(f != duetos::mm::kNullFrame);
        if (f == duetos::mm::kNullFrame)
        {
            return;
        }
        std::memset(alloc.PhysToVirt(f), static_cast<int>(0xA0u + i), static_cast<std::size_t>(kPageSize));
        EXPECT_TRUE(ModelMapUserPage(parent.get(), 0x30000000ULL + i * kPageSize, f, kRwNx));
    }
    const u64 baseline_frames = alloc.LiveFrameCount();
    const u64 baseline_heaps = alloc.LiveHeapCount();

    bool saw_fork_fail = false;
    bool saw_fork_ok = false;
    for (u64 fail_at = 0; fail_at <= 16; ++fail_at)
    {
        alloc.SetFailFrameAfter(fail_at);
        std::unique_ptr<ModelAddressSpace> child;
        {
            std::lock_guard<std::mutex> mguard(parent->mutation_lock);
            child = ModelForkLocked(parent.get());
        }
        alloc.ResetFaults();
        if (child)
        {
            saw_fork_ok = true;
            EXPECT_EQ(child->regions.size(), 6u);
            DestroyModelAs(child);
        }
        else
        {
            saw_fork_fail = true;
        }
        EXPECT_EQ(alloc.LiveFrameCount(), baseline_frames);
        EXPECT_EQ(alloc.LiveHeapCount(), baseline_heaps);
    }
    EXPECT_TRUE(saw_fork_fail);
    EXPECT_TRUE(saw_fork_ok);

    for (u64 fail_at = 0; fail_at <= 8; ++fail_at)
    {
        alloc.SetFailHeapAfter(fail_at);
        std::unique_ptr<ModelAddressSpace> child;
        {
            std::lock_guard<std::mutex> mguard(parent->mutation_lock);
            child = ModelForkLocked(parent.get());
        }
        alloc.ResetFaults();
        if (child)
        {
            DestroyModelAs(child);
        }
        EXPECT_EQ(alloc.LiveFrameCount(), baseline_frames);
        EXPECT_EQ(alloc.LiveHeapCount(), baseline_heaps);
    }
    DestroyModelAs(parent);
    EXPECT_EQ(alloc.LiveFrameCount(), 0ULL);
    EXPECT_EQ(alloc.LiveHeapCount(), 0ULL);

    // 2c. Sweep every heap & frame failure point during SectionCreate (4-page section).
    ModelSectionPool sec_pool;
    sec_pool.alloc = &alloc;
    for (u64 fail_at = 0; fail_at <= 6; ++fail_at)
    {
        alloc.SetFailFrameAfter(fail_at);
        duetos::subsystems::win32::section::SectionKey key{};
        const bool ok = sec_pool.Create(4 * kPageSize, 0x04u, &key);
        alloc.ResetFaults();
        if (ok)
        {
            sec_pool.Release(key);
        }
        EXPECT_EQ(alloc.LiveFrameCount(), 0ULL);
        EXPECT_EQ(alloc.LiveHeapCount(), 0ULL);
        EXPECT_EQ(sec_pool.charged_objects, 0ULL);
        EXPECT_EQ(sec_pool.charged_pages, 0ULL);
    }
    alloc.SetFailHeapAfter(0);
    {
        duetos::subsystems::win32::section::SectionKey key{};
        EXPECT_FALSE(sec_pool.Create(2 * kPageSize, 0x04u, &key));
    }
    alloc.ResetFaults();
    EXPECT_EQ(alloc.LiveFrameCount(), 0ULL);
    EXPECT_EQ(alloc.LiveHeapCount(), 0ULL);
    EXPECT_EQ(sec_pool.charged_objects, 0ULL);
    EXPECT_EQ(sec_pool.charged_pages, 0ULL);
}

// ============================================================================
// Test 3: Atomic UnmapUserPageIfFrame TOCTOU defense & CopyUserRegionPageByIndex
// ============================================================================

void TestAtomicExactUnmapAndIndexedCopy()
{
    FaultInjectedAllocator alloc;
    auto as = CreateModelAs(&alloc, 32);
    EXPECT_TRUE(as != nullptr);
    if (!as)
    {
        return;
    }
    constexpr u64 kRwNx =
        duetos::mm::kPagePresent | duetos::mm::kPageUser | duetos::mm::kPageWritable | duetos::mm::kPageNoExecute;
    constexpr u64 kVa = 0x40000000ULL;

    const u64 f1 = alloc.AllocateFrame();
    const u64 f2 = alloc.AllocateFrame();
    EXPECT_TRUE(f1 != duetos::mm::kNullFrame && f2 != duetos::mm::kNullFrame);
    if (f1 == duetos::mm::kNullFrame || f2 == duetos::mm::kNullFrame)
    {
        return;
    }
    std::memset(alloc.PhysToVirt(f1), 0x5Au, static_cast<std::size_t>(kPageSize));
    EXPECT_TRUE(ModelMapUserPage(as.get(), kVa, f1, kRwNx));

    // Exact-frame unmap rejects null, unaligned, wrong frame, reserved, and leased pages.
    EXPECT_FALSE(ModelUnmapUserPageIfFrame(as.get(), kVa, duetos::mm::kNullFrame));
    EXPECT_FALSE(ModelUnmapUserPageIfFrame(as.get(), kVa, f1 + 1));
    EXPECT_FALSE(ModelUnmapUserPageIfFrame(as.get(), kVa, f2));
    as->leased_va_active = true;
    as->leased_lo = kVa;
    as->leased_hi = kVa + kPageSize;
    EXPECT_FALSE(ModelUnmapUserPageIfFrame(as.get(), kVa, f1));
    as->leased_va_active = false;

    // Indexed region copy reads exact bytes & VA, returns EndOfTable past end, InvalidArgument on null.
    u8 buf[kPageSize]{};
    u64 copied_va = 0;
    EXPECT_EQ(ModelCopyRegionPageByIndex(as.get(), 0, &copied_va, buf), duetos::mm::AddressSpaceRegionCopyStatus::Ok);
    EXPECT_EQ(copied_va, kVa);
    EXPECT_EQ(buf[0], 0x5Au);
    EXPECT_EQ(buf[kPageSize - 1], 0x5Au);
    EXPECT_EQ(ModelCopyRegionPageByIndex(as.get(), 1, &copied_va, buf),
              duetos::mm::AddressSpaceRegionCopyStatus::EndOfTable);
    EXPECT_EQ(ModelCopyRegionPageByIndex(nullptr, 0, &copied_va, buf),
              duetos::mm::AddressSpaceRegionCopyStatus::InvalidArgument);

    // Matching exact unmap succeeds once and rejects replay.
    EXPECT_TRUE(ModelUnmapUserPageIfFrame(as.get(), kVa, f1));
    EXPECT_FALSE(ModelUnmapUserPageIfFrame(as.get(), kVa, f1));
    EXPECT_TRUE(alloc.FreeFrame(f2));

    // Multi-threaded TOCTOU test: remapper alternates fresh frames vs UnmapIfFrame(stale) + scanner.
    std::atomic<bool> stop{false};
    std::atomic<u64> current_protected_frame{0};
    std::atomic<u64> unmapped_protected_violations{0};

    std::thread remapper(
        [&]()
        {
            for (int iter = 0; iter < 300; ++iter)
            {
                const u64 fa = alloc.AllocateFrame();
                EXPECT_TRUE(fa != duetos::mm::kNullFrame);
                if (fa == duetos::mm::kNullFrame)
                {
                    break;
                }
                std::memset(alloc.PhysToVirt(fa), 0x11, static_cast<std::size_t>(kPageSize));
                if (ModelMapUserPage(as.get(), kVa, fa, kRwNx))
                {
                    (void)ModelUnmapUserPageIfFrame(as.get(), kVa, fa);
                }
                else
                {
                    EXPECT_TRUE(alloc.FreeFrame(fa));
                }
                const u64 fb = alloc.AllocateFrame();
                EXPECT_TRUE(fb != duetos::mm::kNullFrame);
                if (fb == duetos::mm::kNullFrame)
                {
                    break;
                }
                std::memset(alloc.PhysToVirt(fb), 0x22, static_cast<std::size_t>(kPageSize));
                current_protected_frame.store(fb, std::memory_order_release);
                if (ModelMapUserPage(as.get(), kVa, fb, kRwNx))
                {
                    std::this_thread::yield();
                    if (!ModelUnmapUserPageIfFrame(as.get(), kVa, fb))
                    {
                        ++unmapped_protected_violations;
                    }
                }
                else
                {
                    EXPECT_TRUE(alloc.FreeFrame(fb));
                }
                current_protected_frame.store(0, std::memory_order_release);
            }
            stop.store(true, std::memory_order_release);
        });

    std::thread wrong_unmapper(
        [&]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                const u64 pf = current_protected_frame.load(std::memory_order_acquire);
                // Attempt to unmap with a non-matching frame: must NEVER tear down `pf`.
                (void)ModelUnmapUserPageIfFrame(as.get(), kVa, (pf != 0) ? (pf + kPageSize) : 0x500000ULL);
                u8 scan_buf[kPageSize]{};
                u64 va_out = 0;
                const auto st = ModelCopyRegionPageByIndex(as.get(), 0, &va_out, scan_buf);
                if (st == duetos::mm::AddressSpaceRegionCopyStatus::Ok)
                {
                    EXPECT_EQ(va_out, kVa);
                    EXPECT_TRUE(scan_buf[0] == 0x11u || scan_buf[0] == 0x22u);
                }
                else
                {
                    EXPECT_EQ(st, duetos::mm::AddressSpaceRegionCopyStatus::EndOfTable);
                }
            }
        });

    remapper.join();
    wrong_unmapper.join();
    EXPECT_EQ(unmapped_protected_violations.load(), 0ULL);

    DestroyModelAs(as);
    EXPECT_EQ(alloc.LiveFrameCount(), 0ULL);
    EXPECT_EQ(alloc.LiveHeapCount(), 0ULL);
}

// ============================================================================
// Test 4: Concurrent Section Pin vs Close/Map/Unmap & Sticky W^X Generations
// ============================================================================

void TestSectionConcurrencyAndStickyWx()
{
    FaultInjectedAllocator alloc;
    ModelSectionPool pool;
    pool.alloc = &alloc;
    auto as = CreateModelAs(&alloc, 64);
    EXPECT_TRUE(as != nullptr);
    if (!as)
    {
        return;
    }

    // 4a. Sticky W^X across views & generation recycling.
    duetos::subsystems::win32::section::SectionKey rw_sec{};
    EXPECT_TRUE(pool.Create(2 * kPageSize, 0x04u, &rw_sec));
    EXPECT_FALSE(pool.UnmapAndReleaseView(rw_sec, as.get(), 0x50000000ULL));         // active_views == 0
    EXPECT_FALSE(pool.UnmapAndReleaseView(rw_sec, as.get(), 0xFFFF800000000000ULL)); // kernel-half VA

    EXPECT_TRUE(pool.MapAndRetainView(rw_sec, as.get(), 0x50000000ULL, 0x04u));
    EXPECT_TRUE(pool.MapAndRetainView(rw_sec, as.get(), 0x50010000ULL, 0x02u));
    {
        std::lock_guard<std::mutex> rguard(as->regions_lock);
        const u64 ro_pte = as->ptes.at(0x50010000ULL);
        EXPECT_NE(ro_pte & duetos::mm::kPageUserEverWritable, 0ULL);
        EXPECT_EQ(ro_pte & duetos::mm::kPageWritable, 0ULL);
        EXPECT_NE(ro_pte & duetos::mm::kPageNoExecute, 0ULL);
    }
    EXPECT_FALSE(pool.ViewProtectCompatible(rw_sec, 0x20u));
    EXPECT_TRUE(pool.UnmapAndReleaseView(rw_sec, as.get(), 0x50010000ULL));
    EXPECT_TRUE(pool.UnmapAndReleaseView(rw_sec, as.get(), 0x50000000ULL));
    EXPECT_FALSE(pool.UnmapAndReleaseView(rw_sec, as.get(), 0x50000000ULL)); // double unmap
    EXPECT_FALSE(pool.ViewProtectCompatible(rw_sec, 0x20u));                 // sticky history persists after unmap
    pool.Release(rw_sec);
    EXPECT_FALSE(pool.Retain(rw_sec));

    // Recycled slot advances generation and resets sticky W^X history cleanly.
    duetos::subsystems::win32::section::SectionKey rx_sec{};
    EXPECT_TRUE(pool.Create(kPageSize, 0x20u, &rx_sec));
    EXPECT_EQ(rx_sec.slot, rw_sec.slot);
    EXPECT_EQ(rx_sec.generation, rw_sec.generation + 1u);
    EXPECT_TRUE(pool.ViewProtectCompatible(rx_sec, 0x20u));
    EXPECT_FALSE(pool.ViewProtectCompatible(rx_sec, 0x04u));
    EXPECT_TRUE(pool.MapAndRetainView(rx_sec, as.get(), 0x50020000ULL, 0x20u));
    EXPECT_TRUE(pool.UnmapAndReleaseView(rx_sec, as.get(), 0x50020000ULL));
    pool.Release(rx_sec);
    EXPECT_EQ(pool.charged_objects, 0ULL);
    EXPECT_EQ(pool.charged_pages, 0ULL);

    // 4b. Multi-threaded race: concurrent Retain + Map + Unmap vs Release/Close.
    for (int round = 0; round < 60; ++round)
    {
        duetos::subsystems::win32::section::SectionKey key{};
        EXPECT_TRUE(pool.Create(kPageSize, 0x04u, &key));
        std::atomic<bool> go{false};
        std::vector<std::thread> workers;
        for (int w = 0; w < 4; ++w)
        {
            workers.emplace_back(
                [&, w]()
                {
                    while (!go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    const u64 va = 0x60000000ULL + static_cast<u64>(w) * 0x10000ULL;
                    if (pool.MapAndRetainView(key, as.get(), va, 0x04u))
                    {
                        std::this_thread::yield();
                        EXPECT_TRUE(pool.UnmapAndReleaseView(key, as.get(), va));
                    }
                });
        }
        std::thread closer(
            [&]()
            {
                while (!go.load(std::memory_order_acquire))
                {
                    std::this_thread::yield();
                }
                pool.Release(key);
            });
        go.store(true, std::memory_order_release);
        for (std::thread& t : workers)
        {
            t.join();
        }
        closer.join();
        EXPECT_FALSE(pool.Retain(key));
        EXPECT_EQ(pool.charged_objects, 0ULL);
        EXPECT_EQ(pool.charged_pages, 0ULL);
    }

    DestroyModelAs(as);
    EXPECT_EQ(alloc.LiveFrameCount(), 0ULL);
    EXPECT_EQ(alloc.LiveHeapCount(), 0ULL);
}

// ============================================================================
// Test 5: Coherent Multi-Threaded fork() Sibling Quiescence & Fail-Closed EAGAIN
// ============================================================================

void TestMultiThreadedForkQuiescence()
{
    FaultInjectedAllocator alloc;
    auto parent_as = CreateModelAs(&alloc, 16);
    EXPECT_TRUE(parent_as != nullptr);
    if (!parent_as)
    {
        return;
    }
    constexpr u64 kRwNx =
        duetos::mm::kPagePresent | duetos::mm::kPageUser | duetos::mm::kPageWritable | duetos::mm::kPageNoExecute;
    constexpr u64 kBaseVa = 0x70000000ULL;
    u64 page_frames[4]{};
    for (u64 i = 0; i < 4; ++i)
    {
        page_frames[i] = alloc.AllocateFrame();
        EXPECT_TRUE(page_frames[i] != duetos::mm::kNullFrame);
        if (page_frames[i] == duetos::mm::kNullFrame)
        {
            return;
        }
        EXPECT_TRUE(ModelMapUserPage(parent_as.get(), kBaseVa + i * kPageSize, page_frames[i], kRwNx));
    }

    // 5a. Single-threaded fast path: zero yields, zero IPIs.
    {
        ModelForkScheduler sched;
        ModelTask main_task(1, false, 0, 1, false);
        sched.tasks.push_back(&main_task);
        duetos::sched::ForkSiblingQuiesceSet qset{};
        EXPECT_EQ(sched.QuiesceSiblings(main_task.tid, &qset), duetos::sched::ForkQuiesceStatus::Ok);
        EXPECT_EQ(qset.count, 0u);
        EXPECT_EQ(sched.yield_count, 0ULL);
        EXPECT_EQ(sched.resched_ipi_count, 0ULL);
        sched.ResumeSiblings(&qset);
    }

    // 5b. Multi-threaded coherent snapshot: two sibling writers continuously
    // update all 4 pages with a matching generation stamp while running;
    // when suspend_count > 0 they park off-CPU (`on_cpu = 0`). Every child
    // snapshot must observe 100% identical stamps across all 4 pages + brk.
    {
        ModelForkScheduler sched;
        ModelTask main_task(10, false, 0, 1, false);
        ModelTask sib1(11, false, 0, 0, false);
        ModelTask sib2(12, false, 0, 0, false);
        sched.tasks = {&main_task, &sib1, &sib2};

        std::mutex vm_transaction_lock;
        std::atomic<u64> shared_brk{kBaseVa + 4 * kPageSize};
        std::atomic<bool> stop{false};
        std::mutex writer_pair_lock;

        auto sibling_fn = [&](ModelTask* self, u64 seed_base)
        {
            u64 gen = seed_base;
            while (!stop.load(std::memory_order_acquire))
            {
                bool should_park = false;
                {
                    std::lock_guard<std::mutex> guard(sched.sched_lock);
                    if (self->suspend_count != 0)
                    {
                        should_park = true;
                        self->on_cpu.store(0u, std::memory_order_release);
                    }
                    else
                    {
                        self->on_cpu.store(1u, std::memory_order_release);
                    }
                }
                if (should_park)
                {
                    std::this_thread::yield();
                    continue;
                }
                {
                    std::lock_guard<std::mutex> wguard(writer_pair_lock);
                    ++gen;
                    for (u64 p = 0; p < 4; ++p)
                    {
                        u8* dst = alloc.PhysToVirt(page_frames[p]);
                        std::memcpy(dst, &gen, sizeof(gen));
                    }
                    shared_brk.store(kBaseVa + 4 * kPageSize + (gen & 0xFFu) * kPageSize, std::memory_order_release);
                }
                self->on_cpu.store(0u, std::memory_order_release);
                std::this_thread::yield();
            }
            self->on_cpu.store(0u, std::memory_order_release);
        };

        std::thread t1(sibling_fn, &sib1, 1000ULL);
        std::thread t2(sibling_fn, &sib2, 50000ULL);

        for (int fork_iter = 0; fork_iter < 120; ++fork_iter)
        {
            std::unique_ptr<ModelAddressSpace> child_as;
            u64 brk_snap = 0;
            {
                // Exact kernel lock order: vm_transaction_lock -> mutation_lock -> sched_lock.
                std::lock_guard<std::mutex> vm_guard(vm_transaction_lock);
                std::lock_guard<std::mutex> mut_guard(parent_as->mutation_lock);
                duetos::sched::ForkSiblingQuiesceSet qset{};
                const auto st = sched.QuiesceSiblings(main_task.tid, &qset);
                EXPECT_TRUE(st == duetos::sched::ForkQuiesceStatus::Ok);
                child_as = ModelForkLocked(parent_as.get());
                brk_snap = shared_brk.load(std::memory_order_acquire);
                sched.ResumeSiblings(&qset);
            }
            EXPECT_TRUE(child_as != nullptr);
            if (!child_as)
            {
                break;
            }
            u64 stamps[4]{};
            for (u64 p = 0; p < 4; ++p)
            {
                u8 page_buf[kPageSize]{};
                u64 va_out = 0;
                bool found = false;
                for (u16 idx = 0; idx < 4; ++idx)
                {
                    EXPECT_EQ(ModelCopyRegionPageByIndex(child_as.get(), idx, &va_out, page_buf),
                              duetos::mm::AddressSpaceRegionCopyStatus::Ok);
                    if (va_out == kBaseVa + p * kPageSize)
                    {
                        std::memcpy(&stamps[p], page_buf, sizeof(u64));
                        found = true;
                        break;
                    }
                }
                EXPECT_TRUE(found);
            }
            EXPECT_EQ(stamps[0], stamps[1]);
            EXPECT_EQ(stamps[1], stamps[2]);
            EXPECT_EQ(stamps[2], stamps[3]);
            EXPECT_EQ(brk_snap, kBaseVa + 4 * kPageSize + (stamps[0] & 0xFFu) * kPageSize);
            DestroyModelAs(child_as);
        }

        stop.store(true, std::memory_order_release);
        t1.join();
        t2.join();
        EXPECT_EQ(sib1.suspend_count, 0u);
        EXPECT_EQ(sib2.suspend_count, 0u);
    }

    // 5c. Bounded timeout fail-closed (-EAGAIN): wedged sibling restores every
    // suspend_count (including preserving pre-existing external suspension!).
    {
        ModelForkScheduler sched;
        ModelTask main_task(20, false, 0, 1, false);
        ModelTask pre_suspended(21, false, 1, 0, false);
        ModelTask wedged(22, false, 0, 1, true);
        sched.tasks = {&main_task, &pre_suspended, &wedged};

        duetos::sched::ForkSiblingQuiesceSet qset{};
        const auto st = sched.QuiesceSiblings(main_task.tid, &qset, /*max_yields=*/8);
        EXPECT_EQ(st, duetos::sched::ForkQuiesceStatus::TimedOut);
        EXPECT_FALSE(qset.active);
        EXPECT_EQ(qset.count, 0u);
        EXPECT_EQ(pre_suspended.suspend_count, 1u); // external suspension preserved
        EXPECT_EQ(wedged.suspend_count, 0u);        // temporary fork suspension rolled back
    }

    DestroyModelAs(parent_as);
    EXPECT_EQ(alloc.LiveFrameCount(), 0ULL);
    EXPECT_EQ(alloc.LiveHeapCount(), 0ULL);
}

// ============================================================================
// Test 6: Kernel Source Wiring & Raw Frame Lookup Audit Guards
// ============================================================================

void TestKernelSourceContracts()
{
    const std::string dbg_core = ReadRepoFile("kernel/apps/dbg_core.cpp");
    EXPECT_TRUE(dbg_core.find("AddressSpaceCopyUserRegionPageByIndex(") != std::string::npos);
    EXPECT_TRUE(dbg_core.find("AddressSpaceLookupUserFrame(") == std::string::npos);

    const std::string bootstrap = ReadRepoFile("kernel/core/service_bootstrap_activation.cpp");
    EXPECT_TRUE(bootstrap.find("AddressSpaceUnmapUserPageIfFrame(") != std::string::npos);
    EXPECT_TRUE(bootstrap.find("AddressSpaceLookupUserFrame(") == std::string::npos);

    const std::string elf_loader = ReadRepoFile("kernel/loader/elf_loader.cpp");
    EXPECT_TRUE(elf_loader.find("AddressSpaceLookupUserFrame(") == std::string::npos);
    EXPECT_TRUE(elf_loader.find("ImageDirectWriteBytes(") != std::string::npos);

    const std::string pe_loader = ReadRepoFile("kernel/loader/pe_loader.cpp");
    EXPECT_TRUE(pe_loader.find("AddressSpaceLookupUserFrame(") == std::string::npos);
    EXPECT_TRUE(pe_loader.find("AddressSpaceIsExclusivePrePublication(") != std::string::npos);

    const std::string image_patch = ReadRepoFile("kernel/loader/image_patch.h");
    EXPECT_TRUE(image_patch.find("ImagePatchMutationGuard") != std::string::npos);
    EXPECT_TRUE(image_patch.find("Category B") != std::string::npos);

    const std::string section_cpp = ReadRepoFile("kernel/subsystems/win32/section.cpp");
    EXPECT_TRUE(section_cpp.find("active_views") != std::string::npos);
    EXPECT_TRUE(section_cpp.find("kPageUserEverWritable") != std::string::npos);
    // Verify no C++14 digit separators anywhere in kernel/subsystems/win32/section.cpp.
    for (std::size_t i = 1; i + 1 < section_cpp.size(); ++i)
    {
        if (section_cpp[i] == '\'')
        {
            const bool prev_hex = (section_cpp[i - 1] >= '0' && section_cpp[i - 1] <= '9') ||
                                  (section_cpp[i - 1] >= 'a' && section_cpp[i - 1] <= 'f') ||
                                  (section_cpp[i - 1] >= 'A' && section_cpp[i - 1] <= 'F');
            const bool next_hex = (section_cpp[i + 1] >= '0' && section_cpp[i + 1] <= '9') ||
                                  (section_cpp[i + 1] >= 'a' && section_cpp[i + 1] <= 'f') ||
                                  (section_cpp[i + 1] >= 'A' && section_cpp[i + 1] <= 'F');
            EXPECT_FALSE(prev_hex && next_hex);
        }
    }

    const std::string clone_cpp = ReadRepoFile("kernel/subsystems/linux/syscall_clone.cpp");
    const std::size_t pos_runtime = clone_cpp.find("ScopedProcessRuntimeAccess parent_runtime");
    const std::size_t pos_quiesce = clone_cpp.find("SchedQuiesceForkSiblings(");
    const std::size_t pos_fork = clone_cpp.find("AddressSpaceForkMutationLocked(");
    const std::size_t pos_rel = clone_cpp.find("ProcessRegisterLinuxChildRelation(");
    EXPECT_TRUE(pos_runtime != std::string::npos);
    EXPECT_TRUE(pos_quiesce != std::string::npos);
    EXPECT_TRUE(pos_fork != std::string::npos);
    EXPECT_TRUE(pos_rel != std::string::npos);
    EXPECT_TRUE(pos_runtime < pos_fork);
    EXPECT_TRUE(pos_fork < pos_rel);

    const std::string sched_cpp = ReadRepoFile("kernel/sched/sched.cpp");
    EXPECT_TRUE(sched_cpp.find("Current()->state != TaskState::Running || Current()->suspend_count != 0") !=
                std::string::npos);
    EXPECT_TRUE(sched_cpp.find("SchedQuiesceForkSiblings(") != std::string::npos);
    EXPECT_TRUE(sched_cpp.find("SchedResumeForkSiblings(") != std::string::npos);
    // Regression guard (Wave 13 Fix Cycle 1 / Blocking #6): never capture a
    // stale preemptible `self_cpu_id` into `send_resched_mask`; sample
    // `cpu::CurrentCpu()` inside each `g_sched_lock` critical section instead.
    const std::size_t qfn_pos = sched_cpp.find("ForkQuiesceStatus SchedQuiesceForkSiblings(");
    const std::size_t rfn_pos = sched_cpp.find("void SchedResumeForkSiblings(", qfn_pos);
    EXPECT_TRUE(qfn_pos != std::string::npos && rfn_pos != std::string::npos && rfn_pos > qfn_pos);
    if (qfn_pos != std::string::npos && rfn_pos != std::string::npos && rfn_pos > qfn_pos)
    {
        const std::string qfn = sched_cpp.substr(qfn_pos, rfn_pos - qfn_pos);
        EXPECT_TRUE(qfn.find("send_resched_mask = [](u32 mask)") != std::string::npos);
        EXPECT_TRUE(qfn.find("send_resched_mask = [self_cpu_id]") == std::string::npos);
        const std::size_t first_lock = qfn.find("SpinLockGuard guard(g_sched_lock)");
        const std::size_t second_lock = qfn.find("SpinLockGuard guard(g_sched_lock)", first_lock + 1);
        const std::size_t first_cpu = qfn.find("cpu::CurrentCpu();", first_lock);
        const std::size_t second_cpu = qfn.find("cpu::CurrentCpu();", second_lock);
        EXPECT_TRUE(first_lock != std::string::npos && second_lock != std::string::npos);
        EXPECT_TRUE(first_cpu != std::string::npos && first_cpu > first_lock && first_cpu < second_lock);
        EXPECT_TRUE(second_cpu != std::string::npos && second_cpu > second_lock);
    }
}

} // namespace

int main()
{
    TestHeaderInvariants();
    TestAllocationFailureInjection();
    TestAtomicExactUnmapAndIndexedCopy();
    TestSectionConcurrencyAndStickyWx();
    TestMultiThreadedForkQuiescence();
    TestKernelSourceContracts();
    return duetos_host_test::finish_main("as_lifetime_wave13");
}
