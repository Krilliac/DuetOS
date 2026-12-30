// Hosted contract tests for Wave 2 Runtime LoadLibrary/FreeLibrary lifecycle:
//   - kernel/loader/dll_loader.cpp (DllLoad, DllUnload header/section VM unmap)
//   - kernel/loader/pe_exports.cpp (PeParseExports, PeExportsDllName)
//   - kernel/loader/pe_loader.cpp (PeRollbackRuntimeDllTls slot/block teardown)
//   - kernel/proc/process.cpp (batch attach, foreign-TID isolation, rollback,
//     dep edges, cascade unload order, pinning, DisableThreadLibraryCalls,
//     GetModuleHandleEx PIN/FROM_ADDRESS/UNCHANGED, 120-cycle >cap stress)
//   - kernel/loader/sxs_dll.cpp (a side-by-side DLL's cached file bytes become
//     evictable when its last image goes away)

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "loader/apiset_static.h"
#include "fs/fat32.h"
#include "loader/builtin_image.h"
#include "loader/dll_loader.h"
#include "loader/pe_loader.h"
#include "loader/sxs_dll.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "proc/tls_layout_gate.h"
#include "sched/sched.h"
#include "security/guard.h"
#include "sync/spinlock.h"
#include "util/random.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace
{

struct HostVmState
{
    struct Reservation
    {
        duetos::mm::AddressSpace* as = nullptr;
        duetos::u64 lo = 0;
        duetos::u64 hi = 0;
        duetos::u64 token_val = 0;
        bool active = false;
    };

    std::mutex mutex;
    duetos::u64 next_token = 1;
    duetos::u64 next_frame_paddr = 0x100000ULL;
    std::map<duetos::u64, std::array<duetos::u8, 4096>> frames;
    std::map<duetos::mm::AddressSpace*, std::map<duetos::u64, duetos::u64>> mapped_pages;
    std::map<duetos::mm::AddressSpace*, std::vector<Reservation>> reservations;

    void Reset()
    {
        std::lock_guard<std::mutex> lock(mutex);
        next_token = 1;
        next_frame_paddr = 0x100000ULL;
        frames.clear();
        mapped_pages.clear();
        reservations.clear();
    }

    bool IsMapped(duetos::mm::AddressSpace* as, duetos::u64 page_va)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = mapped_pages.find(as);
        return it != mapped_pages.end() && it->second.contains(page_va & ~0xFFFULL);
    }

    std::size_t MappedPageCount(duetos::mm::AddressSpace* as)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = mapped_pages.find(as);
        return it == mapped_pages.end() ? 0u : it->second.size();
    }

    std::size_t LiveFrameCount()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return frames.size();
    }

    std::size_t LiveReservationCount(duetos::mm::AddressSpace* as)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = reservations.find(as);
        if (it == reservations.end())
            return 0u;
        std::size_t active = 0;
        for (const auto& r : it->second)
        {
            if (r.active)
                ++active;
        }
        return active;
    }

    void InstallPage(duetos::mm::AddressSpace* as, duetos::u64 page_va)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto& as_map = mapped_pages[as];
        const duetos::u64 aligned = page_va & ~0xFFFULL;
        if (as_map.contains(aligned))
            return;
        const duetos::u64 f = next_frame_paddr;
        next_frame_paddr += 0x1000ULL;
        frames[f].fill(0);
        as_map[aligned] = f;
    }

    void WriteValue(duetos::mm::AddressSpace* as, duetos::u64 va, const void* src, std::size_t len)
    {
        std::lock_guard<std::mutex> lock(mutex);
        const auto* bytes = static_cast<const duetos::u8*>(src);
        auto& as_map = mapped_pages[as];
        for (std::size_t i = 0; i < len; ++i)
        {
            const duetos::u64 f = as_map.at((va + i) & ~0xFFFULL);
            frames.at(f)[(va + i) & 0xFFFULL] = bytes[i];
        }
    }

    duetos::u64 ReadU64(duetos::mm::AddressSpace* as, duetos::u64 va)
    {
        std::lock_guard<std::mutex> lock(mutex);
        const auto& as_map = mapped_pages.at(as);
        duetos::u64 val = 0;
        for (std::size_t i = 0; i < 8u; ++i)
        {
            const duetos::u64 f = as_map.at((va + i) & ~0xFFFULL);
            val |= static_cast<duetos::u64>(frames.at(f)[(va + i) & 0xFFFULL]) << (i * 8u);
        }
        return val;
    }

    bool ReadBytes(duetos::mm::AddressSpace* as, duetos::u64 va, void* dst, std::size_t len)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto as_it = mapped_pages.find(as);
        if (as_it == mapped_pages.end())
            return false;
        auto* out = static_cast<duetos::u8*>(dst);
        for (std::size_t i = 0; i < len; ++i)
        {
            auto p_it = as_it->second.find((va + i) & ~0xFFFULL);
            if (p_it == as_it->second.end())
                return false;
            auto f_it = frames.find(p_it->second);
            if (f_it == frames.end())
                return false;
            out[i] = f_it->second[(va + i) & 0xFFFULL];
        }
        return true;
    }

    bool WriteBytes(duetos::mm::AddressSpace* as, duetos::u64 va, const void* src, std::size_t len)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto as_it = mapped_pages.find(as);
        if (as_it == mapped_pages.end())
            return false;
        const auto* in = static_cast<const duetos::u8*>(src);
        for (std::size_t i = 0; i < len; ++i)
        {
            auto p_it = as_it->second.find((va + i) & ~0xFFFULL);
            if (p_it == as_it->second.end())
                return false;
            auto f_it = frames.find(p_it->second);
            if (f_it == frames.end())
                return false;
            f_it->second[(va + i) & 0xFFFULL] = in[i];
        }
        return true;
    }
};

HostVmState g_vm;
std::mutex g_spin_map_mutex;
std::map<const void*, std::unique_ptr<std::mutex>> g_spin_mutexes;

std::mutex& MutexForSpinLock(const void* ptr)
{
    std::lock_guard<std::mutex> guard(g_spin_map_mutex);
    auto& entry = g_spin_mutexes[ptr];
    if (!entry)
        entry = std::make_unique<std::mutex>();
    return *entry;
}

duetos::u64 g_host_tid = 101;
duetos::u64 g_host_teb_va = 0;
// Called with the requested range on every AddressSpaceReserveUserRange, before
// the model decides. Stands in for a concurrent DoThreadCreate snapshotting
// tls_modules at that instant (fu-vm TLS publish-order test).
std::function<void(duetos::u64)> g_reserve_probe;
std::function<void(duetos::u64, duetos::core::TlsModuleDesc*)> g_tls_desc_hook;

void PutU16(std::vector<duetos::u8>& buf, std::size_t off, duetos::u16 v)
{
    buf[off + 0] = static_cast<duetos::u8>(v & 0xFFu);
    buf[off + 1] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
}

void PutU32(std::vector<duetos::u8>& buf, std::size_t off, duetos::u32 v)
{
    buf[off + 0] = static_cast<duetos::u8>(v & 0xFFu);
    buf[off + 1] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
    buf[off + 2] = static_cast<duetos::u8>((v >> 16u) & 0xFFu);
    buf[off + 3] = static_cast<duetos::u8>((v >> 24u) & 0xFFu);
}

void PutU64(std::vector<duetos::u8>& buf, std::size_t off, duetos::u64 v)
{
    PutU32(buf, off, static_cast<duetos::u32>(v & 0xFFFFFFFFULL));
    PutU32(buf, off + 4, static_cast<duetos::u32>((v >> 32u) & 0xFFFFFFFFULL));
}

std::vector<duetos::u8> BuildSyntheticDll(const char* dll_name, duetos::u64 pref_base, duetos::u32 entry_rva,
                                          const std::vector<const char*>& imports)
{
    std::vector<duetos::u8> pe(0x3000u, 0u);
    pe[0] = 'M';
    pe[1] = 'Z';
    PutU32(pe, 0x3Cu, 0x80u);
    pe[0x80u] = 'P';
    pe[0x81u] = 'E';
    PutU16(pe, 0x84u + 0u, 0x8664u);
    PutU16(pe, 0x84u + 2u, 2u);
    PutU16(pe, 0x84u + 16u, 0xF0u);
    PutU16(pe, 0x84u + 18u, 0x2022u);

    const std::size_t opt = 0x98u;
    PutU16(pe, opt + 0u, 0x020Bu);
    PutU32(pe, opt + 16u, entry_rva);
    PutU64(pe, opt + 24u, pref_base);
    PutU32(pe, opt + 32u, 0x1000u);
    PutU32(pe, opt + 36u, 0x1000u);
    PutU32(pe, opt + 56u, 0x3000u);
    PutU32(pe, opt + 60u, 0x1000u);
    PutU16(pe, opt + 70u, 0x0140u);
    PutU32(pe, opt + 108u, 16u);
    PutU32(pe, opt + 112u, 0x2000u);
    PutU32(pe, opt + 116u, 0x200u);
    if (!imports.empty())
    {
        PutU32(pe, opt + 120u, 0x2400u);
        PutU32(pe, opt + 124u, static_cast<duetos::u32>((imports.size() + 1u) * 20u));
    }

    const std::size_t sec0 = opt + 0xF0u;
    std::memcpy(pe.data() + sec0, ".text\0\0\0", 8u);
    PutU32(pe, sec0 + 8u, 0x200u);
    PutU32(pe, sec0 + 12u, 0x1000u);
    PutU32(pe, sec0 + 16u, 0x1000u);
    PutU32(pe, sec0 + 20u, 0x1000u);
    PutU32(pe, sec0 + 36u, 0x60000020u);

    const std::size_t sec1 = sec0 + 40u;
    std::memcpy(pe.data() + sec1, ".rdata\0\0", 8u);
    PutU32(pe, sec1 + 8u, 0x900u);
    PutU32(pe, sec1 + 12u, 0x2000u);
    PutU32(pe, sec1 + 16u, 0x1000u);
    PutU32(pe, sec1 + 20u, 0x2000u);
    PutU32(pe, sec1 + 36u, 0x40000040u);

    pe[0x1000u] = 0xC3u;
    if (entry_rva >= 0x1000u && entry_rva < 0x1FFFu)
        pe[entry_rva] = 0xC3u;

    PutU32(pe, 0x2000u + 12u, 0x2080u);
    PutU32(pe, 0x2000u + 16u, 1u);
    PutU32(pe, 0x2000u + 20u, 1u);
    PutU32(pe, 0x2000u + 24u, 1u);
    PutU32(pe, 0x2000u + 28u, 0x2030u);
    PutU32(pe, 0x2000u + 32u, 0x2038u);
    PutU32(pe, 0x2000u + 36u, 0x2040u);
    PutU32(pe, 0x2030u, 0x1000u);
    PutU32(pe, 0x2038u, 0x2060u);
    PutU16(pe, 0x2040u, 0u);
    std::memcpy(pe.data() + 0x2060u, "ExportFn", 9u);
    std::memcpy(pe.data() + 0x2080u, dll_name, std::strlen(dll_name) + 1u);

    for (std::size_t i = 0; i < imports.size(); ++i)
    {
        const std::size_t desc_off = 0x2400u + i * 20u;
        const duetos::u32 str_rva = static_cast<duetos::u32>(0x2800u + i * 64u);
        PutU32(pe, desc_off + 12u, str_rva);
        PutU32(pe, desc_off + 16u, 0x2400u);
        std::memcpy(pe.data() + str_rva, imports[i], std::strlen(imports[i]) + 1u);
    }
    return pe;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    MutexForSpinLock(&lock).lock();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    MutexForSpinLock(&lock).unlock();
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock& lock)
{
    if (!MutexForSpinLock(&lock).try_lock())
        return core::Err{core::ErrorCode::Busy};
    return IrqFlags{0};
}
} // namespace duetos::sync

// ---- what kernel/loader/sxs_dll.cpp needs: one volume whose files are g_files ----
namespace
{
std::map<std::string, std::vector<duetos::u8>> g_files;
} // namespace

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    static int volume = 0;
    return reinterpret_cast<const Volume*>(&volume); // only its address is used
}
DirEntry g_looked_up;
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    const auto it = g_files.find(path);
    if (it == g_files.end())
        return false;
    *out = DirEntry{};
    out->attributes = 0x20;
    out->mount_incarnation = 1;
    out->first_cluster = static_cast<u32>(std::distance(g_files.begin(), it));
    out->slot_pos = out->first_cluster + 1;
    out->size_bytes = static_cast<u32>(it->second.size());
    g_looked_up = *out;
    return true;
}
bool Fat32EntryAtSlot(const Volume*, u64, u64, DirEntry* out)
{
    *out = g_looked_up; // the files here do not change
    return true;
}
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64 max)
{
    std::memcpy(out, std::next(g_files.begin(), e->first_cluster)->second.data(), max);
    return static_cast<i64>(max);
}
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume*, u32, u32, u64) : m_slot(0), m_owns(false), m_valid(true)
{
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard() {}
bool Fat32ListDirByClusterChecked(const Volume*, u32, DirEntry*, u32, u32*)
{
    return false;
}
bool Fat32RegisterFileChangedHook(Fat32FileChangedFn)
{
    return true; // the files here do not change
}
} // namespace duetos::fs::fat32

namespace duetos::mm
{
// The host heap, so that ASan reports any read of file bytes after eviction.
void* KMalloc(u64 bytes)
{
    return std::malloc(bytes);
}
u64 KernelHeapLimitBytes()
{
    return kKernelHeapMinLimitBytes;
}
void* KMallocReclaim(u64 bytes)
{
    return std::malloc(bytes);
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::security
{
bool Gate(const ImageDescriptor&)
{
    return true;
}
bool GuardAdmitDllImage(const ExploitGuardHostId&, const char*, const u8*, u64)
{
    return true;
}
} // namespace duetos::security

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
void SchedYield()
{
    std::this_thread::yield();
}
u64 CurrentTaskId()
{
    return g_host_tid;
}
u64 SchedCurrentUserTebVa(bool* out_is_pe32)
{
    if (out_is_pe32 != nullptr)
        *out_is_pe32 = false;
    return g_host_teb_va;
}
} // namespace duetos::sched

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    const u64 paddr = g_vm.next_frame_paddr;
    g_vm.next_frame_paddr += 0x1000ULL;
    g_vm.frames[paddr].fill(0);
    return paddr;
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}

void FreeFrame(PhysAddr frame)
{
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    g_vm.frames.erase(frame);
}

void* PhysToVirt(PhysAddr phys)
{
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    auto it = g_vm.frames.find(phys);
    if (it == g_vm.frames.end())
        return nullptr;
    return it->second.data();
}

PhysAddr AddressSpaceLookupUserFrame(const AddressSpace* as, u64 virt)
{
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    auto as_it = g_vm.mapped_pages.find(const_cast<AddressSpace*>(as));
    if (as_it == g_vm.mapped_pages.end())
        return kNullFrame;
    auto page_it = as_it->second.find(virt & ~0xFFFULL);
    return (page_it == as_it->second.end()) ? kNullFrame : page_it->second;
}

u64 AddressSpaceProbePteRaw(const AddressSpace* as, u64 virt)
{
    return (AddressSpaceLookupUserFrame(as, virt) != kNullFrame) ? kPagePresent : 0ULL;
}

bool AddressSpaceReserveUserRange(AddressSpace* as, u64 lo, u64 hi, AddressSpaceReservationToken* out_token)
{
    if (as == nullptr || lo >= hi || out_token == nullptr)
        return false;
    if (g_reserve_probe)
        g_reserve_probe(lo);
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    auto& res_list = g_vm.reservations[as];
    for (const auto& r : res_list)
    {
        if (r.active && lo < r.hi && hi > r.lo)
            return false;
    }
    const auto& mapped = g_vm.mapped_pages[as];
    for (u64 va = lo; va < hi; va += 0x1000ULL)
    {
        if (mapped.contains(va))
            return false;
    }
    const u64 tok = g_vm.next_token++;
    res_list.push_back(HostVmState::Reservation{as, lo, hi, tok, true});
    *out_token = AddressSpaceReservationToken(as, tok);
    return true;
}

// What DllLoadAtFreeBase (loader/dll_place.cpp) asks before it picks a base:
// mapped pages and live reservations are in the way, as in the kernel.
u64 AddressSpaceUserOccupantEnd(AddressSpace* as, u64 lo, u64 hi)
{
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    u64 end = 0;
    for (const auto& r : g_vm.reservations[as])
    {
        if (r.active && lo < r.hi && hi > r.lo && r.hi > end)
            end = r.hi;
    }
    for (const auto& [va, frame] : g_vm.mapped_pages[as])
    {
        (void)frame;
        if (va >= lo && va < hi && va + 0x1000ULL > end)
            end = va + 0x1000ULL;
    }
    return end;
}

bool AddressSpaceMapReservedUserPage(AddressSpace* as, const AddressSpaceReservationToken& token, u64 virt,
                                     PhysAddr frame, u64)
{
    if (as == nullptr || !token.IsValid() || token.owner_ != as)
        return false;
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    const auto& res_list = g_vm.reservations[as];
    for (const auto& r : res_list)
    {
        if (r.active && r.token_val == token.value_ && virt >= r.lo && virt < r.hi)
        {
            g_vm.mapped_pages[as][virt & ~0xFFFULL] = frame;
            return true;
        }
    }
    return false;
}

bool AddressSpaceCommitUserReservation(AddressSpace* as, const AddressSpaceReservationToken& token, u64 expected_lo,
                                       u64 expected_hi)
{
    if (as == nullptr || !token.IsValid() || token.owner_ != as)
        return false;
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    auto& res_list = g_vm.reservations[as];
    for (auto& r : res_list)
    {
        if (r.active && r.token_val == token.value_ && r.lo == expected_lo && r.hi == expected_hi)
        {
            r.active = false;
            return true;
        }
    }
    return false;
}

bool AddressSpaceReleaseUserReservation(AddressSpace* as, const AddressSpaceReservationToken& token, u64 expected_lo,
                                        u64 expected_hi)
{
    if (as == nullptr || !token.IsValid() || token.owner_ != as)
        return false;
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    auto& res_list = g_vm.reservations[as];
    for (auto& r : res_list)
    {
        if (r.active && r.token_val == token.value_ && r.lo == expected_lo && r.hi == expected_hi)
        {
            auto& mapped = g_vm.mapped_pages[as];
            for (u64 va = r.lo; va < r.hi; va += 0x1000ULL)
            {
                auto it = mapped.find(va);
                if (it != mapped.end())
                {
                    g_vm.frames.erase(it->second);
                    mapped.erase(it);
                }
            }
            r.active = false;
            return true;
        }
    }
    return false;
}

bool AddressSpaceMapUserPage(AddressSpace* as, u64 virt, PhysAddr frame, u64)
{
    if (as == nullptr)
        return false;
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    auto& mapped = g_vm.mapped_pages[as];
    const u64 aligned = virt & ~0xFFFULL;
    if (mapped.contains(aligned))
        return false;
    mapped[aligned] = frame;
    return true;
}

bool AddressSpaceReadUserMemory(AddressSpace* as, u64 user_va, void* kernel_dst, u64 len)
{
    if (as == nullptr || kernel_dst == nullptr)
        return false;
    return g_vm.ReadBytes(as, user_va, kernel_dst, static_cast<std::size_t>(len));
}

bool AddressSpaceUnmapUserPage(AddressSpace* as, u64 virt)
{
    if (as == nullptr)
        return false;
    std::lock_guard<std::mutex> lock(g_vm.mutex);
    auto as_it = g_vm.mapped_pages.find(as);
    if (as_it == g_vm.mapped_pages.end())
        return false;
    auto it = as_it->second.find(virt & ~0xFFFULL);
    if (it == as_it->second.end())
        return false;
    g_vm.frames.erase(it->second);
    as_it->second.erase(it);
    return true;
}
} // namespace duetos::mm

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWithString(LogLevel, LogArea, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}

bool PeResolveViaDlls(const char*, const char*, const DllImage*, u64, u64*)
{
    return false;
}
bool PeResolveImportsForLoadedImage(const u8*, u64, duetos::mm::AddressSpace*, u64, const DllImage*, u64)
{
    return true;
}
bool PeIsDynamicBase(const u8*, u64)
{
    return false; // map at the preferred base
}
bool PeIsPe32(const u8*, u64)
{
    return false;
}
u64 PePreferredBaseOf(const u8* file, u64)
{
    u64 base = 0;
    std::memcpy(&base, file + 0x98u + 24u, sizeof(base));
    return base;
}
u64 PeImageSizeOf(const u8*, u64)
{
    return 0x3000u; // BuildSyntheticDll
}
bool IsApiSetContract(const char*)
{
    return false;
}
u64 RandomU64()
{
    return 0;
}

u32 PeEnumImportDlls(const u8* file, u64 file_len, PeImportDllFn fn, void* ctx)
{
    if (file == nullptr || file_len < 0x188u || fn == nullptr)
        return 0u;
    const u32 dir_rva = static_cast<u32>(file[0x98u + 120u]) | (static_cast<u32>(file[0x98u + 121u]) << 8u) |
                        (static_cast<u32>(file[0x98u + 122u]) << 16u) | (static_cast<u32>(file[0x98u + 123u]) << 24u);
    const u32 dir_sz = static_cast<u32>(file[0x98u + 124u]) | (static_cast<u32>(file[0x98u + 125u]) << 8u) |
                       (static_cast<u32>(file[0x98u + 126u]) << 16u) | (static_cast<u32>(file[0x98u + 127u]) << 24u);
    if (dir_rva == 0u || dir_sz < 20u || static_cast<u64>(dir_rva) + dir_sz > file_len)
        return 0u;
    u32 count = 0;
    for (u32 off = dir_rva; off + 20u <= dir_rva + dir_sz; off += 20u)
    {
        const u32 name_rva = static_cast<u32>(file[off + 12u]) | (static_cast<u32>(file[off + 13u]) << 8u) |
                             (static_cast<u32>(file[off + 14u]) << 16u) | (static_cast<u32>(file[off + 15u]) << 24u);
        if (name_rva == 0u || name_rva >= file_len)
            break;
        ++count;
        if (!fn(reinterpret_cast<const char*>(file + name_rva), ctx))
            break;
    }
    return count;
}

namespace
{

constexpr u64 kV0TlsArrayVa = 0x71000000ULL;
constexpr u64 kV0TlsBlockVa = 0x72000000ULL;
constexpr u64 kV0TlsBlockMaxPages = 64;
constexpr u64 kV0TlsModuleStride = kV0TlsBlockMaxPages * duetos::mm::kPageSize;
constexpr u64 kTebOffTlsPointer = 0x58;

bool ReadUserSpan(duetos::mm::AddressSpace* as, u64 va, void* dst, u64 len)
{
    return g_vm.ReadBytes(as, va, dst, static_cast<std::size_t>(len));
}

bool WriteUserSpan(duetos::mm::AddressSpace* as, u64 va, const void* src, u64 len)
{
    return g_vm.WriteBytes(as, va, src, static_cast<std::size_t>(len));
}

// PeSetupRuntimeDllTls runs against the real ReserveAndPopulateTlsBlock /
// EnsureTlsArraySlotMapped; only PE parsing is stubbed, to a synthetic TLS
// descriptor (optionally customized via g_tls_desc_hook).
constexpr u64 kDirEntryTls = 9;
struct PeHeaders
{
    bool is_pe32;
};
struct PeDataDir
{
    u32 rva;
    u32 size;
};
PeStatus ParseHeaders(const u8*, u64, PeHeaders& out)
{
    out.is_pe32 = false;
    return PeStatus::TlsPresent;
}
PeDataDir ReadDataDir(const u8*, u64, const PeHeaders&, u64 idx)
{
    return idx == kDirEntryTls ? PeDataDir{0x2000u, 0x28u} : PeDataDir{0u, 0u};
}
bool ParseMappedTlsDirectory(const u8*, u64, const PeHeaders&, u64 mod_base, u64, duetos::mm::AddressSpace*,
                             bool* out_present, TlsModuleDesc* out_desc)
{
    *out_present = true;
    *out_desc = TlsModuleDesc{};
    out_desc->module_base = mod_base;
    out_desc->tmpl_zerofill = 64u;
    out_desc->active = 1u;
    if (g_tls_desc_hook)
        g_tls_desc_hook(mod_base, out_desc);
    return true;
}
void PatchModuleTlsIndex(duetos::mm::AddressSpace*, u64, u64, u64, u32) {}

#include "dlc_reserve_and_populate_tls_block.inc"
#include "dlc_ensure_tls_array_slot_mapped.inc"
#include "dlc_tls_layout_change_scope.inc"
#include "dlc_snapshot_tls_fixup_threads.inc"
#include "dlc_unwind_runtime_tls_slot_blocks.inc"

#include "dlc_ascii_to_lower.inc"
#include "dlc_dll_name_eq.inc"
#include "dlc_tid_matches_owner.inc"
#include "dlc_is_dll_visible_to_tid.inc"
#include "dlc_assign_next_module_id.inc"
#include "dlc_assign_next_batch_id.inc"
#include "dlc_find_idx_by_base.inc"
#include "dlc_find_idx_by_id.inc"
#include "dlc_add_dependency.inc"
#include "dlc_remove_edges.inc"
#include "dlc_remove_img_by_idx.inc"
#include "dlc_build_entry.inc"
#include "dlc_find_matching_idx.inc"
#include "dlc_retire_batch.inc"

} // namespace

#include "dlc_pe_rollback_runtime_dll_tls.inc"
#include "dlc_pe_setup_runtime_dll_tls.inc"
const u8* g_builtin_file = nullptr; // the image that is linked into the kernel
bool IsBuiltinImage(const u8* bytes, u64)
{
    return bytes != nullptr && bytes == g_builtin_file;
}
#include "dlc_find_by_name_tid.inc"
#include "dlc_find_by_name.inc"
#include "dlc_find_builtin_by_name.inc"
#include "dlc_find_by_va.inc"
#include "dlc_register.inc"
#include "dlc_resolve_export.inc"
#include "dlc_resolve_export_base.inc"
#include "dlc_cur_batch.inc"
#include "dlc_begin_batch.inc"
#include "dlc_record_forwarders.inc"
#include "dlc_record_deps.inc"
#include "dlc_finalize_refs.inc"
#include "dlc_query_pending.inc"
#include "dlc_query_tls_cbs.inc"
#include "dlc_commit_batch.inc"
#include "dlc_rollback_batch.inc"
#include "dlc_addref_or_pin.inc"
#include "dlc_disable_thread_calls.inc"
#include "dlc_begin_unload.inc"
#include "dlc_complete_unload.inc"
#include "dlc_image_name_copy.inc"
#include "dlc_release_images.inc"
#include "dlc_snapshot_for_panic.inc"

} // namespace duetos::core

namespace duetos::subsystems::win32
{
namespace
{

struct ScopedIrqEnableForUnmap
{
    ScopedIrqEnableForUnmap() {}
    ~ScopedIrqEnableForUnmap() {}
};

#include "dlc_thread_tls_constants.inc"
static_assert(kPerThreadExitStub32Off != 0, "extracted thread TLS constants");
constexpr u64 kUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;

#include "dlc_user_range_is_valid.inc"
#include "dlc_read_user_range.inc"
#include "dlc_allocate_initialized_frame.inc"
#include "dlc_thread_setup_pages.inc"
#include "dlc_replace_owned_user_page_from_kernel.inc"
#include "dlc_zero_page.inc"
#include "dlc_setup_per_thread_teb_page.inc"
#include "dlc_load_tls_present.inc"
#include "dlc_snapshot_tls_modules.inc"
#include "dlc_has_active_tls_module.inc"
#include "dlc_fill_tls_slot_pointers.inc"
#include "dlc_setup_per_thread_tls_blocks.inc"
#include "dlc_has_any_tls_callbacks.inc"
#include "dlc_setup_per_thread_tls.inc"
#include "dlc_setup_per_thread_tls_committed.inc"

} // namespace
} // namespace duetos::subsystems::win32

namespace
{

using namespace duetos;
using namespace duetos::core;

std::unique_ptr<Process> MakeTestProcess(mm::AddressSpace* as)
{
    auto proc = std::make_unique<Process>();
    std::memset(static_cast<void*>(proc.get()), 0, sizeof(Process));
    proc->as = as;
    proc->pe_image_base = 0x140000000ULL;
    for (u64 i = 0; i < Process::kDllImageCap; ++i)
        proc->dll_images[i].tls_slot = -1;
    proc->dll_next_module_id = 1;
    proc->dll_next_batch_id = 1;
    return proc;
}

DllImage LoadPendingIntoProc(Process& proc, const std::vector<u8>& bytes, u64 delta, u64 batch_id, u64 tid,
                             u32 initial_refs = 1u)
{
    DllLoadResult dl = DllLoad(bytes.data(), bytes.size(), proc.as, delta);
    EXPECT_EQ(dl.status, DllLoadStatus::Ok);
    dl.image.runtime_loaded = true;
    dl.image.state = (batch_id != 0) ? DllLifecycleState::PendingAttach : DllLifecycleState::Attached;
    dl.image.load_batch_id = batch_id;
    dl.image.owner_tid = tid;
    dl.image.ref_count = initial_refs;
    EXPECT_TRUE(ProcessRegisterDllImage(&proc, dl.image));
    return dl.image;
}

void TestPendingIsolationAndCommit()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);
    const auto alpha_pe = BuildSyntheticDll("alpha.dll", 0x10020000ULL, 0x1010u, {});

    g_host_tid = 101;
    const u64 b1 = ProcessBeginDllLoadBatch(proc.get(), 101);
    EXPECT_TRUE(b1 != 0);
    EXPECT_EQ(ProcessCurrentLoadBatchId(proc.get(), 101), b1);
    const DllImage alpha = LoadPendingIntoProc(*proc, alpha_pe, 0x10000ULL, b1, 101);
    EXPECT_EQ(g_vm.MappedPageCount(&as), 3u);
    EXPECT_EQ(g_vm.LiveReservationCount(&as), 0u);

    // Owning TID sees PendingAttach; foreign TID does not.
    EXPECT_EQ(ProcessFindDllBaseByNameForTid(proc.get(), "alpha.dll", 101), alpha.base_va);
    EXPECT_EQ(ProcessFindDllBaseByNameForTid(proc.get(), "alpha.dll", 202), 0ULL);

    g_host_tid = 202;
    EXPECT_EQ(ProcessFindModuleBaseByVa(proc.get(), alpha.base_va + 0x1000ULL), 0ULL);
    EXPECT_EQ(ProcessResolveDllExport(proc.get(), "alpha.dll", "ExportFn"), 0ULL);

    g_host_tid = 101;
    DllLifecycleEntry entries[8]{};
    const u64 pending_n = ProcessQueryPendingDllBatch(proc.get(), b1, 101, entries, 8);
    EXPECT_EQ(pending_n, 1u);
    EXPECT_EQ(entries[0].base_va, alpha.base_va);
    EXPECT_EQ(entries[0].entry_va, alpha.base_va + 0x1010ULL);
    EXPECT_TRUE((entries[0].flags & kDllEntryFlagHasThreadCalls) != 0);

    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), b1, 101));
    EXPECT_EQ(ProcessCurrentLoadBatchId(proc.get(), 101), 0ULL);
    EXPECT_EQ(ProcessFindDllBaseByNameForTid(proc.get(), "alpha", 202), alpha.base_va);
    EXPECT_EQ(proc->dll_images[0].state, DllLifecycleState::Attached);
    EXPECT_TRUE(proc->dll_images[0].attached_notified);
    EXPECT_EQ(proc->dll_images[0].ref_count, 1u);

    DllLifecycleEntry unload_entries[8]{};
    u64 unload_count = 0;
    EXPECT_TRUE(ProcessBeginDllUnload(proc.get(), alpha.base_va, 101, unload_entries, 8, &unload_count));
    EXPECT_EQ(unload_count, 1u);
    EXPECT_EQ(ProcessFindDllBaseByNameForTid(proc.get(), "alpha.dll", 101), 0ULL);
    EXPECT_TRUE(ProcessCompleteDllUnload(proc.get(), alpha.base_va, 101));
    EXPECT_EQ(proc->dll_image_count, 0u);
    EXPECT_EQ(g_vm.MappedPageCount(&as), 0u);
    EXPECT_EQ(g_vm.LiveFrameCount(), 0u);
}

void TestFalseRollbackUnmapsAndRevertsPriorDepRef()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    const auto existing_pe = BuildSyntheticDll("existing.dll", 0x10030000ULL, 0x1010u, {});
    const auto dep_pe = BuildSyntheticDll("dep.dll", 0x10040000ULL, 0x1010u, {"existing.dll"});
    const auto fail_pe = BuildSyntheticDll("failparent.dll", 0x10050000ULL, 0x1010u, {"dep.dll", "existing.dll"});

    const DllImage ex_img = LoadPendingIntoProc(*proc, existing_pe, 0, 0, 0, 1u);
    EXPECT_EQ(g_vm.MappedPageCount(&as), 3u);
    const std::size_t baseline_frames = g_vm.LiveFrameCount();
    EXPECT_EQ(baseline_frames, 3u);

    const u64 b2 = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage dep_img = LoadPendingIntoProc(*proc, dep_pe, 0, b2, 101, 0u);
    const DllImage fail_img = LoadPendingIntoProc(*proc, fail_pe, 0, b2, 101, 0u);
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), dep_img.base_va));
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), fail_img.base_va));
    ProcessFinalizeBatchDependencyRefcounts(proc.get(), b2, fail_img.base_va);

    // existing.dll bumped by dep + failparent (1 -> 3); dep bumped by failparent (0 -> 1); failparent got +1 caller ref.
    EXPECT_EQ(proc->dll_images[0].ref_count, 3u);
    EXPECT_EQ(proc->dll_images[1].ref_count, 1u);
    EXPECT_EQ(proc->dll_images[2].ref_count, 1u);
    EXPECT_EQ(g_vm.MappedPageCount(&as), 9u);

    EXPECT_TRUE(ProcessRollbackDllBatch(proc.get(), b2, fail_img.base_va, 101));
    EXPECT_EQ(proc->dll_image_count, 1u);
    EXPECT_EQ(proc->dll_images[0].base_va, ex_img.base_va);
    EXPECT_EQ(proc->dll_images[0].ref_count, 1u);
    EXPECT_EQ(proc->dll_dep_edge_count, 0u);
    EXPECT_EQ(proc->dll_active_batch_count, 0u);
    EXPECT_EQ(g_vm.MappedPageCount(&as), 3u);
    EXPECT_EQ(g_vm.LiveFrameCount(), baseline_frames);
    EXPECT_FALSE(g_vm.IsMapped(&as, dep_img.base_va));
    EXPECT_FALSE(g_vm.IsMapped(&as, fail_img.base_va));
}

void TestCascadeUnloadAndKeepaliveOrder()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    const auto leaf_pe = BuildSyntheticDll("leaf.dll", 0x10060000ULL, 0x1010u, {});
    const auto mid_pe = BuildSyntheticDll("mid.dll", 0x10070000ULL, 0x1020u, {"leaf.dll"});
    const auto top_pe = BuildSyntheticDll("top.dll", 0x10080000ULL, 0x1030u, {"mid.dll", "leaf.dll"});

    const u64 b_leaf = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage leaf = LoadPendingIntoProc(*proc, leaf_pe, 0, b_leaf, 101, 1u);
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), b_leaf, 101));

    const u64 b_rest = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage mid = LoadPendingIntoProc(*proc, mid_pe, 0, b_rest, 101, 0u);
    const DllImage top = LoadPendingIntoProc(*proc, top_pe, 0, b_rest, 101, 0u);
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), mid.base_va));
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), top.base_va));
    ProcessFinalizeBatchDependencyRefcounts(proc.get(), b_rest, top.base_va);
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), b_rest, 101));

    // leaf has 1 (user) + 1 (mid) + 1 (top) = 3 refs. FreeLibrary(leaf) keeps it resident at 2.
    DllLifecycleEntry entries[8]{};
    u64 count = 0;
    EXPECT_TRUE(ProcessBeginDllUnload(proc.get(), leaf.base_va, 101, entries, 8, &count));
    EXPECT_EQ(count, 0u);
    EXPECT_EQ(proc->dll_images[0].ref_count, 2u);
    EXPECT_TRUE(g_vm.IsMapped(&as, leaf.base_va));

    // FreeLibrary(top) drops top (1->0) -> mid (1->0, leaf 2->1) -> top->leaf (1->0):
    // Unload order MUST be top, mid, leaf!
    EXPECT_TRUE(ProcessBeginDllUnload(proc.get(), top.base_va, 101, entries, 8, &count));
    EXPECT_EQ(count, 3u);
    EXPECT_EQ(entries[0].base_va, top.base_va);
    EXPECT_EQ(entries[1].base_va, mid.base_va);
    EXPECT_EQ(entries[2].base_va, leaf.base_va);
    EXPECT_TRUE(ProcessCompleteDllUnload(proc.get(), top.base_va, 101));
    EXPECT_EQ(proc->dll_image_count, 0u);
    EXPECT_EQ(proc->dll_dep_edge_count, 0u);
    EXPECT_EQ(g_vm.MappedPageCount(&as), 0u);
    EXPECT_EQ(g_vm.LiveFrameCount(), 0u);
}

// Two loaded DLLs whose names differ only after the 63rd character. LoadLibrary
// takes names of up to 63 characters, an import table up to 255.
void TestLongNamesAreCompared()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    const std::string stem(63, 'A');
    const std::string first_name = stem + "1.dll";
    const std::string second_name = stem + "2.dll";
    const auto first_pe = BuildSyntheticDll(first_name.c_str(), 0x10060000ULL, 0x1010u, {});
    const auto second_pe = BuildSyntheticDll(second_name.c_str(), 0x10070000ULL, 0x1010u, {});
    const auto user_pe = BuildSyntheticDll("user.dll", 0x10080000ULL, 0x1010u, {second_name.c_str()});
    const DllImage first = LoadPendingIntoProc(*proc, first_pe, 0, 0, 0);
    const DllImage second = LoadPendingIntoProc(*proc, second_pe, 0, 0, 0);
    const DllImage user = LoadPendingIntoProc(*proc, user_pe, 0, 0, 0);

    EXPECT_EQ(ProcessFindDllBaseByName(proc.get(), stem.c_str()), 0ULL);
    EXPECT_EQ(ProcessFindDllBaseByName(proc.get(), first_name.c_str()), first.base_va);
    EXPECT_EQ(ProcessFindDllBaseByName(proc.get(), (stem + "2").c_str()), second.base_va);

    // Only `second` is linked into the kernel: the other name finds no built-in DLL.
    g_builtin_file = second_pe.data();
    EXPECT_EQ(ProcessFindBuiltinDllBaseByName(proc.get(), first_name.c_str()), 0ULL);
    EXPECT_EQ(ProcessFindBuiltinDllBaseByName(proc.get(), second_name.c_str()), second.base_va);
    EXPECT_EQ(ProcessFindBuiltinDllBaseByName(proc.get(), "missing.dll"), 0ULL);
    EXPECT_EQ(ProcessFindBuiltinDllBaseByName(proc.get(), ""), 0ULL);
    EXPECT_EQ(ProcessFindBuiltinDllBaseByName(nullptr, second_name.c_str()), 0ULL);
    g_builtin_file = nullptr;

    // The import keeps the DLL it names loaded, not the other one.
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), user.base_va));
    EXPECT_EQ(proc->dll_images[0].ref_count, 1u);
    EXPECT_EQ(proc->dll_images[1].ref_count, 2u);
}

// The binder follows an API-set import to its host DLL, so the reference that
// keeps the host mapped has to do the same: a plugin imports shcore under its
// contract name, and the program that loaded shcore first frees it.
void TestApiSetImportKeepsItsHostMapped()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    const auto host_pe = BuildSyntheticDll("shcore.dll", 0x10060000ULL, 0x1010u, {});
    const auto plugin_pe =
        BuildSyntheticDll("plugin.dll", 0x10070000ULL, 0x1020u, {"api-ms-win-shcore-scaling-l1-1-1.dll"});

    const u64 b_host = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage host = LoadPendingIntoProc(*proc, host_pe, 0, b_host, 101, 1u);
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), b_host, 101));

    const u64 b_plugin = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage plugin = LoadPendingIntoProc(*proc, plugin_pe, 0, b_plugin, 101, 0u);
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), plugin.base_va));
    ProcessFinalizeBatchDependencyRefcounts(proc.get(), b_plugin, plugin.base_va);
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), b_plugin, 101));

    DllLifecycleEntry entries[8]{};
    u64 count = 0;
    EXPECT_TRUE(ProcessBeginDllUnload(proc.get(), host.base_va, 101, entries, 8, &count));
    EXPECT_EQ(count, 0u); // the plugin still calls into it

    // With the plugin gone nothing needs it any more.
    EXPECT_TRUE(ProcessBeginDllUnload(proc.get(), plugin.base_va, 101, entries, 8, &count));
    EXPECT_EQ(count, 2u);
    EXPECT_TRUE(ProcessCompleteDllUnload(proc.get(), plugin.base_va, 101));
    EXPECT_EQ(proc->dll_image_count, 0u);
    EXPECT_EQ(g_vm.LiveFrameCount(), 0u);
}

// Load `pe` in a batch of its own, record what it imports and publish it, as a
// LoadLibrary of a DLL whose dependencies are already mapped does.
DllImage LoadPlugin(Process& proc, const std::vector<u8>& pe)
{
    const u64 batch = ProcessBeginDllLoadBatch(&proc, 101);
    const DllImage image = LoadPendingIntoProc(proc, pe, 0, batch, 101, 0u);
    EXPECT_TRUE(ProcessRecordDllDependencies(&proc, image.base_va));
    ProcessFinalizeBatchDependencyRefcounts(&proc, batch, image.base_va);
    EXPECT_TRUE(ProcessCommitDllBatch(&proc, batch, 101));
    return image;
}

u64 UnloadCount(Process& proc, u64 base_va)
{
    DllLifecycleEntry entries[8]{};
    u64 count = 0;
    EXPECT_TRUE(ProcessBeginDllUnload(&proc, base_va, 101, entries, 8, &count));
    if (count != 0)
        EXPECT_TRUE(ProcessCompleteDllUnload(&proc, base_va, 101));
    return count;
}

// `importer` calls bridge.dll's ExportFn, which bridge.dll only passes on to
// target.dll. `other` is what loaded target.dll; freeing it must leave the
// target mapped for as long as somebody can still call it through the bridge.
void TestForwardedImportKeepsItsTargetMapped()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    auto bridge_pe = BuildSyntheticDll("bridge.dll", 0x10060000ULL, 0x1010u, {});
    PutU32(bridge_pe, 0x2030u, 0x2100u); // inside the export directory: a forwarder
    std::memcpy(bridge_pe.data() + 0x2100u, "target.ExportFn", 16u);
    const auto target_pe = BuildSyntheticDll("target.dll", 0x10070000ULL, 0x1010u, {});
    const auto other_pe = BuildSyntheticDll("other.dll", 0x10080000ULL, 0x1010u, {"target.dll"});
    const auto importer_pe = BuildSyntheticDll("importer.dll", 0x10090000ULL, 0x1010u, {"bridge.dll"});

    const DllImage bridge = LoadPlugin(*proc, bridge_pe); // before target.dll exists
    const u64 batch = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage other = LoadPendingIntoProc(*proc, other_pe, 0, batch, 101, 0u);
    const DllImage target = LoadPendingIntoProc(*proc, target_pe, 0, batch, 101, 0u);
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), other.base_va));
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), target.base_va));
    ProcessFinalizeBatchDependencyRefcounts(proc.get(), batch, other.base_va);
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), batch, 101));
    const DllImage importer = LoadPlugin(*proc, importer_pe);

    EXPECT_EQ(UnloadCount(*proc, other.base_va), 1u);
    EXPECT_TRUE(g_vm.IsMapped(&as, target.base_va));

    // The importer goes first, then the bridge takes the target along.
    EXPECT_EQ(UnloadCount(*proc, importer.base_va), 1u);
    EXPECT_TRUE(g_vm.IsMapped(&as, target.base_va));
    EXPECT_EQ(UnloadCount(*proc, bridge.base_va), 2u);
    EXPECT_EQ(proc->dll_image_count, 0u);
    EXPECT_EQ(g_vm.LiveFrameCount(), 0u);
}

// Fill the dependency table up to `edges` with references between other modules.
void FillDepEdges(Process& proc, u64 edges)
{
    while (proc.dll_dep_edge_count < edges)
    {
        const u32 other = 1000u + static_cast<u32>(proc.dll_dep_edge_count);
        proc.dll_dep_edges[proc.dll_dep_edge_count++] = Process::DllDepEdge{other, 2000u};
    }
}

// A DLL that never unloads needs no reference, so it must not use up the table.
void TestPinnedDependencyTakesNoTableRow()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    const auto kernel_pe = BuildSyntheticDll("kernel32.dll", 0x10060000ULL, 0u, {});
    const auto plugin_pe = BuildSyntheticDll("plugin.dll", 0x10070000ULL, 0x1020u, {"kernel32.dll"});
    DllLoadResult kernel = DllLoad(kernel_pe.data(), kernel_pe.size(), &as, 0ULL);
    EXPECT_EQ(kernel.status, DllLoadStatus::Ok);
    EXPECT_TRUE(ProcessRegisterDllImage(proc.get(), kernel.image)); // from the launch: pinned

    const DllImage plugin = LoadPlugin(*proc, plugin_pe);
    EXPECT_EQ(proc->dll_dep_edge_count, 0u);
    EXPECT_EQ(UnloadCount(*proc, plugin.base_va), 1u);
    EXPECT_EQ(ProcessFindDllBaseByNameForTid(proc.get(), "kernel32.dll", 101), kernel.image.base_va);
}

// Two plugins share a DLL that was mapped at run time, and the second one is
// loaded when the table has `free_rows` rows left. Freeing the first must leave
// the shared DLL mapped either way.
void TestSharedDependencyOutlivesOneUser(u64 free_rows)
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    const auto shared_pe = BuildSyntheticDll("opengl32.dll", 0x10060000ULL, 0x1010u, {});
    const auto a_pe = BuildSyntheticDll("pluga.dll", 0x10070000ULL, 0x1020u, {"opengl32.dll"});
    const auto b_pe = BuildSyntheticDll("plugb.dll", 0x10080000ULL, 0x1020u, {"opengl32.dll", "opengl32.dll"});

    const u64 batch = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage a = LoadPendingIntoProc(*proc, a_pe, 0, batch, 101, 0u);
    const DllImage shared = LoadPendingIntoProc(*proc, shared_pe, 0, batch, 101, 0u);
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), a.base_va));
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), shared.base_va));
    ProcessFinalizeBatchDependencyRefcounts(proc.get(), batch, a.base_va);
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), batch, 101));

    FillDepEdges(*proc, Process::kDllDepEdgeCap - free_rows);
    const DllImage b = LoadPlugin(*proc, b_pe);
    EXPECT_EQ(proc->dll_dep_edge_count, Process::kDllDepEdgeCap);

    EXPECT_EQ(UnloadCount(*proc, a.base_va), 1u);
    EXPECT_TRUE(g_vm.IsMapped(&as, shared.base_va));
    // Counted, it goes with its last user. Not counted, it stays for good.
    EXPECT_EQ(UnloadCount(*proc, b.base_va), free_rows != 0 ? 2u : 1u);
    EXPECT_EQ(g_vm.IsMapped(&as, shared.base_va), free_rows == 0);
}

// A name imported twice, or a DLL's import of itself, is no lost reference: a
// full table must not keep that DLL mapped for good.
void TestFullTablePinsOnlyWhatItCannotCount()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    const auto leaf_pe = BuildSyntheticDll("leaf.dll", 0x10060000ULL, 0x1010u, {});
    const auto top_pe = BuildSyntheticDll("top.dll", 0x10070000ULL, 0x1020u, {"leaf.dll", "top.dll", "LEAF.dll"});
    const u64 batch = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage top = LoadPendingIntoProc(*proc, top_pe, 0, batch, 101, 0u);
    (void)LoadPendingIntoProc(*proc, leaf_pe, 0, batch, 101, 0u);
    FillDepEdges(*proc, Process::kDllDepEdgeCap - 1);
    EXPECT_TRUE(ProcessRecordDllDependencies(proc.get(), top.base_va));
    ProcessFinalizeBatchDependencyRefcounts(proc.get(), batch, top.base_va);
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), batch, 101));
    EXPECT_FALSE(proc->dll_images[0].pinned);
    EXPECT_FALSE(proc->dll_images[1].pinned);
    EXPECT_EQ(UnloadCount(*proc, top.base_va), 2u);
}

void TestNestedBatchesAndNestedUnload()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    const auto a_pe = BuildSyntheticDll("outer.dll", 0x10090000ULL, 0x1010u, {});
    const auto b_pe = BuildSyntheticDll("innerfail.dll", 0x100A0000ULL, 0x1010u, {});
    const auto c_pe = BuildSyntheticDll("other.dll", 0x100B0000ULL, 0x1010u, {});

    const u64 b_outer = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage a_img = LoadPendingIntoProc(*proc, a_pe, 0, b_outer, 101, 1u);
    const u64 b_inner = ProcessBeginDllLoadBatch(proc.get(), 101);
    EXPECT_EQ(ProcessCurrentLoadBatchId(proc.get(), 101), b_inner);
    const DllImage b_img = LoadPendingIntoProc(*proc, b_pe, 0, b_inner, 101, 1u);

    // Rolling back inner batch removes only innerfail.dll, preserving outer.dll!
    EXPECT_TRUE(ProcessRollbackDllBatch(proc.get(), b_inner, b_img.base_va, 101));
    EXPECT_EQ(proc->dll_image_count, 1u);
    EXPECT_EQ(proc->dll_images[0].base_va, a_img.base_va);
    EXPECT_EQ(ProcessCurrentLoadBatchId(proc.get(), 101), b_outer);
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), b_outer, 101));

    const u64 b_c = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage c_img = LoadPendingIntoProc(*proc, c_pe, 0, b_c, 101, 1u);
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), b_c, 101));

    // Nested FreeLibrary(c) while a is unloading removes only c until a completes.
    DllLifecycleEntry ua[4]{};
    DllLifecycleEntry uc[4]{};
    u64 ca = 0, cc = 0;
    EXPECT_TRUE(ProcessBeginDllUnload(proc.get(), a_img.base_va, 101, ua, 4, &ca));
    EXPECT_EQ(ca, 1u);
    EXPECT_TRUE(ProcessBeginDllUnload(proc.get(), c_img.base_va, 101, uc, 4, &cc));
    EXPECT_EQ(cc, 1u);
    EXPECT_TRUE(ProcessCompleteDllUnload(proc.get(), c_img.base_va, 101));
    EXPECT_EQ(proc->dll_image_count, 1u);
    EXPECT_EQ(proc->dll_images[0].base_va, a_img.base_va);
    EXPECT_TRUE(ProcessCompleteDllUnload(proc.get(), a_img.base_va, 101));
    EXPECT_EQ(proc->dll_image_count, 0u);
    EXPECT_EQ(g_vm.LiveFrameCount(), 0u);
}

void TestStaticTlsRollbackAndPinning()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    // Install simulated main + secondary TEB + TLS pointer arrays & slot 0..1 active blocks.
    const u64 main_teb = 0x70000000ULL;
    const u64 main_arr = kV0TlsArrayVa;
    const u64 slot0_blk = kV0TlsBlockVa;
    const u64 slot1_blk = kV0TlsBlockVa + kV0TlsModuleStride;
    const u64 sec_teb = Process::kPerThreadTlsBase;
    const u64 sec_arr = sec_teb + Process::kPerThreadArrOff;
    const u64 sec_slot1_blk = sec_teb + Process::kPerThreadBlkOff + kV0TlsModuleStride;
    g_vm.InstallPage(&as, main_teb);
    g_vm.InstallPage(&as, main_arr);
    g_vm.InstallPage(&as, slot0_blk);
    g_vm.InstallPage(&as, slot1_blk);
    g_vm.InstallPage(&as, sec_teb);
    g_vm.InstallPage(&as, sec_arr);
    g_vm.InstallPage(&as, sec_slot1_blk);
    g_vm.WriteValue(&as, main_teb + kTebOffTlsPointer, &main_arr, 8u);
    g_vm.WriteValue(&as, main_arr + 8u, &slot1_blk, 8u);
    g_vm.WriteValue(&as, sec_teb + kTebOffTlsPointer, &sec_arr, 8u);
    g_vm.WriteValue(&as, sec_arr + 8u, &sec_slot1_blk, 8u);
    proc->user_gs_base = main_teb;
    proc->win32_threads[0].in_use = true;

    proc->tls_modules[0].active = 1u;
    proc->tls_modules[0].module_base = 0x10000000ULL;
    proc->tls_modules[1].active = 1u;
    proc->tls_modules[1].tmpl_raw = 64u;
    proc->tls_modules[1].tmpl_zerofill = 64u;
    proc->tls_modules[1].cb_count = 1u;
    proc->tls_module_count = 2u;

    const auto tls_pe = BuildSyntheticDll("tlsdll.dll", 0x100C0000ULL, 0x1010u, {});
    const u64 b_tls = ProcessBeginDllLoadBatch(proc.get(), 101);
    DllLoadResult dl = DllLoad(tls_pe.data(), tls_pe.size(), &as, 0ULL);
    EXPECT_EQ(dl.status, DllLoadStatus::Ok);
    dl.image.runtime_loaded = true;
    dl.image.state = DllLifecycleState::PendingAttach;
    dl.image.load_batch_id = b_tls;
    dl.image.owner_tid = 101;
    dl.image.ref_count = 1u;
    dl.image.has_static_tls = true;
    dl.image.pinned = true;
    dl.image.tls_slot = 1;
    proc->tls_modules[1].module_base = dl.image.base_va;
    proc->tls_modules[1].callbacks[0] = dl.image.base_va + 0x1040ULL;
    EXPECT_TRUE(ProcessRegisterDllImage(proc.get(), dl.image));

    // DisableThreadLibraryCalls must refuse static-TLS modules; QueryTlsCallbacks returns callback.
    EXPECT_FALSE(ProcessDisableDllThreadCalls(proc.get(), dl.image.base_va, 101));
    u64 cbs[4]{};
    EXPECT_EQ(ProcessQueryDllTlsCallbacks(proc.get(), dl.image.base_va, cbs, 4), 1u);
    EXPECT_EQ(cbs[0], dl.image.base_va + 0x1040ULL);

    // Roll back failed initial DllMain(FALSE) -> clears slot 1, trims tls_module_count back to 1,
    // zeroes both TEB pointer slots, unmaps slot 1 blocks AND unmaps tlsdll.dll.
    EXPECT_TRUE(ProcessRollbackDllBatch(proc.get(), b_tls, dl.image.base_va, 101));
    EXPECT_EQ(proc->tls_module_count, 1u);
    EXPECT_EQ(proc->tls_modules[1].active, 0u);
    EXPECT_EQ(g_vm.ReadU64(&as, main_arr + 8u), 0ULL);
    EXPECT_EQ(g_vm.ReadU64(&as, sec_arr + 8u), 0ULL);
    EXPECT_FALSE(g_vm.IsMapped(&as, slot1_blk));
    EXPECT_FALSE(g_vm.IsMapped(&as, sec_slot1_blk));
    EXPECT_FALSE(g_vm.IsMapped(&as, dl.image.base_va));
    EXPECT_TRUE(g_vm.IsMapped(&as, slot0_blk));

    // Committed static-TLS DLL stays pinned across FreeLibrary.
    const u64 b_keep = ProcessBeginDllLoadBatch(proc.get(), 101);
    DllImage keep = LoadPendingIntoProc(*proc, tls_pe, 0x20000ULL, b_keep, 101, 1u);
    proc->dll_images[0].has_static_tls = true;
    proc->dll_images[0].pinned = true;
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), b_keep, 101));
    DllLifecycleEntry u[4]{};
    u64 uc = 0;
    EXPECT_TRUE(ProcessBeginDllUnload(proc.get(), keep.base_va, 101, u, 4, &uc));
    EXPECT_EQ(uc, 0u);
    EXPECT_EQ(proc->dll_image_count, 1u);
    EXPECT_TRUE(g_vm.IsMapped(&as, keep.base_va));
}

// B19: a live secondary thread whose private TLS block cannot be mapped
// must fail the runtime load and roll everything back, not return success
// and leave that thread to fault on its first TLS access.
void TestRuntimeTlsLiveThreadBackfillFailureRollsBack()
{
    g_vm.Reset();
    g_host_teb_va = 0; // LoadLibrary from the main thread
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);
    const u64 live_teb = Process::kPerThreadTlsBase + 1u * Process::kPerThreadTlsStride;
    g_vm.InstallPage(&as, live_teb);
    proc->win32_threads[1].in_use = true;
    const u64 live_blk = live_teb + Process::kPerThreadBlkOff; // slot 0
    mm::AddressSpaceReservationToken blocker{};
    EXPECT_TRUE(mm::AddressSpaceReserveUserRange(&as, live_blk, live_blk + mm::kPageSize, &blocker));

    const u8 file_byte = 0;
    DllImage img{};
    img.file = &file_byte;
    img.file_len = 1u;
    img.base_va = 0x10200000ULL;
    img.size = 0x4000u;
    img.tls_slot = -1;
    EXPECT_FALSE(PeSetupRuntimeDllTls(proc.get(), img));
    EXPECT_FALSE(img.has_static_tls);
    EXPECT_EQ(img.tls_slot, -1);
    EXPECT_EQ(proc->tls_module_count, 0u);
    EXPECT_EQ(proc->tls_modules[0].active, 0u);
    EXPECT_FALSE(proc->tls_present);
    EXPECT_FALSE(g_vm.IsMapped(&as, kV0TlsBlockVa));
    EXPECT_EQ(g_vm.LiveReservationCount(&as), 1u); // only the blocker
    EXPECT_TRUE(mm::AddressSpaceReleaseUserReservation(&as, blocker, live_blk, live_blk + mm::kPageSize));
}

// B20: a caller-thread block failure after the main block was committed must
// release the main block, so a retry reuses the slot instead of colliding
// with a stranded block.
void TestRuntimeTlsCallerThreadFailureReleasesMainBlock()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);
    const u64 caller_teb = Process::kPerThreadTlsBase + 2u * Process::kPerThreadTlsStride;
    g_vm.InstallPage(&as, caller_teb);
    g_host_teb_va = caller_teb;                                    // LoadLibrary from a secondary thread
    const u64 caller_blk = caller_teb + Process::kPerThreadBlkOff; // slot 0
    mm::AddressSpaceReservationToken blocker{};
    EXPECT_TRUE(mm::AddressSpaceReserveUserRange(&as, caller_blk, caller_blk + mm::kPageSize, &blocker));

    const u8 file_byte = 0;
    DllImage img{};
    img.file = &file_byte;
    img.file_len = 1u;
    img.base_va = 0x10300000ULL;
    img.size = 0x4000u;
    img.tls_slot = -1;
    EXPECT_FALSE(PeSetupRuntimeDllTls(proc.get(), img));
    EXPECT_FALSE(img.has_static_tls);
    EXPECT_EQ(proc->tls_module_count, 0u);
    EXPECT_FALSE(g_vm.IsMapped(&as, kV0TlsBlockVa));

    // Retry once the caller block is free: same slot, no collision.
    EXPECT_TRUE(mm::AddressSpaceReleaseUserReservation(&as, blocker, caller_blk, caller_blk + mm::kPageSize));
    EXPECT_TRUE(PeSetupRuntimeDllTls(proc.get(), img));
    EXPECT_TRUE(img.has_static_tls);
    EXPECT_EQ(img.tls_slot, 0);
    EXPECT_EQ(proc->tls_module_count, 1u);
    EXPECT_EQ(proc->tls_modules[0].module_base, img.base_va);
    EXPECT_TRUE(g_vm.IsMapped(&as, kV0TlsBlockVa));
    EXPECT_TRUE(g_vm.IsMapped(&as, caller_blk));
    EXPECT_EQ(g_vm.ReadU64(&as, caller_teb + Process::kPerThreadArrOff), caller_blk);
    g_host_teb_va = 0;
}

// fu-vm (w3a-h10): a failable step after the slot is chosen must never run
// with the descriptor already published. The probe fires at the failing
// reservation (live-thread backfill, then caller-thread block) and records
// what a concurrent DoThreadCreate snapshot would see at that instant.
void TestRuntimeTlsFailureNeverPublishesSlot()
{
    for (int caller_thread = 0; caller_thread < 2; ++caller_thread)
    {
        g_vm.Reset();
        mm::AddressSpace as{};
        auto proc = MakeTestProcess(&as);
        const u64 main_teb = 0x70000000ULL;
        g_vm.InstallPage(&as, main_teb);
        g_vm.InstallPage(&as, kV0TlsArrayVa);
        g_vm.WriteValue(&as, main_teb + kTebOffTlsPointer, &kV0TlsArrayVa, 8u);
        proc->user_gs_base = main_teb;
        const u64 teb = Process::kPerThreadTlsBase + 3u * Process::kPerThreadTlsStride;
        g_vm.InstallPage(&as, teb);
        if (caller_thread != 0)
            g_host_teb_va = teb; // LoadLibrary from that secondary thread
        else
        {
            g_host_teb_va = 0;
            proc->win32_threads[3].in_use = true; // a live sibling to backfill
        }
        const u64 fail_blk = teb + Process::kPerThreadBlkOff; // slot 0
        mm::AddressSpaceReservationToken blocker{};
        EXPECT_TRUE(mm::AddressSpaceReserveUserRange(&as, fail_blk, fail_blk + mm::kPageSize, &blocker));

        bool probed = false;
        u32 count_at_fail = 0xFFFFFFFFu;
        u32 active_at_fail = 0xFFFFFFFFu;
        g_reserve_probe = [&](u64 lo)
        {
            if (lo != fail_blk)
                return;
            probed = true;
            count_at_fail = proc->tls_module_count;
            active_at_fail = proc->tls_modules[0].active;
        };
        const u8 file_byte = 0;
        DllImage img{};
        img.file = &file_byte;
        img.file_len = 1u;
        img.base_va = 0x10400000ULL;
        img.size = 0x4000u;
        img.tls_slot = -1;
        EXPECT_FALSE(PeSetupRuntimeDllTls(proc.get(), img));
        g_reserve_probe = nullptr;
        EXPECT_TRUE(probed);
        EXPECT_EQ(count_at_fail, 0u);
        EXPECT_EQ(active_at_fail, 0u);
        // Unwound: nothing published, main block gone, main array pointer cleared.
        EXPECT_FALSE(img.has_static_tls);
        EXPECT_EQ(img.tls_slot, -1);
        EXPECT_EQ(proc->tls_module_count, 0u);
        EXPECT_FALSE(proc->tls_present);
        EXPECT_FALSE(g_vm.IsMapped(&as, kV0TlsBlockVa));
        EXPECT_EQ(g_vm.ReadU64(&as, kV0TlsArrayVa), 0ULL);
        EXPECT_EQ(g_vm.LiveReservationCount(&as), 1u); // only the blocker
        EXPECT_TRUE(mm::AddressSpaceReleaseUserReservation(&as, blocker, fail_blk, fail_blk + mm::kPageSize));
        g_host_teb_va = 0;
    }
}

void TestPinPreloadAnd120CycleStress()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    // Pre-seed 40 preloaded (runtime_loaded == false) DLLs: must normalize to pinned + ref=1.
    // Keep their PE file buffers alive for the lifetime of the Process, matching ramfs ownership.
    std::vector<std::vector<u8>> preloaded_blobs;
    preloaded_blobs.reserve(40u);
    for (u32 i = 0; i < 40u; ++i)
    {
        std::string name = "pre" + std::to_string(i) + ".dll";
        preloaded_blobs.push_back(
            BuildSyntheticDll(name.c_str(), 0x20000000ULL + static_cast<u64>(i) * 0x10000ULL, 0u, {}));
        const auto& pre_pe = preloaded_blobs.back();
        DllLoadResult pre = DllLoad(pre_pe.data(), pre_pe.size(), &as, 0ULL);
        EXPECT_EQ(pre.status, DllLoadStatus::Ok);
        pre.image.runtime_loaded = false;
        EXPECT_TRUE(ProcessRegisterDllImage(proc.get(), pre.image));
        EXPECT_TRUE(proc->dll_images[i].pinned);
        EXPECT_EQ(proc->dll_images[i].ref_count, 1u);
    }
    const std::size_t preload_pages = g_vm.MappedPageCount(&as);
    EXPECT_EQ(preload_pages, 120u);

    // Test invalid handle rejection + FROM_ADDRESS / PIN / UNCHANGED validation.
    DllLifecycleEntry u[4]{};
    u64 uc = 0;
    EXPECT_FALSE(ProcessBeginDllUnload(proc.get(), 0x11223344ULL, 101, u, 4, &uc));
    EXPECT_EQ(ProcessAddRefOrPinDll(proc.get(), proc->dll_images[0].base_va, 0x3u, 101), 0ULL);

    // 120 load/unload cycles (> kDllImageCap = 96 cumulative): zero slot or frame leak!
    const auto loop_pe = BuildSyntheticDll("cycledll.dll", 0x100F0000ULL, 0x1010u, {});
    for (u32 c = 0; c < 120u; ++c)
    {
        const u64 bid = ProcessBeginDllLoadBatch(proc.get(), 101);
        const DllImage img = LoadPendingIntoProc(*proc, loop_pe, 0ULL, bid, 101, 1u);
        EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), bid, 101));
        EXPECT_EQ(ProcessAddRefOrPinDll(proc.get(), img.base_va + 0x1005ULL, 0x4u | 0x2u, 101), img.base_va);
        EXPECT_TRUE(ProcessDisableDllThreadCalls(proc.get(), img.base_va, 101));
        EXPECT_TRUE(ProcessBeginDllUnload(proc.get(), img.base_va, 101, u, 4, &uc));
        EXPECT_EQ(uc, 1u);
        EXPECT_TRUE(ProcessCompleteDllUnload(proc.get(), img.base_va, 101));
        EXPECT_EQ(proc->dll_image_count, 40u);
        EXPECT_EQ(g_vm.MappedPageCount(&as), preload_pages);
    }

    // Explicit PIN via FROM_ADDRESS keeps cycledll resident across FreeLibrary.
    const u64 b_pin = ProcessBeginDllLoadBatch(proc.get(), 101);
    const DllImage pinned_img = LoadPendingIntoProc(*proc, loop_pe, 0ULL, b_pin, 101, 1u);
    EXPECT_TRUE(ProcessCommitDllBatch(proc.get(), b_pin, 101));
    EXPECT_EQ(ProcessAddRefOrPinDll(proc.get(), pinned_img.base_va + 0x1000ULL, 0x4u | 0x1u, 101), pinned_img.base_va);
    EXPECT_TRUE(ProcessBeginDllUnload(proc.get(), pinned_img.base_va, 101, u, 4, &uc));
    EXPECT_EQ(uc, 0u);
    EXPECT_EQ(ProcessFindDllBaseByNameForTid(proc.get(), "cycledll.dll", 101), pinned_img.base_va);
}

// Load `name` from the volume as LoadLibrary does and publish it in `proc`.
DllImage LoadSideBySide(Process& proc, const char* name, u64 batch_id)
{
    DllImage images[4]{};
    u64 count = 0;
    loader::SxsSource src{};
    src.valid = true;
    src.mount_incarnation = 1;
    src.dir[0] = '/';
    const u64 base = loader::SxsLoadNamed(src, name, proc.as, loader::DllSet{images, &count, 4});
    EXPECT_TRUE(base != 0);
    EXPECT_EQ(count, 1u);
    images[0].runtime_loaded = true;
    images[0].state = (batch_id != 0) ? DllLifecycleState::PendingAttach : DllLifecycleState::Attached;
    images[0].load_batch_id = batch_id;
    images[0].owner_tid = (batch_id != 0) ? 101 : 0;
    images[0].ref_count = 1;
    EXPECT_TRUE(ProcessRegisterDllImage(&proc, images[0]));
    return images[0];
}

// The cached file bytes of a side-by-side DLL stay while an image uses them and
// can be reclaimed as soon as the last one is gone, whichever way it goes.
void TestSideBySideFileBytesAreGivenBack()
{
    g_vm.Reset();
    g_files["/one.dll"] = BuildSyntheticDll("one.dll", 0x30000000ULL, 0x1010u, {});
    g_files["/two.dll"] = BuildSyntheticDll("two.dll", 0x30100000ULL, 0x1010u, {});
    const u64 one = g_files["/one.dll"].size();
    const u64 two = g_files["/two.dll"].size();
    constexpr mm::ReclaimRequest kAll{~0ULL, false};
    mm::AddressSpace as_a{};
    mm::AddressSpace as_b{};
    auto a = MakeTestProcess(&as_a);
    auto b = MakeTestProcess(&as_b);

    // Two processes share one copy; it stays until both are done with it.
    const DllImage in_a = LoadSideBySide(*a, "one.dll", 0);
    const DllImage in_b = LoadSideBySide(*b, "one.dll", 0);
    EXPECT_TRUE(in_a.file == in_b.file);
    EXPECT_EQ(loader::SxsCacheUnusedBytes(), 0u);

    // FreeLibrary.
    DllLifecycleEntry u[4]{};
    u64 uc = 0;
    EXPECT_TRUE(ProcessBeginDllUnload(a.get(), in_a.base_va, 101, u, 4, &uc));
    EXPECT_TRUE(ProcessCompleteDllUnload(a.get(), in_a.base_va, 101));
    EXPECT_EQ(g_vm.MappedPageCount(&as_a), 0u);
    EXPECT_EQ(loader::SxsCacheEvictUnused(kAll), 0u);
    EXPECT_EQ(ProcessFindDllBaseByNameForTid(b.get(), "one.dll", 101), in_b.base_va);
    EXPECT_TRUE(ProcessBeginDllUnload(b.get(), in_b.base_va, 101, u, 4, &uc));
    EXPECT_TRUE(ProcessCompleteDllUnload(b.get(), in_b.base_va, 101));
    EXPECT_EQ(loader::SxsCacheUnusedBytes(), one);

    // DllMain refused the load.
    const u64 batch = ProcessBeginDllLoadBatch(a.get(), 101);
    const DllImage refused = LoadSideBySide(*a, "two.dll", batch);
    EXPECT_EQ(loader::SxsCacheUnusedBytes(), one);
    EXPECT_TRUE(ProcessRollbackDllBatch(a.get(), batch, refused.base_va, 101));
    EXPECT_EQ(loader::SxsCacheUnusedBytes(), one + two);
    EXPECT_EQ(loader::SxsCacheEvictUnused(kAll), one + two);
    EXPECT_EQ(loader::SxsCacheEntryCount(), 0u);

    // The process ended with its DLLs loaded.
    (void)LoadSideBySide(*a, "one.dll", 0);
    (void)LoadSideBySide(*a, "two.dll", 0);
    (void)LoadSideBySide(*b, "two.dll", 0);
    ProcessReleaseDllImages(a.get());
    EXPECT_EQ(a->dll_image_count, 0u);
    ProcessReleaseDllImages(a.get()); // nothing left: no second release
    EXPECT_EQ(loader::SxsCacheEvictUnused(kAll), one);
    EXPECT_EQ(ProcessFindDllBaseByNameForTid(b.get(), "two.dll", 101), 0x30100000ULL);
    ProcessReleaseDllImages(b.get());
    EXPECT_EQ(loader::SxsCacheEvictUnused(kAll), two);
    EXPECT_EQ(loader::SxsCacheBytes(), 0u);
}

// The end of SpawnPeCommon (guard and registration loop lifted): two side-by-side
// DLLs preloaded, then the spawn fails, or it registers them in `proc`.
void SpawnWithTwoDlls(Process* proc, mm::AddressSpace* as, bool gets_to_registration)
{
    constexpr u64 kPreloadSlotCap = 4;
#include "dlc_spawn_guard.inc"
    ScopedPreloadArray preloaded_guard{static_cast<DllImage*>(mm::KMalloc(sizeof(DllImage) * kPreloadSlotCap))};
    DllImage* preloaded_dlls = preloaded_guard.ptr;
    u64& preloaded_count = preloaded_guard.count;
    loader::SxsSource src{};
    src.valid = true;
    src.mount_incarnation = 1;
    src.dir[0] = '/';
    for (const char* dll : {"one.dll", "two.dll"})
        EXPECT_TRUE(
            loader::SxsLoadNamed(src, dll, as, loader::DllSet{preloaded_dlls, &preloaded_count, kPreloadSlotCap}) != 0);
    if (!gets_to_registration)
        return;
    using arch::SerialWrite;
    [[maybe_unused]] const char* name = "test";
#include "dlc_spawn_register.inc"
}

// Every file a spawn preloaded is given back once: by the spawn if it fails or
// the process has no row for it, else by the process when it ends.
void TestASpawnGivesBackWhatItDidNotRegister()
{
    constexpr mm::ReclaimRequest kAll{~0ULL, false};
    g_files["/one.dll"] = BuildSyntheticDll("one.dll", 0x30000000ULL, 0x1010u, {});
    g_files["/two.dll"] = BuildSyntheticDll("two.dll", 0x30100000ULL, 0x1010u, {});
    const u64 one = g_files["/one.dll"].size();
    const u64 two = g_files["/two.dll"].size();
    struct Case
    {
        bool gets_to_registration;
        u64 rows_free;
        u64 unused_after_spawn;
    };
    for (const Case& c : {Case{false, 2, one + two}, Case{true, 0, one + two}, Case{true, 1, two}, Case{true, 2, 0}})
    {
        g_vm.Reset();
        mm::AddressSpace as{};
        auto proc = MakeTestProcess(&as);
        proc->dll_image_count = Process::kDllImageCap - c.rows_free;
        SpawnWithTwoDlls(proc.get(), &as, c.gets_to_registration);
        EXPECT_EQ(loader::SxsCacheUnusedBytes(), c.unused_after_spawn);
        ProcessReleaseDllImages(proc.get());
        EXPECT_EQ(loader::SxsCacheUnusedBytes(), one + two);
        EXPECT_EQ(loader::SxsCacheEvictUnused(kAll), one + two);
    }
}

// Crash dumps print module names after the table's lock is gone, when another
// thread may have unloaded the DLL and its file bytes are freed.
void TestCrashDumpNamesOutliveTheFile()
{
    g_vm.Reset();
    g_files["/one.dll"] = BuildSyntheticDll("one.dll", 0x30000000ULL, 0x1010u, {});
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);
    (void)LoadSideBySide(*proc, "one.dll", 0);
    std::vector<DllImage> rows(Process::kDllImageCap);
    std::vector<DllImageName> names(Process::kDllImageCap);
    u64 count = 0;
    EXPECT_TRUE(ProcessTrySnapshotDllImagesForPanic(proc.get(), rows.data(), names.data(), rows.size(), &count));
    ProcessReleaseDllImages(proc.get());
    (void)loader::SxsCacheEvictUnused({~0ULL, false});
    EXPECT_EQ(count, 1u);
    EXPECT_STREQ(names[0].text, "one.dll");
}

bool BytesContainLeU64(const u8* buf, std::size_t len, u64 needle)
{
    if (len < 8u)
        return false;
    u8 raw[8]{};
    for (int i = 0; i < 8; ++i)
        raw[i] = static_cast<u8>((needle >> (i * 8)) & 0xFFu);
    for (std::size_t off = 0; off + 8u <= len; ++off)
    {
        if (std::memcmp(buf + off, raw, 8u) == 0)
            return true;
    }
    return false;
}

// L09 C4b r2 (#56 B2 + I1): rolling back runtime slot 0 while slot 1 stays
// active must keep proc->tls_present == true and tls_module_count == 2, and
// SetupPerThreadTlsCommitted must skip the inactive slot-0 hole (leaving
// TEB.TlsArray[0] == 0, slot-0 block unmapped, slot-0 callbacks absent) while
// still wiring slot 1's block, template bytes, and callback trampoline.
void TestSlot0RollbackPreservesSlot1AndSkipsHole()
{
    using namespace duetos::subsystems::win32;
    g_vm.Reset();
    g_host_teb_va = 0;
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    const u64 main_teb = 0x70000000ULL;
    const u64 tmpl_a_va = 0x10502000ULL;
    const u64 tmpl_b_va = 0x10602000ULL;
    const u64 cb_a = 0x10501111ULL;
    const u64 cb_b = 0x10602222ULL;
    const u8 pat_a[4] = {0xA1u, 0xA2u, 0xA3u, 0xA4u};
    const u8 pat_b[4] = {0xB1u, 0xB2u, 0xB3u, 0xB4u};

    g_vm.InstallPage(&as, main_teb);
    g_vm.InstallPage(&as, tmpl_a_va);
    g_vm.InstallPage(&as, tmpl_b_va);
    g_vm.WriteValue(&as, tmpl_a_va, pat_a, sizeof(pat_a));
    g_vm.WriteValue(&as, tmpl_b_va, pat_b, sizeof(pat_b));
    proc->user_gs_base = main_teb;

    const u64 base_a = 0x10500000ULL;
    const u64 base_b = 0x10600000ULL;
    g_tls_desc_hook = [&](u64 mod_base, TlsModuleDesc* desc)
    {
        if (mod_base == base_a)
        {
            desc->tmpl_src_va = tmpl_a_va;
            desc->tmpl_raw = sizeof(pat_a);
            desc->tmpl_zerofill = 60u;
            desc->cb_count = 1u;
            desc->callbacks[0] = cb_a;
        }
        else if (mod_base == base_b)
        {
            desc->tmpl_src_va = tmpl_b_va;
            desc->tmpl_raw = sizeof(pat_b);
            desc->tmpl_zerofill = 60u;
            desc->cb_count = 1u;
            desc->callbacks[0] = cb_b;
        }
    };

    const u8 dummy_byte = 0;
    DllImage img_a{};
    img_a.file = &dummy_byte;
    img_a.file_len = 1u;
    img_a.base_va = base_a;
    img_a.size = 0x4000u;
    img_a.runtime_loaded = true;
    img_a.tls_slot = -1;

    DllImage img_b = img_a;
    img_b.base_va = base_b;

    EXPECT_TRUE(PeSetupRuntimeDllTls(proc.get(), img_a));
    EXPECT_EQ(img_a.tls_slot, 0);
    EXPECT_TRUE(LoadTlsPresent(proc.get()));
    EXPECT_EQ(proc->tls_module_count, 1u);

    EXPECT_TRUE(PeSetupRuntimeDllTls(proc.get(), img_b));
    EXPECT_EQ(img_b.tls_slot, 1);
    EXPECT_TRUE(LoadTlsPresent(proc.get()));
    EXPECT_EQ(proc->tls_module_count, 2u);

    // Roll back slot 0 while slot 1 stays active.
    PeRollbackRuntimeDllTls(proc.get(), img_a);
    EXPECT_FALSE(img_a.has_static_tls);
    EXPECT_EQ(img_a.tls_slot, -1);
    EXPECT_TRUE(LoadTlsPresent(proc.get()));
    EXPECT_EQ(proc->tls_module_count, 2u);
    EXPECT_EQ(proc->tls_modules[0].active, 0u);
    EXPECT_EQ(proc->tls_modules[1].active, 1u);

    // Create thread slot 4: must wire slot 1 and skip the slot-0 hole completely.
    const u32 th_slot = 4u;
    UserStackRange stack{};
    stack.top = 0x69000000ULL;
    stack.commit_lo = 0x68FF0000ULL;
    ThreadSetupPages pages{};
    u64 teb_va = 0;
    u64 entry_va = 0;
    const u64 real_start = 0x140001234ULL;
    EXPECT_TRUE(SetupPerThreadTlsCommitted(proc.get(), th_slot, 1u, stack, real_start, pages, &teb_va, &entry_va));

    const u64 region = Process::kPerThreadTlsBase + static_cast<u64>(th_slot) * Process::kPerThreadTlsStride;
    const u64 arr_va = region + Process::kPerThreadArrOff;
    const u64 slot0_blk = region + Process::kPerThreadBlkOff;
    const u64 slot1_blk = slot0_blk + Process::kPerThreadModuleStride;
    const u64 tr_va = region + Process::kPerThreadTrampOff;

    EXPECT_EQ(teb_va, region + Process::kPerThreadTebOff);
    EXPECT_EQ(g_vm.ReadU64(&as, teb_va + kTebOffTlsPointer), arr_va);
    EXPECT_EQ(g_vm.ReadU64(&as, arr_va + 0u), 0ULL);
    EXPECT_FALSE(g_vm.IsMapped(&as, slot0_blk));
    EXPECT_EQ(g_vm.ReadU64(&as, arr_va + 8u), slot1_blk);
    EXPECT_TRUE(g_vm.IsMapped(&as, slot1_blk));

    u8 blk1_head[4]{};
    EXPECT_TRUE(g_vm.ReadBytes(&as, slot1_blk, blk1_head, sizeof(blk1_head)));
    EXPECT_EQ(std::memcmp(blk1_head, pat_b, sizeof(pat_b)), 0);

    EXPECT_EQ(entry_va, tr_va);
    u8 tramp_bytes[256]{};
    EXPECT_TRUE(g_vm.ReadBytes(&as, tr_va, tramp_bytes, sizeof(tramp_bytes)));
    EXPECT_TRUE(BytesContainLeU64(tramp_bytes, sizeof(tramp_bytes), cb_b));
    EXPECT_FALSE(BytesContainLeU64(tramp_bytes, sizeof(tramp_bytes), cb_a));

    pages.Unmap(&as);

    // Rolling back slot 1 leaves zero active slots: tls_present clears and
    // subsequent threads get TEB+0x58 == 0 and no TLS array/blocks.
    PeRollbackRuntimeDllTls(proc.get(), img_b);
    EXPECT_FALSE(LoadTlsPresent(proc.get()));
    EXPECT_EQ(proc->tls_module_count, 0u);

    const u32 th_slot2 = 5u;
    ThreadSetupPages pages2{};
    u64 teb_va2 = 0;
    u64 entry_va2 = 0;
    EXPECT_TRUE(SetupPerThreadTlsCommitted(proc.get(), th_slot2, 2u, stack, real_start, pages2, &teb_va2, &entry_va2));
    const u64 region2 = Process::kPerThreadTlsBase + static_cast<u64>(th_slot2) * Process::kPerThreadTlsStride;
    EXPECT_EQ(g_vm.ReadU64(&as, teb_va2 + kTebOffTlsPointer), 0ULL);
    EXPECT_EQ(entry_va2, real_start);
    EXPECT_FALSE(g_vm.IsMapped(&as, region2 + Process::kPerThreadArrOff));
    EXPECT_FALSE(g_vm.IsMapped(&as, region2 + Process::kPerThreadBlkOff));
    pages2.Unmap(&as);

    g_tls_desc_hook = nullptr;
}

// L09 C4b r2 (#56 B1 + I1): concurrent runtime static-TLS install/rollback
// (including slot-0 rollback while slot 1 is active) against parallel
// CreateThread TLS builds (LoadTlsPresent + SetupPerThreadTlsCommitted).
// Designed to run cleanly under both ASan+UBSan and Clang TSan.
void TestConcurrentTlsSetupVsRuntimeInstallRollback()
{
    using namespace duetos::subsystems::win32;
    g_vm.Reset();
    g_host_teb_va = 0;
    mm::AddressSpace as{};
    auto proc = MakeTestProcess(&as);

    const u64 main_teb = 0x70000000ULL;
    const u64 tmpl_a_va = 0x10702000ULL;
    const u64 tmpl_b_va = 0x10802000ULL;
    const u64 base_a = 0x10700000ULL;
    const u64 base_b = 0x10800000ULL;
    const u8 pat_a[4] = {0x11u, 0x22u, 0x33u, 0x44u};
    const u8 pat_b[4] = {0x55u, 0x66u, 0x77u, 0x88u};

    g_vm.InstallPage(&as, main_teb);
    g_vm.InstallPage(&as, tmpl_a_va);
    g_vm.InstallPage(&as, tmpl_b_va);
    g_vm.WriteValue(&as, tmpl_a_va, pat_a, sizeof(pat_a));
    g_vm.WriteValue(&as, tmpl_b_va, pat_b, sizeof(pat_b));
    proc->user_gs_base = main_teb;

    // Keep one stationary live secondary thread (slot 8) so backfill and unwind
    // run on every install/rollback cycle alongside the concurrent creators.
    const u64 live_teb = Process::kPerThreadTlsBase + 8u * Process::kPerThreadTlsStride;
    g_vm.InstallPage(&as, live_teb);
    proc->win32_threads[8].in_use = true;
    proc->win32_threads[8].creating = false;

    g_tls_desc_hook = [&](u64 mod_base, TlsModuleDesc* desc)
    {
        if (mod_base == base_a)
        {
            desc->tmpl_src_va = tmpl_a_va;
            desc->tmpl_raw = sizeof(pat_a);
            desc->tmpl_zerofill = 60u;
            desc->cb_count = 1u;
            desc->callbacks[0] = base_a + 0x1010ULL;
        }
        else if (mod_base == base_b)
        {
            desc->tmpl_src_va = tmpl_b_va;
            desc->tmpl_raw = sizeof(pat_b);
            desc->tmpl_zerofill = 60u;
            desc->cb_count = 1u;
            desc->callbacks[0] = base_b + 0x1020ULL;
        }
    };

    std::atomic<bool> stop{false};
    std::atomic<u64> creator_builds{0};
    std::atomic<u64> creator_failures{0};

    auto creator_fn = [&](u32 slot)
    {
        UserStackRange stack{};
        stack.top = 0x69000000ULL + static_cast<u64>(slot) * 0x100000ULL;
        stack.commit_lo = stack.top - 0x10000ULL;
        const u64 real_start = 0x140005000ULL;
        u64 gen = 1u;
        while (!stop.load(std::memory_order_acquire))
        {
            const bool present = LoadTlsPresent(proc.get());
            (void)present;
            const u64 cur_gen = gen++;
            {
                sync::SpinLockGuard g(proc->win32_thread_lock);
                auto& row = proc->win32_threads[slot];
                row.in_use = true;
                row.creating = true;
                row.generation = cur_gen;
            }
            ThreadSetupPages pages{};
            u64 teb_va = 0;
            u64 entry_va = 0;
            if (!SetupPerThreadTlsCommitted(proc.get(), slot, cur_gen, stack, real_start, pages, &teb_va, &entry_va) ||
                teb_va == 0 || entry_va == 0)
            {
                creator_failures.fetch_add(1u, std::memory_order_relaxed);
            }
            else
            {
                creator_builds.fetch_add(1u, std::memory_order_relaxed);
            }
            {
                sync::SpinLockGuard g(proc->win32_thread_lock);
                auto& row = proc->win32_threads[slot];
                row.in_use = false;
                row.creating = false;
                row.generation = 0u;
            }
            {
                sync::SpinLockGuard g(proc->static_tls_lock);
                proc->win32_thread_tls_commit_gen[slot] = 0u;
            }
            for (;;)
            {
                bool idle = false;
                {
                    sync::SpinLockGuard g(proc->static_tls_lock);
                    idle = (proc->tls_layout.busy == 0u);
                }
                if (idle)
                    break;
                sched::SchedYield();
            }
            pages.Unmap(&as);
            const u64 region = Process::kPerThreadTlsBase + static_cast<u64>(slot) * Process::kPerThreadTlsStride;
            (void)mm::AddressSpaceUnmapUserPage(&as, region + Process::kPerThreadArrOff);
            (void)mm::AddressSpaceUnmapUserPage(&as, region + Process::kPerThreadBlkOff);
            (void)mm::AddressSpaceUnmapUserPage(&as,
                                                region + Process::kPerThreadBlkOff + Process::kPerThreadModuleStride);
        }
    };

    std::thread c0(creator_fn, 6u);
    std::thread c1(creator_fn, 7u);

    const u8 dummy_byte = 0;
    DllImage img_a{};
    img_a.file = &dummy_byte;
    img_a.file_len = 1u;
    img_a.base_va = base_a;
    img_a.size = 0x4000u;
    img_a.runtime_loaded = true;
    img_a.tls_slot = -1;

    DllImage img_b = img_a;
    img_b.base_va = base_b;

    for (u32 iter = 0; iter < 120u; ++iter)
    {
        EXPECT_TRUE(PeSetupRuntimeDllTls(proc.get(), img_a));
        EXPECT_TRUE(PeSetupRuntimeDllTls(proc.get(), img_b));
        PeRollbackRuntimeDllTls(proc.get(), img_a);
        EXPECT_TRUE(LoadTlsPresent(proc.get()));
        EXPECT_TRUE(PeSetupRuntimeDllTls(proc.get(), img_a));
        PeRollbackRuntimeDllTls(proc.get(), img_b);
        PeRollbackRuntimeDllTls(proc.get(), img_a);
        EXPECT_FALSE(LoadTlsPresent(proc.get()));
    }

    stop.store(true, std::memory_order_release);
    c0.join();
    c1.join();

    EXPECT_EQ(creator_failures.load(std::memory_order_relaxed), 0u);
    EXPECT_TRUE(creator_builds.load(std::memory_order_relaxed) > 0u);
    EXPECT_EQ(proc->tls_module_count, 0u);
    EXPECT_FALSE(LoadTlsPresent(proc.get()));
    g_tls_desc_hook = nullptr;
}

// ImageBase is a file field and may be 0. Page 0 is never mapped, whatever
// delta a caller passes; the same image loads once it is relocated.
void TestDllLoadRefusesBaseZero()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    const auto zero_pe = BuildSyntheticDll("zero.dll", 0ULL, 0x1010u, {});
    const DllLoadResult at_zero = DllLoad(zero_pe.data(), zero_pe.size(), &as, 0ULL);
    EXPECT_EQ(at_zero.status, DllLoadStatus::MapFailed);
    EXPECT_EQ(g_vm.MappedPageCount(&as), 0u);
    const DllLoadResult moved = DllLoad(zero_pe.data(), zero_pe.size(), &as, 0x10000ULL);
    EXPECT_EQ(moved.status, DllLoadStatus::Ok);
    EXPECT_EQ(moved.image.base_va, 0x10000ULL);
}

} // namespace

// A DLL whose COFF header is the last thing in the file. SizeOfOptionalHeader
// says how much follows; the loader may read the optional header's magic only
// if both its bytes are there. Each file is its own heap block of exact size.
void TestHeadersThatEndTheFile()
{
    g_vm.Reset();
    mm::AddressSpace as{};
    for (u16 opt_size = 0; opt_size < 4u; ++opt_size)
    {
        for (u32 present = 0; present <= opt_size; ++present)
        {
            const std::size_t len = 64u + 24u + present;
            std::vector<u8> built(len + 8u, 0u);
            built[0] = 'M';
            built[1] = 'Z';
            PutU32(built, 0x3Cu, 64u);
            built[64] = 'P';
            built[65] = 'E';
            PutU16(built, 68u, 0x8664u);
            PutU16(built, 68u + 16u, opt_size);
            PutU16(built, 68u + 18u, 0x2022u);
            PutU16(built, 88u, 0x020Bu);
            const std::unique_ptr<u8[]> file(new u8[len]);
            std::memcpy(file.get(), built.data(), len);
            const DllLoadResult r = DllLoad(file.get(), len, &as, 0);
            EXPECT_EQ(r.status, DllLoadStatus::HeaderParseFailed);
        }
    }
    EXPECT_EQ(g_vm.MappedPageCount(&as), 0u);
}

int main()
{
    TestDllLoadRefusesBaseZero();
    TestHeadersThatEndTheFile();
    TestPendingIsolationAndCommit();
    TestFalseRollbackUnmapsAndRevertsPriorDepRef();
    TestCascadeUnloadAndKeepaliveOrder();
    TestLongNamesAreCompared();
    TestApiSetImportKeepsItsHostMapped();
    TestForwardedImportKeepsItsTargetMapped();
    TestPinnedDependencyTakesNoTableRow();
    TestSharedDependencyOutlivesOneUser(/*free_rows=*/1);
    TestSharedDependencyOutlivesOneUser(/*free_rows=*/0);
    TestFullTablePinsOnlyWhatItCannotCount();
    TestNestedBatchesAndNestedUnload();
    TestStaticTlsRollbackAndPinning();
    TestRuntimeTlsLiveThreadBackfillFailureRollsBack();
    TestRuntimeTlsCallerThreadFailureReleasesMainBlock();
    TestRuntimeTlsFailureNeverPublishesSlot();
    TestPinPreloadAnd120CycleStress();
    TestSlot0RollbackPreservesSlot1AndSkipsHole();
    TestConcurrentTlsSetupVsRuntimeInstallRollback();
    TestSideBySideFileBytesAreGivenBack();
    TestASpawnGivesBackWhatItDidNotRegister();
    TestCrashDumpNamesOutliveTheFile();
    return ::duetos_host_test::finish_main("runtime_dll_lifecycle");
}
