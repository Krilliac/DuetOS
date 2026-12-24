#pragma once

// mm_host_world.h -- a fake machine for running the kernel's own physical
// memory code (mm/frame_allocator.cpp, mm/kheap.cpp, mm/slab.cpp) unmodified
// in a hosted test. Register the test with host_mm_world() in CMakeLists.txt:
// it adds the kernel sources and forces mm_host_cpu_shim.h into every file.
// Include this header in exactly one file, the test itself. It provides:
//   - 16 GiB of fake RAM behind PhysToVirt / VirtToPhys (lazily committed); above
//     1 GiB only what the allocator's high map covers has an address,
//   - a Multiboot2 memory map the test fills in (AddRam / AddRegion),
//   - spinlocks that really exclude and really nest per "CPU" (host thread),
//     with hooks after the outermost acquire, before the outermost release and
//     once the lock is really free again,
//   - a panic that throws HostPanic, so a test can check that corruption is
//     still caught (EXPECT_PANIC),
//   - RunIsolated, which gives each scenario a freshly booted machine.
//
// The kernel image symbols are absolute, so the test is linked without PIE.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/srat.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "cpu/topology.h"
#include "debug/probes.h"
#include "diag/fix_journal.h"
#include "diag/kdbg.h"
#include "log/klog.h"
#include "mm/multiboot2.h"
#include "mm/page.h"
#include "mm/poison.h"
#include "multiboot2_rust.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/saturating.h"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <mutex>
#include <set>
#include <string>
#include <sys/mman.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

// Linked image: [1 MiB, 17 MiB); no installer blob.
asm(".globl _kernel_start_phys\n.set _kernel_start_phys, 0x100000\n"
    ".globl _kernel_end_phys\n.set _kernel_end_phys, 0x1100000\n"
    ".globl _kernel_blob_start_phys\n.set _kernel_blob_start_phys, 0x1100000\n"
    ".globl _kernel_blob_end_phys\n.set _kernel_blob_end_phys, 0x1100000\n");

namespace mm_world
{
using duetos::u32;
using duetos::u64;
using duetos::u8;

inline constexpr u64 kKiB = 1024;
inline constexpr u64 kMiB = 1024 * kKiB;
inline constexpr u64 kGiB = 1024 * kMiB;
inline constexpr u64 kPage = 4096;
inline constexpr u64 kKernelImageBytes = 16 * kMiB;
inline constexpr u64 kFakeRamBytes = 16 * kGiB;

struct HostPanic
{
    std::string what;
};

// Where the fake Multiboot2 info block sits. The allocator reads it through
// the raw "physical" pointer, so the page is really mapped at this address.
inline constexpr std::uintptr_t kInfoPhys = 0x90000;

// Frames the machine-check path has tagged as failing RAM.
inline std::set<u64>& BadFrames()
{
    static std::set<u64> frames;
    return frames;
}

inline std::vector<duetos::mm::MultibootMmapEntry>& MemoryMap()
{
    static std::vector<duetos::mm::MultibootMmapEntry> map;
    return map;
}

inline void AddRegion(u64 base, u64 length, u32 type)
{
    duetos::mm::MultibootMmapEntry e{};
    e.base_addr = base;
    e.length = length;
    e.type = type;
    MemoryMap().push_back(e);
}

inline void AddRam(u64 base, u64 length)
{
    AddRegion(base, length, duetos::mm::kMmapTypeAvailable);
}

// What QEMU q35 reports for -m <mib>: low RAM, up to 2 GiB below the PCI
// hole, the rest from 4 GiB up.
inline void UseQ35Map(u64 mib)
{
    MemoryMap().clear();
    const u64 bytes = mib * kMiB;
    const u64 low = (bytes > 2 * kGiB) ? 2 * kGiB : bytes;
    AddRam(0, 0x9FC00);
    AddRegion(0x9FC00, 0x60400, duetos::mm::kMmapTypeReserved);
    AddRam(kMiB, low - kMiB);
    AddRegion(0xB0000000ULL, 0x10000000ULL, duetos::mm::kMmapTypeReserved);
    AddRegion(0xFEFFC000ULL, 0x4000ULL, duetos::mm::kMmapTypeReserved);
    if (bytes > low)
    {
        AddRam(4 * kGiB, bytes - low);
    }
}

inline u8* RamBase()
{
    static u8* base = []
    {
        void* p =
            mmap(nullptr, kFakeRamBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (p == MAP_FAILED)
        {
            std::perror("mmap fake RAM");
            std::abort();
        }
        return static_cast<u8*>(p);
    }();
    return base;
}

// Maps the info block and returns the "physical address" to boot with.
inline duetos::uptr InfoPhys()
{
    static const bool mapped = []
    {
        void* p = mmap(reinterpret_cast<void*>(kInfoPhys), kPage, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p != reinterpret_cast<void*>(kInfoPhys))
        {
            std::perror("mmap multiboot info");
            std::abort();
        }
        return true;
    }();
    (void)mapped;
    auto* info = reinterpret_cast<duetos::mm::MultibootInfoHeader*>(kInfoPhys);
    info->total_size = 64;
    return kInfoPhys;
}

// One host thread is one CPU. The test may pin an id; the default is 0.
inline thread_local u32 t_cpu = 0;

// Run right after a spinlock is taken / right before it is dropped on this
// thread. Nested acquires of a lock already held do not count.
inline thread_local std::function<void()> t_on_acquire;
inline thread_local std::function<void()> t_on_release;

// Runs once, right after this thread next drops a lock: what another CPU could
// do at that moment. The hook may take locks and set the next one.
inline thread_local std::function<void()> t_once_released;

// Runs one scenario in a child process, so allocator globals start from their
// boot values every time, and folds the child's failures into this process.
template <typename Fn> void RunIsolated(const char* name, Fn fn)
{
    std::fflush(nullptr);
    const pid_t pid = fork();
    if (pid == 0)
    {
        duetos_host_test::failure_count() = 0;
        try
        {
            fn();
        }
        catch (const HostPanic& p)
        {
            std::fprintf(stderr, "FAIL: %s: unexpected kernel panic: %s\n", name, p.what.c_str());
            ++duetos_host_test::failure_count();
        }
        std::fflush(nullptr);
        _exit(duetos_host_test::failure_count() == 0 ? 0 : 1);
    }
    int status = 0;
    const bool ok = pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    std::fprintf(stderr, "%s: %s\n", name, ok ? "ok" : "FAIL: scenario failed");
    if (!ok)
    {
        ++duetos_host_test::failure_count();
    }
}

inline std::atomic<u64>& LogLines()
{
    static std::atomic<u64> n{0};
    return n;
}

inline std::atomic<u64>& ProbeFires()
{
    static std::atomic<u64> n{0};
    return n;
}
} // namespace mm_world

#define EXPECT_PANIC(expr)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        bool _panicked = false;                                                                                        \
        try                                                                                                            \
        {                                                                                                              \
            (void)(expr);                                                                                              \
        }                                                                                                              \
        catch (const ::mm_world::HostPanic&)                                                                           \
        {                                                                                                              \
            _panicked = true;                                                                                          \
        }                                                                                                              \
        if (!_panicked)                                                                                                \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FAIL: EXPECT_PANIC(%s)\n", __FILE__, __LINE__, #expr);                        \
            ++::duetos_host_test::failure_count();                                                                     \
        }                                                                                                              \
    } while (0)

// ---- kernel services the allocators call ------------------------------
namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
u64 HardIrqNestDepth()
{
    return 0;
}
u64 NmiIstNestDepth()
{
    return 0;
}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    throw mm_world::HostPanic{std::string(subsystem) + ": " + message};
}
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    throw mm_world::HostPanic{std::string(subsystem) + ": " + message + " " + std::to_string(value)};
}
void DebugPanicOrWarn(const char* subsystem, const char* message)
{
    Panic(subsystem, message);
}
void Log(LogLevel, const char*, const char*, const char*, u32)
{
    ++mm_world::LogLines();
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32)
{
    ++mm_world::LogLines();
}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32)
{
    ++mm_world::LogLines();
}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
    ++mm_world::LogLines();
}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32)
{
    ++mm_world::LogLines();
}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32)
{
    ++mm_world::LogLines();
}
TraceScope::TraceScope(const char*, const char*) {}
TraceScope::~TraceScope() {}
bool DbgIsEnabled(DbgChannel)
{
    return false;
}
void DbgEmit(DbgChannel, const char*, const char*) {}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64)
{
    ++mm_world::ProbeFires();
}
} // namespace duetos::debug

namespace duetos::diag
{
::duetos::core::Result<void> FixJournalRecordAtCaller(FixDetector, const char*, const char*, u64, u64, u16, u64)
{
    return {};
}
} // namespace duetos::diag

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::cpu
{
u32 CurrentCpuIdOrBsp()
{
    return mm_world::t_cpu;
}
const Topology* TopologyForCpu(u32)
{
    return nullptr;
}
} // namespace duetos::cpu

namespace duetos::acpi::srat
{
u8 SratMemoryRangeCount()
{
    return 0;
}
bool SratMemoryRange(u8, MemoryRange*)
{
    return false;
}
} // namespace duetos::acpi::srat

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
void MutexLock(Mutex* m)
{
    while (__atomic_exchange_n(&m->owner, reinterpret_cast<Task*>(1), __ATOMIC_ACQUIRE) != nullptr)
    {
        std::this_thread::yield();
    }
}
void MutexUnlock(Mutex* m)
{
    __atomic_store_n(&m->owner, static_cast<Task*>(nullptr), __ATOMIC_RELEASE);
}
} // namespace duetos::sched

namespace duetos::sync
{
// next_ticket is the lock word, owner_cpu holds the owning thread's tag. A
// tag is per host thread, not per t_cpu, so a test cannot alias two threads.
inline u32 HostThreadTag()
{
    static std::atomic<u32> next{1};
    static thread_local u32 tag = next.fetch_add(1);
    return tag;
}

core::Result<IrqFlags> SpinLockTryAcquire(SpinLock& lock)
{
    if (__atomic_load_n(&lock.owner_cpu, __ATOMIC_ACQUIRE) == HostThreadTag())
    {
        return core::Err{core::ErrorCode::Deadlock};
    }
    if (__atomic_exchange_n(&lock.next_ticket, 1u, __ATOMIC_ACQUIRE) != 0u)
    {
        return core::Err{core::ErrorCode::Busy};
    }
    __atomic_store_n(&lock.owner_cpu, HostThreadTag(), __ATOMIC_RELEASE);
    if (mm_world::t_on_acquire)
    {
        mm_world::t_on_acquire();
    }
    return IrqFlags{0};
}

core::Result<IrqFlags> SpinLockTryAcquireFor(SpinLock& lock, u32 max_spins)
{
    for (u32 i = 0;; ++i)
    {
        auto r = SpinLockTryAcquire(lock);
        if (r.has_value() || r.error() == core::ErrorCode::Deadlock)
        {
            return r;
        }
        if (i >= max_spins)
        {
            return core::Err{core::ErrorCode::Timeout};
        }
        std::this_thread::yield();
    }
}

IrqFlags SpinLockAcquire(SpinLock& lock)
{
    for (;;)
    {
        auto r = SpinLockTryAcquire(lock);
        if (r.has_value())
        {
            return r.value();
        }
        if (r.error() == core::ErrorCode::Deadlock)
        {
            core::Panic("sync/spinlock", "self-deadlock");
        }
        std::this_thread::yield();
    }
}

void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    if (mm_world::t_on_release)
    {
        mm_world::t_on_release();
    }
    __atomic_store_n(&lock.owner_cpu, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&lock.next_ticket, 0u, __ATOMIC_RELEASE);
    if (mm_world::t_once_released)
    {
        const auto hook = std::exchange(mm_world::t_once_released, nullptr);
        hook();
    }
}
} // namespace duetos::sync

namespace duetos::mm
{
void* PhysToVirt(PhysAddr phys)
{
    if (phys >= kDirectMapBytes && (phys >= mm_world::kFakeRamBytes || !HighMapContains(FrameAllocatorHighRam(), phys)))
    {
        core::PanicWithValue("mm/page", "PhysToVirt called outside direct map", phys);
    }
    return mm_world::RamBase() + phys;
}
PhysAddr VirtToPhys(const void* virt)
{
    const auto* p = static_cast<const u8*>(virt);
    if (p < mm_world::RamBase() || p >= mm_world::RamBase() + mm_world::kFakeRamBytes)
    {
        core::Panic("mm/page", "VirtToPhys called outside direct map");
    }
    return static_cast<PhysAddr>(p - mm_world::RamBase());
}
bool IsFramePoisoned(u64 phys)
{
    return mm_world::BadFrames().count(phys) != 0;
}
u32 PoisonedFrameCount()
{
    return static_cast<u32>(mm_world::BadFrames().size());
}
} // namespace duetos::mm

// The fake info block is one MMAP tag at offset 8 whose entries live in
// mm_world::MemoryMap(), then an END tag.
namespace duetos::mm::multiboot2_rust
{
extern "C" bool duetos_multiboot2_parse_header(const u8*, usize, DuetosMultibootInfoHeader* out)
{
    out->total_size = 1u << 16;
    out->ok = 1;
    return true;
}
extern "C" bool duetos_multiboot2_next_tag(const u8*, usize, usize off, DuetosMultibootTag* out)
{
    out->offset = static_cast<u32>(off);
    out->size = 16;
    out->next_offset = static_cast<u32>(off) + 16;
    out->tag_type = (off == 8) ? MULTIBOOT_TAG_MMAP : MULTIBOOT_TAG_END;
    out->ok = 1;
    return true;
}
extern "C" bool duetos_multiboot2_parse_mmap(const u8*, usize, usize, u32, DuetosMultibootMmap* out)
{
    out->entry_size = 24;
    out->entries_offset = 0;
    out->entries_byte_len = static_cast<u32>(mm_world::MemoryMap().size() * 24);
    out->ok = 1;
    return true;
}
extern "C" bool duetos_multiboot2_parse_mmap_entry(const u8*, usize, usize off, DuetosMultibootMmapEntry* out)
{
    const auto& e = mm_world::MemoryMap().at(off / 24);
    out->base_addr = e.base_addr;
    out->length = e.length;
    out->entry_type = e.type;
    out->reserved = 0;
    out->ok = 1;
    return true;
}
} // namespace duetos::mm::multiboot2_rust
