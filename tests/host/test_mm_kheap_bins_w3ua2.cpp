// Hosted ASan + UBSan test for kernel/mm/kheap.cpp KMalloc (deep-pass
// A-B24): an EMPTY freelist is not an exhausted heap. Chunks parked in the
// size-class bins must still be handed out -- an exact-size bin hit, or a
// drain that moves bin chunks back to the freelist for another size.
//
// KMalloc, BinIndexForChunkSize, RoundUp, ChunkAdjacent, DrainBinsLocked and
// FreelistInsertAndCoalesce are compiled verbatim (host_kernel_function). The rest of kheap.cpp needs
// ring-0 instructions (cli/sti in KheapIrqOff), so the anonymous-namespace
// state they use is declared here with the same names, types and values.

#include "host_test_helper.h"

#include "core/panic.h"
#include "debug/probes.h"
#include "diag/fix_journal.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/kmalloc_route.h"
#include "mm/page.h"
#include "mm/poison.h"
#include "mm/slab.h"
#include "sync/spinlock.h"
#include "util/cache.h"
#include "util/debug_assert.h"
#include "util/saturating.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>

using namespace duetos;

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 val)
{
    std::fprintf(stderr, "PANIC %s: %s %llx\n", sub, msg, static_cast<unsigned long long>(val));
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::sync
{
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock&)
{
    return IrqFlags{0x202};
}
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0x202};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::diag
{
core::Result<void> FixJournalRecordAtCaller(FixDetector, const char*, const char*, u64, u64, u16, u64)
{
    return {};
}
} // namespace duetos::diag

namespace duetos::mm
{
void* SlabAlloc(SlabCache*)
{
    return nullptr; // routing is off in this test (g_route_enabled = false)
}
KernelHeapStats KernelHeapStatsRead()
{
    return KernelHeapStats{};
}

namespace
{
// Mirrors of kheap.cpp's private state (same names, types, values).
constexpr u64 kHeapMagicLive = 0xDEADBEEFCAFEBABEULL;
constexpr u64 kHeapMagicFree = 0xFEEDFACE5A5A5A5AULL;
struct alignas(kHeapAlignment) ChunkHeader
{
    u64 size;
    u64 magic;
    ChunkHeader* next;
    u64 caller_rip;
};
static_assert(sizeof(ChunkHeader) == 32, "Header must be 32 bytes");
[[noreturn]] void PanicHeapCorrupt(const char* what, const ChunkHeader* chunk)
{
    core::PanicWithValue("mm/kheap", what, reinterpret_cast<u64>(chunk));
}
inline void AssertMagic(const ChunkHeader* chunk, u64 expected, const char* context)
{
    if (chunk->magic != expected)
        PanicHeapCorrupt(context, chunk);
}
struct KheapIrqOff // the real one does cli/sti; non-trivial so the guard counts as used
{
    KheapIrqOff() {}
    ~KheapIrqOff() {}
};
constinit u64 g_pool_bytes = 0;
constinit ChunkHeader* g_freelist = nullptr;
constinit sync::SpinLock g_kheap_lock{};
constinit u64 g_alloc_count = 0;
constexpr u32 kMinBinChunkSize = static_cast<u32>(sizeof(ChunkHeader) + kHeapAlignment + kHeapTrailerCanaryBytes);
constexpr u32 kBinCount = 12;
constinit ChunkHeader* g_bins[kBinCount] = {};
constinit u32 g_bin_count[kBinCount] = {};
constinit util::SatU64 g_bin_alloc_hits = 0;
constexpr u32 kInvalidBin = 0xFFFFFFFFu;
constinit bool g_route_enabled = false;
constinit SlabCache* g_route_caches[kSlabRouteClassCount] = {};
constinit util::SatU64 g_routed_alloc_count = 0;

#include "w3ua2_kheap_bin_index.inc"
#include "w3ua2_kheap_round_up.inc"
#include "w3ua2_kheap_chunk_adjacent.inc"
#include "w3ua2_kheap_freelist_insert.inc"
#include "w3ua2_kheap_drain_bins.inc"
} // namespace

#include "w3ua2_kheap_kmalloc.inc"
} // namespace duetos::mm

namespace
{
using namespace duetos::mm;

alignas(64) u8 g_pool[64 * 1024];

// A chunk of `size` bytes at `offset` in the pool, marked Free.
ChunkHeader* FreeChunkAt(u64 offset, u64 size)
{
    auto* c = reinterpret_cast<ChunkHeader*>(g_pool + offset);
    c->size = size;
    c->magic = kHeapMagicFree;
    c->next = nullptr;
    c->caller_rip = 0;
    return c;
}

void Reset()
{
    std::memset(g_pool, 0, sizeof(g_pool));
    g_pool_bytes = sizeof(g_pool);
    g_freelist = nullptr;
    for (u32 b = 0; b < kBinCount; ++b)
    {
        g_bins[b] = nullptr;
        g_bin_count[b] = 0;
    }
}

// The freelist is empty (every free chunk sits in a bin): an exact-size
// request is served from its bin.
void TestEmptyFreelistServesExactBinHit()
{
    Reset();
    ChunkHeader* parked = FreeChunkAt(0, kMinBinChunkSize); // a KMalloc(16) chunk
    g_bins[0] = parked;
    g_bin_count[0] = 1;
    void* p = KMalloc(16);
    EXPECT_TRUE(p == reinterpret_cast<u8*>(parked) + sizeof(ChunkHeader));
    EXPECT_EQ(g_bin_count[0], 0u);
    EXPECT_EQ(parked->magic, kHeapMagicLive);
}

// The freelist is empty and the request is a different size: the bins are
// drained into the freelist (coalescing neighbours) and the request fits.
void TestEmptyFreelistDrainsBinsForOtherSize()
{
    Reset();
    // Two adjacent 64-byte chunks parked in bin 0 coalesce into 128 bytes,
    // enough for KMalloc(48) (32 header + 48 payload + 16 canary = 96).
    ChunkHeader* a = FreeChunkAt(0, kMinBinChunkSize);
    ChunkHeader* b = FreeChunkAt(kMinBinChunkSize, kMinBinChunkSize);
    a->next = b;
    g_bins[0] = a;
    g_bin_count[0] = 2;
    void* p = KMalloc(48);
    EXPECT_TRUE(p == reinterpret_cast<u8*>(a) + sizeof(ChunkHeader));
    EXPECT_EQ(g_bin_count[0], 0u);
}

// An uninitialised pool still refuses everything.
void TestUninitialisedPoolRefuses()
{
    Reset();
    g_pool_bytes = 0;
    EXPECT_TRUE(KMalloc(16) == nullptr);
    EXPECT_TRUE(KMalloc(0) == nullptr);
}

} // namespace

int main()
{
    TestEmptyFreelistServesExactBinHit();
    TestEmptyFreelistDrainsBinsForOtherSize();
    TestUninitialisedPoolRefuses();
    return duetos_host_test::finish_main("mm_kheap_bins_w3ua2");
}
