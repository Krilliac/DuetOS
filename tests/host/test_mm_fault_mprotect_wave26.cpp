// Hosted ASan + UBSan tests for the production file-VMA mprotect and user
// fault-entry policy in kernel/mm/address_space.cpp. The functions below are
// compiled verbatim from the kernel TU (host_kernel_function) inside a
// fixture that fakes the scheduler, per-CPU and page-cache dependencies:
//   - AddressSpaceProtectFileRange: a MAP_SHARED VMA that was not
//     writable-capable at mmap (O_RDONLY fd / no kCapFsWrite) must refuse a
//     PROT_WRITE upgrade even on a writable backend; MAP_PRIVATE stays
//     COW-writable (review K1). The validate phase never mutates (K12).
//   - UserPageFaultTryResolve: runs the resolver with interrupts enabled
//     (also for a kernel copy faulting inside an IF=0 Linux syscall), and forbids
//     the sleeping file-fill path while the task owns a kernel mutex the fill
//     path may need (review K7 + the IF=0 block-driver item).

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "mm/address_space.h"
#include "mm/page_cache.h"
#include "sched/sched.h"

#include <cstdlib>
#include <cstring>

namespace
{
// File-VMA flag pinned by this test; must equal mm::kFileVmaMayWrite.
constexpr duetos::u32 kTestFileVmaMayWrite = 1u << 2;

// Fixture state for the fault-entry policy.
bool g_bsp_installed = true;
duetos::u32 g_critical_nesting = 0;
duetos::u64 g_hard_irq_depth = 0;
duetos::u64 g_nmi_ist_depth = 0;
bool g_owns_internal_mutex = false;
int g_irq_enable_scopes = 0;
bool g_irq_enabled_during_resolve = false;
int g_resolve_calls = 0;
int g_resolve_allow_fill = -1; // -1: not passed (pre-fix signature)
alignas(16) unsigned char g_task_storage[64];
} // namespace

namespace duetos::cpu
{
namespace
{
PerCpu g_cpu{};
} // namespace
bool BspInstalled()
{
    return g_bsp_installed;
}
u32 CriticalNesting()
{
    return g_critical_nesting;
}
PerCpu* CurrentCpu()
{
    return &g_cpu;
}
} // namespace duetos::cpu

namespace duetos::arch
{
u64 HardIrqNestDepth()
{
    return g_hard_irq_depth;
}
u64 NmiIstNestDepth()
{
    return g_nmi_ist_depth;
}
} // namespace duetos::arch

namespace duetos::sched
{
Task* CurrentTask()
{
    return reinterpret_cast<Task*>(g_task_storage);
}
bool CurrentTaskOwnsInternalMutex()
{
    return g_owns_internal_mutex;
}
} // namespace duetos::sched

namespace duetos::mm
{

struct PageCacheFile
{
    bool writable;
    u32 refs;
};

bool PageCacheFileWritable(const PageCacheFile* file)
{
    return file != nullptr && file->writable;
}

void PageCacheFileRetain(PageCacheFile* file)
{
    if (file != nullptr)
        ++file->refs;
}

bool PageCacheSubscribeMapping(PageCacheFile*, void*)
{
    return true;
}

void* KMalloc(u64 bytes)
{
    return std::calloc(1, static_cast<std::size_t>(bytes));
}

void KFree(void* ptr)
{
    std::free(ptr);
}

namespace
{
AddressSpace* g_current_as = nullptr;
} // namespace

AddressSpace* AddressSpaceCurrent()
{
    return g_current_as;
}

UserFaultResult AddressSpaceResolveUserFault(AddressSpace*, u64, bool, bool)
{
    ++g_resolve_calls;
    g_resolve_allow_fill = -1;
    g_irq_enabled_during_resolve = g_irq_enable_scopes > 0;
    return UserFaultResult::Handled;
}

UserFaultResult AddressSpaceResolveUserFault(AddressSpace*, u64, bool, bool, bool allow_file_fill)
{
    ++g_resolve_calls;
    g_resolve_allow_fill = allow_file_fill ? 1 : 0;
    g_irq_enabled_during_resolve = g_irq_enable_scopes > 0;
    return UserFaultResult::Handled;
}

namespace
{

class AddressSpaceMutationGuard
{
  public:
    explicit AddressSpaceMutationGuard(const AddressSpace&) {}
};

// Fake of the production scoped IF=1 window around fault resolution.
class ScopedFaultResolveIrqEnable
{
  public:
    ScopedFaultResolveIrqEnable() { ++g_irq_enable_scopes; }
    ~ScopedFaultResolveIrqEnable() { --g_irq_enable_scopes; }
    ScopedFaultResolveIrqEnable(const ScopedFaultResolveIrqEnable&) = delete;
    ScopedFaultResolveIrqEnable& operator=(const ScopedFaultResolveIrqEnable&) = delete;
};

constexpr u64 kUserVaEnd = 0x0000800000000000ULL;
constexpr u16 kNoFileVma = 0xFFFF;

#include "mfm_user_page_range_valid.inc"
#include "mfm_find_file_vma.inc"
#include "mfm_file_vma_reserve.inc"

} // namespace

#include "mfm_split_file_vmas.inc"
#include "mfm_protect_file_range.inc"
#include "mfm_user_fault_try_resolve.inc"

} // namespace duetos::mm

namespace
{

using namespace duetos;
using namespace duetos::mm;

constexpr u64 kRw = kPagePresent | kPageUser | kPageWritable | kPageNoExecute;
constexpr u64 kRo = kPagePresent | kPageUser | kPageNoExecute;
constexpr u64 kRflagsIf = 1ULL << 9;

struct Fixture
{
    AddressSpace* as;
    PageCacheFile file;

    Fixture()
    {
        as = static_cast<AddressSpace*>(std::calloc(1, sizeof(AddressSpace)));
        file = PageCacheFile{true, 0};
    }
    ~Fixture()
    {
        std::free(as->file_vmas);
        std::free(as);
    }
    Fixture(const Fixture&) = delete;
    Fixture& operator=(const Fixture&) = delete;

    void AddVma(u64 lo, u64 hi, u64 pte_flags, u32 flags)
    {
        EXPECT_TRUE(FileVmaReserveMutationLocked(as, 1));
        as->file_vmas[as->file_vma_count++] = AddressSpaceFileVma{lo, hi, 0, pte_flags, &file, flags, 0};
    }
};

// Adaptive call: the post-fix entry point takes a commit flag (validate +
// pre-split when false). Pre-fix it has the four-argument form only.
template <typename AS> bool ProtectPhase(AS* as, u64 lo, u64 hi, u64 flags, bool commit)
{
    if constexpr (requires { AddressSpaceProtectFileRange(as, lo, hi, flags, commit); })
        return AddressSpaceProtectFileRange(as, lo, hi, flags, commit);
    else
        return AddressSpaceProtectFileRange(as, lo, hi, flags);
}

template <typename AS> bool Protect(AS* as, u64 lo, u64 hi, u64 flags)
{
    return ProtectPhase(as, lo, hi, flags, true);
}

template <typename T> UserFaultResult TryResolve(T cr2, u64 err, u64 rflags)
{
    if constexpr (requires { UserPageFaultTryResolve(cr2, err, rflags); })
        return UserPageFaultTryResolve(cr2, err, rflags);
    else
        return UserPageFaultTryResolve(cr2, err);
}

void TestSharedReadOnlyMappingRefusesWriteUpgrade()
{
    Fixture f;
    // O_RDONLY + MAP_SHARED on a writable backend: no may-write flag.
    f.AddVma(0x10000, 0x14000, kRo, kFileVmaShared);
    EXPECT_FALSE(Protect(f.as, 0x10000, 0x14000, kRw));
    EXPECT_EQ(f.as->file_vmas[0].pte_flags & kPageWritable, 0u);
    // A sub-range upgrade is refused as well.
    EXPECT_FALSE(Protect(f.as, 0x11000, 0x12000, kRw));
    for (u16 i = 0; i < f.as->file_vma_count; ++i)
        EXPECT_EQ(f.as->file_vmas[i].pte_flags & kPageWritable, 0u);
    // Read-only re-protects stay legal.
    EXPECT_TRUE(Protect(f.as, 0x10000, 0x14000, kRo));
}

void TestSharedWritableCapableAndPrivate()
{
    Fixture f;
    f.AddVma(0x10000, 0x12000, kRo, kFileVmaShared | kTestFileVmaMayWrite);
    f.AddVma(0x20000, 0x22000, kRo, 0); // MAP_PRIVATE: COW-writable
    EXPECT_TRUE(Protect(f.as, 0x10000, 0x12000, kRw));
    EXPECT_TRUE(Protect(f.as, 0x20000, 0x22000, kRw));
    // A may-write VMA on a read-only backend still refuses.
    f.file.writable = false;
    EXPECT_TRUE(Protect(f.as, 0x10000, 0x12000, kRo));
    EXPECT_FALSE(Protect(f.as, 0x10000, 0x12000, kRw));
    EXPECT_TRUE(Protect(f.as, 0x20000, 0x22000, kRw)); // private still fine
}

void TestValidatePhaseDoesNotMutate()
{
    Fixture f;
    f.AddVma(0x10000, 0x14000, kRo, 0);
    // Validate (commit=false) pre-splits at the edges but must not change
    // any protection, so a later per-page failure leaves the VMAs intact.
    EXPECT_TRUE(ProtectPhase(f.as, 0x11000, 0x13000, kRw, false));
    for (u16 i = 0; i < f.as->file_vma_count; ++i)
        EXPECT_EQ(f.as->file_vmas[i].pte_flags & kPageWritable, 0u);
    // The pre-split already happened: commit needs no allocation.
    EXPECT_EQ(f.as->file_vma_count, 3u);
    EXPECT_TRUE(ProtectPhase(f.as, 0x11000, 0x13000, kRw, true));
    u32 writable_parts = 0;
    for (u16 i = 0; i < f.as->file_vma_count; ++i)
    {
        const AddressSpaceFileVma& v = f.as->file_vmas[i];
        const bool inside = v.lo >= 0x11000 && v.hi <= 0x13000;
        EXPECT_EQ((v.pte_flags & kPageWritable) != 0, inside);
        writable_parts += inside ? 1u : 0u;
    }
    EXPECT_EQ(writable_parts, 1u);
}

void ResetFaultFixture(AddressSpace* as)
{
    g_bsp_installed = true;
    g_critical_nesting = 0;
    g_hard_irq_depth = 0;
    g_owns_internal_mutex = false;
    g_irq_enable_scopes = 0;
    g_irq_enabled_during_resolve = false;
    g_resolve_calls = 0;
    g_resolve_allow_fill = -1;
    g_current_as = as;
}

void TestFaultEntryRunsResolverWithInterruptsEnabled()
{
    Fixture f;
    ResetFaultFixture(f.as);
    constexpr u64 kNotPresentRead = 0x4; // user, read, not present
    // Kernel copy inside a Linux syscall: SFMASK cleared IF, yet the fault
    // must still resolve (else every demand-paged syscall buffer is EFAULT).
    EXPECT_TRUE(TryResolve(u64{0x10000}, kNotPresentRead, u64{0}) == UserFaultResult::Handled);
    EXPECT_EQ(g_resolve_calls, 1);
    EXPECT_TRUE(g_irq_enabled_during_resolve);
    EXPECT_EQ(g_irq_enable_scopes, 0);
    // From user mode (IF=1): same, the resolver runs with interrupts on
    // (block-device waits inside the fill must not run with IF=0).
    g_irq_enabled_during_resolve = false;
    EXPECT_TRUE(TryResolve(u64{0x10000}, kNotPresentRead, kRflagsIf) == UserFaultResult::Handled);
    EXPECT_EQ(g_resolve_calls, 2);
    EXPECT_TRUE(g_irq_enabled_during_resolve);
    EXPECT_EQ(g_irq_enable_scopes, 0);
}

void TestFaultEntryForbidsFileFillWhileOwningMutex()
{
    Fixture f;
    ResetFaultFixture(f.as);
    constexpr u64 kNotPresentWrite = 0x2;
    EXPECT_TRUE(TryResolve(u64{0x10000}, kNotPresentWrite, kRflagsIf) == UserFaultResult::Handled);
    EXPECT_EQ(g_resolve_allow_fill, 1);
    // A kernel copy (extable path) running while the task owns a kernel
    // mutex: COW stays resolvable, the sleeping file fill does not.
    g_owns_internal_mutex = true;
    EXPECT_TRUE(TryResolve(u64{0x10000}, kNotPresentWrite, kRflagsIf) == UserFaultResult::Handled);
    EXPECT_EQ(g_resolve_allow_fill, 0);
    // Existing gates still hold.
    g_owns_internal_mutex = false;
    g_hard_irq_depth = 1;
    EXPECT_TRUE(TryResolve(u64{0x10000}, kNotPresentWrite, kRflagsIf) == UserFaultResult::NotHandled);
    g_hard_irq_depth = 0;
    // Cycle-2 K7: a #PF taken inside an NMI / #MC (IST) handler must never
    // open the IRQ window or sleep, even with every other gate clear.
    g_nmi_ist_depth = 1;
    EXPECT_TRUE(TryResolve(u64{0x10000}, kNotPresentWrite, kRflagsIf) == UserFaultResult::NotHandled);
    g_nmi_ist_depth = 0;
    f.as->mutation_lock.owner = sched::CurrentTask();
    EXPECT_TRUE(TryResolve(u64{0x10000}, kNotPresentWrite, kRflagsIf) == UserFaultResult::NotHandled);
    f.as->mutation_lock.owner = nullptr;
}

} // namespace

int main()
{
    TestSharedReadOnlyMappingRefusesWriteUpgrade();
    TestSharedWritableCapableAndPrivate();
    TestValidatePhaseDoesNotMutate();
    TestFaultEntryRunsResolverWithInterruptsEnabled();
    TestFaultEntryForbidsFileFillWhileOwningMutex();
    return duetos_host_test::finish_main("mm_fault_mprotect_wave26");
}
