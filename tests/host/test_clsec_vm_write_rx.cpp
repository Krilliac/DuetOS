// Hosted ASan + UBSan test, lane cl-sec item (2): can SYS_PROCESS_VM_WRITE
// (NtWriteVirtualMemory, kCapDebug) fill a never-writable RX page of another
// process? If it could, a debugger without kCapJitCode would get "write code,
// then run it" in the target, bypassing the fu-vm rule that re-protecting a
// foreign JIT region needs the caller's own kCapJitCode.
//
// Compiled verbatim from the kernel (host_kernel_function):
//   syscall/syscall.cpp       CrossAsTransfer (the only SYS_PROCESS_VM_WRITE
//                             data path)
//   mm/address_space.cpp      TryCopyUserMemoryOnce, CopyUserMemoryTransaction,
//                             AddressSpaceReadUserMemory, AddressSpaceWriteUserMemory
// plus the real COW PTE state machine (mm/cow.h). The page-table walk, the
// direct map, the fault resolver and the locks are fakes.
//
// Finding: no bypass. The write path refuses any PTE without the hardware W
// bit unless it carries kPageUserCow, and an executable PTE never carries
// kPageUserCow (fork shares never-writable pages read-only; a protection
// change to a non-writable value clears it). The tests pin both halves.

#include "host_test_helper.h"

#include "mm/address_space.h"
#include "mm/cow.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "sync/spinlock.h"

#include <cstring>
#include <map>
#include <utility>

namespace
{
using duetos::u64;
using duetos::u8;

constexpr u64 kFakeFrameBase = 0x0000000000200000ULL;
constexpr u64 kFakeFrames = 8;
alignas(4096) u8 g_frames[kFakeFrames][4096];
std::map<std::pair<u64*, u64>, u64> g_ptes; // (pml4_virt, page VA) -> leaf PTE
int g_resolve_calls = 0;
bool g_resolve_write = false;
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
bool CurrentTaskOwnsInternalMutex()
{
    return false;
}
} // namespace duetos::sched

namespace duetos::mm
{
struct PageTableReserve;

constexpr u64 kAddrMask = 0x000FFFFFFFFFF000ULL; // address_space.cpp
constexpr u16 kNoFileVma = 0xFFFF;               // address_space.cpp

class AddressSpaceMutationGuard
{
  public:
    explicit AddressSpaceMutationGuard(AddressSpace&) {}
};

u64* WalkToPteIn(u64* pml4, u64 virt, PageTableReserve*)
{
    const auto it = g_ptes.find({pml4, virt & ~(kPageSize - 1)});
    return it == g_ptes.end() ? nullptr : &it->second;
}

u16 FindFileVmaMutationLocked(AddressSpace*, u64)
{
    return kNoFileVma;
}

void* PhysToVirt(PhysAddr phys)
{
    return g_frames[(phys - kFakeFrameBase) / 4096];
}

// A write fault on a Cow page breaks it in place, as the real resolver does
// for an unshared frame; anything else is not resolvable.
UserFaultResult AddressSpaceResolveUserFault(AddressSpace* as, u64 user_va, bool is_write, bool, bool)
{
    ++g_resolve_calls;
    g_resolve_write = is_write;
    u64* pte = WalkToPteIn(as->pml4_virt, user_va, nullptr);
    if (pte == nullptr || !is_write || CowDecideWriteFault(*pte, 0) != CowFaultAction::ReuseInPlace)
        return UserFaultResult::NotHandled;
    *pte = CowReusePte(*pte);
    return UserFaultResult::Handled;
}

bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    std::memcpy(user_dst, kernel_src, len);
    return true;
}

bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    std::memcpy(kernel_dst, user_src, len);
    return true;
}

namespace
{
enum class UserCopyAttempt : u8
{
    Done,
    Refused,
    NeedsFault,
};
#include "clsec_try_copy_user_memory_once.inc"
#include "clsec_copy_user_memory_transaction.inc"
} // namespace
#include "clsec_as_read_user_memory.inc"
#include "clsec_as_write_user_memory.inc"
} // namespace duetos::mm

namespace duetos::core
{
namespace
{
enum class CrossAsDir
{
    Read,
    Write,
};
#include "clsec_cross_as_transfer.inc"
} // namespace
} // namespace duetos::core

namespace
{

using namespace duetos;

constexpr u64 kVa = 0x0000000140001000ULL; // a page of the target's image

// One foreign target (the Process is large: static storage, not the stack).
struct Target
{
    u64 pml4[1] = {};
    mm::AddressSpace as{};
    core::Process proc{};
};
Target g_target{};

Target& FreshTarget()
{
    g_target.as.pml4_virt = g_target.pml4;
    g_target.proc.as = &g_target.as;
    return g_target;
}

u64 Frame(u64 index)
{
    return kFakeFrameBase + index * 4096;
}

void Reset()
{
    g_ptes.clear();
    std::memset(g_frames, 0xCC, sizeof(g_frames)); // int3 fill = "code"
    g_resolve_calls = 0;
    g_resolve_write = false;
}

bool FrameUntouched(u64 index)
{
    for (u8 b : g_frames[index])
    {
        if (b != 0xCC)
            return false;
    }
    return true;
}

u64 Write(Target& t, u64 va, const void* buf, u64 len, bool* ok)
{
    u64 moved = ~u64{0};
    *ok = core::CrossAsTransfer(&t.proc, va, const_cast<void*>(buf), len, core::CrossAsDir::Write, &moved);
    return moved;
}

// The finding itself: a never-writable RX page (no W, no NX, no sticky
// ever-writable, no Cow) of the target refuses the foreign write, moves
// nothing, never consults the fault resolver, and keeps its bytes.
void TestForeignWriteIntoNeverWritableRxRefused()
{
    Reset();
    Target& t = FreshTarget();
    g_ptes[{t.pml4, kVa}] = Frame(0) | mm::kPagePresent | mm::kPageUser;
    const u8 shellcode[16] = {0x48, 0x31, 0xC0, 0xC3};
    bool ok = true;
    EXPECT_EQ(Write(t, kVa + 0x20, shellcode, sizeof(shellcode), &ok), 0u);
    EXPECT_FALSE(ok);
    EXPECT_EQ(g_resolve_calls, 0);
    EXPECT_TRUE(FrameUntouched(0));
    // The same page stays readable through the same path (debuggers read code).
    u8 out[4] = {};
    u64 moved = 0;
    EXPECT_TRUE(core::CrossAsTransfer(&t.proc, kVa, out, sizeof(out), core::CrossAsDir::Read, &moved));
    EXPECT_EQ(moved, sizeof(out));
    EXPECT_EQ(static_cast<unsigned>(out[0]), 0xCCu);
}

// A JIT page in its RX state (kPageUserJit, W clear) is refused too: only the
// target's own JIT protect path may flip it back to RW.
void TestForeignWriteIntoJitRxRefused()
{
    Reset();
    Target& t = FreshTarget();
    g_ptes[{t.pml4, kVa}] = Frame(1) | mm::kPagePresent | mm::kPageUser | mm::kPageUserJit;
    const u8 bytes[8] = {0x90};
    bool ok = true;
    EXPECT_EQ(Write(t, kVa, bytes, sizeof(bytes), &ok), 0u);
    EXPECT_FALSE(ok);
    EXPECT_TRUE(FrameUntouched(1));
}

// Positive controls: a writable data page takes the write; a Cow page takes it
// after a write-fault COW break (the only W-less write route), and the page
// stays NX.
void TestWritableAndCowPagesTakeTheWrite()
{
    Reset();
    Target& t = FreshTarget();
    g_ptes[{t.pml4, kVa}] = Frame(2) | mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;
    g_ptes[{t.pml4, kVa + 0x1000}] =
        Frame(3) | mm::kPagePresent | mm::kPageUser | mm::kPageUserCow | mm::kPageNoExecute | mm::kPageUserEverWritable;
    const u8 bytes[4] = {1, 2, 3, 4};
    bool ok = false;
    EXPECT_EQ(Write(t, kVa + 8, bytes, sizeof(bytes), &ok), sizeof(bytes));
    EXPECT_TRUE(ok);
    EXPECT_EQ(static_cast<unsigned>(g_frames[2][8]), 1u);
    EXPECT_EQ(Write(t, kVa + 0x1000, bytes, sizeof(bytes), &ok), sizeof(bytes));
    EXPECT_TRUE(ok);
    EXPECT_EQ(g_resolve_calls, 1);
    EXPECT_TRUE(g_resolve_write);
    EXPECT_EQ(static_cast<unsigned>(g_frames[3][0]), 1u);
    EXPECT_TRUE((g_ptes[{t.pml4, kVa + 0x1000}] & mm::kPageNoExecute) != 0);
}

// The Cow route cannot reach an executable page: the real COW state machine
// never leaves kPageUserCow on a PTE without the NX bit.
void TestExecutablePteNeverCarriesCow()
{
    const u64 rx = Frame(4) | mm::kPagePresent | mm::kPageUser;
    // Fork: a never-writable page is shared read-only, not Cow.
    const mm::CowForkKind kind = mm::CowClassifyForFork(rx, /*deep_copy_required=*/false);
    EXPECT_TRUE(kind == mm::CowForkKind::ShareRo);
    EXPECT_EQ(mm::CowParentPteAfterFork(rx, kind) & mm::kPageUserCow, 0u);
    EXPECT_EQ(mm::CowChildFlagsForFork(rx, kind) & mm::kPageUserCow, 0u);
    // Protect: re-protecting a shared Cow data page to a non-writable value
    // (what an RX request merges to) drops Cow, with or without other sharers.
    const u64 cow_data = Frame(5) | mm::kPagePresent | mm::kPageUser | mm::kPageUserCow | mm::kPageNoExecute;
    for (duetos::u32 sharers = 0; sharers < 3; ++sharers)
        EXPECT_EQ(mm::CowApplyProtect(rx, cow_data, sharers) & mm::kPageUserCow, 0u);
    // Only a writable request becomes Cow, and that request keeps NX.
    const u64 rw_nx = Frame(5) | mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;
    EXPECT_TRUE((mm::CowApplyProtect(rw_nx, cow_data, 1) & mm::kPageNoExecute) != 0);
}

} // namespace

int main()
{
    TestForeignWriteIntoNeverWritableRxRefused();
    TestForeignWriteIntoJitRxRefused();
    TestWritableAndCowPagesTakeTheWrite();
    TestExecutablePteNeverCarriesCow();
    return duetos_host_test::finish_main("clsec_vm_write_rx");
}
