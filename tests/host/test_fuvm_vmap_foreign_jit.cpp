// Host test for kernel/subsystems/win32/vmap_syscall.cpp
// Win32VmapProtectTracked, reached from SYS_VM_PROTECT with a foreign
// target. The tracker core, its JIT-policy helpers, the Win32 protection
// constants and the region lookup are extracted verbatim from the shipping TU
// by the fu-vm block in tests/host/CMakeLists.txt; only the per-page
// AddressSpace / JIT-flip primitives are recorded instead of executed.
//
// w3a-h10: the exec/JIT decision used only the TARGET's jit=1 + kCapJitCode,
// so a kCapDebug holder without kCapJitCode could flip a target's JIT region
// between RW and RX. A foreign caller must now hold kCapJitCode itself.

#include "host_test_helper.h"

#include "mm/address_space.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/win32/vmap_syscall.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <set>

namespace
{

using duetos::u32;
using duetos::u64;

struct HostModel
{
    std::map<const duetos::core::Process*, std::set<u32>> caps;
    std::map<u64, u64> ptes; // page va -> pte, one shared AS model (pages are disjoint per test)
    u64 jit_flips = 0;
    u64 plain_protects = 0;
};

HostModel g_m;

} // namespace

namespace duetos::core
{
bool ProcessHasCap(const Process* process, Cap cap)
{
    const auto it = g_m.caps.find(process);
    return it != g_m.caps.end() && it->second.contains(static_cast<u32>(cap));
}
} // namespace duetos::core

namespace duetos::mm
{
u64 AddressSpaceProbePteRaw(const AddressSpace*, u64 virt)
{
    const auto it = g_m.ptes.find(virt);
    return it == g_m.ptes.end() ? 0 : it->second;
}

bool AddressSpaceProtectUserPage(AddressSpace*, u64, u64)
{
    ++g_m.plain_protects;
    return true;
}

bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    std::memcpy(user_dst, kernel_src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::subsystems::win32
{
namespace
{
// The real scope toggles IF for TLB shootdowns; a user-provided ctor/dtor
// keeps the unused-variable diagnostic quiet exactly as the real class does.
class ScopedIrqEnableForVmapShootdown
{
  public:
    ScopedIrqEnableForVmapShootdown() {}
    ~ScopedIrqEnableForVmapShootdown() {}
};

void ProtectJitRegionPage(::duetos::core::Process*, u64, u64, u64, bool)
{
    ++g_m.jit_flips;
}

#include "fuvm_vmap_constants.inc"
#include "fuvm_try_ceil_pages_for_vmap.inc"
#include "fuvm_win32_prot_to_page_flags.inc"
#include "fuvm_process_allows_jit_wx.inc"
#include "fuvm_is_win32_exec_prot.inc"
#include "fuvm_win32_jit_prot_to_initial_state.inc"
#include "fuvm_try_reserve_jit_pages.inc"
#include "fuvm_release_jit_pages.inc"
#include "fuvm_find_region_containing.inc"
} // namespace

#include "fuvm_win32_vmap_protect_tracked.inc"
} // namespace duetos::subsystems::win32

namespace
{

using namespace duetos;
using namespace duetos::core;
using subsystems::win32::Win32VmapProtectTracked;
using subsystems::win32::Win32VmapTrackedResult;

constexpr u64 kJitBase = 0x60000000ULL;
constexpr u64 kDataBase = 0x61000000ULL;
constexpr u64 kPage = mm::kPageSize;

struct TestProc
{
    mm::AddressSpace as{};
    std::unique_ptr<Process> proc;
};

std::unique_ptr<TestProc> MakeProc()
{
    auto tp = std::make_unique<TestProc>();
    tp->proc = std::make_unique<Process>();
    std::memset(static_cast<void*>(tp->proc.get()), 0, sizeof(Process));
    tp->proc->as = &tp->as;
    return tp;
}

void AddRegion(Process& p, u64 slot, u64 base, bool is_jit)
{
    auto& r = p.vmap_regions[slot];
    r.in_use = true;
    r.is_jit = is_jit;
    r.base_va = base;
    r.pages = 4;
    r.committed_bits = 0xF;
    r.protection = 0x04;
    for (u64 i = 0; i < 4; ++i)
    {
        g_m.ptes[base + i * kPage] =
            mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute | (is_jit ? mm::kPageUserJit : 0);
    }
}

// The JIT-enabled target, a debugger without kCapJitCode, a debugger with it.
void TestForeignJitProtectNeedsCallerJitCap()
{
    g_m = HostModel{};
    auto target = MakeProc();
    auto debugger = MakeProc();
    auto jit_debugger = MakeProc();
    target->proc->jit_wx_enabled = true;
    g_m.caps[target->proc.get()] = {kCapJitCode};
    g_m.caps[debugger->proc.get()] = {kCapDebug};
    g_m.caps[jit_debugger->proc.get()] = {kCapDebug, kCapJitCode};
    AddRegion(*target->proc, 0, kJitBase, true);
    AddRegion(*target->proc, 1, kDataBase, false);

    // kCapDebug alone may neither mint RX nor flip back to RW in the JIT region.
    EXPECT_EQ(Win32VmapProtectTracked(debugger->proc.get(), target->proc.get(), kJitBase, kPage, 0x20, 0),
              Win32VmapTrackedResult::Failed);
    EXPECT_EQ(Win32VmapProtectTracked(debugger->proc.get(), target->proc.get(), kJitBase, kPage, 0x04, 0),
              Win32VmapTrackedResult::Failed);
    EXPECT_EQ(g_m.jit_flips, 0u);
    EXPECT_EQ(g_m.plain_protects, 0u);
    EXPECT_EQ(target->proc->vmap_regions[0].protection, 0x04u);

    // A debugger holding kCapJitCode, and the target itself, may.
    EXPECT_EQ(Win32VmapProtectTracked(jit_debugger->proc.get(), target->proc.get(), kJitBase, kPage, 0x20, 0),
              Win32VmapTrackedResult::Ok);
    EXPECT_EQ(g_m.jit_flips, 1u);
    EXPECT_EQ(Win32VmapProtectTracked(target->proc.get(), target->proc.get(), kJitBase, kPage, 0x04, 0),
              Win32VmapTrackedResult::Ok);
    EXPECT_EQ(g_m.jit_flips, 2u);

    // Non-JIT regions keep the kCapDebug-only reach for data protections and
    // stay non-executable for everyone.
    EXPECT_EQ(Win32VmapProtectTracked(debugger->proc.get(), target->proc.get(), kDataBase, kPage, 0x02, 0),
              Win32VmapTrackedResult::Ok);
    EXPECT_EQ(g_m.plain_protects, 1u);
    EXPECT_EQ(Win32VmapProtectTracked(jit_debugger->proc.get(), target->proc.get(), kDataBase, kPage, 0x20, 0),
              Win32VmapTrackedResult::Failed);

    // Outside every region the tracker declines; a null caller is refused.
    EXPECT_EQ(Win32VmapProtectTracked(debugger->proc.get(), target->proc.get(), 0x62000000ULL, kPage, 0x02, 0),
              Win32VmapTrackedResult::NotTracked);
    EXPECT_EQ(Win32VmapProtectTracked(nullptr, target->proc.get(), kJitBase, kPage, 0x02, 0),
              Win32VmapTrackedResult::Failed);
}

// The target's own JIT authority still gates the JIT path: a JIT-capable
// debugger cannot make RX in a target that never opted in.
void TestForeignJitProtectStillNeedsTargetJit()
{
    g_m = HostModel{};
    auto target = MakeProc();
    auto jit_debugger = MakeProc();
    g_m.caps[jit_debugger->proc.get()] = {kCapDebug, kCapJitCode};
    AddRegion(*target->proc, 0, kJitBase, true);
    EXPECT_EQ(Win32VmapProtectTracked(jit_debugger->proc.get(), target->proc.get(), kJitBase, kPage, 0x20, 0),
              Win32VmapTrackedResult::Failed);
    EXPECT_EQ(g_m.jit_flips, 0u);
}

} // namespace

int main()
{
    TestForeignJitProtectNeedsCallerJitCap();
    TestForeignJitProtectStillNeedsTargetJit();
    return ::duetos_host_test::finish_main("fuvm_vmap_foreign_jit");
}
