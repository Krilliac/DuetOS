// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass DP-01: an ordinary ring-3 program must
// not be able to panic the kernel or copy kernel memory into crash artefacts.
//
// 1. kernel/debug/extable.cpp: the lookup used one global "in lookup" flag, so
//    two CPUs whose user copies faulted at the same moment saw each other's
//    flag and the second one got "no fixup", which is a kernel panic.
// 2. kernel/diag/minidump.cpp: a ring-3 frame's RSP / RIP are user-chosen
//    values. The stack and RIP-page captures must never read a supervisor
//    page for them. A ring-0 frame keeps its captures.
// 3. kernel/arch/x86_64/traps.cpp ring-3 kill leg: same rule for the
//    instruction bytes printed on the serial log (a jump to a kernel address
//    faults with RIP = that address).
//
// All kernel code under test is compiled verbatim (body / span extraction in
// CMake). The page walk, the copy helpers, serial and the process model are
// fakes. One low page range (0x20000000, inside the kernel's low identity map
// window) plays "kernel memory".

#include "host_test_helper.h"

#include "debug/extable.h"
#include "diag/hexdump.h"
#include "diag/minidump.h"
#include "util/types.h"

#include <atomic>
#include <cstring>
#include <string>
#include <sys/mman.h>
#include <thread>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
constexpr u64 kSecretVa = 0x20000000ULL;
constexpr u64 kSecretBytes = 0x8000;
constexpr u8 kMarker = 0xA5;
constexpr u64 kPteUser = 1ULL << 2;

bool g_secret_is_user_page = false;
std::string g_serial;

bool InSecret(u64 va)
{
    return va >= kSecretVa && va < kSecretVa + kSecretBytes;
}
} // namespace

namespace duetos::arch
{
struct TrapFrame
{
    u64 rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi;
    u64 r8, r9, r10, r11, r12, r13, r14, r15;
    u64 rip, rflags, cs, ss;
};
inline u64 ReadRflags()
{
    return 0x202;
}
void SerialWrite(const char* s)
{
    g_serial += s;
}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::mm
{
enum class PageWalkStop : u8
{
    FourKiB,
    TwoMiB,
    OneGiB,
    NotPresentPml4,
};
struct PageWalkSnapshot
{
    u64 entry_pdpt;
    u64 entry_pd;
    u64 entry_pt;
    PageWalkStop stop;
};
PageWalkSnapshot SnapshotPageWalk(u64 va)
{
    if (!InSecret(va))
        return PageWalkSnapshot{0, 0, 0, PageWalkStop::NotPresentPml4};
    return PageWalkSnapshot{0, 0, 1ULL | (g_secret_is_user_page ? kPteUser : 0), PageWalkStop::FourKiB};
}
// Production (mm/safe_read.S under SMAP): reads any mapped supervisor page,
// faults (false) on a user page.
bool SafeReadKernel(void* dst, const void* src, u64 len)
{
    const u64 va = reinterpret_cast<u64>(src);
    if (!InSecret(va) || !InSecret(va + len - 1) || g_secret_is_user_page)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
// Production (mm/paging.cpp): only pages with the user bit at every level.
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    const u64 va = reinterpret_cast<u64>(src);
    if (!InSecret(va) || !InSecret(va + len - 1) || !g_secret_is_user_page)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::core
{
struct PeExports
{
    const char* name;
};
inline const char* PeExportsDllName(const PeExports& e)
{
    return e.name;
}
struct DllImage
{
    u64 base_va;
    u64 size;
    PeExports exports;
    bool has_exports;
};
struct DllImageName
{
    char text[64];
};
struct Process
{
};
Process* CurrentProcess()
{
    return nullptr;
}
bool ProcessTrySnapshotDllImagesForPanic(const Process*, DllImage*, DllImageName*, u64, u64*)
{
    return false;
}
} // namespace duetos::core

// ---- extable.cpp, verbatim lookup and registration --------------------------
namespace duetos::debug
{
namespace
{
constinit ExtableEntry g_entries[kMaxExtableEntries] = {};
constinit u32 g_entry_count = 0;
[[maybe_unused]] constinit bool g_in_lookup = false;
} // namespace
#include "r3fc_ext_register.inc"

#include "r3fc_ext_find.inc"
} // namespace duetos::debug

// ---- hexdump.cpp, verbatim instruction dump ---------------------------------
namespace duetos::core
{
namespace
{
constexpr u64 kHigherHalfStart = 0xFFFFFFFF80000000ULL;
constexpr u64 kHigherHalfEnd = 0xFFFFFFFFFFFFFFFFULL;
constexpr u64 kPageSize = 4096;
#include "r3fc_hd_write_hex_byte.inc"

#include "r3fc_hd_is_mapped.inc"
} // namespace
#include "r3fc_hd_plausible.inc"

#include "r3fc_hd_instr.inc"

#include "r3fc_hd_user_instr.inc"
} // namespace duetos::core

// ---- traps.cpp: the ring-3 kill leg's instruction dump, verbatim ------------
namespace duetos::arch
{
void UserKillInstructionDump(const TrapFrame* frame)
{
#include "r3fc_traps_user_instr.inc"
}
} // namespace duetos::arch

// ---- minidump.cpp, verbatim builder -----------------------------------------
namespace duetos::diag::minidump
{
namespace
{
#include "r3fc_minidump_span.inc"
} // namespace duetos::diag::minidump

namespace
{
namespace md = duetos::diag::minidump;
namespace dbg = duetos::debug;

// Two CPUs faulting on the same registered copy at the same time must both
// find the fixup, every time.
void TestConcurrentExtableLookups()
{
    dbg::g_entry_count = 0;
    EXPECT_TRUE(dbg::KernelExtableRegisterWithDomain(0x1000, 0x1100, 0x2000, "a", dbg::kExtableNoDomain));
    EXPECT_TRUE(dbg::KernelExtableRegisterWithDomain(0x3000, 0x3100, 0x4000, "b", dbg::kExtableNoDomain));
    std::atomic<u64> missed{0};
    std::atomic<int> ready{0};
    auto cpu = [&](u64 rip, u64 fixup)
    {
        ready.fetch_add(1);
        while (ready.load() != 2)
        {
        }
        for (int i = 0; i < 2000000; ++i)
        {
            const dbg::ExtableEntry* e = dbg::KernelExtableFindEntry(rip);
            if (e == nullptr || e->fixup_rip != fixup)
                missed.fetch_add(1);
        }
    };
    std::thread a(cpu, 0x1010, 0x2000);
    std::thread b(cpu, 0x3010, 0x4000);
    a.join();
    b.join();
    EXPECT_EQ(missed.load(), 0u);

    EXPECT_TRUE(dbg::KernelExtableFindEntry(0x1100) == nullptr); // end is exclusive
    EXPECT_TRUE(dbg::KernelExtableFindEntry(0x0FFF) == nullptr);
}

u64 MarkerBytesInDump(u64 dump_bytes)
{
    u64 n = 0;
    for (u64 i = 0; i < dump_bytes; ++i)
        n += (md::g_buf[i] == kMarker) ? 1 : 0;
    return n;
}

md::ContextRegs Regs(u16 cs, u64 rsp, u64 rip)
{
    md::ContextRegs r{};
    r.cs = cs;
    r.rsp = rsp;
    r.rip = rip;
    return r;
}

void TestRing3DumpNeverReadsSupervisorPages()
{
    g_secret_is_user_page = false;
    constexpr u64 kUnmapped = 0x30000000ULL;

    // Ring-3 frames (0x2B: 64-bit, 0x3B: compat) with RSP, then RIP, pointing
    // at kernel memory.
    for (const u16 cs : {u16{0x2B}, u16{0x3B}})
    {
        const u64 by_rsp = md::BuildMinidumpInto(Regs(cs, kSecretVa + 0x100, kUnmapped), 0xC0000005u);
        EXPECT_EQ(MarkerBytesInDump(by_rsp), 0u);
        const u64 by_rip = md::BuildMinidumpInto(Regs(cs, kUnmapped, kSecretVa + 0x100), 0xC0000005u);
        EXPECT_EQ(MarkerBytesInDump(by_rip), 0u);
        EXPECT_EQ(by_rsp, by_rip); // the layout does not depend on the refusal
    }

    // Control: a ring-0 crash keeps its stack and code captures.
    const u64 kernel_dump = md::BuildMinidumpInto(Regs(0x08, kSecretVa, kSecretVa + 0x4000), 0xC0000005u);
    EXPECT_EQ(MarkerBytesInDump(kernel_dump), 16u * 1024u + 4096u);
}

void TestRing3KillLogNeverPrintsSupervisorBytes()
{
    duetos::arch::TrapFrame f{};
    f.cs = 0x2B;
    f.rip = kSecretVa + 0x100;

    g_secret_is_user_page = false;
    g_serial.clear();
    duetos::arch::UserKillInstructionDump(&f);
    EXPECT_TRUE(g_serial.find("user-fault-rip") != std::string::npos);
    EXPECT_TRUE(g_serial.find(" A5") == std::string::npos);
    EXPECT_TRUE(g_serial.find("unreadable") != std::string::npos);
}
} // namespace

int main()
{
    void* p = mmap(reinterpret_cast<void*>(kSecretVa), kSecretBytes, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    EXPECT_TRUE(p == reinterpret_cast<void*>(kSecretVa));
    if (p != reinterpret_cast<void*>(kSecretVa))
        return ::duetos_host_test::finish_main("ring3_fault_containment");
    std::memset(p, kMarker, kSecretBytes);

    TestConcurrentExtableLookups();
    TestRing3DumpNeverReadsSupervisorPages();
    TestRing3KillLogNeverPrintsSupervisorBytes();
    return ::duetos_host_test::finish_main("ring3_fault_containment");
}
