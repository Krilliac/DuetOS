// tests/host/test_vmm_h14_decode_reslot.cpp
//
// Regression tests for two `kernel/virt/vmm_device.cpp` defects (deep-pass
// triage H14):
//   B36  `66 48 C7 /0 id` (and plain `48 C7 /0 id`) — the interpreter sized
//        the C7 immediate from 0x66 alone, so with REX.W it consumed imm16
//        and desynchronised the instruction stream. Same class: a REX prefix
//        followed by 0x66 must be ignored (Intel SDM Vol. 2A §2.2.1), so
//        `48 66 B8 iw` is MOV AX, imm16, not MOV RAX, imm64.
//   B37  Reconfiguring an active built-in RAM slot (new perms / size / GPA)
//        zeroed the guest RAM. It now keeps min(old, new) bytes (with an
//        overlap-safe move) and zeroes only a grown tail. Only the
//        dst < src overlap is exercised: first-fit allocation cannot place
//        an overlapping new slot above the old one, so MoveMemory's
//        backward-copy branch is defensive and untested here.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "virt/vmm_device.h"

#include <cstring>

namespace
{

using namespace duetos;
using namespace duetos::virt;

// Static storage: VmmManager embeds the EPT pool and guest RAM arenas.
VmmManager g_vmm{};

constexpr u64 kCodeGpa = 0x1000ULL;
constexpr u64 kMmioGpa = 0x40000000ULL;

// Map an RX code page at kCodeGpa, an MMIO page at kMmioGpa, load `code`
// and point RIP at it. Returns the vCPU handle (kVmmInvalidHandle on error).
u32 SetUpGuest(u32* out_vm, const u8* code, usize code_len)
{
    g_vmm.Reset();
    u32 vm = kVmmInvalidHandle;
    u32 vcpu = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::IntelVmx, &vm), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.CreateVcpu(vm, &vcpu), VmmStatus::Ok);

    VmmMemoryRegion code_slot{};
    code_slot.slot = 0u;
    code_slot.guest_phys_addr = kCodeGpa;
    code_slot.memory_size = kEptPageSize4K;
    code_slot.perms_rwx = kEptPermRx;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, code_slot), VmmStatus::Ok);

    VmmMemoryRegion mmio_slot{};
    mmio_slot.slot = 1u;
    mmio_slot.guest_phys_addr = kMmioGpa;
    mmio_slot.memory_size = kEptPageSize4K;
    mmio_slot.is_mmio = true;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, mmio_slot), VmmStatus::Ok);

    EXPECT_EQ(g_vmm.LoadFlatGuestBinary(vm, kCodeGpa, code, code_len), VmmStatus::Ok);
    VmmRegs regs{};
    EXPECT_EQ(g_vmm.GetRegs(vcpu, &regs), VmmStatus::Ok);
    regs.rip = kCodeGpa;
    EXPECT_EQ(g_vmm.SetRegs(vcpu, regs), VmmStatus::Ok);
    *out_vm = vm;
    return vcpu;
}

// ---------------------------------------------------------------------------
// B36: C7 immediate width under REX.W, with and without 0x66
// ---------------------------------------------------------------------------

void TestC7ImmediateWidthWithRexW()
{
    static constexpr u8 kGuest[] = {
        0xBFu, 0x00u, 0x00u, 0x00u, 0x40u,                      // MOV EDI, 0x40000000
        0x66u, 0x48u, 0xC7u, 0x07u, 0x44u, 0x33u, 0x22u, 0x11u, // MOV QWORD [RDI], 0x11223344 (66 ignored)
        0x48u, 0xC7u, 0x07u, 0xF0u, 0xFFu, 0xFFu, 0xFFu,        // MOV QWORD [RDI], -16 (imm32 sign-extended)
        0xF4u,                                                  // HLT
    };
    u32 vm = kVmmInvalidHandle;
    const u32 vcpu = SetUpGuest(&vm, kGuest, sizeof(kGuest));

    VmmExitInfo ex{};
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::MmioWrite);
    EXPECT_EQ(ex.mmio.gpa, kMmioGpa);
    EXPECT_EQ(ex.mmio.access_bytes, 8u);
    EXPECT_EQ(ex.mmio.data, 0x11223344ULL);

    // The old decoder consumed only 2 immediate bytes here, so the next
    // instruction started inside the immediate and never reached this store.
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::MmioWrite);
    EXPECT_EQ(ex.mmio.access_bytes, 8u);
    EXPECT_EQ(ex.mmio.data, 0xFFFFFFFFFFFFFFF0ULL);

    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::Hlt);

    EXPECT_EQ(g_vmm.DestroyVm(vm), VmmStatus::Ok);
}

// A REX prefix that is not the last prefix before the opcode is ignored.
void TestRexBeforeOperandSizePrefixIsIgnored()
{
    static constexpr u8 kGuest[] = {
        0x48u, 0x66u, 0xB8u, 0x34u, 0x12u, // MOV AX, 0x1234 (REX.W ignored)
        0xF4u,                             // HLT
    };
    u32 vm = kVmmInvalidHandle;
    const u32 vcpu = SetUpGuest(&vm, kGuest, sizeof(kGuest));

    VmmRegs regs{};
    EXPECT_EQ(g_vmm.GetRegs(vcpu, &regs), VmmStatus::Ok);
    regs.rax = 0xAAAAAAAAAAAAAAAAULL;
    EXPECT_EQ(g_vmm.SetRegs(vcpu, regs), VmmStatus::Ok);

    VmmExitInfo ex{};
    EXPECT_EQ(g_vmm.RunVcpu(vcpu, 16u, &ex), VmmStatus::Ok);
    EXPECT_EQ(ex.reason, VmmExitReason::Hlt);
    EXPECT_EQ(g_vmm.GetRegs(vcpu, &regs), VmmStatus::Ok);
    EXPECT_EQ(regs.rax, 0xAAAAAAAAAAAA1234ULL); // 16-bit write keeps bits 63:16
    EXPECT_EQ(regs.rip, kCodeGpa + 6u);         // 5-byte MOV + 1-byte HLT (exit leaves RIP past HLT)

    EXPECT_EQ(g_vmm.DestroyVm(vm), VmmStatus::Ok);
}

// ---------------------------------------------------------------------------
// B37: built-in RAM slot reconfigure keeps guest RAM
// ---------------------------------------------------------------------------

VmmMemoryRegion RamSlot(u32 slot, u64 gpa, u64 pages, u8 perms)
{
    VmmMemoryRegion r{};
    r.slot = slot;
    r.guest_phys_addr = gpa;
    r.memory_size = pages * kEptPageSize4K;
    r.perms_rwx = perms;
    return r;
}

bool PageMatches(u32 vm, u64 gpa, const u8* expect, usize len)
{
    u8 buf[64] = {};
    if (len > sizeof(buf) || g_vmm.ReadGuestMemory(vm, gpa, buf, len) != VmmStatus::Ok)
    {
        return false;
    }
    return std::memcmp(buf, expect, len) == 0;
}

void TestBuiltinSlotReconfigureKeepsContents()
{
    g_vmm.Reset();
    u32 vm = kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(VmmBackendKind::IntelVmx, &vm), VmmStatus::Ok);

    // Built-in pages: slot 0 -> page 0, slot 2 (spacer) -> page 1, slot 1 -> page 2.
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(0u, 0x1000ULL, 1u, kEptPermRx)), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(2u, 0x8000ULL, 1u, kEptPermRw)), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(1u, 0x2000ULL, 1u, kEptPermRw)), VmmStatus::Ok);

    u8 pattern[48];
    for (usize i = 0u; i < sizeof(pattern); ++i)
    {
        pattern[i] = static_cast<u8>(0xA0u + i);
    }
    EXPECT_EQ(g_vmm.LoadFlatGuestBinary(vm, 0x2000ULL, pattern, sizeof(pattern)), VmmStatus::Ok);
    EXPECT_TRUE(PageMatches(vm, 0x2000ULL, pattern, sizeof(pattern)));

    // 1) Permission-only change (drop write): contents survive.
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(1u, 0x2000ULL, 1u, kEptPermRead)), VmmStatus::Ok);
    EXPECT_TRUE(PageMatches(vm, 0x2000ULL, pattern, sizeof(pattern)));

    // 2) Free the spacer, then grow slot 1 to 2 pages. The lowest fit is now
    //    pages 1..2, overlapping the old page 2 at a lower address: the move
    //    must be overlap-safe, and the grown second page must read as zero.
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(2u, 0x8000ULL, 0u, kEptPermRw)), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(1u, 0x2000ULL, 2u, kEptPermRw)), VmmStatus::Ok);
    EXPECT_TRUE(PageMatches(vm, 0x2000ULL, pattern, sizeof(pattern)));
    const u8 zeros[48] = {};
    EXPECT_TRUE(PageMatches(vm, 0x3000ULL, zeros, sizeof(zeros)));

    // 3) Move the slot to a new GPA: contents follow it.
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(1u, 0x6000ULL, 2u, kEptPermRw)), VmmStatus::Ok);
    EXPECT_TRUE(PageMatches(vm, 0x6000ULL, pattern, sizeof(pattern)));
    u8 probe = 0u;
    EXPECT_EQ(g_vmm.ReadGuestMemory(vm, 0x2000ULL, &probe, 1u), VmmStatus::NotMapped);

    // 4) Shrink back to 1 page: the kept prefix survives.
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(1u, 0x6000ULL, 1u, kEptPermRw)), VmmStatus::Ok);
    EXPECT_TRUE(PageMatches(vm, 0x6000ULL, pattern, sizeof(pattern)));

    // 5) Delete + recreate is a fresh slot: it starts zeroed.
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(1u, 0x6000ULL, 0u, kEptPermRw)), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(1u, 0x6000ULL, 1u, kEptPermRw)), VmmStatus::Ok);
    EXPECT_TRUE(PageMatches(vm, 0x6000ULL, zeros, sizeof(zeros)));

    // Built-in page accounting did not leak: everything but slot 0 is free.
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(1u, 0x6000ULL, 0u, kEptPermRw)), VmmStatus::Ok);
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm, RamSlot(3u, 0x100000ULL, kVmmGuestRamPages - 1u, kEptPermRw)),
              VmmStatus::Ok);

    EXPECT_EQ(g_vmm.DestroyVm(vm), VmmStatus::Ok);
}

} // namespace

int main()
{
    TestC7ImmediateWidthWithRexW();
    TestRexBeforeOperandSizePrefixIsIgnored();
    TestBuiltinSlotReconfigureKeepsContents();
    return duetos_host_test::finish_main("test_vmm_h14_decode_reslot");
}
