// tests/host/test_driver_fuzz_contracts_wave22.cpp
//
// Wave 22 host contract tests validating bounded parser safety and fail-closed
// boundary rejection across the 4 newly fuzzed kernel subsystems:
//   1. Signed ELF64 `.kpatch` livepatch bundle / ELF64 ET_REL / Ed25519 / KCFI
//      (`kernel/core/livepatch_elf.cpp`, `kernel/core/livepatch.cpp`,
//       `kernel/security/kcfi.cpp`, `kernel/crypto/{ed25519,sha256,sha512}.cpp`)
//   2. Hypervisor VMM / VMX / SVM / 4-level EPT+NPT
//      (`kernel/virt/vmm_device.cpp`, `kernel/virt/vmx_svm.cpp`,
//       `kernel/virt/ept_npt.cpp`)
//   3. SDHCI v3/v4 host controller / ADMA2 / block adapter
//      (`kernel/drivers/storage/sdhci.cpp`, `kernel/drivers/storage/sdhci_blk.cpp`)
//   4. USB4 DROM / Router Config / Connection Manager / PCIe NHI
//      (`kernel/drivers/usb/usb4.cpp`, `kernel/drivers/usb/usb4_pci.cpp`)

#include "host_test_helper.h"

#include "core/livepatch.h"
#include "core/livepatch_elf.h"
#include "crypto/ed25519.h"
#include "crypto/sha256.h"
#include "crypto_host_shims.h"
#include "drivers/pci/pci.h"
#include "drivers/storage/sdhci.h"
#include "drivers/storage/sdhci_blk.h"
#include "drivers/usb/usb4.h"
#include "drivers/usb/usb4_pci.h"
#include "security/kcfi.h"
#include "virt/ept_npt.h"
#include "virt/vmm_device.h"
#include "virt/vmx_svm.h"

#include <cstring>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

namespace lp = duetos::core::livepatch;
namespace kcfi = duetos::security::kcfi;
namespace crypto = duetos::crypto;
namespace virt = duetos::virt;
namespace sdhci = duetos::drivers::storage::sdhci;
namespace usb4 = duetos::drivers::usb::usb4;
namespace pci = duetos::drivers::pci;

// Keep heavy kernel structs in static BSS (never on stack).
kcfi::KcfiRegistry g_kcfi_reg{};
kcfi::KasanShadowWindow g_kasan_win{};
lp::LivePatchLedger g_lp_ledger{};
lp::KpatchTransaction g_lp_tx{};
alignas(16) u8 g_lp_arena[512]{};

virt::VmmManager g_vmm{};
virt::EptPagePool g_ept_pool{};
virt::Vmcb g_vmcb{};

sdhci::SdhciController g_sd_ctrl{};
sdhci::SdhciBlockDevice g_sd_blk{};
sdhci::SdhciSyntheticCard g_sd_card{};
alignas(8) u8 g_sd_backing[16u * sdhci::kSdhciSectorSize]{};
alignas(8) u8 g_sd_bounce[4u * sdhci::kSdhciSectorSize]{};
alignas(8) u8 g_sd_io[4u * sdhci::kSdhciSectorSize]{};

usb4::Usb4ConnMgr g_usb4_mgr{};
usb4::Usb4NhiController g_nhi_ctrl{};
usb4::Usb4NhiSyntheticHw g_nhi_hw{};

void StoreLe16(u8* p, u16 v) noexcept
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void StoreLe32(u8* p, u32 v) noexcept
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void StoreLe64(u8* p, u64 v) noexcept
{
    StoreLe32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
    StoreLe32(p + 4u, static_cast<u32>(v >> 32u));
}

u16 ReadLe16(const u8* p) noexcept
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

u32 ReadLe32(const u8* p) noexcept
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p) noexcept
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4u)) << 32u);
}

// ===========================================================================
// 1. Livepatch `.kpatch` / ELF64 ET_REL / Ed25519 / KCFI / KASAN Contracts
// ===========================================================================

void BuildMinimalElf(u8* out_buf, usize* out_len, u64 text_flags, u32 reloc_type, u64 reloc_off,
                     u64 func_sym_val) noexcept
{
    // Layout:
    //   0x000..0x040: Elf64_Ehdr (64 B)
    //   0x040..0x080: .shstrtab (64 B)
    //   0x080..0x0A0: .text.patch (32 B)
    //   0x0A0..0x0D0: .strtab (48 B)
    //   0x0D0..0x118: .symtab (3 * 24 = 72 B)
    //   0x118..0x130: .rela.text.patch (1 * 24 = 24 B)
    //   0x130..0x2B0: 6 section headers (6 * 64 = 384 B)
    constexpr usize kTotal = 0x2B0u;
    std::memset(out_buf, 0, kTotal);
    *out_len = kTotal;

    // Ehdr
    out_buf[0] = lp::kElfMagic0;
    out_buf[1] = lp::kElfMagic1;
    out_buf[2] = lp::kElfMagic2;
    out_buf[3] = lp::kElfMagic3;
    out_buf[4] = lp::kElfClass64;
    out_buf[5] = lp::kElfData2Lsb;
    out_buf[6] = lp::kElfEvCurrent;
    StoreLe16(out_buf + 16u, lp::kElfEtRel);
    StoreLe16(out_buf + 18u, lp::kElfEmX86_64);
    StoreLe32(out_buf + 20u, lp::kElfEvCurrent);
    StoreLe64(out_buf + 40u, 0x130ULL); // e_shoff
    StoreLe16(out_buf + 52u, static_cast<u16>(lp::kElf64EhdrSize));
    StoreLe16(out_buf + 58u, static_cast<u16>(lp::kElf64ShdrSize));
    StoreLe16(out_buf + 60u, 6u); // e_shnum
    StoreLe16(out_buf + 62u, 1u); // e_shstrndx

    // .shstrtab at 0x040
    static constexpr char kShstr[] = "\0.shstrtab\0.text.patch\0.strtab\0.symtab\0.rela.text.patch\0";
    std::memcpy(out_buf + 0x040u, kShstr, sizeof(kShstr));

    // .text.patch at 0x080 (32 bytes: call rel32 + ret + nops)
    std::memset(out_buf + 0x080u, 0x90, 32u);
    out_buf[0x080u] = 0xE8u;
    out_buf[0x085u] = 0xC3u;

    // .strtab at 0x0A0
    static constexpr char kStrtab[] = "\0patch_fn\0ext_helper\0";
    std::memcpy(out_buf + 0x0A0u, kStrtab, sizeof(kStrtab));

    // .symtab at 0x0D0 (sym 0 = null, sym 1 = patch_fn in sec 2, sym 2 = ext_helper UNDEF)
    u8* sym1 = out_buf + 0x0D0u + 24u;
    StoreLe32(sym1 + 0u, 1u);
    sym1[4] = lp::Elf64SymInfo(lp::kElfStbGlobal, lp::kElfSttFunc);
    StoreLe16(sym1 + 6u, 2u);
    StoreLe64(sym1 + 8u, func_sym_val);
    StoreLe64(sym1 + 16u, 16ULL);

    u8* sym2 = out_buf + 0x0D0u + 48u;
    StoreLe32(sym2 + 0u, 10u);
    sym2[4] = lp::Elf64SymInfo(lp::kElfStbGlobal, lp::kElfSttNoType);
    StoreLe16(sym2 + 6u, lp::kElfShnUndef);

    // .rela.text.patch at 0x118 (1 entry referencing sym 2)
    u8* rela0 = out_buf + 0x118u;
    StoreLe64(rela0 + 0u, reloc_off);
    StoreLe64(rela0 + 8u, lp::Elf64RelInfo(2u, reloc_type));
    StoreLe64(rela0 + 16u, static_cast<u64>(-4LL));

    auto write_shdr =
        [&](u32 idx, u32 name, u32 type, u64 flags, u64 off, u64 sz, u32 link, u32 info, u64 align, u64 entsz) noexcept
    {
        u8* p = out_buf + 0x130u + (static_cast<usize>(idx) * 64u);
        StoreLe32(p + 0u, name);
        StoreLe32(p + 4u, type);
        StoreLe64(p + 8u, flags);
        StoreLe64(p + 24u, off);
        StoreLe64(p + 32u, sz);
        StoreLe32(p + 40u, link);
        StoreLe32(p + 44u, info);
        StoreLe64(p + 48u, align);
        StoreLe64(p + 56u, entsz);
    };

    write_shdr(1u, 1u, lp::kElfShtStrtab, 0ULL, 0x040ULL, 64ULL, 0u, 0u, 1ULL, 0ULL);
    write_shdr(2u, 11u, lp::kElfShtProgbits, text_flags, 0x080ULL, 32ULL, 0u, 0u, 16ULL, 0ULL);
    write_shdr(3u, 23u, lp::kElfShtStrtab, 0ULL, 0x0A0ULL, 48ULL, 0u, 0u, 1ULL, 0ULL);
    write_shdr(4u, 31u, lp::kElfShtSymtab, 0ULL, 0x0D0ULL, 72ULL, 3u, 1u, 8ULL, lp::kElf64SymSize);
    write_shdr(5u, 39u, lp::kElfShtRela, 0ULL, 0x118ULL, 24ULL, 4u, 2u, 8ULL, lp::kElf64RelaSize);
}

void TestKpatchContracts()
{
    constexpr u8 kPubKey[crypto::kEd25519PublicKeyBytes] = {
        0xD7u, 0x5Au, 0x98u, 0x01u, 0x82u, 0xB1u, 0x0Au, 0xB7u, 0xD5u, 0x4Bu, 0xFEu, 0xD3u, 0xC9u, 0x64u, 0x07u, 0x3Au,
        0x0Eu, 0xE1u, 0x72u, 0xF3u, 0xDAu, 0xA6u, 0x23u, 0x25u, 0xAFu, 0x02u, 0x1Au, 0x68u, 0xF7u, 0x07u, 0x51u, 0x1Au,
    };

    // 1. Bundle header boundary rejections (null, truncated, oversized, bad magic, flags, count, bad sig).
    u8 hdr_buf[lp::kKpatchHeaderWireSize] = {};
    EXPECT_EQ(lp::VerifyKpatchBundle(nullptr, sizeof(hdr_buf), kPubKey), lp::KpatchStatus::InvalidArgs);
    EXPECT_EQ(lp::VerifyKpatchBundle(hdr_buf, 64ULL, kPubKey), lp::KpatchStatus::BundleTooSmall);
    EXPECT_EQ(lp::VerifyKpatchBundle(hdr_buf, lp::kKpatchMaxBundleSize + 1ULL, kPubKey),
              lp::KpatchStatus::BundleTooLarge);
    EXPECT_EQ(lp::VerifyKpatchBundle(hdr_buf, sizeof(hdr_buf), kPubKey), lp::KpatchStatus::BadMagic);

    std::memcpy(hdr_buf, lp::kKpatchMagic, 4u);
    StoreLe32(hdr_buf + 4u, 99u);
    EXPECT_EQ(lp::VerifyKpatchBundle(hdr_buf, sizeof(hdr_buf), kPubKey), lp::KpatchStatus::UnsupportedVersion);

    StoreLe32(hdr_buf + 4u, lp::kKpatchVersion);
    StoreLe32(hdr_buf + 8u, 0x8000u);
    EXPECT_EQ(lp::VerifyKpatchBundle(hdr_buf, sizeof(hdr_buf), kPubKey), lp::KpatchStatus::InvalidFlags);

    StoreLe32(hdr_buf + 8u, lp::kKpatchFlagRequireKcfi);
    StoreLe32(hdr_buf + 12u, 0u);
    EXPECT_EQ(lp::VerifyKpatchBundle(hdr_buf, sizeof(hdr_buf), kPubKey), lp::KpatchStatus::InvalidPatchCount);

    StoreLe32(hdr_buf + 12u, 1u);
    EXPECT_EQ(lp::VerifyKpatchBundle(hdr_buf, sizeof(hdr_buf), kPubKey), lp::KpatchStatus::BadSignature);

    // 2. Patch descriptor reserved-byte rejection.
    u8 desc_buf[lp::kKpatchDescWireSize] = {};
    lp::KpatchPatchDesc parsed_desc{};
    EXPECT_TRUE(lp::ParseKpatchPatchDesc(desc_buf, sizeof(desc_buf), &parsed_desc));
    desc_buf[105u] = 0x01u;
    EXPECT_FALSE(lp::ParseKpatchPatchDesc(desc_buf, sizeof(desc_buf), &parsed_desc));
    EXPECT_FALSE(lp::ParseKpatchPatchDesc(desc_buf, 32ULL, &parsed_desc));

    // 3. ELF64 ET_REL validator boundaries: valid, W^X writable+exec, OOB reloc, unsupported reloc, unaligned func.
    u8 elf_buf[0x2B0] = {};
    usize elf_len = 0u;
    lp::KpatchElfView view{};

    EXPECT_EQ(lp::ValidateKpatchElf(elf_buf, 32ULL, &view), lp::KpatchStatus::ElfTooSmall);

    BuildMinimalElf(elf_buf, &elf_len, lp::kElfShfAlloc | lp::kElfShfExecInstr, lp::kElfRelX86_64_PLT32, 1ULL, 0ULL);
    EXPECT_EQ(lp::ValidateKpatchElf(elf_buf, static_cast<u64>(elf_len), &view), lp::KpatchStatus::Ok);
    EXPECT_EQ(view.text_size, 32ULL);
    EXPECT_EQ(view.rela_count, 1u);

    // StageAndRelocateKpatchElf with missing symbol resolver must fail closed and scrub/unmap arena.
    lp::KpatchCodeArena arena{};
    arena.backing = g_lp_arena;
    arena.base_va = 0xFFFFFFFF80310000ULL;
    arena.byte_capacity = static_cast<u32>(sizeof(g_lp_arena));
    arena.prot = lp::KpatchArenaProt::Unmapped;
    EXPECT_EQ(lp::StageAndRelocateKpatchElf(elf_buf, static_cast<u64>(elf_len), view, arena, nullptr, nullptr),
              lp::KpatchStatus::ElfUnresolvedSymbol);
    EXPECT_EQ(arena.prot, lp::KpatchArenaProt::Unmapped);
    EXPECT_EQ(arena.used_bytes, 0u);

    // Non-canonical arena base rejected.
    arena.base_va = 0x0001000000000000ULL;
    EXPECT_EQ(lp::StageAndRelocateKpatchElf(elf_buf, static_cast<u64>(elf_len), view, arena, nullptr, nullptr),
              lp::KpatchStatus::ArenaNotCanonical);

    // W^X violation on `.text.patch`.
    BuildMinimalElf(elf_buf, &elf_len, lp::kElfShfWrite | lp::kElfShfAlloc | lp::kElfShfExecInstr,
                    lp::kElfRelX86_64_PLT32, 1ULL, 0ULL);
    EXPECT_EQ(lp::ValidateKpatchElf(elf_buf, static_cast<u64>(elf_len), &view),
              lp::KpatchStatus::ElfWritableExecutable);

    // Relocation out of `.text.patch` bounds.
    BuildMinimalElf(elf_buf, &elf_len, lp::kElfShfAlloc | lp::kElfShfExecInstr, lp::kElfRelX86_64_PLT32, 30ULL, 0ULL);
    EXPECT_EQ(lp::ValidateKpatchElf(elf_buf, static_cast<u64>(elf_len), &view), lp::KpatchStatus::ElfRelocOutOfBounds);

    // Unsupported relocation type.
    BuildMinimalElf(elf_buf, &elf_len, lp::kElfShfAlloc | lp::kElfShfExecInstr, 99u, 1ULL, 0ULL);
    EXPECT_EQ(lp::ValidateKpatchElf(elf_buf, static_cast<u64>(elf_len), &view), lp::KpatchStatus::ElfUnsupportedReloc);

    // Misaligned STT_FUNC symbol.
    BuildMinimalElf(elf_buf, &elf_len, lp::kElfShfAlloc | lp::kElfShfExecInstr, lp::kElfRelX86_64_PLT32, 1ULL, 3ULL);
    EXPECT_EQ(lp::ValidateKpatchElf(elf_buf, static_cast<u64>(elf_len), &view), lp::KpatchStatus::ElfUnalignedSymbol);

    // 4. Quiescence wraparound + collision & KCFI/KASAN boundary checks.
    const u64 active_rip = 0xFFFFFFFF80301004ULL;
    u64 colliding = 0ULL;
    EXPECT_FALSE(lp::LivePatchVerifyNoActiveFrames(0xFFFFFFFFFFFFFFFCULL, 16u, &active_rip, 1u, &colliding));
    EXPECT_FALSE(lp::LivePatchVerifyNoActiveFrames(0xFFFFFFFF80301000ULL, 16u, &active_rip, 1u, &colliding));
    EXPECT_EQ(colliding, active_rip);

    g_kcfi_reg.Reset(kcfi::KcfiMode::Enforce);
    EXPECT_FALSE(g_kcfi_reg.RegisterTarget(0x0001000000000000ULL, 1u, 1u, true)); // non-canonical
    EXPECT_TRUE(g_kasan_win.Init(0xFFFFFFFF80400000ULL, 4096ULL, kcfi::kKasanShadowHeapRedzone));
    EXPECT_TRUE(g_kasan_win.UnpoisonRange(0xFFFFFFFF80400000ULL, 11ULL));
    EXPECT_EQ(g_kasan_win.CheckAccess(0xFFFFFFFF80400000ULL, 11ULL, true), kcfi::KasanAccessResult::Ok);
    EXPECT_EQ(g_kasan_win.CheckAccess(0xFFFFFFFF80400000ULL, 12ULL, true), kcfi::KasanAccessResult::OutOfBoundsRight);

    // 5. Ed25519 small-order zero pubkey rejection.
    const u8 zero_pub[crypto::kEd25519PublicKeyBytes] = {};
    const u8 zero_sig[crypto::kEd25519SignatureBytes] = {};
    EXPECT_FALSE(crypto::Ed25519Verify(zero_pub, nullptr, 0u, zero_sig));

    // Touch static ledger/tx reset cleanliness.
    g_lp_ledger.Reset(nullptr);
    g_lp_tx = {};
    EXPECT_EQ(g_lp_ledger.State(), lp::LivePatchState::Empty);
}

// ===========================================================================
// 2. VMM / Intel VMX / AMD SVM / 4-Level EPT+NPT Contracts
// ===========================================================================

void TestVmmContracts()
{
    g_vmm.Reset();

    // Invalid backend & stale ABA handle rejection.
    u32 vm_h = virt::kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVm(static_cast<virt::VmmBackendKind>(9u), &vm_h), virt::VmmStatus::InvalidArg);
    EXPECT_EQ(g_vmm.CreateVm(virt::VmmBackendKind::IntelVmx, &vm_h), virt::VmmStatus::Ok);
    u32 vcpu_h = virt::kVmmInvalidHandle;
    EXPECT_EQ(g_vmm.CreateVcpu(vm_h, &vcpu_h), virt::VmmStatus::Ok);

    // Memory region boundary rejections: misaligned, W^X (RWX), out-of-range GPA, overlap.
    virt::VmmMemoryRegion bad_align{};
    bad_align.slot = 0u;
    bad_align.perms_rwx = virt::kEptPermRx;
    bad_align.guest_phys_addr = 0x1001ULL;
    bad_align.memory_size = virt::kEptPageSize4K;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm_h, bad_align), virt::VmmStatus::Misaligned);

    virt::VmmMemoryRegion bad_wx{};
    bad_wx.slot = 0u;
    bad_wx.perms_rwx = virt::kEptPermRwx;
    bad_wx.guest_phys_addr = 0x1000ULL;
    bad_wx.memory_size = virt::kEptPageSize4K;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm_h, bad_wx), virt::VmmStatus::WxViolation);

    virt::VmmMemoryRegion bad_gpa{};
    bad_gpa.slot = 0u;
    bad_gpa.perms_rwx = virt::kEptPermRw;
    bad_gpa.guest_phys_addr = virt::kVmmMaxCanonicalGpa;
    bad_gpa.memory_size = virt::kEptPageSize4K;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm_h, bad_gpa), virt::VmmStatus::OutOfRange);

    virt::VmmMemoryRegion code_reg{};
    code_reg.slot = 0u;
    code_reg.perms_rwx = virt::kEptPermRx;
    code_reg.guest_phys_addr = 0x1000ULL;
    code_reg.memory_size = virt::kEptPageSize4K;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm_h, code_reg), virt::VmmStatus::Ok);

    virt::VmmMemoryRegion overlap_reg{};
    overlap_reg.slot = 1u;
    overlap_reg.perms_rwx = virt::kEptPermRw;
    overlap_reg.guest_phys_addr = 0x1000ULL;
    overlap_reg.memory_size = virt::kEptPageSize4K;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm_h, overlap_reg), virt::VmmStatus::Overlap);

    // Non-canonical RIP rejected by SetRegs.
    virt::VmmRegs regs{};
    EXPECT_EQ(g_vmm.GetRegs(vcpu_h, &regs), virt::VmmStatus::Ok);
    regs.rip = 0x0001000000001000ULL;
    EXPECT_EQ(g_vmm.SetRegs(vcpu_h, regs), virt::VmmStatus::InvalidState);

    // Execute guest writing to RX page -> EptViolation, plus OUT/HLT & MMIO on both VMX & SVM.
    const u8 guest_img[] = {
        0xB0u, 0x5Au,                      // mov al, 0x5A
        0xE6u, 0xE9u,                      // out 0xE9, al
        0xBFu, 0x00u, 0x00u, 0xC0u, 0xFEu, // mov edi, 0xFEC00000
        0x89u, 0x07u,                      // mov [rdi], eax -> MmioWrite
        0xBBu, 0x00u, 0x10u, 0x00u, 0x00u, // mov ebx, 0x1000 (RX)
        0x89u, 0x03u,                      // mov [rbx], eax -> EptViolation
        0xF4u,                             // hlt
    };
    EXPECT_EQ(g_vmm.LoadFlatGuestBinary(vm_h, 0x1000ULL, guest_img, sizeof(guest_img)), virt::VmmStatus::Ok);

    virt::VmmMemoryRegion mmio_reg{};
    mmio_reg.slot = 2u;
    mmio_reg.perms_rwx = virt::kEptPermNone;
    mmio_reg.mem_type = virt::EptMemType::Uncacheable;
    mmio_reg.is_mmio = true;
    mmio_reg.guest_phys_addr = 0xFEC00000ULL;
    mmio_reg.memory_size = virt::kEptPageSize4K;
    EXPECT_EQ(g_vmm.SetUserMemoryRegion(vm_h, mmio_reg), virt::VmmStatus::Ok);

    regs.rip = 0x1000ULL;
    EXPECT_EQ(g_vmm.SetRegs(vcpu_h, regs), virt::VmmStatus::Ok);

    virt::VmmExitInfo ex{};
    EXPECT_EQ(g_vmm.RunVcpu(vcpu_h, 16u, &ex), virt::VmmStatus::Ok);
    EXPECT_EQ(ex.reason, virt::VmmExitReason::IoOut);
    EXPECT_EQ(ex.io.port, 0xE9u);

    EXPECT_EQ(g_vmm.RunVcpu(vcpu_h, 16u, &ex), virt::VmmStatus::Ok);
    EXPECT_EQ(ex.reason, virt::VmmExitReason::MmioWrite);
    EXPECT_EQ(ex.mmio.gpa, 0xFEC00000ULL);

    EXPECT_EQ(g_vmm.RunVcpu(vcpu_h, 16u, &ex), virt::VmmStatus::Ok);
    EXPECT_EQ(ex.reason, virt::VmmExitReason::EptViolation);
    EXPECT_TRUE(ex.ept.write);
    EXPECT_TRUE(ex.ept.present);

    // Destroy VM -> stale handle rejected (ABA safety).
    EXPECT_EQ(g_vmm.DestroyVm(vm_h), virt::VmmStatus::Ok);
    EXPECT_EQ(g_vmm.RunVcpu(vcpu_h, 4u, &ex), virt::VmmStatus::InvalidHandle);

    // Verify fuzz_vmm Mode 4 exact 118-byte wire payload (`16 + 24 + 78` bytes,
    // offsets 40..117) reaches ValidateVmcsEntry without out-of-bounds reads.
    constexpr usize kFuzzVmmMode4VmcsBytes = 118u;
    u8 vmcs_wire[kFuzzVmmMode4VmcsBytes] = {};
    StoreLe32(vmcs_wire + 40u, virt::kVmxProcActivateSecondary | virt::kVmxProcHltExiting);
    StoreLe32(vmcs_wire + 44u, virt::kVmxSecProcEnableEpt | virt::kVmxSecProcEnableVpid);
    StoreLe32(vmcs_wire + 48u, virt::kVmxEntryIa32eGuest | virt::kVmxEntryLoadIa32Efer);
    StoreLe16(vmcs_wire + 52u, 1u);
    StoreLe32(vmcs_wire + 54u, virt::kSegArLongModeBit);
    StoreLe64(vmcs_wire + 58u, virt::MakeEptPointer(0x00200000ULL, virt::EptMemType::WriteBack, true));
    StoreLe64(vmcs_wire + 66u, virt::kCr0Pe | virt::kCr0Ne | virt::kCr0Pg);
    StoreLe64(vmcs_wire + 74u, 0x00100000ULL);
    StoreLe64(vmcs_wire + 82u, virt::kCr4Pae | virt::kCr4Vmxe);
    StoreLe64(vmcs_wire + 90u, virt::kEferLme | virt::kEferLma | virt::kEferNxe);
    StoreLe64(vmcs_wire + 98u, 0xFFFFFFFF80100000ULL);
    StoreLe64(vmcs_wire + 106u, 0xFFFFFFFF80200000ULL);
    StoreLe32(vmcs_wire + 114u, static_cast<u32>(virt::kRflagsFixed1));

    auto decode_vmcs_118 = [](const u8* buf, usize len, virt::VmcsShadowState* out) noexcept -> bool
    {
        if (len < kFuzzVmmMode4VmcsBytes)
        {
            return false;
        }
        *out = virt::VmcsShadowState{};
        out->cpu_based_ctls = ReadLe32(buf + 40u);
        out->secondary_cpu_based_ctls = ReadLe32(buf + 44u);
        out->vm_entry_ctls = ReadLe32(buf + 48u);
        out->vpid = ReadLe16(buf + 52u);
        out->guest_cs_access_rights = ReadLe32(buf + 54u);
        out->ept_pointer = ReadLe64(buf + 58u);
        out->guest_cr0 = ReadLe64(buf + 66u);
        out->guest_cr3 = ReadLe64(buf + 74u);
        out->guest_cr4 = ReadLe64(buf + 82u);
        out->guest_efer = ReadLe64(buf + 90u);
        out->guest_rip = ReadLe64(buf + 98u);
        out->guest_rsp = ReadLe64(buf + 106u);
        out->guest_rflags = static_cast<u64>(ReadLe32(buf + 114u));
        out->guest_gdtr_base = out->guest_rip;
        out->guest_idtr_base = out->guest_rsp;
        return true;
    };

    virt::VmcsShadowState decoded_vmcs{};
    EXPECT_FALSE(decode_vmcs_118(vmcs_wire, kFuzzVmmMode4VmcsBytes - 1u, &decoded_vmcs));
    EXPECT_TRUE(decode_vmcs_118(vmcs_wire, sizeof(vmcs_wire), &decoded_vmcs));
    EXPECT_EQ(virt::ValidateVmcsEntry(decoded_vmcs), virt::VmcsValidationError::Ok);

    // Mutate RIP inside the 118-byte payload to non-canonical and confirm rejection.
    StoreLe64(vmcs_wire + 98u, 0x0001000000000000ULL);
    EXPECT_TRUE(decode_vmcs_118(vmcs_wire, sizeof(vmcs_wire), &decoded_vmcs));
    EXPECT_EQ(virt::ValidateVmcsEntry(decoded_vmcs), virt::VmcsValidationError::NonCanonicalRip);

    // AMD SVM VMCB control/save validator & EPT/NPT direct 2M split + W^X checks.
    std::memset(&g_vmcb, 0, sizeof(g_vmcb));
    EXPECT_EQ(virt::VmcbValidate(g_vmcb), virt::VmcbValidationError::ZeroAsid);

    g_ept_pool.Reset(virt::kDefaultEptPoolBaseHpa);
    virt::EptNptMapper mapper{};
    EXPECT_EQ(mapper.Init(&g_ept_pool, virt::GuestPagingMode::AmdNpt, true, true), virt::EptStatus::Ok);
    EXPECT_EQ(mapper.MapPage4K(0x1000ULL, 0x00200000ULL, virt::kEptPermRwx), virt::EptStatus::WxViolation);
    EXPECT_EQ(mapper.MapPage2M(0x00200000ULL, 0x00400000ULL, virt::kEptPermRw), virt::EptStatus::Ok);
    EXPECT_EQ(mapper.UnmapPage4K(0x00200000ULL), virt::EptStatus::Ok); // splits 2M leaf cleanly
    mapper.Reset();
    EXPECT_EQ(g_ept_pool.UsedCount(), 0u);
}

// ===========================================================================
// 3. SDHCI v3/v4 & SdhciBlockDevice Contracts
// ===========================================================================

void TestSdhciContracts()
{
    // 1. Fail-closed 0xFFFFFFFF absent hardware detection.
    sdhci::Capabilities caps{};
    EXPECT_EQ(sdhci::DecodeCapabilities(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFu, &caps), sdhci::SdhciStatus::DeviceAbsent);

    // 2. Invalid CSD structure (structure=2) rejected.
    const u32 bad_csd[4] = {0u, 0u, 0u, (2u << 22u)};
    sdhci::SdhciCsdInfo csd_info{};
    EXPECT_EQ(sdhci::DecodeCsdCapacity(bad_csd, &csd_info), sdhci::SdhciStatus::InvalidCsd);

    // 3. ADMA2 32-bit vs 64-bit bounds, alignment, >4 GiB rejection, and >64 KiB splitting.
    sdhci::Adma2Desc32 d32[4] = {};
    sdhci::Adma2Desc64 d64[4] = {};
    u32 cnt = 0u;
    EXPECT_EQ(sdhci::BuildAdma2Table32(0x00100001ULL, 512ULL, d32, 4u, &cnt), sdhci::SdhciStatus::InvalidAlignment);
    EXPECT_EQ(sdhci::BuildAdma2Table32(0x0000000100000000ULL, 512ULL, d32, 4u, &cnt),
              sdhci::SdhciStatus::AddressOverflow);
    EXPECT_EQ(sdhci::BuildAdma2Table64(0x0000000100000000ULL, 131072ULL, d64, 4u, &cnt), sdhci::SdhciStatus::Ok);
    EXPECT_EQ(cnt, 2u);
    EXPECT_EQ(sdhci::Adma2TotalBytes64(d64, cnt), 131072ULL);

    // 4. SdhciBlockDevice mount, LBA overflow/OOB, write-protect, surprise-eject, bounce, hot-reattach.
    sdhci::SdhciSyntheticCardInit(&g_sd_card, g_sd_backing, 16u, true, true);
    g_sd_card.bounce_storage = g_sd_bounce;
    g_sd_card.bounce_capacity_bytes = static_cast<u32>(sizeof(g_sd_bounce));

    const sdhci::SdhciRegOps reg_ops = sdhci::SdhciSyntheticMakeRegOps(&g_sd_card);
    const sdhci::SdhciDmaOps dma_ops = sdhci::SdhciSyntheticMakeDmaOps(&g_sd_card);

    sdhci::ResetBlockDevice(&g_sd_blk);
    EXPECT_EQ(sdhci::MountBlockDevice(&g_sd_blk, &reg_ops, &dma_ops, false), sdhci::SdhciBlkStatus::Ok);

    // Zero count & LBA overflow boundaries.
    EXPECT_EQ(sdhci::ReadSectors(&g_sd_blk, 0ULL, 0u, g_sd_io), sdhci::SdhciBlkStatus::InvalidArg);
    EXPECT_EQ(sdhci::ReadSectors(&g_sd_blk, ~0ULL, 1u, g_sd_io), sdhci::SdhciBlkStatus::OutOfRange);
    EXPECT_EQ(sdhci::ReadSectors(&g_sd_blk, g_sd_blk.sector_count, 1u, g_sd_io), sdhci::SdhciBlkStatus::OutOfRange);

    // Unaligned write/read uses bounce buffer cleanly.
    std::memset(g_sd_io + 1u, 0x5A, sdhci::kSdhciSectorSize);
    EXPECT_EQ(sdhci::WriteSectors(&g_sd_blk, 0ULL, 1u, g_sd_io + 1u), sdhci::SdhciBlkStatus::Ok);
    EXPECT_NE(g_sd_blk.bounce_io_count, 0u);

    // Write-protect pin refusal.
    g_sd_card.write_protected = true;
    EXPECT_EQ(sdhci::WriteSectors(&g_sd_blk, 0ULL, 1u, g_sd_io), sdhci::SdhciBlkStatus::WriteProtected);
    g_sd_card.write_protected = false;

    // Surprise eject -> Faulted -> refuse I/O -> HotReattach recovers.
    g_sd_card.card_inserted = false;
    EXPECT_EQ(sdhci::PollMediaPresence(&g_sd_blk), sdhci::SdhciBlkStatus::CardEjected);
    EXPECT_EQ(sdhci::ReadSectors(&g_sd_blk, 0ULL, 1u, g_sd_io), sdhci::SdhciBlkStatus::CardEjected);
    g_sd_card.card_inserted = true;
    EXPECT_EQ(sdhci::HotReattach(&g_sd_blk, "sd0"), sdhci::SdhciBlkStatus::Ok);
    EXPECT_EQ(sdhci::ReadSectors(&g_sd_blk, 0ULL, 1u, g_sd_io), sdhci::SdhciBlkStatus::Ok);

    sdhci::ResetController(&g_sd_ctrl);
    EXPECT_FALSE(g_sd_ctrl.probed);
}

// ===========================================================================
// 4. USB4 DROM / Router Config / ConnMgr / PCIe NHI Contracts
// ===========================================================================

void TestUsb4Contracts()
{
    // 1. DROM boundary rejections (truncated, oversized, bad version, bad CRC-8, bad CRC-32, duplicate adapter).
    u8 drom[64] = {};
    usb4::DromInfo info{};
    EXPECT_EQ(usb4::ParseDrom(drom, 16u, &info), usb4::Usb4Status::DromTooSmall);
    EXPECT_EQ(usb4::ParseDrom(drom, usb4::kDromMaxBytes + 1u, &info), usb4::Usb4Status::DromTooLarge);
    EXPECT_EQ(usb4::ParseDrom(drom, 32u, &info), usb4::Usb4Status::DromBadVersion);

    for (u32 i = 0u; i < 16u; ++i)
    {
        drom[i] = static_cast<u8>(0x30u + i);
    }
    drom[17] = usb4::kDromVersion2;
    StoreLe16(drom + 20u, 0x8086u);
    StoreLe16(drom + 22u, 0x9A1Bu);
    drom[32] = 4u;
    drom[33] = 1u;
    drom[34] = static_cast<u8>(usb4::AdapterType::Lane);
    drom[35] = static_cast<u8>(0x01u | (3u << 1u));
    EXPECT_TRUE(usb4::FinalizeDromHeader(drom, 36u));
    EXPECT_EQ(usb4::ParseDrom(drom, 36u, &info), usb4::Usb4Status::Ok);
    EXPECT_EQ(info.adapter_entry_count, 1u);

    // Flip CRC-8 -> DromBadCrc8.
    drom[16] ^= 0xFFu;
    EXPECT_EQ(usb4::ParseDrom(drom, 36u, &info), usb4::Usb4Status::DromBadCrc8);
    drom[16] ^= 0xFFu;

    // Flip payload -> DromBadCrc32.
    drom[35] ^= 0x01u;
    EXPECT_EQ(usb4::ParseDrom(drom, 36u, &info), usb4::Usb4Status::DromBadCrc32);
    drom[35] ^= 0x01u;

    // Duplicate adapter entry -> DromDuplicateAdapter.
    drom[36] = 4u;
    drom[37] = 1u;
    drom[38] = static_cast<u8>(usb4::AdapterType::PcieUp);
    drom[39] = 0u;
    EXPECT_TRUE(usb4::FinalizeDromHeader(drom, 40u));
    EXPECT_EQ(usb4::ParseDrom(drom, 40u, &info), usb4::Usb4Status::DromDuplicateAdapter);

    // 2. Router config space & route-string bounds.
    const u32 bad_cs[10] = {0xFFFFFFFFu, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    usb4::RouterConfigSpace cs{};
    EXPECT_EQ(usb4::ParseRouterConfigSpace(bad_cs, 10u, &cs), usb4::Usb4Status::MalformedConfigSpace);
    EXPECT_FALSE(usb4::RouteStringIsValid(0x0001000000000000ULL)); // bits [63:48] non-zero
    EXPECT_FALSE(usb4::RouteStringIsValid(0x0000000000000100ULL)); // non-zero after zero

    // 3. PCIe USB4 NHI class matcher, BAR0 probe, doorbell fault, and telemetry formatting.
    EXPECT_TRUE(usb4::IsUsb4NhiPciDevice(0x0Cu, 0x03u, 0x40u));
    EXPECT_FALSE(usb4::IsUsb4NhiPciDevice(0x0Cu, 0x03u, 0x30u));

    const pci::DeviceAddress addr{0u, 13u, 2u, 0u};
    const u32 vd = (0x9A1Bu << 16u) | 0x8086u;
    const u32 cr = (0x0Cu << 24u) | (0x03u << 16u) | (0x40u << 8u) | 0x01u;
    const pci::Device nhi_dev = pci::detail::DecodeDeviceIdentity(addr, vd, cr, 0u, 0u, false);

    usb4::Usb4NhiSyntheticHwInit(&g_nhi_hw, 16u, true);
    const usb4::Usb4NhiRegOps nhi_ops = usb4::Usb4NhiMakeSyntheticRegOps(&g_nhi_hw);

    // Undersized BAR0 (64 KiB < 256 KiB) rejected.
    EXPECT_EQ(usb4::ProbeUsb4NhiFromPciDevice(nhi_dev, 0x80000004u, 0x00000001u, 0xFFFF0004u, 0xFFFFFFFFu, &nhi_ops,
                                              &g_nhi_ctrl),
              usb4::Usb4NhiStatus::InvalidBar);
    // Valid 256 KiB BAR0 accepted.
    EXPECT_EQ(usb4::ProbeUsb4NhiFromPciDevice(nhi_dev, 0x80000004u, 0x00000001u, 0xFFFC0004u, 0xFFFFFFFFu, &nhi_ops,
                                              &g_nhi_ctrl),
              usb4::Usb4NhiStatus::Ok);
    EXPECT_EQ(usb4::InitUsb4NhiRings(&g_nhi_ctrl, 0x00100000ULL, 0x00101000ULL), usb4::Usb4NhiStatus::Ok);

    // Out-of-range TX consumer index triggers ControllerFault.
    g_nhi_hw.corrupt_tx_cons = true;
    EXPECT_EQ(usb4::PollNhiDoorbellHealth(&g_nhi_ctrl), usb4::Usb4NhiStatus::ControllerFault);
    EXPECT_EQ(g_nhi_ctrl.state, usb4::Usb4NhiState::Faulted);

    // 4. Connection Manager bandwidth overcommit & leak-free hot-unplug + bounded telemetry string.
    g_usb4_mgr.Reset();
    EXPECT_EQ(g_usb4_mgr.AddHostRouter(0x8086u, 0x9A1Bu), usb4::Usb4Status::Ok);
    EXPECT_EQ(g_usb4_mgr.ConfigureAdapter(0ULL, 1u, usb4::AdapterType::Lane, usb4::kLinkBw20GbpsMbps, false),
              usb4::Usb4Status::Ok);
    EXPECT_EQ(g_usb4_mgr.ConfigureAdapter(0ULL, 5u, usb4::AdapterType::PcieDown), usb4::Usb4Status::Ok);
    EXPECT_EQ(g_usb4_mgr.AddDeviceRouter(0x01ULL, 0x1B21u, 0x2421u, 1u, usb4::kLinkBw20GbpsMbps, false),
              usb4::Usb4Status::Ok);
    EXPECT_EQ(g_usb4_mgr.ConfigureAdapter(0x01ULL, 5u, usb4::AdapterType::PcieUp), usb4::Usb4Status::Ok);

    u32 pid = 0u;
    EXPECT_EQ(g_usb4_mgr.CreateTunnel(usb4::TunnelType::Pcie, 0x01ULL, 5u, 5u, 25000u, 1000u, &pid),
              usb4::Usb4Status::BandwidthExceeded);
    EXPECT_EQ(g_usb4_mgr.CreateTunnel(usb4::TunnelType::Pcie, 0x01ULL, 5u, 5u, 12000u, 8000u, &pid),
              usb4::Usb4Status::Ok);
    u32 torn = 0u;
    EXPECT_EQ(g_usb4_mgr.HotUnplugRouter(0x01ULL, &torn), 1u);
    EXPECT_EQ(torn, 1u);
    EXPECT_EQ(g_usb4_mgr.TotalAllocatedHopIds(), 0u);

    usb4::Usb4BusTelemetry tel{};
    usb4::CollectUsb4BusTelemetry(&g_nhi_ctrl, 1u, &g_usb4_mgr, &tel);
    char tiny[8] = {};
    const u32 w_tiny = usb4::FormatUsb4BusTelemetry(tel, tiny, static_cast<u32>(sizeof(tiny)));
    EXPECT_TRUE(w_tiny < sizeof(tiny));
    EXPECT_EQ(tiny[w_tiny], '\0');
    EXPECT_EQ(usb4::FormatUsb4BusTelemetry(tel, tiny, 0u), 0u);
}

} // namespace

int main()
{
    TestKpatchContracts();
    TestVmmContracts();
    TestSdhciContracts();
    TestUsb4Contracts();
    return duetos_host_test::finish_main("driver_fuzz_contracts_wave22");
}
