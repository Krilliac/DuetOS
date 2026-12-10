// SPDX-License-Identifier: MIT
//
// Standalone host tests for Wave 10 Slice 1 (T5-03):
//   - Versioned `DuetosBootInfo` & `DuetosUefiEntryHeader` ABI + validation
//   - 2 MiB-aligned 64 MiB-window KASLR slot math & collision probing
//   - Overflow-safe ELF64 `PT_LOAD` span validation & executable-entry checks
//   - `KaslrSetAppliedSlide` / `KaslrGetKernelSlide` / `KaslrInit` contracts

#ifndef DUETOS_KASLR
#define DUETOS_KASLR 1
#endif

#include "host_test_helper.h"

#include "../../boot/uefi/boot_info.h"
#include "../../boot/uefi/elf_types.h"

#include "core/panic.h"
#include "log/klog.h"
#include "util/random.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <vector>

// Minimal host shims required by kernel/security/kaslr.cpp.
namespace duetos::core
{

namespace
{

u64 g_fake_rng_state = 0x123456789ABCDEF0ULL;
bool g_saw_candidate_log = false;
bool g_saw_log_with_value_in_kaslr_init = false;
bool g_in_kaslr_init = false;

} // namespace

u64 RandomU64()
{
    g_fake_rng_state += 0x9E3779B97F4A7C15ULL;
    u64 z = g_fake_rng_state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

void Log(LogLevel level, const char* subsystem, const char* message, const char* file, u32 line)
{
    (void)level;
    (void)file;
    (void)line;
    if (subsystem != nullptr && message != nullptr && std::strcmp(subsystem, "security/kaslr") == 0 &&
        std::strcmp(message, "KASLR candidate slide computed") == 0)
    {
        g_saw_candidate_log = true;
    }
}

void LogWithValue(LogLevel level, const char* subsystem, const char* message, u64 value, const char* file, u32 line)
{
    (void)level;
    (void)subsystem;
    (void)message;
    (void)value;
    (void)file;
    (void)line;
    if (g_in_kaslr_init)
    {
        g_saw_log_with_value_in_kaslr_init = true;
    }
}

[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem ? subsystem : "?", message ? message : "?");
    std::abort();
}

[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "PANIC %s: %s (0x%llx)\n", subsystem ? subsystem : "?", message ? message : "?",
                 static_cast<unsigned long long>(value));
    std::abort();
}

} // namespace duetos::core

// Compile the real kernel KASLR and direct-map translation TUs into this
// standalone test TU.
#include "../../kernel/mm/page.cpp"
#include "../../kernel/security/kaslr.cpp"

namespace
{

using duetos::boot::DuetosBootInfo;
using duetos::boot::DuetosUefiEntryHeader;
using duetos::boot::KaslrProbeSlotAtAttempt;
using duetos::boot::KaslrSlotToSlide;
using duetos::boot::kDirectMapLimitBytes;
using duetos::boot::kDuetosBootInfoMagic;
using duetos::boot::kDuetosBootInfoVersion;
using duetos::boot::kDuetosUefiBootMagic;
using duetos::boot::kDuetosUefiEntryHeaderMagic;
using duetos::boot::kDuetosUefiEntryHeaderVersion;
using duetos::boot::kKaslrAlignment;
using duetos::boot::kKaslrSlotCount;
using duetos::boot::kKaslrWindowBytes;
using duetos::boot::kKernelLinkedMinPhys;
using duetos::boot::kKernelVirtualBase;
using duetos::boot::kMaxSynthesizedMbInfoBytes;
using duetos::boot::ProbeKaslrSlide;
using duetos::boot::u32;
using duetos::boot::u64;
using duetos::boot::ValidateDuetosBootInfo;
using duetos::boot::ValidateDuetosUefiEntryHeader;

namespace uelf = duetos::boot::uefi::elf;

DuetosBootInfo MakeValidBootInfo()
{
    DuetosBootInfo bi{};
    bi.magic = kDuetosBootInfoMagic;
    bi.version = kDuetosBootInfoVersion;
    bi.size = sizeof(DuetosBootInfo);
    bi.kaslr_slide = 6ULL * kKaslrAlignment; // 12 MiB
    bi.kernel_phys_base = kKernelLinkedMinPhys + bi.kaslr_slide;
    bi.kernel_phys_end = bi.kernel_phys_base + 10ULL * 1024ULL * 1024ULL;
    bi.kernel_blob_phys_base = 0ULL;
    bi.kernel_blob_phys_end = 0ULL;
    bi.kernel_linked_end_phys = 12ULL * 1024ULL * 1024ULL;
    bi.uefi_reserved_base = 0x1DF00000ULL;
    bi.uefi_reserved_end = 0x1DF0E000ULL;
    bi.pml4_phys = 0x1DF00000ULL;
    bi.mb_info_phys = 0x1DF0A000ULL;
    bi.mb_info_size = 512ULL;
    bi.acpi_rsdp_phys = 0x1FFE0000ULL;
    bi.efi_system_table_phys = 0x1FFE1000ULL;
    bi.fb_phys = 0x80000000ULL;
    bi.fb_width = 1024u;
    bi.fb_height = 768u;
    bi.fb_pitch = 4096u;
    bi.fb_bpp = 32u;
    bi.fb_red_pos = 16u;
    bi.fb_red_size = 8u;
    bi.fb_green_pos = 8u;
    bi.fb_green_size = 8u;
    bi.fb_blue_pos = 0u;
    bi.fb_blue_size = 8u;
    bi.fb_present = 1u;
    bi.mmap_total_bytes = 512ULL * 1024ULL * 1024ULL;
    bi.mmap_entry_count = 12u;
    bi.flags = duetos::boot::kBootInfoFlagKaslrApplied | duetos::boot::kBootInfoFlagGopPresent |
               duetos::boot::kBootInfoFlagAcpiRsdpPresent;
    return bi;
}

void TestBootInfoLayoutAndValidation()
{
    EXPECT_EQ(sizeof(DuetosBootInfo), 168u);
    EXPECT_EQ(alignof(DuetosBootInfo), 8u);
    EXPECT_EQ(sizeof(DuetosUefiEntryHeader), 32u);
    EXPECT_NE(kDuetosUefiBootMagic, 0x36D76289u);
    EXPECT_EQ(kKaslrAlignment, 2ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(kKaslrSlotCount, 32ULL);
    EXPECT_EQ(kKaslrWindowBytes, 64ULL * 1024ULL * 1024ULL);

    EXPECT_FALSE(ValidateDuetosBootInfo(nullptr));

    const DuetosBootInfo valid = MakeValidBootInfo();
    EXPECT_TRUE(ValidateDuetosBootInfo(&valid));

    // Slide == 0 is valid (unslid fallback when all 31 slid slots collide).
    {
        DuetosBootInfo b = valid;
        b.kaslr_slide = 0ULL;
        b.kernel_phys_base = kKernelLinkedMinPhys;
        b.kernel_phys_end = kKernelLinkedMinPhys + 8ULL * 1024ULL * 1024ULL;
        EXPECT_TRUE(ValidateDuetosBootInfo(&b));
    }

    // Bad magic / version / truncated size.
    {
        DuetosBootInfo b = valid;
        b.magic ^= 1ULL;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }
    {
        DuetosBootInfo b = valid;
        b.version = kDuetosBootInfoVersion + 1u;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }
    {
        DuetosBootInfo b = valid;
        b.size = sizeof(DuetosBootInfo) - 8u;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }

    // Misaligned & out-of-window KASLR slides.
    {
        DuetosBootInfo b = valid;
        b.kaslr_slide = 4096ULL;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }
    {
        DuetosBootInfo b = valid;
        b.kaslr_slide = kKaslrWindowBytes;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }

    // Invalid kernel physical extents.
    {
        DuetosBootInfo b = valid;
        b.kernel_phys_base = 0x80000ULL;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }
    {
        DuetosBootInfo b = valid;
        b.kernel_phys_end = b.kernel_phys_base;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }
    {
        DuetosBootInfo b = valid;
        b.kernel_phys_end = kDirectMapLimitBytes + 4096ULL;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }

    // Optional blob bounds.
    {
        DuetosBootInfo b = valid;
        b.kernel_blob_phys_base = 0x02C00000ULL;
        b.kernel_blob_phys_end = 0x03600000ULL;
        EXPECT_TRUE(ValidateDuetosBootInfo(&b));
    }
    {
        DuetosBootInfo b = valid;
        b.kernel_blob_phys_base = 0x03600000ULL;
        b.kernel_blob_phys_end = 0x02C00000ULL;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }

    // Misaligned linked-end override window.
    {
        DuetosBootInfo b = valid;
        b.kernel_linked_end_phys = 0x00B00000ULL; // 11 MiB, not 2 MiB-aligned
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }

    // Invalid UEFI reserved / PML4 / synthesized Multiboot2 buffer bounds.
    {
        DuetosBootInfo b = valid;
        b.uefi_reserved_end = b.uefi_reserved_base;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }
    {
        DuetosBootInfo b = valid;
        b.pml4_phys |= 0x100ULL; // not 4 KiB-aligned
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }
    {
        DuetosBootInfo b = valid;
        b.pml4_phys = kDirectMapLimitBytes;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }
    {
        DuetosBootInfo b = valid;
        b.mb_info_size = kMaxSynthesizedMbInfoBytes + 8ULL;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }
    {
        DuetosBootInfo b = valid;
        b.mb_info_phys = kDirectMapLimitBytes - 64ULL;
        b.mb_info_size = 128ULL;
        EXPECT_FALSE(ValidateDuetosBootInfo(&b));
    }

    // Entry header validation.
    DuetosUefiEntryHeader eh{};
    eh.magic = kDuetosUefiEntryHeaderMagic;
    eh.version = kDuetosUefiEntryHeaderVersion;
    eh.header_size = sizeof(DuetosUefiEntryHeader);
    eh.entry_uefi_virt = kKernelVirtualBase + 0x00210000ULL;
    eh.kernel_virt_base = kKernelVirtualBase;
    EXPECT_TRUE(ValidateDuetosUefiEntryHeader(&eh));

    EXPECT_FALSE(ValidateDuetosUefiEntryHeader(nullptr));
    {
        DuetosUefiEntryHeader bad = eh;
        bad.magic = 0ULL;
        EXPECT_FALSE(ValidateDuetosUefiEntryHeader(&bad));
    }
    {
        DuetosUefiEntryHeader bad = eh;
        bad.entry_uefi_virt = 0x00100000ULL; // low half
        EXPECT_FALSE(ValidateDuetosUefiEntryHeader(&bad));
    }
    {
        DuetosUefiEntryHeader bad = eh;
        bad.kernel_virt_base = 0xFFFFFFFF00000000ULL;
        EXPECT_FALSE(ValidateDuetosUefiEntryHeader(&bad));
    }
}

void TestKaslrSlotMathAndCollisionProbing()
{
    // Verify that for multiple entropy seeds, attempts 0..31 form a bijection
    // over all 32 slots, with attempt 31 reserved for unslid fallback slot 0.
    constexpr u64 kSeeds[] = {0ULL, 1ULL, 30ULL, 31ULL, 32ULL, 0xDEADBEEFCAFEBABEULL, ~0ULL};
    for (u64 seed : kSeeds)
    {
        std::array<bool, 32> seen{};
        for (u64 attempt = 0; attempt < kKaslrSlotCount; ++attempt)
        {
            const u64 slot = KaslrProbeSlotAtAttempt(seed, attempt);
            EXPECT_TRUE(slot < kKaslrSlotCount);
            if (attempt < kKaslrSlotCount - 1ULL)
            {
                EXPECT_NE(slot, 0ULL);
            }
            else
            {
                EXPECT_EQ(slot, 0ULL);
            }
            EXPECT_FALSE(seen[static_cast<std::size_t>(slot)]);
            seen[static_cast<std::size_t>(slot)] = true;

            const u64 slide = KaslrSlotToSlide(slot);
            EXPECT_EQ(slide & (kKaslrAlignment - 1ULL), 0ULL);
            EXPECT_TRUE(slide < kKaslrWindowBytes);
        }
        for (bool s : seen)
        {
            EXPECT_TRUE(s);
        }
    }

    // Collision probing: block the first 5 preferred slots and confirm probe
    // lands cleanly on attempt #5's 2 MiB-aligned slot.
    {
        const u64 seed = 0x12345678ULL;
        const u64 span = 10ULL * 1024ULL * 1024ULL;
        std::vector<u64> probed;
        u64 chosen_slide = ~0ULL;

        const bool ok = ProbeKaslrSlide(
            seed, kKernelLinkedMinPhys, span, 512ULL * 1024ULL * 1024ULL,
            [&](u64 cand_base, u64 cand_span) -> bool
            {
                EXPECT_EQ(cand_span, span);
                probed.push_back(cand_base);
                return probed.size() > 5u;
            },
            &chosen_slide);

        EXPECT_TRUE(ok);
        EXPECT_EQ(probed.size(), 6u);
        const u64 expected_slot = KaslrProbeSlotAtAttempt(seed, 5ULL);
        EXPECT_EQ(chosen_slide, KaslrSlotToSlide(expected_slot));
        EXPECT_EQ(chosen_slide & (kKaslrAlignment - 1ULL), 0ULL);
        EXPECT_NE(chosen_slide, 0ULL);
    }

    // Fallback to slot 0 (slide == 0) when every non-zero slot collides.
    {
        u64 chosen_slide = ~0ULL;
        u64 calls = 0ULL;
        const bool ok = ProbeKaslrSlide(
            77ULL, kKernelLinkedMinPhys, 8ULL * 1024ULL * 1024ULL, 512ULL * 1024ULL * 1024ULL,
            [&](u64 cand_base, u64 /*span*/) -> bool
            {
                ++calls;
                return cand_base == kKernelLinkedMinPhys;
            },
            &chosen_slide);

        EXPECT_TRUE(ok);
        EXPECT_EQ(calls, kKaslrSlotCount);
        EXPECT_EQ(chosen_slide, 0ULL);
    }

    // All 32 slots collide -> returns false cleanly.
    {
        u64 chosen_slide = 0xBEEFULL;
        const bool ok = ProbeKaslrSlide(
            99ULL, kKernelLinkedMinPhys, 8ULL * 1024ULL * 1024ULL, 512ULL * 1024ULL * 1024ULL,
            [](u64, u64) -> bool { return false; }, &chosen_slide);
        EXPECT_FALSE(ok);
        EXPECT_EQ(chosen_slide, 0xBEEFULL);
    }

    // Overflow and ceiling rejection.
    {
        u64 chosen_slide = 0ULL;
        EXPECT_FALSE(ProbeKaslrSlide(
            1ULL, kKernelLinkedMinPhys, 0ULL, kDirectMapLimitBytes, [](u64, u64) -> bool { return true; },
            &chosen_slide));
        EXPECT_FALSE(ProbeKaslrSlide(
            1ULL, std::numeric_limits<u64>::max() - 4096ULL, 8192ULL, std::numeric_limits<u64>::max(),
            [](u64, u64) -> bool { return true; }, &chosen_slide));
        EXPECT_FALSE(ProbeKaslrSlide(
            1ULL, kKernelLinkedMinPhys, 16ULL * 1024ULL * 1024ULL, 8ULL * 1024ULL * 1024ULL,
            [](u64, u64) -> bool { return true; }, &chosen_slide));
    }
}

void TestElfLoadSpanAndEntryChecks()
{
    constexpr u64 kMaxAllowed = 512ULL * 1024ULL * 1024ULL;

    // Realistic DuetOS layout: low boot segment + high .text/.rodata + .data/.bss + PT_NOTE.
    uelf::Elf64_Phdr phdrs[4] = {};
    phdrs[0].p_type = uelf::PT_LOAD;
    phdrs[0].p_flags = uelf::PF_R | uelf::PF_W | uelf::PF_X;
    phdrs[0].p_offset = 0x1000ULL;
    phdrs[0].p_vaddr = 0x00100000ULL;
    phdrs[0].p_paddr = 0x00100000ULL;
    phdrs[0].p_filesz = 0x4000ULL;
    phdrs[0].p_memsz = 0x108000ULL; // includes 1 MiB .bss.boot stack

    phdrs[1].p_type = uelf::PT_LOAD;
    phdrs[1].p_flags = uelf::PF_R | uelf::PF_X;
    phdrs[1].p_offset = 0x5000ULL;
    phdrs[1].p_vaddr = kKernelVirtualBase + 0x00208000ULL;
    phdrs[1].p_paddr = 0x00208000ULL;
    phdrs[1].p_filesz = 0x300000ULL;
    phdrs[1].p_memsz = 0x300000ULL;

    phdrs[2].p_type = uelf::PT_LOAD;
    phdrs[2].p_flags = uelf::PF_R | uelf::PF_W;
    phdrs[2].p_offset = 0x305000ULL;
    phdrs[2].p_vaddr = kKernelVirtualBase + 0x00508000ULL;
    phdrs[2].p_paddr = 0x00508000ULL;
    phdrs[2].p_filesz = 0x80000ULL;
    phdrs[2].p_memsz = 0x400000ULL;

    phdrs[3].p_type = uelf::PT_NOTE;
    phdrs[3].p_paddr = 0x99999999ULL;
    phdrs[3].p_memsz = 0x100ULL;

    uelf::ElfLoadSpan span{};
    EXPECT_TRUE(uelf::ComputeElfLoadSpan(phdrs, 4u, kKernelLinkedMinPhys, kMaxAllowed, &span));
    EXPECT_EQ(span.min_paddr, 0x00100000ULL);
    EXPECT_EQ(span.max_paddr, 0x00908000ULL);
    EXPECT_EQ(span.span_bytes, 0x00808000ULL);
    EXPECT_EQ(span.load_segment_count, 3u);

    // Executable entry check.
    EXPECT_TRUE(uelf::ValidateEntryInExecutableSegment(phdrs, 4u, kKernelVirtualBase + 0x00208000ULL));
    EXPECT_TRUE(uelf::ValidateEntryInExecutableSegment(phdrs, 4u, kKernelVirtualBase + 0x00507FFFULL));
    EXPECT_FALSE(uelf::ValidateEntryInExecutableSegment(phdrs, 4u, kKernelVirtualBase + 0x00508000ULL)); // RW data
    EXPECT_FALSE(uelf::ValidateEntryInExecutableSegment(phdrs, 4u, kKernelVirtualBase + 0x00A00000ULL)); // outside

    // Error / hostile cases.
    EXPECT_FALSE(uelf::ComputeElfLoadSpan(nullptr, 4u, kKernelLinkedMinPhys, kMaxAllowed, &span));
    EXPECT_FALSE(uelf::ComputeElfLoadSpan(phdrs, 0u, kKernelLinkedMinPhys, kMaxAllowed, &span));

    // Wrong min_paddr.
    {
        uelf::Elf64_Phdr bad = phdrs[1];
        EXPECT_FALSE(uelf::ComputeElfLoadSpan(&bad, 1u, kKernelLinkedMinPhys, kMaxAllowed, &span));
    }

    // p_filesz > p_memsz.
    {
        uelf::Elf64_Phdr bad = phdrs[0];
        bad.p_filesz = bad.p_memsz + 1ULL;
        EXPECT_FALSE(uelf::ComputeElfLoadSpan(&bad, 1u, kKernelLinkedMinPhys, kMaxAllowed, &span));
    }

    // p_paddr + p_memsz overflow.
    {
        uelf::Elf64_Phdr bad[2] = {phdrs[0], phdrs[1]};
        bad[1].p_paddr = std::numeric_limits<u64>::max() - 0xFFFULL;
        bad[1].p_memsz = 0x2000ULL;
        EXPECT_FALSE(uelf::ComputeElfLoadSpan(bad, 2u, kKernelLinkedMinPhys, std::numeric_limits<u64>::max(), &span));
    }

    // p_vaddr + p_memsz overflow.
    {
        uelf::Elf64_Phdr bad[2] = {phdrs[0], phdrs[1]};
        bad[1].p_vaddr = std::numeric_limits<u64>::max() - 0xFFFULL;
        bad[1].p_memsz = 0x2000ULL;
        EXPECT_FALSE(uelf::ComputeElfLoadSpan(bad, 2u, kKernelLinkedMinPhys, kMaxAllowed, &span));
    }

    // p_offset + p_filesz overflow.
    {
        uelf::Elf64_Phdr bad = phdrs[0];
        bad.p_offset = std::numeric_limits<u64>::max() - 0xFFULL;
        bad.p_filesz = 0x200ULL;
        EXPECT_FALSE(uelf::ComputeElfLoadSpan(&bad, 1u, kKernelLinkedMinPhys, kMaxAllowed, &span));
    }

    // Exceeds max_allowed_paddr.
    {
        uelf::Elf64_Phdr bad[2] = {phdrs[0], phdrs[1]};
        bad[1].p_paddr = kMaxAllowed - 0x1000ULL;
        bad[1].p_memsz = 0x2000ULL;
        EXPECT_FALSE(uelf::ComputeElfLoadSpan(bad, 2u, kKernelLinkedMinPhys, kMaxAllowed, &span));
    }
}

void TestKernelKaslrAppliedSlideContract()
{
    // Default (GRUB / Multiboot2): applied slide is 0.
    EXPECT_EQ(duetos::security::KaslrGetKernelSlide(), 0ULL);

    // Reject misaligned and out-of-range slides without mutating state.
    duetos::security::KaslrSetAppliedSlide(4096ULL);
    EXPECT_EQ(duetos::security::KaslrGetKernelSlide(), 0ULL);

    duetos::security::KaslrSetAppliedSlide(512ULL * kKaslrAlignment); // == 1 GiB (out of range)
    EXPECT_EQ(duetos::security::KaslrGetKernelSlide(), 0ULL);

    // Accept a valid 2 MiB-aligned UEFI slide.
    const u64 applied = 9ULL * kKaslrAlignment; // 18 MiB
    duetos::security::KaslrSetAppliedSlide(applied);
    EXPECT_EQ(duetos::security::KaslrGetKernelSlide(), applied);

    // KaslrInit must preserve the applied UEFI slide, emit the expected
    // non-value log line, and never emit LogWithValue (infoleak contract).
    duetos::core::g_in_kaslr_init = true;
    duetos::security::KaslrInit();
    duetos::core::g_in_kaslr_init = false;

    EXPECT_TRUE(duetos::security::KaslrInitialized());
    EXPECT_EQ(duetos::security::KaslrGetKernelSlide(), applied);
    EXPECT_TRUE(duetos::core::g_saw_candidate_log);
    EXPECT_FALSE(duetos::core::g_saw_log_with_value_in_kaslr_init);

    // Self-test + pointer masking round-trip remain healthy with applied slide set.
    duetos::security::KaslrSelfTest();
    const u64 ptr = kKernelVirtualBase + 0x00234560ULL;
    EXPECT_NE(duetos::security::KaslrMaskPointer(ptr), ptr);
    EXPECT_EQ(duetos::security::KaslrUnmaskPointer(duetos::security::KaslrMaskPointer(ptr)), ptr);

    // Reset to 0 works cleanly (re-verifying GRUB/fallback value).
    duetos::security::KaslrSetAppliedSlide(0ULL);
    EXPECT_EQ(duetos::security::KaslrGetKernelSlide(), 0ULL);
}

void TestVirtToPhysKaslrSlide()
{
    using duetos::mm::kDirectMapBytes;
    using duetos::mm::kKernelVirtualBase;
    using duetos::mm::PhysAddr;
    using duetos::mm::PhysToVirt;
    using duetos::mm::SetKernelPhysSlide;
    using duetos::mm::TryVirtToPhys;
    using duetos::mm::VirtToPhys;

    // 1. Unslid (slide == 0, legacy Multiboot2/GRUB path).
    SetKernelPhysSlide(0ULL, 0ULL, 0ULL);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x8000ULL)), 0x8000ULL);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x100000ULL)), 0x100000ULL);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x00250000ULL)), 0x00250000ULL);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x01000000ULL)), 0x01000000ULL);
    EXPECT_EQ(VirtToPhys(PhysToVirt(0x1DF00000ULL)), 0x1DF00000ULL);

    // 2. Active UEFI physical KASLR slide: linked [1 MiB, 12 MiB) slid by +20 MiB.
    constexpr PhysAddr kLinkedStart = 0x00100000ULL;
    constexpr PhysAddr kLinkedEnd = 0x00C00000ULL;  // 12 MiB
    constexpr u64 kSlide = 10ULL * kKaslrAlignment; // 20 MiB
    SetKernelPhysSlide(kLinkedStart, kLinkedEnd, kSlide);

    // [0, 1 MiB): stays 1:1 (AP trampoline 0x8000, S3 wake 0x9000, EBDA).
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x0ULL)), 0x0ULL);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x8000ULL)), 0x8000ULL);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x9000ULL)), 0x9000ULL);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0xFFFFFULL)), 0xFFFFFULL);

    // [1 MiB, 12 MiB): kernel .text/.rodata/.data/.bss DMA buffers translate +slide.
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x00100000ULL)), 0x00100000ULL + kSlide);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x00208000ULL)), 0x00208000ULL + kSlide);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x00BFFFFFULL)), 0x00BFFFFFULL + kSlide);

    // [12 MiB, 1 GiB): dynamic frames / page tables / uefi_reserved stay 1:1.
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x00C00000ULL)), 0x00C00000ULL);
    EXPECT_EQ(VirtToPhys(PhysToVirt(0x1DF00000ULL)), 0x1DF00000ULL);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + kDirectMapBytes - 1ULL)),
              kDirectMapBytes - 1ULL);

    // 3. Invalid / overflowing SetKernelPhysSlide registrations are rejected
    //    without mutating the active valid slide.
    SetKernelPhysSlide(0x80000ULL, kLinkedEnd, 2ULL * kKaslrAlignment);                      // start < 1 MiB
    SetKernelPhysSlide(kLinkedEnd, kLinkedStart, 2ULL * kKaslrAlignment);                    // end <= start
    SetKernelPhysSlide(kLinkedStart, kDirectMapBytes + 4096ULL, 2ULL * kKaslrAlignment);     // end > 1 GiB
    SetKernelPhysSlide(kLinkedStart, kLinkedEnd, kDirectMapBytes);                           // slide >= 1 GiB
    SetKernelPhysSlide(kLinkedStart, kDirectMapBytes - 0x100000ULL, 2ULL * kKaslrAlignment); // end + slide > 1 GiB
    // Active slide must remain kSlide.
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x00208000ULL)), 0x00208000ULL + kSlide);

    // 4. TryVirtToPhys out-of-range & null-out rejection.
    PhysAddr out = 0xDEADBEEFULL;
    EXPECT_FALSE(TryVirtToPhys(kKernelVirtualBase + 0x208000ULL, nullptr));
    EXPECT_FALSE(TryVirtToPhys(0ULL, &out));
    EXPECT_FALSE(TryVirtToPhys(0x00100000ULL, &out));
    EXPECT_FALSE(TryVirtToPhys(kKernelVirtualBase - 1ULL, &out));
    EXPECT_FALSE(TryVirtToPhys(kKernelVirtualBase + kDirectMapBytes, &out));
    EXPECT_FALSE(TryVirtToPhys(std::numeric_limits<u64>::max(), &out));
    EXPECT_EQ(out, 0xDEADBEEFULL);

    EXPECT_TRUE(TryVirtToPhys(kKernelVirtualBase + 0x00208000ULL, &out));
    EXPECT_EQ(out, 0x00208000ULL + kSlide);

    // 5. Clearing back to slide == 0 restores 1:1 mapping.
    SetKernelPhysSlide(0ULL, 0ULL, 0ULL);
    EXPECT_EQ(VirtToPhys(reinterpret_cast<const void*>(kKernelVirtualBase + 0x00208000ULL)), 0x00208000ULL);
}

} // namespace

int main()
{
    TestBootInfoLayoutAndValidation();
    TestKaslrSlotMathAndCollisionProbing();
    TestElfLoadSpanAndEntryChecks();
    TestKernelKaslrAppliedSlideContract();
    TestVirtToPhysKaslrSlide();
    return ::duetos_host_test::finish_main("test_uefi_kaslr");
}
