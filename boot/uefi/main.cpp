/*
 * DuetOS — UEFI boot loader (Phase A + B.1 + B.2 + B.3).
 *
 * Loads `\duetos-kernel.elf` (with `\boot\duetos-kernel.elf` fallback) from the
 * boot ESP, picks a random 2 MiB-aligned physical KASLR slide within a 64 MiB
 * window (CPUID-gated RDRAND mixed with RDTSC), loads every PT_LOAD segment,
 * locates `entry_uefi` via the magic-tagged `DuetosUefiEntryHeader`, captures
 * GOP framebuffer + ACPI RSDP, builds 4-level page tables (0..4 GiB identity +
 * >4 GiB GOP aperture + slid higher-half kernel), synthesizes a Multiboot2 info
 * buffer + versioned `DuetosBootInfo`, exits UEFI Boot Services with a bounded
 * retry loop, switches CR3, and jumps to `entry_uefi(boot_info_phys)` using
 * the SysV x86_64 ABI.
 *
 * Build target: PE32+ with Subsystem=10 (EFI Application), Microsoft x64 ABI,
 * `-nostdinc -nostdlib -fno-builtin`.
 */

#include "boot_info.h"
#include "efi_types.h"
#include "elf_types.h"

// Freestanding memset/memcpy shims so `-O2` can never link-fail on
// compiler-emitted block ops. Volatile stores prevent self-recursion.
extern "C" void* memset(void* dst, int val, duetos::boot::uefi::UINTN n)
{
    auto* p = static_cast<volatile duetos::boot::uefi::UINT8*>(dst);
    const auto b = static_cast<duetos::boot::uefi::UINT8>(val);
    for (duetos::boot::uefi::UINTN i = 0; i < n; ++i)
    {
        p[i] = b;
    }
    return dst;
}

extern "C" void* memcpy(void* dst, const void* src, duetos::boot::uefi::UINTN n)
{
    auto* d = static_cast<volatile duetos::boot::uefi::UINT8*>(dst);
    const auto* s = static_cast<const duetos::boot::uefi::UINT8*>(src);
    for (duetos::boot::uefi::UINTN i = 0; i < n; ++i)
    {
        d[i] = s[i];
    }
    return dst;
}

namespace duetos::boot::uefi
{

namespace
{

constexpr UINT64 kPageSize = 4096ULL;
constexpr UINT64 kTwoMiB = 2ULL * 1024ULL * 1024ULL;
constexpr UINT64 kOneGiB = 1024ULL * 1024ULL * 1024ULL;
constexpr UINT64 kKernelMaxAllowedPaddr = 512ULL * 1024ULL * 1024ULL;
constexpr UINT64 kKaslrPhysCeiling = kOneGiB - (16ULL * 1024ULL * 1024ULL);
constexpr UINT16 kMaxProgramHeaders = 64u;
constexpr UINTN kStaticMmapBufBytes = 32768u;

// Multiboot2 tag & mmap constants (matching kernel/mm/multiboot2.h).
constexpr UINT32 kMbTagEnd = 0u;
constexpr UINT32 kMbTagCmdline = 1u;
constexpr UINT32 kMbTagMmap = 6u;
constexpr UINT32 kMbTagFramebuffer = 8u;
constexpr UINT32 kMbTagEfi64SystemTable = 12u;
constexpr UINT32 kMbTagAcpiOld = 14u;
constexpr UINT32 kMbTagAcpiNew = 15u;

constexpr UINT32 kMbMmapAvailable = 1u;
constexpr UINT32 kMbMmapReserved = 2u;
constexpr UINT32 kMbMmapAcpiReclaimable = 3u;
constexpr UINT32 kMbMmapAcpiNvs = 4u;
constexpr UINT32 kMbMmapBadRam = 5u;

constexpr UINT8 kMbFramebufferRgb = 1u;

// Page table entry flags.
constexpr UINT64 kPtePresent = 1ULL << 0;
constexpr UINT64 kPteWritable = 1ULL << 1;
constexpr UINT64 kPteCacheDisable = 1ULL << 4;
constexpr UINT64 kPtePs = 1ULL << 7;

// Persistent reserved block layout (18 pages = 72 KiB):
//   page 0       : PML4
//   page 1       : identity PDPT (0..4 GiB + optional >4 GiB GOP PDs in PML4[0])
//   pages 2..5   : identity PDs [0..3] (2 MiB PS pages covering 0..4 GiB)
//   page 6       : higher-half PDPT (PML4[511])
//   page 7       : higher-half PD (PDPT[510], covers 0xFFFFFFFF80000000..+1 GiB)
//   page 8       : higher-half PT0 (PD[0], 4 KiB pages for [0..2 MiB))
//   page 9       : DuetosBootInfo
//   pages 10..13 : synthesized Multiboot2 info buffer (16 KiB)
//   pages 14..15 : optional >512 GiB GOP identity PDPTs [0..1]
//   pages 16..17 : optional >4 GiB GOP identity PDs [0..1] (2 MiB PS pages)
constexpr UINTN kReservedPages = 18u;
constexpr UINTN kPageIdxPml4 = 0u;
constexpr UINTN kPageIdxIdPdpt = 1u;
constexpr UINTN kPageIdxIdPd0 = 2u;
constexpr UINTN kPageIdxHhPdpt = 6u;
constexpr UINTN kPageIdxHhPd = 7u;
constexpr UINTN kPageIdxHhPt0 = 8u;
constexpr UINTN kPageIdxBootInfo = 9u;
constexpr UINTN kPageIdxMbInfo = 10u;
constexpr UINTN kPageIdxGopPdpt0 = 14u;
constexpr UINTN kPageIdxGopPd0 = 16u;

const CHAR16 kBanner[] = u"DuetOS UEFI loader v0 (Phase B: ELF + KASLR + direct handoff)\r\n";
constexpr CHAR16 kKernelPath[] = u"\\duetos-kernel.elf";
constexpr CHAR16 kKernelFallbackPath[] = u"\\boot\\duetos-kernel.elf";
constexpr char kDefaultCmdline[] = "boot=tty";

// Static loader scratch buffers (keep stack frames well below 4 KiB).
elf::Elf64_Phdr g_phdrs[kMaxProgramHeaders];
UINT8 g_static_mmap_buf[kStaticMmapBufBytes];
char g_cmdline_buf[kMaxUefiCmdlineBytes];

struct GopInfo
{
    bool present;
    bool above_4gib;
    bool mode_switched;
    UINT64 phys;
    UINT32 width;
    UINT32 height;
    UINT32 pitch;
    UINT8 bpp;
    UINT8 red_pos;
    UINT8 red_size;
    UINT8 green_pos;
    UINT8 green_size;
    UINT8 blue_pos;
    UINT8 blue_size;
    UINT8 format_tag;
    GopAperturePlan aperture;
};

struct AcpiRsdpInfo
{
    bool present;
    bool is_v2;
    UINT64 phys;
    UINT32 copy_len; // 20 (v1) or 36 (v2)
    UINT8 bytes[36];
};

struct MemoryMapBuffer
{
    UINT8* data;
    UINTN capacity;
    UINTN map_size;
    UINTN map_key;
    UINTN desc_size;
    UINT32 desc_version;
};

[[noreturn]] void Halt()
{
    for (;;)
    {
        __asm__ volatile("cli; hlt");
    }
}

inline void OutB(UINT16 port, UINT8 value)
{
    __asm__ volatile("outb %0, %1" : : "a"(value), "Nd"(port));
}

inline UINT8 InB(UINT16 port)
{
    UINT8 v = 0;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}

void Com1Write(const char* ascii)
{
    constexpr UINT16 kCom1Base = 0x3F8;
    constexpr UINT16 kCom1Lsr = kCom1Base + 5;
    constexpr UINT8 kLsrThrEmpty = 1u << 5;
    while (*ascii != '\0')
    {
        while ((InB(kCom1Lsr) & kLsrThrEmpty) == 0)
        {
            __asm__ volatile("pause");
        }
        OutB(kCom1Base, static_cast<UINT8>(*ascii));
        ++ascii;
    }
}

void Com1WriteHex(UINT64 value)
{
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i)
    {
        const UINT8 nibble = static_cast<UINT8>((value >> ((15 - i) * 4)) & 0xFu);
        buf[2 + i] = (nibble < 10) ? static_cast<char>('0' + nibble) : static_cast<char>('A' + nibble - 10);
    }
    buf[18] = '\0';
    Com1Write(buf);
}

inline UINT64 AlignUp(UINT64 v, UINT64 align)
{
    return (v + align - 1ULL) & ~(align - 1ULL);
}

inline void ZeroMem(void* dst, UINTN bytes)
{
    auto* p = static_cast<volatile UINT8*>(dst);
    for (UINTN i = 0; i < bytes; ++i)
    {
        p[i] = 0;
    }
}

inline void CopyMem(void* dst, const void* src, UINTN bytes)
{
    auto* d = static_cast<volatile UINT8*>(dst);
    const auto* s = static_cast<const UINT8*>(src);
    for (UINTN i = 0; i < bytes; ++i)
    {
        d[i] = s[i];
    }
}

bool GuidEquals(const EFI_GUID& a, const EFI_GUID& b)
{
    if (a.Data1 != b.Data1 || a.Data2 != b.Data2 || a.Data3 != b.Data3)
    {
        return false;
    }
    for (int i = 0; i < 8; ++i)
    {
        if (a.Data4[i] != b.Data4[i])
        {
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------
// Entropy for 2 MiB-aligned KASLR slide: CPUID-gated RDRAND mixed
// with RDTSC through a SplitMix64 finalizer.
// ---------------------------------------------------------------

bool CpuHasRdrand()
{
    UINT32 eax = 0;
    UINT32 ebx = 0;
    UINT32 ecx = 0;
    UINT32 edx = 0;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0u), "c"(0u));
    if (eax < 1u)
    {
        return false;
    }
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1u), "c"(0u));
    return (ecx & (1u << 30)) != 0u;
}

bool TryRdrand64(UINT64* out)
{
    for (int attempt = 0; attempt < 10; ++attempt)
    {
        UINT64 val = 0;
        UINT8 ok = 0;
        __asm__ volatile("rdrand %0; setc %1" : "=r"(val), "=qm"(ok) : : "cc");
        if (ok != 0u)
        {
            *out = val;
            return true;
        }
    }
    return false;
}

UINT64 ReadTsc()
{
    UINT32 lo = 0;
    UINT32 hi = 0;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return (static_cast<UINT64>(hi) << 32) | static_cast<UINT64>(lo);
}

UINT64 SplitMix64(UINT64 x)
{
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

UINT64 GatherKaslrEntropy(bool* rdrand_used)
{
    UINT64 seed = ReadTsc();
    bool used_hw = false;
    if (CpuHasRdrand())
    {
        UINT64 hw = 0;
        if (TryRdrand64(&hw))
        {
            seed ^= hw;
            used_hw = true;
        }
    }
    seed = SplitMix64(seed ^ (ReadTsc() << 17));
    if (rdrand_used != nullptr)
    {
        *rdrand_used = used_hw;
    }
    return seed;
}

// ---------------------------------------------------------------
// UEFI file helpers.
// ---------------------------------------------------------------

bool ReadExact(EFI_FILE_PROTOCOL* file, UINT64 offset, void* dst, UINT64 size)
{
    if (size == 0ULL)
    {
        return true;
    }
    EFI_STATUS s = file->SetPosition(file, offset);
    if (s != EFI_SUCCESS)
    {
        return false;
    }
    auto* out = static_cast<UINT8*>(dst);
    UINT64 remaining = size;
    while (remaining > 0ULL)
    {
        UINTN chunk = static_cast<UINTN>(remaining);
        s = file->Read(file, &chunk, out);
        if (s != EFI_SUCCESS || chunk == 0u)
        {
            return false;
        }
        out += chunk;
        remaining -= chunk;
    }
    return true;
}

// ---------------------------------------------------------------
// Memory map sizing & scanning helpers.
// ---------------------------------------------------------------

bool FetchMemoryMap(EFI_BOOT_SERVICES* bs, MemoryMapBuffer* mm, bool allow_alloc)
{
    if (mm->data == nullptr)
    {
        mm->data = g_static_mmap_buf;
        mm->capacity = sizeof(g_static_mmap_buf);
    }

    UINTN map_size = mm->capacity;
    UINTN map_key = 0;
    UINTN desc_size = 0;
    UINT32 desc_ver = 0;
    EFI_STATUS s = bs->GetMemoryMap(&map_size, reinterpret_cast<EFI_MEMORY_DESCRIPTOR*>(mm->data), &map_key, &desc_size,
                                    &desc_ver);
    if (s == EFI_BUFFER_TOO_SMALL && allow_alloc)
    {
        // Add generous headroom because AllocatePool itself can split a region.
        const UINTN needed = map_size + (desc_size > 0u ? desc_size * 8u : 1024u);
        void* grown = nullptr;
        if (bs->AllocatePool(EfiLoaderData, needed, &grown) != EFI_SUCCESS || grown == nullptr)
        {
            return false;
        }
        mm->data = static_cast<UINT8*>(grown);
        mm->capacity = needed;
        map_size = mm->capacity;
        s = bs->GetMemoryMap(&map_size, reinterpret_cast<EFI_MEMORY_DESCRIPTOR*>(mm->data), &map_key, &desc_size,
                             &desc_ver);
    }

    if (s != EFI_SUCCESS || desc_size < sizeof(EFI_MEMORY_DESCRIPTOR) || map_size < desc_size)
    {
        return false;
    }

    mm->map_size = map_size;
    mm->map_key = map_key;
    mm->desc_size = desc_size;
    mm->desc_version = desc_ver;
    return true;
}

bool IsRangeConventional(const MemoryMapBuffer& mm, UINT64 base, UINT64 len)
{
    if (len == 0ULL || len > (~0ULL - base))
    {
        return false;
    }
    const UINT64 target_end = base + len;
    UINT64 covered_until = base;

    for (UINTN off = 0; off + mm.desc_size <= mm.map_size; off += mm.desc_size)
    {
        const auto* d = reinterpret_cast<const EFI_MEMORY_DESCRIPTOR*>(mm.data + off);
        if (d->Type != EfiConventionalMemory || d->NumberOfPages == 0ULL)
        {
            continue;
        }
        const UINT64 d_start = d->PhysicalStart;
        const UINT64 d_bytes = d->NumberOfPages * kPageSize;
        if (d_bytes / kPageSize != d->NumberOfPages || d_bytes > (~0ULL - d_start))
        {
            continue;
        }
        const UINT64 d_end = d_start + d_bytes;
        if (d_start <= covered_until && d_end > covered_until)
        {
            covered_until = d_end;
            if (covered_until >= target_end)
            {
                return true;
            }
        }
    }
    return false;
}

// Allocate `pages` of EfiLoaderData strictly in [min_addr, max_addr_excl).
bool AllocateReservedBlock(EFI_BOOT_SERVICES* bs, UINTN pages, UINT64 min_addr, UINT64 max_addr_excl, UINT64* out_phys)
{
    const UINT64 bytes = static_cast<UINT64>(pages) * kPageSize;

    // Fast path: AllocateMaxAddress picks the highest free span below 1 GiB.
    EFI_PHYSICAL_ADDRESS addr = max_addr_excl - 1ULL;
    if (bs->AllocatePages(AllocateMaxAddress, EfiLoaderData, pages, &addr) == EFI_SUCCESS)
    {
        if (addr >= min_addr && addr + bytes <= max_addr_excl)
        {
            *out_phys = addr;
            return true;
        }
        (void)bs->FreePages(addr, pages);
    }

    // Fallback: scan GetMemoryMap for a conventional region in [min_addr, max_addr_excl).
    MemoryMapBuffer mm{};
    if (!FetchMemoryMap(bs, &mm, /*allow_alloc=*/true))
    {
        return false;
    }

    for (UINTN off = 0; off + mm.desc_size <= mm.map_size; off += mm.desc_size)
    {
        const auto* d = reinterpret_cast<const EFI_MEMORY_DESCRIPTOR*>(mm.data + off);
        if (d->Type != EfiConventionalMemory || d->NumberOfPages == 0ULL)
        {
            continue;
        }
        const UINT64 d_start = d->PhysicalStart;
        const UINT64 d_bytes = d->NumberOfPages * kPageSize;
        if (d_bytes / kPageSize != d->NumberOfPages || d_bytes > (~0ULL - d_start))
        {
            continue;
        }
        UINT64 lo = d_start < min_addr ? min_addr : d_start;
        lo = AlignUp(lo, kPageSize);
        UINT64 hi = d_start + d_bytes;
        if (hi > max_addr_excl)
        {
            hi = max_addr_excl;
        }
        if (hi > lo && hi - lo >= bytes)
        {
            EFI_PHYSICAL_ADDRESS cand = (hi - bytes) & ~(kPageSize - 1ULL);
            if (cand >= lo && bs->AllocatePages(AllocateAddress, EfiLoaderData, pages, &cand) == EFI_SUCCESS)
            {
                *out_phys = cand;
                return true;
            }
        }
    }
    return false;
}

// ---------------------------------------------------------------
// GOP framebuffer & ACPI RSDP discovery.
// ---------------------------------------------------------------

using EFI_GOP_QUERY_MODE = EFI_STATUS (*)(EFI_GRAPHICS_OUTPUT_PROTOCOL* self, UINT32 mode_number, UINTN* size_of_info,
                                          EFI_GRAPHICS_OUTPUT_MODE_INFORMATION** info);
using EFI_GOP_SET_MODE = EFI_STATUS (*)(EFI_GRAPHICS_OUTPUT_PROTOCOL* self, UINT32 mode_number);

bool TryExtractCurrentGopMode(const EFI_GRAPHICS_OUTPUT_PROTOCOL* gop, GopInfo* out)
{
    GopInfo cand{};
    if (gop == nullptr || gop->Mode == nullptr || gop->Mode->Info == nullptr)
    {
        return false;
    }

    const EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* mode_info = gop->Mode->Info;
    if (gop->Mode->FrameBufferBase == 0ULL || mode_info->HorizontalResolution == 0u ||
        mode_info->VerticalResolution == 0u || mode_info->PixelsPerScanLine < mode_info->HorizontalResolution)
    {
        return false;
    }

    UINT64 min_32bpp_bytes = 0ULL;
    if (mode_info->PixelsPerScanLine <= (0xFFFFFFFFu / 4u))
    {
        const UINT64 pitch32 = static_cast<UINT64>(mode_info->PixelsPerScanLine) * 4ULL;
        const UINT64 h64 = static_cast<UINT64>(mode_info->VerticalResolution);
        if (pitch32 <= (~0ULL / h64))
        {
            min_32bpp_bytes = pitch32 * h64;
        }
    }

    const GopPixelLayout layout = ClassifyGopPixelFormat(
        static_cast<UINT32>(mode_info->PixelFormat), mode_info->PixelInformation.RedMask,
        mode_info->PixelInformation.GreenMask, mode_info->PixelInformation.BlueMask,
        mode_info->PixelInformation.ReservedMask, static_cast<UINT64>(gop->Mode->FrameBufferSize), min_32bpp_bytes);
    if (!layout.valid)
    {
        return false;
    }

    const UINT32 bytes_per_pixel = static_cast<UINT32>(layout.bpp / 8u);
    if (bytes_per_pixel == 0u || mode_info->PixelsPerScanLine > (0xFFFFFFFFu / bytes_per_pixel))
    {
        return false;
    }
    const UINT32 pitch = mode_info->PixelsPerScanLine * bytes_per_pixel;
    const GopAperturePlan aperture = ComputeGopAperturePlan(gop->Mode->FrameBufferBase, mode_info->HorizontalResolution,
                                                            mode_info->VerticalResolution, pitch, layout.bpp,
                                                            static_cast<UINT64>(gop->Mode->FrameBufferSize));
    if (!aperture.valid)
    {
        return false;
    }

    cand.present = true;
    cand.above_4gib = aperture.above_4gib;
    cand.phys = gop->Mode->FrameBufferBase;
    cand.width = mode_info->HorizontalResolution;
    cand.height = mode_info->VerticalResolution;
    cand.pitch = pitch;
    cand.bpp = layout.bpp;
    cand.red_pos = layout.red_pos;
    cand.red_size = layout.red_size;
    cand.green_pos = layout.green_pos;
    cand.green_size = layout.green_size;
    cand.blue_pos = layout.blue_pos;
    cand.blue_size = layout.blue_size;
    cand.format_tag = layout.format_tag;
    cand.aperture = aperture;
    *out = cand;
    return true;
}

GopInfo ProbeGop(EFI_BOOT_SERVICES* bs)
{
    GopInfo info{};
    if (bs->LocateProtocol == nullptr)
    {
        return info;
    }

    EFI_GRAPHICS_OUTPUT_PROTOCOL* gop = nullptr;
    EFI_GUID gop_guid = kEfiGraphicsOutputProtocolGuid;
    if (bs->LocateProtocol(&gop_guid, nullptr, reinterpret_cast<void**>(&gop)) != EFI_SUCCESS || gop == nullptr ||
        gop->Mode == nullptr)
    {
        return info;
    }

    const bool cur_ok = TryExtractCurrentGopMode(gop, &info);
    const bool cur_preferred =
        cur_ok && info.bpp == 32u && info.width <= kGopPreferredMaxWidth && info.height <= kGopPreferredMaxHeight;
    if (cur_preferred)
    {
        return info;
    }

    // Current mode is PixelBltOnly, invalid, non-32bpp, or above preferred 4K:
    // inspect firmware GOP mode list via QueryMode and switch to the best linear
    // 32-bpp mode (preferring native <= 3840x2160).
    if (gop->QueryMode == nullptr || gop->SetMode == nullptr || gop->Mode->MaxMode == 0u)
    {
        return info;
    }

    auto query_mode = reinterpret_cast<EFI_GOP_QUERY_MODE>(gop->QueryMode);
    auto set_mode = reinterpret_cast<EFI_GOP_SET_MODE>(gop->SetMode);
    const UINT32 mode_limit = gop->Mode->MaxMode > 128u ? 128u : gop->Mode->MaxMode;

    UINT32 best_mode = 0u;
    UINT64 best_score = 0ULL;
    bool found_candidate = false;

    for (UINT32 m = 0u; m < mode_limit; ++m)
    {
        UINTN info_size = 0u;
        EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* qinfo = nullptr;
        if (query_mode(gop, m, &info_size, &qinfo) != EFI_SUCCESS || qinfo == nullptr)
        {
            continue;
        }
        if (info_size >= sizeof(EFI_GRAPHICS_OUTPUT_MODE_INFORMATION))
        {
            const UINT64 score =
                ScoreGopModeCandidate(qinfo->HorizontalResolution, qinfo->VerticalResolution, qinfo->PixelsPerScanLine,
                                      static_cast<UINT32>(qinfo->PixelFormat), qinfo->PixelInformation.RedMask,
                                      qinfo->PixelInformation.GreenMask, qinfo->PixelInformation.BlueMask,
                                      qinfo->PixelInformation.ReservedMask);
            if (score > best_score)
            {
                best_score = score;
                best_mode = m;
                found_candidate = true;
            }
        }
        if (bs->FreePool != nullptr)
        {
            (void)bs->FreePool(qinfo);
        }
    }

    if (found_candidate && set_mode(gop, best_mode) == EFI_SUCCESS)
    {
        GopInfo switched{};
        if (TryExtractCurrentGopMode(gop, &switched))
        {
            switched.mode_switched = true;
            return switched;
        }
    }
    return info;
}

bool ValidateRsdpBytes(const UINT8* raw, AcpiRsdpInfo* out)
{
    constexpr char kSig[8] = {'R', 'S', 'D', ' ', 'P', 'T', 'R', ' '};
    for (int i = 0; i < 8; ++i)
    {
        if (raw[i] != static_cast<UINT8>(kSig[i]))
        {
            return false;
        }
    }

    // ACPI 1.0 checksum covers first 20 bytes.
    UINT8 sum = 0u;
    for (UINT32 i = 0; i < 20u; ++i)
    {
        sum = static_cast<UINT8>(sum + raw[i]);
    }
    if (sum != 0u)
    {
        return false;
    }

    const UINT8 revision = raw[15];
    if (revision >= 2u)
    {
        const UINT32 len = static_cast<UINT32>(raw[20]) | (static_cast<UINT32>(raw[21]) << 8) |
                           (static_cast<UINT32>(raw[22]) << 16) | (static_cast<UINT32>(raw[23]) << 24);
        if (len < 36u || len > 256u)
        {
            return false;
        }
        UINT8 ext_sum = 0u;
        for (UINT32 i = 0; i < len; ++i)
        {
            ext_sum = static_cast<UINT8>(ext_sum + raw[i]);
        }
        if (ext_sum != 0u)
        {
            return false;
        }
        out->is_v2 = true;
        out->copy_len = 36u;
        CopyMem(out->bytes, raw, 36u);
    }
    else
    {
        out->is_v2 = false;
        out->copy_len = 20u;
        CopyMem(out->bytes, raw, 20u);
    }
    out->present = true;
    out->phys = reinterpret_cast<UINT64>(raw);
    return true;
}

AcpiRsdpInfo ProbeAcpiRsdp(EFI_SYSTEM_TABLE* st)
{
    AcpiRsdpInfo result{};
    if (st->ConfigurationTable == nullptr || st->NumberOfTableEntries == 0u)
    {
        return result;
    }

    const void* acpi20 = nullptr;
    const void* acpi10 = nullptr;
    const UINTN count = st->NumberOfTableEntries > 256u ? 256u : st->NumberOfTableEntries;

    for (UINTN i = 0; i < count; ++i)
    {
        const EFI_CONFIGURATION_TABLE& entry = st->ConfigurationTable[i];
        if (entry.VendorTable == nullptr)
        {
            continue;
        }
        if (GuidEquals(entry.VendorGuid, kEfiAcpi20TableGuid))
        {
            acpi20 = entry.VendorTable;
        }
        else if (GuidEquals(entry.VendorGuid, kEfiAcpiTableGuid))
        {
            acpi10 = entry.VendorTable;
        }
    }

    if (acpi20 != nullptr && ValidateRsdpBytes(static_cast<const UINT8*>(acpi20), &result))
    {
        return result;
    }
    if (acpi10 != nullptr && ValidateRsdpBytes(static_cast<const UINT8*>(acpi10), &result))
    {
        return result;
    }
    return result;
}

// ---------------------------------------------------------------
// Read-only UEFI S3 FACS & low-1 MiB waking-vector readiness probe.
// Inspects RSDP -> XSDT/RSDT -> FADT -> FACS with strict length &
// checksum verification and scans the UEFI memory map for a safe
// < 0xA0000 4 KiB wake page (preferring 0x9000) without mutating
// firmware tables or DuetosBootInfo ABI layout.
// ---------------------------------------------------------------

constexpr UINT32 kAcpiMaxProbeTableBytes = 16u * 1024u * 1024u;
constexpr UINT64 kAcpiMaxProbePhysAddr = 1ULL << 48;
constexpr UINT64 kUefiWakePreferredPage = 0x9000ULL;
constexpr UINT64 kUefiWakeMinPage = 0x9000ULL;
constexpr UINT64 kUefiWakeLowCeiling = 0xA0000ULL;

struct UefiS3ProbeInfo
{
    bool fadt_found;
    bool facs_found;
    bool facs_in_nvs;
    bool facs_supports_64bit;
    bool facs_stale_vec32;
    bool facs_stale_xvec64;
    bool fadt_s0ix_capable;
    bool fadt_hw_reduced;
    bool wake_page_found;
    bool conv_wake_page_found;
    bool pref_0x9000_reclaimable;
    UINT8 facs_version;
    UINT32 facs_length;
    UINT32 facs_flags;
    UINT32 facs_hw_sig;
    UINT32 wake_page_mem_type;
    UINT32 sub1m_conv_wake_pages;
    UINT64 fadt_phys;
    UINT64 facs_phys;
    UINT64 wake_page_phys;
    UINT64 conv_wake_page_phys;
};

UINT32 ReadLe32(const UINT8* p)
{
    return static_cast<UINT32>(p[0]) | (static_cast<UINT32>(p[1]) << 8u) | (static_cast<UINT32>(p[2]) << 16u) |
           (static_cast<UINT32>(p[3]) << 24u);
}

UINT64 ReadLe64(const UINT8* p)
{
    return static_cast<UINT64>(ReadLe32(p)) | (static_cast<UINT64>(ReadLe32(p + 4u)) << 32u);
}

bool AcpiProbeRangeValid(UINT64 addr, UINT64 len)
{
    return addr != 0ULL && len > 0ULL && addr < kAcpiMaxProbePhysAddr && len <= (kAcpiMaxProbePhysAddr - addr);
}

bool VerifyAcpiSdtReadOnly(UINT64 phys, const char* sig4, UINT32 min_len, UINT32* out_len)
{
    if (sig4 == nullptr || out_len == nullptr || !AcpiProbeRangeValid(phys, 36ULL))
    {
        return false;
    }
    const auto* raw = reinterpret_cast<const UINT8*>(phys);
    for (UINT32 i = 0u; i < 4u; ++i)
    {
        if (raw[i] != static_cast<UINT8>(sig4[i]))
        {
            return false;
        }
    }
    const UINT32 len = ReadLe32(raw + 4u);
    if (len < 36u || len < min_len || len > kAcpiMaxProbeTableBytes || !AcpiProbeRangeValid(phys, len))
    {
        return false;
    }
    UINT8 sum = 0u;
    for (UINT32 i = 0u; i < len; ++i)
    {
        sum = static_cast<UINT8>(sum + raw[i]);
    }
    if (sum != 0u)
    {
        return false;
    }
    *out_len = len;
    return true;
}

bool FindFadtFromRsdp(const AcpiRsdpInfo& acpi, UINT64* out_fadt_phys, UINT32* out_fadt_len)
{
    if (!acpi.present)
    {
        return false;
    }
    constexpr UINT32 kMaxSdtEntries = 256u;
    if (acpi.is_v2 && acpi.copy_len >= 36u)
    {
        const UINT64 xsdt_phys = ReadLe64(acpi.bytes + 24u);
        UINT32 xsdt_len = 0u;
        if (VerifyAcpiSdtReadOnly(xsdt_phys, "XSDT", 36u, &xsdt_len))
        {
            const auto* xsdt = reinterpret_cast<const UINT8*>(xsdt_phys);
            UINT32 count = (xsdt_len - 36u) / 8u;
            if (count > kMaxSdtEntries)
            {
                count = kMaxSdtEntries;
            }
            for (UINT32 i = 0u; i < count; ++i)
            {
                const UINT64 entry_phys = ReadLe64(xsdt + 36u + static_cast<UINTN>(i) * 8u);
                UINT32 fadt_len = 0u;
                if (VerifyAcpiSdtReadOnly(entry_phys, "FACP", 44u, &fadt_len))
                {
                    *out_fadt_phys = entry_phys;
                    *out_fadt_len = fadt_len;
                    return true;
                }
            }
        }
    }

    const UINT64 rsdt_phys = static_cast<UINT64>(ReadLe32(acpi.bytes + 16u));
    UINT32 rsdt_len = 0u;
    if (VerifyAcpiSdtReadOnly(rsdt_phys, "RSDT", 36u, &rsdt_len))
    {
        const auto* rsdt = reinterpret_cast<const UINT8*>(rsdt_phys);
        UINT32 count = (rsdt_len - 36u) / 4u;
        if (count > kMaxSdtEntries)
        {
            count = kMaxSdtEntries;
        }
        for (UINT32 i = 0u; i < count; ++i)
        {
            const UINT64 entry_phys = static_cast<UINT64>(ReadLe32(rsdt + 36u + static_cast<UINTN>(i) * 4u));
            UINT32 fadt_len = 0u;
            if (VerifyAcpiSdtReadOnly(entry_phys, "FACP", 44u, &fadt_len))
            {
                *out_fadt_phys = entry_phys;
                *out_fadt_len = fadt_len;
                return true;
            }
        }
    }
    return false;
}

const char* WakeMemTypeLabel(UINT32 efi_type, bool found)
{
    if (!found)
    {
        return "none";
    }
    switch (efi_type)
    {
    case EfiConventionalMemory:
        return "conv";
    case EfiBootServicesCode:
    case EfiBootServicesData:
        return "bs-reclaim";
    case EfiACPIMemoryNVS:
        return "nvs";
    case EfiReservedMemoryType:
        return "reserved";
    default:
        return "other";
    }
}

bool IsRangeAcpiNvsOrReserved(const MemoryMapBuffer& mm, UINT64 base, UINT64 len)
{
    if (len == 0ULL || len > (~0ULL - base))
    {
        return false;
    }
    const UINT64 target_end = base + len;
    UINT64 covered_until = base;

    // The UEFI map is not guaranteed sorted by PhysicalStart, so a single
    // pass can miss a chain of adjacent NVS/Reserved descriptors listed out
    // of order. Re-scan until a pass extends coverage no further; each
    // productive pass advances covered_until, so this ends within
    // (descriptor count + 1) passes.
    bool progressed = true;
    while (progressed)
    {
        progressed = false;
        for (UINTN off = 0u; off + mm.desc_size <= mm.map_size; off += mm.desc_size)
        {
            const auto* d = reinterpret_cast<const EFI_MEMORY_DESCRIPTOR*>(mm.data + off);
            if ((d->Type != EfiACPIMemoryNVS && d->Type != EfiReservedMemoryType) || d->NumberOfPages == 0ULL)
            {
                continue;
            }
            const UINT64 d_start = d->PhysicalStart;
            const UINT64 d_bytes = d->NumberOfPages * kPageSize;
            if (d_bytes / kPageSize != d->NumberOfPages || d_bytes > (~0ULL - d_start))
            {
                continue;
            }
            const UINT64 d_end = d_start + d_bytes;
            if (d_start <= covered_until && d_end > covered_until)
            {
                covered_until = d_end;
                progressed = true;
                if (covered_until >= target_end)
                {
                    return true;
                }
            }
        }
    }
    return false;
}

bool ProbeLowMemWakePage(const MemoryMapBuffer& mm, UefiS3ProbeInfo* out_info)
{
    if (out_info == nullptr)
    {
        return false;
    }
    bool pref_found = false;
    UINT32 pref_type = 0u;
    UINT32 pref_prio = 0u;

    bool conv_found = false;
    UINT64 best_conv = 0ULL;
    bool conv_pref_hit = false;

    bool bs_found = false;
    UINT64 best_bs = 0ULL;
    UINT32 best_bs_type = 0u;

    bool nvs_found = false;
    UINT64 best_nvs = 0ULL;
    UINT32 best_nvs_type = 0u;

    UINT32 total_conv_pages = 0u;

    for (UINTN off = 0u; off + mm.desc_size <= mm.map_size; off += mm.desc_size)
    {
        const auto* d = reinterpret_cast<const EFI_MEMORY_DESCRIPTOR*>(mm.data + off);
        if (d->NumberOfPages == 0ULL)
        {
            continue;
        }
        UINT32 prio = 0u;
        if (d->Type == EfiConventionalMemory)
        {
            prio = 3u;
        }
        else if (d->Type == EfiBootServicesCode || d->Type == EfiBootServicesData)
        {
            prio = 2u;
        }
        else if (d->Type == EfiACPIMemoryNVS || d->Type == EfiReservedMemoryType)
        {
            prio = 1u;
        }
        else
        {
            continue;
        }

        const UINT64 d_start = d->PhysicalStart;
        const UINT64 d_bytes = d->NumberOfPages * kPageSize;
        if (d_bytes / kPageSize != d->NumberOfPages || d_bytes > (~0ULL - d_start))
        {
            continue;
        }
        const UINT64 d_end = d_start + d_bytes;
        UINT64 lo = (d_start < kUefiWakeMinPage) ? kUefiWakeMinPage : d_start;
        lo = AlignUp(lo, kPageSize);
        UINT64 hi = (d_end > kUefiWakeLowCeiling) ? kUefiWakeLowCeiling : d_end;
        hi = hi & ~(kPageSize - 1ULL);
        if (lo >= hi)
        {
            continue;
        }

        const bool covers_pref = (lo <= kUefiWakePreferredPage && (kUefiWakePreferredPage + kPageSize) <= hi);
        if (covers_pref && prio > pref_prio)
        {
            pref_found = true;
            pref_type = d->Type;
            pref_prio = prio;
        }

        if (prio == 3u)
        {
            const UINT32 span_pages = static_cast<UINT32>((hi - lo) / kPageSize);
            if (span_pages <= (0xFFFFFFFFu - total_conv_pages))
            {
                total_conv_pages += span_pages;
            }
            if (covers_pref)
            {
                conv_pref_hit = true;
            }
            if (!conv_found || lo < best_conv)
            {
                conv_found = true;
                best_conv = lo;
            }
        }
        else if (prio == 2u)
        {
            if (!bs_found || lo < best_bs)
            {
                bs_found = true;
                best_bs = lo;
                best_bs_type = d->Type;
            }
        }
        else
        {
            if (!nvs_found || lo < best_nvs)
            {
                nvs_found = true;
                best_nvs = lo;
                best_nvs_type = d->Type;
            }
        }
    }

    out_info->sub1m_conv_wake_pages = total_conv_pages;
    out_info->conv_wake_page_found = conv_found;
    out_info->conv_wake_page_phys = conv_pref_hit ? kUefiWakePreferredPage : (conv_found ? best_conv : 0ULL);
    out_info->pref_0x9000_reclaimable = (pref_found && pref_prio >= 2u);

    if (pref_found)
    {
        out_info->wake_page_phys = kUefiWakePreferredPage;
        out_info->wake_page_mem_type = pref_type;
        return true;
    }
    if (conv_found)
    {
        out_info->wake_page_phys = best_conv;
        out_info->wake_page_mem_type = EfiConventionalMemory;
        return true;
    }
    if (bs_found)
    {
        out_info->wake_page_phys = best_bs;
        out_info->wake_page_mem_type = best_bs_type;
        return true;
    }
    if (nvs_found)
    {
        out_info->wake_page_phys = best_nvs;
        out_info->wake_page_mem_type = best_nvs_type;
        return true;
    }
    return false;
}

UefiS3ProbeInfo ProbeUefiS3Readiness(const AcpiRsdpInfo& acpi, const MemoryMapBuffer& mm)
{
    UefiS3ProbeInfo info{};
    info.wake_page_found = ProbeLowMemWakePage(mm, &info);

    UINT64 fadt_phys = 0ULL;
    UINT32 fadt_len = 0u;
    if (!FindFadtFromRsdp(acpi, &fadt_phys, &fadt_len))
    {
        return info;
    }
    info.fadt_found = true;
    info.fadt_phys = fadt_phys;

    const auto* fadt = reinterpret_cast<const UINT8*>(fadt_phys);
    const UINT8 fadt_rev = fadt[8u];
    if (fadt_len >= 116u)
    {
        const UINT32 fadt_flags = ReadLe32(fadt + 112u);
        info.fadt_hw_reduced = (fadt_flags & (1u << 20u)) != 0u;
        info.fadt_s0ix_capable = (fadt_flags & (1u << 21u)) != 0u;
    }

    const UINT64 legacy_facs = static_cast<UINT64>(ReadLe32(fadt + 36u));
    const UINT64 x_facs = (fadt_rev >= 2u && fadt_len >= 140u) ? ReadLe64(fadt + 132u) : 0ULL;
    const UINT64 facs_phys = (x_facs != 0ULL) ? x_facs : legacy_facs;
    if (!AcpiProbeRangeValid(facs_phys, 64ULL))
    {
        return info;
    }

    // Strictly read-only inspection of FACS: zero writes in the bootloader.
    const auto* facs = reinterpret_cast<const UINT8*>(facs_phys);
    if (facs[0] != static_cast<UINT8>('F') || facs[1] != static_cast<UINT8>('A') ||
        facs[2] != static_cast<UINT8>('C') || facs[3] != static_cast<UINT8>('S'))
    {
        return info;
    }
    const UINT32 facs_len = ReadLe32(facs + 4u);
    if (facs_len < 64u || facs_len > kPageSize || !AcpiProbeRangeValid(facs_phys, facs_len))
    {
        return info;
    }

    info.facs_found = true;
    info.facs_phys = facs_phys;
    info.facs_length = facs_len;
    info.facs_in_nvs = IsRangeAcpiNvsOrReserved(mm, facs_phys, facs_len);
    info.facs_hw_sig = ReadLe32(facs + 8u);
    info.facs_stale_vec32 = (ReadLe32(facs + 12u) != 0u);
    info.facs_flags = ReadLe32(facs + 20u);
    info.facs_stale_xvec64 = (ReadLe64(facs + 24u) != 0ULL);
    info.facs_version = facs[32u];
    info.facs_supports_64bit = (info.facs_version >= 1u) && ((info.facs_flags & (1u << 1u)) != 0u);
    return info;
}

void LogUefiS3Readiness(const UefiS3ProbeInfo& s3)
{
    Com1Write("[uefi/s3] facs=");
    Com1Write(s3.facs_found ? "yes" : "no");
    Com1Write(" ver=");
    Com1WriteHex(s3.facs_version);
    Com1Write(" len=");
    Com1WriteHex(s3.facs_length);
    Com1Write(" nvs=");
    Com1Write(s3.facs_in_nvs ? "yes" : "no");
    Com1Write(" hw_sig=");
    Com1WriteHex(s3.facs_hw_sig);
    Com1Write(" wake64=");
    Com1Write(s3.facs_supports_64bit ? "yes" : "no");
    Com1Write(" s0ix=");
    Com1Write(s3.fadt_s0ix_capable ? "yes" : "no");
    Com1Write(" hw_red=");
    Com1Write(s3.fadt_hw_reduced ? "yes" : "no");
    Com1Write(" stale_vec=");
    Com1Write((s3.facs_stale_vec32 || s3.facs_stale_xvec64) ? "yes" : "no");
    Com1Write(" wake_page=");
    Com1WriteHex(s3.wake_page_found ? s3.wake_page_phys : 0ULL);
    Com1Write(" type=");
    Com1Write(WakeMemTypeLabel(s3.wake_page_mem_type, s3.wake_page_found));
    Com1Write(" conv_page=");
    Com1WriteHex(s3.conv_wake_page_found ? s3.conv_wake_page_phys : 0ULL);
    Com1Write(" conv_pages=");
    Com1WriteHex(s3.sub1m_conv_wake_pages);
    Com1Write(" pref9k=");
    Com1Write(s3.pref_0x9000_reclaimable ? "yes" : "no");
    Com1Write(" ready=");
    if (s3.facs_found && !s3.fadt_hw_reduced && s3.wake_page_found)
    {
        Com1Write("yes\r\n");
    }
    else if (s3.fadt_s0ix_capable)
    {
        Com1Write("s0ix\r\n");
    }
    else
    {
        Com1Write("no\r\n");
    }
}

// ---------------------------------------------------------------
// Locate magic-tagged DuetosUefiEntryHeader in the loaded image.
// ---------------------------------------------------------------

bool FindUefiEntryHeader(UINT64 load_phys_base, UINT64 span_bytes, const elf::Elf64_Phdr* phdrs, UINT16 phnum,
                         DuetosUefiEntryHeader* out_hdr)
{
    const UINT64 search_limit = span_bytes < kPageSize ? span_bytes : kPageSize;
    if (search_limit < sizeof(DuetosUefiEntryHeader))
    {
        return false;
    }
    const auto* base = reinterpret_cast<const UINT8*>(load_phys_base);
    for (UINT64 off = 0; off + sizeof(DuetosUefiEntryHeader) <= search_limit; off += 8ULL)
    {
        const auto* cand = reinterpret_cast<const DuetosUefiEntryHeader*>(base + off);
        if (cand->magic != kDuetosUefiEntryHeaderMagic)
        {
            continue;
        }
        if (!ValidateDuetosUefiEntryHeader(cand))
        {
            return false;
        }
        if (!elf::ValidateEntryInExecutableSegment(phdrs, phnum, cand->entry_uefi_virt))
        {
            return false;
        }
        *out_hdr = *cand;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------
// Build 4-level page tables in `uefi_reserved`.
//   - Identity map 0..4 GiB (2 MiB PS pages)
//   - Optional >4 GiB 64-bit GOP aperture identity map (2 MiB PS UC pages)
//     for Resizable BAR / Above-4G Decoding GPUs (up to 128 TiB low half)
//   - Higher-half 0xFFFFFFFF80000000..+1 GiB:
//       [0..1 MiB)                  -> 1:1 via 4 KiB PT (preserves 0x8000/0x9000)
//       [1 MiB..2 MiB)              -> [load_phys_base .. load_phys_base + 1 MiB)
//       [2 MiB..aligned_max_paddr)  -> [load_phys_base + 1 MiB ..) via 2 MiB PS
//       [aligned_max_paddr..1 GiB)  -> 1:1 direct map via 2 MiB PS
// ---------------------------------------------------------------

void BuildPageTables(UINT64 reserved_base, UINT64 load_phys_base, UINT64 aligned_max_paddr, const GopInfo& gop)
{
    auto page_phys = [&](UINTN idx) -> UINT64 { return reserved_base + static_cast<UINT64>(idx) * kPageSize; };
    auto page_ptr = [&](UINTN idx) -> UINT64* { return reinterpret_cast<UINT64*>(page_phys(idx)); };

    UINT64* pml4 = page_ptr(kPageIdxPml4);
    UINT64* id_pdpt = page_ptr(kPageIdxIdPdpt);
    UINT64* hh_pdpt = page_ptr(kPageIdxHhPdpt);
    UINT64* hh_pd = page_ptr(kPageIdxHhPd);
    UINT64* hh_pt0 = page_ptr(kPageIdxHhPt0);

    // Identity map 0..4 GiB.
    pml4[0] = page_phys(kPageIdxIdPdpt) | kPtePresent | kPteWritable;
    for (UINTN g = 0; g < 4u; ++g)
    {
        id_pdpt[g] = page_phys(kPageIdxIdPd0 + g) | kPtePresent | kPteWritable;
        UINT64* pd = page_ptr(kPageIdxIdPd0 + g);
        for (UINTN i = 0; i < 512u; ++i)
        {
            const UINT64 phys = (static_cast<UINT64>(g) * 512ULL + static_cast<UINT64>(i)) * kTwoMiB;
            pd[i] = phys | kPtePresent | kPteWritable | kPtePs;
        }
    }

    // Optional 2 MiB-aligned identity map for >4 GiB 64-bit GOP BARs.
    if (gop.present && gop.aperture.valid && gop.aperture.needs_high_map)
    {
        UINTN next_pdpt_slot = 0u;
        UINTN next_pd_slot = 0u;
        for (UINT64 phys = gop.aperture.map_aligned_base; phys < gop.aperture.map_aligned_end; phys += kTwoMiB)
        {
            const UINTN pml4_idx = static_cast<UINTN>((phys >> 39) & 0x1FFULL);
            const UINTN pdpt_idx = static_cast<UINTN>((phys >> 30) & 0x1FFULL);
            const UINTN pd_idx = static_cast<UINTN>((phys >> 21) & 0x1FFULL);
            if (pml4_idx >= 256u)
            {
                break;
            }
            if (pml4_idx == 0u && pdpt_idx < 4u)
            {
                continue;
            }

            UINT64* target_pdpt = nullptr;
            if (pml4_idx == 0u)
            {
                target_pdpt = id_pdpt;
            }
            else
            {
                if ((pml4[pml4_idx] & kPtePresent) == 0ULL)
                {
                    if (next_pdpt_slot >= 2u)
                    {
                        break;
                    }
                    const UINT64 pdpt_phys = page_phys(kPageIdxGopPdpt0 + next_pdpt_slot);
                    ++next_pdpt_slot;
                    pml4[pml4_idx] = pdpt_phys | kPtePresent | kPteWritable;
                }
                target_pdpt = reinterpret_cast<UINT64*>(pml4[pml4_idx] & ~0xFFFULL);
            }

            if ((target_pdpt[pdpt_idx] & kPtePresent) == 0ULL)
            {
                if (next_pd_slot >= 2u)
                {
                    break;
                }
                const UINT64 pd_phys = page_phys(kPageIdxGopPd0 + next_pd_slot);
                ++next_pd_slot;
                target_pdpt[pdpt_idx] = pd_phys | kPtePresent | kPteWritable;
            }
            UINT64* target_pd = reinterpret_cast<UINT64*>(target_pdpt[pdpt_idx] & ~0xFFFULL);
            target_pd[pd_idx] = phys | kPtePresent | kPteWritable | kPtePs | kPteCacheDisable;
        }
    }

    // Higher-half 0xFFFFFFFF80000000..+1 GiB (PML4[511] -> PDPT[510] -> hh_pd).
    pml4[511] = page_phys(kPageIdxHhPdpt) | kPtePresent | kPteWritable;
    hh_pdpt[510] = page_phys(kPageIdxHhPd) | kPtePresent | kPteWritable;

    // hh_pd[0] -> 4 KiB PT splitting [0..1 MiB) (1:1) and [1 MiB..2 MiB) (slid).
    hh_pd[0] = page_phys(kPageIdxHhPt0) | kPtePresent | kPteWritable;
    for (UINTN p = 0; p < 256u; ++p)
    {
        hh_pt0[p] = (static_cast<UINT64>(p) * kPageSize) | kPtePresent | kPteWritable;
    }
    for (UINTN p = 256u; p < 512u; ++p)
    {
        const UINT64 phys = load_phys_base + static_cast<UINT64>(p - 256u) * kPageSize;
        hh_pt0[p] = phys | kPtePresent | kPteWritable;
    }

    // hh_pd[1 .. kernel_pd_end - 1]: slid kernel image via 2 MiB PS pages.
    // Note: load_phys_base = 1 MiB + kaslr_slide, so
    //       load_phys_base + (i * 2 MiB - 1 MiB) = i * 2 MiB + kaslr_slide,
    // which is guaranteed 2 MiB-aligned because kaslr_slide is 2 MiB-aligned.
    const UINT64 kernel_pd_end = aligned_max_paddr / kTwoMiB;
    for (UINT64 i = 1ULL; i < 512ULL; ++i)
    {
        UINT64 phys = 0ULL;
        if (i < kernel_pd_end)
        {
            phys = load_phys_base + (i * kTwoMiB - kKernelLinkedMinPhys);
        }
        else
        {
            phys = i * kTwoMiB;
        }
        hh_pd[i] = phys | kPtePresent | kPteWritable | kPtePs;
    }
}

// ---------------------------------------------------------------
// Synthesize Multiboot2 info buffer (<= 16 KiB, zero allocations).
// ---------------------------------------------------------------

UINT32 MapEfiMemTypeToMultiboot(UINT32 efi_type)
{
    switch (efi_type)
    {
    case EfiConventionalMemory:
    case EfiBootServicesCode:
    case EfiBootServicesData:
        return kMbMmapAvailable;
    case EfiACPIReclaimMemory:
        return kMbMmapAcpiReclaimable;
    case EfiACPIMemoryNVS:
        return kMbMmapAcpiNvs;
    case EfiUnusableMemory:
        return kMbMmapBadRam;
    default:
        return kMbMmapReserved;
    }
}

void WriteU16(UINT8* dst, UINT16 v)
{
    dst[0] = static_cast<UINT8>(v & 0xFFu);
    dst[1] = static_cast<UINT8>((v >> 8) & 0xFFu);
}

void WriteU32(UINT8* dst, UINT32 v)
{
    dst[0] = static_cast<UINT8>(v & 0xFFu);
    dst[1] = static_cast<UINT8>((v >> 8) & 0xFFu);
    dst[2] = static_cast<UINT8>((v >> 16) & 0xFFu);
    dst[3] = static_cast<UINT8>((v >> 24) & 0xFFu);
}

void WriteU64(UINT8* dst, UINT64 v)
{
    WriteU32(dst, static_cast<UINT32>(v & 0xFFFFFFFFULL));
    WriteU32(dst + 4, static_cast<UINT32>(v >> 32));
}

bool SynthesizeMultiboot2Info(UINT8* buf, UINTN cap, const MemoryMapBuffer& mm, const GopInfo& gop,
                              const AcpiRsdpInfo& acpi, UINT64 efi_st_phys, const char* cmdline, UINT64* out_size,
                              UINT64* out_usable_bytes, UINT32* out_mmap_entries)
{
    if (cap < 64u || cap > kMaxSynthesizedMbInfoBytes)
    {
        return false;
    }
    ZeroMem(buf, cap);

    UINTN cursor = 8u; // Skip MultibootInfoHeader { total_size, reserved }.

    auto align_cursor = [&]() { cursor = (cursor + 7u) & ~UINTN{7u}; };

    // Reserve trailing space for optional FB (40) + ACPI (48) + EFI64 (16) + End (8) = 112 bytes.
    constexpr UINTN kTailReserve = 128u;

    // 1. Cmdline tag (type 1).
    if (cmdline != nullptr && cmdline[0] != '\0')
    {
        UINTN len = 0u;
        while (cmdline[len] != '\0' && len < (kMaxUefiCmdlineBytes - 1u))
        {
            ++len;
        }
        const UINT32 tag_size = static_cast<UINT32>(8u + len + 1u);
        if (cursor + tag_size + kTailReserve > cap)
        {
            return false;
        }
        WriteU32(buf + cursor, kMbTagCmdline);
        WriteU32(buf + cursor + 4, tag_size);
        CopyMem(buf + cursor + 8, cmdline, len);
        buf[cursor + 8u + len] = 0u;
        cursor += tag_size;
        align_cursor();
    }

    // 2. Memory map tag (type 6) with adjacent-region coalescing.
    const UINTN mmap_tag_off = cursor;
    if (mmap_tag_off + 16u + 24u + kTailReserve > cap)
    {
        return false;
    }
    WriteU32(buf + mmap_tag_off, kMbTagMmap);
    WriteU32(buf + mmap_tag_off + 8, 24u); // entry_size
    WriteU32(buf + mmap_tag_off + 12, 0u); // entry_version
    cursor = mmap_tag_off + 16u;

    UINT32 entry_count = 0u;
    UINT64 usable_bytes = 0ULL;
    UINT64 prev_base = 0ULL;
    UINT64 prev_len = 0ULL;
    UINT32 prev_type = 0u;
    bool has_prev = false;

    for (UINTN off = 0u; off + mm.desc_size <= mm.map_size; off += mm.desc_size)
    {
        const auto* d = reinterpret_cast<const EFI_MEMORY_DESCRIPTOR*>(mm.data + off);
        if (d->NumberOfPages == 0ULL)
        {
            continue;
        }
        const UINT64 base = d->PhysicalStart;
        const UINT64 len = d->NumberOfPages * kPageSize;
        if (len / kPageSize != d->NumberOfPages || len > (~0ULL - base))
        {
            continue;
        }
        const UINT32 mb_type = MapEfiMemTypeToMultiboot(d->Type);
        if (mb_type == kMbMmapAvailable)
        {
            usable_bytes += len;
        }

        if (has_prev && prev_type == mb_type && prev_base + prev_len == base && len <= (~0ULL - prev_len))
        {
            prev_len += len;
            // Patch the last emitted entry in place.
            WriteU64(buf + (cursor - 24u) + 8u, prev_len);
            continue;
        }

        if (cursor + 24u + kTailReserve > cap)
        {
            break;
        }
        WriteU64(buf + cursor, base);
        WriteU64(buf + cursor + 8u, len);
        WriteU32(buf + cursor + 16u, mb_type);
        WriteU32(buf + cursor + 20u, 0u);
        cursor += 24u;
        ++entry_count;
        prev_base = base;
        prev_len = len;
        prev_type = mb_type;
        has_prev = true;
    }

    if (entry_count == 0u)
    {
        return false;
    }
    WriteU32(buf + mmap_tag_off + 4u, static_cast<UINT32>(cursor - mmap_tag_off));
    align_cursor();

    // 3. Optional GOP framebuffer tag (type 8).
    if (gop.present)
    {
        constexpr UINT32 kFbTagSize = 38u; // 32-byte header + 6-byte RGB info
        if (cursor + 40u + 8u <= cap)
        {
            WriteU32(buf + cursor, kMbTagFramebuffer);
            WriteU32(buf + cursor + 4u, kFbTagSize);
            WriteU64(buf + cursor + 8u, gop.phys);
            WriteU32(buf + cursor + 16u, gop.pitch);
            WriteU32(buf + cursor + 20u, gop.width);
            WriteU32(buf + cursor + 24u, gop.height);
            buf[cursor + 28u] = gop.bpp;
            buf[cursor + 29u] = kMbFramebufferRgb;
            WriteU16(buf + cursor + 30u, 0u);
            buf[cursor + 32u] = gop.red_pos;
            buf[cursor + 33u] = gop.red_size;
            buf[cursor + 34u] = gop.green_pos;
            buf[cursor + 35u] = gop.green_size;
            buf[cursor + 36u] = gop.blue_pos;
            buf[cursor + 37u] = gop.blue_size;
            cursor += kFbTagSize;
            align_cursor();
        }
    }

    // 4. Optional ACPI RSDP tag (type 15 for v2+, type 14 for v1).
    if (acpi.present)
    {
        const UINT32 acpi_tag_size = 8u + acpi.copy_len;
        if (cursor + AlignUp(acpi_tag_size, 8u) + 8u <= cap)
        {
            WriteU32(buf + cursor, acpi.is_v2 ? kMbTagAcpiNew : kMbTagAcpiOld);
            WriteU32(buf + cursor + 4u, acpi_tag_size);
            CopyMem(buf + cursor + 8u, acpi.bytes, acpi.copy_len);
            cursor += acpi_tag_size;
            align_cursor();
        }
    }

    // 5. EFI64 SystemTable tag (type 12).
    if (efi_st_phys != 0ULL && cursor + 16u + 8u <= cap)
    {
        WriteU32(buf + cursor, kMbTagEfi64SystemTable);
        WriteU32(buf + cursor + 4u, 16u);
        WriteU64(buf + cursor + 8u, efi_st_phys);
        cursor += 16u;
        align_cursor();
    }

    // 6. End tag (type 0, size 8).
    if (cursor + 8u > cap)
    {
        return false;
    }
    WriteU32(buf + cursor, kMbTagEnd);
    WriteU32(buf + cursor + 4u, 8u);
    cursor += 8u;
    align_cursor();

    WriteU32(buf, static_cast<UINT32>(cursor));
    WriteU32(buf + 4u, 0u);

    *out_size = static_cast<UINT64>(cursor);
    *out_usable_bytes = usable_bytes;
    *out_mmap_entries = entry_count;
    return true;
}

// Switch CR3 to the loader-built PML4 and enter `entry_uefi(boot_info_phys)`
// using the SysV x86_64 calling convention (`RDI = boot_info_phys`).
[[noreturn]] void SwitchCr3AndJumpToKernel(UINT64 pml4_phys, UINT64 entry_uefi_virt, UINT64 boot_info_phys)
{
    __asm__ volatile("cli\n\t"
                     "mov %0, %%cr3\n\t"
                     "jmp *%1\n\t"
                     :
                     : "a"(pml4_phys), "c"(entry_uefi_virt), "D"(boot_info_phys)
                     : "memory");
    Halt();
}

// ---------------------------------------------------------------
// Full Phase B.1–B.3 load & handoff sequence.
// ---------------------------------------------------------------

[[noreturn]] void LoadAndBootKernel(EFI_HANDLE image_handle, EFI_SYSTEM_TABLE* st)
{
    EFI_BOOT_SERVICES* bs = st->BootServices;
    if (bs == nullptr)
    {
        Com1Write("[uefi-b1] no BootServices\r\n");
        Halt();
    }

    // Phase B.1 — open `\duetos-kernel.elf` via LoadedImage -> SimpleFileSystem.
    EFI_LOADED_IMAGE_PROTOCOL* loaded_image = nullptr;
    EFI_GUID li_guid = kEfiLoadedImageProtocolGuid;
    EFI_STATUS s = bs->HandleProtocol(image_handle, &li_guid, reinterpret_cast<void**>(&loaded_image));
    if (s != EFI_SUCCESS || loaded_image == nullptr)
    {
        Com1Write("[uefi-b1] HandleProtocol(LoadedImage) FAIL status=");
        Com1WriteHex(s);
        Com1Write("\r\n");
        Halt();
    }

    // Forward UEFI LoadedImage->LoadOptions (UTF-16LE -> bounded ASCII) into
    // the synthesized Multiboot2 cmdline tag when present; fall back to
    // kDefaultCmdline cleanly if absent or whitespace-only.
    const char* active_cmdline = kDefaultCmdline;
    bool load_options_used = false;
    if (loaded_image->LoadOptions != nullptr && loaded_image->LoadOptionsSize >= 2u)
    {
        const UINT32 converted_len =
            ConvertUefiLoadOptionsToAscii(reinterpret_cast<const UINT16*>(loaded_image->LoadOptions),
                                          loaded_image->LoadOptionsSize, g_cmdline_buf, kMaxUefiCmdlineBytes);
        if (converted_len > 0u)
        {
            active_cmdline = g_cmdline_buf;
            load_options_used = true;
        }
    }

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* fs = nullptr;
    EFI_GUID fs_guid = kEfiSimpleFileSystemProtocolGuid;
    s = bs->HandleProtocol(loaded_image->DeviceHandle, &fs_guid, reinterpret_cast<void**>(&fs));
    if (s != EFI_SUCCESS || fs == nullptr)
    {
        Com1Write("[uefi-b1] HandleProtocol(SimpleFileSystem) FAIL status=");
        Com1WriteHex(s);
        Com1Write("\r\n");
        Halt();
    }

    EFI_FILE_PROTOCOL* root = nullptr;
    s = fs->OpenVolume(fs, &root);
    if (s != EFI_SUCCESS || root == nullptr)
    {
        Com1Write("[uefi-b1] OpenVolume FAIL status=");
        Com1WriteHex(s);
        Com1Write("\r\n");
        Halt();
    }

    EFI_FILE_PROTOCOL* kernel_file = nullptr;
    bool used_fallback_path = false;
    s = root->Open(root, &kernel_file, const_cast<CHAR16*>(kKernelPath), kEfiFileModeRead, 0);
    if (s == EFI_NOT_FOUND)
    {
        kernel_file = nullptr;
        used_fallback_path = true;
        s = root->Open(root, &kernel_file, const_cast<CHAR16*>(kKernelFallbackPath), kEfiFileModeRead, 0);
    }
    (void)root->Close(root);
    if (s != EFI_SUCCESS || kernel_file == nullptr)
    {
        Com1Write(used_fallback_path ? "[uefi-b1] Open(\\duetos-kernel.elf|\\boot\\duetos-kernel.elf) FAIL status="
                                     : "[uefi-b1] Open(\\duetos-kernel.elf) FAIL status=");
        Com1WriteHex(s);
        Com1Write("\r\n");
        Halt();
    }
    if (used_fallback_path)
    {
        Com1Write("[uefi-b1] opened fallback kernel \\boot\\duetos-kernel.elf\r\n");
    }

    elf::Elf64_Ehdr ehdr{};
    if (!ReadExact(kernel_file, 0ULL, &ehdr, sizeof(ehdr)))
    {
        (void)kernel_file->Close(kernel_file);
        Com1Write("[uefi-b1] Read(Elf64_Ehdr) FAIL\r\n");
        Halt();
    }

    if (ehdr.e_ident[elf::EI_MAG0] != elf::ELFMAG0 || ehdr.e_ident[elf::EI_MAG1] != elf::ELFMAG1 ||
        ehdr.e_ident[elf::EI_MAG2] != elf::ELFMAG2 || ehdr.e_ident[elf::EI_MAG3] != elf::ELFMAG3 ||
        ehdr.e_ident[elf::EI_CLASS] != elf::ELFCLASS64 || ehdr.e_ident[elf::EI_DATA] != elf::ELFDATA2LSB ||
        ehdr.e_machine != elf::EM_X86_64 || ehdr.e_type != elf::ET_EXEC ||
        ehdr.e_phentsize != sizeof(elf::Elf64_Phdr) || ehdr.e_phnum == 0u || ehdr.e_phnum > kMaxProgramHeaders)
    {
        (void)kernel_file->Close(kernel_file);
        Com1Write("[uefi-b1] ELF64 header validation FAIL\r\n");
        Halt();
    }

    Com1Write("[uefi-b1] kernel ELF: valid x86_64 image; e_entry=");
    Com1WriteHex(ehdr.e_entry);
    Com1Write(" e_phnum=");
    Com1WriteHex(ehdr.e_phnum);
    Com1Write("\r\n");

    // Phase B.2 — read program headers & validate PT_LOAD span.
    const UINT64 ph_bytes = static_cast<UINT64>(ehdr.e_phnum) * sizeof(elf::Elf64_Phdr);
    if (!ReadExact(kernel_file, ehdr.e_phoff, g_phdrs, ph_bytes))
    {
        (void)kernel_file->Close(kernel_file);
        Com1Write("[uefi-b2] Read(Elf64_Phdr[]) FAIL\r\n");
        Halt();
    }

    elf::ElfLoadSpan span{};
    if (!elf::ComputeElfLoadSpan(g_phdrs, ehdr.e_phnum, kKernelLinkedMinPhys, kKernelMaxAllowedPaddr, &span))
    {
        (void)kernel_file->Close(kernel_file);
        Com1Write("[uefi-b2] ComputeElfLoadSpan FAIL\r\n");
        Halt();
    }

    const UINT64 span_aligned = AlignUp(span.span_bytes, kPageSize);
    const UINTN span_pages = static_cast<UINTN>(span_aligned / kPageSize);
    const UINT64 aligned_max_paddr = AlignUp(span.max_paddr, kTwoMiB);

    // Scan UEFI memory map (proper 2-call sizing loop) before KASLR slot probe.
    MemoryMapBuffer probe_mm{};
    if (!FetchMemoryMap(bs, &probe_mm, /*allow_alloc=*/true))
    {
        (void)kernel_file->Close(kernel_file);
        Com1Write("[uefi-b2] GetMemoryMap pre-scan FAIL\r\n");
        Halt();
    }

    bool rdrand_used = false;
    const UINT64 entropy = GatherKaslrEntropy(&rdrand_used);

    UINT64 kaslr_slide = 0ULL;
    auto try_alloc_checked = [&](UINT64 cand_base, UINT64 bytes) -> bool
    {
        if (!IsRangeConventional(probe_mm, cand_base, bytes))
        {
            return false;
        }
        EFI_PHYSICAL_ADDRESS addr = cand_base;
        return bs->AllocatePages(AllocateAddress, EfiLoaderCode, span_pages, &addr) == EFI_SUCCESS;
    };

    bool allocated =
        ProbeKaslrSlide(entropy, span.min_paddr, span_aligned, kKaslrPhysCeiling, try_alloc_checked, &kaslr_slide);
    if (!allocated)
    {
        // Second pass without the strict conventional-only pre-filter in case
        // firmware coalesces adjacent reclaimable ranges inside AllocatePages.
        auto try_alloc_direct = [&](UINT64 cand_base, UINT64 /*bytes*/) -> bool
        {
            EFI_PHYSICAL_ADDRESS addr = cand_base;
            return bs->AllocatePages(AllocateAddress, EfiLoaderCode, span_pages, &addr) == EFI_SUCCESS;
        };
        allocated =
            ProbeKaslrSlide(entropy, span.min_paddr, span_aligned, kKaslrPhysCeiling, try_alloc_direct, &kaslr_slide);
    }

    if (!allocated)
    {
        (void)kernel_file->Close(kernel_file);
        Com1Write("[uefi-b2] KASLR AllocatePages FAIL across all 32 slots\r\n");
        Halt();
    }

    const UINT64 load_phys_base = span.min_paddr + kaslr_slide;
    const UINT64 load_phys_end = load_phys_base + span_aligned;

    // Load every PT_LOAD segment at load_phys_base + (p_paddr - min_paddr)
    // and zero [p_filesz .. p_memsz). Track optional high embedded blob segment.
    UINT64 blob_phys_base = 0ULL;
    UINT64 blob_phys_end = 0ULL;
    constexpr UINT64 kBlobPaddrThreshold = 32ULL * 1024ULL * 1024ULL;

    for (UINT16 i = 0; i < ehdr.e_phnum; ++i)
    {
        const elf::Elf64_Phdr& ph = g_phdrs[i];
        if (ph.p_type != elf::PT_LOAD || ph.p_memsz == 0ULL)
        {
            continue;
        }
        const UINT64 seg_phys = load_phys_base + (ph.p_paddr - span.min_paddr);
        if (ph.p_filesz > 0ULL)
        {
            if (!ReadExact(kernel_file, ph.p_offset, reinterpret_cast<void*>(seg_phys), ph.p_filesz))
            {
                (void)kernel_file->Close(kernel_file);
                Com1Write("[uefi-b2] Read(PT_LOAD) FAIL\r\n");
                Halt();
            }
        }
        if (ph.p_memsz > ph.p_filesz)
        {
            ZeroMem(reinterpret_cast<void*>(seg_phys + ph.p_filesz), static_cast<UINTN>(ph.p_memsz - ph.p_filesz));
        }
        if (ph.p_paddr >= kBlobPaddrThreshold)
        {
            const UINT64 seg_end = AlignUp(seg_phys + ph.p_memsz, kPageSize);
            if (blob_phys_base == 0ULL || seg_phys < blob_phys_base)
            {
                blob_phys_base = seg_phys;
            }
            if (seg_end > blob_phys_end)
            {
                blob_phys_end = seg_end;
            }
        }
    }
    (void)kernel_file->Close(kernel_file);

    // Locate & validate `entry_uefi` descriptor inside the loaded image.
    DuetosUefiEntryHeader entry_hdr{};
    if (!FindUefiEntryHeader(load_phys_base, span_aligned, g_phdrs, ehdr.e_phnum, &entry_hdr))
    {
        Com1Write("[uefi-b2] DuetosUefiEntryHeader missing or invalid\r\n");
        Halt();
    }

#if (defined(DUETOS_DEBUG) || (defined(DUETOS_BUILD_FLAVOR) && DUETOS_BUILD_FLAVOR == 1)) && !defined(NDEBUG)
    Com1Write("[uefi-b2] loaded kernel PT_LOAD segments; slide=");
    Com1WriteHex(kaslr_slide);
    Com1Write(" phys=");
    Com1WriteHex(load_phys_base);
    Com1Write(" entry_uefi=");
    Com1WriteHex(entry_hdr.entry_uefi_virt);
    Com1Write("\r\n");
#else
    Com1Write("[uefi-b2] loaded kernel PT_LOAD segments (kaslr=");
    Com1Write(kaslr_slide != 0ULL ? "active" : "none");
    Com1Write(")\r\n");
#endif

    // Capture GOP framebuffer (optional) and ACPI RSDP (optional).
    const GopInfo gop = ProbeGop(bs);
    const AcpiRsdpInfo acpi = ProbeAcpiRsdp(st);

    // Phase B.3 — allocate persistent reserved block (< 1 GiB, >= aligned_max_paddr)
    // so every page table, DuetosBootInfo, and synthesized Multiboot2 buffer is
    // 1:1 mapped in both low identity and higher-half direct map.
    UINT64 reserved_base = 0ULL;
    if (!AllocateReservedBlock(bs, kReservedPages, aligned_max_paddr, kOneGiB, &reserved_base))
    {
        Com1Write("[uefi-b3] AllocateReservedBlock FAIL\r\n");
        Halt();
    }
    const UINT64 reserved_end = reserved_base + static_cast<UINT64>(kReservedPages) * kPageSize;
    ZeroMem(reinterpret_cast<void*>(reserved_base), static_cast<UINTN>(reserved_end - reserved_base));

    BuildPageTables(reserved_base, load_phys_base, aligned_max_paddr, gop);

    const UINT64 pml4_phys = reserved_base + static_cast<UINT64>(kPageIdxPml4) * kPageSize;
    const UINT64 boot_info_phys = reserved_base + static_cast<UINT64>(kPageIdxBootInfo) * kPageSize;
    const UINT64 mb_info_phys = reserved_base + static_cast<UINT64>(kPageIdxMbInfo) * kPageSize;

    // Ensure mmap scratch buffer has headroom before entering the zero-alloc
    // GetMemoryMap -> ExitBootServices retry loop.
    MemoryMapBuffer final_mm{};
    if (!FetchMemoryMap(bs, &final_mm, /*allow_alloc=*/true))
    {
        Com1Write("[uefi-b3] pre-ExitBootServices GetMemoryMap sizing FAIL\r\n");
        Halt();
    }

    // Strictly read-only ACPI RSDP -> XSDT/RSDT -> FADT -> FACS & low-1 MiB
    // waking-vector readiness check logged before ExitBootServices.
    const UefiS3ProbeInfo s3_probe = ProbeUefiS3Readiness(acpi, final_mm);
    LogUefiS3Readiness(s3_probe);

#if (defined(DUETOS_DEBUG) || (defined(DUETOS_BUILD_FLAVOR) && DUETOS_BUILD_FLAVOR == 1)) && !defined(NDEBUG)
    Com1Write("[uefi-b3] page tables ready; pml4=");
    Com1WriteHex(pml4_phys);
    Com1Write(" boot_info=");
    Com1WriteHex(boot_info_phys);
    Com1Write(" gop=");
#else
    Com1Write("[uefi-b3] page tables ready; gop=");
#endif
    Com1Write(gop.present ? "yes" : "no");
    if (gop.present)
    {
        Com1Write(" above4g=");
        Com1Write(gop.above_4gib ? "yes" : "no");
    }
    Com1Write(" acpi=");
    Com1Write(acpi.present ? "yes" : "no");
    Com1Write(" cmdline=");
    Com1Write(load_options_used ? "uefi" : "default");
    Com1Write(" — exiting boot services\r\n");

    // Bounded GetMemoryMap -> synthesize -> ExitBootServices retry loop.
    // STRICT: zero BootServices allocations or ConOut calls inside this loop.
    bool exited = false;
    for (int attempt = 0; attempt < 8; ++attempt)
    {
        if (!FetchMemoryMap(bs, &final_mm, /*allow_alloc=*/false))
        {
            continue;
        }

        UINT64 mb_size = 0ULL;
        UINT64 usable_bytes = 0ULL;
        UINT32 mmap_entries = 0u;
        if (!SynthesizeMultiboot2Info(reinterpret_cast<UINT8*>(mb_info_phys), kMaxSynthesizedMbInfoBytes, final_mm, gop,
                                      acpi, reinterpret_cast<UINT64>(st), active_cmdline, &mb_size, &usable_bytes,
                                      &mmap_entries))
        {
            break;
        }

        auto* bi = reinterpret_cast<DuetosBootInfo*>(boot_info_phys);
        ZeroMem(bi, sizeof(DuetosBootInfo));
        bi->magic = kDuetosBootInfoMagic;
        bi->version = kDuetosBootInfoVersion;
        bi->size = sizeof(DuetosBootInfo);
        bi->kaslr_slide = kaslr_slide;
        bi->kernel_phys_base = load_phys_base;
        bi->kernel_phys_end = load_phys_end;
        bi->kernel_blob_phys_base = blob_phys_base;
        bi->kernel_blob_phys_end = blob_phys_end;
        bi->kernel_linked_end_phys = aligned_max_paddr;
        bi->uefi_reserved_base = reserved_base;
        bi->uefi_reserved_end = reserved_end;
        bi->pml4_phys = pml4_phys;
        bi->mb_info_phys = mb_info_phys;
        bi->mb_info_size = mb_size;
        bi->acpi_rsdp_phys = acpi.present ? acpi.phys : 0ULL;
        bi->efi_system_table_phys = reinterpret_cast<UINT64>(st);
        if (gop.present)
        {
            bi->fb_phys = gop.phys;
            bi->fb_width = gop.width;
            bi->fb_height = gop.height;
            bi->fb_pitch = gop.pitch;
            bi->fb_bpp = gop.bpp;
            bi->fb_red_pos = gop.red_pos;
            bi->fb_red_size = gop.red_size;
            bi->fb_green_pos = gop.green_pos;
            bi->fb_green_size = gop.green_size;
            bi->fb_blue_pos = gop.blue_pos;
            bi->fb_blue_size = gop.blue_size;
            bi->fb_present = 1u;
            bi->fb_pixel_format = gop.format_tag;
        }
        bi->mmap_total_bytes = usable_bytes;
        bi->mmap_entry_count = mmap_entries;
        bi->flags = (kaslr_slide != 0ULL ? kBootInfoFlagKaslrApplied : 0u) |
                    (gop.present ? kBootInfoFlagGopPresent : 0u) | (acpi.present ? kBootInfoFlagAcpiRsdpPresent : 0u) |
                    (rdrand_used ? kBootInfoFlagRdrandUsed : 0u) |
                    (gop.present && gop.above_4gib ? kBootInfoFlagGopAbove4G : 0u) |
                    (load_options_used ? kBootInfoFlagLoadOptionsCmdline : 0u) |
                    (gop.present && gop.mode_switched ? kBootInfoFlagGopModeSwitched : 0u);

        if (!ValidateDuetosBootInfo(bi))
        {
            break;
        }

        if (bs->ExitBootServices(image_handle, final_mm.map_key) == EFI_SUCCESS)
        {
            exited = true;
            break;
        }
    }

    if (!exited)
    {
        Com1Write("[uefi-b3] ExitBootServices FAIL\r\n");
        Halt();
    }

    SwitchCr3AndJumpToKernel(pml4_phys, entry_hdr.entry_uefi_virt, boot_info_phys);
}

} // namespace

} // namespace duetos::boot::uefi

extern "C" duetos::boot::uefi::EFI_STATUS efi_main(duetos::boot::uefi::EFI_HANDLE image_handle,
                                                   duetos::boot::uefi::EFI_SYSTEM_TABLE* system_table)
{
    using namespace duetos::boot::uefi;

    if (system_table == nullptr)
    {
        Halt();
    }

    if (system_table->ConOut != nullptr)
    {
        (void)system_table->ConOut->Reset(system_table->ConOut, /*extended=*/0);
        (void)system_table->ConOut->OutputString(system_table->ConOut, const_cast<CHAR16*>(kBanner));
    }

    Com1Write("DuetOS UEFI loader v0 (Phase B: ELF + KASLR + direct handoff)\r\n");
    LoadAndBootKernel(image_handle, system_table);
}
