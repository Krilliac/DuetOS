// tests/host/test_elf_admission.cpp
//
// d-security execve-guard-refusal-kills-caller: ElfAdmit (kernel/loader/
// elf_loader.cpp, lifted) is the step that can refuse an ELF for its content
// before anything is torn down. execve runs it while the caller still has its
// old image, so a refusal is an errno and not the caller's death:
//   - a writable+executable PT_LOAD is refused without asking the guard,
//   - the guard is asked under the program's name, not "(elf)",
//   - the PT_INTERP image is checked with the main image, before any prompt,
//   - so is where the segments, the stack and the entry points go: a segment
//     span above 256 MiB, one over the stack or its guard page, an entry
//     outside user space, a dynamic linker over the program,
//   - so is the size: more pages, stack included, than the address space may
//     own, where a page that two segments share counts once.
// The ELF parser and the guard are stand-ins that record what they are asked.

#include "host_test_helper.h"

#include "loader/elf_loader.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/uaccess_bounds.h"
#include "security/guard.h"

#include <algorithm>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

using namespace duetos;

namespace
{

struct FakeImage
{
    core::ElfStatus validity = core::ElfStatus::Ok;
    std::vector<u8> segment_flags; // one empty PT_LOAD per entry
    bool guard_allows = true;
    std::vector<core::ElfSegment> segments; // PT_LOADs with an address, after those
    u64 entry = 0;
};

std::map<const u8*, FakeImage> g_images;
std::vector<std::string> g_gate_names;
std::vector<const u8*> g_gate_bytes;
u32 g_segment_walks = 0;

u8 g_main_bytes[64] = {0x7F, 'E', 'L', 'F'};
u8 g_interp_bytes[64] = {0x7F, 'E', 'L', 'F'};

// e_type: the one header field the loader reads by itself.
void SetPie(u8* image, bool pie)
{
    image[16] = static_cast<u8>(pie ? core::kElfTypeDyn : core::kElfTypeExec);
}

void Reset()
{
    g_images.clear();
    g_images[g_main_bytes] =
        FakeImage{core::ElfStatus::Ok, {core::kElfPfR | core::kElfPfX, core::kElfPfR | core::kElfPfW}, true, {}, 0};
    g_images[g_interp_bytes] =
        FakeImage{core::ElfStatus::Ok, {core::kElfPfR | core::kElfPfX, core::kElfPfR | core::kElfPfW}, true, {}, 0};
    SetPie(g_main_bytes, false);
    SetPie(g_interp_bytes, false);
    g_gate_names.clear();
    g_gate_bytes.clear();
    g_segment_walks = 0;
}

} // namespace

namespace duetos::core
{
ElfStatus ElfValidate(const u8* file, u64 file_len)
{
    const auto it = g_images.find(file);
    if (file == nullptr || file_len < 64 || it == g_images.end())
        return ElfStatus::TooSmall;
    return it->second.validity;
}
u32 ElfForEachPtLoad(const u8* file, u64, ElfSegmentCb cb, void* cookie)
{
    ++g_segment_walks;
    u32 n = 0;
    for (const u8 flags : g_images.at(file).segment_flags)
    {
        ElfSegment seg{};
        seg.flags = flags;
        cb(seg, cookie);
        ++n;
    }
    for (const ElfSegment& seg : g_images.at(file).segments)
    {
        cb(seg, cookie);
        ++n;
    }
    return n;
}
u64 ElfEntry(const u8* file)
{
    return g_images.at(file).entry;
}
} // namespace duetos::core

namespace duetos::security
{
bool Gate(const ImageDescriptor& desc)
{
    g_gate_names.emplace_back(desc.name);
    g_gate_bytes.push_back(desc.bytes);
    EXPECT_TRUE(desc.kind == ImageKind::NativeElf);
    EXPECT_EQ(desc.size, 64u);
    return g_images.at(desc.bytes).guard_allows;
}
} // namespace duetos::security

#define KLOG_WARN(...) ((void)0)
#define KLOG_WARN_AV(...) ((void)0)
#define KBP_PROBE_V(...) ((void)0)

// ElfAdmit and its helpers, verbatim.
namespace duetos::core
{
namespace
{
#include "ead_limits.inc"
#include "ead_layout.inc"
#include "ead_admit_image_format.inc"
} // namespace
#include "ead_elf_admit.inc"

ElfAdmitStatus HostAdmit(const u8* file, u64 file_len, const ElfLoadOptions& opts)
{
    return ElfAdmit(file, file_len, opts);
}
} // namespace duetos::core

namespace
{

using core::ElfAdmitStatus;
using core::ElfLoadOptions;
using core::HostAdmit;

ElfLoadOptions Named(const char* image, const char* interp = nullptr, bool with_interp = false)
{
    ElfLoadOptions opts{};
    opts.image_name = image;
    opts.interp_name = interp;
    if (with_interp)
    {
        opts.interp_bytes = g_interp_bytes;
        opts.interp_len = sizeof(g_interp_bytes);
    }
    return opts;
}

void TestGuardIsAskedUnderTheProgramName()
{
    Reset();
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named("/bin/tool")) == ElfAdmitStatus::Ok);
    EXPECT_EQ(g_gate_names.size(), 1u);
    if (g_gate_names.size() == 1)
    {
        EXPECT_TRUE(g_gate_names[0] == "/bin/tool");
        EXPECT_TRUE(g_gate_bytes[0] == g_main_bytes);
    }

    // No name known: the old placeholder, never a null pointer.
    Reset();
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, ElfLoadOptions{}) == ElfAdmitStatus::Ok);
    EXPECT_EQ(g_gate_names.size(), 1u);
    if (g_gate_names.size() == 1)
        EXPECT_TRUE(g_gate_names[0] == "(elf)");

    // With a dynamic linker: both, each under its own name.
    Reset();
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named("/bin/tool", "/lib/ld-musl-x86_64.so.1", true)) ==
                ElfAdmitStatus::Ok);
    EXPECT_EQ(g_gate_names.size(), 2u);
    if (g_gate_names.size() == 2)
    {
        EXPECT_TRUE(g_gate_names[0] == "/bin/tool");
        EXPECT_TRUE(g_gate_names[1] == "/lib/ld-musl-x86_64.so.1");
        EXPECT_TRUE(g_gate_bytes[1] == g_interp_bytes);
    }
    Reset();
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named(nullptr, nullptr, true)) == ElfAdmitStatus::Ok);
    EXPECT_EQ(g_gate_names.size(), 2u);
    if (g_gate_names.size() == 2)
        EXPECT_TRUE(g_gate_names[1] == "(elf-interp)");
}

void TestWritableExecutableSegmentIsRefusedBeforeTheGuard()
{
    // W+X alone, with R, as the first, the last and the only segment.
    const std::vector<std::vector<u8>> shapes = {
        {core::kElfPfW | core::kElfPfX},
        {core::kElfPfR | core::kElfPfW | core::kElfPfX},
        {core::kElfPfR | core::kElfPfX, core::kElfPfR | core::kElfPfW, core::kElfPfR | core::kElfPfW | core::kElfPfX},
        {core::kElfPfR | core::kElfPfW | core::kElfPfX, core::kElfPfR},
    };
    for (const auto& shape : shapes)
    {
        Reset();
        g_images[g_main_bytes].segment_flags = shape;
        EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named("/bin/rwx")) == ElfAdmitStatus::WritableExecutable);
        EXPECT_EQ(g_gate_names.size(), 0u); // no prompt for an image that is never mapped

        // The same in the dynamic linker: the main image is not asked about either.
        Reset();
        g_images[g_interp_bytes].segment_flags = shape;
        EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named("/bin/tool", "/lib/ld.so", true)) ==
                    ElfAdmitStatus::WritableExecutable);
        EXPECT_EQ(g_gate_names.size(), 0u);
    }

    // Separate W and X segments, and an image without any PT_LOAD, are not W+X.
    Reset();
    g_images[g_main_bytes].segment_flags = {core::kElfPfW, core::kElfPfX, core::kElfPfR, 0};
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named("/bin/split")) == ElfAdmitStatus::Ok);
    Reset();
    g_images[g_main_bytes].segment_flags.clear();
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named("/bin/empty")) == ElfAdmitStatus::Ok);
}

void TestInvalidImagesNeverReachTheGuard()
{
    Reset();
    g_images[g_main_bytes].validity = core::ElfStatus::SegmentOutOfBounds;
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named("/bin/bad")) == ElfAdmitStatus::InvalidImage);
    EXPECT_EQ(g_gate_names.size(), 0u);
    EXPECT_EQ(g_segment_walks, 0u); // headers that failed validation are not walked

    Reset();
    g_images[g_interp_bytes].validity = core::ElfStatus::BadMachine;
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named("/bin/tool", "/lib/ld.so", true)) == ElfAdmitStatus::InvalidImage);
    EXPECT_EQ(g_gate_names.size(), 0u);

    // No bytes, too few bytes, an interpreter pointer without a length.
    Reset();
    EXPECT_TRUE(HostAdmit(nullptr, 64, Named("/bin/null")) == ElfAdmitStatus::InvalidImage);
    EXPECT_TRUE(HostAdmit(g_main_bytes, 0, Named("/bin/zero")) == ElfAdmitStatus::InvalidImage);
    EXPECT_TRUE(HostAdmit(g_main_bytes, 63, Named("/bin/short")) == ElfAdmitStatus::InvalidImage);
    ElfLoadOptions no_len = Named("/bin/tool", "/lib/ld.so", true);
    no_len.interp_len = 0;
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, no_len) == ElfAdmitStatus::InvalidImage);
    EXPECT_EQ(g_gate_names.size(), 0u);
}

void TestGuardRefusalIsItsOwnAnswer()
{
    Reset();
    g_images[g_main_bytes].guard_allows = false;
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named("/bin/denied", "/lib/ld.so", true)) == ElfAdmitStatus::GuardRefused);
    EXPECT_EQ(g_gate_names.size(), 1u); // the linker is not asked about once the program is refused

    Reset();
    g_images[g_interp_bytes].guard_allows = false;
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, Named("/bin/tool", "/lib/evil-ld.so", true)) ==
                ElfAdmitStatus::GuardRefused);
    EXPECT_EQ(g_gate_names.size(), 2u);
}

core::ElfSegment Load(u64 vaddr, u64 memsz)
{
    core::ElfSegment seg{};
    seg.vaddr = vaddr;
    seg.memsz = memsz;
    seg.flags = core::kElfPfR;
    return seg;
}

ElfAdmitStatus AdmitSegments(const std::vector<core::ElfSegment>& segments, u64 stack_pages = 1, u64 entry = 0x400000,
                             u64 frame_budget = ElfLoadOptions{}.frame_budget)
{
    Reset();
    g_images[g_main_bytes].segments = segments;
    g_images[g_main_bytes].entry = entry;
    ElfLoadOptions opts = Named("/bin/layout");
    opts.stack_pages = stack_pages;
    opts.frame_budget = frame_budget;
    const ElfAdmitStatus status = HostAdmit(g_main_bytes, 64, opts);
    // The guard is asked about an image that has a place, and about no other.
    EXPECT_EQ(g_gate_names.size(), status == ElfAdmitStatus::Ok ? 1u : 0u);
    return status;
}

constexpr u64 kPage = 0x1000;
constexpr u64 kMiB = 1024 * 1024;
constexpr u64 kUserTop = ::duetos::mm::kUserVaTopExclusive;
constexpr ElfAdmitStatus kOk = ElfAdmitStatus::Ok;
constexpr ElfAdmitStatus kLayout = ElfAdmitStatus::LayoutRefused;
constexpr ElfAdmitStatus kTooLarge = ElfAdmitStatus::TooLarge;

void TestSegmentsWithoutAPlaceAreRefused()
{
    // The span of one segment: 256 MiB, and one byte more. 256 MiB has a
    // place, but is two pages more than any address space may own.
    EXPECT_TRUE(AdmitSegments({Load(0x400000, 256 * kMiB)}) == kTooLarge);
    EXPECT_TRUE(AdmitSegments({Load(0x400000, 256 * kMiB + 1)}) == kLayout);
    EXPECT_TRUE(AdmitSegments({Load(0x400001, 256 * kMiB)}) == kLayout); // one more page
    EXPECT_TRUE(AdmitSegments({Load(0x400000, 300 * kMiB)}) == kLayout); // the review's static ELF
    EXPECT_TRUE(AdmitSegments({Load(0x400000, kPage), Load(0x10000000, 300 * kMiB)}) == kLayout);
    EXPECT_TRUE(AdmitSegments({Load(0x400000, 300 * kMiB), Load(0x20000000, kPage)}) == kLayout);

    // Past the end of user space, up to numbers that wrap.
    EXPECT_TRUE(AdmitSegments({Load(kUserTop - kPage, kPage)}) == kOk);
    EXPECT_TRUE(AdmitSegments({Load(kUserTop - kPage, kPage + 1)}) == kLayout);
    EXPECT_TRUE(AdmitSegments({Load(kUserTop, 1)}) == kLayout);
    EXPECT_TRUE(AdmitSegments({Load(~u64(0), 1)}) == kLayout);
    EXPECT_TRUE(AdmitSegments({Load(0x400000, ~u64(0))}) == kLayout);
    EXPECT_TRUE(AdmitSegments({Load(~u64(0), 0)}) == kOk); // empty: never mapped

    // Over the stack or the guard page below it, whose place depends on how
    // large a stack the caller asks for.
    for (const u64 pages : {u64(1), u64(4), u64(128), u64(512)})
    {
        const u64 guard = core::kElfStackTopVa - (pages + 1) * kPage;
        EXPECT_TRUE(AdmitSegments({Load(guard - kPage, kPage)}, pages) == kOk);
        EXPECT_TRUE(AdmitSegments({Load(guard - kPage, kPage + 1)}, pages) == kLayout);
        EXPECT_TRUE(AdmitSegments({Load(guard, 1)}, pages) == kLayout);
        EXPECT_TRUE(AdmitSegments({Load(core::kElfStackTopVa - 1, 1)}, pages) == kLayout);
        EXPECT_TRUE(AdmitSegments({Load(core::kElfStackTopVa, kPage)}, pages) == kOk);
        EXPECT_TRUE(AdmitSegments({Load(guard - kPage, 0x10000000)}, pages) == kLayout); // all of it
    }
    EXPECT_TRUE(AdmitSegments({Load(0x400000, kPage)}, 0) == kLayout);
    EXPECT_TRUE(AdmitSegments({Load(0x400000, kPage)}, 513) == kLayout);
    EXPECT_TRUE(AdmitSegments({Load(0x400000, kPage)}, ~u64(0)) == kLayout);
}

void TestEntryOutsideUserSpaceIsRefused()
{
    const std::vector<core::ElfSegment> text = {Load(0x400000, kPage)};
    EXPECT_TRUE(AdmitSegments(text, 1, kUserTop - 1) == kOk);
    EXPECT_TRUE(AdmitSegments(text, 1, kUserTop) == kLayout);
    EXPECT_TRUE(AdmitSegments(text, 1, ~u64(0)) == kLayout);
    EXPECT_TRUE(AdmitSegments(text, 1, 0xFFFF800000000000ull) == kLayout);

    // A position-independent image: the slide counts.
    const auto admit_pie = [](u64 base, u64 entry, const std::vector<core::ElfSegment>& segments)
    {
        Reset();
        SetPie(g_main_bytes, true);
        g_images[g_main_bytes].entry = entry;
        g_images[g_main_bytes].segments = segments;
        ElfLoadOptions opts = Named("/bin/pie");
        opts.pie_base = base;
        const ElfAdmitStatus status = HostAdmit(g_main_bytes, 64, opts);
        EXPECT_EQ(g_gate_names.size(), status == ElfAdmitStatus::Ok ? 1u : 0u);
        return status;
    };
    const std::vector<core::ElfSegment> pie_text = {Load(0, kPage)};
    EXPECT_TRUE(admit_pie(core::kElfPieDefaultBase, 0x100, pie_text) == kOk);
    EXPECT_TRUE(admit_pie(core::kElfPieDefaultBase, kUserTop - core::kElfPieDefaultBase - 1, pie_text) == kOk);
    EXPECT_TRUE(admit_pie(core::kElfPieDefaultBase, kUserTop - core::kElfPieDefaultBase, pie_text) == kLayout);
    EXPECT_TRUE(admit_pie(kUserTop, 0x100, pie_text) == kLayout);
    EXPECT_TRUE(admit_pie(core::kElfPieDefaultBase, 0x100, {}) == kLayout);           // nothing to slide
    EXPECT_TRUE(admit_pie(core::kElfStackTopVa - kPage, 0x100, pie_text) == kLayout); // slid onto the stack
}

void TestInterpreterNeedsItsOwnPlace()
{
    const auto admit = [](u64 interp_vaddr, u64 interp_size, u64 interp_entry)
    {
        Reset();
        g_images[g_main_bytes].segments = {Load(0x400000, 4 * kPage)};
        g_images[g_main_bytes].entry = 0x400000;
        g_images[g_interp_bytes].segments = {Load(interp_vaddr, interp_size)};
        g_images[g_interp_bytes].entry = interp_entry;
        const ElfAdmitStatus status = HostAdmit(g_main_bytes, 64, Named("/bin/tool", "/lib/ld.so", true));
        EXPECT_EQ(g_gate_names.size(), status == ElfAdmitStatus::Ok ? 2u : 0u);
        return status;
    };
    EXPECT_TRUE(admit(0x404000, kPage, 0x404000) == kOk); // next to the program
    EXPECT_TRUE(admit(0x3FF000, kPage, 0x3FF000) == kOk);
    EXPECT_TRUE(admit(0x403FFF, 1, 0x403FFF) == kLayout); // its last byte
    EXPECT_TRUE(admit(0x3FF000, kPage + 1, 0x3FF000) == kLayout);
    EXPECT_TRUE(admit(0x300000, 2 * kMiB, 0x300000) == kLayout);
    EXPECT_TRUE(admit(0x10000000, 256 * kMiB + 1, 0x10000000) == kLayout);
    EXPECT_TRUE(admit(core::kElfStackTopVa - kPage, kPage, 0x404000) == kLayout);
    EXPECT_TRUE(admit(0x404000, kPage, kUserTop) == kLayout);

    // The usual pair, both slid to their default bases.
    Reset();
    for (u8* image : {g_main_bytes, g_interp_bytes})
    {
        SetPie(image, true);
        g_images[image].segments = {Load(0, 4 * kPage), Load(5 * kPage, kPage)};
        g_images[image].entry = 0x40;
    }
    ElfLoadOptions opts = Named("/bin/tool", "/lib/ld.so", true);
    opts.stack_pages = core::kElfLinuxStackPages;
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, opts) == kOk);
    opts.interp_base = opts.pie_base; // on top of each other
    EXPECT_TRUE(HostAdmit(g_main_bytes, 64, opts) == kLayout);
}

ElfAdmitStatus AdmitWithin(u64 frame_budget, const std::vector<core::ElfSegment>& segments, u64 stack_pages = 1)
{
    return AdmitSegments(segments, stack_pages, 0x400000, frame_budget);
}

void TestImageAboveTheFrameBudgetIsRefused()
{
    // Nobody said how much the address space may own: the most that any may.
    constexpr u64 kMost = ::duetos::mm::kFrameBudgetTrusted;
    EXPECT_TRUE(AdmitSegments({Load(0x400000, (kMost - 1) * kPage)}) == kOk);
    EXPECT_TRUE(AdmitSegments({Load(0x400000, (kMost - 1) * kPage + 1)}) == kTooLarge);
    EXPECT_TRUE(AdmitSegments({Load(0x400000, (kMost - 128) * kPage)}, 128) == kOk);
    EXPECT_TRUE(AdmitSegments({Load(0x400000, (kMost - 127) * kPage)}, 128) == kTooLarge);
    EXPECT_TRUE(AdmitWithin(kMost + 100, {Load(0x400000, kMost * kPage)}) == kTooLarge);
    // The review's second image: two .bss of 130 MiB.
    EXPECT_TRUE(AdmitSegments({Load(0x400000, 130 * kMiB), Load(0x10000000, 130 * kMiB)}) == kTooLarge);

    // A smaller budget, down to nothing; the stack is part of the bill.
    EXPECT_TRUE(AdmitWithin(8, {Load(0x400000, 7 * kPage)}) == kOk);
    EXPECT_TRUE(AdmitWithin(8, {Load(0x400000, 7 * kPage + 1)}) == kTooLarge);
    EXPECT_TRUE(AdmitWithin(8, {Load(0x400001, 7 * kPage)}) == kTooLarge); // misaligned: an eighth page
    EXPECT_TRUE(AdmitWithin(8, {Load(0x400000, 4 * kPage)}, 4) == kOk);
    EXPECT_TRUE(AdmitWithin(8, {Load(0x400000, 5 * kPage)}, 4) == kTooLarge);
    EXPECT_TRUE(AdmitWithin(1, {}) == kOk);
    EXPECT_TRUE(AdmitWithin(1, {Load(0x400000, 1)}) == kTooLarge);
    EXPECT_TRUE(AdmitWithin(0, {}) == kTooLarge);
    EXPECT_TRUE(AdmitWithin(3, {}, 4) == kTooLarge);

    // The dynamic linker's pages come on top of the program's.
    for (const u64 budget : {u64(7), u64(6)})
    {
        Reset();
        g_images[g_main_bytes].segments = {Load(0x400000, 4 * kPage)};
        g_images[g_interp_bytes].segments = {Load(0x500000, 2 * kPage)};
        ElfLoadOptions opts = Named("/bin/tool", "/lib/ld.so", true);
        opts.frame_budget = budget;
        EXPECT_TRUE(HostAdmit(g_main_bytes, 64, opts) == (budget == 7 ? kOk : kTooLarge));
        EXPECT_EQ(g_gate_names.size(), budget == 7 ? 2u : 0u);
    }
}

void TestASharedPageCountsOnce()
{
    // Text ends and data begins in the page 0x401000: three pages, not four.
    const std::vector<core::ElfSegment> shared = {Load(0x400000, 0x1800), Load(0x401800, 0x1000)};
    EXPECT_TRUE(AdmitWithin(4, shared) == kOk);
    EXPECT_TRUE(AdmitWithin(3, shared) == kTooLarge);
    // One inside another, then one that starts inside the first.
    const std::vector<core::ElfSegment> nested = {Load(0x400000, 6 * kPage), Load(0x401000, kPage),
                                                  Load(0x402000, 5 * kPage)};
    EXPECT_TRUE(AdmitWithin(8, nested) == kOk);
    EXPECT_TRUE(AdmitWithin(7, nested) == kTooLarge);

    // Each segment is still walked page by page, so what they add up to has a
    // limit too, however few pages they share: 262144.
    constexpr u64 kSpan = 210 * kMiB;
    EXPECT_TRUE(AdmitSegments(std::vector<core::ElfSegment>(4, Load(0x400000, kSpan))) == kOk);
    EXPECT_TRUE(AdmitSegments(std::vector<core::ElfSegment>(5, Load(0x400000, kSpan))) == kTooLarge);
    std::vector<core::ElfSegment> brim(4, Load(0x400000, 65533 * kPage));
    brim.push_back(Load(0x400000, 12 * kPage));
    EXPECT_TRUE(AdmitSegments(brim) == kOk);
    brim.push_back(Load(0x400000, 1));
    EXPECT_TRUE(AdmitSegments(brim) == kTooLarge);

    // Against a plain set of pages. In ascending order, as the ELF format
    // demands, the count is exact; in any order it is never too low.
    std::mt19937 rng(4);
    const auto pick = [&rng](u64 below) { return static_cast<u64>(rng()) % below; };
    for (int round = 0; round < 4000; ++round)
    {
        std::vector<core::ElfSegment> segments;
        for (u64 n = pick(6); n > 0; --n)
            segments.push_back(Load(0x400000 + pick(24 * kPage), pick(6 * kPage)));
        const bool ascending = round % 2 == 0;
        if (ascending)
            std::sort(segments.begin(), segments.end(), [](const auto& a, const auto& b) { return a.vaddr < b.vaddr; });
        std::set<u64> pages;
        for (const core::ElfSegment& seg : segments)
            for (u64 at = seg.vaddr / kPage; seg.memsz != 0 && at <= (seg.vaddr + seg.memsz - 1) / kPage; ++at)
                pages.insert(at);
        EXPECT_TRUE(AdmitWithin(pages.size(), segments) == kTooLarge); // no page left for the stack
        if (ascending)
            EXPECT_TRUE(AdmitWithin(pages.size() + 1, segments) == kOk);
    }
}

} // namespace

int main()
{
    TestGuardIsAskedUnderTheProgramName();
    TestWritableExecutableSegmentIsRefusedBeforeTheGuard();
    TestInvalidImagesNeverReachTheGuard();
    TestGuardRefusalIsItsOwnAnswer();
    TestSegmentsWithoutAPlaceAreRefused();
    TestEntryOutsideUserSpaceIsRefused();
    TestInterpreterNeedsItsOwnPlace();
    TestImageAboveTheFrameBudgetIsRefused();
    TestASharedPageCountsOnce();
    return duetos_host_test::finish_main("elf_admission");
}
