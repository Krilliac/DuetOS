// test_pe_loader_pe32_gdi_wave11.cpp — standalone single-TU host test for
// Wave 11 Slice 3:
//   1. VC6 delay-load absolute-VA normalization + rvaHmod bounds/write
//   2. Manifest version / publicKeyToken / processorArchitecture + SxS LRU
//      refcounted cache eviction + VFAT ~N tilde disambiguation
//   3. PE32 cbWndExtra > 4, msvcrt_32 pure-integer %f/%e/%g float formatting,
//      and kernel32_32 FormatMessage %1..%9 positional inserts
//   4. Window-DC PatBlt & Ellipse ROP2 16-op pixel truth table & rasterization
//
// Compiles cleanly under both:
//   Clang: -std=c++23 -Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion -Wsign-conversion
//   MSVC:  /std:c++latest /W4 /WX /wd4127

#include "host_test_helper.h"

#include "loader/manifest.h"
#include "loader/pe_delay_import.h"
#include "subsystems/win32/gdi_surface_math.h"

// Include manifest.cpp directly so this file stays a standalone single-TU
// without requiring any CMakeLists.txt changes.
#include "../../kernel/loader/manifest.cpp"

#include "../../userland/libs/kernel32_32/kernel32_32_fmtmsg.h"
#include "../../userland/libs/msvcrt_32/msvcrt_32_float_fmt.h"
#include "../../userland/libs/user32_32/user32_32_wndextra.h"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

using namespace duetos_host_test;
using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

// ---------------------------------------------------------------------------
// 1. VC6 delay-load absolute-VA normalization + rvaHmod
// ---------------------------------------------------------------------------

void PutLe32(std::vector<u8>& buf, u64 off, u32 v)
{
    buf[off + 0] = static_cast<u8>(v & 0xFFu);
    buf[off + 1] = static_cast<u8>((v >> 8) & 0xFFu);
    buf[off + 2] = static_cast<u8>((v >> 16) & 0xFFu);
    buf[off + 3] = static_cast<u8>((v >> 24) & 0xFFu);
}

void TestDelayLoadVc6AndHmod()
{
    using namespace duetos::loader::delayimp;

    constexpr u64 kPrefBase = 0x00400000ull;
    constexpr u64 kImageSize = 0x00020000ull;

    // Build a raw VC6 descriptor (attributes = 0, absolute VAs).
    std::vector<u8> tbl(2 * kDelayDescriptorSize, 0);
    PutLe32(tbl, 0x00, 0u); // dlattrRva clear (VC6 abs-VA form)
    PutLe32(tbl, 0x04, static_cast<u32>(kPrefBase + 0x2100u));
    PutLe32(tbl, 0x08, static_cast<u32>(kPrefBase + 0x5000u)); // rvaHmod
    PutLe32(tbl, 0x0C, static_cast<u32>(kPrefBase + 0x5010u)); // rvaIAT
    PutLe32(tbl, 0x10, static_cast<u32>(kPrefBase + 0x2200u)); // rvaINT
    PutLe32(tbl, 0x14, static_cast<u32>(kPrefBase + 0x2300u)); // bound IAT
    PutLe32(tbl, 0x18, static_cast<u32>(kPrefBase + 0x2400u)); // unload IAT

    // ReadDelayDescriptor preserves legacy NotRvaForm classification while
    // populating `raw` for the VC6 normalizer.
    DelayDescriptor raw{};
    EXPECT_EQ(static_cast<int>(ReadDelayDescriptor(tbl.data(), tbl.size(), 0, 0, raw)),
              static_cast<int>(DelayDescStatus::NotRvaForm));

    DelayDescriptor norm{};
    EXPECT_EQ(static_cast<int>(NormalizeVc6DelayDescriptor(raw, kPrefBase, kImageSize, norm)),
              static_cast<int>(DelayDescStatus::Ok));
    EXPECT_EQ(norm.attributes, 0u);
    EXPECT_EQ(norm.name_rva, 0x2100u);
    EXPECT_EQ(norm.hmod_rva, 0x5000u);
    EXPECT_EQ(norm.iat_rva, 0x5010u);
    EXPECT_EQ(norm.int_rva, 0x2200u);
    EXPECT_EQ(norm.bound_iat_rva, 0x2300u);
    EXPECT_EQ(norm.unload_iat_rva, 0x2400u);

    // Out-of-bounds VA below preferred_image_base is rejected.
    DelayDescriptor bad_lo = raw;
    bad_lo.name_rva = static_cast<u32>(kPrefBase - 0x10u);
    EXPECT_EQ(static_cast<int>(NormalizeVc6DelayDescriptor(bad_lo, kPrefBase, kImageSize, norm)),
              static_cast<int>(DelayDescStatus::NotRvaForm));

    // Out-of-bounds VA at or past preferred_image_base + image_size is rejected.
    DelayDescriptor bad_hi = raw;
    bad_hi.hmod_rva = static_cast<u32>(kPrefBase + kImageSize);
    EXPECT_EQ(static_cast<int>(NormalizeVc6DelayDescriptor(bad_hi, kPrefBase, kImageSize, norm)),
              static_cast<int>(DelayDescStatus::NotRvaForm));

    // Missing required table (name/IAT/INT == 0) returns MissingTable.
    DelayDescriptor missing_int = raw;
    missing_int.int_rva = 0u;
    EXPECT_EQ(static_cast<int>(NormalizeVc6DelayDescriptor(missing_int, kPrefBase, kImageSize, norm)),
              static_cast<int>(DelayDescStatus::MissingTable));

    // VC6 INT entry normalization: by-name abs VA converts to RVA; ordinals pass through.
    u64 out_ent = 0;
    EXPECT_TRUE(NormalizeVc6DelayThunkEntry(kPrefBase + 0x2280u, /*is_pe32=*/true, kPrefBase, kImageSize, out_ent));
    EXPECT_EQ(out_ent, 0x2280ull);

    const u64 ord32 = (1ull << 31) | 42ull;
    EXPECT_TRUE(NormalizeVc6DelayThunkEntry(ord32, /*is_pe32=*/true, kPrefBase, kImageSize, out_ent));
    EXPECT_EQ(out_ent, ord32);

    const u64 ord64 = (1ull << 63) | 7ull;
    EXPECT_TRUE(NormalizeVc6DelayThunkEntry(ord64, /*is_pe32=*/false, kPrefBase, kImageSize, out_ent));
    EXPECT_EQ(out_ent, ord64);

    EXPECT_FALSE(NormalizeVc6DelayThunkEntry(kPrefBase - 1ull, /*is_pe32=*/true, kPrefBase, kImageSize, out_ent));
    EXPECT_FALSE(NormalizeVc6DelayThunkEntry(kPrefBase + kImageSize, /*is_pe32=*/true, kPrefBase, kImageSize, out_ent));

    // Simulate populating rvaHmod in mapped image memory (after ASLR delta).
    std::vector<u8> mapped_image(static_cast<size_t>(kImageSize), 0);
    constexpr u32 kLoadedHmod32 = 0x10020000u;
    EXPECT_TRUE(u64(norm.hmod_rva) + 4ull <= kImageSize);
    PutLe32(mapped_image, norm.hmod_rva, kLoadedHmod32);
    EXPECT_EQ(DelayLeU32(mapped_image.data() + norm.hmod_rva), kLoadedHmod32);

    // Relocated VC6 streaming path: ApplyRelocationsFromMappedAs already shifted
    // descriptor VAs and INT entries from kPrefBase to kActualBase. Normalizing
    // against h.image_base first succeeds and uses vc6_base == kActualBase for
    // INT entries; unrelocated descriptors fall back cleanly to kPrefBase.
    constexpr u64 kActualBase = 0x01400000ull;
    DelayDescriptor reloc_raw{};
    reloc_raw.attributes = 0u;
    reloc_raw.name_rva = static_cast<u32>(kActualBase + 0x2100u);
    reloc_raw.hmod_rva = static_cast<u32>(kActualBase + 0x5000u);
    reloc_raw.iat_rva = static_cast<u32>(kActualBase + 0x5010u);
    reloc_raw.int_rva = static_cast<u32>(kActualBase + 0x2200u);
    auto normalize_mapped = [&](const DelayDescriptor& d, DelayDescriptor& out_norm, u64& out_base) -> DelayDescStatus
    {
        DelayDescStatus s = NormalizeVc6DelayDescriptor(d, kActualBase, kImageSize, out_norm);
        if (s == DelayDescStatus::Ok)
        {
            out_base = kActualBase;
            return s;
        }
        s = NormalizeVc6DelayDescriptor(d, kPrefBase, kImageSize, out_norm);
        if (s == DelayDescStatus::Ok)
            out_base = kPrefBase;
        return s;
    };
    u64 chosen_base = 0;
    EXPECT_EQ(static_cast<int>(normalize_mapped(reloc_raw, norm, chosen_base)), static_cast<int>(DelayDescStatus::Ok));
    EXPECT_EQ(chosen_base, kActualBase);
    EXPECT_EQ(norm.name_rva, 0x2100u);
    EXPECT_EQ(norm.iat_rva, 0x5010u);
    EXPECT_TRUE(NormalizeVc6DelayThunkEntry(kActualBase + 0x2280u, /*is_pe32=*/true, chosen_base, kImageSize, out_ent));
    EXPECT_EQ(out_ent, 0x2280ull);
    EXPECT_FALSE(NormalizeVc6DelayThunkEntry(kPrefBase + 0x2280u, /*is_pe32=*/true, chosen_base, kImageSize, out_ent));

    // Unrelocated descriptor on an ASLR-shifted image falls back to kPrefBase.
    chosen_base = 0;
    EXPECT_EQ(static_cast<int>(normalize_mapped(raw, norm, chosen_base)), static_cast<int>(DelayDescStatus::Ok));
    EXPECT_EQ(chosen_base, kPrefBase);
    EXPECT_TRUE(NormalizeVc6DelayThunkEntry(kPrefBase + 0x2280u, /*is_pe32=*/true, chosen_base, kImageSize, out_ent));
    EXPECT_EQ(out_ent, 0x2280ull);
}

// ---------------------------------------------------------------------------
// 2. Manifest version/publicKeyToken/arch + SxS eviction + ~1 disambiguation
// ---------------------------------------------------------------------------

void TestManifestIdentityFields()
{
    using duetos::core::CompareSxsVersion;
    using duetos::core::ManifestInfo;
    using duetos::core::ParseManifestXml;
    using duetos::core::ParseSxsVersion;
    using duetos::core::SxsArchMatches;
    using duetos::core::SxsDepMatches;

    const char* xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                      "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
                      "  <dependency><dependentAssembly>"
                      "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\""
                      "      version=\"6.0.19041.1\" processorArchitecture=\"*\""
                      "      publicKeyToken=\"6595B64144CCF1DF\" language=\"*\"/>"
                      "  </dependentAssembly></dependency>"
                      "  <dependency><dependentAssembly>"
                      "    <assemblyIdentity type=\"win32\" name=\"Microsoft.VC90.CRT\""
                      "      version=\"9.0.21022.8\" processorArchitecture=\"amd64\""
                      "      publicKeyToken=\"1fc8b3b9a1e18e3b\"/>"
                      "  </dependentAssembly></dependency>"
                      "  <dependency><dependentAssembly>"
                      "    <assemblyIdentity type=\"win32\" name=\"Legacy.X86.Helper\""
                      "      version=\"1.2.3.4\" processorArchitecture=\"x86\"/>"
                      "  </dependentAssembly></dependency>"
                      "</assembly>";

    const ManifestInfo info = ParseManifestXml(reinterpret_cast<const u8*>(xml), std::strlen(xml));
    EXPECT_TRUE(info.has_manifest);
    EXPECT_EQ(info.sxs_dep_count, 3u);

    EXPECT_STREQ(info.sxs_deps[0], "Microsoft.Windows.Common-Controls");
    EXPECT_TRUE(info.sxs_dep_meta[0].version.valid);
    EXPECT_EQ(info.sxs_dep_meta[0].version.major, 6u);
    EXPECT_EQ(info.sxs_dep_meta[0].version.minor, 0u);
    EXPECT_EQ(info.sxs_dep_meta[0].version.build, 19041u);
    EXPECT_EQ(info.sxs_dep_meta[0].version.revision, 1u);
    EXPECT_STREQ(info.sxs_dep_meta[0].public_key_token, "6595b64144ccf1df");
    EXPECT_STREQ(info.sxs_dep_meta[0].processor_arch, "*");

    EXPECT_STREQ(info.sxs_deps[1], "Microsoft.VC90.CRT");
    EXPECT_TRUE(info.sxs_dep_meta[1].version.valid);
    EXPECT_EQ(info.sxs_dep_meta[1].version.major, 9u);
    EXPECT_EQ(info.sxs_dep_meta[1].version.minor, 0u);
    EXPECT_EQ(info.sxs_dep_meta[1].version.build, 21022u);
    EXPECT_EQ(info.sxs_dep_meta[1].version.revision, 8u);
    EXPECT_STREQ(info.sxs_dep_meta[1].public_key_token, "1fc8b3b9a1e18e3b");
    EXPECT_STREQ(info.sxs_dep_meta[1].processor_arch, "amd64");

    EXPECT_STREQ(info.sxs_deps[2], "Legacy.X86.Helper");
    EXPECT_STREQ(info.sxs_dep_meta[2].processor_arch, "x86");

    // Version parsing edge cases.
    ManifestInfo::SxsVersion v{};
    EXPECT_FALSE(ParseSxsVersion(reinterpret_cast<const u8*>("1.2.3"), 5, &v));
    EXPECT_FALSE(v.valid);
    EXPECT_FALSE(ParseSxsVersion(reinterpret_cast<const u8*>("65536.0.0.0"), 11, &v));
    EXPECT_FALSE(ParseSxsVersion(reinterpret_cast<const u8*>("1.2.3.4x"), 8, &v));
    EXPECT_TRUE(ParseSxsVersion(reinterpret_cast<const u8*>("6.0.0.0"), 7, &v));
    EXPECT_TRUE(CompareSxsVersion(v, info.sxs_dep_meta[0].version) < 0);

    // Architecture & dependency matching.
    EXPECT_TRUE(SxsArchMatches("*", true));
    EXPECT_TRUE(SxsArchMatches("*", false));
    EXPECT_TRUE(SxsArchMatches("msil", true));
    EXPECT_TRUE(SxsArchMatches("x86", true));
    EXPECT_FALSE(SxsArchMatches("x86", false));
    EXPECT_TRUE(SxsArchMatches("amd64", false));
    EXPECT_FALSE(SxsArchMatches("amd64", true));

    EXPECT_TRUE(SxsDepMatches(info, 0, "microsoft.windows.common-controls", &v, "6595B64144CCF1DF", false));
    EXPECT_TRUE(SxsDepMatches(info, 0, "microsoft.windows.common-controls", &v, "6595b64144ccf1df", true));
    EXPECT_FALSE(SxsDepMatches(info, 0, "microsoft.windows.common-controls", &v, "deadbeefdeadbeef", false));
    EXPECT_TRUE(SxsDepMatches(info, 1, "Microsoft.VC90.CRT", nullptr, "1fc8b3b9a1e18e3b", false));
    EXPECT_FALSE(SxsDepMatches(info, 1, "Microsoft.VC90.CRT", nullptr, "1fc8b3b9a1e18e3b", true));
    EXPECT_TRUE(SxsDepMatches(info, 2, "Legacy.X86.Helper", nullptr, nullptr, true));
    EXPECT_FALSE(SxsDepMatches(info, 2, "Legacy.X86.Helper", nullptr, nullptr, false));
}

// Mirror of SxsShortName83Tilde + refcounted LRU cache eviction contract in
// kernel/loader/sxs_dll.cpp so we test exact VFAT ~N disambiguation & LRU
// eviction without linking kernel FAT32/KHeap.
constexpr bool TestIsValidSfnChar(char c)
{
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
        return true;
    switch (c)
    {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '(':
    case ')':
    case '-':
    case '@':
    case '^':
    case '_':
    case '`':
    case '{':
    case '}':
    case '~':
        return true;
    default:
        return false;
    }
}

bool TestSxsShortName83Tilde(const char* name, u32 numeric_tail, char* out, u64 cap)
{
    if (out == nullptr || cap == 0)
        return false;
    out[0] = '\0';
    if (name == nullptr || name[0] == '\0' || numeric_tail == 0 || numeric_tail > 999999u || cap < 13)
        return false;

    u64 dot = 0;
    u64 len = 0;
    bool have_dot = false;
    for (; name[len] != '\0'; ++len)
    {
        if (name[len] == '.')
        {
            dot = len;
            have_dot = true;
        }
    }
    const u64 base_end = have_dot ? dot : len;
    char tail_digits[8];
    u32 dcount = 0;
    u32 t = numeric_tail;
    while (t > 0 && dcount < 6)
    {
        tail_digits[dcount++] = static_cast<char>('0' + (t % 10u));
        t /= 10u;
    }
    const u32 max_stem = 8u - (1u + dcount);
    u64 n = 0;
    for (u64 i = 0; i < base_end && n < max_stem; ++i)
    {
        const char ch = name[i];
        if (ch == ' ' || ch == '.')
            continue;
        out[n++] = TestIsValidSfnChar(ch) ? static_cast<char>(ch >= 'a' && ch <= 'z' ? ch - 32 : ch) : '_';
    }
    if (n == 0)
        return false;
    out[n++] = '~';
    for (u32 i = dcount; i > 0; --i)
        out[n++] = tail_digits[i - 1];
    if (have_dot)
    {
        u32 e = 0;
        for (u64 i = dot + 1; name[i] != '\0' && e < 3; ++i)
        {
            const char ch = name[i];
            if (ch == ' ' || ch == '.')
                continue;
            if (e == 0)
                out[n++] = '.';
            out[n++] = TestIsValidSfnChar(ch) ? static_cast<char>(ch >= 'a' && ch <= 'z' ? ch - 32 : ch) : '_';
            ++e;
        }
    }
    out[n] = '\0';
    return true;
}

struct MockSxsCache
{
    struct Entry
    {
        std::string path;
        u64 len = 0;
        u32 ref_count = 0;
        u64 last_used = 0;
        bool active = false;
    };
    static constexpr u32 kSlots = 3;
    u64 budget = 1000;
    u64 used_bytes = 0;
    u64 seq = 0;
    Entry slots[kSlots]{};

    bool EvictOneLruUnused()
    {
        u32 victim = kSlots;
        u64 oldest = ~u64(0);
        for (u32 i = 0; i < kSlots; ++i)
        {
            if (!slots[i].active || slots[i].ref_count != 0)
                continue;
            if (slots[i].last_used < oldest)
            {
                oldest = slots[i].last_used;
                victim = i;
            }
        }
        if (victim >= kSlots)
            return false;
        used_bytes -= slots[victim].len;
        slots[victim] = {};
        return true;
    }

    bool Acquire(const std::string& path, u64 len)
    {
        for (auto& e : slots)
        {
            if (e.active && e.path == path)
            {
                ++e.ref_count;
                e.last_used = ++seq;
                return true;
            }
        }
        while (used_bytes + len > budget)
        {
            if (!EvictOneLruUnused())
                return false;
        }
        auto place = [&]() -> bool
        {
            for (auto& e : slots)
            {
                if (!e.active)
                {
                    e = Entry{path, len, 1, ++seq, true};
                    used_bytes += len;
                    return true;
                }
            }
            return false;
        };
        if (place())
            return true;
        return EvictOneLruUnused() && place();
    }

    void Release(const std::string& path)
    {
        for (auto& e : slots)
        {
            if (e.active && e.path == path && e.ref_count > 0)
                --e.ref_count;
        }
    }

    bool Contains(const std::string& path) const
    {
        for (const auto& e : slots)
        {
            if (e.active && e.path == path)
                return true;
        }
        return false;
    }
};

void TestSxsTildeAndEviction()
{
    char out[16]{};
    EXPECT_TRUE(TestSxsShortName83Tilde("UnityPlayer.dll", 1, out, sizeof(out)));
    EXPECT_STREQ(out, "UNITYP~1.DLL");
    EXPECT_TRUE(TestSxsShortName83Tilde("UnityPlayer.dll", 2, out, sizeof(out)));
    EXPECT_STREQ(out, "UNITYP~2.DLL");
    EXPECT_TRUE(TestSxsShortName83Tilde("UnityPlayer.dll", 12, out, sizeof(out)));
    EXPECT_STREQ(out, "UNITY~12.DLL");
    EXPECT_TRUE(TestSxsShortName83Tilde("My Cool.Lib.dll", 1, out, sizeof(out)));
    EXPECT_STREQ(out, "MYCOOL~1.DLL");
    EXPECT_FALSE(TestSxsShortName83Tilde("UnityPlayer.dll", 0, out, sizeof(out)));
    EXPECT_FALSE(TestSxsShortName83Tilde("UnityPlayer.dll", 1, out, 8));

    MockSxsCache cache{};
    EXPECT_TRUE(cache.Acquire("/A.DLL", 400));
    EXPECT_TRUE(cache.Acquire("/B.DLL", 400));
    // Both pinned (800 bytes); 400 more exceeds budget and cannot evict pinned entries.
    EXPECT_FALSE(cache.Acquire("/C.DLL", 400));
    // Release A (older) and B (newer), then touch A so B becomes LRU!
    cache.Release("/A.DLL");
    cache.Release("/B.DLL");
    EXPECT_TRUE(cache.Acquire("/A.DLL", 400));
    cache.Release("/A.DLL");
    // Loading C (400) must evict B (LRU) while retaining A!
    EXPECT_TRUE(cache.Acquire("/C.DLL", 400));
    EXPECT_TRUE(cache.Contains("/A.DLL"));
    EXPECT_FALSE(cache.Contains("/B.DLL"));
    EXPECT_TRUE(cache.Contains("/C.DLL"));
    EXPECT_EQ(cache.used_bytes, 800ull);
}

// ---------------------------------------------------------------------------
// 3. PE32 cbWndExtra > 4, %f/%e/%g float formatting, FormatMessage %1..%9
// ---------------------------------------------------------------------------

void TestPe32WndExtra()
{
    user32_wnd_extra_buf buf{};
    user32_wnd_extra_init(&buf, 32);
    EXPECT_EQ(buf.cb_extra, 32u);

    unsigned int prev = 0xDEADBEEFu;
    unsigned int val = 0u;
    EXPECT_TRUE(user32_wnd_extra_set_long(&buf, 0, 0x11111111u, &prev));
    EXPECT_EQ(prev, 0u);
    EXPECT_TRUE(user32_wnd_extra_set_long(&buf, 4, 0x22222222u, &prev));
    EXPECT_TRUE(user32_wnd_extra_set_long(&buf, 12, 0x33333333u, &prev));
    EXPECT_TRUE(user32_wnd_extra_set_long(&buf, 28, 0x44444444u, &prev));

    EXPECT_TRUE(user32_wnd_extra_get_long(&buf, 0, &val));
    EXPECT_EQ(val, 0x11111111u);
    EXPECT_TRUE(user32_wnd_extra_get_long(&buf, 4, &val));
    EXPECT_EQ(val, 0x22222222u);
    EXPECT_TRUE(user32_wnd_extra_get_long(&buf, 12, &val));
    EXPECT_EQ(val, 0x33333333u);
    EXPECT_TRUE(user32_wnd_extra_get_long(&buf, 28, &val));
    EXPECT_EQ(val, 0x44444444u);

    // Overwrite returns previous value.
    EXPECT_TRUE(user32_wnd_extra_set_long(&buf, 12, 0xCAFEBABEu, &prev));
    EXPECT_EQ(prev, 0x33333333u);
    EXPECT_TRUE(user32_wnd_extra_get_long(&buf, 12, &val));
    EXPECT_EQ(val, 0xCAFEBABEu);

    // Out-of-bounds positive and negative offsets fail closed.
    EXPECT_FALSE(user32_wnd_extra_get_long(&buf, 29, &val));
    EXPECT_FALSE(user32_wnd_extra_get_long(&buf, 32, &val));
    EXPECT_FALSE(user32_wnd_extra_set_long(&buf, -4, 1u, &prev));

    // Zero cbWndExtra rejects offset 0; huge cbWndExtra clamps to 256.
    user32_wnd_extra_init(&buf, 0);
    EXPECT_FALSE(user32_wnd_extra_get_long(&buf, 0, &val));
    user32_wnd_extra_init(&buf, 1024);
    EXPECT_EQ(buf.cb_extra, USER32_WND_EXTRA_MAX);
    EXPECT_TRUE(user32_wnd_extra_set_long(&buf, 252, 0x99887766u, &prev));
    EXPECT_TRUE(user32_wnd_extra_get_long(&buf, 252, &val));
    EXPECT_EQ(val, 0x99887766u);
}

void TestPe32FloatFormatting()
{
    char out[64]{};

    msvcrt32_format_double(3.14159265, 'f', -1, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "3.141593");

    msvcrt32_format_double(3.14159265, 'f', 2, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "3.14");

    msvcrt32_format_double(9.999, 'f', 2, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "10.00");

    msvcrt32_format_double(-0.0, 'f', 2, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "-0.00");

    msvcrt32_format_double(0.006, 'f', 2, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "0.01");

    msvcrt32_format_double(0.6, 'f', 0, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "1");

    msvcrt32_format_double(0.6, 'f', 0, 1, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "1.");

    msvcrt32_format_double(0.4, 'f', 0, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "0");

    msvcrt32_format_double(0.4, 'f', 0, 1, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "0.");

    msvcrt32_format_double(-0.6, 'f', 0, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "-1");

    msvcrt32_format_double(-0.4, 'f', 0, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "-0");

    msvcrt32_format_double(-42.5, 'f', 1, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "-42.5");

    msvcrt32_format_double(1234.5, 'e', 2, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "1.23e+03");

    msvcrt32_format_double(0.00125, 'E', 2, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "1.25E-03");

    msvcrt32_format_double(1e120, 'e', 2, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "1.00e+120");

    msvcrt32_format_double(123.45, 'g', 6, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "123.45");

    msvcrt32_format_double(0.0000123, 'g', 3, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "1.23e-05");

    msvcrt32_format_double(1000000.0, 'g', 6, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "1e+06");

    msvcrt32_format_double(std::numeric_limits<double>::infinity(), 'f', 2, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "inf");

    msvcrt32_format_double(-std::numeric_limits<double>::infinity(), 'F', 2, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "-INF");

    msvcrt32_format_double(std::numeric_limits<double>::quiet_NaN(), 'g', 2, 0, 0, 0, out, sizeof(out));
    EXPECT_STREQ(out, "nan");
}

std::string WideToAscii(const unsigned short* w)
{
    std::string s;
    for (size_t i = 0; w[i] != 0u; ++i)
        s.push_back(static_cast<char>(w[i] & 0xFFu));
    return s;
}

void TestPe32FormatMessage()
{
    const unsigned short tmpl[] = {'%', '2', ' ', 'o', 'n', ' ', '%', '1', ' ', '(', '%', '3', '!', 'd', '!',
                                   '/', '%', '4', '!', '0', '4', 'X', '!', ')', '%', '%', '%', 'n', 0};
    const unsigned short arg1[] = {'D', 'u', 'e', 't', 'O', 'S', 0};
    const unsigned short arg2[] = {'W', 'a', 'v', 'e', '1', '1', 0};
    const duet_fm_uptr args[4] = {
        reinterpret_cast<duet_fm_uptr>(arg1),
        reinterpret_cast<duet_fm_uptr>(arg2),
        static_cast<duet_fm_uptr>(static_cast<unsigned int>(-7)),
        static_cast<duet_fm_uptr>(0x2Au),
    };

    unsigned short out[128]{};
    const unsigned int n = duet_fm_format_w(tmpl, DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY, args, 4, 1, out, 128);
    const std::string rendered = WideToAscii(out);
    EXPECT_EQ(n, static_cast<unsigned int>(rendered.size()));
    EXPECT_STREQ(rendered.c_str(), "Wave11 on DuetOS (-7/002A)%\r\n");

    // Narrow string insert with default_wide_str == 0 (FormatMessageA path).
    const unsigned short tmpl_a[] = {'F', 'i', 'l', 'e', ':', ' ', '%', '1', 0};
    const char* narrow_arg = "test.dll";
    const duet_fm_uptr args_a[1] = {reinterpret_cast<duet_fm_uptr>(narrow_arg)};
    const unsigned int na =
        duet_fm_format_w(tmpl_a, DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY, args_a, 1, 0, out, 128);
    EXPECT_EQ(na, 14u);
    const std::string rendered_a = WideToAscii(out);
    EXPECT_STREQ(rendered_a.c_str(), "File: test.dll");

    // FORMAT_MESSAGE_IGNORE_INSERTS leaves %1 literal.
    (void)duet_fm_format_w(tmpl_a, DUET_FM_FROM_STRING | DUET_FM_IGNORE_INSERTS, args_a, 1, 0, out, 128);
    const std::string rendered_ign = WideToAscii(out);
    EXPECT_STREQ(rendered_ign.c_str(), "File: %1");

    // System message catalog coverage.
    EXPECT_STREQ(duet_fm_system_message_a(0u), "The operation completed successfully.");
    EXPECT_STREQ(duet_fm_system_message_a(2u), "The system cannot find the file specified.");
    EXPECT_STREQ(duet_fm_system_message_a(5u), "Access is denied.");
    EXPECT_STREQ(duet_fm_system_message_a(87u), "The parameter is incorrect.");
}

// ---------------------------------------------------------------------------
// 4. Window-DC PatBlt & Ellipse ROP2 pixel truth table & rasterization
// ---------------------------------------------------------------------------

void TestWindowDcRop2TruthTableAndRaster()
{
    using namespace duetos::subsystems::win32;

    constexpr u32 kDst = 0x00A53C0Fu;
    constexpr u32 kSrc = 0x005AC3F0u;

    // Verify every one of the 16 Win32 R2_* binary raster ops bit-for-bit.
    struct Rop2Expect
    {
        u8 op;
        u32 expected;
        bool needs_dst;
    };
    const Rop2Expect kTable[16] = {
        {kRop2Black, 0x00000000u, false},
        {kRop2NotMergePen, (~(kDst | kSrc)) & 0x00FFFFFFu, true},
        {kRop2MaskNotPen, (kDst & ~kSrc) & 0x00FFFFFFu, true},
        {kRop2NotCopyPen, (~kSrc) & 0x00FFFFFFu, false},
        {kRop2MaskPenNot, (kSrc & ~kDst) & 0x00FFFFFFu, true},
        {kRop2Not, (~kDst) & 0x00FFFFFFu, true},
        {kRop2XorPen, (kDst ^ kSrc) & 0x00FFFFFFu, true},
        {kRop2NotMaskPen, (~(kDst & kSrc)) & 0x00FFFFFFu, true},
        {kRop2MaskPen, (kDst & kSrc) & 0x00FFFFFFu, true},
        {kRop2NotXorPen, (~(kDst ^ kSrc)) & 0x00FFFFFFu, true},
        {kRop2Nop, kDst, true},
        {kRop2MergeNotPen, (kDst | ~kSrc) & 0x00FFFFFFu, true},
        {kRop2CopyPen, kSrc, false},
        {kRop2MergePenNot, (kSrc | ~kDst) & 0x00FFFFFFu, true},
        {kRop2MergePen, (kDst | kSrc) & 0x00FFFFFFu, true},
        {kRop2White, 0x00FFFFFFu, false},
    };

    for (const auto& row : kTable)
    {
        EXPECT_TRUE(Rop2ModeValid(row.op));
        EXPECT_EQ(Rop2Apply(row.op, kDst, kSrc), row.expected);
        EXPECT_EQ(Rop2NeedsDst(row.op), row.needs_dst);
    }
    EXPECT_FALSE(Rop2ModeValid(0));
    EXPECT_FALSE(Rop2ModeValid(17));

    // Simulate Window-DC PatBlt ROP2 (including R2_XORPEN double-pass round-trip
    // and bounds clipping).
    constexpr u32 kW = 16;
    constexpr u32 kH = 16;
    std::vector<u32> fb(kW * kH, kDst);

    auto patblt_rop2 = [&](i32 x, i32 y, i32 w, i32 h, u32 brush, u8 rop2)
    {
        if (rop2 == kRop2Nop || w <= 0 || h <= 0)
            return;
        i64 x0 = x < 0 ? 0 : x;
        i64 y0 = y < 0 ? 0 : y;
        i64 x1 = static_cast<i64>(x) + w;
        i64 y1 = static_cast<i64>(y) + h;
        if (x1 > static_cast<i64>(kW))
            x1 = kW;
        if (y1 > static_cast<i64>(kH))
            y1 = kH;
        for (i64 yy = y0; yy < y1; ++yy)
        {
            for (i64 xx = x0; xx < x1; ++xx)
            {
                u32& px = fb[static_cast<size_t>(yy) * kW + static_cast<size_t>(xx)];
                px = Rop2Apply(rop2, px, brush);
            }
        }
    };

    patblt_rop2(-2, -2, 6, 6, kSrc, kRop2XorPen);
    EXPECT_EQ(fb[0], (kDst ^ kSrc) & 0x00FFFFFFu);
    EXPECT_EQ(fb[3 * kW + 3], (kDst ^ kSrc) & 0x00FFFFFFu);
    EXPECT_EQ(fb[4 * kW + 4], kDst); // outside clipped rect
    // Second XOR restores original pixels bit-for-bit.
    patblt_rop2(-2, -2, 6, 6, kSrc, kRop2XorPen);
    EXPECT_EQ(fb[0], kDst);
    EXPECT_EQ(fb[3 * kW + 3], kDst);

    // Simulate Window-DC Ellipse ROP2: interior gets brush ROP2, corners of
    // bounding box stay untouched.
    constexpr i32 kEx = 2;
    constexpr i32 kEy = 2;
    constexpr i32 kEw = 12;
    constexpr i32 kEh = 12;
    const i64 a = kEw / 2;
    const i64 b = kEh / 2;
    const i64 cx = kEx + a;
    const i64 cy = kEy + b;
    const u64 a2 = static_cast<u64>(a * a);
    const u64 b2 = static_cast<u64>(b * b);
    const u64 a2b2 = a2 * b2;

    for (i64 yy = kEy; yy < kEy + kEh; ++yy)
    {
        for (i64 xx = kEx; xx < kEx + kEw; ++xx)
        {
            const u64 dx = static_cast<u64>(xx >= cx ? xx - cx : cx - xx);
            const u64 dy = static_cast<u64>(yy >= cy ? yy - cy : cy - yy);
            if (dx * dx * b2 + dy * dy * a2 <= a2b2)
            {
                u32& px = fb[static_cast<size_t>(yy) * kW + static_cast<size_t>(xx)];
                px = Rop2Apply(kRop2Not, px, kSrc);
            }
        }
    }
    // Center pixel is inside ellipse -> inverted (~kDst).
    EXPECT_EQ(fb[static_cast<size_t>(cy) * kW + static_cast<size_t>(cx)], (~kDst) & 0x00FFFFFFu);
    // Bounding-box corner (2, 2) is outside ellipse -> untouched (kDst).
    EXPECT_EQ(fb[static_cast<size_t>(kEy) * kW + static_cast<size_t>(kEx)], kDst);
}

} // namespace

int main()
{
    TestDelayLoadVc6AndHmod();
    TestManifestIdentityFields();
    TestSxsTildeAndEviction();
    TestPe32WndExtra();
    TestPe32FloatFormatting();
    TestPe32FormatMessage();
    TestWindowDcRop2TruthTableAndRaster();
    return finish_main("pe_loader_pe32_gdi_wave11");
}
