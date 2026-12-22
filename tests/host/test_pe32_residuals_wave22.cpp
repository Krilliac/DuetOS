// test_pe32_residuals_wave22.cpp — standalone single-TU host unit test for
// Wave 22 Track 4 PE32 (*_32) residual depth & hardening:
//   1. kernel32_32 VirtualQuery 28-byte MEMORY_BASIC_INFORMATION / 48-byte
//      SYS_PROCESS_VM_QUERY wire unpacking, MEM_FREE normalization, and
//      bounded forward contiguous-region coalescing
//   2. kernel32_32 FormatMessageA/W %1..%9 positional inserts, !printf-spec!,
//      %%/%n/%r/%t/%0 escapes, va_list* vs FORMAT_MESSAGE_ARGUMENT_ARRAY,
//      FORMAT_MESSAGE_IGNORE_INSERTS, and small-buffer truncation
//   3. kernel32_32 DebugBreak / STATUS_BREAKPOINT (0x80000003) SEH3 + UEF
//      delivery without crashing when handled or undebugged
//   4. msvcrt_32 pure-integer IEEE-754 %f/%F/%e/%E/%g/%G formatting (including
//      subnormals, rounding carries, sign-before-zero-padding, non-finite
//      values, and truncation caps) + _initterm / _initterm_e table walks +
//      SetUnhandledExceptionFilter atomic slot forwarding
//   5. user32_32 cbWndExtra > 4 storage, bounds clamping, OOB rejection, and
//      GWL_* / GWLP_* negative-index isolation
//
// Compiles cleanly under both:
//   Clang: -std=c++23 -Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion -Wsign-conversion
//   MSVC:  /std:c++23 /W4 /WX /wd4127

#include "host_test_helper.h"

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "../../userland/libs/common/duet_seh32.h"
#include "../../userland/libs/kernel32_32/kernel32_32_fmtmsg.h"
#include "../../userland/libs/msvcrt_32/msvcrt_32_float_fmt.h"
#include "../../userland/libs/user32_32/user32_32_wndextra.h"

#include <memory>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

using namespace duetos_host_test;

namespace
{

// ---------------------------------------------------------------------------
// 1. VirtualQuery 32-bit MBI28 <-> 48-byte SYS_PROCESS_VM_QUERY wire model
// ---------------------------------------------------------------------------

struct SimMbi32
{
    std::uint32_t BaseAddress;
    std::uint32_t AllocationBase;
    std::uint32_t AllocationProtect;
    std::uint32_t RegionSize;
    std::uint32_t State;
    std::uint32_t Protect;
    std::uint32_t Type;
};

struct SimMbi64Wire
{
    std::uint64_t BaseAddress;
    std::uint64_t AllocationBase;
    std::uint32_t AllocationProtect;
    std::uint32_t _pad0;
    std::uint64_t RegionSize;
    std::uint32_t State;
    std::uint32_t Protect;
    std::uint32_t Type;
    std::uint32_t _pad1;
};

static_assert(sizeof(SimMbi32) == 28u, "i386 MEMORY_BASIC_INFORMATION must be 28 bytes");
static_assert(offsetof(SimMbi32, BaseAddress) == 0u);
static_assert(offsetof(SimMbi32, AllocationBase) == 4u);
static_assert(offsetof(SimMbi32, AllocationProtect) == 8u);
static_assert(offsetof(SimMbi32, RegionSize) == 12u);
static_assert(offsetof(SimMbi32, State) == 16u);
static_assert(offsetof(SimMbi32, Protect) == 20u);
static_assert(offsetof(SimMbi32, Type) == 24u);

static_assert(sizeof(SimMbi64Wire) == 48u, "SYS_PROCESS_VM_QUERY wire struct must be 48 bytes");
static_assert(offsetof(SimMbi64Wire, BaseAddress) == 0u);
static_assert(offsetof(SimMbi64Wire, AllocationBase) == 8u);
static_assert(offsetof(SimMbi64Wire, AllocationProtect) == 16u);
static_assert(offsetof(SimMbi64Wire, RegionSize) == 24u);
static_assert(offsetof(SimMbi64Wire, State) == 32u);
static_assert(offsetof(SimMbi64Wire, Protect) == 36u);
static_assert(offsetof(SimMbi64Wire, Type) == 40u);

constexpr std::uint32_t kMemCommit = 0x00001000u;
constexpr std::uint32_t kMemFree = 0x00010000u;
constexpr std::uint32_t kMemPrivate = 0x00020000u;
constexpr std::uint32_t kPageNoAccess = 0x01u;
constexpr std::uint32_t kPageReadOnly = 0x02u;
constexpr std::uint32_t kPageReadWrite = 0x04u;
constexpr std::uint32_t kPageExecRead = 0x20u;
constexpr std::uint32_t kVmUserLimit = 0x80000000u;
constexpr std::uint32_t kCoalesceCommitPages = 64u;
constexpr std::uint32_t kCoalesceFreePages = 16u;

struct SimVmPage
{
    std::uint32_t va;
    std::uint32_t state;
    std::uint32_t protect;
    std::uint32_t type;
};

int SimSysVmQuery(const std::vector<SimVmPage>& pages, std::uint32_t probe_va, SimMbi64Wire* out)
{
    if (out == nullptr)
        return static_cast<int>(0xC000000Du);
    const std::uint32_t page_va = probe_va & ~0xFFFu;
    std::memset(out, 0, sizeof(*out));
    out->BaseAddress = page_va;
    out->AllocationBase = page_va;
    out->RegionSize = 4096u;
    out->State = kMemFree;
    for (const auto& p : pages)
    {
        if (p.va == page_va)
        {
            out->State = p.state;
            out->AllocationProtect = p.protect;
            out->Protect = p.protect;
            out->Type = p.type;
            return 0;
        }
    }
    return 0;
}

std::uint32_t SimVirtualQuery32(const std::vector<SimVmPage>& pages, std::uint32_t addr, SimMbi32* out,
                                std::uint32_t len, std::uint32_t* last_err)
{
    if (out == nullptr || len < sizeof(*out))
    {
        *last_err = 87u;
        return 0u;
    }
    SimMbi64Wire wire{};
    const int st = SimSysVmQuery(pages, addr, &wire);
    if (st != 0)
    {
        *last_err = (static_cast<std::uint32_t>(st) == 0xC0000005u) ? 998u : 87u;
        return 0u;
    }

    const std::uint32_t base_va = static_cast<std::uint32_t>(wire.BaseAddress);
    std::uint32_t region_size =
        (wire.RegionSize > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : static_cast<std::uint32_t>(wire.RegionSize);
    const std::uint32_t state = wire.State;
    const std::uint32_t prot = (state == kMemFree) ? kPageNoAccess : wire.Protect;
    const std::uint32_t alloc_prot = (state == kMemFree) ? 0u : wire.AllocationProtect;
    const std::uint32_t type = (state == kMemFree) ? 0u : wire.Type;

    const std::uint32_t max_pages = (state == kMemFree) ? kCoalesceFreePages : kCoalesceCommitPages;
    if (region_size != 0u && base_va < kVmUserLimit)
    {
        std::uint32_t probed = 1u;
        while (probed < max_pages)
        {
            const std::uint32_t next_va = base_va + region_size;
            if (next_va <= base_va || next_va >= kVmUserLimit)
                break;
            SimMbi64Wire next_wire{};
            if (SimSysVmQuery(pages, next_va, &next_wire) != 0)
                break;
            const std::uint32_t next_state = next_wire.State;
            const std::uint32_t next_prot = (next_state == kMemFree) ? kPageNoAccess : next_wire.Protect;
            const std::uint32_t next_type = (next_state == kMemFree) ? 0u : next_wire.Type;
            const std::uint32_t next_sz =
                (next_wire.RegionSize > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : static_cast<std::uint32_t>(next_wire.RegionSize);
            if (next_state != state || next_prot != prot || next_type != type || next_sz == 0u)
                break;
            if (next_sz > kVmUserLimit - next_va)
                break;
            region_size += next_sz;
            ++probed;
        }
    }

    out->BaseAddress = base_va;
    out->AllocationBase = (state == kMemFree) ? 0u : static_cast<std::uint32_t>(wire.AllocationBase);
    out->AllocationProtect = alloc_prot;
    out->RegionSize = region_size;
    out->State = state;
    out->Protect = prot;
    out->Type = type;
    return static_cast<std::uint32_t>(sizeof(*out));
}

void TestVirtualQuery32Contract()
{
    std::vector<SimVmPage> pages;
    // 4 contiguous RW pages at 0x10000000..0x10003FFF, followed by 2 RX pages, followed by 1 RO page.
    for (std::uint32_t i = 0; i < 4u; ++i)
        pages.push_back({0x10000000u + i * 4096u, kMemCommit, kPageReadWrite, kMemPrivate});
    for (std::uint32_t i = 0; i < 2u; ++i)
        pages.push_back({0x10004000u + i * 4096u, kMemCommit, kPageExecRead, kMemPrivate});
    pages.push_back({0x10006000u, kMemCommit, kPageReadOnly, kMemPrivate});

    SimMbi32 mbi{};
    std::uint32_t err = 0u;

    constexpr std::uint32_t kMbiLen = static_cast<std::uint32_t>(sizeof(mbi));

    // Buffer-size rejection (< 28 bytes or NULL).
    EXPECT_EQ(SimVirtualQuery32(pages, 0x10000123u, nullptr, 28u, &err), 0u);
    EXPECT_EQ(err, 87u);
    err = 0u;
    EXPECT_EQ(SimVirtualQuery32(pages, 0x10000123u, &mbi, 27u, &err), 0u);
    EXPECT_EQ(err, 87u);

    // Mid-page probe coalesces forward across all 4 RW pages and stops at RX boundary.
    EXPECT_EQ(SimVirtualQuery32(pages, 0x10000123u, &mbi, kMbiLen, &err), 28u);
    EXPECT_EQ(mbi.BaseAddress, 0x10000000u);
    EXPECT_EQ(mbi.AllocationBase, 0x10000000u);
    EXPECT_EQ(mbi.RegionSize, 4u * 4096u);
    EXPECT_EQ(mbi.State, kMemCommit);
    EXPECT_EQ(mbi.Protect, kPageReadWrite);
    EXPECT_EQ(mbi.Type, kMemPrivate);

    // Mid-region probe starts at queried page and reports remaining 2 RW pages.
    EXPECT_EQ(SimVirtualQuery32(pages, 0x10002FFFu, &mbi, kMbiLen, &err), 28u);
    EXPECT_EQ(mbi.BaseAddress, 0x10002000u);
    EXPECT_EQ(mbi.RegionSize, 2u * 4096u);
    EXPECT_EQ(mbi.Protect, kPageReadWrite);

    // RX region coalesces both RX pages and stops at RO page.
    EXPECT_EQ(SimVirtualQuery32(pages, 0x10004010u, &mbi, kMbiLen, &err), 28u);
    EXPECT_EQ(mbi.BaseAddress, 0x10004000u);
    EXPECT_EQ(mbi.RegionSize, 2u * 4096u);
    EXPECT_EQ(mbi.Protect, kPageExecRead);

    // Unmapped region normalizes AllocationBase=0, AllocationProtect=0, Protect=PAGE_NOACCESS, Type=0,
    // and caps free-page coalescing at kCoalesceFreePages (64 KiB).
    EXPECT_EQ(SimVirtualQuery32(pages, 0x20000050u, &mbi, kMbiLen, &err), 28u);
    EXPECT_EQ(mbi.BaseAddress, 0x20000000u);
    EXPECT_EQ(mbi.AllocationBase, 0u);
    EXPECT_EQ(mbi.AllocationProtect, 0u);
    EXPECT_EQ(mbi.RegionSize, kCoalesceFreePages * 4096u);
    EXPECT_EQ(mbi.State, kMemFree);
    EXPECT_EQ(mbi.Protect, kPageNoAccess);
    EXPECT_EQ(mbi.Type, 0u);

    // User-ceiling boundary stop: never wraps past 0x80000000.
    EXPECT_EQ(SimVirtualQuery32(pages, 0x7FFFE000u, &mbi, kMbiLen, &err), 28u);
    EXPECT_EQ(mbi.BaseAddress, 0x7FFFE000u);
    EXPECT_EQ(mbi.RegionSize, 2u * 4096u);
}

// ---------------------------------------------------------------------------
// 2. FormatMessage %1..%9 positional inserts, escapes, va_list* vs array
// ---------------------------------------------------------------------------

std::vector<unsigned short> AsciiToWide(const char* s)
{
    std::vector<unsigned short> w;
    for (std::size_t i = 0; s[i] != '\0'; ++i)
        w.push_back(static_cast<unsigned short>(static_cast<unsigned char>(s[i])));
    w.push_back(0u);
    return w;
}

std::string WideToAscii(const unsigned short* w)
{
    std::string out;
    for (std::size_t i = 0; w[i] != 0u; ++i)
        out.push_back(static_cast<char>(w[i] & 0xFFu));
    return out;
}

const duet_fm_uptr* SimResolveFmArgs(std::uint32_t flags, void* arguments, unsigned int* out_count)
{
    if (arguments == nullptr || (flags & DUET_FM_IGNORE_INSERTS) != 0u)
    {
        *out_count = 0u;
        return nullptr;
    }
    *out_count = 9u;
    if ((flags & DUET_FM_ARGUMENT_ARRAY) != 0u)
        return reinterpret_cast<const duet_fm_uptr*>(arguments);
    // va_list* indirection: *arguments points to contiguous pointer-sized slots.
    const duet_fm_uptr* va_slots = *reinterpret_cast<const duet_fm_uptr* const*>(arguments);
    if (va_slots == nullptr)
        *out_count = 0u;
    return va_slots;
}

void TestFormatMessagePositionalAndEscapes()
{
    // All 9 positional slots, reordered + repeated + typed !spec! + escapes (%%, %n, %r, %t).
    const auto tmpl = AsciiToWide("%9-%1-%2!d!-%3!i!-%4!u!-%5!x!-%6!04X!-%7!c!-%8!-5s!|%1|%%|%t|%r|%n");
    const auto w1 = AsciiToWide("alpha");
    const auto w8 = AsciiToWide("hi");
    const auto w9 = AsciiToWide("nine");

    duet_fm_uptr slots[9] = {
        reinterpret_cast<duet_fm_uptr>(w1.data()),
        static_cast<duet_fm_uptr>(static_cast<std::uint32_t>(-2147483647 - 1)), // INT32_MIN
        static_cast<duet_fm_uptr>(42u),
        static_cast<duet_fm_uptr>(0xFFFFFFFFu),
        static_cast<duet_fm_uptr>(0x1aBu),
        static_cast<duet_fm_uptr>(0x00C3u),
        static_cast<duet_fm_uptr>('Z'),
        reinterpret_cast<duet_fm_uptr>(w8.data()),
        reinterpret_cast<duet_fm_uptr>(w9.data()),
    };

    // Exercise FORMAT_MESSAGE_ARGUMENT_ARRAY path.
    unsigned int argc = 0u;
    const duet_fm_uptr* resolved_arr = SimResolveFmArgs(DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY, slots, &argc);
    EXPECT_EQ(argc, 9u);

    unsigned short out[256]{};
    const unsigned int n_arr =
        duet_fm_format_w(tmpl.data(), DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY, resolved_arr, argc, 1, out, 256u);
    const std::string s_arr = WideToAscii(out);
    EXPECT_EQ(n_arr, static_cast<unsigned int>(s_arr.size()));
    EXPECT_STREQ(s_arr.c_str(), "nine-alpha--2147483648-42-4294967295-1ab-00C3-Z-hi   |alpha|%|\t|\r|\r\n");

    // Exercise va_list* indirection path (without FORMAT_MESSAGE_ARGUMENT_ARRAY).
    const duet_fm_uptr* fake_valist = slots;
    const duet_fm_uptr* resolved_va = SimResolveFmArgs(DUET_FM_FROM_STRING, &fake_valist, &argc);
    EXPECT_EQ(argc, 9u);
    unsigned short out_va[256]{};
    const unsigned int n_va = duet_fm_format_w(tmpl.data(), DUET_FM_FROM_STRING, resolved_va, argc, 1, out_va, 256u);
    EXPECT_EQ(n_va, n_arr);
    const std::string s_va = WideToAscii(out_va);
    EXPECT_STREQ(s_va.c_str(), s_arr.c_str());

    // %0 terminates output early; trailing '%' emits literal '%'; %. and %! emit literal char.
    const auto tmpl_esc = AsciiToWide("A%!B%.C%0IGNORED");
    const unsigned int n_esc = duet_fm_format_w(tmpl_esc.data(), DUET_FM_FROM_STRING, nullptr, 0u, 1, out, 256u);
    EXPECT_EQ(n_esc, 5u);
    const std::string s_esc = WideToAscii(out);
    EXPECT_STREQ(s_esc.c_str(), "A!B.C");

    const auto tmpl_trail = AsciiToWide("end%");
    const unsigned int n_trail = duet_fm_format_w(tmpl_trail.data(), DUET_FM_FROM_STRING, nullptr, 0u, 1, out, 256u);
    EXPECT_EQ(n_trail, 4u);
    const std::string s_trail = WideToAscii(out);
    EXPECT_STREQ(s_trail.c_str(), "end%");

    // Narrow default with explicit !ls! and !hs! overrides (FormatMessageA path).
    const auto tmpl_mixed = AsciiToWide("A=%1 B=%2!ls! C=%3!hs! D=%4!S!");
    const char* narrow_a = "narrow";
    const auto wide_b = AsciiToWide("WIDE");
    const char* narrow_c = "explicit_h";
    const auto wide_d = AsciiToWide("OPPOSITE");
    duet_fm_uptr mixed_args[4] = {
        reinterpret_cast<duet_fm_uptr>(narrow_a),
        reinterpret_cast<duet_fm_uptr>(wide_b.data()),
        reinterpret_cast<duet_fm_uptr>(narrow_c),
        reinterpret_cast<duet_fm_uptr>(wide_d.data()),
    };
    const unsigned int n_mix =
        duet_fm_format_w(tmpl_mixed.data(), DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY, mixed_args, 4u, 0, out, 256u);
    const std::string s_mix = WideToAscii(out);
    EXPECT_STREQ(s_mix.c_str(), "A=narrow B=WIDE C=explicit_h D=OPPOSITE");
    EXPECT_EQ(n_mix, 39u);

    // FORMAT_MESSAGE_IGNORE_INSERTS leaves %1 and %n untouched.
    const auto tmpl_ign = AsciiToWide("raw %1 %n %%");
    const unsigned int n_ign =
        duet_fm_format_w(tmpl_ign.data(), DUET_FM_FROM_STRING | DUET_FM_IGNORE_INSERTS, mixed_args, 4u, 0, out, 256u);
    EXPECT_EQ(n_ign, 12u);
    const std::string s_ign = WideToAscii(out);
    EXPECT_STREQ(s_ign.c_str(), "raw %1 %n %%");

    // Missing / NULL insert arguments skip gracefully; small output buffers NUL-terminate safely.
    const auto tmpl_miss = AsciiToWide("[%1:%2]");
    duet_fm_uptr one_arg[1] = {0u}; // NULL string pointer in slot 0; slot 1 missing
    const unsigned int n_miss =
        duet_fm_format_w(tmpl_miss.data(), DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY, one_arg, 1u, 1, out, 256u);
    EXPECT_EQ(n_miss, 3u);
    const std::string s_miss = WideToAscii(out);
    EXPECT_STREQ(s_miss.c_str(), "[:]");

    unsigned short tiny[5]{0xFFFFu, 0xFFFFu, 0xFFFFu, 0xFFFFu, 0xFFFFu};
    const unsigned int need_tiny =
        duet_fm_format_w(tmpl_mixed.data(), DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY, mixed_args, 4u, 0, tiny, 5u);
    EXPECT_EQ(need_tiny, 39u);
    EXPECT_EQ(tiny[4], 0u);
    const std::string s_tiny = WideToAscii(tiny);
    EXPECT_STREQ(s_tiny.c_str(), "A=na");

    // Sizing query (out == nullptr, cap == 0) returns exact required length without dereferencing out.
    const unsigned int need_probe = duet_fm_format_w(tmpl_mixed.data(), DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY,
                                                     mixed_args, 4u, 0, nullptr, 0u);
    EXPECT_EQ(need_probe, 39u);

    // !printf-spec! precision: a field without a NUL is not read past it, and
    // '*' takes the insert's own argument, then the ones after it. Exact-size
    // heap blocks, so AddressSanitizer sees any read beyond the field.
    std::unique_ptr<char[]> bytes(new char[8]);
    std::memcpy(bytes.get(), ".textbss", 8);
    std::unique_ptr<unsigned short[]> units(new unsigned short[8]);
    for (int i = 0; i < 8; ++i)
        units[static_cast<std::size_t>(i)] = static_cast<unsigned short>(bytes[static_cast<std::size_t>(i)]);
    const duet_fm_uptr b = reinterpret_cast<duet_fm_uptr>(bytes.get());
    const duet_fm_uptr w = reinterpret_cast<duet_fm_uptr>(units.get());
    const duet_fm_uptr minus1 = static_cast<duet_fm_uptr>(0xFFFFFFFFu);
    const auto abc = AsciiToWide("abc");
    const duet_fm_uptr z = reinterpret_cast<duet_fm_uptr>(abc.data());
    struct PrecisionCase
    {
        const char* tmpl;
        duet_fm_uptr args[4];
        const char* want;
    };
    const PrecisionCase cases[] = {
        {"%1!.8s!", {w}, ".textbss"},
        {"[%1!10.8s!]", {w}, "[  .textbss]"},
        {"[%1!-10.8hs!]", {b}, "[.textbss  ]"},
        {"%1!.4hS!", {b}, ".tex"},
        {"%1!.4lS!", {w}, ".tex"},
        {"%1!.4S!", {b}, ".tex"},
        {"[%1!.0s!%2!.s!]", {w, w}, "[]"},
        {"%1!.*s!", {8, w}, ".textbss"},
        {"%1!.*s!", {0, w}, ""},
        {"%1!.*s!", {minus1, z}, "abc"},
        {"%1!*.*s! %4!d!", {6, 4, w, 42}, "  .tex 42"},
        {"[%1!*.*s!]", {static_cast<duet_fm_uptr>(static_cast<std::uint32_t>(-6)), 4, w}, "[.tex  ]"},
        {"%1!.4X! %2!5.3d!", {0xBEu, 5}, "00BE   005"},
        {"%1!.*s!", {0x7FFFFFFFu, z}, "abc"},
        {"[%1!*s!]", {0x80000000u, z}, "[abc]"},
        {"[%9!*.*s!]", {w}, "[]"}, // arguments that are not there
    };
    for (const PrecisionCase& c : cases)
    {
        std::memset(out, 0x23, sizeof(out));
        const auto t = AsciiToWide(c.tmpl);
        const unsigned int n =
            duet_fm_format_w(t.data(), DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY, c.args, 4u, 1, out, 256u);
        const std::string got = WideToAscii(out);
        EXPECT_STREQ(got.c_str(), c.want);
        EXPECT_EQ(n, static_cast<unsigned int>(std::strlen(c.want)));
    }
}

// ---------------------------------------------------------------------------
// 3. DebugBreak / STATUS_BREAKPOINT (0x80000003) SEH + UEF safe delivery
// ---------------------------------------------------------------------------

constexpr duet32_u32 kStatusBreakpoint = 0x80000003u;

struct BreakpointHarnessState
{
    int seh_calls = 0;
    duet32_u32 seh_code = 0u;
    int seh_disposition = DUET32_DISPOSITION_CONTINUE_SEARCH;
    int uef_calls = 0;
    duet32_u32 uef_code = 0u;
    long uef_return = 1L;
    int debug_log_calls = 0;
};

BreakpointHarnessState g_bp_state;

int MockBreakpointSehHandler(DUET32_EXCEPTION_RECORD* rec, void* /*frame*/, DUET32_CONTEXT* /*ctx*/,
                             void* /*dispatcher*/)
{
    ++g_bp_state.seh_calls;
    g_bp_state.seh_code = rec ? rec->ExceptionCode : 0u;
    return g_bp_state.seh_disposition;
}

using SimUefFn = long (*)(DUET32_EXCEPTION_POINTERS*);
std::atomic<SimUefFn> g_sim_uef{nullptr};

long MockBreakpointUef(DUET32_EXCEPTION_POINTERS* ptrs)
{
    ++g_bp_state.uef_calls;
    g_bp_state.uef_code = (ptrs && ptrs->ExceptionRecord) ? ptrs->ExceptionRecord->ExceptionCode : 0u;
    return g_bp_state.uef_return;
}

SimUefFn SimSetUnhandledExceptionFilter(SimUefFn next)
{
    return g_sim_uef.exchange(next, std::memory_order_seq_cst);
}

void SimDebugBreak32()
{
    const DUET32_SEH_REGISTRATION* head = duet_seh32_get_chain_head();
    const bool has_seh = (head != nullptr && !duet_seh32_is_end_frame(head));
    const SimUefFn uef = g_sim_uef.load(std::memory_order_acquire);
    if (has_seh || uef != nullptr)
    {
        DUET32_EXCEPTION_RECORD rec{};
        rec.ExceptionCode = kStatusBreakpoint;
        DUET32_CONTEXT ctx{};
        duet_seh32_capture_context_inline(&ctx);
        if (duet_seh32_dispatch(&rec, &ctx) == DUET32_DISPATCH_CONTINUE_EXECUTION)
        {
            duet_seh32_restore_context(&ctx);
            return;
        }
        DUET32_EXCEPTION_POINTERS ptrs{&rec, &ctx};
        if (uef != nullptr && uef(&ptrs) == -1L)
        {
            duet_seh32_restore_context(&ctx);
            return;
        }
        duet_seh32_terminate(kStatusBreakpoint);
        return;
    }
    ++g_bp_state.debug_log_calls;
}

void TestDebugBreakDelivery()
{
    // Case A: no SEH frame, no UEF -> safe diagnostic return, no crash/terminate.
    duet_seh32_host_reset();
    g_bp_state = {};
    SimSetUnhandledExceptionFilter(nullptr);
    SimDebugBreak32();
    EXPECT_EQ(g_bp_state.debug_log_calls, 1);
    EXPECT_EQ(duet_seh32_host_env()->terminate_called, 0);

    // Case B: SEH frame catches STATUS_BREAKPOINT and continues execution cleanly.
    duet_seh32_host_reset();
    g_bp_state = {};
    g_bp_state.seh_disposition = DUET32_DISPOSITION_CONTINUE_EXECUTION;
    DUET32_SEH_REGISTRATION reg{};
    reg.Next = reinterpret_cast<DUET32_SEH_REGISTRATION*>(static_cast<duet32_uintptr>(0xFFFFFFFFu));
    reg.Handler = MockBreakpointSehHandler;
    duet_seh32_set_chain_head(&reg);

    SimDebugBreak32();
    EXPECT_EQ(g_bp_state.seh_calls, 1);
    EXPECT_EQ(g_bp_state.seh_code, kStatusBreakpoint);
    EXPECT_EQ(duet_seh32_host_env()->restore_called, 1);
    EXPECT_EQ(duet_seh32_host_env()->terminate_called, 0);

    // Case C: SEH returns CONTINUE_SEARCH; UEF catches STATUS_BREAKPOINT and returns CONTINUE_EXECUTION (-1).
    duet_seh32_host_reset();
    g_bp_state = {};
    g_bp_state.seh_disposition = DUET32_DISPOSITION_CONTINUE_SEARCH;
    g_bp_state.uef_return = -1L;
    duet_seh32_set_chain_head(&reg);
    EXPECT_EQ(SimSetUnhandledExceptionFilter(MockBreakpointUef), static_cast<SimUefFn>(nullptr));

    SimDebugBreak32();
    EXPECT_EQ(g_bp_state.seh_calls, 1);
    EXPECT_EQ(g_bp_state.uef_calls, 1);
    EXPECT_EQ(g_bp_state.uef_code, kStatusBreakpoint);
    EXPECT_EQ(duet_seh32_host_env()->restore_called, 1);
    EXPECT_EQ(duet_seh32_host_env()->terminate_called, 0);

    // Verify SetUnhandledExceptionFilter atomic swap returns previous handler.
    EXPECT_EQ(SimSetUnhandledExceptionFilter(nullptr), MockBreakpointUef);
    EXPECT_EQ(SimSetUnhandledExceptionFilter(nullptr), static_cast<SimUefFn>(nullptr));
}

// ---------------------------------------------------------------------------
// 4. msvcrt_32 IEEE-754 %f/%F/%e/%E/%g/%G + sign-aware zero-pad + _initterm
// ---------------------------------------------------------------------------

std::string SimZeroPadFloat(double val, char spec, int prec, int alt_form, int force_sign, int space_sign, int width,
                            bool zero_pad, bool left)
{
    char tmp[128]{};
    const unsigned int n = msvcrt32_format_double(val, spec, prec, alt_form, force_sign, space_sign, tmp,
                                                  static_cast<unsigned int>(sizeof(tmp)));
    unsigned int chk = 0u;
    if (chk < n && (tmp[chk] == '-' || tmp[chk] == '+' || tmp[chk] == ' '))
        ++chk;
    const bool is_nonfinite = (chk < n && (tmp[chk] == 'i' || tmp[chk] == 'I' || tmp[chk] == 'n' || tmp[chk] == 'N'));
    const bool use_zero = (!left && zero_pad && !is_nonfinite);
    const unsigned int prefix_len = (use_zero && n > 0u && (tmp[0] == '-' || tmp[0] == '+' || tmp[0] == ' ')) ? 1u : 0u;

    std::string res;
    for (unsigned int i = 0u; i < prefix_len; ++i)
        res.push_back(tmp[i]);
    if (!left)
    {
        const char pad = use_zero ? '0' : ' ';
        for (int i = static_cast<int>(n); i < width; ++i)
            res.push_back(pad);
    }
    for (unsigned int i = prefix_len; i < n; ++i)
        res.push_back(tmp[i]);
    if (left)
    {
        for (int i = static_cast<int>(n); i < width; ++i)
            res.push_back(' ');
    }
    return res;
}

void TestMsvcrt32FloatFormattingDeep()
{
    char out[128]{};
    const unsigned int cap = static_cast<unsigned int>(sizeof(out));

    // Flags: '+', ' ', '#' on finite values & zeros.
    msvcrt32_format_double(3.14159265, 'f', 2, 0, 1, 0, out, cap);
    EXPECT_STREQ(out, "+3.14");
    msvcrt32_format_double(3.14159265, 'f', 2, 0, 0, 1, out, cap);
    EXPECT_STREQ(out, " 3.14");
    msvcrt32_format_double(-3.14159265, 'f', 2, 0, 1, 0, out, cap);
    EXPECT_STREQ(out, "-3.14");
    msvcrt32_format_double(0.0, 'g', 6, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "0");
    msvcrt32_format_double(0.0, 'g', 4, 1, 0, 0, out, cap);
    EXPECT_STREQ(out, "0.000");
    msvcrt32_format_double(0.0, 'e', 2, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "0.00e+00");
    msvcrt32_format_double(0.0, 'E', 0, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "0E+00");
    msvcrt32_format_double(0.0, 'E', 0, 1, 0, 0, out, cap);
    EXPECT_STREQ(out, "0.E+00");
    msvcrt32_format_double(-0.0, 'g', 6, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "-0");

    // Multi-digit rounding carry cascade (note 9.995 in IEEE-754 binary64 is
    // 9.9949999999999992184... < 9.995 so it rounds down, while 9.996 carries).
    msvcrt32_format_double(99.995, 'f', 2, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "100.00");
    msvcrt32_format_double(9.995, 'e', 2, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "9.99e+00");
    msvcrt32_format_double(9.996, 'e', 2, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "1.00e+01");
    msvcrt32_format_double(0.999, 'f', 2, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "1.00");

    // %g threshold: e10 == -4 stays fixed, e10 == -5 switches to scientific; # retains trailing zeros.
    msvcrt32_format_double(0.0001, 'g', 4, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "0.0001");
    msvcrt32_format_double(0.00009, 'g', 4, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "9e-05");
    msvcrt32_format_double(123.45, 'g', 6, 1, 0, 0, out, cap);
    EXPECT_STREQ(out, "123.450");
    msvcrt32_format_double(123456.0, 'G', 4, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "1.235E+05");

    // IEEE-754 subnormal and extreme exponent boundaries.
    msvcrt32_format_double(std::numeric_limits<double>::denorm_min(), 'e', 2, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "4.94e-324");
    msvcrt32_format_double(1e-300, 'e', 2, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "1.00e-300");
    msvcrt32_format_double(1e300, 'E', 2, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "1.00E+300");

    // Inf / NaN with sign flags and casing.
    msvcrt32_format_double(std::numeric_limits<double>::infinity(), 'f', 2, 0, 1, 0, out, cap);
    EXPECT_STREQ(out, "+inf");
    msvcrt32_format_double(std::numeric_limits<double>::infinity(), 'F', 2, 0, 0, 1, out, cap);
    EXPECT_STREQ(out, " INF");
    msvcrt32_format_double(std::numeric_limits<double>::quiet_NaN(), 'G', 2, 0, 0, 0, out, cap);
    EXPECT_STREQ(out, "NAN");

    // Sign-before-zero-padding & non-finite space-padding (mirrors msvcrt_32_wide.c fix).
    const std::string zp1 = SimZeroPadFloat(-3.14, 'f', 2, 0, 0, 0, 8, true, false);
    const std::string zp2 = SimZeroPadFloat(3.14, 'f', 2, 0, 1, 0, 8, true, false);
    const std::string zp3 = SimZeroPadFloat(3.14, 'f', 2, 0, 0, 1, 8, true, false);
    const std::string zp4 = SimZeroPadFloat(-3.14, 'f', 2, 0, 0, 0, 8, true, true);
    const std::string zp5 = SimZeroPadFloat(std::numeric_limits<double>::infinity(), 'f', 2, 0, 0, 0, 8, true, false);
    const std::string zp6 = SimZeroPadFloat(-std::numeric_limits<double>::infinity(), 'F', 2, 0, 0, 0, 8, true, false);
    const std::string zp7 = SimZeroPadFloat(std::numeric_limits<double>::quiet_NaN(), 'g', 2, 0, 0, 0, 8, true, false);
    EXPECT_STREQ(zp1.c_str(), "-0003.14");
    EXPECT_STREQ(zp2.c_str(), "+0003.14");
    EXPECT_STREQ(zp3.c_str(), " 0003.14");
    EXPECT_STREQ(zp4.c_str(), "-3.14   ");
    EXPECT_STREQ(zp5.c_str(), "     inf");
    EXPECT_STREQ(zp6.c_str(), "    -INF");
    EXPECT_STREQ(zp7.c_str(), "     nan");

    // Tight capacity bounds never overflow and always NUL-terminate for cap >= 2.
    char tiny[4]{'X', 'X', 'X', 'X'};
    EXPECT_EQ(msvcrt32_format_double(3.14159, 'f', 4, 0, 0, 0, nullptr, 0u), 0u);
    EXPECT_EQ(msvcrt32_format_double(3.14159, 'f', 4, 0, 0, 0, tiny, 1u), 0u);
    const unsigned int n_tiny = msvcrt32_format_double(3.14159, 'f', 4, 0, 0, 0, tiny, 4u);
    EXPECT_EQ(n_tiny, 3u);
    EXPECT_STREQ(tiny, "3.1");
}

using PvFv = void (*)();
using PiFv = int (*)();

void SimInitterm(PvFv* start, PvFv* end)
{
    if (!start || !end || start >= end)
        return;
    for (PvFv* p = start; p < end; ++p)
    {
        if (*p)
            (*p)();
    }
}

int SimInittermE(PiFv* start, PiFv* end)
{
    if (!start || !end || start >= end)
        return 0;
    for (PiFv* p = start; p < end; ++p)
    {
        if (*p)
        {
            const int rc = (*p)();
            if (rc != 0)
                return rc;
        }
    }
    return 0;
}

std::vector<int> g_init_order;

void InitVoid1()
{
    g_init_order.push_back(1);
}
void InitVoid2()
{
    g_init_order.push_back(2);
}
int InitIntOk1()
{
    g_init_order.push_back(10);
    return 0;
}
int InitIntFail()
{
    g_init_order.push_back(20);
    return -7;
}
int InitIntUnreached()
{
    g_init_order.push_back(30);
    return 0;
}

void TestInittermWalks()
{
    g_init_order.clear();
    PvFv vtbl[4] = {nullptr, InitVoid1, nullptr, InitVoid2};
    SimInitterm(nullptr, vtbl + 4);
    SimInitterm(vtbl + 4, vtbl); // inverted range is safe no-op
    SimInitterm(vtbl, vtbl);     // empty range is safe no-op
    EXPECT_TRUE(g_init_order.empty());

    SimInitterm(vtbl, vtbl + 4);
    EXPECT_EQ(g_init_order.size(), 2u);
    EXPECT_EQ(g_init_order[0], 1);
    EXPECT_EQ(g_init_order[1], 2);

    // _initterm_e stops on first non-zero initializer and returns its error code.
    g_init_order.clear();
    PiFv itbl[5] = {nullptr, InitIntOk1, nullptr, InitIntFail, InitIntUnreached};
    EXPECT_EQ(SimInittermE(nullptr, itbl + 5), 0);
    EXPECT_EQ(SimInittermE(itbl + 2, itbl + 1), 0);
    EXPECT_EQ(SimInittermE(itbl, itbl + 5), -7);
    EXPECT_EQ(g_init_order.size(), 2u);
    EXPECT_EQ(g_init_order[0], 10);
    EXPECT_EQ(g_init_order[1], 20);
}

// ---------------------------------------------------------------------------
// 5. user32_32 cbWndExtra > 4 storage, bounds, & GWL_* isolation
// ---------------------------------------------------------------------------

int SimMapNegativeGwl(int index)
{
    switch (index)
    {
    case -4:  // GWLP_WNDPROC
    case -8:  // GWL_HWNDPARENT
    case -12: // GWL_ID
    case -16: // GWL_STYLE
    case -20: // GWL_EXSTYLE
    case -21: // GWLP_USERDATA
        return index;
    default:
        return 0;
    }
}

void TestUser32CbWndExtraBounds()
{
    // 64-byte window extra buffer: 16 distinct 4-byte-aligned slots [0..60].
    user32_wnd_extra_buf buf{};
    user32_wnd_extra_init(&buf, 64);
    EXPECT_EQ(buf.cb_extra, 64u);

    for (int slot = 0; slot < 16; ++slot)
    {
        const int off = slot * 4;
        const unsigned int pattern = 0xA0000000u | (static_cast<unsigned int>(slot) * 0x010101u);
        unsigned int prev = 0xDEADBEEFu;
        EXPECT_TRUE(user32_wnd_extra_set_long(&buf, off, pattern, &prev));
        EXPECT_EQ(prev, 0u);
    }
    for (int slot = 0; slot < 16; ++slot)
    {
        unsigned int val = 0u;
        const unsigned int expected = 0xA0000000u | (static_cast<unsigned int>(slot) * 0x010101u);
        EXPECT_TRUE(user32_wnd_extra_get_long(&buf, slot * 4, &val));
        EXPECT_EQ(val, expected);
    }

    // Little-endian unaligned byte-offset read/write within [0, cb_extra - 4].
    unsigned int prev = 0u;
    unsigned int val = 0u;
    EXPECT_TRUE(user32_wnd_extra_set_long(&buf, 0, 0x44332211u, &prev));
    EXPECT_TRUE(user32_wnd_extra_set_long(&buf, 4, 0x88776655u, &prev));
    EXPECT_TRUE(user32_wnd_extra_get_long(&buf, 2, &val));
    EXPECT_EQ(val, 0x66554433u);

    // Strict OOB rejection: partial-overlap, exact cb_extra, INT_MAX, negative, small (<4), NULL.
    EXPECT_FALSE(user32_wnd_extra_get_long(&buf, 61, &val));
    EXPECT_FALSE(user32_wnd_extra_get_long(&buf, 64, &val));
    EXPECT_FALSE(user32_wnd_extra_get_long(&buf, 2147483647, &val));
    EXPECT_FALSE(user32_wnd_extra_get_long(&buf, -4, &val));
    EXPECT_FALSE(user32_wnd_extra_set_long(&buf, 61, 1u, &prev));
    EXPECT_FALSE(user32_wnd_extra_get_long(nullptr, 0, &val));
    EXPECT_FALSE(user32_wnd_extra_get_long(&buf, 0, nullptr));

    // cbWndExtra < 4 cannot hold any 4-byte LONG.
    user32_wnd_extra_init(&buf, 3);
    EXPECT_EQ(buf.cb_extra, 3u);
    EXPECT_FALSE(user32_wnd_extra_get_long(&buf, 0, &val));
    EXPECT_FALSE(user32_wnd_extra_set_long(&buf, 0, 1u, &prev));

    // Negative cbWndExtra clamps to 0; oversized clamps to USER32_WND_EXTRA_MAX (256).
    EXPECT_EQ(user32_clamp_cb_wnd_extra(-16), 0u);
    EXPECT_EQ(user32_clamp_cb_wnd_extra(0), 0u);
    EXPECT_EQ(user32_clamp_cb_wnd_extra(64), 64u);
    EXPECT_EQ(user32_clamp_cb_wnd_extra(4096), USER32_WND_EXTRA_MAX);

    // Re-init on destroy scrubs prior extra bytes back to zero.
    user32_wnd_extra_init(&buf, 256);
    EXPECT_TRUE(user32_wnd_extra_set_long(&buf, 252, 0x12345678u, &prev));
    user32_wnd_extra_init(&buf, 0);
    EXPECT_EQ(buf.bytes[252], 0u);
    EXPECT_EQ(buf.bytes[255], 0u);

    // Negative GWL_* / GWLP_* selectors stay disjoint from non-negative cbWndExtra offsets.
    EXPECT_EQ(SimMapNegativeGwl(-4), -4);
    EXPECT_EQ(SimMapNegativeGwl(-8), -8);
    EXPECT_EQ(SimMapNegativeGwl(-12), -12);
    EXPECT_EQ(SimMapNegativeGwl(-16), -16);
    EXPECT_EQ(SimMapNegativeGwl(-20), -20);
    EXPECT_EQ(SimMapNegativeGwl(-21), -21);
    EXPECT_EQ(SimMapNegativeGwl(-99), 0);
}

// ---------------------------------------------------------------------------
// 6. Wave 22 Review-Fix Cycle 1 regressions:
//    (a) FormatMessageA caller-buffer spill for nSize > 768
//    (b) SetWindowLongA/W(..., GWL_ID, ...) round-trip + destroy cleanup
//    (c) Wide printf dynamic '*' width cap (INT_MIN-safe) & prec >= 128 digits
// ---------------------------------------------------------------------------

constexpr unsigned int kSimFmMaxAllocChars = 65536u;

unsigned int SimFormatMessageACallerBuf(const char* tmpl_a, std::uint32_t flags, const duet_fm_uptr* args,
                                        unsigned int argc, char* out_buf, unsigned int nSize, bool fail_alloc,
                                        std::uint32_t* last_err, int* live_allocs)
{
    *last_err = 0u;
    if (out_buf == nullptr)
    {
        *last_err = 87u;
        return 0u;
    }
    if (nSize == 0u)
    {
        *last_err = 122u;
        return 0u;
    }
    unsigned short tmpl_w[512]{};
    unsigned int ti = 0u;
    for (; tmpl_a[ti] != '\0' && ti + 1u < 512u; ++ti)
        tmpl_w[ti] = static_cast<unsigned short>(static_cast<unsigned char>(tmpl_a[ti]));
    tmpl_w[ti] = 0u;

    const unsigned int need = duet_fm_format_w(tmpl_w, flags, args, argc, 0, nullptr, 0u);
    unsigned short stack_out_w[768]{};
    unsigned short* out_w = stack_out_w;
    unsigned int out_cap = 768u;
    std::vector<unsigned short> heap_storage;
    bool heap_tmp = false;

    const unsigned int want_chars = (need + 1u < nSize) ? (need + 1u) : nSize;
    const unsigned int bounce_cap = (want_chars > kSimFmMaxAllocChars) ? kSimFmMaxAllocChars : want_chars;
    if (bounce_cap > out_cap)
    {
        if (fail_alloc)
        {
            *last_err = 122u;
            out_buf[0] = '\0';
            return 0u;
        }
        heap_storage.assign(bounce_cap, static_cast<unsigned short>(0u));
        ++(*live_allocs);
        out_w = heap_storage.data();
        out_cap = bounce_cap;
        heap_tmp = true;
    }
    (void)duet_fm_format_w(tmpl_w, flags, args, argc, 0, out_w, out_cap);
    const unsigned int produced = (need < out_cap - 1u) ? need : (out_cap - 1u);
    unsigned int i = 0u;
    for (; i < produced && i + 1u < nSize; ++i)
        out_buf[i] = static_cast<char>(out_w[i] & 0xFFu);
    out_buf[i] = '\0';
    if (heap_tmp)
        --(*live_allocs);
    if (need + 1u > nSize || i < need)
        *last_err = 122u;
    return i;
}

void TestFormatMessageACallerBufferLargeSpill()
{
    const std::string p1(350u, 'A');
    const std::string p2(350u, 'B');
    const std::string p3(350u, 'C');
    const duet_fm_uptr args[3] = {
        reinterpret_cast<duet_fm_uptr>(p1.c_str()),
        reinterpret_cast<duet_fm_uptr>(p2.c_str()),
        reinterpret_cast<duet_fm_uptr>(p3.c_str()),
    };
    const std::string expected = p1 + ":" + p2 + ":" + p3; // 1052 chars (> 767)

    std::vector<char> buf(2048u, '\x5A');
    std::uint32_t err = 0u;
    int live_allocs = 0;
    const unsigned int written = SimFormatMessageACallerBuf("%1:%2:%3", DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY,
                                                            args, 3u, buf.data(), 2048u, false, &err, &live_allocs);
    EXPECT_EQ(written, 1052u);
    EXPECT_EQ(err, 0u);
    EXPECT_EQ(live_allocs, 0);
    EXPECT_STREQ(buf.data(), expected.c_str());

    // Caller buffer larger than 768 but smaller than 1053 truncates cleanly and sets ERROR_INSUFFICIENT_BUFFER.
    std::vector<char> mid(900u, '\x5A');
    const unsigned int written_mid =
        SimFormatMessageACallerBuf("%1:%2:%3", DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY, args, 3u, mid.data(), 900u,
                                   false, &err, &live_allocs);
    EXPECT_EQ(written_mid, 899u);
    EXPECT_EQ(err, 122u);
    EXPECT_EQ(live_allocs, 0);
    EXPECT_EQ(mid[899], '\0');
    EXPECT_EQ(mid[767], 'C'); // past the old 767-char stack cliff

    // OOM on bounce spill fails honestly with ERROR_INSUFFICIENT_BUFFER instead of silently truncating at 767.
    std::vector<char> oom_buf(2048u, '\x5A');
    const unsigned int written_oom =
        SimFormatMessageACallerBuf("%1:%2:%3", DUET_FM_FROM_STRING | DUET_FM_ARGUMENT_ARRAY, args, 3u, oom_buf.data(),
                                   2048u, true, &err, &live_allocs);
    EXPECT_EQ(written_oom, 0u);
    EXPECT_EQ(err, 122u);
    EXPECT_EQ(oom_buf[0], '\0');
    EXPECT_EQ(live_allocs, 0);
}

struct SimGwlIdTable
{
    struct Entry
    {
        std::uint32_t hwnd = 0u;
        int ctrl_id = 0;
        bool in_use = false;
    };
    Entry overrides[32]{};
    std::uint32_t live_hwnd = 0u;
    int initial_ctrl_id = 0;
    std::uint32_t last_err = 0u;

    void ClearOverride(std::uint32_t h)
    {
        for (auto& e : overrides)
        {
            if (e.in_use && e.hwnd == h)
            {
                e = {};
                return;
            }
        }
    }

    int GetGwlId(std::uint32_t h)
    {
        if (h == 0u)
        {
            last_err = 1400u;
            return 0;
        }
        for (const auto& e : overrides)
        {
            if (e.in_use && e.hwnd == h)
                return e.ctrl_id;
        }
        return (h == live_hwnd) ? initial_ctrl_id : 0;
    }

    int SetGwlId(std::uint32_t h, int new_id)
    {
        if (h == 0u)
        {
            last_err = 1400u;
            return 0;
        }
        for (auto& e : overrides)
        {
            if (e.in_use && e.hwnd == h)
            {
                const int prev = e.ctrl_id;
                e.ctrl_id = new_id;
                return prev;
            }
        }
        if (h != live_hwnd)
        {
            last_err = 1400u;
            return 0;
        }
        for (auto& e : overrides)
        {
            if (!e.in_use)
            {
                e.hwnd = h;
                e.ctrl_id = new_id;
                e.in_use = true;
                return initial_ctrl_id;
            }
        }
        last_err = 1400u;
        return 0;
    }
};

void TestSetWindowLongGwlId()
{
    SimGwlIdTable tbl{};
    tbl.live_hwnd = 0x00001001u;
    tbl.initial_ctrl_id = 101;

    EXPECT_EQ(tbl.GetGwlId(tbl.live_hwnd), 101);
    EXPECT_EQ(tbl.SetGwlId(tbl.live_hwnd, 202), 101);
    EXPECT_EQ(tbl.last_err, 0u);
    EXPECT_EQ(tbl.GetGwlId(tbl.live_hwnd), 202);
    EXPECT_EQ(tbl.SetGwlId(tbl.live_hwnd, 303), 202);
    EXPECT_EQ(tbl.GetGwlId(tbl.live_hwnd), 303);

    // Invalid HWND fails closed with ERROR_INVALID_WINDOW_HANDLE (1400).
    EXPECT_EQ(tbl.SetGwlId(0x00009999u, 555), 0);
    EXPECT_EQ(tbl.last_err, 1400u);

    // DestroyWindow clears override so recycled HWND starts at its fresh initial ctrl_id.
    tbl.ClearOverride(tbl.live_hwnd);
    tbl.initial_ctrl_id = 404;
    EXPECT_EQ(tbl.GetGwlId(tbl.live_hwnd), 404);
}

constexpr int kSimFmtWidthCap = 100000;

int SimClampDynamicWidth(int w_arg, bool* left_out)
{
    if (w_arg < 0)
    {
        *left_out = true;
        const unsigned int mag = static_cast<unsigned int>(-(w_arg + 1)) + 1u;
        return (mag > static_cast<unsigned int>(kSimFmtWidthCap)) ? kSimFmtWidthCap : static_cast<int>(mag);
    }
    return (w_arg > kSimFmtWidthCap) ? kSimFmtWidthCap : w_arg;
}

int SimClampDynamicPrec(int p_arg)
{
    if (p_arg < 0)
        return -1;
    return (p_arg > kSimFmtWidthCap) ? kSimFmtWidthCap : p_arg;
}

std::string SimStreamIntWithLargePrec(const char* prefix, const char* digits, int width, int prec, bool left)
{
    const std::size_t prefix_len = std::strlen(prefix);
    const std::size_t digit_len = std::strlen(digits);
    const std::size_t flen = prefix_len + digit_len;
    const std::size_t prec_zeros =
        (prec > static_cast<int>(digit_len)) ? static_cast<std::size_t>(prec - static_cast<int>(digit_len)) : 0u;
    const std::size_t total_len = flen + prec_zeros;

    std::string out;
    if (!left)
    {
        for (std::size_t i = total_len; i < static_cast<std::size_t>(width); ++i)
            out.push_back(' ');
    }
    out.append(prefix, prefix_len);
    out.append(prec_zeros, '0');
    out.append(digits, digit_len);
    if (left)
    {
        for (std::size_t i = total_len; i < static_cast<std::size_t>(width); ++i)
            out.push_back(' ');
    }
    return out;
}

void TestWidePrintfDynamicWidthAndLargePrecision()
{
    // Dynamic '*' width clamping: INT_MIN negates safely without UB and caps at 100000.
    bool left = false;
    EXPECT_EQ(SimClampDynamicWidth(-2147483647 - 1, &left), kSimFmtWidthCap);
    EXPECT_TRUE(left);
    left = false;
    EXPECT_EQ(SimClampDynamicWidth(-12, &left), 12);
    EXPECT_TRUE(left);
    left = false;
    EXPECT_EQ(SimClampDynamicWidth(2147483647, &left), kSimFmtWidthCap);
    EXPECT_FALSE(left);
    EXPECT_EQ(SimClampDynamicPrec(-5), -1);
    EXPECT_EQ(SimClampDynamicPrec(2147483647), kSimFmtWidthCap);
    EXPECT_EQ(SimClampDynamicPrec(200), 200);

    // Large precision (prec >= 128) streams leading zeros directly before digits; zero digits dropped.
    const std::string dec200 = SimStreamIntWithLargePrec("-", "42", 0, 200, false);
    EXPECT_EQ(dec200.size(), 201u);
    EXPECT_EQ(dec200[0], '-');
    EXPECT_EQ(dec200[1], '0');
    EXPECT_EQ(dec200[198], '0');
    EXPECT_EQ(dec200[199], '4');
    EXPECT_EQ(dec200[200], '2');

    const std::string hex200 = SimStreamIntWithLargePrec("0x", "ab", 205, 200, false);
    EXPECT_EQ(hex200.size(), 205u);
    EXPECT_EQ(hex200.substr(0, 5), "   0x");
    EXPECT_EQ(hex200[5], '0');
    EXPECT_EQ(hex200[202], '0');
    EXPECT_EQ(hex200.substr(203, 2), "ab");
}

} // namespace

int main()
{
    TestVirtualQuery32Contract();
    TestFormatMessagePositionalAndEscapes();
    TestDebugBreakDelivery();
    TestMsvcrt32FloatFormattingDeep();
    TestInittermWalks();
    TestUser32CbWndExtraBounds();
    TestFormatMessageACallerBufferLargeSpill();
    TestSetWindowLongGwlId();
    TestWidePrintfDynamicWidthAndLargePrecision();
    return finish_main("pe32_residuals_wave22");
}
