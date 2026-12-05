// test_win32_thunks_nls_wave15.cpp — Host unit tests for Wave 15 Win32
// thunks, PSAPI cross-process image path, NLS DST transitions, and console
// VkToScanCode / CONSOLE_READCONSOLE_CONTROL (dwCtrlWakeupMask).

#include "host_test_helper.h"

#include <cstdint>
#include <cstring>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif defined(__linux__) || defined(__APPLE__)
#include <sys/mman.h>
#endif

#include "subsystems/win32/custom.h"

// Directly test production DST transition evaluation from kernel32_locale.c.
namespace locale_dst
{
#define DUETOS_LOCALE_DST_IMPL_ONLY 1
#include "../../userland/libs/kernel32/kernel32_locale.c"
#undef DUETOS_LOCALE_DST_IMPL_ONLY

static inline BOOL FileTimeToLocalFileTime(const void* utc, void* local)
{
    return tz_filetime_to_local_core(utc, local);
}
static inline BOOL LocalFileTimeToFileTime(const void* local, void* utc)
{
    return tz_local_to_filetime_core(local, utc);
}
static inline BOOL SystemTimeToTzSpecificLocalTime(const DUETOS_TZ_INFORMATION* tzi, const DUETOS_SYSTEMTIME_TZ* utc,
                                                   DUETOS_SYSTEMTIME_TZ* local)
{
    return tz_system_to_local_core(tzi, utc, local);
}
static inline BOOL TzSpecificLocalTimeToSystemTime(const DUETOS_TZ_INFORMATION* tzi, const DUETOS_SYSTEMTIME_TZ* local,
                                                   DUETOS_SYSTEMTIME_TZ* utc)
{
    return tz_local_to_system_core(tzi, local, utc);
}
} // namespace locale_dst

// Directly test production bounded .bmp decoder from user32.c.
namespace user32_bmp
{
#define DUETOS_USER32_BMP_DECODE_ONLY 1
#include "../../userland/libs/user32/user32.c"
#undef DUETOS_USER32_BMP_DECODE_ONLY
} // namespace user32_bmp

// Directly test production VkToScanCode + read_console_core from kernel32_console.c.
namespace console_w15
{
using DWORD = unsigned int;
using BOOL = int;
using HANDLE = void*;
using UINT_PTR = std::uintptr_t;
using wchar_t16 = unsigned short;

static unsigned char g_mock_stdin[128];
static unsigned g_mock_stdin_len = 0;
static unsigned g_mock_stdin_pos = 0;
static DWORD g_mock_console_mode = 0x07u; // ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT
static char g_mock_echo[128];
static unsigned g_mock_echo_len = 0;

static void ResetMock(const unsigned char* bytes, unsigned len, DWORD mode = 0x07u)
{
    g_mock_stdin_len = (len <= sizeof(g_mock_stdin)) ? len : static_cast<unsigned>(sizeof(g_mock_stdin));
    if (g_mock_stdin_len > 0)
        std::memcpy(g_mock_stdin, bytes, g_mock_stdin_len);
    g_mock_stdin_pos = 0;
    g_mock_console_mode = mode;
    g_mock_echo_len = 0;
    std::memset(g_mock_echo, 0, sizeof(g_mock_echo));
}

static int stdin_next_byte(unsigned char* c)
{
    if (g_mock_stdin_pos >= g_mock_stdin_len)
        return 0;
    *c = g_mock_stdin[g_mock_stdin_pos++];
    return 1;
}

static int carry_pop(unsigned char* c)
{
    return stdin_next_byte(c);
}

static void console_echo(const char* buf, unsigned len)
{
    for (unsigned i = 0; i < len && g_mock_echo_len + 1 < sizeof(g_mock_echo); ++i)
        g_mock_echo[g_mock_echo_len++] = buf[i];
    g_mock_echo[g_mock_echo_len] = '\0';
}

static DWORD kernel32_console_mode_of(HANDLE)
{
    return g_mock_console_mode;
}

#define DUETOS_CONSOLE_WAVE15_IMPL_ONLY 1
#include "../../userland/libs/kernel32/kernel32_console.c"
#undef DUETOS_CONSOLE_WAVE15_IMPL_ONLY
} // namespace console_w15

namespace
{

using namespace duetos_host_test;

constexpr std::uint32_t kOffStrcmp = 0xE0u;
constexpr std::uint32_t kOffLstrcmpW = 0x4CBu;
constexpr std::uint32_t kOffStricmp = 0x13D0u;
constexpr std::uint32_t kOffStrnicmp = 0x1422u;
constexpr std::uint32_t kOffWcsicmp = 0x147Du;
constexpr std::uint32_t kOffWcsnicmp = 0x14D1u;
constexpr std::uint32_t kExpectedTotalSize = 0x152Eu;

constexpr std::uint8_t kThunkBytes[] = {
#include "subsystems/win32/thunks_bytecode.inc"
};

static_assert(sizeof(kThunkBytes) <= 8192u, "Win32 thunks must fit in two 4 KiB pages");
static_assert(sizeof(kThunkBytes) == kExpectedTotalSize, "Win32 thunk bytecode total size drifted");

void TestThunkBytecodeAndExecution()
{
    // Verify exact boundaries, non-aliasing, and terminal RET opcodes.
    EXPECT_EQ(sizeof(kThunkBytes), kExpectedTotalSize);
    EXPECT_NE(kOffStricmp, kOffStrcmp);
    EXPECT_NE(kOffStrnicmp, kOffStrcmp);
    EXPECT_NE(kOffWcsicmp, kOffLstrcmpW);
    EXPECT_NE(kOffWcsnicmp, kOffLstrcmpW);

    // Every new stub ends with `ret` (0xC3) at its final byte.
    EXPECT_EQ(kThunkBytes[kOffStrnicmp - 1u], 0xC3u);
    EXPECT_EQ(kThunkBytes[kOffWcsicmp - 1u], 0xC3u);
    EXPECT_EQ(kThunkBytes[kOffWcsnicmp - 1u], 0xC3u);
    EXPECT_EQ(kThunkBytes[kExpectedTotalSize - 1u], 0xC3u);

    // Verify expected prologue instructions:
    //   _stricmp / _wcsicmp start with `cmp rcx, rdx` (48 39 D1).
    //   _strnicmp / _wcsnicmp start with `test r8, r8` (4D 85 C0).
    EXPECT_EQ(kThunkBytes[kOffStricmp + 0u], 0x48u);
    EXPECT_EQ(kThunkBytes[kOffStricmp + 1u], 0x39u);
    EXPECT_EQ(kThunkBytes[kOffStricmp + 2u], 0xD1u);

    EXPECT_EQ(kThunkBytes[kOffStrnicmp + 0u], 0x4Du);
    EXPECT_EQ(kThunkBytes[kOffStrnicmp + 1u], 0x85u);
    EXPECT_EQ(kThunkBytes[kOffStrnicmp + 2u], 0xC0u);

    EXPECT_EQ(kThunkBytes[kOffWcsicmp + 0u], 0x48u);
    EXPECT_EQ(kThunkBytes[kOffWcsicmp + 1u], 0x39u);
    EXPECT_EQ(kThunkBytes[kOffWcsicmp + 2u], 0xD1u);

    EXPECT_EQ(kThunkBytes[kOffWcsnicmp + 0u], 0x4Du);
    EXPECT_EQ(kThunkBytes[kOffWcsnicmp + 1u], 0x85u);
    EXPECT_EQ(kThunkBytes[kOffWcsnicmp + 2u], 0xC0u);

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(_WIN32) || defined(__linux__) || defined(__APPLE__))
    // Execute the exact x86_64 machine-code stubs directly on host!
    std::uint8_t* exec_page = nullptr;
#if defined(_WIN32)
    exec_page =
        static_cast<std::uint8_t*>(VirtualAlloc(nullptr, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
#else
    void* mapped = mmap(nullptr, 8192, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped != MAP_FAILED)
        exec_page = static_cast<std::uint8_t*>(mapped);
#endif
    EXPECT_TRUE(exec_page != nullptr);
    if (exec_page == nullptr)
        return;
    std::memcpy(exec_page, kThunkBytes, sizeof(kThunkBytes));

#if defined(_WIN32)
    using StricmpFn = int (*)(const char*, const char*);
    using StrnicmpFn = int (*)(const char*, const char*, std::size_t);
    using WcsicmpFn = int (*)(const std::uint16_t*, const std::uint16_t*);
    using WcsnicmpFn = int (*)(const std::uint16_t*, const std::uint16_t*, std::size_t);
#else
    using StricmpFn = int(__attribute__((ms_abi))*)(const char*, const char*);
    using StrnicmpFn = int(__attribute__((ms_abi))*)(const char*, const char*, std::size_t);
    using WcsicmpFn = int(__attribute__((ms_abi))*)(const std::uint16_t*, const std::uint16_t*);
    using WcsnicmpFn = int(__attribute__((ms_abi))*)(const std::uint16_t*, const std::uint16_t*, std::size_t);
#endif

    auto fn_stricmp = reinterpret_cast<StricmpFn>(exec_page + kOffStricmp);
    auto fn_strnicmp = reinterpret_cast<StrnicmpFn>(exec_page + kOffStrnicmp);
    auto fn_wcsicmp = reinterpret_cast<WcsicmpFn>(exec_page + kOffWcsicmp);
    auto fn_wcsnicmp = reinterpret_cast<WcsnicmpFn>(exec_page + kOffWcsnicmp);

    // --- _stricmp ---
    EXPECT_EQ(fn_stricmp("Hello, World!", "hELLO, wORLD!"), 0);
    EXPECT_EQ(fn_stricmp("", ""), 0);
    EXPECT_EQ(fn_stricmp("AZaz09", "azAZ09"), 0);
    EXPECT_TRUE(fn_stricmp("abc", "abD") < 0);
    EXPECT_TRUE(fn_stricmp("abD", "abc") > 0);
    EXPECT_TRUE(fn_stricmp("ab", "abc") < 0);
    EXPECT_TRUE(fn_stricmp("abc", "ab") > 0);
    // Boundary characters around 'A'..'Z': '@'(0x40), '['(0x5B), '_'(0x5F) must not fold.
    EXPECT_TRUE(fn_stricmp("@", "`") < 0);
    EXPECT_TRUE(fn_stricmp("[", "{") < 0);
    EXPECT_TRUE(fn_stricmp("_", "a") < 0); // '_' (0x5F) < folded 'A'/'a' (0x61)
    EXPECT_TRUE(fn_stricmp("_", "A") < 0);
    // Unsigned byte comparison for high-bit bytes (0x80 > 0x7F).
    const char hi_a[2] = {static_cast<char>(0x80), 0};
    const char hi_b[2] = {static_cast<char>(0x7F), 0};
    EXPECT_TRUE(fn_stricmp(hi_a, hi_b) > 0);
    // NULL-safety & pointer equality.
    EXPECT_EQ(fn_stricmp(nullptr, nullptr), 0);
    EXPECT_TRUE(fn_stricmp(nullptr, "a") < 0);
    EXPECT_TRUE(fn_stricmp("a", nullptr) > 0);
    const char* same = "SamePtr";
    EXPECT_EQ(fn_stricmp(same, same), 0);

    // --- _strnicmp ---
    EXPECT_EQ(fn_strnicmp("DIFFERENT", "strings", 0u), 0);
    EXPECT_EQ(fn_strnicmp(nullptr, "nonnull", 0u), 0);
    EXPECT_EQ(fn_strnicmp("ABCdef", "abcXYZ", 3u), 0);
    EXPECT_TRUE(fn_strnicmp("ABCdef", "abcXYZ", 4u) < 0);
    EXPECT_TRUE(fn_strnicmp("abcXYZ", "ABCdef", 4u) > 0);
    EXPECT_EQ(fn_strnicmp("ab", "AB", 100u), 0);
    EXPECT_TRUE(fn_strnicmp("ab", "ABC", 5u) < 0);
    EXPECT_TRUE(fn_strnicmp(nullptr, "abc", 3u) < 0);
    EXPECT_TRUE(fn_strnicmp("abc", nullptr, 3u) > 0);

    // --- _wcsicmp ---
    const std::uint16_t w_hello1[] = {'H', 'e', 'l', 'l', 'o', 0};
    const std::uint16_t w_hello2[] = {'h', 'E', 'L', 'L', 'O', 0};
    const std::uint16_t w_diff1[] = {'A', 'B', '1', 0};
    const std::uint16_t w_diff2[] = {'a', 'b', '2', 0};
    const std::uint16_t w_short[] = {'A', 'B', 0};
    const std::uint16_t w_nonascii1[] = {0x0141u, 'A', 0}; // 0x0141 must NOT fold to 0x0161
    const std::uint16_t w_nonascii2[] = {0x0161u, 'a', 0};
    const std::uint16_t w_cjk1[] = {0x4E2Du, 'Z', 0};
    const std::uint16_t w_cjk2[] = {0x4E2Du, 'z', 0};

    EXPECT_EQ(fn_wcsicmp(w_hello1, w_hello2), 0);
    EXPECT_TRUE(fn_wcsicmp(w_diff1, w_diff2) < 0);
    EXPECT_TRUE(fn_wcsicmp(w_diff2, w_diff1) > 0);
    EXPECT_TRUE(fn_wcsicmp(w_short, w_diff1) < 0);
    EXPECT_TRUE(fn_wcsicmp(w_nonascii1, w_nonascii2) < 0);
    EXPECT_EQ(fn_wcsicmp(w_cjk1, w_cjk2), 0);
    EXPECT_EQ(fn_wcsicmp(nullptr, nullptr), 0);
    EXPECT_TRUE(fn_wcsicmp(nullptr, w_hello1) < 0);
    EXPECT_TRUE(fn_wcsicmp(w_hello1, nullptr) > 0);

    // --- _wcsnicmp ---
    EXPECT_EQ(fn_wcsnicmp(w_diff1, w_hello1, 0u), 0);
    EXPECT_EQ(fn_wcsnicmp(nullptr, w_hello1, 0u), 0);
    EXPECT_EQ(fn_wcsnicmp(w_diff1, w_diff2, 2u), 0);
    EXPECT_TRUE(fn_wcsnicmp(w_diff1, w_diff2, 3u) < 0);
    EXPECT_TRUE(fn_wcsnicmp(w_diff2, w_diff1, 3u) > 0);
    EXPECT_EQ(fn_wcsnicmp(w_hello1, w_hello2, 64u), 0);
    EXPECT_TRUE(fn_wcsnicmp(w_short, w_diff1, 3u) < 0);
    EXPECT_EQ(fn_wcsnicmp(w_short, w_diff1, 2u), 0);
    EXPECT_TRUE(fn_wcsnicmp(w_nonascii1, w_nonascii2, 1u) < 0);

#if defined(_WIN32)
    VirtualFree(exec_page, 0, MEM_RELEASE);
#else
    munmap(exec_page, 8192);
#endif
#endif
}

locale_dst::DUETOS_SYSTEMTIME_TZ MakeSt(unsigned short y, unsigned short m, unsigned short d, unsigned short h,
                                        unsigned short min, unsigned short s = 0, unsigned short ms = 0)
{
    locale_dst::DUETOS_SYSTEMTIME_TZ st{};
    st.y = y;
    st.m = m;
    st.dow = 0;
    st.d = d;
    st.h = h;
    st.min = min;
    st.s = s;
    st.ms = ms;
    return st;
}

void TestDstTransitions()
{
    // 1. US Eastern (UTC-5 standard, UTC-4 daylight):
    //    DaylightDate = 2nd Sunday of March at 02:00 standard time (07:00 UTC)
    //    StandardDate = 1st Sunday of November at 02:00 daylight time (06:00 UTC)
    locale_dst::DUETOS_TZ_INFORMATION est{};
    est.Bias = 300;
    est.StandardBias = 0;
    est.DaylightBias = -60;
    est.DaylightDateY = 0;
    est.DaylightDateM = 3;
    est.DaylightDateDayOfWeek = 0; // Sunday
    est.DaylightDateDay = 2;       // 2nd Sunday
    est.DaylightDateH = 2;
    est.StandardDateY = 0;
    est.StandardDateM = 11;
    est.StandardDateDayOfWeek = 0; // Sunday
    est.StandardDateDay = 1;       // 1st Sunday
    est.StandardDateH = 2;

    locale_dst::DUETOS_SYSTEMTIME_TZ out{};

    // Winter (standard time): 2024-01-15 17:00 UTC -> 12:00 EST.
    {
        auto utc = MakeSt(2024, 1, 15, 17, 0, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&est, &utc, &out), 1);
        EXPECT_EQ(out.y, 2024u);
        EXPECT_EQ(out.m, 1u);
        EXPECT_EQ(out.d, 15u);
        EXPECT_EQ(out.h, 12u);
        EXPECT_EQ(out.min, 0u);
        EXPECT_EQ(out.dow, 1u); // Monday

        locale_dst::DUETOS_SYSTEMTIME_TZ rt{};
        EXPECT_EQ(locale_dst::TzSpecificLocalTimeToSystemTime(&est, &out, &rt), 1);
        EXPECT_EQ(rt.h, 17u);
        EXPECT_EQ(rt.d, 15u);
    }

    // Spring-forward 2024 (Mar 10 is 2nd Sunday of March):
    //   06:59:59 UTC -> 01:59:59 EST (Standard)
    //   07:00:00 UTC -> 03:00:00 EDT (Daylight)
    {
        auto before_utc = MakeSt(2024, 3, 10, 6, 59, 59);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&est, &before_utc, &out), 1);
        EXPECT_EQ(out.d, 10u);
        EXPECT_EQ(out.h, 1u);
        EXPECT_EQ(out.min, 59u);
        EXPECT_EQ(out.s, 59u);
        EXPECT_EQ(out.dow, 0u); // Sunday

        auto at_utc = MakeSt(2024, 3, 10, 7, 0, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&est, &at_utc, &out), 1);
        EXPECT_EQ(out.d, 10u);
        EXPECT_EQ(out.h, 3u);
        EXPECT_EQ(out.min, 0u);
        EXPECT_EQ(out.s, 0u);

        // Reverse: 03:00 EDT -> 07:00 UTC.
        locale_dst::DUETOS_SYSTEMTIME_TZ rt{};
        EXPECT_EQ(locale_dst::TzSpecificLocalTimeToSystemTime(&est, &out, &rt), 1);
        EXPECT_EQ(rt.h, 7u);
        EXPECT_EQ(rt.min, 0u);

        // Nonexistent spring-forward gap 02:30 local -> Standard bias (07:30 UTC).
        auto gap_local = MakeSt(2024, 3, 10, 2, 30, 0);
        EXPECT_EQ(locale_dst::TzSpecificLocalTimeToSystemTime(&est, &gap_local, &rt), 1);
        EXPECT_EQ(rt.h, 7u);
        EXPECT_EQ(rt.min, 30u);
    }

    // Summer mid-DST: 2024-07-04 16:00 UTC <-> 12:00 EDT.
    {
        auto utc = MakeSt(2024, 7, 4, 16, 0, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&est, &utc, &out), 1);
        EXPECT_EQ(out.m, 7u);
        EXPECT_EQ(out.d, 4u);
        EXPECT_EQ(out.h, 12u);

        locale_dst::DUETOS_SYSTEMTIME_TZ rt{};
        EXPECT_EQ(locale_dst::TzSpecificLocalTimeToSystemTime(&est, &out, &rt), 1);
        EXPECT_EQ(rt.h, 16u);
    }

    // Fall-back 2024 (Nov 3 is 1st Sunday of November):
    //   05:59:59 UTC -> 01:59:59 EDT (Daylight)
    //   06:00:00 UTC -> 01:00:00 EST (Standard)
    {
        auto before_utc = MakeSt(2024, 11, 3, 5, 59, 59);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&est, &before_utc, &out), 1);
        EXPECT_EQ(out.d, 3u);
        EXPECT_EQ(out.h, 1u);
        EXPECT_EQ(out.min, 59u);
        EXPECT_EQ(out.s, 59u);

        auto at_utc = MakeSt(2024, 11, 3, 6, 0, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&est, &at_utc, &out), 1);
        EXPECT_EQ(out.d, 3u);
        EXPECT_EQ(out.h, 1u);
        EXPECT_EQ(out.min, 0u);
        EXPECT_EQ(out.s, 0u);

        // Ambiguous fall-back time 01:30 local -> Windows resolves as Standard (06:30 UTC).
        auto ambig = MakeSt(2024, 11, 3, 1, 30, 0);
        locale_dst::DUETOS_SYSTEMTIME_TZ rt{};
        EXPECT_EQ(locale_dst::TzSpecificLocalTimeToSystemTime(&est, &ambig, &rt), 1);
        EXPECT_EQ(rt.h, 6u);
        EXPECT_EQ(rt.min, 30u);
    }

    // 2. EU CET (UTC+1 standard, UTC+2 daylight) using wDay == 5 ("LAST Sunday"):
    //    DaylightDate = last Sun of Mar 02:00 CET (01:00 UTC) -> 2024-03-31 (5th Sun!)
    //    StandardDate = last Sun of Oct 03:00 CEST (01:00 UTC) -> 2024-10-27 (4th & last Sun!)
    locale_dst::DUETOS_TZ_INFORMATION cet{};
    cet.Bias = -60;
    cet.StandardBias = 0;
    cet.DaylightBias = -60;
    cet.DaylightDateM = 3;
    cet.DaylightDateDayOfWeek = 0;
    cet.DaylightDateDay = 5; // LAST Sunday
    cet.DaylightDateH = 2;
    cet.StandardDateM = 10;
    cet.StandardDateDayOfWeek = 0;
    cet.StandardDateDay = 5; // LAST Sunday
    cet.StandardDateH = 3;

    {
        auto mar31_before = MakeSt(2024, 3, 31, 0, 59, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&cet, &mar31_before, &out), 1);
        EXPECT_EQ(out.d, 31u);
        EXPECT_EQ(out.h, 1u);
        EXPECT_EQ(out.min, 59u);

        auto mar31_at = MakeSt(2024, 3, 31, 1, 0, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&cet, &mar31_at, &out), 1);
        EXPECT_EQ(out.d, 31u);
        EXPECT_EQ(out.h, 3u);
        EXPECT_EQ(out.min, 0u);

        auto oct27_before = MakeSt(2024, 10, 27, 0, 59, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&cet, &oct27_before, &out), 1);
        EXPECT_EQ(out.d, 27u);
        EXPECT_EQ(out.h, 2u);
        EXPECT_EQ(out.min, 59u);

        auto oct27_at = MakeSt(2024, 10, 27, 1, 0, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&cet, &oct27_at, &out), 1);
        EXPECT_EQ(out.d, 27u);
        EXPECT_EQ(out.h, 2u);
        EXPECT_EQ(out.min, 0u);
    }

    // 3. Southern Hemisphere (Sydney: UTC+10 standard, UTC+11 daylight):
    //    StandardDate = 1st Sun Apr 03:00 AEDT (= Apr 6 16:00 UTC in 2024)
    //    DaylightDate = 1st Sun Oct 02:00 AEST (= Oct 5 16:00 UTC in 2024)
    locale_dst::DUETOS_TZ_INFORMATION syd{};
    syd.Bias = -600;
    syd.StandardBias = 0;
    syd.DaylightBias = -60;
    syd.StandardDateM = 4;
    syd.StandardDateDayOfWeek = 0;
    syd.StandardDateDay = 1;
    syd.StandardDateH = 3;
    syd.DaylightDateM = 10;
    syd.DaylightDateDayOfWeek = 0;
    syd.DaylightDateDay = 1;
    syd.DaylightDateH = 2;

    {
        auto jan = MakeSt(2024, 1, 15, 0, 0, 0); // Summer = DST (UTC+11)
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&syd, &jan, &out), 1);
        EXPECT_EQ(out.h, 11u);

        auto jul = MakeSt(2024, 7, 15, 0, 0, 0); // Winter = Standard (UTC+10)
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&syd, &jul, &out), 1);
        EXPECT_EQ(out.h, 10u);

        auto oct_at = MakeSt(2024, 10, 5, 16, 0, 0); // Spring-forward to Oct 6 03:00 AEDT
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&syd, &oct_at, &out), 1);
        EXPECT_EQ(out.m, 10u);
        EXPECT_EQ(out.d, 6u);
        EXPECT_EQ(out.h, 3u);
    }

    // 4. Fixed-year (wYear != 0) DST transition: active only in [2024-04-15, 2024-09-15).
    locale_dst::DUETOS_TZ_INFORMATION fixed{};
    fixed.Bias = 0;
    fixed.StandardBias = 0;
    fixed.DaylightBias = -60;
    fixed.DaylightDateY = 2024;
    fixed.DaylightDateM = 4;
    fixed.DaylightDateDay = 15;
    fixed.DaylightDateH = 2;
    fixed.StandardDateY = 2024;
    fixed.StandardDateM = 9;
    fixed.StandardDateDay = 15;
    fixed.StandardDateH = 2;

    {
        auto in_2024 = MakeSt(2024, 6, 1, 12, 0, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&fixed, &in_2024, &out), 1);
        EXPECT_EQ(out.h, 13u);

        auto in_2025 = MakeSt(2025, 6, 1, 12, 0, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&fixed, &in_2025, &out), 1);
        EXPECT_EQ(out.h, 12u);
    }

    // 5. No-DST zone (StandardDateM == 0): never applies DaylightBias.
    locale_dst::DUETOS_TZ_INFORMATION nodst{};
    nodst.Bias = 420; // UTC-7 (Arizona)
    nodst.StandardBias = 0;
    nodst.DaylightBias = -60; // Ignored because StandardDateM == 0
    {
        auto summer = MakeSt(2024, 7, 1, 19, 0, 0);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(&nodst, &summer, &out), 1);
        EXPECT_EQ(out.h, 12u);
    }

    // 6. NULL tzi falls back to GetTimeZoneInformation (UTC), and FileTimeToLocalFileTime round-trips.
    {
        auto utc = MakeSt(2024, 7, 1, 12, 34, 56);
        EXPECT_EQ(locale_dst::SystemTimeToTzSpecificLocalTime(nullptr, &utc, &out), 1);
        EXPECT_EQ(out.h, 12u);
        EXPECT_EQ(out.min, 34u);
        EXPECT_EQ(out.s, 56u);

        long long ft_utc = 133643108960000000LL;
        long long ft_loc = 0;
        long long ft_back = 0;
        EXPECT_EQ(locale_dst::FileTimeToLocalFileTime(&ft_utc, &ft_loc), 1);
        EXPECT_EQ(ft_loc, ft_utc); // Active zone is UTC
        EXPECT_EQ(locale_dst::LocalFileTimeToFileTime(&ft_loc, &ft_back), 1);
        EXPECT_EQ(ft_back, ft_utc);
    }
}

void TestConsoleScanCodeAndWakeupMask()
{
    // --- VkToScanCode US-104 XT set-1 mapping ---
    EXPECT_EQ(console_w15::VkToScanCode('A'), 0x1Eu);
    EXPECT_EQ(console_w15::VkToScanCode('Q'), 0x10u);
    EXPECT_EQ(console_w15::VkToScanCode('Z'), 0x2Cu);
    EXPECT_EQ(console_w15::VkToScanCode('0'), 0x0Bu);
    EXPECT_EQ(console_w15::VkToScanCode('1'), 0x02u);
    EXPECT_EQ(console_w15::VkToScanCode('9'), 0x0Au);
    EXPECT_EQ(console_w15::VkToScanCode(0x0D), 0x1Cu); // VK_RETURN
    EXPECT_EQ(console_w15::VkToScanCode(0x1B), 0x01u); // VK_ESCAPE
    EXPECT_EQ(console_w15::VkToScanCode(0x20), 0x39u); // VK_SPACE
    EXPECT_EQ(console_w15::VkToScanCode(0x09), 0x0Fu); // VK_TAB
    EXPECT_EQ(console_w15::VkToScanCode(0x08), 0x0Eu); // VK_BACK
    EXPECT_EQ(console_w15::VkToScanCode(0x25), 0x4Bu); // VK_LEFT
    EXPECT_EQ(console_w15::VkToScanCode(0x26), 0x48u); // VK_UP
    EXPECT_EQ(console_w15::VkToScanCode(0x27), 0x4Du); // VK_RIGHT
    EXPECT_EQ(console_w15::VkToScanCode(0x28), 0x50u); // VK_DOWN
    EXPECT_EQ(console_w15::VkToScanCode(0x70), 0x3Bu); // VK_F1
    EXPECT_EQ(console_w15::VkToScanCode(0x79), 0x44u); // VK_F10
    EXPECT_EQ(console_w15::VkToScanCode(0x7A), 0x57u); // VK_F11
    EXPECT_EQ(console_w15::VkToScanCode(0x7B), 0x58u); // VK_F12
    EXPECT_EQ(console_w15::VkToScanCode(0x10), 0x2Au); // VK_SHIFT
    EXPECT_EQ(console_w15::VkToScanCode(0xA1), 0x36u); // VK_RSHIFT
    EXPECT_EQ(console_w15::VkToScanCode(0x11), 0x1Du); // VK_CONTROL
    EXPECT_EQ(console_w15::VkToScanCode(0x12), 0x38u); // VK_MENU
    EXPECT_EQ(console_w15::VkToScanCode(0xFFFF), 0u);  // unknown

    // --- CONSOLE_READCONSOLE_CONTROL validation ---
    static_assert(sizeof(console_w15::DUETOS_CONSOLE_READCONSOLE_CONTROL) == 16u,
                  "CONSOLE_READCONSOLE_CONTROL must be 16 bytes");
    console_w15::DUETOS_CONSOLE_READCONSOLE_CONTROL ctrl{};
    ctrl.nLength = 8u; // invalid
    EXPECT_EQ(console_w15::read_console_validate_control(&ctrl, 32u), 0);
    ctrl.nLength = 16u;
    ctrl.nInitialChars = 33u; // > cap
    EXPECT_EQ(console_w15::read_console_validate_control(&ctrl, 32u), 0);
    ctrl.nInitialChars = 4u;
    EXPECT_EQ(console_w15::read_console_validate_control(&ctrl, 32u), 1);

    // --- Tab wakeup (1u << 0x09) in line mode ---
    {
        const unsigned char input[] = {'d', 'i', 'r', '\t', 'x', '\n'};
        console_w15::ResetMock(input, sizeof(input));
        char buf[32] = {};
        console_w15::DUETOS_CONSOLE_READCONSOLE_CONTROL c{16u, 0u, (1u << 0x09u), 0xDEADu};
        const unsigned got = console_w15::read_console_core(buf, 32u, 0, &c);
        EXPECT_EQ(got, 4u);
        EXPECT_EQ(buf[0], 'd');
        EXPECT_EQ(buf[1], 'i');
        EXPECT_EQ(buf[2], 'r');
        EXPECT_EQ(buf[3], '\t');
        EXPECT_EQ(c.dwControlKeyState, 0u);
    }

    // --- Ctrl+Z wakeup (1u << 0x1A) sets LEFT_CTRL_PRESSED ---
    {
        const unsigned char input[] = {'a', 'b', 0x1Au, 'c', '\n'};
        console_w15::ResetMock(input, sizeof(input));
        char buf[32] = {};
        console_w15::DUETOS_CONSOLE_READCONSOLE_CONTROL c{16u, 0u, (1u << 0x1Au), 0u};
        const unsigned got = console_w15::read_console_core(buf, 32u, 0, &c);
        EXPECT_EQ(got, 3u);
        EXPECT_EQ(buf[0], 'a');
        EXPECT_EQ(buf[1], 'b');
        EXPECT_EQ(static_cast<unsigned char>(buf[2]), 0x1Au);
        EXPECT_EQ(c.dwControlKeyState, static_cast<unsigned>(console_w15::DUETOS_KEY_LEFT_CTRL_PRESSED));
    }

    // --- nInitialChars + backspace editing + Enter in wide mode ---
    {
        const unsigned char input[] = {0x08u, 'Z', '\n'};
        console_w15::ResetMock(input, sizeof(input));
        unsigned short wbuf[32] = {'A', 'B', 'C', 0};
        console_w15::DUETOS_CONSOLE_READCONSOLE_CONTROL c{16u, 3u, (1u << 0x09u), 0x1234u};
        const unsigned got = console_w15::read_console_core(wbuf, 32u, 1, &c);
        // "ABC" -> BS -> "AB" -> 'Z' -> "ABZ" -> Enter -> "ABZ\r\n" (5 chars)
        EXPECT_EQ(got, 5u);
        EXPECT_EQ(wbuf[0], 'A');
        EXPECT_EQ(wbuf[1], 'B');
        EXPECT_EQ(wbuf[2], 'Z');
        EXPECT_EQ(wbuf[3], '\r');
        EXPECT_EQ(wbuf[4], '\n');
        EXPECT_EQ(c.dwControlKeyState, 0u);
    }
}

void TestQueryProcessImagePathHelpers()
{
    namespace w32c = duetos::subsystems::win32::custom;
    EXPECT_EQ(w32c::kOpQueryProcessImagePath, 11ULL);

    // Self-process handle classification.
    EXPECT_TRUE(w32c::IsSelfProcessHandle(0ULL));
    EXPECT_TRUE(w32c::IsSelfProcessHandle(static_cast<duetos::u64>(-1)));
    EXPECT_FALSE(w32c::IsSelfProcessHandle(1ULL));
    EXPECT_FALSE(w32c::IsSelfProcessHandle(0x1400ULL));
    EXPECT_FALSE(w32c::IsSelfProcessHandle(0x00010400ULL));

    // Path formatting: bare name, sxs_dir normalization, drive-qualified, root-relative, empty.
    char buf[260] = {};
    EXPECT_EQ(w32c::FormatProcessImagePath("", "winkill.exe", buf, sizeof(buf)), 14ULL);
    EXPECT_STREQ(buf, "X:\\winkill.exe");

    EXPECT_EQ(w32c::FormatProcessImagePath("/APPS/DEMO/", "app.exe", buf, sizeof(buf)), 20ULL);
    EXPECT_STREQ(buf, "X:\\APPS\\DEMO\\app.exe");

    EXPECT_EQ(w32c::FormatProcessImagePath("IGNORED", "C:/Windows/notepad.exe", buf, sizeof(buf)), 22ULL);
    EXPECT_STREQ(buf, "C:\\Windows\\notepad.exe");

    EXPECT_EQ(w32c::FormatProcessImagePath("", "/bin/tool.exe", buf, sizeof(buf)), 15ULL);
    EXPECT_STREQ(buf, "X:\\bin\\tool.exe");

    EXPECT_EQ(w32c::FormatProcessImagePath("", "", buf, sizeof(buf)), 14ULL);
    EXPECT_STREQ(buf, "X:\\UNKNOWN.EXE");

    // Truncation safety: guard canary byte past out_cap must remain untouched.
    char guarded[16];
    std::memset(guarded, 0x5A, sizeof(guarded));
    const duetos::u64 full = w32c::FormatProcessImagePath("APPS", "long_binary.exe", guarded, 8u);
    EXPECT_EQ(full, 23ULL);
    EXPECT_STREQ(guarded, "X:\\APPS");
    EXPECT_EQ(static_cast<unsigned char>(guarded[7]), 0u);
    EXPECT_EQ(static_cast<unsigned char>(guarded[8]), 0x5Au);
}

void WriteLe16(unsigned char* dst, std::uint16_t v)
{
    dst[0] = static_cast<unsigned char>(v & 0xFFu);
    dst[1] = static_cast<unsigned char>((v >> 8) & 0xFFu);
}

void WriteLe32(unsigned char* dst, std::uint32_t v)
{
    dst[0] = static_cast<unsigned char>(v & 0xFFu);
    dst[1] = static_cast<unsigned char>((v >> 8) & 0xFFu);
    dst[2] = static_cast<unsigned char>((v >> 16) & 0xFFu);
    dst[3] = static_cast<unsigned char>((v >> 24) & 0xFFu);
}

void TestUser32BmpHeaderBounds()
{
    unsigned char out_bgra[64] = {};
    unsigned int out_w = 0;
    unsigned int out_h = 0;

    auto make_base_hdr = [](unsigned char* buf, std::uint32_t off_bits, std::uint32_t bi_size, std::uint32_t bi_w,
                            std::uint32_t bi_h, std::uint16_t bi_bpp)
    {
        std::memset(buf, 0, 128);
        buf[0] = 'B';
        buf[1] = 'M';
        WriteLe32(buf + 10, off_bits);
        WriteLe32(buf + 14, bi_size);
        WriteLe32(buf + 18, bi_w);
        WriteLe32(buf + 22, bi_h);
        WriteLe16(buf + 26, 1u);
        WriteLe16(buf + 28, bi_bpp);
        WriteLe32(buf + 30, 0u); // BI_RGB
    };

    // 1. Crafted INT_MIN height (0x80000000) must fail closed without signed negation UB.
    {
        unsigned char bmp[128];
        make_base_hdr(bmp, 54u, 40u, 2u, 0x80000000u, 32u);
        EXPECT_EQ(user32_bmp::user32_decode_bmp_buffer(bmp, sizeof(bmp), out_bgra, &out_w, &out_h), 0);
    }

    // 2. Heights just outside [-256, 256] or zero must fail closed.
    {
        unsigned char bmp[128];
        make_base_hdr(bmp, 54u, 40u, 1u, static_cast<std::uint32_t>(-257), 32u);
        EXPECT_EQ(user32_bmp::user32_decode_bmp_buffer(bmp, sizeof(bmp), out_bgra, &out_w, &out_h), 0);
        make_base_hdr(bmp, 54u, 40u, 1u, 257u, 32u);
        EXPECT_EQ(user32_bmp::user32_decode_bmp_buffer(bmp, sizeof(bmp), out_bgra, &out_w, &out_h), 0);
        make_base_hdr(bmp, 54u, 40u, 1u, 0u, 32u);
        EXPECT_EQ(user32_bmp::user32_decode_bmp_buffer(bmp, sizeof(bmp), out_bgra, &out_w, &out_h), 0);
    }

    // 3. Crafted bi_size >= 0xFFFFFFF2u must NOT wrap `14 + bi_size` in u32 arithmetic.
    {
        unsigned char bmp[128];
        make_base_hdr(bmp, 54u, 0xFFFFFFF2u, 1u, 1u, 32u);
        EXPECT_EQ(user32_bmp::user32_decode_bmp_buffer(bmp, sizeof(bmp), out_bgra, &out_w, &out_h), 0);
        make_base_hdr(bmp, 54u, 0xFFFFFFFFu, 1u, 1u, 32u);
        EXPECT_EQ(user32_bmp::user32_decode_bmp_buffer(bmp, sizeof(bmp), out_bgra, &out_w, &out_h), 0);
    }

    // 4. Valid 2x2 24-bpp bottom-up and top-down BMPs decode exact BGRA rows.
    {
        unsigned char bmp[128];
        // Stride for 2x 24-bpp = ((2*24 + 31)/32)*4 = 8 bytes/row; 2 rows = 16 bytes -> total 70.
        make_base_hdr(bmp, 54u, 40u, 2u, 2u, 24u);
        // Row 0 in file (bottom row): (10,20,30), (40,50,60)
        bmp[54] = 10u;
        bmp[55] = 20u;
        bmp[56] = 30u;
        bmp[57] = 40u;
        bmp[58] = 50u;
        bmp[59] = 60u;
        // Row 1 in file (top row): (70,80,90), (100,110,120)
        bmp[62] = 70u;
        bmp[63] = 80u;
        bmp[64] = 90u;
        bmp[65] = 100u;
        bmp[66] = 110u;
        bmp[67] = 120u;

        std::memset(out_bgra, 0, sizeof(out_bgra));
        EXPECT_EQ(user32_bmp::user32_decode_bmp_buffer(bmp, 70u, out_bgra, &out_w, &out_h), 1);
        EXPECT_EQ(out_w, 2u);
        EXPECT_EQ(out_h, 2u);
        // Bottom-up: output y=0 came from file row 1 (70,80,90,255).
        EXPECT_EQ(out_bgra[0], 70u);
        EXPECT_EQ(out_bgra[1], 80u);
        EXPECT_EQ(out_bgra[2], 90u);
        EXPECT_EQ(out_bgra[3], 0xFFu);
        // Output y=1 came from file row 0 (10,20,30,255).
        EXPECT_EQ(out_bgra[8], 10u);
        EXPECT_EQ(out_bgra[9], 20u);
        EXPECT_EQ(out_bgra[10], 30u);
        EXPECT_EQ(out_bgra[11], 0xFFu);

        // Top-down (bi_h == -2): output y=0 comes from file row 0 (10,20,30,255).
        WriteLe32(bmp + 22, static_cast<std::uint32_t>(-2));
        std::memset(out_bgra, 0, sizeof(out_bgra));
        EXPECT_EQ(user32_bmp::user32_decode_bmp_buffer(bmp, 70u, out_bgra, &out_w, &out_h), 1);
        EXPECT_EQ(out_w, 2u);
        EXPECT_EQ(out_h, 2u);
        EXPECT_EQ(out_bgra[0], 10u);
        EXPECT_EQ(out_bgra[1], 20u);
        EXPECT_EQ(out_bgra[2], 30u);
        EXPECT_EQ(out_bgra[3], 0xFFu);
    }
}

} // namespace

int main()
{
    TestThunkBytecodeAndExecution();
    TestDstTransitions();
    TestConsoleScanCodeAndWakeupMask();
    TestQueryProcessImagePathHelpers();
    TestUser32BmpHeaderBounds();
    return duetos_host_test::finish_main("win32_thunks_nls_wave15");
}
