// Hosted unit tests for userland/libs/kernel32/kernel32_fs.c
// (`VerSetConditionMask` + `VerifyVersionInfoW` evaluator against DuetOS's
// reported Windows 10.0 build 19041 Workstation identity).

#include "host_test_helper.h"

#include <cstring>

#define DUETOS_VERIFY_VERSION_IMPL_ONLY 1
extern "C"
{
#include "../../userland/libs/kernel32/kernel32_fs.c"
}
#undef DUETOS_VERIFY_VERSION_IMPL_ONLY

namespace
{

using namespace duetos_host_test;

struct OsviExWLayout
{
    unsigned int dwOSVersionInfoSize;
    unsigned int dwMajorVersion;
    unsigned int dwMinorVersion;
    unsigned int dwBuildNumber;
    unsigned int dwPlatformId;
    unsigned short szCSDVersion[128];
    unsigned short wServicePackMajor;
    unsigned short wServicePackMinor;
    unsigned short wSuiteMask;
    unsigned char wProductType;
    unsigned char wReserved;
};

static_assert(sizeof(OsviExWLayout) == 284u, "OSVERSIONINFOEXW layout must be 284 bytes");

OsviExWLayout MakeReq(unsigned int maj, unsigned int min, unsigned int build, unsigned int plat = DUET_OS_PLATFORM_ID,
                      unsigned short sp_maj = 0u, unsigned short sp_min = 0u, unsigned short suite = 0u,
                      unsigned char prod = DUET_OS_PRODUCT_TYPE)
{
    OsviExWLayout o{};
    o.dwOSVersionInfoSize = sizeof(OsviExWLayout);
    o.dwMajorVersion = maj;
    o.dwMinorVersion = min;
    o.dwBuildNumber = build;
    o.dwPlatformId = plat;
    o.wServicePackMajor = sp_maj;
    o.wServicePackMinor = sp_min;
    o.wSuiteMask = suite;
    o.wProductType = prod;
    return o;
}

void TestVerSetConditionMask()
{
    unsigned long long m = 0u;
    m = duet_ver_set_condition_mask(m, DUET_VER_MAJORVERSION, DUET_VER_GREATER_EQUAL);
    m = duet_ver_set_condition_mask(m, DUET_VER_MINORVERSION, DUET_VER_GREATER_EQUAL);
    m = duet_ver_set_condition_mask(m, DUET_VER_BUILDNUMBER, DUET_VER_EQUAL);
    EXPECT_EQ(m, (3ULL << 3u) | (3ULL << 0u) | (1ULL << 6u));

    // Overwriting an existing slot clears prior bits rather than OR-smearing.
    m = duet_ver_set_condition_mask(m, DUET_VER_MAJORVERSION, DUET_VER_LESS);
    EXPECT_EQ((m >> 3u) & 0x07u, static_cast<unsigned long long>(DUET_VER_LESS));

    // Zero type_mask or zero condition is a no-op; multi-bit mask hits lowest bit only.
    EXPECT_EQ(duet_ver_set_condition_mask(m, 0u, DUET_VER_EQUAL), m);
    EXPECT_EQ(duet_ver_set_condition_mask(m, DUET_VER_PRODUCT_TYPE, 0u), m);
    const unsigned long long lowest =
        duet_ver_set_condition_mask(0u, DUET_VER_MINORVERSION | DUET_VER_MAJORVERSION, DUET_VER_EQUAL);
    EXPECT_EQ(lowest, 1ULL << 0u);
}

void TestVerifyVersionAcceptsAndRejects()
{
    DWORD err = 0u;

    // exact Win10 10.0 build 19041 Workstation match succeeds
    const OsviExWLayout win10 = MakeReq(10u, 0u, 19041u);
    unsigned long long mask = 0u;
    mask = duet_ver_set_condition_mask(mask, DUET_VER_MAJORVERSION, DUET_VER_GREATER_EQUAL);
    mask = duet_ver_set_condition_mask(mask, DUET_VER_MINORVERSION, DUET_VER_GREATER_EQUAL);
    mask = duet_ver_set_condition_mask(mask, DUET_VER_SERVICEPACKMAJOR, DUET_VER_GREATER_EQUAL);
    mask = duet_ver_set_condition_mask(mask, DUET_VER_SERVICEPACKMINOR, DUET_VER_GREATER_EQUAL);
    EXPECT_EQ(duet_verify_version_info_w_eval(&win10,
                                              DUET_VER_MAJORVERSION | DUET_VER_MINORVERSION |
                                                  DUET_VER_SERVICEPACKMAJOR | DUET_VER_SERVICEPACKMINOR,
                                              mask, &err),
              1);

    // Win8.1 (6.3) >= test on Win10 (10.0) must PASS because Major 10 > 6 even though Minor 0 < 3.
    const OsviExWLayout win81 = MakeReq(6u, 3u, 0u);
    EXPECT_EQ(duet_verify_version_info_w_eval(&win81, DUET_VER_MAJORVERSION | DUET_VER_MINORVERSION, mask, &err), 1);

    // Win10.1+ (Major 10, Minor 1) >= test must FAIL with ERROR_OLD_WIN_VERSION.
    const OsviExWLayout win10_1 = MakeReq(10u, 1u, 19041u);
    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&win10_1, DUET_VER_MAJORVERSION | DUET_VER_MINORVERSION, mask, &err), 0);
    EXPECT_EQ(err, DUET_ERROR_OLD_WIN_VERSION);

    // Windows 11 major=11 >= must FAIL.
    const OsviExWLayout win11_maj = MakeReq(11u, 0u, 22000u);
    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&win11_maj, DUET_VER_MAJORVERSION, mask, &err), 0);
    EXPECT_EQ(err, DUET_ERROR_OLD_WIN_VERSION);

    // Windows 11 build=22000 >= must FAIL even when major/minor pass.
    const OsviExWLayout win11_build = MakeReq(10u, 0u, 22000u);
    const unsigned long long build_mask =
        duet_ver_set_condition_mask(mask, DUET_VER_BUILDNUMBER, DUET_VER_GREATER_EQUAL);
    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(
                  &win11_build, DUET_VER_MAJORVERSION | DUET_VER_MINORVERSION | DUET_VER_BUILDNUMBER, build_mask, &err),
              0);
    EXPECT_EQ(err, DUET_ERROR_OLD_WIN_VERSION);

    // Strict > vs exact 10.0 fails; strict < vs 10.1 passes.
    const unsigned long long gt_mask =
        duet_ver_set_condition_mask(duet_ver_set_condition_mask(0u, DUET_VER_MAJORVERSION, DUET_VER_GREATER),
                                    DUET_VER_MINORVERSION, DUET_VER_GREATER_EQUAL);
    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&win10, DUET_VER_MAJORVERSION | DUET_VER_MINORVERSION, gt_mask, &err), 0);
    EXPECT_EQ(err, DUET_ERROR_OLD_WIN_VERSION);

    const unsigned long long lt_mask = duet_ver_set_condition_mask(
        duet_ver_set_condition_mask(0u, DUET_VER_MAJORVERSION, DUET_VER_LESS), DUET_VER_MINORVERSION, DUET_VER_LESS);
    EXPECT_EQ(duet_verify_version_info_w_eval(&win10_1, DUET_VER_MAJORVERSION | DUET_VER_MINORVERSION, lt_mask, &err),
              1);

    // Product type: Workstation (1) passes EQUAL, Server (3) fails.
    const unsigned long long prod_mask = duet_ver_set_condition_mask(0u, DUET_VER_PRODUCT_TYPE, DUET_VER_EQUAL);
    EXPECT_EQ(duet_verify_version_info_w_eval(&win10, DUET_VER_PRODUCT_TYPE, prod_mask, &err), 1);
    const OsviExWLayout server = MakeReq(10u, 0u, 19041u, DUET_OS_PLATFORM_ID, 0u, 0u, 0u, 3u);
    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&server, DUET_VER_PRODUCT_TYPE, prod_mask, &err), 0);
    EXPECT_EQ(err, DUET_ERROR_OLD_WIN_VERSION);

    // Suite mask: VER_AND / VER_OR with nonzero suite fails on 0 actual suite; suite=0 passes.
    const unsigned long long suite_and = duet_ver_set_condition_mask(0u, DUET_VER_SUITENAME, DUET_VER_AND);
    EXPECT_EQ(duet_verify_version_info_w_eval(&win10, DUET_VER_SUITENAME, suite_and, &err), 1);
    const OsviExWLayout server_suite = MakeReq(10u, 0u, 19041u, DUET_OS_PLATFORM_ID, 0u, 0u, 0x0010u, 1u);
    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&server_suite, DUET_VER_SUITENAME, suite_and, &err), 0);
    EXPECT_EQ(err, DUET_ERROR_OLD_WIN_VERSION);
}

void TestVerifyVersionInvalidArguments()
{
    DWORD err = 0u;
    const OsviExWLayout win10 = MakeReq(10u, 0u, 19041u);
    const unsigned long long valid_mask = duet_ver_set_condition_mask(0u, DUET_VER_MAJORVERSION, DUET_VER_EQUAL);

    EXPECT_EQ(duet_verify_version_info_w_eval(nullptr, DUET_VER_MAJORVERSION, valid_mask, &err), 0);
    EXPECT_EQ(err, DUET_ERROR_INVALID_PARAMETER);

    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&win10, 0u, valid_mask, &err), 0);
    EXPECT_EQ(err, DUET_ERROR_INVALID_PARAMETER);

    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&win10, 0x100u, valid_mask, &err), 0);
    EXPECT_EQ(err, DUET_ERROR_INVALID_PARAMETER);

    // Missing condition for set type bit fails with INVALID_PARAMETER.
    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&win10, DUET_VER_MAJORVERSION, 0u, &err), 0);
    EXPECT_EQ(err, DUET_ERROR_INVALID_PARAMETER);

    // Invalid struct size (<276, or 276 when EX fields requested).
    OsviExWLayout small_ex = win10;
    small_ex.dwOSVersionInfoSize = 276u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&small_ex, DUET_VER_MAJORVERSION, valid_mask, &err), 1);
    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&small_ex, DUET_VER_PRODUCT_TYPE,
                                              duet_ver_set_condition_mask(0u, DUET_VER_PRODUCT_TYPE, DUET_VER_EQUAL),
                                              &err),
              0);
    EXPECT_EQ(err, DUET_ERROR_INVALID_PARAMETER);

    // VER_AND is rejected on non-SUITENAME fields.
    err = 0u;
    EXPECT_EQ(duet_verify_version_info_w_eval(&win10, DUET_VER_MAJORVERSION,
                                              duet_ver_set_condition_mask(0u, DUET_VER_MAJORVERSION, DUET_VER_AND),
                                              &err),
              0);
    EXPECT_EQ(err, DUET_ERROR_INVALID_PARAMETER);
}

} // namespace

int main()
{
    TestVerSetConditionMask();
    TestVerifyVersionAcceptsAndRejects();
    TestVerifyVersionInvalidArguments();
    return finish_main("win32_verify_version");
}
