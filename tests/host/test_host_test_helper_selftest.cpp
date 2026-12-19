// test_host_test_helper_selftest.cpp - pins host_test_helper.h's exit contract.
//
// Covers: tests/host/host_test_helper.h (EXPECT_* + finish_main).
//
// One deliberately failing EXPECT_* must make finish_main() return non-zero.
// The ctest is registered with WILL_FAIL TRUE, so CTest reports PASS only when
// this binary exits non-zero. If finish_main ever stops propagating failures,
// the binary exits 0 and CTest goes red. The "FAIL:" line it prints is expected.

#include "host_test_helper.h"

int main(int argc, char**)
{
    // argc is always >= 1, so this expectation always fails.
    EXPECT_EQ(argc, 0);
    return ::duetos_host_test::finish_main("host_test_helper_selftest");
}
