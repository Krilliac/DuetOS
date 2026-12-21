// Hosted test: what a boot does beyond bringing the machine up
// (kernel/core/boot_optins.h, used by kernel/core/service.cpp,
// kernel/core/boot_bringup.cpp, kernel/net/net_smoke.cpp and
// kernel/drivers/net/net.cpp).
//
// A release boot (boot self-tests off) starts no probe program and no demo
// listener, invents no Wi-Fi network and sends no test traffic unless the
// cmdline asks for it; a test build keeps what it did before, because the
// CI smokes grep the PASS lines.
#include "core/boot_optins.h"
#include "host_test_helper.h"

using duetos::core::BootMockIspEnabled;
using duetos::core::BootNetSmokeEnabled;
using duetos::core::BootNicTestFrameEnabled;
using duetos::core::BootServiceAutostartEnabled;
using duetos::core::kTestBootServices;

namespace
{

constexpr bool kTestBuild = true;
constexpr bool kReleaseBuild = false;

void TestReleaseBootStartsNoTestService()
{
    for (const char* name : kTestBootServices)
        EXPECT_FALSE(BootServiceAutostartEnabled(name, kReleaseBuild));
    // Spelled out so that dropping a name from the list is noticed here.
    EXPECT_FALSE(BootServiceAutostartEnabled("netd", kReleaseBuild));
    EXPECT_FALSE(BootServiceAutostartEnabled("netd_probe", kReleaseBuild));
    EXPECT_FALSE(BootServiceAutostartEnabled("pty_probe", kReleaseBuild));
    EXPECT_FALSE(BootServiceAutostartEnabled("hello_native", kReleaseBuild));
}

void TestUserShellStartsOnEveryBoot()
{
    EXPECT_TRUE(BootServiceAutostartEnabled("usershell", kReleaseBuild));
    EXPECT_TRUE(BootServiceAutostartEnabled("usershell", kTestBuild));
}

void TestTestBuildStartsEveryTestService()
{
    for (const char* name : kTestBootServices)
        EXPECT_TRUE(BootServiceAutostartEnabled(name, kTestBuild));
}

void TestReleaseBootSendsNothingUnasked()
{
    EXPECT_FALSE(BootMockIspEnabled(kReleaseBuild, false));
    EXPECT_FALSE(BootNicTestFrameEnabled(kReleaseBuild));
    // Bare metal and emulator alike: no lookup, ping or HTTP GET to the internet.
    EXPECT_FALSE(BootNetSmokeEnabled(kReleaseBuild, /*emulator=*/false, /*netsmoke_force=*/false));
    EXPECT_FALSE(BootNetSmokeEnabled(kReleaseBuild, /*emulator=*/true, /*netsmoke_force=*/false));
}

void TestCmdlineOptsIn()
{
    EXPECT_TRUE(BootMockIspEnabled(kReleaseBuild, true));
    EXPECT_TRUE(BootNetSmokeEnabled(kReleaseBuild, false, true));
    EXPECT_TRUE(BootNetSmokeEnabled(kReleaseBuild, true, true));
}

void TestTestBuildKeepsItsChecks()
{
    EXPECT_TRUE(BootMockIspEnabled(kTestBuild, false));
    EXPECT_TRUE(BootNicTestFrameEnabled(kTestBuild));
    // As before: the live probe runs on bare metal and is skipped under an emulator.
    EXPECT_TRUE(BootNetSmokeEnabled(kTestBuild, false, false));
    EXPECT_FALSE(BootNetSmokeEnabled(kTestBuild, true, false));
}

} // namespace

int main()
{
    TestReleaseBootStartsNoTestService();
    TestUserShellStartsOnEveryBoot();
    TestTestBuildStartsEveryTestService();
    TestReleaseBootSendsNothingUnasked();
    TestCmdlineOptsIn();
    TestTestBuildKeepsItsChecks();
    return ::duetos_host_test::finish_main("boot_optins");
}
