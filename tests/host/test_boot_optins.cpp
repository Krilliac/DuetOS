// Hosted test: what a boot does beyond bringing the machine up
// (kernel/core/boot_optins.h, used by kernel/core/service.cpp).
//
// A release boot (boot self-tests off) starts no probe program and no demo
// listener; a test build starts every one of them, because the CI smokes
// grep their PASS lines.
#include "core/boot_optins.h"
#include "host_test_helper.h"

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

} // namespace

int main()
{
    TestReleaseBootStartsNoTestService();
    TestUserShellStartsOnEveryBoot();
    TestTestBuildStartsEveryTestService();
    return ::duetos_host_test::finish_main("boot_optins");
}
