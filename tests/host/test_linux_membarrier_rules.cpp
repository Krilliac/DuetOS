/*
 * Hosted test: pure membarrier(2) rules (linux_membarrier_rules.h).
 */

#include "host_test_helper.h"

#include "subsystems/linux/linux_membarrier_rules.h"

using duetos::u64;
using namespace duetos::subsystems::linux::internal;

namespace
{

void TestQueryAndFlags()
{
    EXPECT_EQ(LinuxMembarrierDecide(0, 0, false).rc, 25);
    EXPECT_TRUE(LinuxMembarrierDecide(0, 0, false).action == LinuxMembarrierAction::Return);
    EXPECT_EQ(LinuxMembarrierDecide(0, 1, false).rc, kEINVAL);
    EXPECT_EQ(LinuxMembarrierDecide(8, 1, true).rc, kEINVAL);
    EXPECT_EQ(LinuxMembarrierDecide(1, 0x80000000ull, false).rc, kEINVAL);
    EXPECT_EQ(LinuxMembarrierDecide(128, 1, true).rc, kEINVAL); // RSEQ: flag allowed, cmd unsupported
    EXPECT_EQ(LinuxMembarrierDecide(0, 0xFFFFFFFF00000000ull, false).rc, 25);
}

void TestPrivateExpedited()
{
    EXPECT_EQ(LinuxMembarrierDecide(8, 0, false).rc, kEPERM);
    EXPECT_TRUE(LinuxMembarrierDecide(8, 0, false).action == LinuxMembarrierAction::Return);
    EXPECT_TRUE(LinuxMembarrierDecide(8, 0, true).action == LinuxMembarrierAction::GracePeriod);
    EXPECT_EQ(LinuxMembarrierDecide(8, 0, true).rc, 0);
    EXPECT_TRUE(LinuxMembarrierDecide(16, 0, false).action == LinuxMembarrierAction::Register);
    EXPECT_TRUE(LinuxMembarrierDecide(0x100000008ull, 0, true).action == LinuxMembarrierAction::GracePeriod);
}

void TestGlobalAndUnsupported()
{
    EXPECT_TRUE(LinuxMembarrierDecide(1, 0, false).action == LinuxMembarrierAction::GracePeriod);
    const u64 unsupported[] = {2, 4, 32, 64, 128, 256, 512, 0xFFFFFFFFull};
    for (u64 cmd : unsupported)
    {
        EXPECT_EQ(LinuxMembarrierDecide(cmd, 0, true).rc, kEINVAL);
        EXPECT_TRUE(LinuxMembarrierDecide(cmd, 0, true).action == LinuxMembarrierAction::Return);
    }
}

} // namespace

int main()
{
    TestQueryAndFlags();
    TestPrivateExpedited();
    TestGlobalAndUnsupported();
    return duetos_host_test::finish_main("linux_membarrier_rules");
}
