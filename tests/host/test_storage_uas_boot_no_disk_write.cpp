// Host test: kernel/drivers/usb/msc_scsi.cpp MscUasBuildWrite16 consults the
// boot-wide no-disk-write policy itself, so a caller that passes
// `no_disk_write = false` cannot fail open while `no-disk-write=1` (or
// `hw-safe=1`) is active. READ(16) stays allowed under the policy.

#include "core/boot_safety_policy.h"
#include "drivers/usb/msc_scsi.h"
#include "drivers/usb/uas.h"
#include "host_test_helper.h"

using namespace duetos;
using namespace duetos::drivers::usb::uas;
using namespace duetos::drivers::usb::msc;

namespace
{

void TestWrite16HonoursBootPolicy(const char* cmdline)
{
    UasTransportQueue queue{};
    queue.Init(4u);
    u8 wire[64] = {};
    usize wire_len = 0u;
    u16 tag = 0u;

    ::duetos::core::BootSafetyPolicyInit(cmdline);
    EXPECT_TRUE(::duetos::core::BootNoDiskWrite());
    // Caller claims writes are fine; the boot policy must still refuse.
    EXPECT_FALSE(
        MscUasBuildWrite16(&queue, 0u, 64u, 1u, 512u, /*no_disk_write=*/false, wire, sizeof(wire), &wire_len, &tag));
    EXPECT_EQ(wire_len, static_cast<usize>(0u));
    EXPECT_EQ(tag, 0u);
    EXPECT_EQ(queue.ActiveCount(), 0u);
    // Reads are not mutations and stay available.
    EXPECT_TRUE(MscUasBuildRead16(&queue, 0u, 64u, 1u, 512u, wire, sizeof(wire), &wire_len, &tag));
    EXPECT_EQ(queue.ActiveCount(), 1u);

    ::duetos::core::BootSafetyPolicyInit("");
    EXPECT_FALSE(::duetos::core::BootNoDiskWrite());
    queue.Reset();
    EXPECT_TRUE(
        MscUasBuildWrite16(&queue, 0u, 64u, 1u, 512u, /*no_disk_write=*/false, wire, sizeof(wire), &wire_len, &tag));
    EXPECT_NE(wire_len, static_cast<usize>(0u));
    // An explicit caller refusal still refuses with the policy off.
    queue.Reset();
    EXPECT_FALSE(
        MscUasBuildWrite16(&queue, 0u, 64u, 1u, 512u, /*no_disk_write=*/true, wire, sizeof(wire), &wire_len, &tag));
    EXPECT_EQ(queue.ActiveCount(), 0u);
}

} // namespace

int main()
{
    TestWrite16HonoursBootPolicy("no-disk-write=1");
    TestWrite16HonoursBootPolicy("hw-safe=1");
    return ::duetos_host_test::finish_main("storage_uas_boot_no_disk_write");
}
