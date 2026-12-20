// L23: Win32 FILE_ATTRIBUTE_READONLY <-> DuetFS permission bits.
//
// Pins the pure mapping used by SYS_FILE_SET_MODE (kernel/fs/win32_attrs.h),
// the userland decision helper that keeps SetFileAttributes(NORMAL) a no-op
// on filesystems that store no mode (userland/libs/kernel32/kernel32_fattr.h),
// and checks that the two agree: whatever the userland plan asks the kernel to
// store must read back as the requested READONLY state through the same
// predicate GetFileAttributes uses (owner-write 0200 clear).

#include <cstdint>
#include <initializer_list>

#include "host_test_helper.h"

#include "fs/win32_attrs.h"

extern "C"
{
#include "../../userland/libs/kernel32/kernel32_fattr.h"
}

namespace
{
using namespace duetos::fs::win32attr;
using duetos::u32;

// The predicate StatPathForProcess uses for FILE_ATTRIBUTE_READONLY.
bool ReadsReadOnly(u32 mode)
{
    return (mode & 0200u) == 0u;
}
} // namespace

int main()
{
    // Kernel mapping.
    EXPECT_EQ(Win32ReadOnlyApplyToMode(0644u, true), 0444u);
    EXPECT_EQ(Win32ReadOnlyApplyToMode(0444u, false), 0644u);
    EXPECT_EQ(Win32ReadOnlyApplyToMode(0755u, false), 0755u);  // idempotent
    EXPECT_EQ(Win32ReadOnlyApplyToMode(0555u, true), 0555u);   // idempotent
    EXPECT_EQ(Win32ReadOnlyApplyToMode(04755u, true), 04555u); // special bits untouched

    // Mask validation: only 0777, no overlap.
    EXPECT_TRUE(ModeMasksValid(0222u, 0u));
    EXPECT_TRUE(ModeMasksValid(0u, 0200u));
    EXPECT_TRUE(!ModeMasksValid(0u, 04000u));
    EXPECT_TRUE(!ModeMasksValid(02000u, 0u));
    EXPECT_TRUE(!ModeMasksValid(01000u, 0u));
    EXPECT_TRUE(!ModeMasksValid(0200u, 0200u));
    EXPECT_EQ(ApplyModeMasks(0644u, 0222u, 0u), 0444u);
    EXPECT_EQ(ApplyModeMasks(0444u, 0u, 0200u), 0644u);

    // Userland plan: NORMAL/ARCHIVE on a non-read-only file is a no-op (TRUE on any fs).
    unsigned clear = 7, set = 7;
    EXPECT_EQ(k32_plan_attr_update(0x80u, 0x80u /* NORMAL */, &clear, &set), 0);
    EXPECT_EQ(clear, 0u);
    EXPECT_EQ(set, 0u);
    EXPECT_EQ(k32_plan_attr_update(0x80u, 0x20u /* ARCHIVE */, &clear, &set), 0);
    // READONLY on a non-read-only file clears every write bit.
    EXPECT_EQ(k32_plan_attr_update(0x80u, 0x01u, &clear, &set), 1);
    EXPECT_EQ(clear, 0222u);
    EXPECT_EQ(set, 0u);
    // NORMAL on a read-only file sets owner-write back.
    EXPECT_EQ(k32_plan_attr_update(0x01u, 0x80u, &clear, &set), 1);
    EXPECT_EQ(clear, 0u);
    EXPECT_EQ(set, 0200u);
    // READONLY on a read-only file is a no-op.
    EXPECT_EQ(k32_plan_attr_update(0x01u, 0x01u, &clear, &set), 0);
    // READONLY on a directory is ignored: GetFileAttributes never reports it for
    // directories, so a stored flip could not be read back or cleared.
    EXPECT_EQ(k32_plan_attr_update(0x10u, 0x10u | 0x01u, &clear, &set), 0);
    EXPECT_EQ(clear, 0u);
    EXPECT_EQ(set, 0u);
    EXPECT_EQ(k32_plan_attr_update(0x10u | 0x01u, 0x10u, &clear, &set), 0);
    // Extra bits alongside READONLY do not change the decision.
    EXPECT_EQ(k32_plan_attr_update(0x80u, 0x01u | 0x02u | 0x04u, &clear, &set), 1);

    // The plan the userland sends is always valid for the kernel, and applying it
    // reads back as the requested READONLY state.
    for (const u32 mode : {0644u, 0444u, 0755u, 0555u, 0600u, 0400u, 0666u, 0220u})
    {
        for (const unsigned want_ro : {0u, 1u})
        {
            const unsigned current = ReadsReadOnly(mode) ? 0x01u : 0x80u;
            unsigned c = 0, s = 0;
            const int act = k32_plan_attr_update(current, want_ro ? 0x01u : 0x80u, &c, &s);
            u32 result = mode;
            if (act)
            {
                EXPECT_TRUE(ModeMasksValid(c, s));
                result = ApplyModeMasks(mode, c, s);
            }
            EXPECT_EQ(ReadsReadOnly(result), want_ro != 0u);
            EXPECT_EQ(Win32ReadOnlyApplyToMode(mode, want_ro != 0u) & 0200u, result & 0200u);
        }
    }

    // Status mapping.
    EXPECT_EQ(k32_set_mode_status_to_win32(0xC0000034ull), 2u);
    EXPECT_EQ(k32_set_mode_status_to_win32(0xC0000022ull), 5u);
    EXPECT_EQ(k32_set_mode_status_to_win32(0xC00000BBull), 50u);
    EXPECT_EQ(k32_set_mode_status_to_win32(0xC000000Dull), 87u);
    EXPECT_EQ(k32_set_mode_status_to_win32(0xC0000001ull), 31u);

    return duetos_host_test::finish_main("l23_win32_attr_mode");
}
