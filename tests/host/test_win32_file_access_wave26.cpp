// Hosted ASan + UBSan tests for the Win32 file granted-access mask
// (kernel/fs/win32_file_access.h). S5: CreateFile's dwDesiredAccess was
// dropped on the floor -- a GENERIC_READ handle could write, truncate and
// SetFileTime. SYS_FILE_OPEN now normalizes the mask into the handle row
// and every transfer checks it.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include <initializer_list>

#include "fs/win32_file_access.h"

using namespace duetos;
using namespace duetos::fs;

namespace
{

// Opened through the new ABI: rsi bit 31 + rdx = dwDesiredAccess.
constexpr u32 Opened(u32 desired)
{
    return Win32FileAccessFromOpenArgs(12 | kFileOpenAccessPresent, desired);
}

void TestGenericRead()
{
    const u32 g = Opened(kGenericRead);
    EXPECT_TRUE(Win32FileAccessAllows(g, kWin32FileNeedRead));
    EXPECT_FALSE(Win32FileAccessAllows(g, kWin32FileNeedWrite));
    EXPECT_FALSE(Win32FileAccessAllows(g, kWin32FileNeedSetTimes));
}

void TestGenericWriteAndSpecificRights()
{
    const u32 w = Opened(kGenericWrite);
    EXPECT_FALSE(Win32FileAccessAllows(w, kWin32FileNeedRead));
    EXPECT_TRUE(Win32FileAccessAllows(w, kWin32FileNeedWrite));
    // SetFileTime: FILE_WRITE_ATTRIBUTES or GENERIC_WRITE.
    EXPECT_TRUE(Win32FileAccessAllows(w, kWin32FileNeedSetTimes));
    const u32 attrs = Opened(kFileWriteAttributes);
    EXPECT_TRUE(Win32FileAccessAllows(attrs, kWin32FileNeedSetTimes));
    EXPECT_FALSE(Win32FileAccessAllows(attrs, kWin32FileNeedWrite));
    EXPECT_FALSE(Win32FileAccessAllows(attrs, kWin32FileNeedRead));
    const u32 append = Opened(kFileAppendData);
    EXPECT_TRUE(Win32FileAccessAllows(append, kWin32FileNeedWrite));
    EXPECT_FALSE(Win32FileAccessAllows(append, kWin32FileNeedSetTimes));
}

void TestAllAndMaximumAllowed()
{
    for (const u32 d : {kGenericAll, kMaximumAllowed, kFileAllAccess, kGenericRead | kGenericWrite})
    {
        const u32 m = Opened(d);
        EXPECT_TRUE(Win32FileAccessAllows(m, kWin32FileNeedRead));
        EXPECT_TRUE(Win32FileAccessAllows(m, kWin32FileNeedWrite));
    }
}

void TestZeroAccessThroughNewAbiIsNothing()
{
    // dwDesiredAccess = 0 with the flag is a real Win32 "query only" open.
    const u32 z = Opened(0);
    EXPECT_TRUE((z & kWin32FileAccessTracked) != 0);
    EXPECT_FALSE(Win32FileAccessAllows(z, kWin32FileNeedRead));
    EXPECT_FALSE(Win32FileAccessAllows(z, kWin32FileNeedWrite));
}

void TestLegacyCallerIgnoresGarbageRdx()
{
    // No flag: rdx was never set by the caller (garbage), the mask is
    // derived -- read and write data, as before access masks.
    for (const u64 garbage : {u64{0}, u64{0xDEADBEEFCAFEF00D}, u64{kGenericRead}})
    {
        const u32 m = Win32FileAccessFromOpenArgs(64, garbage);
        EXPECT_EQ(m, Win32FileAccessLegacy());
        EXPECT_TRUE(Win32FileAccessAllows(m, kWin32FileNeedRead));
        EXPECT_TRUE(Win32FileAccessAllows(m, kWin32FileNeedWrite));
    }
}

void TestUntrackedRowsAreUnchecked()
{
    // Pipes / SYS_FILE_CREATE rows carry 0.
    EXPECT_TRUE(Win32FileAccessAllows(0, kWin32FileNeedRead));
    EXPECT_TRUE(Win32FileAccessAllows(0, kWin32FileNeedWrite));
    EXPECT_TRUE(Win32FileAccessAllows(0, kWin32FileNeedSetTimes));
    // No normalized mask is ever 0 (the marker is always set), so a real
    // open can never look untracked.
    static_assert((Win32FileAccessNormalize(0) & kWin32FileAccessTracked) != 0);
    static_assert((Win32FileAccessNormalize(0x01000000 /* ACCESS_SYSTEM_SECURITY */) & ~kWin32FileAccessTracked) == 0);
}

} // namespace

int main()
{
    TestGenericRead();
    TestGenericWriteAndSpecificRights();
    TestAllAndMaximumAllowed();
    TestZeroAccessThroughNewAbiIsNothing();
    TestLegacyCallerIgnoresGarbageRdx();
    TestUntrackedRowsAreUnchecked();
    return duetos_host_test::finish_main("win32_file_access_wave26");
}
