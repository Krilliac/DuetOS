// Hosted behavioural test for userland/libs/shcore/shcore.c (L09 C6): the
// real shcore source is compiled against a fake SYS_WIN32_DPI_AWARENESS
// backed by the kernel policy (dpi_awareness_policy.h), so shcore's DPI
// getters/setters are proven to read and write the kernel-held per-process
// state rather than a DLL-private default.
//
// Before C6, shcore kept `static int g_dpi_awareness = 2`: an unaware
// (manifest-less) process was told it is per-monitor aware, a manifest's
// awareness was ignored, and a second SetProcessDpiAwareness returned S_OK.

#include "host_test_helper.h"

#include "subsystems/win32/dpi_awareness_policy.h"

#include <cstdint>

namespace
{
duetos::u8 g_fake_state = 0;
int g_syscalls = 0;
} // namespace

// The fake kernel: SYS_WIN32_DPI_AWARENESS semantics over g_fake_state, using
// the same pure policy as dpi_syscall.cpp.
long long duet_dpi_syscall(unsigned long long op, unsigned long long value)
{
    using namespace duetos::subsystems::win32;
    ++g_syscalls;
    if (static_cast<duetos::u32>(op) == kDpiOpGet)
        return g_fake_state;
    if (static_cast<duetos::u32>(op) != kDpiOpSet)
        return kDpiErrInvalid;
    duetos::u8 next = 0;
    const DpiSetResult r = DpiAwarenessNextState(g_fake_state, static_cast<duetos::u32>(value), next);
    if (r == DpiSetResult::AlreadySet)
        return kDpiErrAlreadySet;
    if (r != DpiSetResult::Applied)
        return kDpiErrInvalid;
    g_fake_state = next;
    return next;
}

void duet_dpi_set_last_error(unsigned) {}

#define DUET_DPI_PURE_ONLY
#define __declspec(x)
#include "../../userland/libs/shcore/shcore.c"
#undef __declspec

namespace
{

constexpr HRESULT kEAccessDenied = static_cast<HRESULT>(0x80070005u);
constexpr HRESULT kEInvalidArg = static_cast<HRESULT>(0x80070057u);

void unaware_process_opts_in_once()
{
    g_fake_state = 0; // manifest-less process
    g_syscalls = 0;
    int v = -1;
    EXPECT_EQ(GetProcessDpiAwareness(nullptr, &v), S_OK);
    EXPECT_EQ(v, 0); // before C6: 2 (the DLL-private default)
    EXPECT_TRUE(g_syscalls > 0);
    EXPECT_EQ(SetProcessDpiAwareness(2), S_OK);
    EXPECT_EQ(GetProcessDpiAwareness(nullptr, &v), S_OK);
    EXPECT_EQ(v, 2);
    EXPECT_EQ(g_fake_state, 0x82u);                       // the kernel state, not a DLL global, changed
    EXPECT_EQ(SetProcessDpiAwareness(1), kEAccessDenied); // before C6: S_OK
    EXPECT_EQ(GetProcessDpiAwareness(nullptr, &v), S_OK);
    EXPECT_EQ(v, 2);
}

void manifest_locked_process()
{
    g_fake_state = 0x83; // manifest PerMonitorV2, locked at spawn
    int v = -1;
    EXPECT_EQ(GetProcessDpiAwareness(nullptr, &v), S_OK);
    EXPECT_EQ(v, 2); // V2 reports PROCESS_PER_MONITOR_DPI_AWARE
    EXPECT_EQ(SetProcessDpiAwareness(0), kEAccessDenied);
    g_fake_state = 0x81; // manifest dpiAware=true
    EXPECT_EQ(GetProcessDpiAwareness(nullptr, &v), S_OK);
    EXPECT_EQ(v, 1); // before C6: 2
}

void another_dll_set_first()
{
    // user32!SetProcessDPIAware ran first (same kernel state).
    g_fake_state = 0x81;
    int v = -1;
    EXPECT_EQ(GetProcessDpiAwareness(nullptr, &v), S_OK);
    EXPECT_EQ(v, 1);
    EXPECT_EQ(SetProcessDpiAwareness(2), kEAccessDenied);
}

void invalid_arguments()
{
    g_fake_state = 0;
    EXPECT_EQ(SetProcessDpiAwareness(3), kEInvalidArg); // V2 only via context / manifest
    EXPECT_EQ(SetProcessDpiAwareness(-1), kEInvalidArg);
    EXPECT_EQ(g_fake_state, 0u); // nothing was locked
    EXPECT_EQ(GetProcessDpiAwareness(nullptr, nullptr), kEInvalidArg);
}

} // namespace

int main()
{
    unaware_process_opts_in_once();
    manifest_locked_process();
    another_dll_set_first();
    invalid_arguments();
    return duetos_host_test::finish_main("win32_shcore_dpi");
}
