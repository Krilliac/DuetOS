// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding U21 (kernel/diag/crprobe.cpp,
// kernel/net/wifi.cpp). CrProbeRun registered its synthetic Wi-Fi backend with
// WifiRegisterBackend(0, ...), silently replacing whatever real driver owned
// iface 0, and never gave the iface back. It now borrows a free iface through
// WifiRegisterBackendIfFree and returns it through WifiUnregisterBackend,
// which only removes the backend if it is still the probe's own ops.
//
// RegisterBackendImpl, WifiRegisterBackend, WifiRegisterBackendIfFree,
// WifiUnregisterBackend and WifiInit are compiled verbatim from wifi.cpp
// (host_kernel_function) over a local copy of its file-local state. The
// probe loop below is the same loop CrProbeRun runs.

#include "host_test_helper.h"

#include "net/wifi.h"

namespace
{
int g_trace_records = 0;
int g_lock_depth = 0;
int g_lock_max_depth = 0;
} // namespace

#define KLOG_TRACE_SCOPE(subsys, name) ((void)0)
#define KLOG_INFO_V(subsys, msg, v) ((void)(v))
#define KLOG_WARN_V(subsys, msg, v) ((void)(v))

namespace duetos::sync
{
struct SpinLock
{
    int unused;
};
class SpinLockGuard
{
  public:
    explicit SpinLockGuard(SpinLock&)
    {
        ++g_lock_depth;
        if (g_lock_depth > g_lock_max_depth)
            g_lock_max_depth = g_lock_depth;
    }
    ~SpinLockGuard() { --g_lock_depth; }
    SpinLockGuard(const SpinLockGuard&) = delete;
    SpinLockGuard& operator=(const SpinLockGuard&) = delete;
};
} // namespace duetos::sync

namespace duetos::core
{
void CleanroomTraceRecord(const char*, const char*, u64, u64, u64)
{
    ++g_trace_records;
}
} // namespace duetos::core

namespace duetos::net
{
namespace
{
// Mirror of the file-local state in wifi.cpp.
struct WifiIfaceState
{
    bool registered;
    WifiBackendOps ops;
    WifiStatus status;
};
sync::SpinLock g_lock{};
WifiIfaceState g_ifaces[kWifiMaxIfaces] = {};

#include "w3eg3_wifi_register_impl.inc"

} // namespace

#include "w3eg3_wifi_init.inc"
#include "w3eg3_wifi_register.inc"
#include "w3eg3_wifi_register_if_free.inc"
#include "w3eg3_wifi_unregister.inc"

} // namespace duetos::net

namespace
{
using namespace duetos;
using namespace duetos::net;

int g_driver_ctx = 0;
int g_probe_ctx = 0;

bool DriverScan(void*, WifiScanResult*, u32, u32* out_count)
{
    *out_count = 0;
    return true;
}
bool DriverConnect(void*, const char*, WifiSecurity, const char*)
{
    return true;
}
bool DriverDisconnect(void*)
{
    return true;
}
bool ProbeScan(void*, WifiScanResult*, u32, u32* out_count)
{
    *out_count = 0;
    return false;
}
bool ProbeConnect(void*, const char*, WifiSecurity, const char*)
{
    return false;
}
bool ProbeDisconnect(void*)
{
    return false;
}

const WifiBackendOps kDriverOps{&DriverScan, &DriverConnect, &DriverDisconnect, &g_driver_ctx};
const WifiBackendOps kProbeOps{&ProbeScan, &ProbeConnect, &ProbeDisconnect, &g_probe_ctx};

bool OwnedBy(u32 iface, const WifiBackendOps& ops)
{
    const auto& s = g_ifaces[iface];
    return s.registered && s.status.backend_present && s.ops.scan == ops.scan && s.ops.connect == ops.connect &&
           s.ops.disconnect == ops.disconnect && s.ops.ctx == ops.ctx;
}

// CrProbeRun's borrow loop.
u32 ProbeBorrow()
{
    for (u32 i = 0; i < kWifiMaxIfaces; ++i)
    {
        if (WifiRegisterBackendIfFree(i, kProbeOps))
            return i;
    }
    return kWifiMaxIfaces;
}

void TestProbeNeverDisplacesDriver()
{
    WifiInit();
    EXPECT_TRUE(WifiRegisterBackend(0, kDriverOps));
    const int traces_before = g_trace_records;

    const u32 iface = ProbeBorrow();
    EXPECT_TRUE(iface != 0);
    EXPECT_TRUE(iface < kWifiMaxIfaces);
    EXPECT_TRUE(OwnedBy(0, kDriverOps)); // the real driver kept iface 0
    if (iface < kWifiMaxIfaces)
        EXPECT_TRUE(OwnedBy(iface, kProbeOps));
    // The refusal on iface 0 left no trace row; only the successful borrow did.
    EXPECT_EQ(g_trace_records, traces_before + 1);

    // Unregister with the wrong identity is refused and changes nothing.
    EXPECT_FALSE(WifiUnregisterBackend(0, kProbeOps));
    EXPECT_TRUE(OwnedBy(0, kDriverOps));
    WifiBackendOps other_ctx = kProbeOps;
    other_ctx.ctx = &g_driver_ctx;
    if (iface < kWifiMaxIfaces)
    {
        EXPECT_FALSE(WifiUnregisterBackend(iface, other_ctx));
        EXPECT_TRUE(OwnedBy(iface, kProbeOps));

        // Giving it back returns the iface to its WifiInit state.
        EXPECT_TRUE(WifiUnregisterBackend(iface, kProbeOps));
        const auto& s = g_ifaces[iface];
        EXPECT_FALSE(s.registered);
        EXPECT_FALSE(s.status.backend_present);
        EXPECT_FALSE(s.status.connected);
        EXPECT_EQ(s.status.iface_index, iface);
        EXPECT_TRUE(s.status.security == WifiSecurity::Open);
        EXPECT_TRUE(s.ops.scan == nullptr);
        // A second give-back is a no-op.
        EXPECT_FALSE(WifiUnregisterBackend(iface, kProbeOps));
    }
    EXPECT_TRUE(OwnedBy(0, kDriverOps));
    EXPECT_FALSE(WifiUnregisterBackend(kWifiMaxIfaces, kProbeOps));
    EXPECT_EQ(g_lock_depth, 0);
    EXPECT_EQ(g_lock_max_depth, 1);
}

void TestProbeSkipsWhenEveryIfaceIsTaken()
{
    WifiInit();
    for (u32 i = 0; i < kWifiMaxIfaces; ++i)
        EXPECT_TRUE(WifiRegisterBackend(i, kDriverOps));
    EXPECT_EQ(ProbeBorrow(), kWifiMaxIfaces);
    for (u32 i = 0; i < kWifiMaxIfaces; ++i)
        EXPECT_TRUE(OwnedBy(i, kDriverOps));
}

void TestIfFreeBorrowsIface0WhenFree()
{
    WifiInit();
    EXPECT_EQ(ProbeBorrow(), 0u);
    EXPECT_TRUE(OwnedBy(0, kProbeOps));
    // A real driver that arrives later still takes over (plain register),
    // and the probe's give-back then leaves it alone.
    EXPECT_TRUE(WifiRegisterBackend(0, kDriverOps));
    EXPECT_FALSE(WifiUnregisterBackend(0, kProbeOps));
    EXPECT_TRUE(OwnedBy(0, kDriverOps));
}

} // namespace

int main()
{
    TestProbeNeverDisplacesDriver();
    TestProbeSkipsWhenEveryIfaceIsTaken();
    TestIfFreeBorrowsIface0WhenFree();
    return duetos_host_test::finish_main("diag_wifi_probe_backend_g3");
}
