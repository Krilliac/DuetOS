// SysTokenAdjust (kernel/subsystems/win32/token_syscall.cpp) over a fake
// capability set. A call that fails has changed nothing: not the privileges,
// not the caller's buffer, and it has not asked the user for a password.
// SeBackup and SeRestore are flags of their own beside the file capabilities.
#include "host_test_helper.h"

#include "mm/paging.h"
#include "proc/process.h"
#include "security/broker.h"
#include "security/broker_origin.h"
#include "subsystems/win32/token_syscall.h"

#include <cstring>
#include <memory>
#include <vector>

namespace
{
using namespace duetos;
core::Process* g_proc = nullptr;
u64 g_caps = 0;
u64 g_ceiling = ~u64{0};
u32 g_prompts = 0;
bool g_grant = false;
u64 g_unwritable = 0; // a user address that faults on write
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, len);
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    if (reinterpret_cast<u64>(dst) == g_unwritable)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::core
{
Process* CurrentProcess()
{
    return g_proc;
}
CapSet ProcessCapsSnapshot(const Process*)
{
    return CapSet{g_caps};
}
CapSet ProcessCapsDisableMask(Process*, u64 mask)
{
    const CapSet before{g_caps};
    g_caps &= ~mask;
    return before;
}
CapSet ProcessCapsDropMask(Process*, u64 mask)
{
    const CapSet before{g_caps};
    g_caps &= ~mask;
    g_ceiling &= ~mask;
    return before;
}
} // namespace duetos::core

namespace duetos::security
{
BrokerOutcome BrokerRequestElevation(const BrokerRequest& req)
{
    ++g_prompts;
    const u64 bit = 1ULL << static_cast<u32>(req.cap);
    if (!g_grant || (g_ceiling & bit) == 0)
        return BrokerOutcome::Denied;
    g_caps |= bit;
    return BrokerOutcome::Granted;
}
} // namespace duetos::security

namespace duetos::subsystems::win32
{
namespace
{
// The lifted span ends with the closing brace of the kernel file's unnamed namespace.
#include "tka_helpers.inc"
#include "tka_adjust.inc"
} // namespace duetos::subsystems::win32

namespace
{
using subsystems::win32::SysTokenAdjust;

constexpr u64 Bit(core::Cap cap)
{
    return 1ULL << static_cast<u32>(cap);
}
constexpr u64 kFiles = Bit(core::kCapFsRead) | Bit(core::kCapFsWrite);
constexpr u64 kMapped = kFiles | Bit(core::kCapDebug) | Bit(core::kCapSchedPriority);
constexpr u32 kEnabled = 2;
constexpr u32 kRemoved = 4;
constexpr i64 kTooSmall = -2;

struct Priv
{
    u32 luid;
    u32 attrs;
};
std::vector<u32> Blob(const std::vector<Priv>& privs)
{
    std::vector<u32> b{static_cast<u32>(privs.size())};
    for (const Priv& p : privs)
        b.insert(b.end(), {p.luid, 0u, p.attrs});
    return b;
}

i64 Adjust(const std::vector<Priv>& privs, void* prev = nullptr, u64 prev_cap = 0)
{
    const std::vector<u32> b = Blob(privs);
    return SysTokenAdjust(0, reinterpret_cast<u64>(b.data()), b.size() * 4, reinterpret_cast<u64>(prev), prev_cap);
}
i64 DisableAll(void* prev = nullptr, u64 prev_cap = 0)
{
    return SysTokenAdjust(1, 0, 0, reinterpret_cast<u64>(prev), prev_cap);
}

void Reset(u64 caps)
{
    std::memset(static_cast<void*>(g_proc), 0, sizeof(core::Process));
    g_caps = caps;
    g_ceiling = ~u64{0};
    g_prompts = 0;
    g_grant = false;
    g_unwritable = 0;
}

void TestAPreviousStateThatDoesNotFitChangesNothing()
{
    u32 prev[1 + 4 * 3];
    for (const u32 count : {1u, 2u, 4u})
    {
        const std::vector<Priv> want(count, Priv{20, 0});
        const u64 need = 4 + 12 * u64{count};
        for (const u64 cap : {u64{0}, u64{4}, need - 1})
        {
            Reset(kMapped);
            std::memset(prev, 0xAA, sizeof(prev));
            EXPECT_EQ(Adjust(want, prev, cap), kTooSmall);
            EXPECT_EQ(g_caps, kMapped);
            EXPECT_EQ(prev[0], 0xAAAAAAAAu);
        }
        Reset(kMapped);
        EXPECT_EQ(Adjust(want, prev, need), 0);
        EXPECT_EQ(g_caps, kMapped & ~Bit(core::kCapDebug));
        EXPECT_EQ(prev[0], count);
        EXPECT_EQ(prev[1], 20u);
        EXPECT_EQ(prev[3], kEnabled);
    }
    for (const u64 cap : {u64{0}, u64{4}, u64{51}})
    {
        Reset(kMapped);
        EXPECT_EQ(DisableAll(prev, cap), kTooSmall);
        EXPECT_EQ(g_caps, kMapped);
    }
    Reset(kMapped);
    EXPECT_EQ(DisableAll(prev, 52), 0);
    EXPECT_EQ(prev[0], 4u);
    // No prompt for a call that is going to fail.
    Reset(0);
    EXPECT_EQ(Adjust({{20, kEnabled}}, prev, 15), kTooSmall);
    EXPECT_EQ(g_prompts, 0u);
    // A permanent removal that cannot report the old state removes nothing.
    Reset(kMapped);
    EXPECT_EQ(Adjust({{20, kRemoved}}, prev, 15), kTooSmall);
    EXPECT_EQ(g_caps, kMapped);
    EXPECT_EQ(g_ceiling, ~u64{0});
    EXPECT_EQ(Adjust({{20, kRemoved}}, prev, 16), 0);
    EXPECT_EQ(g_ceiling, ~Bit(core::kCapDebug));
    // PreviousState is not wanted: its size does not matter.
    Reset(kMapped);
    EXPECT_EQ(Adjust({{20, 0}}, nullptr, 0), 0);
    EXPECT_EQ(Adjust({{20, 0}}, nullptr, 4), 0);
    EXPECT_EQ(Adjust({}, prev, 4), 0);
    EXPECT_EQ(Adjust({}, prev, 3), kTooSmall);
}

void TestAPreviousStateThatCannotBeWrittenChangesNothing()
{
    u32 prev[1 + 4 * 3];
    Reset(kMapped);
    g_unwritable = reinterpret_cast<u64>(prev);
    EXPECT_EQ(Adjust({{20, 0}}, prev, sizeof(prev)), -1);
    EXPECT_EQ(DisableAll(prev, sizeof(prev)), -1);
    EXPECT_EQ(g_caps, kMapped);
    EXPECT_EQ(g_prompts, 0u);
}

// OD-31: SeBackup (17) and SeRestore (18) are flags of their own. Off and on
// again leave the file capabilities as they are and never ask for a password.
void TestBackupAndRestoreDoNotTouchFileAccess()
{
    u32 prev[1 + 4 * 3];
    for (const u32 luid : {17u, 18u})
    {
        const std::vector<Priv> on{{luid, kEnabled}};
        const std::vector<Priv> off{{luid, 0}};
        const u64 own = Bit(luid == 17 ? core::kCapFsRead : core::kCapFsWrite);
        Reset(kMapped);
        EXPECT_EQ(Adjust(off, prev, 16), 0);
        EXPECT_EQ(prev[3], kEnabled); // on until it is switched off
        EXPECT_EQ(g_caps, kMapped);
        EXPECT_EQ(Adjust(off, prev, 16), 0);
        EXPECT_EQ(prev[3], 0u);
        // The other one is a flag of its own.
        EXPECT_EQ(Adjust({{35 - luid, 0}}, prev, 16), 0);
        EXPECT_EQ(prev[3], kEnabled);
        EXPECT_EQ(Adjust(on, prev, 16), 0);
        EXPECT_EQ(prev[3], 0u);
        EXPECT_EQ(Adjust({{luid, 1}}, prev, 16), 0); // ENABLED_BY_DEFAULT asks for the same
        EXPECT_EQ(prev[3], kEnabled);
        EXPECT_EQ(g_caps, kMapped);
        EXPECT_EQ(g_prompts, 0u);

        // Without the file capability the privilege is not on the token: on again
        // neither gives it nor asks for it, whether it never was there or was
        // dropped while the privilege was off. (An open door would be g_grant.)
        for (const bool dropped_later : {false, true})
        {
            Reset(dropped_later ? kMapped : kMapped & ~own);
            g_grant = true;
            EXPECT_EQ(Adjust(off), 0);
            if (dropped_later)
                g_caps &= ~own;
            EXPECT_EQ(Adjust(on, prev, 16), 1);
            EXPECT_EQ(prev[3], 0u);
            EXPECT_EQ(g_caps, kMapped & ~own);
            EXPECT_EQ(g_prompts, 0u);
        }

        // SE_PRIVILEGE_REMOVED stays the real, permanent drop, also from "off".
        for (const bool off_first : {false, true})
        {
            Reset(kMapped);
            g_grant = true;
            if (off_first)
                EXPECT_EQ(Adjust(off), 0);
            EXPECT_EQ(Adjust({{luid, kRemoved | kEnabled}}), 0);
            EXPECT_EQ(g_caps, kMapped & ~own);
            EXPECT_EQ(g_ceiling, ~own);
            EXPECT_EQ(Adjust(on), 1);
            EXPECT_EQ(g_caps, kMapped & ~own);
            EXPECT_EQ(g_prompts, 0u);
        }

        // A forged LUID (HighPart != 0) changes nothing.
        Reset(kMapped);
        const u32 forged[4] = {1, luid, 1, 0};
        EXPECT_EQ(SysTokenAdjust(0, reinterpret_cast<u64>(forged), 16, 0, 0), 1);
        EXPECT_EQ(Adjust(off, prev, 16), 0);
        EXPECT_EQ(prev[3], kEnabled);
    }
}

// Disable-all switches the two off with the others, and PreviousState puts them back.
void TestDisableAllKeepsFileAccess()
{
    u32 before[13];
    u32 after[13];
    Reset(kMapped);
    EXPECT_EQ(DisableAll(before, sizeof(before)), 0);
    EXPECT_EQ(g_caps, kFiles);
    EXPECT_EQ(DisableAll(after, sizeof(after)), 0);
    for (u32 i = 0; i < 4; ++i)
    {
        EXPECT_EQ(before[3 + 3 * i], kEnabled);
        EXPECT_EQ(after[3 + 3 * i], 0u);
    }
    g_grant = true;
    EXPECT_EQ(SysTokenAdjust(0, reinterpret_cast<u64>(before), sizeof(before), 0, 0), 0);
    EXPECT_EQ(g_caps, kMapped);
    EXPECT_EQ(g_prompts, 2u); // Debug and IncreaseBasePriority, as before
    EXPECT_EQ(DisableAll(after, sizeof(after)), 0);
    for (u32 i = 0; i < 4; ++i)
        EXPECT_EQ(after[3 + 3 * i], kEnabled);
}

void TestBadRequests()
{
    Reset(kMapped);
    const std::vector<u32> b = Blob({{20, 0}});
    const u64 at = reinterpret_cast<u64>(b.data());
    for (const u64 len : {u64{0}, u64{3}, u64{4}, u64{15}, u64{4 + 33 * 12}, 0x100000010ull})
        EXPECT_EQ(SysTokenAdjust(0, at, len, 0, 0), -1);
    EXPECT_EQ(SysTokenAdjust(0, 0, 16, 0, 0), -1);
    EXPECT_EQ(Adjust(std::vector<Priv>(33, Priv{20, 0})), -1);
    EXPECT_EQ(g_caps, kMapped);
    EXPECT_EQ(Adjust(std::vector<Priv>(32, Priv{20, 0})), 0);
}

} // namespace

int main()
{
    const std::unique_ptr<unsigned char[]> raw(new unsigned char[sizeof(core::Process)]());
    g_proc = reinterpret_cast<core::Process*>(raw.get());
    TestAPreviousStateThatDoesNotFitChangesNothing();
    TestAPreviousStateThatCannotBeWrittenChangesNothing();
    TestBackupAndRestoreDoNotTouchFileAccess();
    TestDisableAllKeepsFileAccess();
    TestBadRequests();
    return duetos_host_test::finish_main("token_adjust");
}
