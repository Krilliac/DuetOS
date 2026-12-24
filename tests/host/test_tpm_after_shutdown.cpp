// After the chip accepted TPM2_Shutdown no other command may reach it: one
// more would make the power-off disorderly again. Transact and
// TpmShutdownThread are compiled from kernel/drivers/tpm/tpm.cpp; both
// transports are recording fakes.

#include "host_test_helper.h"

#include "drivers/tpm/tpm.h"
#include "drivers/tpm/tpm_crb.h"
#include "drivers/tpm/tpm_shutdown.h"
#include "drivers/tpm/tpm_tis.h"
#include "drivers/tpm/tpm_wire.h"
#include "log/klog.h"

#include <cstring>

using namespace duetos;

namespace
{
u32 g_sent = 0;      // commands that reached a transport
u32 g_last_cc = 0;   // command code of the last one
u32 g_answer = 0;    // response code of the fake chip
bool g_dead = false; // the chip does not answer at all

core::Result<u32> Chip(const u8* command, u32 command_length, u8* response, u32 capacity)
{
    ++g_sent;
    EXPECT_TRUE(command_length >= 10u && capacity >= 10u);
    g_last_cc = (static_cast<u32>(command[6]) << 24) | (static_cast<u32>(command[7]) << 16) |
                (static_cast<u32>(command[8]) << 8) | command[9];
    if (g_dead)
        return core::Err{core::ErrorCode::Timeout};
    const u8 rsp[10] = {0x80,
                        0x01,
                        0,
                        0,
                        0,
                        10,
                        static_cast<u8>(g_answer >> 24),
                        static_cast<u8>(g_answer >> 16),
                        static_cast<u8>(g_answer >> 8),
                        static_cast<u8>(g_answer)};
    std::memcpy(response, rsp, sizeof(rsp));
    return 10u;
}
} // namespace

namespace duetos::core
{
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sync
{
struct FakeTpmLock
{
    bool held = false;
};
void AdaptiveMutexLock(FakeTpmLock& m)
{
    EXPECT_FALSE(m.held);
    m.held = true;
}
void AdaptiveMutexUnlock(FakeTpmLock& m)
{
    m.held = false;
}
} // namespace duetos::sync

namespace duetos::drivers::tpm
{
using ::duetos::core::Err;
using ::duetos::core::ErrorCode;
using ::duetos::core::Result;

Result<u32> TpmTisTransact(const u8* command, u32 command_length, u8* response, u32 response_capacity)
{
    return Chip(command, command_length, response, response_capacity);
}
Result<u32> TpmCrbTransactHardened(const crb::CrbRegOps&, const crb::CrbDeviceInfo&, const u8* cmd, u32 cmd_len,
                                   u8* rsp, u32 rsp_cap, const CrbHardenedTimeouts&) noexcept
{
    return Chip(cmd, cmd_len, rsp, rsp_cap);
}

namespace
{
sync::FakeTpmLock g_tpm_lock{};
TpmTransport g_transport = TpmTransport::None;
bool g_shut_down = false;
struct
{
    bool ready = true;
    crb::CrbDeviceInfo info{};
} g_crb_state;
constexpr CrbHardenedTimeouts kKernelCrbTimeouts{};
crb::CrbRegOps MakeKernelCrbOps()
{
    return {};
}
u8 g_shutdown_outcome = static_cast<u8>(TpmShutdownOutcome::Pending);

#include "tas_transact.inc"
#include "tas_shutdown_thread.inc"

Result<u32> Startup(u32* out_code)
{
    u8 command[wire::kMaxCommandBytes];
    u8 response[wire::kMaxResponseBytes];
    const u32 length = wire::BuildStartup(command, sizeof(command), wire::kSuClear);
    return Transact(command, length, response, sizeof(response), out_code);
}

void TestTransport(TpmTransport transport)
{
    g_transport = transport;
    g_shut_down = false;
    g_answer = wire::kRcSuccess;
    g_dead = false;
    g_sent = 0;
    EXPECT_TRUE(Startup(nullptr).has_value());
    EXPECT_EQ(g_sent, 1u);

    // The chip did not take the shutdown (no answer, then an error code): it
    // is still running, so other commands still go through.
    g_dead = true;
    TpmShutdownThread(nullptr);
    EXPECT_EQ(g_sent, 2u);
    EXPECT_EQ(g_last_cc, 0x145u);
    EXPECT_EQ(g_shutdown_outcome, static_cast<u8>(TpmShutdownOutcome::Failed));
    g_dead = false;
    g_answer = 0x922u; // TPM_RC_RETRY
    TpmShutdownThread(nullptr);
    EXPECT_EQ(g_sent, 3u);
    EXPECT_EQ(g_shutdown_outcome, static_cast<u8>(TpmShutdownOutcome::Failed));
    g_answer = wire::kRcSuccess;
    EXPECT_TRUE(Startup(nullptr).has_value());
    EXPECT_EQ(g_sent, 4u);

    // It did: nothing follows, a second shutdown included.
    TpmShutdownThread(nullptr);
    EXPECT_EQ(g_sent, 5u);
    EXPECT_EQ(g_last_cc, 0x145u);
    EXPECT_EQ(g_shutdown_outcome, static_cast<u8>(TpmShutdownOutcome::Acknowledged));
    u32 code = 0xAAAAAAAAu;
    const Result<u32> late = Startup(&code);
    EXPECT_FALSE(late.has_value());
    EXPECT_TRUE(!late.has_value() && late.error() == ErrorCode::BadState);
    EXPECT_EQ(code, 0xAAAAAAAAu);
    TpmShutdownThread(nullptr);
    EXPECT_EQ(g_sent, 5u);
    EXPECT_FALSE(g_tpm_lock.held);
}

void TestAll()
{
    TestTransport(TpmTransport::FifoTis);
    TestTransport(TpmTransport::CrbMmio);
    g_shut_down = false;
    g_transport = TpmTransport::None;
    const Result<u32> none = Startup(nullptr);
    EXPECT_TRUE(!none.has_value() && none.error() == ErrorCode::NoDevice);
}
} // namespace

void RunTpmAfterShutdown()
{
    TestAll();
}
} // namespace duetos::drivers::tpm

int main()
{
    duetos::drivers::tpm::RunTpmAfterShutdown();
    return ::duetos_host_test::finish_main("tpm_after_shutdown");
}
