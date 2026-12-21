// Hosted ABI, cookie-isolation, cross-task round-trip, nested deadline-clamp,
// cycle, re-entrancy, deadline expiry, CopyToUser rollback, teardown, and
// multithreaded TSan coverage for GuiSendBroker + SYS_WIN_SEND_MSG wire ABI.

#define DUETOS_HOST_TEST 1

#include "drivers/video/gui_send_service.h"
#include "host_test_helper.h"
#include "subsystems/win32/gui_send_abi.h"

#include "../../userland/libs/common/duet_gui_send.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <thread>

#include "drivers/video/gui_send_service.cpp"
#include "drivers/video/gui_send_transaction.cpp"

// Pin kernel wire ABI (gui_send_abi.h) byte-for-byte against userland C wire ABI (duet_gui_send.h).
static_assert(sizeof(duetos::subsystems::win32::GuiSendPacketWire) == sizeof(DuetGuiSendPacket),
              "packet sizeof drifted");
static_assert(offsetof(duetos::subsystems::win32::GuiSendPacketWire, hwnd) == offsetof(DuetGuiSendPacket, hwnd));
static_assert(offsetof(duetos::subsystems::win32::GuiSendPacketWire, wparam) == offsetof(DuetGuiSendPacket, wparam));
static_assert(offsetof(duetos::subsystems::win32::GuiSendPacketWire, lparam) == offsetof(DuetGuiSendPacket, lparam));
static_assert(offsetof(duetos::subsystems::win32::GuiSendPacketWire, cookie) == offsetof(DuetGuiSendPacket, cookie));
static_assert(offsetof(duetos::subsystems::win32::GuiSendPacketWire, reply_value) ==
              offsetof(DuetGuiSendPacket, reply_value));
static_assert(offsetof(duetos::subsystems::win32::GuiSendPacketWire, message) == offsetof(DuetGuiSendPacket, message));
static_assert(offsetof(duetos::subsystems::win32::GuiSendPacketWire, timeout_ms) ==
              offsetof(DuetGuiSendPacket, timeout_ms));
static_assert(offsetof(duetos::subsystems::win32::GuiSendPacketWire, status) == offsetof(DuetGuiSendPacket, status));
static_assert(offsetof(duetos::subsystems::win32::GuiSendPacketWire, reserved) ==
              offsetof(DuetGuiSendPacket, reserved));
static_assert(offsetof(duetos::subsystems::win32::GuiSendPacketWire, reserved2) ==
              offsetof(DuetGuiSendPacket, reserved2));

static_assert(duetos::subsystems::win32::kWinGetMsgInboundSend == DUET_WIN_GET_MSG_INBOUND_SEND);
static_assert(duetos::subsystems::win32::kGuiSendOpBegin == DUET_GUI_SEND_OP_BEGIN);
static_assert(duetos::subsystems::win32::kGuiSendOpWaitOrPump == DUET_GUI_SEND_OP_WAIT_OR_PUMP);
static_assert(duetos::subsystems::win32::kGuiSendOpReply == DUET_GUI_SEND_OP_REPLY);
static_assert(duetos::subsystems::win32::kGuiSendOpCancel == DUET_GUI_SEND_OP_CANCEL);
static_assert(duetos::subsystems::win32::kGuiSendOpPumpInbound == DUET_GUI_SEND_OP_PUMP_INBOUND);
static_assert(duetos::subsystems::win32::kGuiSendStatusOk == DUET_GUI_SEND_STATUS_OK);
static_assert(duetos::subsystems::win32::kGuiSendStatusSameTaskDirect == DUET_GUI_SEND_STATUS_SAME_TASK_DIRECT);
static_assert(duetos::subsystems::win32::kGuiSendStatusQueued == DUET_GUI_SEND_STATUS_QUEUED);
static_assert(duetos::subsystems::win32::kGuiSendStatusDispatch == DUET_GUI_SEND_STATUS_DISPATCH);
static_assert(duetos::subsystems::win32::kGuiSendStatusCompleted == DUET_GUI_SEND_STATUS_COMPLETED);
static_assert(duetos::subsystems::win32::kGuiSendStatusIdle == DUET_GUI_SEND_STATUS_IDLE);
static_assert(duetos::subsystems::win32::kGuiSendStatusDenied == DUET_GUI_SEND_STATUS_DENIED);
static_assert(duetos::subsystems::win32::kGuiSendStatusFailed == DUET_GUI_SEND_STATUS_FAILED);
static_assert(duetos::subsystems::win32::kGuiSendStatusBusy == DUET_GUI_SEND_STATUS_BUSY);
static_assert(duetos::subsystems::win32::kGuiSendStatusCycle == DUET_GUI_SEND_STATUS_CYCLE);
static_assert(duetos::subsystems::win32::kGuiSendStatusActiveChild == DUET_GUI_SEND_STATUS_ACTIVE_CHILD);
static_assert(duetos::subsystems::win32::kGuiSendDefaultTimeoutMs == DUET_GUI_SEND_DEFAULT_TIMEOUT_MS);
static_assert(duetos::subsystems::win32::kGuiSendMaxTimeoutMs == DUET_GUI_SEND_MAX_TIMEOUT_MS);
static_assert(DUET_SYS_WIN_SEND_MSG_NR == 247);

namespace
{

constexpr duetos::u32 kHostHeldLockCapacity = 8;
thread_local std::array<const duetos::sync::SpinLock*, kHostHeldLockCapacity> g_host_held_locks{};
thread_local duetos::u32 g_host_held_lock_count = 0;

bool HostLockIsHeld(const duetos::sync::SpinLock& lock)
{
    for (duetos::u32 index = 0; index < g_host_held_lock_count; ++index)
    {
        if (g_host_held_locks[index] == &lock)
            return true;
    }
    return false;
}

} // namespace

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock& lock)
{
    if (g_host_held_lock_count >= kHostHeldLockCapacity || HostLockIsHeld(lock))
        std::abort();

    u32& next_word = const_cast<u32&>(lock.next_ticket);
    u32& serving_word = const_cast<u32&>(lock.now_serving);
    std::atomic_ref<u32> next(next_word);
    std::atomic_ref<u32> serving(serving_word);
    const u32 ticket = next.fetch_add(1, std::memory_order_relaxed);
    while (serving.load(std::memory_order_acquire) != ticket)
        std::this_thread::yield();
    g_host_held_locks[g_host_held_lock_count++] = &lock;
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    if (g_host_held_lock_count == 0 || g_host_held_locks[g_host_held_lock_count - 1] != &lock)
        std::abort();
    g_host_held_locks[--g_host_held_lock_count] = nullptr;

    u32& serving_word = const_cast<u32&>(lock.now_serving);
    std::atomic_ref<u32> serving(serving_word);
    (void)serving.fetch_add(1, std::memory_order_release);
}

void SpinLockAssertHeld(const SpinLock& lock)
{
    if (!HostLockIsHeld(lock))
        std::abort();
}

} // namespace duetos::sync

namespace
{

using duetos::u32;
using duetos::u64;
using namespace duetos::drivers::video;

void TestSameTaskRejectedAndCrossTaskRoundTrip()
{
    GuiSendService service{};
    GuiSendBroker broker{service};

    u64 cookie = 0;
    GuiSendServiceWakeAction wake{};
    // Same-task send stays on user32 direct fast path.
    EXPECT_EQ(broker.BeginCrossTask(10, 101, 101, 0x1001, 0x0400, 1, 2, 10, 100, &cookie, &wake),
              GuiSendServiceBeginResult::SameTaskDirectRequired);
    EXPECT_EQ(cookie, 0ULL);
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);
    EXPECT_EQ(service.ActiveCallCount(), 0U);

    // Cross-task send (tid 101 -> tid 102 in pid 10).
    EXPECT_EQ(broker.BeginCrossTask(10, 101, 102, 0x1001, 0x0401, 0xAA, 0xBB, 10, 100, &cookie, &wake),
              GuiSendServiceBeginResult::Created);
    EXPECT_NE(cookie, 0ULL);
    EXPECT_EQ(wake.wake_all, 1U);
    EXPECT_TRUE(broker.HasInboundPending(10, 102));
    EXPECT_FALSE(broker.HasInboundPending(10, 101));
    EXPECT_FALSE(broker.HasInboundPending(99, 102));

    u64 dl = 0;
    EXPECT_TRUE(broker.LookupCallDeadline(10, 101, cookie, &dl));
    EXPECT_EQ(dl, 100ULL);
    EXPECT_FALSE(broker.LookupCallDeadline(10, 102, cookie, &dl));
    EXPECT_FALSE(broker.LookupCallDeadline(99, 101, cookie, &dl));

    // Caller pumps before target claims -> Idle.
    GuiSendBrokerDispatchOut disp{};
    u64 reply_val = 0;
    GuiSendServiceCompletionReason reason = GuiSendServiceCompletionReason::Invalid;
    EXPECT_EQ(broker.PumpWaitingCall(10, 101, cookie, 11, &disp, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::Idle);

    // Target pumps inbound -> receives exact HWND/message/wparam/lparam + opaque reply cookie.
    EXPECT_TRUE(broker.PumpInbound(10, 102, 12, &disp, &wake));
    const u64 saved_reply_cookie = disp.reply_cookie;
    EXPECT_NE(saved_reply_cookie, 0ULL);
    EXPECT_EQ(disp.hwnd, 0x1001ULL);
    EXPECT_EQ(disp.message, 0x0401U);
    EXPECT_EQ(disp.wparam, 0xAAULL);
    EXPECT_EQ(disp.lparam, 0xBBULL);
    EXPECT_FALSE(broker.HasInboundPending(10, 102));

    // Forged / wrong-PID / wrong-TID reply cookies must fail closed without retiring real cookie.
    EXPECT_EQ(broker.CommitReplyCookie(99, 102, saved_reply_cookie, 13, 0xBAD, &wake),
              GuiSendServiceReplyResult::WrongDispatcher);
    EXPECT_EQ(broker.CommitReplyCookie(10, 101, saved_reply_cookie, 13, 0xBAD, &wake),
              GuiSendServiceReplyResult::WrongDispatcher);
    EXPECT_EQ(broker.CommitReplyCookie(10, 102, saved_reply_cookie ^ 0x100ULL, 13, 0xBAD, &wake),
              GuiSendServiceReplyResult::WrongDispatcher);
    EXPECT_EQ(broker.ActiveReplyCookieCount(), 1U);

    // Wrong-PID / wrong-TID / forged call cookies must fail closed on PumpWaitingCall & Cancel.
    GuiSendBrokerDispatchOut bad_disp{};
    EXPECT_EQ(broker.PumpWaitingCall(99, 101, cookie, 13, &bad_disp, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::InvalidCookie);
    EXPECT_EQ(broker.PumpWaitingCall(10, 102, cookie, 13, &bad_disp, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::InvalidCookie);
    EXPECT_FALSE(broker.CancelCallCookie(99, 101, cookie, &wake));
    EXPECT_FALSE(broker.CancelCallCookie(10, 102, cookie, &wake));

    // Real target commits reply -> caller receives exact LRESULT and both cookies retire.
    EXPECT_EQ(broker.CommitReplyCookie(10, 102, saved_reply_cookie, 14, 0x123456789ABCDEF0ULL, &wake),
              GuiSendServiceReplyResult::Committed);
    EXPECT_EQ(wake.wake_all, 1U);
    EXPECT_EQ(broker.ActiveReplyCookieCount(), 0U);

    EXPECT_EQ(broker.PumpWaitingCall(10, 101, cookie, 15, &disp, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::Completed);
    EXPECT_EQ(reply_val, 0x123456789ABCDEF0ULL);
    EXPECT_EQ(reason, GuiSendServiceCompletionReason::Reply);
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);
    EXPECT_EQ(service.ActiveCallCount(), 0U);

    // Replaying retired cookies fails closed.
    EXPECT_EQ(broker.PumpWaitingCall(10, 101, cookie, 16, &disp, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::InvalidCookie);
    EXPECT_EQ(broker.CommitReplyCookie(10, 102, saved_reply_cookie, 16, 1, &wake),
              GuiSendServiceReplyResult::WrongDispatcher);
}

void TestNestedSendClampsDeadlineEnforcesActiveChildAndRejectsCycle()
{
    GuiSendService service{};
    GuiSendBroker broker{service};

    u64 cookie_ab = 0;
    GuiSendServiceWakeAction wake{};
    // A (tid 1) -> B (tid 2), deadline 200.
    EXPECT_EQ(broker.BeginCrossTask(20, 1, 2, 0x2002, 0x0500, 10, 20, 50, 200, &cookie_ab, &wake),
              GuiSendServiceBeginResult::Created);

    GuiSendBrokerDispatchOut disp_b{};
    EXPECT_TRUE(broker.PumpInbound(20, 2, 55, &disp_b, &wake));

    // Cycle check: while B is dispatching A->B, B->A must be rejected with Cycle.
    u64 cookie_cycle = 0;
    EXPECT_EQ(broker.BeginCrossTask(20, 2, 1, 0x2001, 0x0501, 0, 0, 56, 190, &cookie_cycle, &wake),
              GuiSendServiceBeginResult::Cycle);
    EXPECT_EQ(cookie_cycle, 0ULL);

    // Valid nested send: B -> C (tid 3) requesting a LONGER deadline (500 > parent's 200).
    // Broker must automatically supply B's active dispatch token as parent AND clamp deadline to 200!
    u64 cookie_bc = 0;
    EXPECT_EQ(broker.BeginCrossTask(20, 2, 3, 0x2003, 0x0502, 30, 40, 60, 500, &cookie_bc, &wake),
              GuiSendServiceBeginResult::Created);
    u64 clamped_dl = 0;
    EXPECT_TRUE(broker.LookupCallDeadline(20, 2, cookie_bc, &clamped_dl));
    EXPECT_EQ(clamped_dl, 200ULL);

    // While child B->C is active, B cannot prematurely commit reply to A->B; reply cookie stays live.
    EXPECT_EQ(broker.CommitReplyCookie(20, 2, disp_b.reply_cookie, 61, 0x111, &wake),
              GuiSendServiceReplyResult::ActiveChild);
    EXPECT_EQ(broker.ActiveReplyCookieCount(), 1U);

    // C claims B->C and replies.
    GuiSendBrokerDispatchOut disp_c{};
    EXPECT_TRUE(broker.PumpInbound(20, 3, 62, &disp_c, &wake));
    EXPECT_EQ(broker.CommitReplyCookie(20, 3, disp_c.reply_cookie, 63, 0xC0DE, &wake),
              GuiSendServiceReplyResult::Committed);

    // B pumps completion of B->C, then commits reply to A->B.
    GuiSendBrokerDispatchOut ignored{};
    u64 reply_bc = 0;
    GuiSendServiceCompletionReason reason{};
    EXPECT_EQ(broker.PumpWaitingCall(20, 2, cookie_bc, 64, &ignored, &reply_bc, &reason, &wake),
              GuiSendBrokerWaitOutcome::Completed);
    EXPECT_EQ(reply_bc, 0xC0DEULL);

    EXPECT_EQ(broker.CommitReplyCookie(20, 2, disp_b.reply_cookie, 65, reply_bc + 1, &wake),
              GuiSendServiceReplyResult::Committed);

    u64 reply_ab = 0;
    EXPECT_EQ(broker.PumpWaitingCall(20, 1, cookie_ab, 66, &ignored, &reply_ab, &reason, &wake),
              GuiSendBrokerWaitOutcome::Completed);
    EXPECT_EQ(reply_ab, 0xC0DFULL);
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);
    EXPECT_EQ(broker.ActiveReplyCookieCount(), 0U);
    EXPECT_EQ(service.ActiveCallCount(), 0U);
}

void TestReentrantInboundDeliveredWhileWaiting()
{
    GuiSendService service{};
    GuiSendBroker broker{service};

    u64 cookie_ab = 0;
    u64 cookie_ca = 0;
    GuiSendServiceWakeAction wake{};
    // A (tid 1) -> B (tid 2).
    EXPECT_EQ(broker.BeginCrossTask(30, 1, 2, 0x3002, 0x0600, 1, 2, 10, 200, &cookie_ab, &wake),
              GuiSendServiceBeginResult::Created);
    // Unrelated C (tid 3) -> A (tid 1) while A is blocked waiting on B.
    EXPECT_EQ(broker.BeginCrossTask(30, 3, 1, 0x3001, 0x0601, 3, 4, 11, 200, &cookie_ca, &wake),
              GuiSendServiceBeginResult::Created);

    // A's PumpWaitingCall must deliver C->A as Dispatch before B has replied.
    GuiSendBrokerDispatchOut disp_a{};
    u64 reply_val = 0;
    GuiSendServiceCompletionReason reason{};
    EXPECT_EQ(broker.PumpWaitingCall(30, 1, cookie_ab, 12, &disp_a, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::Dispatch);
    EXPECT_EQ(disp_a.hwnd, 0x3001ULL);
    EXPECT_EQ(disp_a.message, 0x0601U);

    // A replies to C, then C observes completion, then B claims & replies to A.
    EXPECT_EQ(broker.CommitReplyCookie(30, 1, disp_a.reply_cookie, 13, 0xAAAA, &wake),
              GuiSendServiceReplyResult::Committed);
    GuiSendBrokerDispatchOut ignored{};
    EXPECT_EQ(broker.PumpWaitingCall(30, 3, cookie_ca, 14, &ignored, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::Completed);
    EXPECT_EQ(reply_val, 0xAAAAULL);

    GuiSendBrokerDispatchOut disp_b{};
    EXPECT_TRUE(broker.PumpInbound(30, 2, 15, &disp_b, &wake));
    EXPECT_EQ(broker.CommitReplyCookie(30, 2, disp_b.reply_cookie, 16, 0xBBBB, &wake),
              GuiSendServiceReplyResult::Committed);

    EXPECT_EQ(broker.PumpWaitingCall(30, 1, cookie_ab, 17, &ignored, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::Completed);
    EXPECT_EQ(reply_val, 0xBBBBULL);
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);
    EXPECT_EQ(broker.ActiveReplyCookieCount(), 0U);
}

void TestDeadlineExpiryAbortCancelAndTeardownHooks()
{
    GuiSendService service{};
    GuiSendBroker broker{service};
    GuiSendServiceWakeAction wake{};

    // 1. Deadline expiry retires cookie and reports Failed / DeadlineExpired.
    u64 c1 = 0;
    EXPECT_EQ(broker.BeginCrossTask(40, 1, 2, 0x4001, 0x0700, 0, 0, 10, 50, &c1, &wake),
              GuiSendServiceBeginResult::Created);
    GuiSendBrokerDispatchOut disp{};
    u64 reply_val = 0;
    GuiSendServiceCompletionReason reason{};
    EXPECT_EQ(broker.PumpWaitingCall(40, 1, c1, 50, &disp, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::Failed);
    EXPECT_EQ(reason, GuiSendServiceCompletionReason::DeadlineExpired);
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);

    // 2. AbortDispatchCookie simulates CopyToUser fault on dispatch: must pop
    //    the dispatch frame and fail the sender with DispatchAborted (NEVER
    //    spoofing Completed / SendMessageTimeoutA success).
    u64 c2 = 0;
    EXPECT_EQ(broker.BeginCrossTask(40, 1, 2, 0x4001, 0x0701, 0, 0, 60, 160, &c2, &wake),
              GuiSendServiceBeginResult::Created);
    EXPECT_TRUE(broker.PumpInbound(40, 2, 61, &disp, &wake));
    EXPECT_EQ(service.ActiveDispatchFrameCount(), 1U);
    broker.AbortDispatchCookie(40, 2, disp.reply_cookie, 62, &wake);
    EXPECT_EQ(broker.ActiveReplyCookieCount(), 0U);
    EXPECT_EQ(service.ActiveDispatchFrameCount(), 0U);
    EXPECT_EQ(broker.PumpWaitingCall(40, 1, c2, 63, &disp, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::Failed);
    EXPECT_EQ(reason, GuiSendServiceCompletionReason::DispatchAborted);
    EXPECT_EQ(reply_val, 0ULL);
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);
    EXPECT_EQ(service.ActiveCallCount(), 0U);

    // 3. CancelCallCookie simulates CopyToUser fault on Begin or cancelled wait.
    u64 c3 = 0;
    EXPECT_EQ(broker.BeginCrossTask(40, 1, 2, 0x4001, 0x0702, 0, 0, 70, 170, &c3, &wake),
              GuiSendServiceBeginResult::Created);
    EXPECT_TRUE(broker.CancelCallCookie(40, 1, c3, &wake));
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);
    EXPECT_EQ(service.ActiveCallCount(), 0U);

    // 4. OnWindowClose cancels matching HWND calls while keeping sibling HWND intact.
    u64 c_close = 0;
    u64 c_keep = 0;
    EXPECT_EQ(broker.BeginCrossTask(40, 1, 2, 0x4100, 0x0703, 0, 0, 80, 200, &c_close, &wake),
              GuiSendServiceBeginResult::Created);
    EXPECT_EQ(broker.BeginCrossTask(40, 3, 2, 0x4200, 0x0704, 0, 0, 80, 200, &c_keep, &wake),
              GuiSendServiceBeginResult::Created);
    EXPECT_EQ(broker.OnWindowClose(40, 2, 0x4100, &wake), 1U);
    EXPECT_EQ(broker.PumpWaitingCall(40, 1, c_close, 81, &disp, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::Failed);
    EXPECT_EQ(reason, GuiSendServiceCompletionReason::TargetWindowClosed);
    // Sibling window call is still queued and completes normally.
    EXPECT_TRUE(broker.PumpInbound(40, 2, 82, &disp, &wake));
    EXPECT_EQ(disp.hwnd, 0x4200ULL);
    EXPECT_EQ(broker.CommitReplyCookie(40, 2, disp.reply_cookie, 83, 0x999, &wake),
              GuiSendServiceReplyResult::Committed);
    EXPECT_EQ(broker.PumpWaitingCall(40, 3, c_keep, 84, &disp, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::Completed);
    EXPECT_EQ(reply_val, 0x999ULL);

    // 5. OnTaskReap / OnProcessReap purge active cookies and fail waiting callers cleanly.
    u64 c_reap = 0;
    EXPECT_EQ(broker.BeginCrossTask(40, 1, 2, 0x4200, 0x0705, 0, 0, 90, 200, &c_reap, &wake),
              GuiSendServiceBeginResult::Created);
    EXPECT_TRUE(broker.OnTaskReap(40, 2, &wake));
    EXPECT_EQ(broker.PumpWaitingCall(40, 1, c_reap, 91, &disp, &reply_val, &reason, &wake),
              GuiSendBrokerWaitOutcome::Failed);
    EXPECT_EQ(reason, GuiSendServiceCompletionReason::TargetTaskExited);

    EXPECT_TRUE(broker.OnProcessReap(40, &wake) >= 1U);
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);
    EXPECT_EQ(broker.ActiveReplyCookieCount(), 0U);
    EXPECT_EQ(service.ActiveCallCount(), 0U);
}

void TestConcurrentRoundTripsUnderTsan()
{
    GuiSendService service{};
    GuiSendBroker broker{service};
    constexpr u32 kRounds = 120;
    std::atomic<bool> sender_done{false};
    std::atomic<u32> server_replied{0};

    std::thread target(
        [&]()
        {
            GuiSendServiceWakeAction wake{};
            while (!sender_done.load(std::memory_order_acquire) || broker.HasInboundPending(50, 2))
            {
                GuiSendBrokerDispatchOut disp{};
                if (broker.PumpInbound(50, 2, 100, &disp, &wake))
                {
                    const u64 ans = (disp.wparam * 3ULL) ^ disp.lparam;
                    EXPECT_EQ(broker.CommitReplyCookie(50, 2, disp.reply_cookie, 101, ans, &wake),
                              GuiSendServiceReplyResult::Committed);
                    server_replied.fetch_add(1, std::memory_order_relaxed);
                }
                else
                {
                    std::this_thread::yield();
                }
            }
        });

    GuiSendServiceWakeAction wake{};
    for (u32 i = 0; i < kRounds; ++i)
    {
        u64 cookie = 0;
        const u64 wp = static_cast<u64>(i) + 1ULL;
        const u64 lp = 0x5A5A0000ULL | static_cast<u64>(i);
        EXPECT_EQ(broker.BeginCrossTask(50, 1, 2, 0x5002, 0x0800 + (i & 0xFFU), wp, lp, 100, 10000, &cookie, &wake),
                  GuiSendServiceBeginResult::Created);

        u64 reply_val = 0;
        GuiSendServiceCompletionReason reason{};
        GuiSendBrokerDispatchOut disp{};
        for (;;)
        {
            const GuiSendBrokerWaitOutcome out =
                broker.PumpWaitingCall(50, 1, cookie, 102, &disp, &reply_val, &reason, &wake);
            if (out == GuiSendBrokerWaitOutcome::Completed)
                break;
            EXPECT_EQ(out, GuiSendBrokerWaitOutcome::Idle);
            std::this_thread::yield();
        }
        EXPECT_EQ(reply_val, (wp * 3ULL) ^ lp);
    }

    sender_done.store(true, std::memory_order_release);
    target.join();

    EXPECT_EQ(server_replied.load(std::memory_order_relaxed), kRounds);
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);
    EXPECT_EQ(broker.ActiveReplyCookieCount(), 0U);
    EXPECT_EQ(service.ActiveCallCount(), 0U);
}

void TestPumpWaitingCallErrorDoesNotLeakCallRowOrCookie()
{
    GuiSendService service{};
    GuiSendBroker broker{service};
    GuiSendServiceWakeAction wake{};

    // Saturate all kGuiSendServiceDispatchFrameCapacity dispatch frames by
    // claiming inbound dispatches on PID 60 tid 102 while retiring the callers'
    // CallRows via CancelCallCookie.
    for (u32 i = 0; i < kGuiSendServiceDispatchFrameCapacity; ++i)
    {
        u64 c = 0;
        EXPECT_EQ(broker.BeginCrossTask(60, 101, 102, 0x6002, 0x0900, i, 0, 10, 5000, &c, &wake),
                  GuiSendServiceBeginResult::Created);
        GuiSendBrokerDispatchOut d{};
        EXPECT_TRUE(broker.PumpInbound(60, 102, 11, &d, &wake));
        EXPECT_TRUE(broker.CancelCallCookie(60, 101, c, &wake));
    }
    EXPECT_EQ(service.ActiveDispatchFrameCount(), kGuiSendServiceDispatchFrameCapacity);
    EXPECT_EQ(service.ActiveCallCount(), 0U);
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);

    // Queue one inbound call C (tid 203) -> A (tid 201) in PID 61 so A's
    // PumpWaitingCall hits DispatchContextFull on every attempt.
    u64 c_inbound = 0;
    EXPECT_EQ(broker.BeginCrossTask(61, 203, 201, 0x6101, 0x0901, 0, 0, 20, 5000, &c_inbound, &wake),
              GuiSendServiceBeginResult::Created);

    // Repeat more than kGuiSendServicePerCallerCallLimit (8) times: every
    // PumpWaitingCall error must discard A's CallRow and retire its call_cookie
    // so A never leaks rows or exhausts its per-caller quota.
    for (u32 i = 0; i < kGuiSendServicePerCallerCallLimit + 2U; ++i)
    {
        u64 c_wait = 0;
        EXPECT_EQ(broker.BeginCrossTask(61, 201, 202, 0x6102, 0x0902, i, 0, 21, 5000, &c_wait, &wake),
                  GuiSendServiceBeginResult::Created);
        GuiSendBrokerDispatchOut disp{};
        u64 reply_val = 0;
        GuiSendServiceCompletionReason reason = GuiSendServiceCompletionReason::Invalid;
        EXPECT_EQ(broker.PumpWaitingCall(61, 201, c_wait, 22, &disp, &reply_val, &reason, &wake),
                  GuiSendBrokerWaitOutcome::Failed);
        EXPECT_EQ(broker.ActiveCallCookieCount(), 1U);
        EXPECT_EQ(service.ActiveCallCount(), 1U);
    }

    EXPECT_TRUE(broker.OnProcessReap(61, &wake) >= 1U);
    EXPECT_TRUE(broker.OnProcessReap(60, &wake) >= 1U);
    EXPECT_EQ(broker.ActiveCallCookieCount(), 0U);
    EXPECT_EQ(broker.ActiveReplyCookieCount(), 0U);
    EXPECT_EQ(service.ActiveCallCount(), 0U);
    EXPECT_EQ(service.ActiveDispatchFrameCount(), 0U);
}

void TestGlobalSingletonAccessors()
{
    GuiSendService& svc = GuiSendServiceGlobal();
    GuiSendBroker& brk = GuiSendBrokerGlobal();
    GuiSendServiceWakeAction wake{};
    EXPECT_EQ(brk.OnProcessReap(0x999999ULL, &wake), 0U);
    EXPECT_EQ(svc.ActiveCallCount(), 0U);
}

} // namespace

int main()
{
    TestSameTaskRejectedAndCrossTaskRoundTrip();
    TestNestedSendClampsDeadlineEnforcesActiveChildAndRejectsCycle();
    TestReentrantInboundDeliveredWhileWaiting();
    TestDeadlineExpiryAbortCancelAndTeardownHooks();
    TestPumpWaitingCallErrorDoesNotLeakCallRowOrCookie();
    TestConcurrentRoundTripsUnderTsan();
    TestGlobalSingletonAccessors();
    return duetos_host_test::finish_main("gui_send_broker");
}
