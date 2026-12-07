// tests/host/test_win32_controls_syscall_wave22.cpp
//
// Wave 22 hosted regression tests for kernel/subsystems/win32/controls_syscall.{h,cpp}
// (SYS_WIN_CONTROLS_DISPATCH = 236):
//   1. Request/wire POD ABI layout invariants (size <= 512, exact 256-byte & 64-byte
//      structs, field offsets matching user32.c / comctl32.c).
//   2. Syscall argument, _pad0, unknown-flags & boundary validation.
//   3. TPM_LEFTBUTTON (0x0000) / TPM_RIGHTBUTTON (0x0002) mouse-button activation
//      filtering validation + handle ownership verification before ButtonFiltered.
//   4. Consistent kCapInput gating (DialogInput/ScrollAction/AttachThreadInput/QueryStats
//      gated; owner-scoped TrackPopupMenu allowed without spurious denials).
//   5. Cross-PID TID & HWND squatting / DoS protection, compositor HWND hook enforcement,
//      and per-PID slot quotas (menus/dialogs/scrollbars/threads).
//   6. Migrated submenu handle round-trip (AppendMenuItem + TrackPopupMenu) &
//      DestroyMenu slot recycling.
//   7. End-to-end dispatch across all 23 WinControlsOp opcodes (menus, modal dialogs
//      with atomic kBmSetCheck/kBmClick, scrollbars returning full track bounds,
//      thread queues, stats) and ControlsSyscallSelfTest() PASS verdict.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "subsystems/win32/controls_syscall.h"

#include <cstring>
#include <string>
#include <type_traits>

namespace
{

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::subsystems::win32::controls;

bool HostCopyFromUserOk(void* kernel_dst, u64 user_src, u64 bytes) noexcept
{
    if (kernel_dst == nullptr || user_src == 0u)
    {
        return false;
    }
    std::memcpy(kernel_dst, reinterpret_cast<const void*>(user_src), static_cast<std::size_t>(bytes));
    return true;
}

bool HostCopyFromUserFail(void*, u64, u64) noexcept
{
    return false;
}

void CopyBoundedStr(char* dst, std::size_t dst_cap, const char* src) noexcept
{
    std::memset(dst, 0, dst_cap);
    if (src == nullptr || dst_cap == 0u)
    {
        return;
    }
    std::size_t idx = 0u;
    while (idx + 1u < dst_cap && src[idx] != '\0')
    {
        dst[idx] = src[idx];
        ++idx;
    }
    dst[idx] = '\0';
}

void SetLabel(WinControlsRequest& req, const char* text) noexcept
{
    CopyBoundedStr(req.label, sizeof(req.label), text);
}

void SetCtrlText(WinControlsDialogControlWire& ctrl, const char* text) noexcept
{
    CopyBoundedStr(ctrl.text, sizeof(ctrl.text), text);
}

struct MockAuthState
{
    u64 allowed_pid = 0u;
    u32 foreign_tid = 0u;
    u64 foreign_hwnd = 0u;
};

bool MockValidateTid(u64 owner_pid, u32 tid, void* ctx) noexcept
{
    const auto* st = static_cast<const MockAuthState*>(ctx);
    if (st == nullptr)
    {
        return true;
    }
    if (tid == st->foreign_tid && owner_pid != st->allowed_pid)
    {
        return false;
    }
    return true;
}

bool MockValidateHwnd(u64 owner_pid, u64 hwnd, void* ctx) noexcept
{
    const auto* st = static_cast<const MockAuthState*>(ctx);
    if (st == nullptr)
    {
        return true;
    }
    if (hwnd == st->foreign_hwnd && owner_pid != st->allowed_pid)
    {
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// 1. ABI Layout, Raw Arg, _pad0, & Unknown Flags Validation
// ---------------------------------------------------------------------------

void TestAbiLayoutAndArgValidation()
{
    static_assert(std::is_standard_layout_v<WinControlsRequest>);
    static_assert(std::is_trivially_copyable_v<WinControlsRequest>);
    static_assert(std::is_standard_layout_v<WinControlsDialogControlWire>);
    static_assert(std::is_trivially_copyable_v<WinControlsDialogControlWire>);

    EXPECT_EQ(sizeof(WinControlsRequest), 256u);
    EXPECT_TRUE(sizeof(WinControlsRequest) <= 512u);
    EXPECT_EQ(sizeof(WinControlsDialogControlWire), 64u);
    EXPECT_EQ(kSysWinControlsDispatchNumber, 236u);

    // Null pointer -> -EFAULT.
    EXPECT_EQ(
        ValidateWinControlsSyscallArgs(static_cast<u64>(WinControlsOp::CreateMenu), 0u, sizeof(WinControlsRequest)),
        kWinControlsErrFault);

    // Wrong struct size -> -EINVAL (strict exact-size contract).
    EXPECT_EQ(ValidateWinControlsSyscallArgs(static_cast<u64>(WinControlsOp::CreateMenu), 0x1000u,
                                             sizeof(WinControlsRequest) - 1u),
              kWinControlsErrInval);
    EXPECT_EQ(ValidateWinControlsSyscallArgs(static_cast<u64>(WinControlsOp::CreateMenu), 0x1000u,
                                             sizeof(WinControlsRequest) + 8u),
              kWinControlsErrInval);

    // Out-of-range opcodes -> -ENOSYS.
    EXPECT_EQ(ValidateWinControlsSyscallArgs(0u, 0x1000u, sizeof(WinControlsRequest)), kWinControlsErrNoSys);
    EXPECT_EQ(ValidateWinControlsSyscallArgs(24u, 0x1000u, sizeof(WinControlsRequest)), kWinControlsErrNoSys);

    // Every valid opcode 1..23 passes raw validation.
    for (u64 op = 1u; op <= 23u; ++op)
    {
        EXPECT_EQ(ValidateWinControlsSyscallArgs(op, 0x1000u, sizeof(WinControlsRequest)), kWinControlsOk);
    }

    // PID 0, null req, unknown abi_version, non-zero _pad0, and unknown flags rejected.
    WinControlsRequest req{};
    EXPECT_EQ(DispatchWinControlsOp(0u, 1u, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
              kWinControlsErrPerm);
    EXPECT_EQ(DispatchWinControlsOp(100u, 1u, static_cast<u64>(WinControlsOp::CreateMenu), nullptr, true),
              kWinControlsErrFault);
    req.abi_version = kWinControlsAbiVersion + 1u;
    EXPECT_EQ(DispatchWinControlsOp(100u, 1u, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
              kWinControlsErrInval);

    req = WinControlsRequest{};
    req._pad0 = 0xDEADBEEFu;
    EXPECT_EQ(DispatchWinControlsOp(100u, 1u, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
              kWinControlsErrInval);

    // Unknown flag bits rejected across multiple opcodes.
    req = WinControlsRequest{};
    req.flags = 0x1u; // CreateMenu allows 0 flags.
    EXPECT_EQ(DispatchWinControlsOp(100u, 1u, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
              kWinControlsErrInval);
    req.flags = 0x80000000u; // AppendMenuItem rejects unknown high bit.
    EXPECT_EQ(DispatchWinControlsOp(100u, 1u, static_cast<u64>(WinControlsOp::AppendMenuItem), &req, true),
              kWinControlsErrInval);
    req.flags = 0x0200u; // TrackPopupMenu rejects bit outside kWinControlsAllowedTpmMask.
    EXPECT_EQ(DispatchWinControlsOp(100u, 1u, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, true),
              kWinControlsErrInval);
    req.flags = 0x4u; // AttachThreadInput only allows bits 0..1.
    EXPECT_EQ(DispatchWinControlsOp(100u, 1u, static_cast<u64>(WinControlsOp::AttachThreadInput), &req, true),
              kWinControlsErrInval);
}

// ---------------------------------------------------------------------------
// 2. TPM_LEFTBUTTON / TPM_RIGHTBUTTON Mouse-Button Activation Filtering
// ---------------------------------------------------------------------------

void TestTpmMouseButtonFiltering()
{
    ControlsDispatchReset();

    // Pure predicate matrix.
    EXPECT_TRUE(IsPopupButtonActivationAllowed(kTpmLeftButton, PopupMouseButton::DefaultLeft));
    EXPECT_TRUE(IsPopupButtonActivationAllowed(kTpmLeftButton, PopupMouseButton::Left));
    EXPECT_FALSE(IsPopupButtonActivationAllowed(kTpmLeftButton, PopupMouseButton::Right));
    EXPECT_FALSE(IsPopupButtonActivationAllowed(kTpmLeftButton, PopupMouseButton::Middle));

    EXPECT_TRUE(IsPopupButtonActivationAllowed(kTpmRightButton, PopupMouseButton::DefaultLeft));
    EXPECT_TRUE(IsPopupButtonActivationAllowed(kTpmRightButton, PopupMouseButton::Left));
    EXPECT_TRUE(IsPopupButtonActivationAllowed(kTpmRightButton, PopupMouseButton::Right));
    EXPECT_FALSE(IsPopupButtonActivationAllowed(kTpmRightButton, PopupMouseButton::Middle));

    constexpr u64 kPid = 2201u;
    constexpr u64 kOtherPid = 2299u;
    constexpr u32 kTid = 22101u;
    constexpr u64 kHwnd = 0x22010001u;

    WinControlsRequest req{};
    req.tid = kTid;
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::RegisterGuiThread), &req, true),
              kWinControlsOk);

    req = WinControlsRequest{};
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::CreatePopupMenu), &req, true),
              kWinControlsOk);
    const u64 popup = req.out_handle;
    EXPECT_NE(popup, kInvalidControlHandle);

    req = WinControlsRequest{};
    req.handle = popup;
    req.aux_handle = 4001u;
    req.flags = kMfEnabled;
    SetLabel(req, "&Copy");
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::AppendMenuItem), &req, true),
              kWinControlsOk);

    // Case A: TPM_LEFTBUTTON + Left click -> activates 4001 and posts WM_COMMAND (even without kCapInput).
    req = WinControlsRequest{};
    req.handle = popup;
    req.hwnd = kHwnd;
    req.tid = kTid;
    req.flags = kTpmLeftButton;
    req.x = 50;
    req.y = 80;
    req.sub_op = static_cast<u32>(PopupSelectionMode::ClickPoint);
    req.w = 60;
    req.h = 90;
    req.mouse_button = static_cast<u8>(PopupMouseButton::Left);
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, false),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 4001u);
    EXPECT_EQ(req.out_u32_1, 0u);

    WinControlsRequest peek{};
    peek.tid = kTid;
    peek.hwnd = kHwnd;
    peek.msg = kWmCommand;
    peek.msg_max = kWmCommand;
    peek.flags = kPmRemove;
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::PeekThreadMsg), &peek, true),
              kWinControlsOk);
    EXPECT_EQ(peek.out_u32_0, kWmCommand);
    EXPECT_EQ(peek.out_wparam, 4001u);

    // Case B: TPM_LEFTBUTTON + Right click -> filtered (chosen=0, filtered bit set, NO WM_COMMAND).
    req.flags = kTpmLeftButton;
    req.mouse_button = static_cast<u8>(PopupMouseButton::Right);
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, false),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 0u);
    EXPECT_NE(req.out_u32_1 & kWinControlsTrackFlagButtonFiltered, 0u);
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::PeekThreadMsg), &peek, true),
              kWinControlsErrAgain);

    // Case B2: Foreign PID or bogus handle with filtered Right click MUST return -ENOENT (not ButtonFiltered!).
    EXPECT_EQ(DispatchWinControlsOp(kOtherPid, kTid, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, true),
              kWinControlsErrNoEnt);
    WinControlsRequest bogus = req;
    bogus.handle = 0x4D00009900010000ULL;
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::TrackPopupMenu), &bogus, true),
              kWinControlsErrNoEnt);

    // Case C: TPM_RIGHTBUTTON + Right click -> activates 4001 and posts WM_COMMAND.
    req.flags = kTpmRightButton;
    req.mouse_button = static_cast<u8>(PopupMouseButton::Right);
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, false),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 4001u);
    EXPECT_EQ(req.out_u32_1, 0u);
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::PeekThreadMsg), &peek, true),
              kWinControlsOk);
    EXPECT_EQ(peek.out_wparam, 4001u);

    // Case D: TPM_RIGHTBUTTON + Middle click -> filtered.
    req.flags = kTpmRightButton;
    req.mouse_button = static_cast<u8>(PopupMouseButton::Middle);
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, false),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 0u);
    EXPECT_NE(req.out_u32_1 & kWinControlsTrackFlagButtonFiltered, 0u);

    // Case E: TPM_RIGHTBUTTON | TPM_RETURNCMD -> returns cmd WITHOUT posting WM_COMMAND.
    req.flags = kTpmRightButton | kTpmReturnCmd;
    req.mouse_button = static_cast<u8>(PopupMouseButton::Right);
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, false),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 4001u);
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::PeekThreadMsg), &peek, true),
              kWinControlsErrAgain);

    // Case F: Invalid mouse_button enum or oversized key_count -> -EINVAL.
    req.mouse_button = 9u;
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, true),
              kWinControlsErrInval);
    req.mouse_button = static_cast<u8>(PopupMouseButton::Left);
    req.msg_max = kMaxPopupKeySteps + 1u;
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, true),
              kWinControlsErrInval);
}

// ---------------------------------------------------------------------------
// 3. Capability Gating Consistency
// ---------------------------------------------------------------------------

void TestInputCapabilityGating()
{
    ControlsDispatchReset();

    constexpr u64 kPid = 2202u;
    constexpr u32 kTid = 22201u;
    constexpr u64 kHwnd = 0x22020001u;

    EXPECT_FALSE(OpRequiresInputCap(WinControlsOp::TrackPopupMenu));
    EXPECT_TRUE(OpRequiresInputCap(WinControlsOp::DialogInput));
    EXPECT_TRUE(OpRequiresInputCap(WinControlsOp::ScrollAction));
    EXPECT_TRUE(OpRequiresInputCap(WinControlsOp::AttachThreadInput));
    EXPECT_TRUE(OpRequiresInputCap(WinControlsOp::QueryStats));
    EXPECT_FALSE(OpRequiresInputCap(WinControlsOp::CreateMenu));
    EXPECT_FALSE(OpRequiresInputCap(WinControlsOp::DestroyMenu));
    EXPECT_FALSE(OpRequiresInputCap(WinControlsOp::SetScrollInfo));

    // Without kCapInput, PID-scoped menu/scrollbar ops still succeed.
    WinControlsRequest req{};
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::CreateMenu), &req, false),
              kWinControlsOk);
    EXPECT_NE(req.out_handle, kInvalidControlHandle);

    req = WinControlsRequest{};
    req.hwnd = kHwnd;
    req.item_id = kSbVert;
    req.x = 0;
    req.y = 100;
    req.w = 10;
    req.h = 5;
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::SetScrollInfo), &req, false),
              kWinControlsOk);

    // All kCapInput-gated ops fail with -EACCES when caller_has_input_cap == false.
    const WinControlsOp gated_ops[] = {
        WinControlsOp::DialogInput,
        WinControlsOp::ScrollAction,
        WinControlsOp::AttachThreadInput,
        WinControlsOp::QueryStats,
    };
    for (WinControlsOp op : gated_ops)
    {
        WinControlsRequest denied{};
        EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(op), &denied, false), kWinControlsErrAcces);
    }
}

// ---------------------------------------------------------------------------
// 4. Cross-PID TID/HWND Squatting Protection & Per-PID Resource Quotas
// ---------------------------------------------------------------------------

void TestCrossPidTidHwndIsolationAndQuotas()
{
    ControlsDispatchReset();

    constexpr u64 kPidA = 4101u;
    constexpr u64 kPidB = 4102u;
    constexpr u32 kTidA = 41101u;
    constexpr u32 kTidB = 41201u;
    constexpr u64 kSharedNumericHwnd = 0x00010001u;
    constexpr u64 kCompositorForeignHwnd = 0x00020002u;

    MockAuthState auth{};
    auth.allowed_pid = kPidB;
    auth.foreign_tid = kTidB;
    auth.foreign_hwnd = kCompositorForeignHwnd;

    WinControlsAuthHooks hooks{};
    hooks.copy_from_user = &HostCopyFromUserOk;
    hooks.validate_tid = &MockValidateTid;
    hooks.validate_hwnd = &MockValidateHwnd;
    hooks.ctx = &auth;

    // 4a. Foreign TID registration rejected with -EPERM.
    WinControlsRequest req{};
    req.tid = kTidB;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::RegisterGuiThread), &req, true,
                                    nullptr, &hooks),
              kWinControlsErrPerm);

    // PID A can register up to kWinControlsMaxGuiThreadsPerPid (4) threads; 5th fails with -ENOMEM.
    for (u32 i = 0u; i < kWinControlsMaxGuiThreadsPerPid; ++i)
    {
        req = WinControlsRequest{};
        req.tid = kTidA + i;
        EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::RegisterGuiThread), &req, true,
                                        nullptr, &hooks),
                  kWinControlsOk);
    }
    req = WinControlsRequest{};
    req.tid = kTidA + kWinControlsMaxGuiThreadsPerPid;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::RegisterGuiThread), &req, true,
                                    nullptr, &hooks),
              kWinControlsErrNoMem);
    // PID B is NOT starved by PID A's thread quota and can register its own TID.
    req = WinControlsRequest{};
    req.tid = kTidB;
    EXPECT_EQ(DispatchWinControlsOp(kPidB, kTidB, static_cast<u64>(WinControlsOp::RegisterGuiThread), &req, true,
                                    nullptr, &hooks),
              kWinControlsOk);

    // 4b. Foreign real compositor HWND rejected with -EPERM on SetMenu, BeginModalDialog, SetScrollInfo.
    req = WinControlsRequest{};
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
              kWinControlsOk);
    const u64 menu_a = req.out_handle;

    req = WinControlsRequest{};
    req.hwnd = kCompositorForeignHwnd;
    req.handle = menu_a;
    EXPECT_EQ(
        DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::SetMenu), &req, true, nullptr, &hooks),
        kWinControlsErrPerm);

    req = WinControlsRequest{};
    req.hwnd = kCompositorForeignHwnd;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::BeginModalDialog), &req, true,
                                    nullptr, &hooks),
              kWinControlsErrPerm);

    req = WinControlsRequest{};
    req.hwnd = kCompositorForeignHwnd;
    req.item_id = kSbVert;
    req.x = 0;
    req.y = 100;
    req.w = 10;
    req.h = 5;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::SetScrollInfo), &req, true, nullptr,
                                    &hooks),
              kWinControlsErrPerm);

    // 4c. Same numeric synthetic HWND in PID A MUST NOT lock out PID B (SetMenu, BeginModalDialog, SetScrollInfo).
    req = WinControlsRequest{};
    EXPECT_EQ(DispatchWinControlsOp(kPidB, kTidB, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
              kWinControlsOk);
    const u64 menu_b = req.out_handle;

    req = WinControlsRequest{};
    req.hwnd = kSharedNumericHwnd;
    req.handle = menu_a;
    EXPECT_EQ(
        DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::SetMenu), &req, true, nullptr, &hooks),
        kWinControlsOk);

    req = WinControlsRequest{};
    req.hwnd = kSharedNumericHwnd;
    req.handle = menu_b;
    EXPECT_EQ(
        DispatchWinControlsOp(kPidB, kTidB, static_cast<u64>(WinControlsOp::SetMenu), &req, true, nullptr, &hooks),
        kWinControlsOk);

    // Both PIDs can independently DrawMenuBar on kSharedNumericHwnd.
    req = WinControlsRequest{};
    req.hwnd = kSharedNumericHwnd;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::DrawMenuBar), &req, true),
              kWinControlsOk);
    EXPECT_EQ(DispatchWinControlsOp(kPidB, kTidB, static_cast<u64>(WinControlsOp::DrawMenuBar), &req, true),
              kWinControlsOk);

    // Both PIDs can open modal dialogs on kSharedNumericHwnd without locking each other out.
    req = WinControlsRequest{};
    req.hwnd = kSharedNumericHwnd;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::BeginModalDialog), &req, true),
              kWinControlsOk);
    const u64 dlg_a = req.out_handle;
    // Double-modal by SAME PID on same owner_hwnd is still rejected!
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::BeginModalDialog), &req, true),
              kWinControlsErrNoMem);
    // PID B succeeds on kSharedNumericHwnd!
    EXPECT_EQ(DispatchWinControlsOp(kPidB, kTidB, static_cast<u64>(WinControlsOp::BeginModalDialog), &req, true),
              kWinControlsOk);
    const u64 dlg_b = req.out_handle;
    EXPECT_NE(dlg_a, dlg_b);

    // Both PIDs can independently own scrollbars on kSharedNumericHwnd with distinct positions.
    req = WinControlsRequest{};
    req.hwnd = kSharedNumericHwnd;
    req.item_id = kSbVert;
    req.x = 0;
    req.y = 100;
    req.w = 10;
    req.h = 12;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::SetScrollInfo), &req, true),
              kWinControlsOk);
    req.h = 44;
    EXPECT_EQ(DispatchWinControlsOp(kPidB, kTidB, static_cast<u64>(WinControlsOp::SetScrollInfo), &req, true),
              kWinControlsOk);

    req = WinControlsRequest{};
    req.hwnd = kSharedNumericHwnd;
    req.item_id = kSbVert;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::GetScrollInfo), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 12u);
    EXPECT_EQ(DispatchWinControlsOp(kPidB, kTidB, static_cast<u64>(WinControlsOp::GetScrollInfo), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 44u);

    // 4d. Per-PID menu/dialog/scrollbar quotas prevent one PID from exhausting global tables.
    for (u32 i = 1u; i < kWinControlsMaxMenusPerPid; ++i)
    {
        req = WinControlsRequest{};
        EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
                  kWinControlsOk);
    }
    req = WinControlsRequest{};
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
              kWinControlsErrNoMem);
    // PID B still has headroom!
    EXPECT_EQ(DispatchWinControlsOp(kPidB, kTidB, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
              kWinControlsOk);

    for (u32 i = 1u; i < kWinControlsMaxDialogsPerPid; ++i)
    {
        req = WinControlsRequest{};
        req.hwnd = 0x50000u + static_cast<u64>(i);
        EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::BeginModalDialog), &req, true),
                  kWinControlsOk);
    }
    req = WinControlsRequest{};
    req.hwnd = 0x50099u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::BeginModalDialog), &req, true),
              kWinControlsErrNoMem);

    for (u32 i = 1u; i < kWinControlsMaxScrollBarsPerPid; ++i)
    {
        req = WinControlsRequest{};
        req.hwnd = 0x60000u + static_cast<u64>(i);
        req.item_id = kSbVert;
        req.x = 0;
        req.y = 100;
        req.w = 10;
        req.h = 0;
        EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::SetScrollInfo), &req, true),
                  kWinControlsOk);
    }
    // New scrollbar beyond quota fails; updating an existing scrollbar at quota succeeds!
    req = WinControlsRequest{};
    req.hwnd = 0x60099u;
    req.item_id = kSbVert;
    req.x = 0;
    req.y = 100;
    req.w = 10;
    req.h = 0;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::SetScrollInfo), &req, true),
              kWinControlsErrNoMem);
    req.hwnd = kSharedNumericHwnd;
    req.h = 25;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::SetScrollInfo), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 25u);
}

// ---------------------------------------------------------------------------
// 5. Migrated Submenu Handle Round-Trip & DestroyMenu Slot Release
// ---------------------------------------------------------------------------

void TestMigratedSubmenuHandleAndDestroyMenu()
{
    ControlsDispatchReset();

    constexpr u64 kPid = 4201u;
    constexpr u32 kTid = 42101u;
    constexpr u64 kHwnd = 0x42010001u;

    WinControlsRequest req{};
    req.tid = kTid;
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::RegisterGuiThread), &req, true),
              kWinControlsOk);

    // Create root menubar + standalone popup, add item 2001 to popup, then attach popup to root.
    req = WinControlsRequest{};
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
              kWinControlsOk);
    const u64 root = req.out_handle;

    req = WinControlsRequest{};
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::CreatePopupMenu), &req, true),
              kWinControlsOk);
    const u64 old_sub = req.out_handle;
    EXPECT_EQ(ControlsDispatchStatsForPid(kPid).active_menus, 2u);

    req = WinControlsRequest{};
    req.handle = old_sub;
    req.aux_handle = 2001u;
    req.flags = kMfEnabled;
    SetLabel(req, "&New");
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::AppendMenuItem), &req, true),
              kWinControlsOk);

    req = WinControlsRequest{};
    req.handle = root;
    req.aux_handle = old_sub;
    req.flags = kMfPopup;
    SetLabel(req, "&File");
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::AppendMenuItem), &req, true),
              kWinControlsOk);
    const u64 migrated_sub = req.out_handle;
    EXPECT_NE(migrated_sub, kInvalidControlHandle);
    EXPECT_NE(migrated_sub, root);
    EXPECT_NE(migrated_sub, old_sub);
    // Standalone popup slot was released on migration -> only 1 MenuBarSlot active.
    EXPECT_EQ(ControlsDispatchStatsForPid(kPid).active_menus, 1u);

    // Subsequent AppendMenuItem on migrated_sub appends directly into the submenu!
    req = WinControlsRequest{};
    req.handle = migrated_sub;
    req.aux_handle = 2002u;
    req.flags = kMfEnabled;
    SetLabel(req, "&Save As");
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::AppendMenuItem), &req, true),
              kWinControlsOk);

    // TrackPopupMenu on migrated_sub selects the newly appended item 2002 cleanly!
    req = WinControlsRequest{};
    req.handle = migrated_sub;
    req.hwnd = kHwnd;
    req.tid = kTid;
    req.flags = kTpmReturnCmd;
    req.sub_op = static_cast<u32>(PopupSelectionMode::CommandId);
    req.item_id = 2002u;
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, false),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 2002u);

    // Destroying child submenu handle is a safe no-op on parent slot; destroying root frees the slot!
    req = WinControlsRequest{};
    req.handle = migrated_sub;
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::DestroyMenu), &req, true),
              kWinControlsOk);
    EXPECT_EQ(ControlsDispatchStatsForPid(kPid).active_menus, 1u);

    req = WinControlsRequest{};
    req.handle = root;
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::DestroyMenu), &req, true),
              kWinControlsOk);
    EXPECT_EQ(ControlsDispatchStatsForPid(kPid).active_menus, 0u);

    // Stale destroyed handle is rejected.
    EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::DestroyMenu), &req, true),
              kWinControlsErrNoEnt);

    // Recycling stress: 24 create+destroy cycles exceed kMaxAttachedMenuBars (16) without leaking.
    for (u32 iter = 0u; iter < 24u; ++iter)
    {
        req = WinControlsRequest{};
        EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::CreatePopupMenu), &req, true),
                  kWinControlsOk);
        const u64 h = req.out_handle;
        EXPECT_NE(h, kInvalidControlHandle);
        req = WinControlsRequest{};
        req.handle = h;
        EXPECT_EQ(DispatchWinControlsOp(kPid, kTid, static_cast<u64>(WinControlsOp::DestroyMenu), &req, true),
                  kWinControlsOk);
    }
    EXPECT_EQ(ControlsDispatchStatsForPid(kPid).active_menus, 0u);
}

// ---------------------------------------------------------------------------
// 6. Full End-to-End Dispatch + Cross-PID Isolation + Track Rect & Atomic Check
// ---------------------------------------------------------------------------

void TestEndToEndMenusDialogsScrollAndThreads()
{
    ControlsDispatchReset();

    constexpr u64 kPidA = 3001u;
    constexpr u64 kPidB = 3002u;
    constexpr u32 kTidA1 = 3101u;
    constexpr u32 kTidA2 = 3102u;
    constexpr u32 kTidB1 = 3201u;
    constexpr u64 kHwndA = 0x30010001u;

    // --- Thread registration & AttachThreadInput ---
    WinControlsRequest req{};
    req.tid = 0u; // defaults to caller_tid (kTidA1)
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::RegisterGuiThread), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, kTidA1);

    req = WinControlsRequest{};
    req.tid = kTidA2;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::RegisterGuiThread), &req, true),
              kWinControlsOk);

    req = WinControlsRequest{};
    req.tid = kTidB1;
    EXPECT_EQ(DispatchWinControlsOp(kPidB, kTidB1, static_cast<u64>(WinControlsOp::RegisterGuiThread), &req, true),
              kWinControlsOk);

    // Attach same-PID threads succeeds; cross-PID attach fails.
    req = WinControlsRequest{};
    req.tid = kTidA1;
    req.tid2 = kTidA2;
    req.flags = kWinControlsAttachBit;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::AttachThreadInput), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 1u);

    req.flags = kWinControlsAttachQuery;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::AttachThreadInput), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 1u);

    req.tid2 = kTidB1;
    req.flags = kWinControlsAttachBit;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::AttachThreadInput), &req, true),
              kWinControlsErrNoEnt);

    // PostThreadMsg & PeekThreadMsg.
    req = WinControlsRequest{};
    req.tid = kTidA1;
    req.hwnd = kHwndA;
    req.msg = 0x0410u;
    req.aux_handle = 0x1122u;
    req.lparam = 0x3344u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::PostThreadMsg), &req, true),
              kWinControlsOk);
    EXPECT_EQ(DispatchWinControlsOp(kPidB, kTidB1, static_cast<u64>(WinControlsOp::PostThreadMsg), &req, true),
              kWinControlsErrNoEnt);

    req = WinControlsRequest{};
    req.tid = kTidA1;
    req.flags = kPmRemove;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::PeekThreadMsg), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 0x0410u);
    EXPECT_EQ(req.out_wparam, 0x1122u);
    EXPECT_EQ(req.out_lparam, 0x3344u);

    // --- Menus (opcodes 1..9) ---
    req = WinControlsRequest{};
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::CreateMenu), &req, true),
              kWinControlsOk);
    const u64 root_menu = req.out_handle;

    req = WinControlsRequest{};
    req.handle = root_menu;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::CreatePopupMenu), &req, true),
              kWinControlsOk);
    const u64 file_sub = req.out_handle;

    req = WinControlsRequest{};
    req.handle = root_menu;
    req.aux_handle = file_sub;
    req.flags = kMfPopup;
    SetLabel(req, "&File");
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::AppendMenuItem), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_handle, file_sub);

    req = WinControlsRequest{};
    req.handle = file_sub;
    req.aux_handle = 101u;
    req.flags = kMfGrayed;
    SetLabel(req, "&Save");
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::AppendMenuItem), &req, true),
              kWinControlsOk);
    const u32 save_idx = req.out_u32_0;

    req = WinControlsRequest{};
    req.hwnd = kHwndA;
    req.handle = root_menu;
    req.tid = kTidA1;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::SetMenu), &req, true),
              kWinControlsOk);

    req = WinControlsRequest{};
    req.hwnd = kHwndA;
    req.flags = kWinControlsDrawUseMetrics;
    req.w = 800;
    req.h = 24;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DrawMenuBar), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 1u);
    EXPECT_EQ(req.out_rect_w, 800);

    req = WinControlsRequest{};
    req.handle = root_menu;
    req.item_id = 101u;
    req.flags = kMfEnabled;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::EnableMenuItem), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 1u);

    req.flags = kMfChecked;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::CheckMenuItem), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 1u);

    EXPECT_EQ(DispatchWinControlsOp(kPidB, kTidB1, static_cast<u64>(WinControlsOp::CheckMenuItem), &req, true),
              kWinControlsErrNoEnt);

    req = WinControlsRequest{};
    req.handle = root_menu;
    req.item_id = 101u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::QueryMenuItem), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 101u);
    EXPECT_EQ((req.out_u32_2 >> 8u) & 1u, 0u);
    EXPECT_EQ((req.out_u32_2 >> 9u) & 1u, 1u);
    EXPECT_EQ((req.out_u32_2 >> 16u) & 0xFFu, static_cast<u32>('S'));
    EXPECT_STREQ(req.label, "Save");

    req = WinControlsRequest{};
    req.handle = root_menu;
    req.item_id = save_idx;
    req.flags = kMfByPosition;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::QueryMenuItem), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 101u);

    // --- Modal Dialogs (opcodes 10..14) + atomic kBmSetCheck / kBmClick ---
    WinControlsDialogControlWire ctrls[4]{};
    ctrls[0].ctrl_id = 1u;
    ctrls[0].kind = static_cast<u8>(DialogControlKind::Button);
    ctrls[0].x = 10;
    ctrls[0].y = 100;
    ctrls[0].w = 60;
    ctrls[0].h = 24;
    ctrls[0].flags = kCtrlVisible | kCtrlEnabled | kCtrlTabStop | kCtrlDefaultButton;
    SetCtrlText(ctrls[0], "OK");

    ctrls[1].ctrl_id = 200u;
    ctrls[1].kind = static_cast<u8>(DialogControlKind::CheckBox);
    ctrls[1].x = 10;
    ctrls[1].y = 10;
    ctrls[1].w = 100;
    ctrls[1].h = 20;
    ctrls[1].flags = kCtrlVisible | kCtrlEnabled | kCtrlTabStop;
    SetCtrlText(ctrls[1], "Auto");

    ctrls[2].ctrl_id = 301u;
    ctrls[2].kind = static_cast<u8>(DialogControlKind::RadioButton);
    ctrls[2].x = 10;
    ctrls[2].y = 40;
    ctrls[2].w = 80;
    ctrls[2].h = 20;
    ctrls[2].flags = kCtrlVisible | kCtrlEnabled | kCtrlTabStop | kCtrlGroup;
    SetCtrlText(ctrls[2], "R1");

    ctrls[3].ctrl_id = 302u;
    ctrls[3].kind = static_cast<u8>(DialogControlKind::RadioButton);
    ctrls[3].x = 10;
    ctrls[3].y = 65;
    ctrls[3].w = 80;
    ctrls[3].h = 20;
    ctrls[3].flags = kCtrlVisible | kCtrlEnabled | kCtrlTabStop;
    SetCtrlText(ctrls[3], "R2");

    req = WinControlsRequest{};
    req.hwnd = kHwndA;
    req.handle = kHwndA;
    req.tid = kTidA1;
    req.aux_handle = reinterpret_cast<u64>(&ctrls[0]);
    req.msg_max = 4u;
    req.item_id = 1u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::BeginModalDialog), &req, true,
                                    &HostCopyFromUserFail),
              kWinControlsErrFault);

    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::BeginModalDialog), &req, true,
                                    &HostCopyFromUserOk),
              kWinControlsOk);
    const u64 dlg = req.out_handle;
    EXPECT_NE(dlg, kInvalidControlHandle);

    WinControlsRequest init_peek{};
    init_peek.tid = kTidA1;
    init_peek.msg = kWmInitDialog;
    init_peek.msg_max = kWmInitDialog;
    init_peek.flags = kPmRemove;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::PeekThreadMsg), &init_peek, true),
              kWinControlsOk);
    EXPECT_EQ(init_peek.out_u32_0, kWmInitDialog);

    req = WinControlsRequest{};
    req.handle = dlg;
    req.msg = kDmGetDefId;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DialogSendMsg), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, (kDcHasDefId << 16u) | 1u);

    // Atomic kBmSetCheck idempotent set (1 -> 1) and clear (0 -> 0) + kBmClick toggle.
    req = WinControlsRequest{};
    req.handle = dlg;
    req.msg = kBmSetCheck;
    req.item_id = 200u;
    req.aux_handle = 1u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DialogSendMsg), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 1u);
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DialogSendMsg), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 1u);
    req.aux_handle = 0u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DialogSendMsg), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 0u);
    req.msg = kBmClick;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DialogSendMsg), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 1u);
    req.msg = kBmGetCheck;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DialogSendMsg), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 1u);

    // Non-existent control ID or push-button on kBmSetCheck returns -ENOENT.
    req.msg = kBmSetCheck;
    req.item_id = 9999u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DialogSendMsg), &req, true),
              kWinControlsErrNoEnt);

    req = WinControlsRequest{};
    req.handle = dlg;
    req.msg = kBmSetCheck;
    req.item_id = 301u;
    req.aux_handle = 1u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DialogSendMsg), &req, true),
              kWinControlsOk);
    req.item_id = 302u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DialogSendMsg), &req, true),
              kWinControlsOk);

    req = WinControlsRequest{};
    req.handle = dlg;
    req.item_id = 301u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::QueryDialog), &req, true),
              kWinControlsOk);
    EXPECT_EQ((req.out_u32_2 & 0x100u), 0u);
    req.item_id = 302u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::QueryDialog), &req, true),
              kWinControlsOk);
    EXPECT_NE((req.out_u32_2 & 0x100u), 0u);

    req = WinControlsRequest{};
    req.handle = dlg;
    req.item_id = 0u;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::QueryDialog), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_3 & 0xFFFFu, 4u);
    EXPECT_NE(req.out_u32_3 & 0x10000u, 0u);

    req = WinControlsRequest{};
    req.handle = dlg;
    req.sub_op = static_cast<u32>(DialogInputKind::KeyDown);
    req.vkey = kVkTab;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::DialogInput), &req, true),
              kWinControlsOk);
    EXPECT_NE(req.out_u32_2 & 1u, 0u);
    EXPECT_EQ(req.out_u32_2 & 2u, 0u);

    req = WinControlsRequest{};
    req.handle = dlg;
    req.x = kIdOk;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::EndDialog), &req, true),
              kWinControlsOk);
    EXPECT_EQ(static_cast<i32>(req.out_u32_0), kIdOk);

    // --- Scrollbars (opcodes 15..17): verify full track rect in out_rect_* + thumb in out_i32_0..1 ---
    req = WinControlsRequest{};
    req.hwnd = kHwndA;
    req.item_id = kSbVert;
    req.tid = kTidA1;
    req.x = 0;
    req.y = 99;
    req.w = 25;
    req.h = 0;
    req.param_a = 5;
    req.param_b = 16;
    req.param_c = 16;
    req.param_d = 200;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::SetScrollInfo), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 0u);
    EXPECT_EQ(req.out_rect_w, 16);
    EXPECT_EQ(req.out_rect_h, 200);
    EXPECT_EQ(req.out_i32_1, 50); // thumb_size (25/100 * 200 = 50px, distinct from 200px full track!)
    EXPECT_EQ(req.out_i32_3, 1);

    req = WinControlsRequest{};
    req.hwnd = kHwndA;
    req.item_id = kSbVert;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::GetScrollInfo), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_1, 25u);
    EXPECT_EQ(req.out_u32_3, 99u);
    EXPECT_EQ(req.out_rect_w, 16);
    EXPECT_EQ(req.out_rect_h, 200);
    EXPECT_EQ(req.out_i32_1, 50);

    req = WinControlsRequest{};
    req.hwnd = kHwndA;
    req.item_id = kSbVert;
    req.sub_op = kWinControlsScrollSubCommand;
    req.msg = kSbPageDown;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::ScrollAction), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, kSbPageDown);
    EXPECT_EQ(req.out_u32_1, 25u);
    EXPECT_EQ(req.out_u32_2, 1u);

    WinControlsRequest sb_peek{};
    sb_peek.tid = kTidA1;
    sb_peek.hwnd = kHwndA;
    sb_peek.msg = kWmVScroll;
    sb_peek.msg_max = kWmVScroll;
    sb_peek.flags = kPmRemove;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::PeekThreadMsg), &sb_peek, true),
              kWinControlsOk);
    EXPECT_EQ(sb_peek.out_wparam, PackScrollWParam(kSbPageDown, 25));

    req = WinControlsRequest{};
    req.hwnd = kHwndA;
    req.item_id = kSbVert;
    req.sub_op = kWinControlsScrollSubBeginDrag;
    req.x = 50;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::ScrollAction), &req, true),
              kWinControlsOk);
    req.sub_op = kWinControlsScrollSubUpdateDrag;
    req.x = 100;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::ScrollAction), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, kSbThumbTrack);
    req.sub_op = kWinControlsScrollSubEndDrag;
    req.x = 120;
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::ScrollAction), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, kSbThumbPosition);

    // --- QueryStats (opcode 22) ---
    req = WinControlsRequest{};
    EXPECT_EQ(DispatchWinControlsOp(kPidA, kTidA1, static_cast<u64>(WinControlsOp::QueryStats), &req, true),
              kWinControlsOk);
    EXPECT_EQ(req.out_u32_0, 1u);
    EXPECT_EQ(req.out_u32_1, 0u);
    EXPECT_EQ(req.out_u32_2, 1u);
    EXPECT_EQ(req.out_u32_3, 3u);
}

// ---------------------------------------------------------------------------
// 7. Boot Self-Test Verdict
// ---------------------------------------------------------------------------

void TestSelfTestVerdict()
{
    g_crypto_serial.clear();
    ControlsSyscallSelfTest();

    EXPECT_TRUE(g_crypto_serial.find("[controls-syscall-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);

    const ControlsRegistryStats stats = ControlsDispatchStats();
    EXPECT_EQ(stats.active_menus, 0u);
    EXPECT_EQ(stats.active_dialogs, 0u);
    EXPECT_EQ(stats.active_scrollbars, 0u);
    EXPECT_EQ(stats.active_threads, 0u);
}

} // namespace

int main()
{
    TestAbiLayoutAndArgValidation();
    TestTpmMouseButtonFiltering();
    TestInputCapabilityGating();
    TestCrossPidTidHwndIsolationAndQuotas();
    TestMigratedSubmenuHandleAndDestroyMenu();
    TestEndToEndMenusDialogsScrollAndThreads();
    TestSelfTestVerdict();
    return duetos_host_test::finish_main("test_win32_controls_syscall_wave22");
}
