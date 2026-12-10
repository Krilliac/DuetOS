#include "subsystems/win32/controls_syscall.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/traps.h"
#include "drivers/video/widget.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#endif

namespace duetos::subsystems::win32::controls
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define WIN32_CTRL_SYS_NOINLINE __declspec(noinline)
#else
#define WIN32_CTRL_SYS_NOINLINE __attribute__((noinline))
#endif

void ClearRequestOutputs(WinControlsRequest& req) noexcept
{
    req.out_handle = 0u;
    req.out_wparam = 0u;
    req.out_lparam = 0u;
    req.out_u32_0 = 0u;
    req.out_u32_1 = 0u;
    req.out_u32_2 = 0u;
    req.out_u32_3 = 0u;
    req.out_rect_x = 0;
    req.out_rect_y = 0;
    req.out_rect_w = 0;
    req.out_rect_h = 0;
    req.out_i32_0 = 0;
    req.out_i32_1 = 0;
    req.out_i32_2 = 0;
    req.out_i32_3 = 0;
    req._reserved_out = 0u;
}

void CopyFixedLabel(char* dst, u32 dst_cap, const char* src) noexcept
{
    if (dst == nullptr || dst_cap == 0u)
    {
        return;
    }
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    u32 idx = 0u;
    while (idx + 1u < dst_cap && src[idx] != '\0')
    {
        dst[idx] = src[idx];
        ++idx;
    }
    dst[idx] = '\0';
}

[[nodiscard]] constexpr u32 AllowedFlagsForOp(WinControlsOp op) noexcept
{
    switch (op)
    {
    case WinControlsOp::AppendMenuItem:
        return kWinControlsAllowedAppendMfMask;
    case WinControlsOp::DrawMenuBar:
        return kWinControlsDrawUseMetrics;
    case WinControlsOp::EnableMenuItem:
        return kWinControlsAllowedEnableMfMask;
    case WinControlsOp::CheckMenuItem:
        return kWinControlsAllowedCheckMfMask;
    case WinControlsOp::TrackPopupMenu:
        return kWinControlsAllowedTpmMask;
    case WinControlsOp::QueryMenuItem:
        return kMfByPosition;
    case WinControlsOp::SetScrollInfo:
        return kWinControlsScrollHorizontal;
    case WinControlsOp::PeekThreadMsg:
        return kPmRemove;
    case WinControlsOp::AttachThreadInput:
        return kWinControlsAttachBit | kWinControlsAttachQuery;
    case WinControlsOp::CreateMenu:
    case WinControlsOp::CreatePopupMenu:
    case WinControlsOp::SetMenu:
    case WinControlsOp::BeginModalDialog:
    case WinControlsOp::DialogSendMsg:
    case WinControlsOp::DialogInput:
    case WinControlsOp::EndDialog:
    case WinControlsOp::QueryDialog:
    case WinControlsOp::GetScrollInfo:
    case WinControlsOp::ScrollAction:
    case WinControlsOp::RegisterGuiThread:
    case WinControlsOp::PostThreadMsg:
    case WinControlsOp::QueryStats:
    case WinControlsOp::DestroyMenu:
    default:
        return 0u;
    }
}

[[nodiscard]] bool CheckHwndAllowed(u64 owner_pid, u64 hwnd, const WinControlsAuthHooks* hooks) noexcept
{
    if (hwnd == kHwndInvalid || hooks == nullptr || hooks->validate_hwnd == nullptr)
    {
        return true;
    }
    return hooks->validate_hwnd(owner_pid, hwnd, hooks->ctx);
}

[[nodiscard]] bool CheckTidAllowed(u64 owner_pid, u32 tid, const WinControlsAuthHooks* hooks) noexcept
{
    if (tid == kTidInvalid || hooks == nullptr || hooks->validate_tid == nullptr)
    {
        return true;
    }
    return hooks->validate_tid(owner_pid, tid, hooks->ctx);
}

#if !defined(DUETOS_HOST_TEST)
bool KernelCopyFromUser(void* kernel_dst, u64 user_src, u64 bytes) noexcept
{
    return mm::CopyFromUser(kernel_dst, reinterpret_cast<const void*>(user_src), bytes);
}

bool KernelValidateTidForProcess(u64 owner_pid, u32 tid, void* ctx) noexcept
{
    (void)owner_pid;
    const auto* proc = static_cast<const core::Process*>(ctx);
    if (proc == nullptr || tid == kTidInvalid)
    {
        return false;
    }
    return sched::SchedTaskBelongsToProcessByTid(static_cast<u64>(tid), proc);
}

bool KernelValidateHwndForProcess(u64 owner_pid, u64 hwnd, void* ctx) noexcept
{
    (void)ctx;
    if (hwnd == kHwndInvalid)
    {
        return false;
    }
    // Fail closed: an HWND that does not resolve to a live compositor window
    // (stale generation, never-allocated slot, or a value outside the
    // compositor handle namespace) is denied. Allowing it would let a caller
    // pre-seed pid-scoped menu / scroll / dialog state for a handle that a
    // later CreateWindow in another process can be assigned.
    drivers::video::CompositorLock();
    const u32 h_comp = drivers::video::WindowResolvePublicHandle(hwnd);
    bool allowed = false;
    if (h_comp != drivers::video::kWindowInvalid)
    {
        allowed = (drivers::video::WindowOwnerPid(h_comp) == owner_pid);
    }
    drivers::video::CompositorUnlock();
    return allowed;
}
#endif

WIN32_CTRL_SYS_NOINLINE i64 OpBeginModalDialog(u64 owner_pid, WinControlsRequest& req,
                                               WinControlsCopyFromUserFn copy_from_user,
                                               const WinControlsAuthHooks* hooks) noexcept
{
    if (req.hwnd == kHwndInvalid)
    {
        return kWinControlsErrInval;
    }
    if (!CheckHwndAllowed(owner_pid, req.hwnd, hooks) ||
        (req.handle != kHwndInvalid && !CheckHwndAllowed(owner_pid, req.handle, hooks)))
    {
        return kWinControlsErrPerm;
    }
    const u32 ctrl_count = req.msg_max;
    if (ctrl_count > kWinControlsMaxWireDialogControls)
    {
        return kWinControlsErrInval;
    }
    if (ctrl_count > 0u && (req.aux_handle == 0u || copy_from_user == nullptr))
    {
        return kWinControlsErrFault;
    }

    DialogControlDesc descs[kWinControlsMaxWireDialogControls]{};
    char texts[kWinControlsMaxWireDialogControls][24]{};

    for (u32 i = 0u; i < ctrl_count; ++i)
    {
        const u64 offset = static_cast<u64>(i) * static_cast<u64>(sizeof(WinControlsDialogControlWire));
        if (req.aux_handle > (~0ULL - offset))
        {
            return kWinControlsErrFault;
        }
        WinControlsDialogControlWire wire{};
        if (!copy_from_user(&wire, req.aux_handle + offset, sizeof(wire)))
        {
            return kWinControlsErrFault;
        }
        if (wire.kind > static_cast<u8>(DialogControlKind::ListBox))
        {
            return kWinControlsErrInval;
        }
        wire.text[23] = '\0';
        CopyFixedLabel(texts[i], static_cast<u32>(sizeof(texts[i])), wire.text);
        descs[i].ctrl_id = wire.ctrl_id;
        descs[i].kind = static_cast<DialogControlKind>(wire.kind);
        descs[i].text = texts[i];
        descs[i].bounds = Rect{wire.x, wire.y, wire.w, wire.h};
        descs[i].flags = wire.flags;
        descs[i].list_item_count = wire.list_item_count;
        descs[i].list_selected = wire.list_selected;
    }

    BeginDialogParams params{};
    params.owner_hwnd = req.hwnd;
    params.dialog_hwnd = req.handle;
    params.target_tid = req.tid;
    params.controls = (ctrl_count > 0u) ? descs : nullptr;
    params.control_count = ctrl_count;
    params.default_ctrl_id = req.item_id;
    params.init_lparam = req.lparam;
    params.pid_scoped_hwnd = true;
    params.max_dialogs_for_pid = kWinControlsMaxDialogsPerPid;

    const u64 dlg_handle = BeginModalDialogForCaller(owner_pid, params);
    if (dlg_handle == kInvalidControlHandle)
    {
        return kWinControlsErrNoMem;
    }
    req.out_handle = dlg_handle;
    return kWinControlsOk;
}

i64 OpTrackPopupMenu(u64 owner_pid, WinControlsRequest& req, const WinControlsAuthHooks* hooks) noexcept
{
    if (req.handle == kInvalidControlHandle)
    {
        return kWinControlsErrInval;
    }
    if (req.sub_op > static_cast<u32>(PopupSelectionMode::CommandId))
    {
        return kWinControlsErrInval;
    }
    if (req.mouse_button > static_cast<u8>(PopupMouseButton::Middle))
    {
        return kWinControlsErrInval;
    }
    if (req.msg_max > kMaxPopupKeySteps)
    {
        return kWinControlsErrInval;
    }
    if (req.hwnd != kHwndInvalid && !CheckHwndAllowed(owner_pid, req.hwnd, hooks))
    {
        return kWinControlsErrPerm;
    }

    // Verify popup handle ownership, submenu kind, and target_tid ownership
    // BEFORE applying button filtering so invalid/foreign handles never return
    // ButtonFiltered / kWinControlsOk.
    if (!ValidatePopupMenuForCaller(owner_pid, req.handle, req.tid))
    {
        return kWinControlsErrNoEnt;
    }

    const auto mode = static_cast<PopupSelectionMode>(req.sub_op);
    const auto button = static_cast<PopupMouseButton>(req.mouse_button);

    // Enforce TPM_LEFTBUTTON (0x0000) / TPM_RIGHTBUTTON (0x0002) mouse-button
    // activation filtering for ClickPoint selection.
    if (mode == PopupSelectionMode::ClickPoint && !IsPopupButtonActivationAllowed(req.flags, button))
    {
        req.out_u32_0 = 0u;
        req.out_u32_1 = kWinControlsTrackFlagButtonFiltered;
        return kWinControlsOk;
    }

    TrackPopupParams tp{};
    tp.hwnd = req.hwnd;
    tp.target_tid = req.tid;
    tp.flags = req.flags;
    if ((tp.flags & kTpmReturnCmd) != 0u)
    {
        // Win32 TPM_RETURNCMD returns the command id directly without posting WM_COMMAND.
        tp.flags |= kTpmNonotify;
    }
    tp.anchor_x = req.x;
    tp.anchor_y = req.y;
    tp.mode = mode;
    tp.click_x = req.w;
    tp.click_y = req.h;
    tp.select_cmd_id = req.item_id;
    tp.key_count = req.msg_max;
    for (u32 i = 0u; i < tp.key_count; ++i)
    {
        tp.keys[i].vkey = req.popup_keys[i];
        tp.keys[i].modifiers = req.popup_mods[i];
    }

    const u32 chosen = TrackPopupMenuForCaller(owner_pid, req.handle, tp);
    req.out_u32_0 = chosen;
    req.out_u32_1 = 0u;
    return kWinControlsOk;
}

i64 OpDialogSendMsg(u64 owner_pid, WinControlsRequest& req) noexcept
{
    if (req.handle == kInvalidControlHandle)
    {
        return kWinControlsErrInval;
    }

    if (req.msg == kDmGetDefId || req.msg == kDmSetDefId)
    {
        u64 out_res = 0u;
        if (!DialogSendControlMsg(owner_pid, req.handle, req.msg, req.aux_handle, req.lparam, &out_res))
        {
            return kWinControlsErrNoEnt;
        }
        req.out_handle = out_res;
        req.out_u32_0 = static_cast<u32>(out_res & 0xFFFFFFFFu);
        return kWinControlsOk;
    }

    if (req.msg == kBmGetCheck)
    {
        const u32 ctrl_id = (req.item_id != 0u) ? req.item_id : static_cast<u32>(req.aux_handle & 0xFFFFFFFFu);
        DialogControlSnapshot ctrl{};
        if (!QueryDialogControlForCaller(owner_pid, req.handle, ctrl_id, &ctrl) || !ctrl.found)
        {
            return kWinControlsErrNoEnt;
        }
        const u32 checked = ctrl.checked ? 1u : 0u;
        req.out_handle = static_cast<u64>(checked);
        req.out_u32_0 = checked;
        return kWinControlsOk;
    }

    if (req.msg == kBmSetCheck)
    {
        const u32 ctrl_id = (req.item_id != 0u) ? req.item_id : static_cast<u32>(req.lparam & 0xFFFFFFFFu);
        const bool want_checked = (req.aux_handle != 0u);
        bool now_checked = false;
        if (!DialogSetCheckStateForCaller(owner_pid, req.handle, ctrl_id, want_checked, &now_checked))
        {
            return kWinControlsErrNoEnt;
        }
        const u32 val = now_checked ? 1u : 0u;
        req.out_handle = static_cast<u64>(val);
        req.out_u32_0 = val;
        return kWinControlsOk;
    }

    if (req.msg == kBmClick)
    {
        const u32 ctrl_id = (req.item_id != 0u) ? req.item_id : static_cast<u32>(req.aux_handle & 0xFFFFFFFFu);
        bool now_checked = false;
        if (!DialogClickButtonForCaller(owner_pid, req.handle, ctrl_id, &now_checked))
        {
            return kWinControlsErrNoEnt;
        }
        const u32 val = now_checked ? 1u : 0u;
        req.out_handle = static_cast<u64>(val);
        req.out_u32_0 = val;
        return kWinControlsOk;
    }

    return kWinControlsErrInval;
}

void EmitSelfTestFail(const char* stage) noexcept
{
    arch::SerialWrite("[controls-syscall-selftest] FAIL (");
    arch::SerialWrite(stage);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2204u);
}

bool SelfTestCopyDirect(void* kernel_dst, u64 user_src, u64 bytes) noexcept
{
    if (kernel_dst == nullptr || user_src == 0u)
    {
        return false;
    }
    const auto* src = reinterpret_cast<const u8*>(user_src);
    auto* dst = static_cast<u8*>(kernel_dst);
    for (u64 i = 0u; i < bytes; ++i)
    {
        dst[i] = src[i];
    }
    return true;
}

WIN32_CTRL_SYS_NOINLINE bool RunSelfTestCore() noexcept
{
    constexpr u64 kPidA = 0x53454C46u;
    constexpr u64 kPidB = 0x53454C47u;
    constexpr u32 kTidA = 7001u;
    constexpr u64 kHwndA = 0x22040001u;

    // 1. Validate raw argument checker (including DestroyMenu=23).
    if (ValidateWinControlsSyscallArgs(static_cast<u64>(WinControlsOp::CreateMenu), 0u, sizeof(WinControlsRequest)) !=
            kWinControlsErrFault ||
        ValidateWinControlsSyscallArgs(static_cast<u64>(WinControlsOp::CreateMenu), 0x1000u,
                                       sizeof(WinControlsRequest) - 1u) != kWinControlsErrInval ||
        ValidateWinControlsSyscallArgs(0u, 0x1000u, sizeof(WinControlsRequest)) != kWinControlsErrNoSys ||
        ValidateWinControlsSyscallArgs(static_cast<u64>(WinControlsOp::DestroyMenu), 0x1000u,
                                       sizeof(WinControlsRequest)) != kWinControlsOk ||
        ValidateWinControlsSyscallArgs(99u, 0x1000u, sizeof(WinControlsRequest)) != kWinControlsErrNoSys)
    {
        return false;
    }

    // 2. Register GUI thread + menu + submenu migration + TPM button filtering.
    WinControlsRequest req{};
    req.abi_version = kWinControlsAbiVersion;
    req.tid = kTidA;
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::RegisterGuiThread), &req, true) !=
        kWinControlsOk)
    {
        return false;
    }

    // Unknown flags and non-zero _pad0 must be rejected with -EINVAL.
    req = WinControlsRequest{};
    req.flags = 0x12340000u;
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::CreateMenu), &req, true) !=
        kWinControlsErrInval)
    {
        return false;
    }
    req = WinControlsRequest{};
    req._pad0 = 1u;
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::CreateMenu), &req, true) !=
        kWinControlsErrInval)
    {
        return false;
    }

    req = WinControlsRequest{};
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::CreatePopupMenu), &req, true) !=
            kWinControlsOk ||
        req.out_handle == kInvalidControlHandle)
    {
        return false;
    }
    const u64 popup = req.out_handle;

    req = WinControlsRequest{};
    req.handle = popup;
    req.aux_handle = 501u;
    req.flags = kMfEnabled;
    CopyFixedLabel(req.label, kMaxMenuLabelLen, "&Open");
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::AppendMenuItem), &req, true) !=
        kWinControlsOk)
    {
        return false;
    }

    // Right-click with TPM_LEFTBUTTON (0x0000) MUST be filtered (chosen = 0, flag set).
    req = WinControlsRequest{};
    req.handle = popup;
    req.hwnd = kHwndA;
    req.tid = kTidA;
    req.flags = kTpmLeftButton;
    req.x = 100;
    req.y = 200;
    req.sub_op = static_cast<u32>(PopupSelectionMode::ClickPoint);
    req.w = 110;
    req.h = 210;
    req.mouse_button = static_cast<u8>(PopupMouseButton::Right);
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, false) !=
            kWinControlsOk ||
        req.out_u32_0 != 0u || (req.out_u32_1 & kWinControlsTrackFlagButtonFiltered) == 0u)
    {
        return false;
    }

    // Foreign PID tracking PID A's popup must return -ENOENT (even with filtered button).
    if (DispatchWinControlsOp(kPidB, kTidA, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, true) !=
        kWinControlsErrNoEnt)
    {
        return false;
    }

    // Right-click with TPM_RIGHTBUTTON (0x0002) MUST activate item 501.
    req.flags = kTpmRightButton | kTpmReturnCmd;
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::TrackPopupMenu), &req, false) !=
            kWinControlsOk ||
        req.out_u32_0 != 501u || req.out_u32_1 != 0u)
    {
        return false;
    }

    // DestroyMenu frees the standalone popup slot cleanly.
    req = WinControlsRequest{};
    req.handle = popup;
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::DestroyMenu), &req, true) !=
            kWinControlsOk ||
        ControlsDispatchStatsForPid(kPidA).active_menus != 0u)
    {
        return false;
    }

    // Missing kCapInput MUST reject ScrollAction / DialogInput / QueryStats with -EACCES.
    req = WinControlsRequest{};
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::QueryStats), &req, false) !=
        kWinControlsErrAcces)
    {
        return false;
    }

    // 3. Scrollbar round-trip + PID-scoped HWND coexistence (PID B can bind same numeric HWND).
    req = WinControlsRequest{};
    req.hwnd = kHwndA;
    req.item_id = kSbVert;
    req.tid = kTidA;
    req.x = 0;
    req.y = 100;
    req.w = 20;
    req.h = 10;
    req.param_a = 5;
    req.param_b = 16;
    req.param_c = 16;
    req.param_d = 200;
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::SetScrollInfo), &req, true) !=
            kWinControlsOk ||
        req.out_u32_0 != 10u || req.out_rect_w != 16 || req.out_rect_h != 200)
    {
        return false;
    }
    if (DispatchWinControlsOp(kPidB, kTidA, static_cast<u64>(WinControlsOp::GetScrollInfo), &req, true) !=
        kWinControlsErrNoEnt)
    {
        return false;
    }

    // 4. Modal dialog create + atomic checkbox set + EndDialog.
    WinControlsDialogControlWire ctrls[2]{};
    ctrls[0].ctrl_id = 1u;
    ctrls[0].kind = static_cast<u8>(DialogControlKind::Button);
    ctrls[0].x = 10;
    ctrls[0].y = 10;
    ctrls[0].w = 60;
    ctrls[0].h = 24;
    ctrls[0].flags = kCtrlVisible | kCtrlEnabled | kCtrlTabStop | kCtrlDefaultButton;
    CopyFixedLabel(ctrls[0].text, 24u, "OK");

    ctrls[1].ctrl_id = 200u;
    ctrls[1].kind = static_cast<u8>(DialogControlKind::CheckBox);
    ctrls[1].x = 10;
    ctrls[1].y = 40;
    ctrls[1].w = 80;
    ctrls[1].h = 20;
    ctrls[1].flags = kCtrlVisible | kCtrlEnabled | kCtrlTabStop;
    CopyFixedLabel(ctrls[1].text, 24u, "Opt");

    req = WinControlsRequest{};
    req.hwnd = kHwndA;
    req.handle = kHwndA;
    req.aux_handle = reinterpret_cast<u64>(&ctrls[0]);
    req.msg_max = 2u;
    req.item_id = 1u;
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::BeginModalDialog), &req, true,
                              &SelfTestCopyDirect) != kWinControlsOk ||
        req.out_handle == kInvalidControlHandle)
    {
        return false;
    }
    const u64 dlg = req.out_handle;

    req = WinControlsRequest{};
    req.handle = dlg;
    req.msg = kBmSetCheck;
    req.item_id = 200u;
    req.aux_handle = 1u;
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::DialogSendMsg), &req, true) !=
            kWinControlsOk ||
        req.out_u32_0 != 1u)
    {
        return false;
    }

    req = WinControlsRequest{};
    req.handle = dlg;
    req.x = kIdOk;
    if (DispatchWinControlsOp(kPidA, kTidA, static_cast<u64>(WinControlsOp::EndDialog), &req, true) != kWinControlsOk ||
        static_cast<i32>(req.out_u32_0) != kIdOk)
    {
        return false;
    }

    return true;
}

} // namespace

i64 DispatchWinControlsOp(u64 owner_pid, u32 caller_tid, u64 op_raw, WinControlsRequest* req, bool caller_has_input_cap,
                          WinControlsCopyFromUserFn copy_from_user, const WinControlsAuthHooks* hooks) noexcept
{
    if (owner_pid == kInvalidPid)
    {
        return kWinControlsErrPerm;
    }
    if (req == nullptr)
    {
        return kWinControlsErrFault;
    }
    if (op_raw < static_cast<u64>(WinControlsOp::CreateMenu) || op_raw > static_cast<u64>(WinControlsOp::DestroyMenu))
    {
        return kWinControlsErrNoSys;
    }
    if (req->abi_version > kWinControlsAbiVersion || req->_pad0 != 0u)
    {
        return kWinControlsErrInval;
    }

    const auto op = static_cast<WinControlsOp>(op_raw);
    if ((req->flags & ~AllowedFlagsForOp(op)) != 0u)
    {
        return kWinControlsErrInval;
    }
    if (OpRequiresInputCap(op) && !caller_has_input_cap)
    {
        return kWinControlsErrAcces;
    }

    WinControlsCopyFromUserFn effective_copy = copy_from_user;
    if (effective_copy == nullptr && hooks != nullptr)
    {
        effective_copy = hooks->copy_from_user;
    }

    ClearRequestOutputs(*req);
    req->label[kMaxMenuLabelLen - 1u] = '\0';

    switch (op)
    {
    case WinControlsOp::CreateMenu:
    {
        const u64 hmenu = CreateMenuForCaller(owner_pid, kWinControlsMaxMenusPerPid);
        if (hmenu == kInvalidControlHandle)
        {
            return kWinControlsErrNoMem;
        }
        req->out_handle = hmenu;
        return kWinControlsOk;
    }

    case WinControlsOp::CreatePopupMenu:
    {
        const u64 hmenu = CreatePopupMenuForCaller(owner_pid, req->handle, kWinControlsMaxMenusPerPid);
        if (hmenu == kInvalidControlHandle)
        {
            return (req->handle != kInvalidControlHandle) ? kWinControlsErrNoEnt : kWinControlsErrNoMem;
        }
        req->out_handle = hmenu;
        return kWinControlsOk;
    }

    case WinControlsOp::DestroyMenu:
    {
        if (req->handle == kInvalidControlHandle)
        {
            return kWinControlsErrInval;
        }
        if (!DestroyMenuForCaller(owner_pid, req->handle))
        {
            return kWinControlsErrNoEnt;
        }
        return kWinControlsOk;
    }

    case WinControlsOp::AppendMenuItem:
    {
        if (req->handle == kInvalidControlHandle)
        {
            return kWinControlsErrInval;
        }
        u32 item_index = kMenuItemInvalid;
        u64 migrated_sub = kInvalidControlHandle;
        const char* label_ptr = ((req->flags & kMfSeparator) != 0u) ? nullptr : req->label;
        if (!AppendMenuItemForCaller(owner_pid, req->handle, req->aux_handle, label_ptr, req->flags, &item_index,
                                     &migrated_sub))
        {
            return kWinControlsErrInval;
        }
        req->out_u32_0 = item_index;
        req->out_handle = migrated_sub;
        return kWinControlsOk;
    }

    case WinControlsOp::SetMenu:
    {
        if (req->hwnd == kHwndInvalid)
        {
            return kWinControlsErrInval;
        }
        if (!CheckHwndAllowed(owner_pid, req->hwnd, hooks))
        {
            return kWinControlsErrPerm;
        }
        if (!SetMenuForHwnd(owner_pid, req->hwnd, req->handle, req->tid, true))
        {
            return kWinControlsErrNoEnt;
        }
        return kWinControlsOk;
    }

    case WinControlsOp::DrawMenuBar:
    {
        if (req->hwnd == kHwndInvalid)
        {
            return kWinControlsErrInval;
        }
        if (!CheckHwndAllowed(owner_pid, req->hwnd, hooks))
        {
            return kWinControlsErrPerm;
        }
        MenuMetrics metrics{};
        const MenuMetrics* metrics_opt = nullptr;
        if ((req->flags & kWinControlsDrawUseMetrics) != 0u)
        {
            metrics.bar_x = req->x;
            metrics.bar_y = req->y;
            if (req->w > 0)
            {
                metrics.bar_w = req->w;
            }
            if (req->h > 0)
            {
                metrics.bar_h = req->h;
            }
            metrics_opt = &metrics;
        }
        MenuBarLayoutSnapshot snap{};
        if (!DrawMenuBarForHwnd(owner_pid, req->hwnd, metrics_opt, &snap))
        {
            return kWinControlsErrNoEnt;
        }
        req->out_handle = static_cast<u64>(snap.root_hmenu);
        req->out_u32_0 = snap.draw_generation;
        req->out_u32_1 = snap.item_count;
        req->out_u32_2 = snap.menu_count;
        req->out_u32_3 = (snap.open_depth & 0xFFFFu) | (snap.open ? 0x10000u : 0u);
        req->out_rect_x = snap.bar_rect.x;
        req->out_rect_y = snap.bar_rect.y;
        req->out_rect_w = snap.bar_rect.w;
        req->out_rect_h = snap.bar_rect.h;
        return kWinControlsOk;
    }

    case WinControlsOp::EnableMenuItem:
    {
        if (req->handle == kInvalidControlHandle || req->item_id == 0u)
        {
            return kWinControlsErrInval;
        }
        const bool enabled = (req->flags & (kMfGrayed | kMfDisabled)) == 0u;
        if (!EnableMenuItemForCaller(owner_pid, req->handle, req->item_id, enabled))
        {
            return kWinControlsErrNoEnt;
        }
        req->out_u32_0 = enabled ? 1u : 0u;
        return kWinControlsOk;
    }

    case WinControlsOp::CheckMenuItem:
    {
        if (req->handle == kInvalidControlHandle || req->item_id == 0u)
        {
            return kWinControlsErrInval;
        }
        const bool checked = (req->flags & kMfChecked) != 0u;
        if (!CheckMenuItemForCaller(owner_pid, req->handle, req->item_id, checked))
        {
            return kWinControlsErrNoEnt;
        }
        req->out_u32_0 = checked ? 1u : 0u;
        return kWinControlsOk;
    }

    case WinControlsOp::TrackPopupMenu:
        return OpTrackPopupMenu(owner_pid, *req, hooks);

    case WinControlsOp::QueryMenuItem:
    {
        if (req->handle == kInvalidControlHandle)
        {
            return kWinControlsErrInval;
        }
        MenuItemSnapshot snap{};
        const bool by_pos = (req->flags & kMfByPosition) != 0u;
        const bool ok = by_pos ? QueryMenuItemByIndexForCaller(owner_pid, req->handle, req->item_id, &snap)
                               : QueryMenuItemForCaller(owner_pid, req->handle, req->item_id, &snap);
        if (!ok || !snap.found)
        {
            return kWinControlsErrNoEnt;
        }
        req->out_u32_0 = snap.cmd_id;
        req->out_u32_1 = snap.flags;
        req->out_u32_2 = static_cast<u32>(snap.kind) | (snap.disabled ? (1u << 8u) : 0u) |
                         (snap.checked ? (1u << 9u) : 0u) | (snap.selectable ? (1u << 10u) : 0u) |
                         (static_cast<u32>(static_cast<u8>(snap.mnemonic)) << 16u);
        req->out_rect_x = snap.bounds.x;
        req->out_rect_y = snap.bounds.y;
        req->out_rect_w = snap.bounds.w;
        req->out_rect_h = snap.bounds.h;
        CopyFixedLabel(req->label, kMaxMenuLabelLen, snap.display_label);
        return kWinControlsOk;
    }

    case WinControlsOp::BeginModalDialog:
        return OpBeginModalDialog(owner_pid, *req, effective_copy, hooks);

    case WinControlsOp::DialogSendMsg:
        return OpDialogSendMsg(owner_pid, *req);

    case WinControlsOp::DialogInput:
    {
        if (req->handle == kInvalidControlHandle || req->sub_op > static_cast<u32>(DialogInputKind::Click))
        {
            return kWinControlsErrInval;
        }
        DialogStateSnapshot before{};
        if (!QueryDialogStateForCaller(owner_pid, req->handle, &before) || !before.active)
        {
            return kWinControlsErrNoEnt;
        }
        DialogInputEvent ev{};
        ev.kind = static_cast<DialogInputKind>(req->sub_op);
        ev.vkey = req->vkey;
        ev.modifiers = req->modifiers;
        ev.click_x = req->x;
        ev.click_y = req->y;

        const DialogEventResult res = DialogDispatchInput(owner_pid, req->handle, ev);
        req->out_u32_0 = res.command_ctrl_id;
        req->out_u32_1 = res.focused_ctrl_id;
        req->out_u32_2 = (res.handled ? 1u : 0u) | (res.ended ? 2u : 0u);
        req->out_u32_3 = static_cast<u32>(res.end_result);
        return kWinControlsOk;
    }

    case WinControlsOp::EndDialog:
    {
        if (req->handle == kInvalidControlHandle)
        {
            return kWinControlsErrInval;
        }
        i32 end_res = 0;
        if (!EndDialogForCaller(owner_pid, req->handle, req->x, &end_res))
        {
            return kWinControlsErrNoEnt;
        }
        req->out_u32_0 = static_cast<u32>(end_res);
        return kWinControlsOk;
    }

    case WinControlsOp::QueryDialog:
    {
        if (req->handle == kInvalidControlHandle)
        {
            return kWinControlsErrInval;
        }
        if (req->item_id == 0u)
        {
            DialogStateSnapshot state{};
            if (!QueryDialogStateForCaller(owner_pid, req->handle, &state))
            {
                return kWinControlsErrNoEnt;
            }
            req->out_handle = state.dialog_hwnd;
            req->out_wparam = state.owner_hwnd;
            req->out_u32_0 = state.focused_ctrl_id;
            req->out_u32_1 = state.default_ctrl_id;
            req->out_u32_2 = state.def_id_word;
            req->out_u32_3 = (state.control_count & 0xFFFFu) | (state.active ? 0x10000u : 0u) |
                             (state.init_dispatched ? 0x20000u : 0u);
            return kWinControlsOk;
        }

        DialogControlSnapshot ctrl{};
        if (!QueryDialogControlForCaller(owner_pid, req->handle, req->item_id, &ctrl) || !ctrl.found)
        {
            return kWinControlsErrNoEnt;
        }
        req->out_u32_0 = ctrl.ctrl_id;
        req->out_u32_1 = ctrl.flags;
        req->out_u32_2 = static_cast<u32>(ctrl.kind) | (ctrl.checked ? 0x100u : 0u) | (ctrl.found ? 0x200u : 0u);
        req->out_u32_3 = ctrl.list_count;
        req->out_rect_x = ctrl.list_selected;
        return kWinControlsOk;
    }

    case WinControlsOp::SetScrollInfo:
    {
        if (req->hwnd == kHwndInvalid || req->item_id > kSbCtl)
        {
            return kWinControlsErrInval;
        }
        if (!CheckHwndAllowed(owner_pid, req->hwnd, hooks))
        {
            return kWinControlsErrPerm;
        }
        ScrollBarInfo info{};
        info.min_pos = req->x;
        info.max_pos = req->y;
        info.page_size = (req->w >= 0) ? static_cast<u32>(req->w) : 0u;
        info.pos = req->h;
        info.line_step = (req->param_a > 0) ? req->param_a : 1;
        info.min_thumb_px = (req->param_b > 0) ? req->param_b : kDefaultMinThumbPx;
        if (req->item_id == kSbHorz || (req->item_id == kSbCtl && (req->flags & kWinControlsScrollHorizontal) != 0u))
        {
            info.orientation = ScrollOrientation::Horizontal;
        }
        else
        {
            info.orientation = ScrollOrientation::Vertical;
        }
        const i32 default_w = (info.orientation == ScrollOrientation::Horizontal) ? 200 : 16;
        const i32 default_h = (info.orientation == ScrollOrientation::Horizontal) ? 16 : 200;
        const i32 track_w = (req->param_c > 0) ? req->param_c : default_w;
        const i32 track_h = (req->param_d > 0) ? req->param_d : default_h;
        info.track_bounds = Rect{0, 0, track_w, track_h};

        ScrollThumbGeometry geom{};
        if (!SetScrollInfoForHwnd(owner_pid, req->hwnd, req->item_id, info, req->tid, &geom, true,
                                  kWinControlsMaxScrollBarsPerPid))
        {
            return kWinControlsErrNoMem;
        }
        const i32 effective_pos = geom.enabled ? geom.clamped_pos : geom.min_scroll_pos;
        req->out_u32_0 = static_cast<u32>(effective_pos);
        req->out_u32_1 = info.page_size;
        req->out_u32_2 = static_cast<u32>(geom.min_scroll_pos);
        req->out_u32_3 = static_cast<u32>(geom.max_scroll_pos);
        // Report full scrollbar track bounds in out_rect_* (for GetScrollBarInfo rcScrollBar),
        // with thumb geometry in out_i32_0..3.
        req->out_rect_x = info.track_bounds.x;
        req->out_rect_y = info.track_bounds.y;
        req->out_rect_w = info.track_bounds.w;
        req->out_rect_h = info.track_bounds.h;
        req->out_i32_0 = geom.thumb_offset;
        req->out_i32_1 = geom.thumb_size;
        req->out_i32_2 = geom.track_travel;
        req->out_i32_3 = geom.enabled ? 1 : 0;
        return kWinControlsOk;
    }

    case WinControlsOp::GetScrollInfo:
    {
        if (req->hwnd == kHwndInvalid || req->item_id > kSbCtl)
        {
            return kWinControlsErrInval;
        }
        if (!CheckHwndAllowed(owner_pid, req->hwnd, hooks))
        {
            return kWinControlsErrPerm;
        }
        ScrollBarInfo info{};
        ScrollThumbGeometry geom{};
        if (!GetScrollInfoForHwnd(owner_pid, req->hwnd, req->item_id, &info, &geom))
        {
            return kWinControlsErrNoEnt;
        }
        req->out_u32_0 = static_cast<u32>(info.pos);
        req->out_u32_1 = info.page_size;
        req->out_u32_2 = static_cast<u32>(info.min_pos);
        req->out_u32_3 = static_cast<u32>(info.max_pos);
        req->out_rect_x = info.track_bounds.x;
        req->out_rect_y = info.track_bounds.y;
        req->out_rect_w = info.track_bounds.w;
        req->out_rect_h = info.track_bounds.h;
        req->out_i32_0 = geom.thumb_offset;
        req->out_i32_1 = geom.thumb_size;
        req->out_i32_2 = geom.track_travel;
        req->out_i32_3 = geom.enabled ? 1 : 0;
        return kWinControlsOk;
    }

    case WinControlsOp::ScrollAction:
    {
        if (req->hwnd == kHwndInvalid || req->item_id > kSbCtl)
        {
            return kWinControlsErrInval;
        }
        if (!CheckHwndAllowed(owner_pid, req->hwnd, hooks))
        {
            return kWinControlsErrPerm;
        }
        if (req->sub_op == kWinControlsScrollSubCommand)
        {
            ScrollActionResult act{};
            if (!DispatchScrollActionForHwnd(owner_pid, req->hwnd, req->item_id, req->msg, req->x, &act))
            {
                return kWinControlsErrNoEnt;
            }
            req->out_u32_0 = act.sb_code;
            req->out_u32_1 = static_cast<u32>(act.new_pos);
            req->out_u32_2 = act.changed ? 1u : 0u;
            return kWinControlsOk;
        }
        if (req->sub_op == kWinControlsScrollSubBeginDrag)
        {
            if (!BeginScrollDragForHwnd(owner_pid, req->hwnd, req->item_id, req->x))
            {
                return kWinControlsErrNoEnt;
            }
            req->out_u32_2 = 1u;
            return kWinControlsOk;
        }
        if (req->sub_op == kWinControlsScrollSubUpdateDrag)
        {
            ScrollActionResult act{};
            if (!UpdateScrollDragForHwnd(owner_pid, req->hwnd, req->item_id, req->x, &act))
            {
                return kWinControlsErrNoEnt;
            }
            req->out_u32_0 = act.sb_code;
            req->out_u32_1 = static_cast<u32>(act.new_pos);
            req->out_u32_2 = act.changed ? 1u : 0u;
            return kWinControlsOk;
        }
        if (req->sub_op == kWinControlsScrollSubEndDrag)
        {
            ScrollActionResult act{};
            if (!EndScrollDragForHwnd(owner_pid, req->hwnd, req->item_id, req->x, &act))
            {
                return kWinControlsErrNoEnt;
            }
            req->out_u32_0 = act.sb_code;
            req->out_u32_1 = static_cast<u32>(act.new_pos);
            req->out_u32_2 = act.changed ? 1u : 0u;
            return kWinControlsOk;
        }
        return kWinControlsErrInval;
    }

    case WinControlsOp::RegisterGuiThread:
    {
        const u32 effective_tid = (req->tid != kTidInvalid) ? req->tid : caller_tid;
        if (effective_tid == kTidInvalid)
        {
            return kWinControlsErrInval;
        }
        if (req->sub_op == kWinControlsThreadSubRegister)
        {
            if (!CheckTidAllowed(owner_pid, effective_tid, hooks))
            {
                return kWinControlsErrPerm;
            }
            if (!RegisterGuiThreadForCaller(owner_pid, effective_tid, kWinControlsMaxGuiThreadsPerPid))
            {
                return kWinControlsErrNoMem;
            }
            req->out_u32_0 = effective_tid;
            return kWinControlsOk;
        }
        if (req->sub_op == kWinControlsThreadSubUnregister)
        {
            if (!UnregisterGuiThreadForCaller(owner_pid, effective_tid))
            {
                return kWinControlsErrNoEnt;
            }
            req->out_u32_0 = effective_tid;
            return kWinControlsOk;
        }
        return kWinControlsErrInval;
    }

    case WinControlsOp::PostThreadMsg:
    {
        const u32 target_tid = (req->tid != kTidInvalid) ? req->tid : caller_tid;
        if (target_tid == kTidInvalid)
        {
            return kWinControlsErrInval;
        }
        if (!PostThreadMessageForCaller(owner_pid, target_tid, req->hwnd, req->msg, req->aux_handle, req->lparam))
        {
            return kWinControlsErrNoEnt;
        }
        return kWinControlsOk;
    }

    case WinControlsOp::PeekThreadMsg:
    {
        const u32 target_tid = (req->tid != kTidInvalid) ? req->tid : caller_tid;
        if (target_tid == kTidInvalid)
        {
            return kWinControlsErrInval;
        }
        QueuedMsg qm{};
        const u32 remove_flags = (req->flags & kPmRemove) != 0u ? kPmRemove : kPmNoRemove;
        if (!PeekThreadMessageForCaller(owner_pid, target_tid, &qm, req->hwnd, req->msg, req->msg_max, remove_flags))
        {
            return kWinControlsErrAgain;
        }
        req->out_handle = qm.hwnd;
        req->out_wparam = qm.wparam;
        req->out_lparam = qm.lparam;
        req->out_u32_0 = qm.msg;
        req->out_u32_1 = qm.sender_tid;
        req->out_u32_2 = qm.qs_kind;
        return kWinControlsOk;
    }

    case WinControlsOp::AttachThreadInput:
    {
        if (req->tid == kTidInvalid || req->tid2 == kTidInvalid)
        {
            return kWinControlsErrInval;
        }
        if ((req->flags & kWinControlsAttachQuery) != 0u)
        {
            const bool attached = AreThreadsAttachedForCaller(owner_pid, req->tid, req->tid2);
            req->out_u32_0 = attached ? 1u : 0u;
            return kWinControlsOk;
        }
        const bool attach = (req->flags & kWinControlsAttachBit) != 0u;
        if (!AttachThreadInputForCaller(owner_pid, req->tid, req->tid2, attach))
        {
            return kWinControlsErrNoEnt;
        }
        req->out_u32_0 = attach ? 1u : 0u;
        return kWinControlsOk;
    }

    case WinControlsOp::QueryStats:
    {
        const ControlsRegistryStats stats = ControlsDispatchStats();
        req->out_u32_0 = stats.active_menus;
        req->out_u32_1 = stats.active_dialogs;
        req->out_u32_2 = stats.active_scrollbars;
        req->out_u32_3 = stats.active_threads;
        return kWinControlsOk;
    }
    }

    return kWinControlsErrNoSys;
}

#if !defined(DUETOS_HOST_TEST)
void DoWinControlsDispatch(arch::TrapFrame* frame)
{
    if (frame == nullptr)
    {
        return;
    }

    // Derive caller identity strictly from CurrentProcess() — never trust a user PID.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr || proc->pid == kInvalidPid)
    {
        frame->rax = static_cast<u64>(kWinControlsErrPerm);
        return;
    }

    const u64 op_raw = frame->rdi;
    const u64 user_ptr = frame->rsi;
    const u64 user_size = frame->rdx;
    const i64 arg_rc = ValidateWinControlsSyscallArgs(op_raw, user_ptr, user_size);
    if (arg_rc != kWinControlsOk)
    {
        frame->rax = static_cast<u64>(arg_rc);
        return;
    }

    const auto op = static_cast<WinControlsOp>(op_raw);
    const bool has_input_cap = core::ProcessHasCap(proc, core::kCapInput);
    if (OpRequiresInputCap(op) && !has_input_cap)
    {
        core::RecordSandboxDenial(core::kCapInput);
        frame->rax = static_cast<u64>(kWinControlsErrAcces);
        return;
    }

    WinControlsRequest req{};
    if (!mm::CopyFromUser(&req, reinterpret_cast<const void*>(user_ptr), sizeof(req)))
    {
        frame->rax = static_cast<u64>(kWinControlsErrFault);
        return;
    }

    const u64 raw_tid = sched::CurrentTaskId();
    const u32 caller_tid = (raw_tid != ~0ULL && raw_tid <= 0xFFFFFFFFULL) ? static_cast<u32>(raw_tid) : kTidInvalid;

    WinControlsAuthHooks hooks{};
    hooks.copy_from_user = &KernelCopyFromUser;
    hooks.validate_tid = &KernelValidateTidForProcess;
    hooks.validate_hwnd = &KernelValidateHwndForProcess;
    hooks.ctx = proc;

    const i64 rc =
        DispatchWinControlsOp(proc->pid, caller_tid, op_raw, &req, has_input_cap, &KernelCopyFromUser, &hooks);
    if (rc == kWinControlsOk)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_ptr), &req, sizeof(req)))
        {
            frame->rax = static_cast<u64>(kWinControlsErrFault);
            return;
        }
    }
    frame->rax = static_cast<u64>(rc);
}
#endif

void ControlsSyscallSelfTest()
{
    ControlsDispatchReset();
    const bool ok = RunSelfTestCore();
    ControlsDispatchReset();

    if (!ok)
    {
        EmitSelfTestFail("dispatch-contract");
        return;
    }
    arch::SerialWrite("[controls-syscall-selftest] PASS (abi+tpm-button+cap-gate+menu+dialog+scroll)\n");
}

} // namespace duetos::subsystems::win32::controls
