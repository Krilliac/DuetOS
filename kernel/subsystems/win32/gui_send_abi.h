#pragma once

#include "util/types.h"

/*
 * DuetOS -- kernel-side wire ABI for SYS_WIN_SEND_MSG (247).
 *
 * Mirrors userland/libs/common/duet_gui_send.h byte-for-byte.
 * tests/host/test_gui_send_broker.cpp includes both headers and
 * static_asserts every sizeof, offsetof, opcode, and status constant.
 */

namespace duetos::subsystems::win32
{

inline constexpr u32 kWinGetMsgInboundSend = 2u;

inline constexpr u32 kGuiSendOpBegin = 1u;
inline constexpr u32 kGuiSendOpWaitOrPump = 2u;
inline constexpr u32 kGuiSendOpReply = 3u;
inline constexpr u32 kGuiSendOpCancel = 4u;
inline constexpr u32 kGuiSendOpPumpInbound = 5u;

inline constexpr u32 kGuiSendStatusOk = 0u;
inline constexpr u32 kGuiSendStatusSameTaskDirect = 1u;
inline constexpr u32 kGuiSendStatusQueued = 2u;
inline constexpr u32 kGuiSendStatusDispatch = 3u;
inline constexpr u32 kGuiSendStatusCompleted = 4u;
inline constexpr u32 kGuiSendStatusIdle = 5u;
inline constexpr u32 kGuiSendStatusDenied = 6u;
inline constexpr u32 kGuiSendStatusFailed = 7u;
inline constexpr u32 kGuiSendStatusBusy = 8u;
inline constexpr u32 kGuiSendStatusCycle = 9u;
inline constexpr u32 kGuiSendStatusActiveChild = 10u;

inline constexpr u32 kGuiSendDefaultTimeoutMs = 5000u;
inline constexpr u32 kGuiSendMaxTimeoutMs = 30000u;

struct GuiSendPacketWire
{
    u64 hwnd;
    u64 wparam;
    u64 lparam;
    u64 cookie;
    u64 reply_value;
    u32 message;
    u32 timeout_ms;
    u32 status;
    u32 reserved;
    u64 reserved2;
};

static_assert(sizeof(GuiSendPacketWire) == 64u, "GuiSendPacketWire ABI must be exactly 64 bytes");

} // namespace duetos::subsystems::win32
