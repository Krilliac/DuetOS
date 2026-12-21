/*
 * userland/libs/common/duet_gui_send.h -- shared wire ABI for
 * SYS_WIN_SEND_MSG (247), bridging user32.dll / user32_32.dll into
 * kernel/drivers/video/gui_send_service.h (triage-C S28).
 *
 * Fixed 64-byte POD packet identical across x86-64 and i386 builds.
 * Ring 3 receives ONLY opaque kernel-tracked cookies, never raw
 * GuiSendServiceCallIdentity or GuiSendServiceDispatchToken structs.
 */
#ifndef DUETOS_COMMON_DUET_GUI_SEND_H
#define DUETOS_COMMON_DUET_GUI_SEND_H

#define DUET_SYS_WIN_SEND_MSG_NR 247

/* Sentinel returned by SYS_WIN_GET_MSG (63) when the calling thread has a
 * pending cross-thread sent call waiting in GuiSendService and should drain
 * inbound sends via DUET_GUI_SEND_OP_PUMP_INBOUND before resuming GetMessage. */
#define DUET_WIN_GET_MSG_INBOUND_SEND 2

/* Operation selectors (rdi to SYS_WIN_SEND_MSG). */
#define DUET_GUI_SEND_OP_BEGIN 1u
#define DUET_GUI_SEND_OP_WAIT_OR_PUMP 2u
#define DUET_GUI_SEND_OP_REPLY 3u
#define DUET_GUI_SEND_OP_CANCEL 4u
#define DUET_GUI_SEND_OP_PUMP_INBOUND 5u

/* Packet status codes returned in DuetGuiSendPacket::status (and >=0 rax). */
#define DUET_GUI_SEND_STATUS_OK 0u
#define DUET_GUI_SEND_STATUS_SAME_TASK_DIRECT 1u
#define DUET_GUI_SEND_STATUS_QUEUED 2u
#define DUET_GUI_SEND_STATUS_DISPATCH 3u
#define DUET_GUI_SEND_STATUS_COMPLETED 4u
#define DUET_GUI_SEND_STATUS_IDLE 5u
#define DUET_GUI_SEND_STATUS_DENIED 6u
#define DUET_GUI_SEND_STATUS_FAILED 7u
#define DUET_GUI_SEND_STATUS_BUSY 8u
#define DUET_GUI_SEND_STATUS_CYCLE 9u
#define DUET_GUI_SEND_STATUS_ACTIVE_CHILD 10u

/* Default & maximum timeout in milliseconds for cross-thread SendMessage. */
#define DUET_GUI_SEND_DEFAULT_TIMEOUT_MS 5000u
#define DUET_GUI_SEND_MAX_TIMEOUT_MS 30000u

struct DuetGuiSendPacket
{
    unsigned long long hwnd;        /* Begin input / Dispatch output (public HWND) */
    unsigned long long wparam;      /* Begin input / Dispatch output (scalar u64) */
    unsigned long long lparam;      /* Begin input / Dispatch output (scalar u64) */
    unsigned long long cookie;      /* Opaque kernel call/reply cookie */
    unsigned long long reply_value; /* Reply input / Completed output (LRESULT) */
    unsigned int message;           /* Begin input / Dispatch output (16-bit Win32 msg) */
    unsigned int timeout_ms;        /* Begin input (0 -> default bounded timeout) */
    unsigned int status;            /* Output DUET_GUI_SEND_STATUS_* */
    unsigned int reserved;          /* Must be 0 on input */
    unsigned long long reserved2;   /* Must be 0 on input */
};

#if defined(__cplusplus)
static_assert(sizeof(DuetGuiSendPacket) == 64u, "DuetGuiSendPacket ABI must be exactly 64 bytes");
#else
_Static_assert(sizeof(struct DuetGuiSendPacket) == 64u, "DuetGuiSendPacket ABI must be exactly 64 bytes");
#endif

#endif /* DUETOS_COMMON_DUET_GUI_SEND_H */
