#include "net/drsh/drsh_internal.h"

#include "crypto/wipe.h"
#include "drivers/video/console.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "shell/shell_depth.h"
#include "shell/shell_internal.h"
#include "time/timekeeper.h"

/*
 * DRSH — shell channel.
 *
 * One-line-at-a-time terminal session bridged into the kernel shell
 * dispatcher. Each inbound ChannelData payload is treated as a UTF-8
 * command line; we hand it to `Dispatch()` and tee the resulting
 * shell-console writes back to the client as a ChannelData reply.
 *
 * Why "line at a time" instead of true pty-style char-by-char:
 *
 *   - The kernel shell already exposes `Dispatch(char*)` as the
 *     single entry point. Re-using it gives us, for free, the full
 *     command surface (~200 verbs), the cap-gated admin checks, env
 *     vars, history, pipes, aliases — without re-implementing any
 *     of it.
 *   - The shell doesn't have a per-task input multiplexer; the
 *     local keyboard-driven shell and a remote DRSH client cannot
 *     share an active line-editor without a per-session input
 *     stream the v0 shell doesn't expose.
 *   - Tab completion and line editing are client-side concerns;
 *     a sensible DRSH client reads a full line locally and submits
 *     it. This matches how most legacy SSH-based admin tools used
 *     to run before the pty path was standardised.
 *
 * Output capture uses `ConsoleBeginCapture` / `ConsoleEndCapture`,
 * the same hooks the shell's pipe stage uses internally. While
 * capture is active, the local framebuffer console doesn't display
 * the output — that's intentional: we don't want a remote command
 * to spew on the operator's screen, and we don't want the remote
 * output to also tee through the local serial mirror. Capture is
 * per task, so only output written by this drsh task is captured:
 * a local command running at the same time stays on the local
 * console and never reaches the remote client.
 */

namespace duetos::net::drsh::internal
{

namespace
{

// Per-command output buffer. Sized to a single DRSH frame so we can
// flush in one ChannelData send without re-fragmenting.
constexpr u32 kShellChunkBytes = kDrshMaxPayload - 4; // leave space for in-band markers

bool SendShellLine(DrshTransport& t, DrshSession& s, u8 channel_id, const char* data, u32 len)
{
    return SendFrame(t, s, kDrshFrameChannelData, channel_id, reinterpret_cast<const u8*>(data), len);
}

// Best-effort prompt — emit a "$ " into the chunk so the client UI
// can render it like a local terminal.
bool SendShellPrompt(DrshTransport& t, DrshSession& s, u8 channel_id)
{
    const char prompt[] = "drsh$ ";
    return SendShellLine(t, s, channel_id, prompt, sizeof(prompt) - 1);
}

// Drain any captured output into a ChannelData frame back to the
// client. Returns false on transport failure.
bool FlushCapturedOutput(DrshTransport& t, DrshSession& s, u8 channel_id, char* chunk_buf, u32* chunk_len)
{
    if (*chunk_len == 0)
        return true;
    const bool ok = SendShellLine(t, s, channel_id, chunk_buf, *chunk_len);
    // Sent (or the link is gone): the output has no further use here.
    duetos::crypto::VolatileZero(chunk_buf, *chunk_len);
    *chunk_len = 0;
    return ok;
}

} // namespace

// What a remote command asks while it runs (DispatchStopHook): the server
// stopping the session, or the connection reset or closed. A client's FIN
// alone does not stop a command: it may have half-closed and still read.
// The flag, the transport and the session outlive the command.
struct RemoteStop
{
    const volatile bool* stop_requested;
    DrshTransport* transport;
    DrshSession* session; // null: never probe
    u64 next_probe_ns;
    u8 channel_id;
};

bool RemoteStopRequested(void* ctx)
{
    // A FIN is the same from a client that closed and from one that only
    // half-closed. What tells them apart is data: a closed peer answers it
    // with a reset (a loopback pair with a broken pipe), a half-closed one
    // reads it. So once the FIN is in, an empty data frame goes out about
    // once a second. The hook must not wait or print: the frame is handed
    // over without blocking, and the answer is seen on a later call.
    constexpr u64 kFinProbeIntervalNs = 1'000'000'000ULL;
    auto* r = static_cast<RemoteStop*>(ctx);
    if (r->stop_requested != nullptr && *r->stop_requested)
    {
        return true;
    }
    DrshTransport& t = *r->transport;
    if (t.PeerClosed != nullptr && t.PeerClosed(t.ctx))
    {
        return true;
    }
    if (r->session == nullptr || t.PeerFinished == nullptr)
    {
        return false;
    }
    const u64 now = duetos::time::MonotonicNs();
    if (now < r->next_probe_ns)
    {
        return false;
    }
    r->next_probe_ns = now + kFinProbeIntervalNs;
    if (!t.PeerFinished(t.ctx))
    {
        return false;
    }
    (void)SendEmptyDataSoon(t, *r->session, r->channel_id);
    return t.PeerClosed != nullptr && t.PeerClosed(t.ctx);
}

bool ShellChannelService(DrshTransport& t, DrshSession& s, u8 channel_id, volatile bool* stop_requested)
{
    // Greet the client so it knows the channel is live.
    if (!SendShellPrompt(t, s, channel_id))
        return false;

    // Session-local buffers (safe on 128 KiB kernel task stack; serialized by
    // drsh_server.cpp's single active shell channel gate).
    char chunk_buf[kShellChunkBytes];
    u32 chunk_len = 0;
    char line_buf[kDrshMaxPayload + 1];

    u8 payload[kDrshMaxPayload];
    // A line may carry a password (login / su / passwd / ...) and captured
    // output may echo one (or any other secret a command prints): wipe all
    // three buffers on every exit from the session loop.
    duetos::crypto::ScopeWipe wipe_chunk{chunk_buf, sizeof(chunk_buf)};
    duetos::crypto::ScopeWipe wipe_line{line_buf, sizeof(line_buf)};
    duetos::crypto::ScopeWipe wipe_payload{payload, sizeof(payload)};
    u32 plen = 0;
    u8 type = 0;
    u8 chan = 0;
    while (stop_requested == nullptr || !*stop_requested)
    {
        if (!RecvFrame(t, s, &type, &chan, payload, &plen))
            return false;

        if (type == kDrshFramePing && (chan == channel_id || chan == kDrshChannelControl))
        {
            if (!SendFrame(t, s, kDrshFramePong, kDrshChannelControl, nullptr, 0))
                return false;
            continue;
        }
        if (chan != channel_id)
        {
            // Out-of-channel frames at this point are a protocol
            // violation; drop the link.
            return false;
        }
        if (type == kDrshFrameChannelClose)
        {
            KLOG_INFO("net/drsh", "shell channel: close requested by client");
            return true;
        }
        if (type != kDrshFrameChannelData)
        {
            // Unknown frame type — drop the link, this client is
            // misbehaving and we'd rather be safe than guess.
            return false;
        }
        if (plen == 0)
        {
            // Empty data = bare Enter; re-prompt and continue.
            if (!SendShellPrompt(t, s, channel_id))
                return false;
            continue;
        }
        if (plen >= sizeof(line_buf))
        {
            // Oversize line — refuse cleanly rather than silently
            // truncate. A truncated command would execute the
            // wrong thing.
            duetos::crypto::VolatileZero(payload, sizeof(payload));
            const char msg[] = "drsh: line too long\n";
            if (!SendShellLine(t, s, channel_id, msg, sizeof(msg) - 1))
                return false;
            if (!SendShellPrompt(t, s, channel_id))
                return false;
            continue;
        }

        // Copy payload to a null-terminated mutable buffer for
        // Dispatch (which writes into the line). Strip a trailing
        // CR / LF if the client included them.
        u32 nlen = plen;
        while (nlen > 0 && (payload[nlen - 1] == '\r' || payload[nlen - 1] == '\n'))
            --nlen;
        for (u32 i = 0; i < nlen; ++i)
            line_buf[i] = static_cast<char>(payload[i]);
        line_buf[nlen] = '\0';

        // Special-case "exit" / "quit" — close the channel without
        // letting the kernel shell take down the local session.
        if ((nlen == 4 && line_buf[0] == 'e' && line_buf[1] == 'x' && line_buf[2] == 'i' && line_buf[3] == 't') ||
            (nlen == 4 && line_buf[0] == 'q' && line_buf[1] == 'u' && line_buf[2] == 'i' && line_buf[3] == 't'))
        {
            const char msg[] = "drsh: goodbye\n";
            (void)SendShellLine(t, s, channel_id, msg, sizeof(msg) - 1);
            (void)SendFrame(t, s, kDrshFrameChannelClose, channel_id, nullptr, 0);
            return true;
        }

        // Run the line under output capture; flush to client.
        // Capture is per task, so only this task's output reaches the
        // remote client; a local command running meanwhile stays local.
        // No free capture slot: refuse rather than run uncaptured.
        // The line is bound to this task as Remote input for as long as it
        // runs, so channel-sensitive commands (login / su open a Remote
        // session; unlock --auth-store refuses) see where it was typed. No
        // free binding: refuse rather than run it as local input.
        chunk_len = 0;
        bool stoppable = true;
        const u64 task_id = duetos::sched::CurrentTaskId();
        const bool bound = duetos::core::AuthTaskChannelBind(task_id, duetos::core::AuthChannel::Remote);
        bool captured = false;
        if (bound)
        {
            captured = duetos::drivers::video::ConsoleBeginCapture(chunk_buf, kShellChunkBytes, &chunk_len);
            if (captured)
            {
                RemoteStop remote{stop_requested, &t, &s, 0, channel_id};
                const duetos::core::shell::internal::DispatchStopHook stop(&RemoteStopRequested, &remote);
                stoppable = stop.Installed();
                if (stoppable)
                {
                    duetos::core::shell::internal::Dispatch(line_buf);
                }
            }
            duetos::drivers::video::ConsoleEndCapture();
            duetos::core::AuthTaskChannelUnbind(task_id);
        }
        // The line has run: drop it and the frame it came from now.
        duetos::crypto::VolatileZero(line_buf, sizeof(line_buf));
        duetos::crypto::VolatileZero(payload, sizeof(payload));
        if (!captured)
        {
            const char busy[] = "drsh: console capture busy, command not run\n";
            if (!SendShellLine(t, s, channel_id, busy, sizeof(busy) - 1))
                return false;
        }
        if (!stoppable)
        {
            const char full[] = "drsh: too many shell sessions, command not run\n";
            if (!SendShellLine(t, s, channel_id, full, sizeof(full) - 1))
                return false;
        }
        if (!FlushCapturedOutput(t, s, channel_id, chunk_buf, &chunk_len))
            return false;
        if (!SendShellPrompt(t, s, channel_id))
            return false;
    }
    return false;
}

} // namespace duetos::net::drsh::internal
