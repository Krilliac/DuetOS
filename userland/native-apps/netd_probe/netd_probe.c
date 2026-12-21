/*
 * DuetOS — netd_probe, v0.
 *
 * A oneshot client that proves the resident `netd` daemon actually
 * SERVES traffic — not just that it reached listen(). It runs as a
 * Never service right after netd in the manifest: connect to
 * 127.0.0.1:7777 (the loopback short-circuit pairs this with netd's
 * wildcard 0.0.0.0 listener — the kernel matches loopback listeners by
 * port, not address), read netd's banner, send a token, and assert the
 * echo comes back byte-for-byte. Emits a single grep-able PASS/FAIL.
 *
 * This is the cross-process half of the netd story: net_loopback_smoke
 * proves the socket *mechanics* in one process; this proves a separate
 * process can connect to the resident daemon and round-trip data
 * through it — exercising connect() + the loopback accept pairing +
 * netd's accept/echo loop end to end.
 *
 * Starvation check: before the round-trip client connects, the probe
 * opens a second connection and leaves it silent. netd must serve the
 * round-trip client anyway (it multiplexes clients and times idle ones
 * out). The v0 daemon served one client at a time and blocked in recv()
 * on the silent one forever; every wait below is a bounded readiness
 * poll, so that regression prints a FAIL line instead of hanging.
 *
 * Further checks, in order:
 *   - Half-close: the round-trip client sends a second token and then
 *     shuts down its write side; the echo must still arrive before EOF.
 *     (Loopback signals the FIN as FD_READ/EOF; the wire-TCP FD_CLOSE
 *     variant of the same shape is pinned by the hosted policy test
 *     tests/host/test_netd_serve_policy_w3s_e6.cpp.)
 *   - Idle timeout: after the PASS line, the probe drains the silent
 *     client's banner and waits for netd to close it (about 30 s after
 *     connect). That verdict prints its own PASS/FAIL line later, so the
 *     main PASS line is not delayed by the timeout.
 *
 * Not checked here: netd's fifth-connection rejection. Each loopback
 * connection takes two kernel pipes charged to the connecting process,
 * and the per-process pipe quota (kernel/ipc/pipe_pool.h
 * kPipePoolPerOwnerCap = 8) stops one process at four concurrent
 * loopback connections, so this probe cannot open a fifth. The slot-cap
 * decision is pinned by tests/host/test_netd_serve_policy_w3s_e6.cpp.
 *
 * Race handling: netd binds/listens asynchronously after the service
 * manager spawns it, so the first connect() may land before the
 * listener exists, and a loopback connect is refused while an earlier
 * one is still waiting to be accepted. We retry with a short sleep
 * (duet_sleep_ms) up to a bounded budget rather than racing either.
 */

#include "duet/socket.h"
#include "duet/syscall.h"
#include "stdio.h"

#define PROBE_PORT 7777
#define PROBE_NB_ACCEPT_PORT 7781
#define PROBE_TOKEN "PROBE-PING"
#define PROBE_TOKEN_LEN 10
#define CONNECT_TRIES 50
#define CONNECT_RETRY_MS 100
#define READ_WAIT_TRIES 50
#define READ_WAIT_MS 100
#define PROBE_TOKEN2 "PROBE-HALF"
#define PROBE_TOKEN2_LEN 10
#define IDLE_CLOSE_TRIES 90 /* x IDLE_CLOSE_MS = 45 s, past netd's 30 s idle timeout */
#define IDLE_CLOSE_MS 500

/* FD_* bits from kernel/net/socket.cpp SocketPollEvents (queried via
 * DUET_SOCKOP_POLL_EVENTS from duet/syscall.h). */
#define PROBE_FD_READ 0x01u
#define PROBE_FD_CLOSE 0x20u
#define PROBE_SHUT_WR 1 /* SYS_SOCKET_OP SHUTDOWN `how`: kernel SocketShutdown */

/* Minimal fixed-length compare (no libc memcmp dependency). */
static int bytes_equal(const char* a, const char* b, long n)
{
    for (long i = 0; i < n; ++i)
        if (a[i] != b[i])
            return 0;
    return 1;
}

/* Connect a fresh socket to netd, retrying within the budget. A connect
 * that fails can leave the socket in a half-state, so each attempt uses a
 * new one. Returns the socket, or -1 when the budget runs out. */
static int connect_with_retry(const struct duet_sockaddr_in* dst)
{
    for (int i = 0; i < CONNECT_TRIES; ++i)
    {
        const int s = duet_socket(DUET_AF_INET, DUET_SOCK_STREAM);
        if (s < 0)
            return -1;
        if (duet_connect(s, dst, (int)sizeof(*dst)) == 0)
            return s;
        duet_sock_close(s);
        duet_sleep_ms(CONNECT_RETRY_MS);
    }
    return -1;
}

/* Wait until a recv() on `s` will not block (data or EOF pending), polling
 * every `ms` for at most `tries` rounds. Returns 1 when ready, 0 when the
 * budget runs out. */
static int wait_readable_for(int s, int tries, unsigned long ms)
{
    for (int i = 0; i < tries; ++i)
    {
        const long ev = duet_socket_op(DUET_SOCKOP_POLL_EVENTS, s, 0, 0, 0, 0);
        if (ev > 0 && ((unsigned long)ev & (PROBE_FD_READ | PROBE_FD_CLOSE)) != 0)
            return 1;
        duet_sleep_ms(ms);
    }
    return 0;
}

static int wait_readable(int s)
{
    return wait_readable_for(s, READ_WAIT_TRIES, READ_WAIT_MS);
}

/* Read until `len` bytes arrived or the peer stops sending. Returns the
 * byte count. */
static long read_exact(int s, char* buf, long len)
{
    long got = 0;
    while (got < len)
    {
        if (!wait_readable(s))
            break;
        const long n = duet_recv(s, buf + got, len - got);
        if (n <= 0)
            break;
        got += n;
    }
    return got;
}

static int fail(int idle, int s, const char* msg, int code)
{
    puts_str(msg);
    if (s >= 0)
        duet_sock_close(s);
    if (idle >= 0)
        duet_sock_close(idle);
    return code;
}

/* Exercise kSockOpAcceptFlags (DUET_SOCK_ACCEPT_NONBLOCK) directly on a
 * loopback listener: unknown flag bits -> -EINVAL, empty listener -> -EAGAIN,
 * queued loopback connect -> accepted sock >= 0, drained listener -> -EAGAIN.
 * Runs after `s` closes and before the 30 s idle-timeout wait so total live
 * loopback pipes stay at <= 4 (well under kPipePoolPerOwnerCap = 8). */
static int ProbeNonblockingAccept(void)
{
    const int ls = duet_socket(DUET_AF_INET, DUET_SOCK_STREAM);
    if (ls < 0)
    {
        puts_str("[netd-probe] FAIL nonblocking-accept (socket)\n");
        return 20;
    }

    struct duet_sockaddr_in la;
    duet_sockaddr_in_loopback(&la, PROBE_NB_ACCEPT_PORT);
    if (duet_bind(ls, &la, (int)sizeof(la)) != 0 || duet_listen(ls, 2) != 0)
    {
        puts_str("[netd-probe] FAIL nonblocking-accept (bind/listen)\n");
        duet_sock_close(ls);
        return 21;
    }

    if (duet_socket_op(DUET_SOCKOP_ACCEPT_FLAGS, ls, 0, 0, 0x2, 0) != -DUET_EINVAL)
    {
        puts_str("[netd-probe] FAIL nonblocking-accept (unknown flags accepted)\n");
        duet_sock_close(ls);
        return 22;
    }

    if (duet_accept_nb(ls, 0, 0) != -DUET_EAGAIN)
    {
        puts_str("[netd-probe] FAIL nonblocking-accept (empty listener did not return EAGAIN)\n");
        duet_sock_close(ls);
        return 23;
    }

    const int cli = duet_socket(DUET_AF_INET, DUET_SOCK_STREAM);
    if (cli < 0 || duet_connect(cli, &la, (int)sizeof(la)) != 0)
    {
        puts_str("[netd-probe] FAIL nonblocking-accept (loopback connect)\n");
        if (cli >= 0)
            duet_sock_close(cli);
        duet_sock_close(ls);
        return 24;
    }

    const int acc = duet_accept_nb(ls, 0, 0);
    if (acc < 0)
    {
        puts_str("[netd-probe] FAIL nonblocking-accept (queued peer not accepted)\n");
        duet_sock_close(cli);
        duet_sock_close(ls);
        return 25;
    }

    const int again = duet_accept_nb(ls, 0, 0);
    duet_sock_close(acc);
    duet_sock_close(cli);
    duet_sock_close(ls);
    if (again != -DUET_EAGAIN)
    {
        puts_str("[netd-probe] FAIL nonblocking-accept (drained listener did not return EAGAIN)\n");
        return 26;
    }

    puts_str("[netd-probe] PASS (nonblocking-accept)\n");
    return 0;
}

int main(void)
{
    struct duet_sockaddr_in dst;
    duet_sockaddr_in_loopback(&dst, PROBE_PORT);

    /* The silent client: connected first, never written to, and not read
     * until the idle-timeout check at the end. */
    const int idle = connect_with_retry(&dst);
    if (idle < 0)
        return fail(-1, -1, "[netd-probe] FAIL connect (netd never came up)\n", 3);

    const int s = connect_with_retry(&dst);
    if (s < 0)
        return fail(idle, -1, "[netd-probe] FAIL connect (second client)\n", 3);

    /* netd sends a banner on accept; drain it first. */
    char buf[256];
    if (!wait_readable(s))
        return fail(idle, s, "[netd-probe] FAIL second client starved behind an idle client\n", 7);
    const long banner = duet_recv(s, buf, (long)sizeof(buf));
    if (banner <= 0)
        return fail(idle, s, "[netd-probe] FAIL no banner\n", 4);

    /* Send the token and read it back. */
    if (duet_send(s, PROBE_TOKEN, PROBE_TOKEN_LEN) != PROBE_TOKEN_LEN)
        return fail(idle, s, "[netd-probe] FAIL send\n", 5);

    const long got = read_exact(s, buf, PROBE_TOKEN_LEN);
    if (got != PROBE_TOKEN_LEN || !bytes_equal(buf, PROBE_TOKEN, PROBE_TOKEN_LEN))
        return fail(idle, s, "[netd-probe] FAIL echo mismatch\n", 6);

    /* Half-close: the echo of data sent just before our FIN must arrive. */
    if (duet_send(s, PROBE_TOKEN2, PROBE_TOKEN2_LEN) != PROBE_TOKEN2_LEN ||
        duet_socket_op(DUET_SOCKOP_SHUTDOWN, s, PROBE_SHUT_WR, 0, 0, 0) != 0)
        return fail(idle, s, "[netd-probe] FAIL send-then-shutdown\n", 9);
    const long got2 = read_exact(s, buf, PROBE_TOKEN2_LEN);
    if (got2 != PROBE_TOKEN2_LEN || !bytes_equal(buf, PROBE_TOKEN2, PROBE_TOKEN2_LEN))
        return fail(idle, s, "[netd-probe] FAIL echo lost after half-close\n", 10);

    puts_str("[netd-probe] PASS (banner + echo round-trip)\n");
    duet_sock_close(s);

    const int nb_rc = ProbeNonblockingAccept();
    if (nb_rc != 0)
    {
        duet_sock_close(idle);
        return nb_rc;
    }

    /* Idle timeout: drain the silent client's banner, then netd must close
     * it on its own (recv returns EOF) within the budget. */
    if (!wait_readable(idle) || duet_recv(idle, buf, (long)sizeof(buf)) <= 0)
        return fail(idle, -1, "[netd-probe] FAIL silent client got no banner\n", 11);
    if (!wait_readable_for(idle, IDLE_CLOSE_TRIES, IDLE_CLOSE_MS) || duet_recv(idle, buf, (long)sizeof(buf)) > 0)
        return fail(idle, -1, "[netd-probe] FAIL silent client not closed by the idle timeout\n", 12);
    puts_str("[netd-probe] PASS (idle client closed by timeout)\n");
    duet_sock_close(idle);
    return 0;
}
