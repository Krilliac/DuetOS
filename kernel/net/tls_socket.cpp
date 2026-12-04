/*
 * DuetOS — TLS-over-transport driver + in-memory loopback self-test.
 *
 * See tls_socket.h for the surface contract. This TU is the I/O loop
 * that turns kernel/net/tls.h's pure-functional state machine into a
 * working HTTPS byte pipe, plus a boot self-test that proves the loop
 * by handshaking against a loopback "server" built from the same
 * tls.h primitives and round-tripping one app-data record each way.
 *
 * No crypto is reimplemented here — every cipher / PRF / RSA step is
 * a call into tls.h or the crypto modules. The only "server" crypto in the
 * self-test is an RSA private-key ModExp to recover the PMS, which is
 * the one operation a real server does that the client half doesn't.
 */

#include "net/tls_socket.h"

#include "arch/x86_64/serial.h"
#include "crypto/bigint.h"
#include "crypto/rsa.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "crypto/x25519.h"
#include "crypto/x509.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "net/socket.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "util/random.h"

namespace duetos::net::tls
{

namespace
{

// Process-wide cert verifier. nullptr -> fail-closed default.
constinit sync::SpinLock g_cert_verify_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
CertVerifyFn g_cert_verify_fn = nullptr;
void* g_cert_verify_ctx = nullptr;

// Largest TLS record / flight we buffer in one read pass. A server's
// first flight (ServerHello + Certificate + ServerHelloDone) with a
// single leaf cert fits comfortably.
constexpr u32 kRecordBufBytes = 8192;

// Per-call random byte for PKCS#1 padding (must be non-zero). Mirrors
// the wrapper tls.cpp's own callers use over the kernel CSPRNG.
u8 RandomNonzeroByte()
{
    for (;;)
    {
        const u8 b = static_cast<u8>(core::RandomU64() & 0xFF);
        if (b != 0)
            return b;
    }
}

// The server's Certificate message lists the leaf followed by zero or
// more intermediates, all in wire order. We hand the verifier the leaf
// plus up to this many intermediates; net::x509::Verify only consults
// the first usable one (depth-2 cap), but we forward what the server
// sent so the builder can search. Sized to match
// net::x509::kMaxChainCerts without depending on that header.
constexpr u32 kMaxIntermediates = 8;

// Parsed server certificate chain: the leaf plus the intermediate DER
// slices that followed it in the Certificate message. All pointers
// alias into the caller's handshake buffer — valid only while that
// buffer is live.
struct ServerChain
{
    const u8* leaf;
    u32 leaf_len;
    const u8* inter[kMaxIntermediates];
    u32 inter_len[kMaxIntermediates];
    u32 inter_count;
};

// Walk one Certificate-message body (3-byte list_len, then a run of
// [3-byte cert_len || cert_der] entries) and split out the leaf and
// the trailing intermediates. Mirrors the wire format the Rust
// TlsParseCertificateLeaf validates for the leaf, extended to the
// remaining entries. Every length is bounds-checked against the body
// and fails CLOSED (returns false) on any inconsistency — this body is
// attacker-controlled. Returns true with `out` populated on success.
bool ParseCertificateChain(const u8* body, u32 len, ServerChain* out)
{
    if (body == nullptr || out == nullptr || len < 6)
        return false;
    auto u24 = [](const u8* p) -> u32
    { return (static_cast<u32>(p[0]) << 16) | (static_cast<u32>(p[1]) << 8) | static_cast<u32>(p[2]); };

    const u32 list_len = u24(body);
    if (list_len < 3 || 3u + list_len != len)
        return false;

    out->leaf = nullptr;
    out->leaf_len = 0;
    out->inter_count = 0;

    u32 off = 3; // skip the 3-byte list length
    const u32 list_end = 3 + list_len;
    bool have_leaf = false;
    while (off + 3 <= list_end)
    {
        const u32 cert_len = u24(body + off);
        off += 3;
        if (cert_len == 0 || off + cert_len > list_end)
            return false;
        const u8* cert = body + off;
        if (!have_leaf)
        {
            out->leaf = cert;
            out->leaf_len = cert_len;
            have_leaf = true;
        }
        else if (out->inter_count < kMaxIntermediates)
        {
            out->inter[out->inter_count] = cert;
            out->inter_len[out->inter_count] = cert_len;
            ++out->inter_count;
        }
        // else: more intermediates than we forward — silently drop the
        // overflow; the depth-2 verifier never needs them.
        off += cert_len;
    }
    return have_leaf && off == list_end;
}

// Run the installed verifier (or fail closed when none is installed) over
// the parsed server chain. Snapshot (fn, ctx) under g_cert_verify_lock so
// concurrent TlsSocketSetVerifier calls cannot tear the pair; invoke fn
// unlocked because X.509 signature verification is heavy.
bool RunCertVerifier(const ServerChain* chain, const char* hostname)
{
    CertVerifyFn fn = nullptr;
    void* ctx = nullptr;
    {
        sync::SpinLockGuard guard(g_cert_verify_lock);
        fn = g_cert_verify_fn;
        ctx = g_cert_verify_ctx;
    }
    if (fn != nullptr)
    {
        const u8* leaf = (chain != nullptr) ? chain->leaf : nullptr;
        const u32 leaf_len = (chain != nullptr) ? chain->leaf_len : 0;
        const u8* const* inter = (chain != nullptr && chain->inter_count > 0) ? chain->inter : nullptr;
        const u32* inter_len = (chain != nullptr && chain->inter_count > 0) ? chain->inter_len : nullptr;
        const u32 inter_count = (chain != nullptr) ? chain->inter_count : 0;
        return fn(leaf, leaf_len, inter, inter_len, inter_count, hostname, ctx);
    }

    // No cert verifier installed: FAIL CLOSED. A TLS caller that never
    // installed a verifier (via TlsSocketSetVerifier) must not silently
    // accept an unauthenticated chain — that's a MITM. This matches the
    // fail-closed philosophy of the verifier itself (net/x509_verify):
    // an unverifiable peer is refused, not waved through. Real callers
    // install net::x509::Verify (the browser does so before its first
    // HTTPS; see apps/browser.cpp::InstallTlsVerifierOnce); a caller
    // that legitimately wants no authentication (e.g. a self-signed
    // loopback test) must install an explicit accept-any verifier and
    // own that decision.
    KLOG_WARN("net/tls-sock", "no cert verifier installed — refusing server chain (fail-closed)");
    return false;
}

struct HandshakeVerifyCtx
{
    bool ran;
    bool accepted;
};

// Synchronously invoked from tls.cpp::DispatchServerHandshake on the exact
// reassembled Certificate message body whose leaf RSA key is about to be
// committed to Connection::server_rsa.
bool VerifyCertificateBody(const u8* cert_body, u32 cert_body_len, const char* hostname, void* ctx)
{
    auto* vctx = static_cast<HandshakeVerifyCtx*>(ctx);
    if (vctx == nullptr || vctx->ran)
        return false; // never allow verifying twice on the same handshake
    vctx->ran = true;
    ServerChain chain{};
    if (!ParseCertificateChain(cert_body, cert_body_len, &chain))
        return false;
    const bool ok = RunCertVerifier(&chain, hostname);
    vctx->accepted = ok;
    return ok;
}

// TLS 1.3 flavour: tls13.cpp has already parsed the (encrypted) Certificate
// message through the Rust parser and hands over the leaf + intermediates.
bool VerifyCertificateChain13(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                              u32 chain_count, const char* hostname, void* ctx)
{
    auto* vctx = static_cast<HandshakeVerifyCtx*>(ctx);
    if (vctx == nullptr || vctx->ran)
        return false; // never allow verifying twice on the same handshake
    vctx->ran = true;
    if (leaf_der == nullptr || leaf_len == 0 || chain_count > kMaxIntermediates)
        return false;
    ServerChain chain{};
    chain.leaf = leaf_der;
    chain.leaf_len = leaf_len;
    chain.inter_count = chain_count;
    for (u32 i = 0; i < chain_count; ++i)
    {
        chain.inter[i] = chain_ders[i];
        chain.inter_len[i] = chain_lens[i];
    }
    const bool ok = RunCertVerifier(&chain, hostname);
    vctx->accepted = ok;
    return ok;
}

// Read exactly one complete TLS record off the transport into `rec`.
// Returns the total record length (>0), 0 on orderly EOF at a record
// boundary (0 bytes read), or <0 on transport error / truncated record.
i64 ReadOneRecord(const TlsTransport& t, u8* rec, u32 cap)
{
    if (cap < 5)
        return -1;
    u32 got = 0;
    while (got < 5)
    {
        const i64 n = t.read(t.ctx, rec + got, 5 - got);
        if (n == 0)
            return (got == 0) ? 0 : -1;
        if (n < 0)
            return -1;
        got += static_cast<u32>(n);
    }
    const u32 payload_len = (static_cast<u32>(rec[3]) << 8) | rec[4];
    const u32 total = 5 + payload_len;
    if (total > cap)
        return -1;
    while (got < total)
    {
        const i64 n = t.read(t.ctx, rec + got, total - got);
        if (n <= 0)
            return -1; // EOF mid-payload is a truncated record, never clean EOF
        got += static_cast<u32>(n);
    }
    return static_cast<i64>(total);
}

// Fill `dst[0..n)` from the kernel CSPRNG.
void FillRandomBytes(u8* dst, u32 n)
{
    u32 i = 0;
    while (i < n)
    {
        u64 r = core::RandomU64();
        for (u32 b = 0; b < 8 && i < n; ++b, ++i)
        {
            dst[i] = static_cast<u8>(r & 0xFF);
            r >>= 8;
        }
    }
}

// Everything one handshake needs, off the stack: the TLS 1.3 client context
// (~24 KiB), a record-sized inbound buffer (a TLS 1.3 server flight is
// commonly ONE record of up to 16 KiB + 256), a small reassembly buffer for
// an initial fragmented ServerHello, and the outbound buffer.
struct HandshakeScratch
{
    Tls13Client c13;
    u8 in[kTls13RecordMax];
    u8 sh_reasm[1024];
    u8 out[kRecordBufBytes];
};

// Mark the handshake failed the way the TLS 1.2 state machine does, and
// scrub every secret held in `s` (TLS 1.2 pre-master/master/keys and TLS 1.3
// traffic secrets/keys) so no failure path can leak key material.
bool HandshakeFail(TlsSocketState* s, const char* why)
{
    s->conn.state = State::Failed;
    if (why != nullptr)
        s->conn.err = why;
    s->version = 0;
    ConnectionWipeSecrets(&s->conn);
    Tls13SessionWipe(&s->t13);
    return false;
}

} // namespace

void TlsSocketSetVerifier(CertVerifyFn fn, void* ctx)
{
    sync::SpinLockGuard guard(g_cert_verify_lock);
    g_cert_verify_fn = fn;
    g_cert_verify_ctx = ctx;
}

void TlsSocketClose(TlsSocketState* s)
{
    if (s == nullptr)
        return;
    // Mark Failed so a stale state can't be reused for app data. The
    // transport (socket) lifetime is the caller's.
    s->conn.state = State::Failed;
    s->conn.err = "closed by TlsSocketClose";
    s->version = 0;
    // Scrub every traffic secret / key — TLS 1.2 (master secret, write
    // keys, IV salts) and TLS 1.3 (traffic secrets, keys, IVs).
    ConnectionWipeSecrets(&s->conn);
    Tls13SessionWipe(&s->t13);
}

bool TlsSocketHandshake(TlsSocketState* s, const TlsTransport& transport, const char* hostname,
                        const u8 client_random[kClientRandomBytes], const u8 pms[kPreMasterSecretBytes])
{
    u8 x25519_private[kTls13X25519Bytes];
    u8 session_id[kTls13MaxSessionIdBytes];
    FillRandomBytes(x25519_private, sizeof(x25519_private));
    FillRandomBytes(session_id, sizeof(session_id));
    const bool ok = TlsSocketHandshakeWithKeys(s, transport, hostname, client_random, pms, x25519_private, session_id);
    crypto::VolatileZero(x25519_private, sizeof(x25519_private));
    return ok;
}

bool TlsSocketHandshakeWithKeys(TlsSocketState* s, const TlsTransport& transport, const char* hostname,
                                const u8 client_random[kClientRandomBytes], const u8 pms[kPreMasterSecretBytes],
                                const u8 x25519_private[kTls13X25519Bytes],
                                const u8 session_id[kTls13MaxSessionIdBytes])
{
    if (s == nullptr || transport.read == nullptr || transport.write == nullptr || client_random == nullptr ||
        pms == nullptr || x25519_private == nullptr || session_id == nullptr)
        return false;

    s->transport = transport;
    s->version = 0;
    Tls13SessionWipe(&s->t13);
    s->hostname[0] = '\0';
    if (hostname != nullptr)
    {
        u32 i = 0;
        while (hostname[i] != '\0' && i + 1 < sizeof(s->hostname))
        {
            s->hostname[i] = hostname[i];
            ++i;
        }
        s->hostname[i] = '\0';
    }

    // The handshake buffers (TLS 1.3 client context + one max-size inbound
    // record + the outbound flight) live on the heap, not the stack.
    // TlsSocketHandshake sits at the head of the deep handshake -> x509 ->
    // ASN.1 -> RSA/EC verify chain; keeping ~50 KiB off the 128 KiB
    // scheduler-thread stack (`kKernelStackUsableBytes`) leaves generous
    // headroom for X.509/RSA/ECDSA verification. The local guard frees (and
    // wipes the TLS 1.3 secrets) on EVERY exit path — this function has many
    // early returns.
    auto* scratch = static_cast<HandshakeScratch*>(mm::KMalloc(sizeof(HandshakeScratch)));
    if (scratch == nullptr)
    {
        KLOG_WARN("net/tls-sock", "handshake: scratch alloc failed");
        return HandshakeFail(s, "scratch alloc failed");
    }
    struct ScratchGuard
    {
        HandshakeScratch* p;
        Connection* conn;
        ~ScratchGuard()
        {
            if (conn != nullptr)
            {
                conn->cert_verify_cb = nullptr;
                conn->cert_verify_ctx = nullptr;
            }
            Tls13ClientWipe(&p->c13);
            mm::KFree(p);
        }
    } scratch_guard{scratch, &s->conn};
    Tls13Client* const c13 = &scratch->c13;
    u8* const out = scratch->out;
    u8* const in = scratch->in;

    // 1. ClientHello offering TLS 1.3 + TLS 1.2 (SNI = hostname). The same
    //    handshake message seeds BOTH state machines' transcripts, so
    //    whichever one the server picks hashes the exact bytes on the wire.
    HandshakeVerifyCtx verify_ctx{false, false};
    const u32 ch_msg_len = Tls13ClientStart(c13, client_random, session_id, kTls13MaxSessionIdBytes, x25519_private,
                                            s->hostname, VerifyCertificateChain13, &verify_ctx, in, kRecordBufBytes);
    if (ch_msg_len == 0)
    {
        KLOG_WARN("net/tls-sock", "handshake: ClientHello build failed");
        return HandshakeFail(s, "ClientHello build failed");
    }
    const u32 ch_len =
        ConnectionStartWithClientHello(&s->conn, client_random, pms, s->hostname, in, ch_msg_len, out, kRecordBufBytes);
    if (ch_len == 0)
    {
        KLOG_WARN("net/tls-sock", "handshake: ClientHello record build failed");
        return HandshakeFail(s, "ClientHello record build failed");
    }
    ConnectionSetEcdheKey(&s->conn, x25519_private);
    s->conn.cert_verify_cb = VerifyCertificateBody;
    s->conn.cert_verify_ctx = &verify_ctx;
    if (transport.write(transport.ctx, out, ch_len) != static_cast<i64>(ch_len))
    {
        KLOG_WARN("net/tls-sock", "handshake: ClientHello write failed");
        return HandshakeFail(s, "ClientHello write failed");
    }

    // 2. Read the server's first record (plus any continuation records if the
    //    initial ServerHello is fragmented across TLS records) and decide the
    //    protocol version before dispatching.
    const i64 first = ReadOneRecord(transport, in, kTls13RecordMax);
    if (first <= 0)
    {
        KLOG_WARN("net/tls-sock", "handshake: transport EOF/error mid-handshake");
        return HandshakeFail(s, "transport EOF/error mid-handshake");
    }
    u32 initial_in_len = static_cast<u32>(first);
    bool is_tls13 = false;
    {
        RecordView rv{};
        if (!TlsPeekRecord(in, initial_in_len, &rv) || rv.type != kContentHandshake)
        {
            KLOG_WARN("net/tls-sock", "handshake: expected handshake record from server");
            return HandshakeFail(s, "expected handshake record from server");
        }
        const u8* sh_msg = nullptr;
        u32 sh_msg_len = 0;
        u32 sh_reasm_len = 0;
        bool fragmented_sh = false;
        HandshakeView hv{};
        if (TlsPeekHandshake(rv.payload, rv.length, &hv))
        {
            sh_msg = rv.payload;
            sh_msg_len = 4u + hv.length;
            sh_reasm_len = rv.length;
        }
        else
        {
            // Fragmented first handshake message: reassemble into scratch->sh_reasm
            // while keeping the raw wire records intact in `in[0..initial_in_len)`
            // in case the server negotiated TLS 1.2.
            fragmented_sh = true;
            u8* const sh_reasm = scratch->sh_reasm;
            if (rv.length == 0 || rv.length > sizeof(scratch->sh_reasm))
                return HandshakeFail(s, "malformed fragmented ServerHello");
            for (u32 i = 0; i < rv.length; ++i)
                sh_reasm[i] = rv.payload[i];
            sh_reasm_len = rv.length;
            u32 frag_guard = 0;
            for (;;)
            {
                if (sh_reasm_len >= 4)
                {
                    const u32 need = 4u + ((static_cast<u32>(sh_reasm[1]) << 16) |
                                           (static_cast<u32>(sh_reasm[2]) << 8) | sh_reasm[3]);
                    if (need > sizeof(scratch->sh_reasm))
                        return HandshakeFail(s, "ServerHello exceeds reassembly limit");
                    if (sh_reasm_len >= need)
                    {
                        sh_msg = sh_reasm;
                        sh_msg_len = need;
                        break;
                    }
                }
                if (++frag_guard > 16 || initial_in_len >= kRecordBufBytes)
                    return HandshakeFail(s, "fragmented ServerHello exceeded limit");
                const i64 next = ReadOneRecord(transport, in + initial_in_len, kRecordBufBytes - initial_in_len);
                if (next <= 0)
                    return HandshakeFail(s, "transport EOF/error mid-ServerHello");
                RecordView rv2{};
                if (!TlsPeekRecord(in + initial_in_len, static_cast<u32>(next), &rv2) ||
                    rv2.type != kContentHandshake || rv2.length == 0)
                    return HandshakeFail(s, "unexpected record mid-ServerHello");
                initial_in_len += static_cast<u32>(next);
                if (rv2.length > sizeof(scratch->sh_reasm) - sh_reasm_len)
                    return HandshakeFail(s, "ServerHello exceeds reassembly limit");
                for (u32 i = 0; i < rv2.length; ++i)
                    sh_reasm[sh_reasm_len + i] = rv2.payload[i];
                sh_reasm_len += rv2.length;
            }
        }

        if (sh_msg[0] != kHandshakeServerHello)
            return HandshakeFail(s, "expected ServerHello");
        Tls13ServerHello sh{};
        if (!Tls13ParseServerHello(sh_msg + 4, sh_msg_len - 4, &sh))
        {
            KLOG_WARN("net/tls-sock", "handshake: malformed ServerHello");
            return HandshakeFail(s, "malformed ServerHello");
        }
        if (sh.is_hrr)
        {
            KLOG_WARN("net/tls-sock", "handshake: HelloRetryRequest unsupported");
            return HandshakeFail(s, "HelloRetryRequest unsupported");
        }
        if (sh.selected_version == kVersionTls13)
        {
            // RFC 8446 §5.1: ServerHello precedes a key change and MUST align
            // with a record boundary (no trailing bytes in the final record).
            if (sh_reasm_len != sh_msg_len)
                return HandshakeFail(s, "ServerHello record carries trailing data");
            if (fragmented_sh)
            {
                const u32 wrapped = TlsWrapRecord(kContentHandshake, sh_msg, sh_msg_len, in, kTls13RecordMax);
                if (wrapped == 0)
                    return HandshakeFail(s, "ServerHello rewrap failed");
                initial_in_len = wrapped;
            }
            is_tls13 = true;
        }
        else if (Tls13HasDowngradeSentinel(sh.random))
        {
            KLOG_WARN("net/tls-sock", "handshake: TLS downgrade sentinel in ServerHello");
            return HandshakeFail(s, "downgrade sentinel in ServerHello");
        }
    }

    if (is_tls13)
    {
        // ---- TLS 1.3 ----
        u32 rec_len = initial_in_len;
        bool established = false;
        for (u32 guard = 0; guard < 64; ++guard)
        {
            u32 wrote = 0;
            const Tls13Result r = Tls13ClientFeedRecord(c13, in, rec_len, out, kRecordBufBytes, &wrote);
            if (r == Tls13Result::Failed)
            {
                KLOG_WARN("net/tls-sock", "handshake: TLS 1.3 state machine failed");
                if (c13->err != nullptr)
                {
                    arch::SerialWrite("[tls-sock] tls13: ");
                    arch::SerialWrite(c13->err);
                    arch::SerialWrite("\n");
                }
                return HandshakeFail(s, c13->err != nullptr ? c13->err : "TLS 1.3 handshake failed");
            }
            if (wrote > 0)
            {
                // Defense-in-depth: never transmit our Finished unless the
                // certificate verifier ran and accepted this exact chain.
                if (!verify_ctx.ran || !verify_ctx.accepted)
                {
                    KLOG_WARN("net/tls-sock",
                              "handshake: refusing to send Finished without accepted cert verification");
                    return HandshakeFail(s, "certificate not verified");
                }
                if (transport.write(transport.ctx, out, wrote) != static_cast<i64>(wrote))
                {
                    KLOG_WARN("net/tls-sock", "handshake: client flight write failed");
                    return HandshakeFail(s, "client flight write failed");
                }
            }
            if (r == Tls13Result::Established)
            {
                established = true;
                break;
            }
            const i64 n = ReadOneRecord(transport, in, kTls13RecordMax);
            if (n <= 0)
            {
                KLOG_WARN("net/tls-sock", "handshake: transport EOF/error mid-handshake");
                return HandshakeFail(s, "transport EOF/error mid-handshake");
            }
            rec_len = static_cast<u32>(n);
        }
        if (!established || !c13->session.active)
            return HandshakeFail(s, "TLS 1.3 handshake did not complete");
        s->t13 = c13->session;
        // The TLS 1.2 half of the connection is dead weight now: scrub it,
        // but flag Established so `ConnectionIsEstablished(&s->conn)` holds.
        ConnectionWipeSecrets(&s->conn);
        s->conn.state = State::Established;
        s->conn.err = nullptr;
        s->version = kVersionTls13;
        s->conn.cert_verify_cb = nullptr;
        s->conn.cert_verify_ctx = nullptr;
        return true;
    }

    // ---- TLS 1.2 (ECDHE-ECDSA / ECDHE-RSA / RSA) ----
    // The TLS 1.3 context is unused from here; scrub it immediately.
    Tls13ClientWipe(c13);

    // Drive the state machine: feed the buffered first record(s), then read a
    // flight, feed it, write what the connection emits, until Established or
    // Failed.
    u32 in_len = initial_in_len;
    bool pending = true; // `in` already holds the initial server record(s)
    u32 guard = 0;
    while (!ConnectionIsEstablished(&s->conn))
    {
        if (++guard > 64)
        {
            arch::SerialWrite("[tls-sock] DBG loop-guard state=");
            arch::SerialWriteHex(static_cast<u64>(s->conn.state));
            arch::SerialWrite(" in_len=");
            arch::SerialWriteHex(in_len);
            arch::SerialWrite("\n");
            return HandshakeFail(s, "handshake loop-guard exceeded");
        }
        if (s->conn.state == State::Failed)
        {
            KLOG_WARN("net/tls-sock", "handshake: connection entered Failed");
            return HandshakeFail(s, nullptr);
        }
        if (!pending)
        {
            if (in_len >= kRecordBufBytes)
            {
                KLOG_WARN("net/tls-sock", "handshake: server flight exceeds record buffer");
                return HandshakeFail(s, "server flight exceeds record buffer");
            }
            const i64 n = transport.read(transport.ctx, in + in_len, kRecordBufBytes - in_len);
            if (n <= 0)
            {
                KLOG_WARN("net/tls-sock", "handshake: transport EOF/error mid-handshake");
                return HandshakeFail(s, "transport EOF/error mid-handshake");
            }
            in_len += static_cast<u32>(n);
        }
        pending = false;

        const u32 wrote = ConnectionFeed(&s->conn, in, in_len, out, kRecordBufBytes, RandomNonzeroByte);
        if (s->conn.state == State::Failed)
        {
            KLOG_WARN("net/tls-sock", "handshake: ConnectionFeed -> Failed");
            if (s->conn.err != nullptr)
                arch::SerialWrite(s->conn.err);
            arch::SerialWrite("\n");
            return HandshakeFail(s, nullptr);
        }

        if (wrote > 0)
        {
            // Defense-in-depth: never transmit ClientKeyExchange unless our
            // synchronous certificate verifier ran and accepted the exact
            // server certificate used for PMS encryption.
            if (!verify_ctx.ran || !verify_ctx.accepted)
            {
                KLOG_WARN("net/tls-sock", "handshake: refusing to send CKE without accepted cert verification");
                return HandshakeFail(s, "refusing to send CKE without accepted cert verification");
            }
            if (transport.write(transport.ctx, out, wrote) != static_cast<i64>(wrote))
            {
                KLOG_WARN("net/tls-sock", "handshake: client flight write failed");
                return HandshakeFail(s, "client flight write failed");
            }
            // The emitted flight consumed the buffered server bytes;
            // reset for the next flight (server CCS + Finished).
            in_len = 0;
        }
    }
    s->conn.cert_verify_cb = nullptr;
    s->conn.cert_verify_ctx = nullptr;
    // The pre-master secret and ephemeral X25519 private key are spent once
    // the master secret exists.
    crypto::VolatileZero(s->conn.pre_master_secret, sizeof(s->conn.pre_master_secret));
    crypto::VolatileZero(s->conn.client_x25519_priv, sizeof(s->conn.client_x25519_priv));
    s->conn.client_x25519_priv_set = false;
    s->version = kVersionTls12;
    return true;
}

i64 TlsSocketSend(TlsSocketState* s, const u8* pt, u32 len)
{
    if (s == nullptr || pt == nullptr || !ConnectionIsEstablished(&s->conn))
        return -1;
    u8 rec[kRecordBufBytes];
    crypto::ScopeWipe wipe_rec{rec, sizeof(rec)};
    if (s->version == kVersionTls13)
    {
        if (!s->t13.active)
            return -1;
        // Chunk plaintext larger than one stack-staged record (8170 B max
        // plaintext inside an 8192 B record buffer: 5 hdr + 1 type + 16 tag).
        constexpr u32 kMaxChunk13 = kRecordBufBytes - 5u - 1u - kTls13TagBytes;
        u32 sent = 0;
        do
        {
            const u32 rem = len - sent;
            const u32 chunk = rem > kMaxChunk13 ? kMaxChunk13 : rem;
            const u32 rec_len13 =
                Tls13EncryptRecord(&s->t13.write, kContentApplicationData, pt + sent, chunk, rec, sizeof(rec));
            if (rec_len13 == 0)
                return -1;
            if (s->transport.write(s->transport.ctx, rec, rec_len13) != static_cast<i64>(rec_len13))
                return -1;
            sent += chunk;
        } while (sent < len);
        return static_cast<i64>(len);
    }
    const u32 rec_len = ConnectionEncryptApp(&s->conn, pt, len, rec, sizeof(rec));
    if (rec_len == 0)
        return -1;
    if (s->transport.write(s->transport.ctx, rec, rec_len) != static_cast<i64>(rec_len))
        return -1;
    return static_cast<i64>(len);
}

namespace
{

// A fatal TLS 1.3 record-layer / protocol error on an established
// connection: scrub the keys (and any buffered plaintext) and refuse all
// further traffic.
i64 Fail13(TlsSocketState* s, const char* why)
{
    s->conn.state = State::Failed;
    s->conn.err = why;
    Tls13SessionWipe(&s->t13);
    ConnectionWipeSecrets(&s->conn);
    s->conn.server_flight_consumed = 0;
    s->version = 0;
    return -1;
}

// TLS 1.3 stream semantics: a record's plaintext (up to 16 KiB) may exceed the
// caller's buffer. The unread tail is parked in `conn.hs_reasm` — the TLS 1.2
// handshake reassembly buffer, dead weight once a TLS 1.3 handshake finishes,
// and exactly kTls13MaxPlaintext bytes — with `conn.hs_reasm_len` as the
// buffered length and `conn.server_flight_consumed` as the read offset.
static_assert(Connection::kHsReasmMax >= kTls13MaxPlaintext, "pending-plaintext buffer must hold one record");

u32 PendingBytes13(const TlsSocketState* s)
{
    return s->conn.hs_reasm_len - s->conn.server_flight_consumed;
}

// Copy up to `cap` buffered plaintext bytes into `buf`.
u32 TakePending13(TlsSocketState* s, u8* buf, u32 cap)
{
    const u32 avail = PendingBytes13(s);
    const u32 n = avail < cap ? avail : cap;
    for (u32 i = 0; i < n; ++i)
        buf[i] = s->conn.hs_reasm[s->conn.server_flight_consumed + i];
    s->conn.server_flight_consumed += n;
    if (s->conn.server_flight_consumed == s->conn.hs_reasm_len)
    {
        crypto::VolatileZero(s->conn.hs_reasm, s->conn.hs_reasm_len); // plaintext: scrub as soon as drained
        s->conn.hs_reasm_len = 0;
        s->conn.server_flight_consumed = 0;
    }
    return n;
}

// Handle the post-handshake handshake messages inside one decrypted
// handshake-type record (RFC 8446 §4.6). NewSessionTicket is ignored (no
// resumption); KeyUpdate rotates the receive keys and, when the peer asks,
// ours too. Anything else is a protocol error. Returns false on error.
bool HandlePostHandshake13(TlsSocketState* s, const u8* msgs, u32 len)
{
    // RFC 8446 §5.1: zero-length Handshake fragments MUST NOT be sent.
    if (len == 0)
        return false;
    u32 off = 0;
    while (off < len)
    {
        if (len - off < 4)
            return false;
        const u8 type = msgs[off];
        const u32 body_len =
            (static_cast<u32>(msgs[off + 1]) << 16) | (static_cast<u32>(msgs[off + 2]) << 8) | msgs[off + 3];
        if (body_len > len - off - 4)
            return false;
        const u8* body = msgs + off + 4;
        off += 4 + body_len;
        if (type == kHandshakeNewSessionTicket)
            continue;
        if (type != kHandshakeKeyUpdate || body_len != 1 || body[0] > 1)
            return false;
        // RFC 8446 §5.1: KeyUpdate precedes a key change and MUST align with
        // a record boundary; trailing bytes in the same record are fatal.
        if (off != len)
            return false;
        if (!Tls13SessionRotateRead(&s->t13))
            return false;
        if (body[0] == 1) // update_requested: answer with update_not_requested
        {
            static constexpr u8 kKeyUpdateNotRequested[5] = {kHandshakeKeyUpdate, 0, 0, 1, 0};
            u8 rec[64];
            const u32 n = Tls13EncryptRecord(&s->t13.write, kContentHandshake, kKeyUpdateNotRequested,
                                             sizeof(kKeyUpdateNotRequested), rec, sizeof(rec));
            if (n == 0 || s->transport.write(s->transport.ctx, rec, n) != static_cast<i64>(n))
                return false;
            if (!Tls13SessionRotateWrite(&s->t13))
                return false;
        }
    }
    return true;
}

i64 Recv13(TlsSocketState* s, u8* buf, u32 cap)
{
    if (!s->t13.active || cap == 0)
        return -1;
    // Plaintext left over from a previous record that did not fit `cap`.
    if (PendingBytes13(s) > 0)
        return static_cast<i64>(TakePending13(s, buf, cap));
    // A TLS 1.3 record can be up to 16 KiB + 256; keep it off the stack. The
    // decrypted plaintext (application data) is scrubbed before the free.
    auto* rec = static_cast<u8*>(mm::KMalloc(kTls13RecordMax));
    if (rec == nullptr)
        return -1;
    struct RecGuard
    {
        u8* p;
        ~RecGuard()
        {
            crypto::VolatileZero(p, kTls13RecordMax);
            mm::KFree(p);
        }
    } rec_guard{rec};

    for (u32 iter = 0; iter < 1024; ++iter)
    {
        const i64 n = ReadOneRecord(s->transport, rec, kTls13RecordMax);
        if (n <= 0)
            return n; // 0 = clean EOF at record boundary, <0 = error / truncated record
        const u32 rec_len = static_cast<u32>(n);
        u32 plen = 0;
        u8 ctype = 0;
        // RFC 8446 §5: post-handshake plaintext ChangeCipherSpec (or any other
        // non-ApplicationData outer record) is illegal and fails closed here.
        // Decrypt in place: the AAD (record header) stays untouched.
        if (!Tls13DecryptRecord(&s->t13.read, rec, rec_len, rec + 5, kTls13RecordMax - 5, &plen, &ctype))
            return Fail13(s, "record decrypt failed (bad_record_mac)");
        const u8* payload = rec + 5;
        switch (ctype)
        {
        case kContentApplicationData:
            if (plen == 0)
                continue; // empty application_data record: nothing to deliver
            {
                // Park the whole plaintext, then hand out as much as fits;
                // the remainder is returned by the next TlsSocketRecv calls.
                for (u32 i = 0; i < plen; ++i)
                    s->conn.hs_reasm[i] = payload[i];
                s->conn.hs_reasm_len = plen;
                s->conn.server_flight_consumed = 0;
                return static_cast<i64>(TakePending13(s, buf, cap));
            }
        case kContentAlert:
            if (plen != 2)
                return Fail13(s, "malformed alert");
            if (payload[1] == 0) // close_notify
            {
                s->conn.state = State::Failed;
                s->conn.err = "peer sent close_notify";
                Tls13SessionWipe(&s->t13);
                ConnectionWipeSecrets(&s->conn);
                s->conn.server_flight_consumed = 0;
                s->version = 0;
                return 0;
            }
            return Fail13(s, "fatal alert from peer");
        case kContentHandshake:
            if (!HandlePostHandshake13(s, payload, plen))
                return Fail13(s, "unexpected post-handshake message");
            continue;
        default:
            return Fail13(s, "unexpected inner content type");
        }
    }
    return Fail13(s, "too many non-application records");
}

// Keep TLS 1.2's 8 KiB stack record buffer out of TlsSocketRecv's frame so
// the TLS 1.3 path (which heap-allocates kTls13RecordMax) never pays for it.
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
i64 Recv12(TlsSocketState* s, u8* buf, u32 cap)
{
    u8 rec[kRecordBufBytes];
    const i64 rec_len = ReadOneRecord(s->transport, rec, sizeof(rec));
    if (rec_len <= 0)
        return rec_len; // 0 = clean EOF, <0 = error / truncated record
    u32 pt_len = 0;
    if (!ConnectionDecryptApp(&s->conn, rec, static_cast<u32>(rec_len), buf, cap, &pt_len))
        return -1;
    return static_cast<i64>(pt_len);
}

} // namespace

i64 TlsSocketRecv(TlsSocketState* s, u8* buf, u32 cap)
{
    if (s == nullptr || buf == nullptr || !ConnectionIsEstablished(&s->conn))
        return -1;
    if (s->version == kVersionTls13)
        return Recv13(s, buf, cap);
    return Recv12(s, buf, cap);
}

// ---------------------------------------------------------------------------
// net::Socket-backed transport + connect factory
// ---------------------------------------------------------------------------

namespace
{

// The transport ctx is the socket pool index packed into the void*.
i64 SocketTransportRead(void* ctx, u8* buf, u32 len)
{
    const u32 idx = static_cast<u32>(reinterpret_cast<u64>(ctx));
    return SocketRecvStream(idx, buf, len);
}

i64 SocketTransportWrite(void* ctx, const u8* buf, u32 len)
{
    const u32 idx = static_cast<u32>(reinterpret_cast<u64>(ctx));
    u32 sent = 0;
    while (sent < len)
    {
        const i64 n = SocketSendStream(idx, buf + sent, len - sent);
        if (n <= 0)
            return -1;
        sent += static_cast<u32>(n);
    }
    return static_cast<i64>(len);
}

// Fill 32-byte client_random + 48-byte pms (first two bytes 0x03 0x03)
// from the kernel CSPRNG. Shared by TlsSocketConnect and the self-test.
void SeedHandshakeMaterial(u8 client_random[kClientRandomBytes], u8 pms[kPreMasterSecretBytes])
{
    for (u32 i = 0; i < kClientRandomBytes; ++i)
        client_random[i] = static_cast<u8>(core::RandomU64() & 0xFF);
    pms[0] = 0x03;
    pms[1] = 0x03;
    for (u32 i = 2; i < kPreMasterSecretBytes; ++i)
        pms[i] = static_cast<u8>(core::RandomU64() & 0xFF);
}

} // namespace

i32 TlsSocketConnect(TlsSocketState* s, const char* host, u32 ip_be, u16 port)
{
    if (s == nullptr)
        return -1;

    const i32 idx = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    if (idx < 0)
    {
        KLOG_WARN("net/tls-sock", "connect: socket alloc failed");
        return -1;
    }

    Ipv4Address peer{};
    peer.octets[0] = static_cast<u8>(ip_be & 0xFF);
    peer.octets[1] = static_cast<u8>((ip_be >> 8) & 0xFF);
    peer.octets[2] = static_cast<u8>((ip_be >> 16) & 0xFF);
    peer.octets[3] = static_cast<u8>((ip_be >> 24) & 0xFF);
    if (!SocketConnect(static_cast<u32>(idx), peer, port))
    {
        KLOG_WARN("net/tls-sock", "connect: TCP connect failed");
        SocketRelease(static_cast<u32>(idx));
        return -1;
    }

    // Bound every blocking recv on this socket — the handshake below AND
    // later record reads — so an established-but-silent peer (common when
    // reaching a real host through a VM's NAT) can't hang the caller
    // forever. 30 s at the 100 Hz scheduler tick: generous for a slow
    // handshake, finite for a black-holed one.
    constexpr u64 kTlsRecvTimeoutTicks = 30U * 100U;
    SocketSetRecvTimeout(static_cast<u32>(idx), kTlsRecvTimeoutTicks);

    TlsTransport t{};
    t.read = SocketTransportRead;
    t.write = SocketTransportWrite;
    t.ctx = reinterpret_cast<void*>(static_cast<u64>(static_cast<u32>(idx)));

    u8 client_random[kClientRandomBytes];
    u8 pms[kPreMasterSecretBytes];
    crypto::ScopeWipe wipe_pms{pms, sizeof(pms)};
    SeedHandshakeMaterial(client_random, pms);

    if (!TlsSocketHandshake(s, t, host, client_random, pms))
    {
        SocketRelease(static_cast<u32>(idx));
        return -1;
    }
    return idx;
}

// ---------------------------------------------------------------------------
// Boot self-test: in-memory loopback handshake against a server half
// built from the same tls.h primitives, then an app-data round-trip
// each direction. No sockets, no threads — the server is a reactive
// function of the client's writes.
// ---------------------------------------------------------------------------

namespace
{

// 512-bit RSA keypair (e = 65537). n is embedded in the self-signed
// leaf cert below; d is the matching private exponent the loopback
// server uses to recover the PMS from the ClientKeyExchange. Test-
// only material — never used for real connections.
constexpr u8 kServerModulus[64] = {0xd3, 0x1d, 0x5f, 0x09, 0x6c, 0x6c, 0xd0, 0xe7, 0x37, 0x5a, 0x4b, 0x4b, 0x19,
                                   0xad, 0x05, 0x98, 0xa9, 0x6d, 0xa8, 0x59, 0xec, 0x71, 0x40, 0x8e, 0x93, 0xa6,
                                   0x6d, 0x64, 0xfa, 0xf3, 0xa7, 0xd2, 0xfb, 0x7e, 0x6b, 0xb0, 0x8c, 0x90, 0x7e,
                                   0xf7, 0x7e, 0xdc, 0xd3, 0x2d, 0x1b, 0xec, 0xc9, 0xcd, 0x82, 0x1a, 0xce, 0x40,
                                   0xc2, 0xcc, 0xfc, 0x21, 0x6f, 0xe2, 0x24, 0xbb, 0xa5, 0x92, 0x5b, 0x13};
constexpr u8 kServerPrivExp[64] = {0x7e, 0x86, 0xc5, 0xe4, 0xb1, 0xf4, 0xed, 0xa7, 0x05, 0xc7, 0xba, 0x04, 0x82,
                                   0x98, 0xee, 0x17, 0xb6, 0xc3, 0x9f, 0xf8, 0x74, 0xfa, 0xd3, 0x44, 0x20, 0x3d,
                                   0xc8, 0xa6, 0x92, 0xb8, 0xe1, 0x45, 0x3d, 0x07, 0x3d, 0x36, 0xf9, 0x7f, 0x62,
                                   0x9a, 0xaf, 0x9a, 0xd6, 0xb1, 0x18, 0x8b, 0x80, 0x09, 0x8c, 0xa9, 0x98, 0x0f,
                                   0xf6, 0x44, 0xb7, 0x8f, 0x66, 0x3a, 0xc2, 0x18, 0x66, 0xce, 0xb8, 0x61};

// Self-signed leaf for CN=tls-loopback.duetos.test carrying the
// modulus above. Parseable by crypto::x509::Parse (RSA SPKI).
constexpr u8 kServerCertDer[] = {
    0x30, 0x82, 0x01, 0x76, 0x30, 0x82, 0x01, 0x20, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x1b, 0x48, 0x64, 0xbd,
    0x57, 0xc1, 0x2e, 0xc5, 0x74, 0x7b, 0x19, 0xe7, 0x15, 0x7b, 0x8b, 0xcd, 0x8e, 0xea, 0xd8, 0x28, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x18, 0x74, 0x6c, 0x73, 0x2d, 0x6c, 0x6f, 0x6f, 0x70, 0x62, 0x61, 0x63, 0x6b, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x36,
    0x30, 0x31, 0x31, 0x32, 0x30, 0x36, 0x31, 0x34, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x30, 0x35, 0x32, 0x39, 0x31, 0x32,
    0x30, 0x36, 0x31, 0x34, 0x5a, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x18, 0x74,
    0x6c, 0x73, 0x2d, 0x6c, 0x6f, 0x6f, 0x70, 0x62, 0x61, 0x63, 0x6b, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e,
    0x74, 0x65, 0x73, 0x74, 0x30, 0x5c, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00, 0x03, 0x4b, 0x00, 0x30, 0x48, 0x02, 0x41, 0x00, 0xd3, 0x1d, 0x5f, 0x09, 0x6c, 0x6c, 0xd0, 0xe7, 0x37,
    0x5a, 0x4b, 0x4b, 0x19, 0xad, 0x05, 0x98, 0xa9, 0x6d, 0xa8, 0x59, 0xec, 0x71, 0x40, 0x8e, 0x93, 0xa6, 0x6d, 0x64,
    0xfa, 0xf3, 0xa7, 0xd2, 0xfb, 0x7e, 0x6b, 0xb0, 0x8c, 0x90, 0x7e, 0xf7, 0x7e, 0xdc, 0xd3, 0x2d, 0x1b, 0xec, 0xc9,
    0xcd, 0x82, 0x1a, 0xce, 0x40, 0xc2, 0xcc, 0xfc, 0x21, 0x6f, 0xe2, 0x24, 0xbb, 0xa5, 0x92, 0x5b, 0x13, 0x02, 0x03,
    0x01, 0x00, 0x01, 0xa3, 0x2c, 0x30, 0x2a, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00, 0x30,
    0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x02, 0x5f, 0x61, 0x8b, 0x4b, 0xb2, 0x3c, 0xc3, 0x48,
    0x16, 0x8d, 0xc0, 0xef, 0xab, 0x53, 0x1e, 0x9a, 0xa2, 0x54, 0x9a, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x41, 0x00, 0x6a, 0x8d, 0xca, 0xb2, 0x1f, 0x42, 0xb2, 0x41, 0x58,
    0x12, 0xd4, 0xde, 0xe3, 0xbf, 0x36, 0xe5, 0xb5, 0x0b, 0xff, 0x9a, 0xfe, 0xd1, 0xcf, 0x31, 0x4d, 0x2a, 0x1b, 0xff,
    0xf5, 0x2d, 0x62, 0xa0, 0xde, 0x65, 0x18, 0x09, 0xfe, 0x2b, 0xcd, 0x8c, 0xce, 0x3b, 0xef, 0x68, 0x31, 0xb0, 0x44,
    0x6d, 0x64, 0x66, 0x4c, 0x6e, 0xf1, 0x02, 0x85, 0x2c, 0xfb, 0x2b, 0xb2, 0xf6, 0xd7, 0x46, 0xc2, 0x3a};

// Throwaway P-256 test certificate + private scalar + fixed test nonce for the
// loopback ECDHE-ECDSA (0xC02B) self-test. Test-only material — never used on
// real connections.
constexpr u8 kLoopbackEcCertDer[] = {
    0x30, 0x82, 0x01, 0x3e, 0x30, 0x81, 0xe6, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x04, 0x01, 0x23, 0x45, 0x67, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1f, 0x31, 0x1d, 0x30, 0x1b, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x0c, 0x14, 0x74, 0x6c, 0x73, 0x31, 0x33, 0x2d, 0x65, 0x63, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f,
    0x73, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
    0x30, 0x1f, 0x31, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x14, 0x74, 0x6c, 0x73, 0x31, 0x33, 0x2d,
    0x65, 0x63, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x30, 0x59, 0x30, 0x13, 0x06,
    0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00, 0x04, 0x94, 0xf3, 0x45, 0xf3, 0xd3, 0x6d, 0xca, 0xda, 0x73, 0x5f, 0x82, 0x0d, 0x22, 0x59, 0x6d, 0xf5,
    0x64, 0xa6, 0x26, 0x82, 0xc6, 0x29, 0xb9, 0xfa, 0x0d, 0xb9, 0x02, 0xbf, 0x8b, 0x9c, 0x72, 0x04, 0x42, 0xb3, 0x45,
    0xbe, 0xb2, 0xc5, 0xc6, 0x66, 0x53, 0x3a, 0x05, 0xdf, 0x28, 0x9c, 0xbc, 0x13, 0x0e, 0x1f, 0xe8, 0x15, 0x3a, 0xd8,
    0x89, 0x5c, 0x46, 0x5d, 0x66, 0xe1, 0xb3, 0x3d, 0x46, 0x0c, 0xa3, 0x10, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55,
    0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
    0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x2e, 0x5d, 0xfd, 0xaa, 0x26, 0x4d, 0x7a, 0xaf, 0xd8, 0xad,
    0xe9, 0xbc, 0xcc, 0x5b, 0x0d, 0x45, 0x38, 0x8a, 0x93, 0x69, 0x83, 0xad, 0xdb, 0x4e, 0xd4, 0xa7, 0xda, 0xae, 0x66,
    0xf1, 0x14, 0x44, 0x02, 0x20, 0x25, 0x4d, 0xa2, 0x9f, 0xd0, 0x14, 0x3e, 0x1e, 0xbf, 0x77, 0x3b, 0xc9, 0xd5, 0xb3,
    0x72, 0xbe, 0x5b, 0x8e, 0x6f, 0x86, 0x9e, 0x38, 0xb2, 0x1b, 0x4f, 0xaa, 0xe1, 0xad, 0x22, 0x42, 0xb8, 0x78};
constexpr u8 kLoopbackEcPriv[32] = {0x82, 0xfb, 0x38, 0x09, 0x96, 0xfb, 0xb9, 0xb7, 0x47, 0x4d, 0xfe,
                                    0x3b, 0x50, 0x7b, 0xed, 0x26, 0x39, 0x7e, 0x51, 0xa8, 0x06, 0x5f,
                                    0xe5, 0x94, 0x3f, 0x8f, 0xc1, 0x70, 0xef, 0x96, 0x3a, 0xb3};
constexpr u8 kLoopbackEcNonceR[32] = {0x9a, 0xd0, 0x5e, 0xb8, 0x07, 0xc2, 0x4c, 0xc7, 0xf5, 0xba, 0x50,
                                      0x4a, 0x6f, 0x49, 0xa9, 0x9a, 0x3c, 0x43, 0xe1, 0xd0, 0xb0, 0xd9,
                                      0x51, 0xe3, 0xd2, 0xc9, 0xf1, 0xb5, 0xc2, 0x3a, 0x03, 0x33};
constexpr u8 kLoopbackEcNonceKInv[32] = {0xbe, 0xff, 0xd3, 0x71, 0x94, 0x02, 0xed, 0xee, 0x7f, 0x54, 0x00,
                                         0x0a, 0x6d, 0x39, 0x42, 0x6b, 0x53, 0x4a, 0x56, 0x46, 0xa9, 0xcf,
                                         0xed, 0x10, 0x9b, 0xbb, 0xd2, 0x3f, 0x26, 0xe0, 0x17, 0x61};
constexpr u8 kLoopbackEcOrder[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
                                     0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
                                     0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};

// DER-encode an unsigned 32-byte big-endian integer into `dst`. Returns length.
u32 LoopbackDerInt(const u8 be[32], u8* dst)
{
    u32 start = 0;
    while (start < 31 && be[start] == 0)
        ++start;
    const u32 n = 32 - start;
    const bool need_zero = (be[start] & 0x80) != 0;
    u32 o = 0;
    dst[o++] = 0x02;
    dst[o++] = static_cast<u8>(n + (need_zero ? 1u : 0u));
    if (need_zero)
        dst[o++] = 0x00;
    for (u32 i = 0; i < n; ++i)
        dst[o++] = be[start + i];
    return o;
}

// Fixed-nonce P-256 ECDSA sign for loopback test-only use. Returns DER length.
u32 LoopbackEcdsaSign(const u8 digest[32], u8* dst, u32 cap)
{
    if (cap < 80)
        return 0;
    crypto::BigInt n{}, r{}, d{}, kinv{}, e{}, t{}, t2{}, s{};
    crypto::BigIntFromBytesBE(&n, kLoopbackEcOrder, 32);
    crypto::BigIntFromBytesBE(&r, kLoopbackEcNonceR, 32);
    crypto::BigIntFromBytesBE(&d, kLoopbackEcPriv, 32);
    crypto::BigIntFromBytesBE(&kinv, kLoopbackEcNonceKInv, 32);
    crypto::BigIntFromBytesBE(&e, digest, 32);
    crypto::BigIntMod(&e, e, n);
    crypto::BigIntMul(&t, r, d);
    crypto::BigIntAdd(&t2, t, e);
    crypto::BigIntMod(&t2, t2, n);
    crypto::BigIntMul(&t, kinv, t2);
    crypto::BigIntMod(&s, t, n);
    u8 sb[32];
    crypto::BigIntToBytesBE(s, sb, 32);
    u8 ri[36];
    u8 si[36];
    const u32 rlen = LoopbackDerInt(kLoopbackEcNonceR, ri);
    const u32 slen = LoopbackDerInt(sb, si);
    u32 o = 0;
    dst[o++] = 0x30;
    dst[o++] = static_cast<u8>(rlen + slen);
    for (u32 i = 0; i < rlen; ++i)
        dst[o++] = ri[i];
    for (u32 i = 0; i < slen; ++i)
        dst[o++] = si[i];
    return o;
}

// RSA-512 PKCS#1 v1.5 SHA-256 sign for loopback test-only use. Returns 64.
u32 LoopbackRsaPkcs1Sign(const crypto::BigInt& n, const crypto::BigInt& d, const u8 digest[32], u8* dst, u32 cap)
{
    constexpr u32 kModBytes = sizeof(kServerModulus);
    if (cap < kModBytes)
        return 0;
    // EM = 0x00 || 0x01 || PS(0xFF * 10) || 0x00 || prefix(19) || digest(32)
    u8 em[kModBytes];
    const u32 t_len = crypto::kPkcs1Sha256DigestPrefixLen + 32u;
    const u32 ps_len = kModBytes - 3u - t_len;
    u32 o = 0;
    em[o++] = 0x00;
    em[o++] = 0x01;
    for (u32 i = 0; i < ps_len; ++i)
        em[o++] = 0xFF;
    em[o++] = 0x00;
    for (u32 i = 0; i < crypto::kPkcs1Sha256DigestPrefixLen; ++i)
        em[o++] = crypto::kPkcs1Sha256DigestPrefix[i];
    for (u32 i = 0; i < 32u; ++i)
        em[o++] = digest[i];
    crypto::BigInt m{}, s{};
    crypto::BigIntFromBytesBE(&m, em, kModBytes);
    crypto::BigIntModExp(&s, m, d, n);
    crypto::BigIntToBytesBE(s, dst, kModBytes);
    return kModBytes;
}

void EmitFail(const char* label)
{
    arch::SerialWrite("[tls-socket-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x715Cu);
}

// The loopback "server": holds the server-side handshake state and a
// byte ring the client's transport reads from. It is a pure reactive
// function of the client's writes — no threads. Every crypto step is
// a tls.h or crypto-module call; the only server-only operation is the RSA
// private-key ModExp that recovers the PMS.
struct LoopbackServer
{
    Transcript transcript;
    u16 cipher;
    bool tamper_ske_sig;
    u8 server_random[kServerRandomBytes];
    u8 client_random[kClientRandomBytes];
    u8 x25519_priv[kX25519KeyBytes];
    u8 x25519_pub[kX25519KeyBytes];
    u8 master_secret[kMasterSecretBytes];
    u8 client_key[kAesGcmKeyBytes];
    u8 server_key[kAesGcmKeyBytes];
    u8 client_iv[kAesGcmFixedIvBytes];
    u8 server_iv[kAesGcmFixedIvBytes];
    crypto::BigInt n;
    crypto::BigInt d;
    u8 out[kRecordBufBytes];
    u32 out_len;
    u32 out_consumed;
    u32 flight; // 0 = awaiting ClientHello, 1 = awaiting CKE flight, 2 = done
    bool failed;
    const char* err;
};

void ServerInit(LoopbackServer* sv, u16 cipher = kCipherTlsRsaAes128GcmSha256, bool tamper_ske_sig = false)
{
    TranscriptInit(&sv->transcript);
    sv->cipher = cipher;
    sv->tamper_ske_sig = tamper_ske_sig;
    for (u32 i = 0; i < kServerRandomBytes; ++i)
        sv->server_random[i] = static_cast<u8>(0xA0 + i);
    for (u32 i = 0; i < kX25519KeyBytes; ++i)
        sv->x25519_priv[i] = static_cast<u8>(0x55 + i);
    crypto::X25519Base(sv->x25519_pub, sv->x25519_priv);
    sv->out_len = 0;
    sv->out_consumed = 0;
    sv->flight = 0;
    sv->failed = false;
    sv->err = nullptr;
    crypto::BigIntFromBytesBE(&sv->n, kServerModulus, sizeof(kServerModulus));
    crypto::BigIntFromBytesBE(&sv->d, kServerPrivExp, sizeof(kServerPrivExp));
}

void ServerFail(LoopbackServer* sv, const char* why)
{
    sv->failed = true;
    sv->err = why;
}

// Recover the 48-byte PMS from a ClientKeyExchange body. body =
// 2-byte length + RSA ciphertext (modulus-width). Decrypts via
// ct^d mod n, then strips PKCS#1 v1.5 type-2 padding (00 02 PS 00 M).
bool ServerRecoverPms(LoopbackServer* sv, const u8* cke_body, u32 cke_len, u8 pms[kPreMasterSecretBytes])
{
    if (cke_len < 2)
        return false;
    const u32 ct_len = (static_cast<u32>(cke_body[0]) << 8) | cke_body[1];
    if (ct_len != sizeof(kServerModulus) || 2u + ct_len > cke_len)
        return false;
    crypto::BigInt ct{};
    if (!crypto::BigIntFromBytesBE(&ct, cke_body + 2, ct_len))
        return false;
    crypto::BigInt m{};
    crypto::BigIntModExp(&m, ct, sv->d, sv->n);
    u8 em[sizeof(kServerModulus)];
    crypto::BigIntToBytesBE(m, em, sizeof(em));
    // Expect 00 02 <PS, >= 8 nonzero> 00 <48-byte PMS>.
    if (em[0] != 0x00 || em[1] != 0x02)
        return false;
    u32 i = 2;
    while (i < sizeof(em) && em[i] != 0x00)
        ++i;
    if (i < 10 || i >= sizeof(em))
        return false;
    ++i; // skip the 0x00 separator
    if (sizeof(em) - i != kPreMasterSecretBytes)
        return false;
    for (u32 j = 0; j < kPreMasterSecretBytes; ++j)
        pms[j] = em[i + j];
    return true;
}

// Process the client's first flight (one ClientHello record). Mixes
// it into the transcript, then builds ServerHello + Certificate +
// ServerHelloDone into the out-ring (also mixing each into the
// transcript, matching what the client absorbs).
bool ServerHandleClientHello(LoopbackServer* sv, const u8* rec, u32 rec_len)
{
    RecordView rv{};
    if (!TlsPeekRecord(rec, rec_len, &rv) || rv.type != kContentHandshake)
        return false;
    // Mix the ClientHello handshake message (record payload =
    // header+body) into the server transcript, then capture the
    // client_random from the ServerHello-shaped body offset.
    TranscriptUpdate(&sv->transcript, rv.payload, rv.length);
    HandshakeView hv{};
    if (!TlsPeekHandshake(rv.payload, rv.length, &hv) || hv.type != kHandshakeClientHello)
        return false;
    // ClientHello body: version(2) || client_random(32) || ...
    if (hv.length < 2 + kClientRandomBytes)
        return false;
    for (u32 i = 0; i < kClientRandomBytes; ++i)
        sv->client_random[i] = hv.body[2 + i];

    // ServerHello body (38 bytes): version || random || sid_len(0) ||
    // cipher || compression(0).
    u8 sh_body[2 + kServerRandomBytes + 1 + 2 + 1];
    u32 o = 0;
    sh_body[o++] = 0x03;
    sh_body[o++] = 0x03;
    for (u32 i = 0; i < kServerRandomBytes; ++i)
        sh_body[o++] = sv->server_random[i];
    sh_body[o++] = 0x00; // session_id length
    sh_body[o++] = static_cast<u8>((sv->cipher >> 8) & 0xFF);
    sh_body[o++] = static_cast<u8>(sv->cipher & 0xFF);
    sh_body[o++] = 0x00; // compression
    const u32 sh_body_len = o;

    // Certificate body: 3-byte list_len || 3-byte cert_len || DER.
    const bool use_ec_cert = (sv->cipher == kCipherTlsEcdheEcdsaAes128GcmSha256);
    const u8* cert_der = use_ec_cert ? kLoopbackEcCertDer : kServerCertDer;
    const u32 cert_len =
        use_ec_cert ? static_cast<u32>(sizeof(kLoopbackEcCertDer)) : static_cast<u32>(sizeof(kServerCertDer));
    static_assert(sizeof(kLoopbackEcCertDer) <= sizeof(kServerCertDer), "cert_body buffer sizing");
    u8 cert_body[16 + sizeof(kServerCertDer)];
    const u32 list_len = 3 + cert_len;
    cert_body[0] = static_cast<u8>((list_len >> 16) & 0xFF);
    cert_body[1] = static_cast<u8>((list_len >> 8) & 0xFF);
    cert_body[2] = static_cast<u8>(list_len & 0xFF);
    cert_body[3] = static_cast<u8>((cert_len >> 16) & 0xFF);
    cert_body[4] = static_cast<u8>((cert_len >> 8) & 0xFF);
    cert_body[5] = static_cast<u8>(cert_len & 0xFF);
    for (u32 i = 0; i < cert_len; ++i)
        cert_body[6 + i] = cert_der[i];
    const u32 cert_body_len = 6 + cert_len;

    // Optional ServerKeyExchange body for ECDHE suites (0xC02B / 0xC02F).
    u8 ske_body[36 + 4 + 96];
    u32 ske_body_len = 0;
    if (IsEcdheCipher(sv->cipher))
    {
        ske_body[0] = 0x03; // named_curve
        ske_body[1] = 0x00;
        ske_body[2] = 0x1D; // x25519
        ske_body[3] = static_cast<u8>(kX25519KeyBytes);
        for (u32 i = 0; i < kX25519KeyBytes; ++i)
            ske_body[4 + i] = sv->x25519_pub[i];
        u8 to_sign[kClientRandomBytes + kServerRandomBytes + 36];
        u32 so = 0;
        for (u32 i = 0; i < kClientRandomBytes; ++i)
            to_sign[so++] = sv->client_random[i];
        for (u32 i = 0; i < kServerRandomBytes; ++i)
            to_sign[so++] = sv->server_random[i];
        for (u32 i = 0; i < 36; ++i)
            to_sign[so++] = ske_body[i];
        u8 digest[32];
        crypto::Sha256Hash(to_sign, so, digest);

        u8 sig[96];
        u32 sig_len = 0;
        u16 scheme = 0;
        if (use_ec_cert)
        {
            scheme = kSigSchemeEcdsaSecp256r1Sha256;
            sig_len = LoopbackEcdsaSign(digest, sig, sizeof(sig));
        }
        else
        {
            scheme = kSigSchemeRsaPkcs1Sha256;
            sig_len = LoopbackRsaPkcs1Sign(sv->n, sv->d, digest, sig, sizeof(sig));
        }
        if (sig_len == 0)
            return false;
        if (sv->tamper_ske_sig)
            sig[sig_len / 2] ^= 0x01;
        ske_body[36] = static_cast<u8>((scheme >> 8) & 0xFF);
        ske_body[37] = static_cast<u8>(scheme & 0xFF);
        ske_body[38] = static_cast<u8>((sig_len >> 8) & 0xFF);
        ske_body[39] = static_cast<u8>(sig_len & 0xFF);
        for (u32 i = 0; i < sig_len; ++i)
            ske_body[40 + i] = sig[i];
        ske_body_len = 40 + sig_len;
    }

    // Mix each server handshake message (header+body) into the
    // transcript exactly as the client's ConsumeServerHandshakes does.
    auto mixHs = [&](u8 type, const u8* body, u32 blen)
    {
        u8 hdr[4];
        hdr[0] = type;
        hdr[1] = static_cast<u8>((blen >> 16) & 0xFF);
        hdr[2] = static_cast<u8>((blen >> 8) & 0xFF);
        hdr[3] = static_cast<u8>(blen & 0xFF);
        TranscriptUpdate(&sv->transcript, hdr, 4);
        TranscriptUpdate(&sv->transcript, body, blen);
    };
    mixHs(kHandshakeServerHello, sh_body, sh_body_len);
    mixHs(kHandshakeCertificate, cert_body, cert_body_len);
    if (ske_body_len > 0)
        mixHs(kHandshakeServerKeyExchange, ske_body, ske_body_len);
    mixHs(kHandshakeServerHelloDone, nullptr, 0);

    auto appendHs = [&](u8 type, const u8* body, u32 blen, u8* dst, u32 dst_off) -> u32
    {
        dst[dst_off + 0] = type;
        dst[dst_off + 1] = static_cast<u8>((blen >> 16) & 0xFF);
        dst[dst_off + 2] = static_cast<u8>((blen >> 8) & 0xFF);
        dst[dst_off + 3] = static_cast<u8>(blen & 0xFF);
        for (u32 i = 0; i < blen; ++i)
            dst[dst_off + 4 + i] = body[i];
        return 4 + blen;
    };
    // Bound: 4 handshake headers + SH + Cert + SKE.
    u8 flight[4 * 4 + sizeof(sh_body) + sizeof(cert_body) + sizeof(ske_body)];
    u32 hs_len = 0;
    hs_len += appendHs(kHandshakeServerHello, sh_body, sh_body_len, flight, hs_len);
    hs_len += appendHs(kHandshakeCertificate, cert_body, cert_body_len, flight, hs_len);
    if (ske_body_len > 0)
        hs_len += appendHs(kHandshakeServerKeyExchange, ske_body, ske_body_len, flight, hs_len);
    hs_len += appendHs(kHandshakeServerHelloDone, nullptr, 0, flight, hs_len);
    const u32 off = TlsWrapRecord(kContentHandshake, flight, hs_len, sv->out, sizeof(sv->out));
    sv->out_len = off;
    sv->out_consumed = 0;
    return off > 0;
}

// Process the client's second flight (CKE record + CCS record +
// encrypted client Finished record). Recovers the PMS, derives keys,
// reconstructs the client-Finished transcript contribution, then
// emits server CCS + encrypted server Finished into the out-ring.
bool ServerHandleClientKeyAndFinish(LoopbackServer* sv, const u8* buf, u32 len)
{
    // Record 1: CKE handshake.
    RecordView cke_rv{};
    if (!TlsPeekRecord(buf, len, &cke_rv) || cke_rv.type != kContentHandshake)
        return false;
    HandshakeView cke_hv{};
    if (!TlsPeekHandshake(cke_rv.payload, cke_rv.length, &cke_hv) || cke_hv.type != kHandshakeClientKeyExchange)
        return false;

    if (IsEcdheCipher(sv->cipher))
    {
        if (cke_hv.length != 1u + kX25519KeyBytes || cke_hv.body[0] != kX25519KeyBytes)
            return false;
        u8 shared_pms[kX25519KeyBytes];
        crypto::X25519(shared_pms, sv->x25519_priv, cke_hv.body + 1);
        TranscriptUpdate(&sv->transcript, cke_rv.payload, cke_rv.length);
        TlsMasterSecretEx(shared_pms, sizeof(shared_pms), sv->client_random, sv->server_random, sv->master_secret);
        crypto::VolatileZero(shared_pms, sizeof(shared_pms));
    }
    else
    {
        u8 pms[kPreMasterSecretBytes];
        if (!ServerRecoverPms(sv, cke_hv.body, cke_hv.length, pms))
            return false;
        // Mix the CKE handshake message (header+body) into the transcript.
        TranscriptUpdate(&sv->transcript, cke_rv.payload, cke_rv.length);
        // Derive master_secret + key_block (same call order as the client).
        TlsMasterSecret(pms, sv->client_random, sv->server_random, sv->master_secret);
    }
    u8 kb[kKeyBlockBytes];
    TlsKeyBlock(sv->master_secret, sv->server_random, sv->client_random, kb);
    u32 o = 0;
    for (u32 i = 0; i < kAesGcmKeyBytes; ++i)
        sv->client_key[i] = kb[o++];
    for (u32 i = 0; i < kAesGcmKeyBytes; ++i)
        sv->server_key[i] = kb[o++];
    for (u32 i = 0; i < kAesGcmFixedIvBytes; ++i)
        sv->client_iv[i] = kb[o++];
    for (u32 i = 0; i < kAesGcmFixedIvBytes; ++i)
        sv->server_iv[i] = kb[o++];

    // Record 2: client ChangeCipherSpec. Record 3: encrypted client
    // Finished. Decrypt the real client Finished (client_key/iv, seq 0)
    // and mix its 16-byte plaintext into the transcript — this is what
    // a real server does, and it guarantees the server's transcript
    // contribution byte-matches whatever the client actually sent.
    const u32 cke_rec_total = 5 + cke_rv.length;
    RecordView ccs_rv{};
    if (!TlsPeekRecord(buf + cke_rec_total, len - cke_rec_total, &ccs_rv) || ccs_rv.type != kContentChangeCipherSpec ||
        ccs_rv.length != 1 || ccs_rv.payload[0] != 0x01)
        return false;
    const u32 ccs_rec_total = 5 + ccs_rv.length;
    const u8* fin_rec = buf + cke_rec_total + ccs_rec_total;
    const u32 fin_rec_len = len - cke_rec_total - ccs_rec_total;
    u8 client_fin_msg[64];
    u32 cfm_len = 0;
    u8 cfm_ctype = 0;
    if (!TlsDecryptRecord(sv->client_key, sv->client_iv, /*seq_num=*/0, fin_rec, fin_rec_len, client_fin_msg,
                          sizeof(client_fin_msg), &cfm_len, &cfm_ctype))
        return false;
    if (cfm_ctype != kContentHandshake || cfm_len != 4 + kVerifyDataBytes || client_fin_msg[0] != kHandshakeFinished)
        return false;
    TranscriptUpdate(&sv->transcript, client_fin_msg, cfm_len);

    // Emit: server ChangeCipherSpec + encrypted server Finished
    // (seq 0, is_client=false, under the server write key/iv).
    u32 off = 0;
    static constexpr u8 ccs_payload[1] = {0x01};
    off += TlsWrapRecord(kContentChangeCipherSpec, ccs_payload, 1, sv->out + off, sizeof(sv->out) - off);
    off += TlsBuildEncryptedFinished(sv->master_secret, sv->transcript, sv->server_key, sv->server_iv,
                                     /*seq_num=*/0, /*is_client=*/false, sv->out + off, sizeof(sv->out) - off);
    sv->out_len = off;
    sv->out_consumed = 0;
    return off > 0;
}

// Transport callbacks: the ctx is a LoopbackServer*. The client's
// write feeds the server (which produces its response into out); the
// client's read drains that out-ring.
i64 LoopbackWrite(void* ctx, const u8* buf, u32 len)
{
    LoopbackServer* sv = static_cast<LoopbackServer*>(ctx);
    if (sv->failed)
        return -1;
    // The client writes exactly two flights: ClientHello (flight 0),
    // then ClientKeyExchange + CCS + Finished (flight 1). Each write
    // is one full flight (the driver writes the connection's emitted
    // bytes in one transport.write call).
    bool ok;
    if (sv->flight == 0)
    {
        ok = ServerHandleClientHello(sv, buf, len);
        sv->flight = 1;
    }
    else if (sv->flight == 1)
    {
        ok = ServerHandleClientKeyAndFinish(sv, buf, len);
        sv->flight = 2;
    }
    else
    {
        ServerFail(sv, "unexpected client write after handshake");
        return -1;
    }
    if (!ok)
    {
        ServerFail(sv, "server flight build failed");
        return -1;
    }
    return static_cast<i64>(len);
}

i64 LoopbackRead(void* ctx, u8* buf, u32 len)
{
    LoopbackServer* sv = static_cast<LoopbackServer*>(ctx);
    if (sv->failed)
        return -1;
    const u32 avail = sv->out_len - sv->out_consumed;
    if (avail == 0)
        return -1; // nothing queued — protocol error in the test
    const u32 n = (len < avail) ? len : avail;
    for (u32 i = 0; i < n; ++i)
        buf[i] = sv->out[sv->out_consumed + i];
    sv->out_consumed += n;
    return static_cast<i64>(n);
}

bool BytesEqual(const u8* a, const u8* b, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        if (a[i] != b[i])
            return false;
    return true;
}

// Exercise ParseCertificateChain — the chain plumbing that now feeds
// the verifier the server's intermediates as well as the leaf. We feed
// a synthetic Certificate body with a leaf + one intermediate (the DER
// payloads are opaque to the parser — it only walks the 3-byte length
// framing) and assert the slices come back pointing at exactly the
// bytes we packed. We also assert two malformed framings fail CLOSED.
// This does NOT prove cryptographic chain validity (X509VerifySelfTest
// owns that against embedded real roots); it pins the wire-splitting
// that delivers the intermediates to net::x509::Verify. Returns true on
// pass; on failure writes a label via the caller's EmitFail.
bool ChainParserSelfCheck(const char** out_fail_label)
{
    // Build a Certificate body: 3-byte list_len || [3-byte len||DER]*.
    // Two opaque "certs": leaf = 5 bytes, intermediate = 7 bytes.
    const u8 leaf_bytes[5] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    const u8 inter_bytes[7] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    u8 body[3 + 3 + sizeof(leaf_bytes) + 3 + sizeof(inter_bytes)];
    u32 o = 0;
    const u32 list_len = 3 + sizeof(leaf_bytes) + 3 + sizeof(inter_bytes);
    body[o++] = static_cast<u8>((list_len >> 16) & 0xFF);
    body[o++] = static_cast<u8>((list_len >> 8) & 0xFF);
    body[o++] = static_cast<u8>(list_len & 0xFF);
    body[o++] = 0x00;
    body[o++] = 0x00;
    body[o++] = static_cast<u8>(sizeof(leaf_bytes));
    for (u8 b : leaf_bytes)
        body[o++] = b;
    body[o++] = 0x00;
    body[o++] = 0x00;
    body[o++] = static_cast<u8>(sizeof(inter_bytes));
    for (u8 b : inter_bytes)
        body[o++] = b;

    ServerChain chain{};
    if (!ParseCertificateChain(body, o, &chain))
    {
        *out_fail_label = "chain-parse-valid-rejected";
        return false;
    }
    if (chain.leaf_len != sizeof(leaf_bytes) || !BytesEqual(chain.leaf, leaf_bytes, sizeof(leaf_bytes)))
    {
        *out_fail_label = "chain-parse-leaf-mismatch";
        return false;
    }
    if (chain.inter_count != 1 || chain.inter_len[0] != sizeof(inter_bytes) ||
        !BytesEqual(chain.inter[0], inter_bytes, sizeof(inter_bytes)))
    {
        *out_fail_label = "chain-parse-inter-mismatch";
        return false;
    }

    // Malformed 1: list_len claims more than the body holds.
    u8 over[6] = {0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x05};
    ServerChain bad{};
    if (ParseCertificateChain(over, sizeof(over), &bad))
    {
        *out_fail_label = "chain-parse-overflow-accepted";
        return false;
    }
    // Malformed 2: an inner cert_len runs past the list end.
    u8 runover[9] = {0x00, 0x00, 0x06, 0x00, 0x00, 0x09, 0x01, 0x02, 0x03};
    if (ParseCertificateChain(runover, sizeof(runover), &bad))
    {
        *out_fail_label = "chain-parse-runover-accepted";
        return false;
    }
    return true;
}

} // namespace

// Accept-any verifier for the loopback self-test, which presents a
// self-signed leaf to exercise handshake mechanics, NOT peer auth. The
// default is now fail-closed, so the test must opt in explicitly and
// own that decision (and restore the default afterwards).
static bool SelfTestAcceptAnyVerify(const u8*, u32, const u8* const*, const u32*, u32, const char*, void*)
{
    return true;
}

void TlsSocketSelfTest()
{
    // Install an explicit accept-any verifier for the duration of the
    // test (the loopback cert is self-signed; this test is not about
    // authentication). Saved/restored so the secure fail-closed default
    // is back in place when the test returns.
    CertVerifyFn saved_fn = g_cert_verify_fn;
    void* saved_ctx = g_cert_verify_ctx;
    TlsSocketSetVerifier(SelfTestAcceptAnyVerify, nullptr);
    // Restore the (fail-closed) default on EVERY exit — this function
    // has many early returns on failure legs.
    struct VerifierRestore
    {
        CertVerifyFn fn;
        void* ctx;
        ~VerifierRestore() { TlsSocketSetVerifier(fn, ctx); }
    } verifier_restore{saved_fn, saved_ctx};

    // 0. TLS 1.3 key schedule / record layer / state-machine self-test
    //    ("[net/tls-selftest] PASS (rfc8446 tls13)"). Fast + deterministic.
    Tls13SelfTest();

    // 1. In-memory loopback handshake: client driver vs. a server
    //    built from the same tls.h primitives. The ClientHello offers TLS
    //    1.3 AND 1.2; this server answers TLS 1.2, so the TLS 1.2 fallback
    //    path is what runs here.
    static LoopbackServer sv;
    ServerInit(&sv);

    TlsTransport t{};
    t.read = LoopbackRead;
    t.write = LoopbackWrite;
    t.ctx = &sv;

    static TlsSocketState client;
    u8 client_random[kClientRandomBytes];
    u8 pms[kPreMasterSecretBytes];
    crypto::ScopeWipe wipe_pms{pms, sizeof(pms)};
    SeedHandshakeMaterial(client_random, pms);

    // SNI empty so the server's CN-less expectation doesn't force a
    // hostname match against the test cert (the cert's CN is fixed;
    // the client's cert-CN check is exercised by the x509 self-test).
    if (!TlsSocketHandshake(&client, t, "", client_random, pms))
    {
        // Regression breadcrumb (failure path only — quiet on a clean
        // boot). The historical failure mode was a client/server
        // handshake-transcript divergence: the master secrets matched
        // but the Finished verify_data was computed over different
        // transcript hashes. Dump the master-secret prefix from both
        // halves plus the client's final transcript hash so a future
        // regression here is localised without re-deriving the probe.
        const bool ms_match = BytesEqual(client.conn.master_secret, sv.master_secret, kMasterSecretBytes);
        u8 cli_th[32];
        TranscriptSnapshot(&client.conn.transcript, cli_th);
        arch::SerialWrite("[tls-sock] DBG handshake-failed ms-match=");
        arch::SerialWriteHex(ms_match ? 1u : 0u);
        arch::SerialWrite(" cli-th=");
        arch::SerialWriteHex(static_cast<u64>(cli_th[0]) << 24 | static_cast<u64>(cli_th[1]) << 16 |
                             static_cast<u64>(cli_th[2]) << 8 | cli_th[3]);
        arch::SerialWrite(" state=");
        arch::SerialWriteHex(static_cast<u64>(client.conn.state));
        arch::SerialWrite("\n");
        EmitFail("handshake-not-established");
        return;
    }
    if (!ConnectionIsEstablished(&client.conn))
    {
        EmitFail("client-not-established");
        return;
    }
    if (sv.failed)
    {
        EmitFail("server-failed");
        return;
    }

    // 2. App-data round-trip: client -> server.
    const u8 c2s[] = {'D', 'u', 'e', 't', 'O', 'S', '-', 'C', '2', 'S'};
    u8 rec[256];
    const u32 c2s_rec = ConnectionEncryptApp(&client.conn, c2s, sizeof(c2s), rec, sizeof(rec));
    if (c2s_rec == 0)
    {
        EmitFail("c2s-encrypt");
        return;
    }
    // Server decrypts with the client write key/iv at the client seq
    // the connection used: the client Finished was record seq 0 under
    // the new cipher, so the first app record is seq 1.
    {
        u8 pt[256];
        u32 pt_len = 0;
        u8 ctype = 0;
        if (!TlsDecryptRecord(sv.client_key, sv.client_iv, /*seq_num=*/1, rec, c2s_rec, pt, sizeof(pt), &pt_len,
                              &ctype))
        {
            EmitFail("c2s-decrypt");
            return;
        }
        if (ctype != kContentApplicationData || pt_len != sizeof(c2s) || !BytesEqual(pt, c2s, pt_len))
        {
            EmitFail("c2s-plaintext-mismatch");
            return;
        }
    }

    // 3. App-data round-trip: server -> client.
    // The server Finished was record seq 0 under the new cipher, so
    // its first app-data record is seq 1 — which is the server_seq the
    // client's ConnectionDecryptApp expects (it incremented to 1 after
    // verifying the server Finished).
    const u8 s2c[] = {'D', 'u', 'e', 't', 'O', 'S', '-', 'S', '2', 'C'};
    const u32 s2c_rec = TlsEncryptRecord(sv.server_key, sv.server_iv, /*seq_num=*/1, kContentApplicationData, s2c,
                                         sizeof(s2c), rec, sizeof(rec));
    if (s2c_rec == 0)
    {
        EmitFail("s2c-encrypt");
        return;
    }
    {
        u8 pt[256];
        u32 pt_len = 0;
        if (!ConnectionDecryptApp(&client.conn, rec, s2c_rec, pt, sizeof(pt), &pt_len))
        {
            EmitFail("s2c-decrypt");
            return;
        }
        if (pt_len != sizeof(s2c) || !BytesEqual(pt, s2c, pt_len))
        {
            EmitFail("s2c-plaintext-mismatch");
            return;
        }
    }

    TlsSocketClose(&client);

    // 4. Chain-parser plumbing: prove the leaf + intermediate split
    //    that now feeds net::x509::Verify its intermediates.
    {
        const char* chain_fail = nullptr;
        if (!ChainParserSelfCheck(&chain_fail))
        {
            EmitFail(chain_fail);
            return;
        }
    }

    // 5. TLS 1.2 ECDHE-ECDSA (0xC02B) + ECDHE-RSA (0xC02F) loopback handshakes:
    //    both establish + round-trip encrypted app-data both ways, and forged
    //    ServerKeyExchange signatures fail closed before sending CKE.
    const u16 ecdhe_suites[2] = {kCipherTlsEcdheEcdsaAes128GcmSha256, kCipherTlsEcdheRsaAes128GcmSha256};
    for (u32 si = 0; si < 2; ++si)
    {
        const u16 suite = ecdhe_suites[si];
        // 5a. Valid ECDHE handshake + bidirectional app-data round-trip.
        ServerInit(&sv, suite, /*tamper_ske_sig=*/false);
        SeedHandshakeMaterial(client_random, pms);
        if (!TlsSocketHandshake(&client, t, "", client_random, pms) || !ConnectionIsEstablished(&client.conn) ||
            sv.failed || client.conn.negotiated_cipher != suite)
        {
            EmitFail(si == 0 ? "ecdhe-ecdsa-handshake" : "ecdhe-rsa-handshake");
            return;
        }
        const u8 msg_c2s[] = {'E', 'C', 'D', 'H', 'E', '-', 'C', '2', 'S'};
        const u32 c2s_n = ConnectionEncryptApp(&client.conn, msg_c2s, sizeof(msg_c2s), rec, sizeof(rec));
        u8 pt[256];
        u32 pt_len = 0;
        u8 ctype = 0;
        if (c2s_n == 0 ||
            !TlsDecryptRecord(sv.client_key, sv.client_iv, 1, rec, c2s_n, pt, sizeof(pt), &pt_len, &ctype) ||
            ctype != kContentApplicationData || pt_len != sizeof(msg_c2s) || !BytesEqual(pt, msg_c2s, pt_len))
        {
            EmitFail(si == 0 ? "ecdhe-ecdsa-c2s" : "ecdhe-rsa-c2s");
            return;
        }
        const u8 msg_s2c[] = {'E', 'C', 'D', 'H', 'E', '-', 'S', '2', 'C'};
        const u32 s2c_n = TlsEncryptRecord(sv.server_key, sv.server_iv, 1, kContentApplicationData, msg_s2c,
                                           sizeof(msg_s2c), rec, sizeof(rec));
        if (s2c_n == 0 || !ConnectionDecryptApp(&client.conn, rec, s2c_n, pt, sizeof(pt), &pt_len) ||
            pt_len != sizeof(msg_s2c) || !BytesEqual(pt, msg_s2c, pt_len))
        {
            EmitFail(si == 0 ? "ecdhe-ecdsa-s2c" : "ecdhe-rsa-s2c");
            return;
        }
        TlsSocketClose(&client);

        // 5b. Forged ServerKeyExchange signature must be rejected fail-closed.
        ServerInit(&sv, suite, /*tamper_ske_sig=*/true);
        SeedHandshakeMaterial(client_random, pms);
        if (TlsSocketHandshake(&client, t, "", client_random, pms) || client.conn.state != State::Failed ||
            sv.flight != 1)
        {
            EmitFail(si == 0 ? "ecdhe-ecdsa-forged-ske-accepted" : "ecdhe-rsa-forged-ske-accepted");
            return;
        }
    }

    arch::SerialWrite("[tls-socket-selftest] PASS (loopback RSA+ECDHE-ECDSA+ECDHE-RSA established + app-data both ways "
                      "+ forged-SKE rejected + chain-parse)\n");
}

} // namespace duetos::net::tls
