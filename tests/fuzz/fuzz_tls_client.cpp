// DuetOS - TLS client fuzz harness: whole connections, 1.2 and 1.3.
//
// fuzz_tls calls the message parsers one by one. The code that uses their
// results (net/tls_socket.cpp, net/tls13.cpp and the second half of
// net/tls.cpp) sits behind record encryption and Finished checks a fuzzer
// cannot satisfy, although every HTTPS server gets to feed it. Here the
// harness is the server: it knows the client's fixed key shares, follows the
// transcript, and seals the input's bytes under the right keys on request.
//
// Input: [options] then steps of [kind][u16 LE length][bytes].
//   options: bit 0 every signature is wrong    bit 1 the chain is not trusted
//            bit 2 revocation checker installed (offers status_request)
//            bit 3 that checker refuses        bit 4 QUIC CRYPTO mode
//            bit 5 QUIC client certificate     bits 6-7 receive buffer size
//   TLS steps, kind & 7:
//     0 bytes as they are                      1 plaintext handshake record
//     2 sealed handshake record                3 sealed, first byte = inner type
//     4 ChangeCipherSpec, then the TLS 1.2 server Finished once it is due
//     5 end of this connection; the next step starts another one (up to 3), so
//       a stored ticket is offered again       6-7 record of type bytes[0]
//     kind & 8: split into two records         kind & 16: append a right
//     TLS 1.3 Finished
//   QUIC steps, kind & 3: 0 Initial, 1 Handshake, 2 Application CRYPTO bytes,
//     3 a right Finished; kind & 8: output buffer of the size of the step.
// Signatures: see host_shim/x509_sig_verdict.h.
// A complete TLS 1.3, TLS 1.2 and QUIC handshake has to succeed at startup, or
// the harness stops: a server that no longer gets through would leave every
// check on a live connection unreached.
// Seeds: seeds/gen_tls_client_seeds.py.

#include "fuzz_input.h"

#include "crypto/p256.h"
#include "crypto/x25519.h"
#include "debug/probes.h"
#include "net/socket.h"
#include "net/tls.h"
#include "net/tls13.h"
#include "net/tls_socket.h"
#include "../host/tls_revocation_fixtures.h"
#include "x509_sig_verdict_impl.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

using namespace duetos;
using namespace duetos::net::tls;
using Bytes = std::vector<u8>;

namespace duetos::core
{
u64 RandomU64()
{
    return 0x5A5A5A5A5A5A5A5Aull;
}
bool RandomIsSeeded()
{
    return true;
}
void RandomFillBytes(void* buf, u64 len)
{
    std::memset(buf, 0x5A, len);
}
} // namespace duetos::core

// TlsSocketConnect is not driven: the connection runs over a TlsTransport.
namespace duetos::net
{
i32 SocketAlloc(u16, u16)
{
    return -1;
}
void SocketRelease(u32) {}
void SocketSetTcpNodelay(u32, bool) {}
bool SocketConnect(u32, Ipv4Address, u16)
{
    return false;
}
i64 SocketSendStream(u32, const u8*, u32)
{
    return -1;
}
i64 SocketRecvStream(u32, u8*, u32)
{
    return -1;
}
void SocketSetRecvTimeout(u32, u64) {}
} // namespace duetos::net

namespace
{

constexpr const char* kHost = "fuzz.duetos.test";

// The client's side of the key exchange; the seeds repeat the session id.
struct Material
{
    u8 random[32];
    u8 pms[48];
    u8 x25519[32];
    u8 p256[32];
    u8 session_id[32];
};
constexpr Material MakeMaterial()
{
    Material m{};
    for (u32 i = 0; i < 32; ++i)
    {
        m.random[i] = static_cast<u8>(0x30 + i);
        m.x25519[i] = static_cast<u8>(0x11 + i);
        m.p256[i] = static_cast<u8>(0x66 + i);
        m.session_id[i] = static_cast<u8>(0x70 + i);
    }
    for (u32 i = 0; i < 48; ++i)
        m.pms[i] = static_cast<u8>(0x90 + i);
    m.pms[0] = m.pms[1] = 3;
    return m;
}
constexpr Material kClient = MakeMaterial();

u32 g_established = 0; // connections that came up, over all inputs
bool g_trust_chain = true;
bool g_not_revoked = true;

bool VerifyChain(const u8* leaf, u32 leaf_len, const u8* const* chain, const u32* chain_lens, u32 count, const char*,
                 void*)
{
    fuzzin::Touch(leaf, leaf_len);
    for (u32 i = 0; i < count; ++i)
        fuzzin::Touch(chain[i], chain_lens[i]);
    return g_trust_chain;
}

const TlsRevocationChecker kChecker = {
    16,
    [](void*, const char*) {},
    [](void*, const u8* leaf, u32 len, const u8* const* chain, const u32* lens, u32 count)
    { (void)VerifyChain(leaf, len, chain, lens, count, nullptr, nullptr); },
    [](void*, const u8* der, u32 len)
    {
        fuzzin::Touch(der, len);
        return true;
    },
    [](void*, TlsRevocationInfo* out)
    {
        *out = {g_not_revoked ? TlsRevocationState::Good : TlsRevocationState::Revoked, TlsRevocationSource::Staple,
                false, nullptr};
        return g_not_revoked;
    },
    [](void*) {}};

Bytes HonestFinished(const Tls13KeySchedule& ks, const Transcript& tr)
{
    u8 hash[32];
    TranscriptSnapshot(&tr, hash);
    Bytes m{kHandshakeFinished, 0, 0, 32};
    m.resize(36);
    FUZZ_ASSERT(Tls13FinishedVerifyData(ks.server_handshake_traffic_secret, hash, m.data() + 4));
    return m;
}

struct Server
{
    fuzzin::Cursor* in = nullptr;
    TlsSocketState* sock = nullptr;
    const Tls13ResumptionTicket* ticket = nullptr; // what the previous connection was given
    Tls13ResumptionTicket next_ticket{};
    Bytes out; // wire bytes the client has not read yet
    usize pos = 0;
    Transcript tr{};
    Bytes hello; // plaintext handshake bytes up to a complete message
    Tls13KeySchedule ks{};
    Tls13TrafficKeys hs_keys{};
    bool hs_ready = false;
    bool used_psk = false;
    bool ended = false;

    void Put(const Bytes& b) { out.insert(out.end(), b.begin(), b.end()); }

    void PutRecord(u8 type, const u8* p, usize n)
    {
        const Bytes head{type, 3, 3, static_cast<u8>(n >> 8), static_cast<u8>(n)};
        Put(head);
        out.insert(out.end(), p, p + n);
    }

    // ClientHello (or the second one after a retry) joins the transcript.
    i64 OnWrite(const u8* p, u32 n)
    {
        fuzzin::Touch(p, n);
        for (u32 off = 0; !hs_ready && n - off > 5;)
        {
            const u32 len = (static_cast<u32>(p[off + 3]) << 8) | p[off + 4];
            FUZZ_ASSERT(len <= n - off - 5);
            if (p[off] == kContentHandshake && len > 0 && p[off + 5] == kHandshakeClientHello)
                TranscriptUpdate(&tr, p + off + 5, len);
            off += 5 + len;
        }
        return n;
    }

    void OnServerHello(const u8* msg, u32 len)
    {
        Tls13ServerHello sh{};
        if (!Tls13ParseServerHello(msg + 4, len - 4, &sh) || sh.selected_version != kVersionTls13)
            return;
        if (sh.is_hrr)
        {
            u8 synthetic[36] = {0xFE, 0, 0, 32};
            TranscriptSnapshot(&tr, synthetic + 4);
            TranscriptInit(&tr);
            TranscriptUpdate(&tr, synthetic, sizeof synthetic);
            TranscriptUpdate(&tr, msg, len);
            return;
        }
        u8 shared[32];
        if (sh.key_share_group == kGroupSecp256r1)
        {
            if (!crypto::P256Ecdh(kClient.p256, sh.key_share, shared))
                return;
        }
        else
        {
            crypto::X25519(shared, kClient.x25519, sh.key_share);
        }
        used_psk = sh.has_psk;
        const u8* psk = sh.has_psk && ticket != nullptr && ticket->valid ? ticket->psk : nullptr;
        TranscriptUpdate(&tr, msg, len);
        u8 hash[32];
        TranscriptSnapshot(&tr, hash);
        hs_ready = Tls13DeriveHandshakeSecretsEx(&ks, psk, shared, hash) &&
                   Tls13DeriveTrafficKeys(ks.server_handshake_traffic_secret, &hs_keys);
    }

    void Plain(const Bytes& b, bool split)
    {
        const usize cut = split ? b.size() / 2 : b.size();
        PutRecord(kContentHandshake, b.data(), cut);
        if (split)
            PutRecord(kContentHandshake, b.data() + cut, b.size() - cut);
        if (hs_ready)
            return;
        hello.insert(hello.end(), b.begin(), b.end());
        while (hello.size() >= 4)
        {
            const usize need =
                4 + ((static_cast<usize>(hello[1]) << 16) | (static_cast<usize>(hello[2]) << 8) | hello[3]);
            if (hello.size() < need)
                break;
            if (hello[0] == kHandshakeServerHello)
                OnServerHello(hello.data(), static_cast<u32>(need));
            hello.erase(hello.begin(), hello.begin() + static_cast<std::ptrdiff_t>(need));
        }
    }

    bool Tls12Ready() const
    {
        return sock->conn.state == State::SentClientKeyAndFinish ||
               (sock->version == kVersionTls12 && ConnectionIsEstablished(&sock->conn));
    }

    // Seal `b` under the keys the client reads with next. Without any keys yet
    // it goes out unprotected.
    void Seal(u8 type, const Bytes& b, bool split)
    {
        const usize cut = split ? b.size() / 2 : b.size();
        const Connection& c = sock->conn;
        u64 seq12 = c.server_seq;
        Tls13TrafficKeys app = sock->t13.read;
        for (u32 part = 0; part < (split ? 2u : 1u); ++part)
        {
            const u8* p = b.data() + (part == 0 ? 0 : cut);
            const u32 n = static_cast<u32>(part == 0 ? cut : b.size() - cut);
            Bytes rec(n + 64);
            u32 len = 0;
            if (sock->t13.active)
                len = Tls13EncryptRecord(&app, type, p, n, rec.data(), static_cast<u32>(rec.size()));
            else if (hs_ready)
                len = Tls13EncryptRecord(&hs_keys, type, p, n, rec.data(), static_cast<u32>(rec.size()));
            else if (Tls12Ready())
                len = TlsEncryptRecord(c.server_write_key, c.server_iv_salt, seq12++, type, p, n, rec.data(),
                                       static_cast<u32>(rec.size()));
            if (len == 0)
            {
                PutRecord(type, p, n);
                continue;
            }
            rec.resize(len);
            Put(rec);
        }
    }

    void SealedHandshake(Bytes b, bool split, bool finish)
    {
        if (sock->t13.active)
        {
            // Remember the resumption secret the client is about to derive.
            if (b.size() >= 4 && b[0] == kHandshakeNewSessionTicket)
            {
                const u32 body = (static_cast<u32>(b[1]) << 16) | (static_cast<u32>(b[2]) << 8) | b[3];
                Tls13ResumptionTicket t{};
                if (body <= b.size() - 4 &&
                    Tls13ProcessNewSessionTicket(sock->t13.resumption_master_secret, b.data() + 4, body, 0, &t))
                    next_ticket = t;
            }
        }
        else if (hs_ready)
        {
            TranscriptUpdate(&tr, b.data(), static_cast<u32>(b.size()));
            if (finish)
            {
                const Bytes fin = HonestFinished(ks, tr);
                b.insert(b.end(), fin.begin(), fin.end());
            }
        }
        Seal(kContentHandshake, b, split);
    }

    // Returns false when the server has nothing more to say.
    bool Step()
    {
        if (ended || in->n == 0)
            return false;
        const u8 kind = in->U8();
        if ((kind & 7u) == 5u)
        {
            ended = true;
            return false;
        }
        const bool split = (kind & 8u) != 0;
        const u8* p = nullptr;
        const usize n = (kind & 7u) == 4u ? in->Take(0, &p) : in->Take(in->U16(), &p);
        const Bytes b(p, p + n);
        switch (kind & 7u)
        {
        case 0:
            Put(b);
            break;
        case 1:
            Plain(b, split);
            break;
        case 2:
            SealedHandshake(b, split, (kind & 16u) != 0);
            break;
        case 3:
            if (!b.empty())
                Seal(b[0], Bytes(b.begin() + 1, b.end()), split);
            break;
        case 4:
        {
            const u8 one = 1;
            PutRecord(kContentChangeCipherSpec, &one, 1);
            const Connection& c = sock->conn;
            if (c.state == State::SentClientKeyAndFinish)
            {
                Bytes rec(128);
                rec.resize(TlsBuildEncryptedFinished(c.master_secret, c.transcript, c.server_write_key,
                                                     c.server_iv_salt, c.server_seq, false, rec.data(), 128));
                Put(rec);
            }
            break;
        }
        default:
            if (!b.empty())
                PutRecord(b[0], b.data() + 1, b.size() - 1);
            break;
        }
        return true;
    }

    i64 OnRead(u8* buf, u32 len)
    {
        while (pos == out.size())
        {
            out.clear();
            pos = 0;
            if (!Step())
                return 0;
        }
        const usize n = std::min<usize>(len, out.size() - pos);
        std::memcpy(buf, out.data() + pos, n);
        pos += n;
        return static_cast<i64>(n);
    }
};

void RunTls(fuzzin::Cursor cur, u8 opt)
{
    TlsSocketClearSessionCache();
    Tls13ResumptionTicket ticket{};
    for (u32 round = 0; round < 3 && cur.n != 0; ++round)
    {
        const auto sock = std::make_unique<TlsSocketState>();
        Server srv{};
        srv.in = &cur;
        srv.sock = sock.get();
        srv.ticket = &ticket;
        TranscriptInit(&srv.tr);
        const TlsTransport t{[](void* c, u8* b, u32 n) { return static_cast<Server*>(c)->OnRead(b, n); },
                             [](void* c, const u8* b, u32 n) { return static_cast<Server*>(c)->OnWrite(b, n); }, &srv};
        const bool up = TlsSocketHandshakeWithKeysP256(sock.get(), t, kHost, kClient.random, kClient.pms,
                                                       kClient.x25519, kClient.session_id, kClient.p256);
        FUZZ_ASSERT(up == ConnectionIsEstablished(&sock->conn));
        g_established += up;
        if (up)
        {
            // Only a server that holds the secret of an earlier, accepted
            // connection may skip the certificate, and only RSA key exchange
            // proves the key by decrypting instead of signing.
            const bool resumed = sock->version == kVersionTls13 && srv.used_psk && ticket.valid;
            const bool rsa_kex =
                sock->version == kVersionTls12 && sock->conn.negotiated_cipher == kCipherTlsRsaAes128GcmSha256;
            FUZZ_ASSERT(resumed || g_trust_chain);
            FUZZ_ASSERT(resumed || g_not_revoked);
            FUZZ_ASSERT(resumed || rsa_kex || sigverdict::g_signatures_valid);

            static constexpr u8 kRequest[] = "GET / HTTP/1.1\r\n\r\n";
            FUZZ_ASSERT(TlsSocketSend(sock.get(), kRequest, sizeof kRequest) == sizeof kRequest);
            static constexpr u32 kSizes[4] = {4096, 1, 17, 20000};
            Bytes buf(kSizes[opt >> 6u]);
            for (;;)
            {
                const i64 n = TlsSocketRecv(sock.get(), buf.data(), static_cast<u32>(buf.size()));
                if (n <= 0)
                    break;
                FUZZ_ASSERT(static_cast<usize>(n) <= buf.size());
            }
            // Whatever ended it, the connection is retired.
            FUZZ_ASSERT(TlsSocketRecv(sock.get(), buf.data(), static_cast<u32>(buf.size())) < 0);
        }
        FUZZ_ASSERT(!sock->t13.active);
        if (srv.next_ticket.valid)
            ticket = srv.next_ticket;
        TlsSocketClose(sock.get());
    }
}

void RunQuic(fuzzin::Cursor cur, u8 opt)
{
    static constexpr u8 kParams[] = {0x01, 0x02, 0x40, 0x64, 0x04, 0x04, 0x80, 0x01, 0x00, 0x00};
    static constexpr u8 kCert[64] = {0x30, 0x3E};
    const auto c = std::make_unique<Tls13Client>();
    Bytes out(4096);
    if (Tls13ClientStartQuic(c.get(), kClient.random, kClient.x25519, kHost, "doq", kParams, sizeof kParams,
                             VerifyChain, nullptr, out.data(), static_cast<u32>(out.size())) == 0)
        __builtin_trap();
    if ((opt & 32u) != 0)
    {
        const Tls13ClientAuthConfig auth{kCert,
                                         sizeof kCert,
                                         nullptr,
                                         nullptr,
                                         0,
                                         kSigEcdsaSecp256r1Sha256,
                                         [](u16, const u8* content, u32 len, u8* sig, u32 cap, u32* sig_len, void*)
                                         {
                                             fuzzin::Touch(content, len);
                                             FUZZ_ASSERT(cap >= 70);
                                             std::memset(sig, 0x31, 70);
                                             *sig_len = 70;
                                             return true;
                                         },
                                         nullptr};
        Tls13ClientSetClientAuth(c.get(), &auth);
    }
    Tls13Result r = Tls13Result::NeedMore;
    while (cur.n != 0 && r != Tls13Result::Failed)
    {
        const u8 kind = cur.U8();
        Bytes data;
        auto level = static_cast<Tls13QuicLevel>(kind & 3u);
        if ((kind & 3u) == 3u)
        {
            level = Tls13QuicLevel::Handshake;
            if (c->state != Tls13State::WaitFinished)
                continue;
            data = HonestFinished(c->ks, c->transcript);
        }
        else
        {
            const u8* p = nullptr;
            const usize n = cur.Take(cur.U16(), &p);
            data.assign(p, p + n);
        }
        out = Bytes((kind & 8u) != 0 ? data.size() + 1 : 4096);
        u32 wrote = 0;
        r = Tls13ClientFeedQuicCrypto(c.get(), level, data.data(), static_cast<u32>(data.size()), out.data(),
                                      static_cast<u32>(out.size()), &wrote);
        FUZZ_ASSERT(wrote <= out.size());
        if (r == Tls13Result::Established)
        {
            ++g_established;
            FUZZ_ASSERT(g_trust_chain && sigverdict::g_signatures_valid);
            FUZZ_ASSERT(c->quic_alpn_verified && c->quic_peer_tp_received);
        }
        u8 client_hs[32];
        u8 server_hs[32];
        (void)Tls13ClientGetQuicHandshakeSecrets(c.get(), client_hs, server_hs);
    }
    Tls13ClientWipe(c.get());
}

// --- Known-good handshakes, in the input format --------------------------------

void Append(Bytes* to, const Bytes& b)
{
    to->insert(to->end(), b.begin(), b.end());
}
Bytes Message(u8 type, const Bytes& body)
{
    Bytes m{type, 0, static_cast<u8>(body.size() >> 8), static_cast<u8>(body.size())};
    Append(&m, body);
    return m;
}
Bytes StepOf(u8 kind, const Bytes& b)
{
    Bytes s{kind, static_cast<u8>(b.size()), static_cast<u8>(b.size() >> 8)};
    Append(&s, b);
    return s;
}
// `version` 13 answers with X25519 and TLS_AES_128_GCM_SHA256, 12 with
// ECDHE-ECDSA; a QUIC client sends no session id.
Bytes ServerHello(u32 version, bool quic)
{
    Bytes b{3, 3};
    b.insert(b.end(), 32, 0xC0);
    if (version == 13 && !quic)
    {
        b.push_back(32);
        b.insert(b.end(), kClient.session_id, kClient.session_id + 32);
    }
    else
    {
        b.push_back(0);
    }
    if (version == 13)
    {
        Append(&b, {0x13, 0x01, 0, 0, 46, 0, 0x2B, 0, 2, 3, 4, 0, 0x33, 0, 36, 0, 0x1D, 0, 32, 9});
        b.insert(b.end(), 31, 0); // the base point
    }
    else
    {
        Append(&b, {0xC0, 0x2B, 0, 0, 5, 0xFF, 0x01, 0, 1, 0});
    }
    return Message(kHandshakeServerHello, b);
}

void CheckGoodHandshakes()
{
    using tls_revocation_fixtures::k_ec_leaf;
    constexpr u8 kLen = 3; // a certificate's length has three bytes
    const auto put24 = [](Bytes* b, usize n) { Append(b, {0, static_cast<u8>(n >> 8), static_cast<u8>(n)}); };
    const Bytes leaf(k_ec_leaf, k_ec_leaf + sizeof k_ec_leaf);
    const Bytes signature{4, 3, 0, 10, 0x30, 8, 2, 2, 0x11, 0x22, 2, 2, 0x33, 0x44}; // ecdsa_secp256r1_sha256

    Bytes cert13{0};
    put24(&cert13, leaf.size() + kLen + 2);
    put24(&cert13, leaf.size());
    Append(&cert13, leaf);
    Append(&cert13, {0, 0});
    Bytes flight = Message(kHandshakeCertificate, cert13);
    Append(&flight, Message(15, signature)); // CertificateVerify

    Bytes cert12;
    put24(&cert12, leaf.size() + kLen);
    put24(&cert12, leaf.size());
    Append(&cert12, leaf);
    Bytes exchange{3, 0, 0x1D, 32, 9};
    exchange.insert(exchange.end(), 31, 0);
    Append(&exchange, signature);

    // TLS 1.3: ServerHello, then everything else sealed with a right Finished.
    Bytes tls13 = {0};
    Append(&tls13, StepOf(1, ServerHello(13, false)));
    Bytes sealed = Message(8, {0, 0}); // EncryptedExtensions
    Append(&sealed, flight);
    Append(&tls13, StepOf(2 | 16, sealed));
    // TLS 1.2: one plaintext flight, ChangeCipherSpec and the Finished.
    Bytes tls12 = {0};
    Bytes plain = ServerHello(12, false);
    Append(&plain, Message(kHandshakeCertificate, cert12));
    Append(&plain, Message(12, exchange));
    Append(&plain, Message(14, {})); // ServerHelloDone
    Append(&tls12, StepOf(1, plain));
    tls12.push_back(4);
    // QUIC: ALPN "doq" and one transport parameter.
    Bytes quic = {16};
    Append(&quic, StepOf(0, ServerHello(13, true)));
    Bytes extensions = Message(8, {0, 20, 0, 0x10, 0, 6, 0, 4, 3, 'd', 'o', 'q', 0, 0x39, 0, 6, 4, 4, 0x80, 1, 0, 0});
    Append(&extensions, flight);
    Append(&quic, StepOf(1, extensions));
    quic.push_back(3);

    for (Bytes* input : {&tls13, &tls12, &quic})
    {
        g_established = 0;
        LLVMFuzzerTestOneInput(input->data(), input->size());
        FUZZ_ASSERT(g_established == 1);
        // The same flight with a wrong signature stays down.
        (*input)[0] |= 1u;
        LLVMFuzzerTestOneInput(input->data(), input->size());
        FUZZ_ASSERT(g_established == 1);
    }
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    CheckGoodHandshakes();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2 || size > 65536)
        return 0;
    fuzzin::Cursor cur{data, size};
    const u8 opt = cur.U8();
    sigverdict::g_signatures_valid = (opt & 1u) == 0;
    g_trust_chain = (opt & 2u) == 0;
    g_not_revoked = (opt & 12u) != 12u;
    TlsSocketSetVerifier(VerifyChain, nullptr);
    FUZZ_ASSERT(TlsSocketSetRevocationChecker((opt & 4u) != 0 ? &kChecker : nullptr));
    if ((opt & 16u) != 0)
        RunQuic(cur, opt);
    else
        RunTls(cur, opt);
    return 0;
}
