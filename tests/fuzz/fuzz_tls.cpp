// DuetOS — TLS 1.2 record + handshake parser fuzz harness.
//
// TlsPeekRecord / TlsPeekHandshake / TlsParseServerHello /
// TlsParseCertificateLeaf / TlsParseServerHelloDone walk byte
// streams arriving from a TLS server — fully attacker-
// controlled when the peer is hostile. The parsers chain into
// crypto::x509::Parse on the certificate path, which feeds the
// ASN.1/X.509 walker that the asn1 + x509 fuzzers already
// cover. This harness adds upstream coverage so a malformed
// TLS record header / handshake length / Certificate-message
// length-prefix encoding gets caught BEFORE it reaches the
// X.509 parser.
//
// The TLS 1.3 ingress parsers (ServerHello / HelloRetryRequest,
// Certificate, EncryptedExtensions, CertificateVerify, inner-
// plaintext padding strip, NewSessionTicket) are driven through
// their raw Rust FFI entry points from duetos_tls.h.
//
// The harness selects which parser to drive via the low nibble of
// the first input byte; the rest of the input is the body. That
// way one corpus exercises all parser entry points and libFuzzer's
// coverage-guided mutator distributes input among them.

#include "net/tls.h"
#include "debug/probes.h"
#include "duetos_tls.h"

#include <cstddef>
#include <cstdint>

// ec.cpp's boot self-test fires KBP_PROBE_V on a failed sub-check; the
// harness never runs the self-test, so a no-op ProbeFire satisfies the link.
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1 || size > (1u << 16))
        return 0;

    const uint8_t sel = data[0];
    const duetos::u8* body = reinterpret_cast<const duetos::u8*>(data) + 1;
    const duetos::u32 body_len = static_cast<duetos::u32>(size - 1);

    // Fourteen targets, dispatched by the low nibble of the selector.
    switch (sel & 0xF)
    {
    case 0:
    {
        duetos::net::tls::RecordView v{};
        (void)duetos::net::tls::TlsPeekRecord(body, body_len, &v);
        break;
    }
    case 1:
    {
        duetos::net::tls::HandshakeView v{};
        (void)duetos::net::tls::TlsPeekHandshake(body, body_len, &v);
        break;
    }
    case 2:
    {
        duetos::u8 sr[duetos::net::tls::kServerRandomBytes];
        duetos::u16 cipher = 0;
        (void)duetos::net::tls::TlsParseServerHello(body, body_len, sr, &cipher);
        break;
    }
    case 3:
    {
        const duetos::u8* leaf = nullptr;
        duetos::u32 leaf_len = 0;
        (void)duetos::net::tls::TlsParseCertificateLeaf(body, body_len, &leaf, &leaf_len);
        break;
    }
    case 4:
        (void)duetos::net::tls::TlsParseServerHelloDone(body, body_len);
        break;
    case 5:
    {
        DuetosTls13ServerHello sh{};
        if (duetos_tls13_parse_server_hello(body, body_len, &sh) && sh.has_cookie != 0 && sh.cookie != nullptr)
        {
            volatile uint8_t sink = 0;
            for (uint16_t i = 0; i < sh.cookie_len; ++i)
                sink = static_cast<uint8_t>(sink ^ sh.cookie[i]);
        }
        break;
    }
    case 6:
    {
        DuetosTls13Certificate cert{};
        (void)duetos_tls13_parse_certificate(body, body_len, &cert);
        break;
    }
    case 7:
        (void)duetos_tls13_parse_encrypted_extensions(body, body_len, static_cast<uint32_t>((sel >> 4) & 0x7u));
        break;
    case 8:
    {
        uint16_t algorithm = 0;
        const uint8_t* sig = nullptr;
        uint32_t sig_len = 0;
        (void)duetos_tls13_parse_cert_verify(body, body_len, &algorithm, &sig, &sig_len);
        break;
    }
    case 9:
    {
        uint8_t content_type = 0;
        uint32_t payload_len = 0;
        (void)duetos_tls13_strip_inner_plaintext(body, body_len, &content_type, &payload_len);
        break;
    }
    case 10:
    {
        DuetosTlsServerKeyExchangeView raw{};
        (void)duetos_tls_parse_server_key_exchange(body, body_len, &raw);
        duetos::net::tls::ServerKeyExchangeView ske{};
        (void)duetos::net::tls::TlsParseServerKeyExchange(body, body_len, &ske);
        break;
    }
    case 11:
    {
        // Drive the TLS 1.2 ECDHE/RSA state machine directly on fuzzed server
        // records (keep Connection static so the ~19 KiB struct stays off stack).
        static duetos::net::tls::Connection conn{};
        static constexpr duetos::u8 kClientRand[duetos::net::tls::kClientRandomBytes] = {1};
        static constexpr duetos::u8 kPms[duetos::net::tls::kPreMasterSecretBytes] = {0x03, 0x03, 0x42};
        static constexpr duetos::u8 kPriv[duetos::net::tls::kX25519KeyBytes] = {0x55};
        duetos::u8 out[1024];
        if (duetos::net::tls::ConnectionStart(&conn, kClientRand, kPms, "fuzz.duetos.test", out, sizeof(out)) > 0)
        {
            duetos::net::tls::ConnectionSetEcdheKey(&conn, kPriv);
            auto nz = []() -> duetos::u8 { return 0x42; };
            (void)duetos::net::tls::ConnectionFeed(&conn, body, body_len, out, sizeof(out), nz);
            duetos::net::tls::ConnectionWipeSecrets(&conn);
        }
        break;
    }
    case 12:
    {
        DuetosTls13NewSessionTicket nst{};
        if (duetos_tls13_parse_new_session_ticket(body, body_len, &nst))
        {
            volatile uint8_t sink = 0;
            if (nst.nonce != nullptr)
            {
                for (uint8_t i = 0; i < nst.nonce_len; ++i)
                    sink = static_cast<uint8_t>(sink ^ nst.nonce[i]);
            }
            if (nst.ticket != nullptr)
            {
                for (uint16_t i = 0; i < nst.ticket_len; ++i)
                    sink = static_cast<uint8_t>(sink ^ nst.ticket[i]);
            }
        }
        break;
    }
    case 13:
    {
        // Construct HRR or PSK ServerHello prefixes around fuzzed extension
        // bytes so coverage reaches cookie / selected_group / psk_identity.
        if (body_len <= 1024)
        {
            uint8_t synthetic[2 + 32 + 1 + 2 + 1 + 2 + 1024];
            uint32_t off = 0;
            synthetic[off++] = 0x03;
            synthetic[off++] = 0x03;
            if ((sel & 0x10u) != 0)
            {
                static constexpr uint8_t kHrrRandom[32] = {
                    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
                    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};
                for (uint32_t i = 0; i < 32; ++i)
                    synthetic[off++] = kHrrRandom[i];
            }
            else
            {
                for (uint32_t i = 0; i < 32; ++i)
                    synthetic[off++] = static_cast<uint8_t>(0x10u + i);
            }
            synthetic[off++] = 0x00; // session_id_len
            synthetic[off++] = 0x13;
            synthetic[off++] = 0x01; // TLS_AES_128_GCM_SHA256
            synthetic[off++] = 0x00; // compression
            synthetic[off++] = static_cast<uint8_t>((body_len >> 8) & 0xFFu);
            synthetic[off++] = static_cast<uint8_t>(body_len & 0xFFu);
            for (duetos::u32 i = 0; i < body_len; ++i)
                synthetic[off++] = body[i];
            DuetosTls13ServerHello sh{};
            if (duetos_tls13_parse_server_hello(synthetic, off, &sh) && sh.has_cookie != 0 && sh.cookie != nullptr)
            {
                volatile uint8_t sink = 0;
                for (uint16_t i = 0; i < sh.cookie_len; ++i)
                    sink = static_cast<uint8_t>(sink ^ sh.cookie[i]);
            }
        }
        break;
    }
    default:
    {
        // Run them all so a chained-record-then-handshake-then-cert
        // input still exercises the full path even if the selector
        // accidentally picks a high bit.
        duetos::net::tls::RecordView rv{};
        (void)duetos::net::tls::TlsPeekRecord(body, body_len, &rv);
        duetos::net::tls::HandshakeView hv{};
        (void)duetos::net::tls::TlsPeekHandshake(body, body_len, &hv);
        duetos::net::tls::ServerKeyExchangeView ske{};
        (void)duetos::net::tls::TlsParseServerKeyExchange(body, body_len, &ske);
        DuetosTls13NewSessionTicket nst{};
        (void)duetos_tls13_parse_new_session_ticket(body, body_len, &nst);
        break;
    }
    }
    return 0;
}
