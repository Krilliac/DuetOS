#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

    // Mirrors `DuetosTlsRecordView` in
    // kernel/net/tls_rust/src/lib.rs. C++ tls.cpp copies the
    // fields into the existing `duetos::net::tls::RecordView`
    // declared in tls.h — the two shapes are equivalent but the
    // C++ struct stays as the public API so callers don't pick up
    // a Rust-name field.
    typedef struct DuetosTlsRecordView
    {
        uint8_t content_type;
        uint16_t version;
        uint16_t length;
        const uint8_t* payload;
    } DuetosTlsRecordView;

    typedef struct DuetosTlsHandshakeView
    {
        uint8_t kind;
        uint32_t length;
        const uint8_t* body;
    } DuetosTlsHandshakeView;

    typedef struct DuetosTlsServerKeyExchangeView
    {
        uint16_t named_curve;
        uint16_t sig_scheme;
        uint32_t params_len;
        uint16_t sig_len;
        uint8_t point_len;        // 32 (x25519) or 65 (secp256r1 uncompressed)
        uint8_t server_pubkey[65];
        const uint8_t* signature;
    } DuetosTlsServerKeyExchangeView;

    bool duetos_tls_peek_record(const uint8_t* buf, uint32_t len, DuetosTlsRecordView* out);
    bool duetos_tls_peek_handshake(const uint8_t* buf, uint32_t len, DuetosTlsHandshakeView* out);
    bool duetos_tls_parse_server_hello(const uint8_t* body, uint32_t len, uint8_t server_random[32],
                                       uint16_t* out_cipher);
    bool duetos_tls_parse_certificate_leaf(const uint8_t* body, uint32_t len, const uint8_t** out_leaf_der,
                                           uint32_t* out_leaf_len);
    bool duetos_tls_parse_server_hello_done(const uint8_t* body, uint32_t len);
    bool duetos_tls_parse_server_key_exchange(const uint8_t* body, uint32_t len, DuetosTlsServerKeyExchangeView* out);

    // ---- TLS 1.3 (RFC 8446) ingress parsers --------------------------
    // Mirror `DuetosTls13ServerHello`, `DuetosTls13NewSessionTicket`,
    // and `DuetosTls13Certificate` in kernel/net/tls_rust/src/lib.rs
    // (#[repr(C)], same field order).

    typedef struct DuetosTls13ServerHello
    {
        uint8_t random[32];
        uint16_t legacy_version;   // must be 0x0303
        uint16_t selected_version; // 0x0304 iff supported_versions present, else == legacy_version
        uint16_t cipher;
        uint16_t key_share_group; // 0x001D or 0x0017 for ServerHello; selected_group for HRR; 0 if absent
        uint8_t key_share[65];    // valid iff has_key_share: 32 bytes (x25519) or 65 (secp256r1)
        uint8_t has_key_share;    // 0/1
        uint8_t is_hrr;           // random == HelloRetryRequest magic
        uint8_t session_id_len;   // <= 32
        uint8_t session_id[32];
        uint8_t has_cookie;    // 0/1 (populated ONLY when is_hrr != 0 and EXT_COOKIE present)
        uint16_t cookie_len;   // cookie byte length iff has_cookie != 0
        uint16_t psk_identity; // selected_identity (populated ONLY on non-HRR TLS 1.3 SH when has_psk != 0)
        const uint8_t* cookie; // aliases caller's `body` iff has_cookie != 0
        uint8_t has_psk;       // 0/1
        uint8_t _pad[7];
    } DuetosTls13ServerHello;

    typedef struct DuetosTls13NewSessionTicket
    {
        uint32_t ticket_lifetime;
        uint32_t ticket_age_add;
        const uint8_t* nonce;  // aliases caller's `body` (NULL iff nonce_len == 0)
        const uint8_t* ticket; // aliases caller's `body`
        uint32_t max_early_data;
        uint16_t ticket_len;
        uint8_t nonce_len;
        uint8_t has_early_data;
    } DuetosTls13NewSessionTicket;

    // Pointers alias the caller's `body`; intermediates beyond 8 are
    // silently dropped.
    typedef struct DuetosTls13Certificate
    {
        const uint8_t* leaf;
        uint32_t leaf_len;
        const uint8_t* inter[8];
        uint32_t inter_len[8];
        uint32_t inter_count;
    } DuetosTls13Certificate;

    // Parsed TLS 1.3 CertificateRequest (RFC 8446 §4.3.2). `context` aliases
    // the caller's `body` (NULL iff `context_len == 0`).
    typedef struct DuetosTls13CertRequest
    {
        const uint8_t* context;
        uint8_t context_len;
        uint8_t sig_alg_count;
        uint16_t sig_algs[16];
    } DuetosTls13CertRequest;

    // Bitmask of extensions the client actually offered that the server is
    // permitted to echo inside EncryptedExtensions (RFC 8446 §4.2).
#define DUETOS_TLS13_EE_SERVER_NAME 0x01u
#define DUETOS_TLS13_EE_SUPPORTED_GROUPS 0x02u
#define DUETOS_TLS13_EE_RECORD_SIZE_LIMIT 0x04u
#define DUETOS_TLS13_EE_EARLY_DATA 0x08u

    bool duetos_tls13_parse_server_hello(const uint8_t* body, uint32_t len, DuetosTls13ServerHello* out);
    bool duetos_tls13_parse_certificate(const uint8_t* body, uint32_t len, DuetosTls13Certificate* out);
    bool duetos_tls13_parse_certificate_with_ocsp(const uint8_t* body, uint32_t len, bool allow_status_request,
                                                  DuetosTls13Certificate* out, const uint8_t** out_ocsp_der,
                                                  uint32_t* out_ocsp_len);
    bool duetos_tls13_parse_certificate_request(const uint8_t* body, uint32_t len, DuetosTls13CertRequest* out);
    bool duetos_tls13_parse_encrypted_extensions(const uint8_t* body, uint32_t len, uint32_t allowed_mask);
    bool duetos_tls13_parse_cert_verify(const uint8_t* body, uint32_t len, uint16_t* out_algorithm,
                                        const uint8_t** out_sig, uint32_t* out_sig_len);
    bool duetos_tls13_strip_inner_plaintext(const uint8_t* pt, uint32_t len, uint8_t* out_content_type,
                                            uint32_t* out_payload_len);
    bool duetos_tls13_parse_new_session_ticket(const uint8_t* body, uint32_t len, DuetosTls13NewSessionTicket* out);

#ifdef __cplusplus
}
#endif
