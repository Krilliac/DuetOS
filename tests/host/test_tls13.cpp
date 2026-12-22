// tests/host/test_tls13.cpp
//
// Hosted regression suite for the TLS 1.3 (RFC 8446) client in
// kernel/net/tls13.{h,cpp}, its wiring into kernel/net/tls_socket.cpp
// (TLS 1.3 negotiation + seamless TLS 1.2 fallback) and the Rust-backed
// ingress parsers in kernel/net/tls_rust (duetos_tls13_*).
//
// What is pinned here:
//   * RFC 8448 §3 ("Simple 1-RTT Handshake") known answers: HKDF-Expand-
//     Label, Early/Handshake/Master secrets, handshake + application
//     traffic secrets, keys, IVs, finished keys + verify_data, AEAD records
//     in both directions, and a byte-exact REPLAY of the RFC's server flight
//     through Tls13Client (incl. the RFC's real RSA-PSS CertificateVerify)
//     that must reproduce the RFC's client Finished record bit for bit.
//   * An end-to-end synthetic TLS 1.3 server <-> TlsSocket loopback over an
//     in-memory pipe: ClientHello -> ServerHello(X25519) -> EncryptedExt-
//     ensions -> Certificate -> CertificateVerify (RSA-PSS AND ECDSA-P256,
//     valid + tampered) -> Finished -> client Finished -> bidirectional
//     encrypted application data, KeyUpdate, NewSessionTicket, close_notify.
//   * Negative security tests: tampered AEAD tag, wrong sequence number,
//     sequence exhaustion, all-zero X25519 shared secret, RFC 8446 §4.1.3
//     downgrade sentinel, HelloRetryRequest, bad Finished, bad signature,
//     key-type mismatch, session-id echo mismatch, missing/rejecting
//     certificate verifier, malformed/truncated handshake messages.
//   * The TLS 1.2 fallback path against a synthetic TLS 1.2 RSA server.
//
// The test servers need private-key operations the kernel never performs
// (RSA-PSS sign, ECDSA sign, RSA decrypt). They are built from the kernel
// bigint: RSA via ModExp with the private exponent, ECDSA via a FIXED
// per-test nonce (r, k^-1 precomputed offline) so s = k^-1 (e + r d) mod n
// needs only mul/add/mod. Fixed-nonce ECDSA is insecure and used for tests
// only — the keys here are throwaway test material.

#include "host_test_helper.h"

#include "crypto/aes_gcm.h"
#include "crypto/bigint.h"
#include "crypto/hmac.h"
#include "crypto/p256.h"
#include "crypto/rsa.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "crypto/x25519.h"
#include "debug/probes.h"
#include "net/socket.h"
#include "net/tls.h"
#include "net/tls13.h"
#include "net/tls_socket.h"
#include "duetos_tls.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

static_assert(sizeof(DuetosTls13ServerHello) == 168, "DuetosTls13ServerHello ABI size mismatch");
static_assert(offsetof(DuetosTls13ServerHello, has_cookie) == 140, "has_cookie offset");
static_assert(offsetof(DuetosTls13ServerHello, cookie_len) == 142, "cookie_len offset");
static_assert(offsetof(DuetosTls13ServerHello, psk_identity) == 144, "psk_identity offset");
static_assert(offsetof(DuetosTls13ServerHello, cookie) == 152, "cookie offset");
static_assert(offsetof(DuetosTls13ServerHello, has_psk) == 160, "has_psk offset");
static_assert(offsetof(DuetosTls13ServerHello, key_share) == 40, "key_share offset");
static_assert(offsetof(DuetosTls13ServerHello, has_key_share) == 105, "has_key_share offset");
static_assert(offsetof(DuetosTlsServerKeyExchangeView, server_pubkey) == 11, "server_pubkey offset");
static_assert(sizeof(DuetosTlsServerKeyExchangeView) == 88, "DuetosTlsServerKeyExchangeView ABI size mismatch");

static_assert(sizeof(DuetosTls13NewSessionTicket) == 32, "DuetosTls13NewSessionTicket ABI size mismatch");
static_assert(offsetof(DuetosTls13NewSessionTicket, ticket_lifetime) == 0, "ticket_lifetime offset");
static_assert(offsetof(DuetosTls13NewSessionTicket, ticket_age_add) == 4, "ticket_age_add offset");
static_assert(offsetof(DuetosTls13NewSessionTicket, nonce) == 8, "nonce offset");
static_assert(offsetof(DuetosTls13NewSessionTicket, ticket) == 16, "ticket offset");
static_assert(offsetof(DuetosTls13NewSessionTicket, max_early_data) == 24, "max_early_data offset");
static_assert(offsetof(DuetosTls13NewSessionTicket, ticket_len) == 28, "ticket_len offset");
static_assert(offsetof(DuetosTls13NewSessionTicket, nonce_len) == 30, "nonce_len offset");
static_assert(offsetof(DuetosTls13NewSessionTicket, has_early_data) == 31, "has_early_data offset");

using namespace duetos;
using namespace duetos::net::tls;

// ---------------------------------------------------------------------------
// Hosted kernel stubs
// ---------------------------------------------------------------------------

namespace
{
std::atomic<u32> g_selftest_probe_fails{0};
} // namespace

namespace duetos::debug
{
void ProbeFire(ProbeId id, u64, u64)
{
    if (id == ProbeId::kBootSelftestFail)
        g_selftest_probe_fails.fetch_add(1, std::memory_order_relaxed);
}
} // namespace duetos::debug

namespace duetos::core
{
u64 RandomU64()
{
    static u64 s = 0x9E3779B97F4A7C15ull;
    s = s * 6364136223846793005ull + 1442695040888963407ull;
    return s;
}
void RandomFillBytes(void* buf, u64 len)
{
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; i < len; ++i)
        p[i] = static_cast<u8>(RandomU64() >> 56);
}
bool RandomIsSeeded()
{
    return true;
}
} // namespace duetos::core

namespace duetos::net
{
// TlsSocketConnect's socket plumbing is not exercised here (the handshake
// driver is tested over in-memory transports); these just satisfy the linker.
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

// ---------------------------------------------------------------------------
// Known-answer data: RFC 8448 §3 (extracted verbatim from the RFC text) and
// throwaway test keys / certificates.
// ---------------------------------------------------------------------------

namespace
{

// clang-format off
constexpr u8 kKatClientPriv[32] = {
    0x49, 0xaf, 0x42, 0xba, 0x7f, 0x79, 0x94, 0x85, 0x2d, 0x71, 0x3e, 0xf2,
    0x78, 0x4b, 0xcb, 0xca, 0xa7, 0x91, 0x1d, 0xe2, 0x6a, 0xdc, 0x56, 0x42,
    0xcb, 0x63, 0x45, 0x40, 0xe7, 0xea, 0x50, 0x05};
constexpr u8 kKatClientPub[32] = {
    0x99, 0x38, 0x1d, 0xe5, 0x60, 0xe4, 0xbd, 0x43, 0xd2, 0x3d, 0x8e, 0x43,
    0x5a, 0x7d, 0xba, 0xfe, 0xb3, 0xc0, 0x6e, 0x51, 0xc1, 0x3c, 0xae, 0x4d,
    0x54, 0x13, 0x69, 0x1e, 0x52, 0x9a, 0xaf, 0x2c};
constexpr u8 kKatEarlySecret[32] = {
    0x33, 0xad, 0x0a, 0x1c, 0x60, 0x7e, 0xc0, 0x3b, 0x09, 0xe6, 0xcd, 0x98,
    0x93, 0x68, 0x0c, 0xe2, 0x10, 0xad, 0xf3, 0x00, 0xaa, 0x1f, 0x26, 0x60,
    0xe1, 0xb2, 0x2e, 0x10, 0xf1, 0x70, 0xf9, 0x2a};
constexpr u8 kKatServerPriv[32] = {
    0xb1, 0x58, 0x0e, 0xea, 0xdf, 0x6d, 0xd5, 0x89, 0xb8, 0xef, 0x4f, 0x2d,
    0x56, 0x52, 0x57, 0x8c, 0xc8, 0x10, 0xe9, 0x98, 0x01, 0x91, 0xec, 0x8d,
    0x05, 0x83, 0x08, 0xce, 0xa2, 0x16, 0xa2, 0x1e};
constexpr u8 kKatServerPub[32] = {
    0xc9, 0x82, 0x88, 0x76, 0x11, 0x20, 0x95, 0xfe, 0x66, 0x76, 0x2b, 0xdb,
    0xf7, 0xc6, 0x72, 0xe1, 0x56, 0xd6, 0xcc, 0x25, 0x3b, 0x83, 0x3d, 0xf1,
    0xdd, 0x69, 0xb1, 0xb0, 0x4e, 0x75, 0x1f, 0x0f};
constexpr u8 kKatSharedSecret[32] = {
    0x8b, 0xd4, 0x05, 0x4f, 0xb5, 0x5b, 0x9d, 0x63, 0xfd, 0xfb, 0xac, 0xf9,
    0xf0, 0x4b, 0x9f, 0x0d, 0x35, 0xe6, 0xd6, 0x3f, 0x53, 0x75, 0x63, 0xef,
    0xd4, 0x62, 0x72, 0x90, 0x0f, 0x89, 0x49, 0x2d};
constexpr u8 kKatHelloHash[32] = {
    0x86, 0x0c, 0x06, 0xed, 0xc0, 0x78, 0x58, 0xee, 0x8e, 0x78, 0xf0, 0xe7,
    0x42, 0x8c, 0x58, 0xed, 0xd6, 0xb4, 0x3f, 0x2c, 0xa3, 0xe6, 0xe9, 0x5f,
    0x02, 0xed, 0x06, 0x3c, 0xf0, 0xe1, 0xca, 0xd8};
constexpr u8 kKatHandshakeSecret[32] = {
    0x1d, 0xc8, 0x26, 0xe9, 0x36, 0x06, 0xaa, 0x6f, 0xdc, 0x0a, 0xad, 0xc1,
    0x2f, 0x74, 0x1b, 0x01, 0x04, 0x6a, 0xa6, 0xb9, 0x9f, 0x69, 0x1e, 0xd2,
    0x21, 0xa9, 0xf0, 0xca, 0x04, 0x3f, 0xbe, 0xac};
constexpr u8 kKatClientHsTraffic[32] = {
    0xb3, 0xed, 0xdb, 0x12, 0x6e, 0x06, 0x7f, 0x35, 0xa7, 0x80, 0xb3, 0xab,
    0xf4, 0x5e, 0x2d, 0x8f, 0x3b, 0x1a, 0x95, 0x07, 0x38, 0xf5, 0x2e, 0x96,
    0x00, 0x74, 0x6a, 0x0e, 0x27, 0xa5, 0x5a, 0x21};
constexpr u8 kKatServerHsTraffic[32] = {
    0xb6, 0x7b, 0x7d, 0x69, 0x0c, 0xc1, 0x6c, 0x4e, 0x75, 0xe5, 0x42, 0x13,
    0xcb, 0x2d, 0x37, 0xb4, 0xe9, 0xc9, 0x12, 0xbc, 0xde, 0xd9, 0x10, 0x5d,
    0x42, 0xbe, 0xfd, 0x59, 0xd3, 0x91, 0xad, 0x38};
constexpr u8 kKatServerHsKey[16] = {
    0x3f, 0xce, 0x51, 0x60, 0x09, 0xc2, 0x17, 0x27, 0xd0, 0xf2, 0xe4, 0xe8,
    0x6e, 0xe4, 0x03, 0xbc};
constexpr u8 kKatServerHsIv[12] = {
    0x5d, 0x31, 0x3e, 0xb2, 0x67, 0x12, 0x76, 0xee, 0x13, 0x00, 0x0b, 0x30};
constexpr u8 kKatMasterSecret[32] = {
    0x18, 0xdf, 0x06, 0x84, 0x3d, 0x13, 0xa0, 0x8b, 0xf2, 0xa4, 0x49, 0x84,
    0x4c, 0x5f, 0x8a, 0x47, 0x80, 0x01, 0xbc, 0x4d, 0x4c, 0x62, 0x79, 0x84,
    0xd5, 0xa4, 0x1d, 0xa8, 0xd0, 0x40, 0x29, 0x19};
constexpr u8 kKatClientHsKey[16] = {
    0xdb, 0xfa, 0xa6, 0x93, 0xd1, 0x76, 0x2c, 0x5b, 0x66, 0x6a, 0xf5, 0xd9,
    0x50, 0x25, 0x8d, 0x01};
constexpr u8 kKatClientHsIv[12] = {
    0x5b, 0xd3, 0xc7, 0x1b, 0x83, 0x6e, 0x0b, 0x76, 0xbb, 0x73, 0x26, 0x5f};
constexpr u8 kKatFinishedHash[32] = {
    0x96, 0x08, 0x10, 0x2a, 0x0f, 0x1c, 0xcc, 0x6d, 0xb6, 0x25, 0x0b, 0x7b,
    0x7e, 0x41, 0x7b, 0x1a, 0x00, 0x0e, 0xaa, 0xda, 0x3d, 0xaa, 0xe4, 0x77,
    0x7a, 0x76, 0x86, 0xc9, 0xff, 0x83, 0xdf, 0x13};
constexpr u8 kKatClientApTraffic[32] = {
    0x9e, 0x40, 0x64, 0x6c, 0xe7, 0x9a, 0x7f, 0x9d, 0xc0, 0x5a, 0xf8, 0x88,
    0x9b, 0xce, 0x65, 0x52, 0x87, 0x5a, 0xfa, 0x0b, 0x06, 0xdf, 0x00, 0x87,
    0xf7, 0x92, 0xeb, 0xb7, 0xc1, 0x75, 0x04, 0xa5};
constexpr u8 kKatServerApTraffic[32] = {
    0xa1, 0x1a, 0xf9, 0xf0, 0x55, 0x31, 0xf8, 0x56, 0xad, 0x47, 0x11, 0x6b,
    0x45, 0xa9, 0x50, 0x32, 0x82, 0x04, 0xb4, 0xf4, 0x4b, 0xfb, 0x6b, 0x3a,
    0x4b, 0x4f, 0x1f, 0x3f, 0xcb, 0x63, 0x16, 0x43};
constexpr u8 kKatServerApKey[16] = {
    0x9f, 0x02, 0x28, 0x3b, 0x6c, 0x9c, 0x07, 0xef, 0xc2, 0x6b, 0xb9, 0xf2,
    0xac, 0x92, 0xe3, 0x56};
constexpr u8 kKatServerApIv[12] = {
    0xcf, 0x78, 0x2b, 0x88, 0xdd, 0x83, 0x54, 0x9a, 0xad, 0xf1, 0xe9, 0x84};
constexpr u8 kKatClientApKey[16] = {
    0x17, 0x42, 0x2d, 0xda, 0x59, 0x6e, 0xd5, 0xd9, 0xac, 0xd8, 0x90, 0xe3,
    0xc6, 0x3f, 0x50, 0x51};
constexpr u8 kKatClientApIv[12] = {
    0x5b, 0x78, 0x92, 0x3d, 0xee, 0x08, 0x57, 0x90, 0x33, 0xe5, 0x23, 0xd9};
constexpr u8 kKatServerFinishedKey[32] = {
    0x00, 0x8d, 0x3b, 0x66, 0xf8, 0x16, 0xea, 0x55, 0x9f, 0x96, 0xb5, 0x37,
    0xe8, 0x85, 0xc3, 0x1f, 0xc0, 0x68, 0xbf, 0x49, 0x2c, 0x65, 0x2f, 0x01,
    0xf2, 0x88, 0xa1, 0xd8, 0xcd, 0xc1, 0x9f, 0xc8};
constexpr u8 kKatServerFinishedVerify[32] = {
    0x9b, 0x9b, 0x14, 0x1d, 0x90, 0x63, 0x37, 0xfb, 0xd2, 0xcb, 0xdc, 0xe7,
    0x1d, 0xf4, 0xde, 0xda, 0x4a, 0xb4, 0x2c, 0x30, 0x95, 0x72, 0xcb, 0x7f,
    0xff, 0xee, 0x54, 0x54, 0xb7, 0x8f, 0x07, 0x18};
constexpr u8 kKatClientFinishedKey[32] = {
    0xb8, 0x0a, 0xd0, 0x10, 0x15, 0xfb, 0x2f, 0x0b, 0xd6, 0x5f, 0xf7, 0xd4,
    0xda, 0x5d, 0x6b, 0xf8, 0x3f, 0x84, 0x82, 0x1d, 0x1f, 0x87, 0xfd, 0xc7,
    0xd3, 0xc7, 0x5b, 0x5a, 0x7b, 0x42, 0xd9, 0xc4};
constexpr u8 kKatClientFinishedVerify[32] = {
    0xa8, 0xec, 0x43, 0x6d, 0x67, 0x76, 0x34, 0xae, 0x52, 0x5a, 0xc1, 0xfc,
    0xeb, 0xe1, 0x1a, 0x03, 0x9e, 0xc1, 0x76, 0x94, 0xfa, 0xc6, 0xe9, 0x85,
    0x27, 0xb6, 0x42, 0xf2, 0xed, 0xd5, 0xce, 0x61};
constexpr u8 kKatDerivedEmpty[32] = {
    0x6f, 0x26, 0x15, 0xa1, 0x08, 0xc7, 0x02, 0xc5, 0x67, 0x8f, 0x54, 0xfc,
    0x9d, 0xba, 0xb6, 0x97, 0x16, 0xc0, 0x76, 0x18, 0x9c, 0x48, 0x25, 0x0c,
    0xeb, 0xea, 0xc3, 0x57, 0x6c, 0x36, 0x11, 0xba};
constexpr u8 kKatClientHello[] = {
    0x01, 0x00, 0x00, 0xc0, 0x03, 0x03, 0xcb, 0x34, 0xec, 0xb1, 0xe7, 0x81,
    0x63, 0xba, 0x1c, 0x38, 0xc6, 0xda, 0xcb, 0x19, 0x6a, 0x6d, 0xff, 0xa2,
    0x1a, 0x8d, 0x99, 0x12, 0xec, 0x18, 0xa2, 0xef, 0x62, 0x83, 0x02, 0x4d,
    0xec, 0xe7, 0x00, 0x00, 0x06, 0x13, 0x01, 0x13, 0x03, 0x13, 0x02, 0x01,
    0x00, 0x00, 0x91, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x09, 0x00, 0x00, 0x06,
    0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x0a, 0x00, 0x14, 0x00, 0x12, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00,
    0x19, 0x01, 0x00, 0x01, 0x01, 0x01, 0x02, 0x01, 0x03, 0x01, 0x04, 0x00,
    0x23, 0x00, 0x00, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00,
    0x20, 0x99, 0x38, 0x1d, 0xe5, 0x60, 0xe4, 0xbd, 0x43, 0xd2, 0x3d, 0x8e,
    0x43, 0x5a, 0x7d, 0xba, 0xfe, 0xb3, 0xc0, 0x6e, 0x51, 0xc1, 0x3c, 0xae,
    0x4d, 0x54, 0x13, 0x69, 0x1e, 0x52, 0x9a, 0xaf, 0x2c, 0x00, 0x2b, 0x00,
    0x03, 0x02, 0x03, 0x04, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x04, 0x03,
    0x05, 0x03, 0x06, 0x03, 0x02, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
    0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x01, 0x04, 0x02, 0x05, 0x02,
    0x06, 0x02, 0x02, 0x02, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x1c,
    0x00, 0x02, 0x40, 0x01};
constexpr u8 kKatServerHelloRecord[] = {
    0x16, 0x03, 0x03, 0x00, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03, 0x03, 0xa6,
    0xaf, 0x06, 0xa4, 0x12, 0x18, 0x60, 0xdc, 0x5e, 0x6e, 0x60, 0x24, 0x9c,
    0xd3, 0x4c, 0x95, 0x93, 0x0c, 0x8a, 0xc5, 0xcb, 0x14, 0x34, 0xda, 0xc1,
    0x55, 0x77, 0x2e, 0xd3, 0xe2, 0x69, 0x28, 0x00, 0x13, 0x01, 0x00, 0x00,
    0x2e, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 0xc9, 0x82, 0x88,
    0x76, 0x11, 0x20, 0x95, 0xfe, 0x66, 0x76, 0x2b, 0xdb, 0xf7, 0xc6, 0x72,
    0xe1, 0x56, 0xd6, 0xcc, 0x25, 0x3b, 0x83, 0x3d, 0xf1, 0xdd, 0x69, 0xb1,
    0xb0, 0x4e, 0x75, 0x1f, 0x0f, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};
constexpr u8 kKatServerFlightRecord[] = {
    0x17, 0x03, 0x03, 0x02, 0xa2, 0xd1, 0xff, 0x33, 0x4a, 0x56, 0xf5, 0xbf,
    0xf6, 0x59, 0x4a, 0x07, 0xcc, 0x87, 0xb5, 0x80, 0x23, 0x3f, 0x50, 0x0f,
    0x45, 0xe4, 0x89, 0xe7, 0xf3, 0x3a, 0xf3, 0x5e, 0xdf, 0x78, 0x69, 0xfc,
    0xf4, 0x0a, 0xa4, 0x0a, 0xa2, 0xb8, 0xea, 0x73, 0xf8, 0x48, 0xa7, 0xca,
    0x07, 0x61, 0x2e, 0xf9, 0xf9, 0x45, 0xcb, 0x96, 0x0b, 0x40, 0x68, 0x90,
    0x51, 0x23, 0xea, 0x78, 0xb1, 0x11, 0xb4, 0x29, 0xba, 0x91, 0x91, 0xcd,
    0x05, 0xd2, 0xa3, 0x89, 0x28, 0x0f, 0x52, 0x61, 0x34, 0xaa, 0xdc, 0x7f,
    0xc7, 0x8c, 0x4b, 0x72, 0x9d, 0xf8, 0x28, 0xb5, 0xec, 0xf7, 0xb1, 0x3b,
    0xd9, 0xae, 0xfb, 0x0e, 0x57, 0xf2, 0x71, 0x58, 0x5b, 0x8e, 0xa9, 0xbb,
    0x35, 0x5c, 0x7c, 0x79, 0x02, 0x07, 0x16, 0xcf, 0xb9, 0xb1, 0x18, 0x3e,
    0xf3, 0xab, 0x20, 0xe3, 0x7d, 0x57, 0xa6, 0xb9, 0xd7, 0x47, 0x76, 0x09,
    0xae, 0xe6, 0xe1, 0x22, 0xa4, 0xcf, 0x51, 0x42, 0x73, 0x25, 0x25, 0x0c,
    0x7d, 0x0e, 0x50, 0x92, 0x89, 0x44, 0x4c, 0x9b, 0x3a, 0x64, 0x8f, 0x1d,
    0x71, 0x03, 0x5d, 0x2e, 0xd6, 0x5b, 0x0e, 0x3c, 0xdd, 0x0c, 0xba, 0xe8,
    0xbf, 0x2d, 0x0b, 0x22, 0x78, 0x12, 0xcb, 0xb3, 0x60, 0x98, 0x72, 0x55,
    0xcc, 0x74, 0x41, 0x10, 0xc4, 0x53, 0xba, 0xa4, 0xfc, 0xd6, 0x10, 0x92,
    0x8d, 0x80, 0x98, 0x10, 0xe4, 0xb7, 0xed, 0x1a, 0x8f, 0xd9, 0x91, 0xf0,
    0x6a, 0xa6, 0x24, 0x82, 0x04, 0x79, 0x7e, 0x36, 0xa6, 0xa7, 0x3b, 0x70,
    0xa2, 0x55, 0x9c, 0x09, 0xea, 0xd6, 0x86, 0x94, 0x5b, 0xa2, 0x46, 0xab,
    0x66, 0xe5, 0xed, 0xd8, 0x04, 0x4b, 0x4c, 0x6d, 0xe3, 0xfc, 0xf2, 0xa8,
    0x94, 0x41, 0xac, 0x66, 0x27, 0x2f, 0xd8, 0xfb, 0x33, 0x0e, 0xf8, 0x19,
    0x05, 0x79, 0xb3, 0x68, 0x45, 0x96, 0xc9, 0x60, 0xbd, 0x59, 0x6e, 0xea,
    0x52, 0x0a, 0x56, 0xa8, 0xd6, 0x50, 0xf5, 0x63, 0xaa, 0xd2, 0x74, 0x09,
    0x96, 0x0d, 0xca, 0x63, 0xd3, 0xe6, 0x88, 0x61, 0x1e, 0xa5, 0xe2, 0x2f,
    0x44, 0x15, 0xcf, 0x95, 0x38, 0xd5, 0x1a, 0x20, 0x0c, 0x27, 0x03, 0x42,
    0x72, 0x96, 0x8a, 0x26, 0x4e, 0xd6, 0x54, 0x0c, 0x84, 0x83, 0x8d, 0x89,
    0xf7, 0x2c, 0x24, 0x46, 0x1a, 0xad, 0x6d, 0x26, 0xf5, 0x9e, 0xca, 0xba,
    0x9a, 0xcb, 0xbb, 0x31, 0x7b, 0x66, 0xd9, 0x02, 0xf4, 0xf2, 0x92, 0xa3,
    0x6a, 0xc1, 0xb6, 0x39, 0xc6, 0x37, 0xce, 0x34, 0x31, 0x17, 0xb6, 0x59,
    0x62, 0x22, 0x45, 0x31, 0x7b, 0x49, 0xee, 0xda, 0x0c, 0x62, 0x58, 0xf1,
    0x00, 0xd7, 0xd9, 0x61, 0xff, 0xb1, 0x38, 0x64, 0x7e, 0x92, 0xea, 0x33,
    0x0f, 0xae, 0xea, 0x6d, 0xfa, 0x31, 0xc7, 0xa8, 0x4d, 0xc3, 0xbd, 0x7e,
    0x1b, 0x7a, 0x6c, 0x71, 0x78, 0xaf, 0x36, 0x87, 0x90, 0x18, 0xe3, 0xf2,
    0x52, 0x10, 0x7f, 0x24, 0x3d, 0x24, 0x3d, 0xc7, 0x33, 0x9d, 0x56, 0x84,
    0xc8, 0xb0, 0x37, 0x8b, 0xf3, 0x02, 0x44, 0xda, 0x8c, 0x87, 0xc8, 0x43,
    0xf5, 0xe5, 0x6e, 0xb4, 0xc5, 0xe8, 0x28, 0x0a, 0x2b, 0x48, 0x05, 0x2c,
    0xf9, 0x3b, 0x16, 0x49, 0x9a, 0x66, 0xdb, 0x7c, 0xca, 0x71, 0xe4, 0x59,
    0x94, 0x26, 0xf7, 0xd4, 0x61, 0xe6, 0x6f, 0x99, 0x88, 0x2b, 0xd8, 0x9f,
    0xc5, 0x08, 0x00, 0xbe, 0xcc, 0xa6, 0x2d, 0x6c, 0x74, 0x11, 0x6d, 0xbd,
    0x29, 0x72, 0xfd, 0xa1, 0xfa, 0x80, 0xf8, 0x5d, 0xf8, 0x81, 0xed, 0xbe,
    0x5a, 0x37, 0x66, 0x89, 0x36, 0xb3, 0x35, 0x58, 0x3b, 0x59, 0x91, 0x86,
    0xdc, 0x5c, 0x69, 0x18, 0xa3, 0x96, 0xfa, 0x48, 0xa1, 0x81, 0xd6, 0xb6,
    0xfa, 0x4f, 0x9d, 0x62, 0xd5, 0x13, 0xaf, 0xbb, 0x99, 0x2f, 0x2b, 0x99,
    0x2f, 0x67, 0xf8, 0xaf, 0xe6, 0x7f, 0x76, 0x91, 0x3f, 0xa3, 0x88, 0xcb,
    0x56, 0x30, 0xc8, 0xca, 0x01, 0xe0, 0xc6, 0x5d, 0x11, 0xc6, 0x6a, 0x1e,
    0x2a, 0xc4, 0xc8, 0x59, 0x77, 0xb7, 0xc7, 0xa6, 0x99, 0x9b, 0xbf, 0x10,
    0xdc, 0x35, 0xae, 0x69, 0xf5, 0x51, 0x56, 0x14, 0x63, 0x6c, 0x0b, 0x9b,
    0x68, 0xc1, 0x9e, 0xd2, 0xe3, 0x1c, 0x0b, 0x3b, 0x66, 0x76, 0x30, 0x38,
    0xeb, 0xba, 0x42, 0xf3, 0xb3, 0x8e, 0xdc, 0x03, 0x99, 0xf3, 0xa9, 0xf2,
    0x3f, 0xaa, 0x63, 0x97, 0x8c, 0x31, 0x7f, 0xc9, 0xfa, 0x66, 0xa7, 0x3f,
    0x60, 0xf0, 0x50, 0x4d, 0xe9, 0x3b, 0x5b, 0x84, 0x5e, 0x27, 0x55, 0x92,
    0xc1, 0x23, 0x35, 0xee, 0x34, 0x0b, 0xbc, 0x4f, 0xdd, 0xd5, 0x02, 0x78,
    0x40, 0x16, 0xe4, 0xb3, 0xbe, 0x7e, 0xf0, 0x4d, 0xda, 0x49, 0xf4, 0xb4,
    0x40, 0xa3, 0x0c, 0xb5, 0xd2, 0xaf, 0x93, 0x98, 0x28, 0xfd, 0x4a, 0xe3,
    0x79, 0x4e, 0x44, 0xf9, 0x4d, 0xf5, 0xa6, 0x31, 0xed, 0xe4, 0x2c, 0x17,
    0x19, 0xbf, 0xda, 0xbf, 0x02, 0x53, 0xfe, 0x51, 0x75, 0xbe, 0x89, 0x8e,
    0x75, 0x0e, 0xdc, 0x53, 0x37, 0x0d, 0x2b};
constexpr u8 kKatClientFinishedRecord[] = {
    0x17, 0x03, 0x03, 0x00, 0x35, 0x75, 0xec, 0x4d, 0xc2, 0x38, 0xcc, 0xe6,
    0x0b, 0x29, 0x80, 0x44, 0xa7, 0x1e, 0x21, 0x9c, 0x56, 0xcc, 0x77, 0xb0,
    0x51, 0x7f, 0xe9, 0xb9, 0x3c, 0x7a, 0x4b, 0xfc, 0x44, 0xd8, 0x7f, 0x38,
    0xf8, 0x03, 0x38, 0xac, 0x98, 0xfc, 0x46, 0xde, 0xb3, 0x84, 0xbd, 0x1c,
    0xae, 0xac, 0xab, 0x68, 0x67, 0xd7, 0x26, 0xc4, 0x05, 0x46};
constexpr u8 kKatAppPayload[] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23,
    0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31};
constexpr u8 kKatClientAppRecord[] = {
    0x17, 0x03, 0x03, 0x00, 0x43, 0xa2, 0x3f, 0x70, 0x54, 0xb6, 0x2c, 0x94,
    0xd0, 0xaf, 0xfa, 0xfe, 0x82, 0x28, 0xba, 0x55, 0xcb, 0xef, 0xac, 0xea,
    0x42, 0xf9, 0x14, 0xaa, 0x66, 0xbc, 0xab, 0x3f, 0x2b, 0x98, 0x19, 0xa8,
    0xa5, 0xb4, 0x6b, 0x39, 0x5b, 0xd5, 0x4a, 0x9a, 0x20, 0x44, 0x1e, 0x2b,
    0x62, 0x97, 0x4e, 0x1f, 0x5a, 0x62, 0x92, 0xa2, 0x97, 0x70, 0x14, 0xbd,
    0x1e, 0x3d, 0xea, 0xe6, 0x3a, 0xee, 0xbb, 0x21, 0x69, 0x49, 0x15, 0xe4};
constexpr u8 kKatServerAppRecord[] = {
    0x17, 0x03, 0x03, 0x00, 0x43, 0x2e, 0x93, 0x7e, 0x11, 0xef, 0x4a, 0xc7,
    0x40, 0xe5, 0x38, 0xad, 0x36, 0x00, 0x5f, 0xc4, 0xa4, 0x69, 0x32, 0xfc,
    0x32, 0x25, 0xd0, 0x5f, 0x82, 0xaa, 0x1b, 0x36, 0xe3, 0x0e, 0xfa, 0xf9,
    0x7d, 0x90, 0xe6, 0xdf, 0xfc, 0x60, 0x2d, 0xcb, 0x50, 0x1a, 0x59, 0xa8,
    0xfc, 0xc4, 0x9c, 0x4b, 0xf2, 0xe5, 0xf0, 0xa2, 0x1c, 0x00, 0x47, 0xc2,
    0xab, 0xf3, 0x32, 0x54, 0x0d, 0xd0, 0x32, 0xe1, 0x67, 0xc2, 0x95, 0x5d};
constexpr u8 kKatEncryptedExtensionsMsg[] = {
    0x08, 0x00, 0x00, 0x24, 0x00, 0x22, 0x00, 0x0a, 0x00, 0x14, 0x00, 0x12,
    0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x01, 0x00, 0x01, 0x01,
    0x01, 0x02, 0x01, 0x03, 0x01, 0x04, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01,
    0x00, 0x00, 0x00, 0x00};
constexpr u8 kKatCertificateMsg[] = {
    0x0b, 0x00, 0x01, 0xb9, 0x00, 0x00, 0x01, 0xb5, 0x00, 0x01, 0xb0, 0x30,
    0x82, 0x01, 0xac, 0x30, 0x82, 0x01, 0x15, 0xa0, 0x03, 0x02, 0x01, 0x02,
    0x02, 0x01, 0x02, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a,
    0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x03, 0x72, 0x73, 0x61, 0x30, 0x1e,
    0x17, 0x0d, 0x31, 0x36, 0x30, 0x37, 0x33, 0x30, 0x30, 0x31, 0x32, 0x33,
    0x35, 0x39, 0x5a, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x37, 0x33, 0x30, 0x30,
    0x31, 0x32, 0x33, 0x35, 0x39, 0x5a, 0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a,
    0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x03, 0x72, 0x73, 0x61, 0x30, 0x81,
    0x9f, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
    0x01, 0x01, 0x05, 0x00, 0x03, 0x81, 0x8d, 0x00, 0x30, 0x81, 0x89, 0x02,
    0x81, 0x81, 0x00, 0xb4, 0xbb, 0x49, 0x8f, 0x82, 0x79, 0x30, 0x3d, 0x98,
    0x08, 0x36, 0x39, 0x9b, 0x36, 0xc6, 0x98, 0x8c, 0x0c, 0x68, 0xde, 0x55,
    0xe1, 0xbd, 0xb8, 0x26, 0xd3, 0x90, 0x1a, 0x24, 0x61, 0xea, 0xfd, 0x2d,
    0xe4, 0x9a, 0x91, 0xd0, 0x15, 0xab, 0xbc, 0x9a, 0x95, 0x13, 0x7a, 0xce,
    0x6c, 0x1a, 0xf1, 0x9e, 0xaa, 0x6a, 0xf9, 0x8c, 0x7c, 0xed, 0x43, 0x12,
    0x09, 0x98, 0xe1, 0x87, 0xa8, 0x0e, 0xe0, 0xcc, 0xb0, 0x52, 0x4b, 0x1b,
    0x01, 0x8c, 0x3e, 0x0b, 0x63, 0x26, 0x4d, 0x44, 0x9a, 0x6d, 0x38, 0xe2,
    0x2a, 0x5f, 0xda, 0x43, 0x08, 0x46, 0x74, 0x80, 0x30, 0x53, 0x0e, 0xf0,
    0x46, 0x1c, 0x8c, 0xa9, 0xd9, 0xef, 0xbf, 0xae, 0x8e, 0xa6, 0xd1, 0xd0,
    0x3e, 0x2b, 0xd1, 0x93, 0xef, 0xf0, 0xab, 0x9a, 0x80, 0x02, 0xc4, 0x74,
    0x28, 0xa6, 0xd3, 0x5a, 0x8d, 0x88, 0xd7, 0x9f, 0x7f, 0x1e, 0x3f, 0x02,
    0x03, 0x01, 0x00, 0x01, 0xa3, 0x1a, 0x30, 0x18, 0x30, 0x09, 0x06, 0x03,
    0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0b, 0x06, 0x03, 0x55,
    0x1d, 0x0f, 0x04, 0x04, 0x03, 0x02, 0x05, 0xa0, 0x30, 0x0d, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03,
    0x81, 0x81, 0x00, 0x85, 0xaa, 0xd2, 0xa0, 0xe5, 0xb9, 0x27, 0x6b, 0x90,
    0x8c, 0x65, 0xf7, 0x3a, 0x72, 0x67, 0x17, 0x06, 0x18, 0xa5, 0x4c, 0x5f,
    0x8a, 0x7b, 0x33, 0x7d, 0x2d, 0xf7, 0xa5, 0x94, 0x36, 0x54, 0x17, 0xf2,
    0xea, 0xe8, 0xf8, 0xa5, 0x8c, 0x8f, 0x81, 0x72, 0xf9, 0x31, 0x9c, 0xf3,
    0x6b, 0x7f, 0xd6, 0xc5, 0x5b, 0x80, 0xf2, 0x1a, 0x03, 0x01, 0x51, 0x56,
    0x72, 0x60, 0x96, 0xfd, 0x33, 0x5e, 0x5e, 0x67, 0xf2, 0xdb, 0xf1, 0x02,
    0x70, 0x2e, 0x60, 0x8c, 0xca, 0xe6, 0xbe, 0xc1, 0xfc, 0x63, 0xa4, 0x2a,
    0x99, 0xbe, 0x5c, 0x3e, 0xb7, 0x10, 0x7c, 0x3c, 0x54, 0xe9, 0xb9, 0xeb,
    0x2b, 0xd5, 0x20, 0x3b, 0x1c, 0x3b, 0x84, 0xe0, 0xa8, 0xb2, 0xf7, 0x59,
    0x40, 0x9b, 0xa3, 0xea, 0xc9, 0xd9, 0x1d, 0x40, 0x2d, 0xcc, 0x0c, 0xc8,
    0xf8, 0x96, 0x12, 0x29, 0xac, 0x91, 0x87, 0xb4, 0x2b, 0x4d, 0xe1, 0x00,
    0x00};
constexpr u8 kKatCertificateVerifyMsg[] = {
    0x0f, 0x00, 0x00, 0x84, 0x08, 0x04, 0x00, 0x80, 0x5a, 0x74, 0x7c, 0x5d,
    0x88, 0xfa, 0x9b, 0xd2, 0xe5, 0x5a, 0xb0, 0x85, 0xa6, 0x10, 0x15, 0xb7,
    0x21, 0x1f, 0x82, 0x4c, 0xd4, 0x84, 0x14, 0x5a, 0xb3, 0xff, 0x52, 0xf1,
    0xfd, 0xa8, 0x47, 0x7b, 0x0b, 0x7a, 0xbc, 0x90, 0xdb, 0x78, 0xe2, 0xd3,
    0x3a, 0x5c, 0x14, 0x1a, 0x07, 0x86, 0x53, 0xfa, 0x6b, 0xef, 0x78, 0x0c,
    0x5e, 0xa2, 0x48, 0xee, 0xaa, 0xa7, 0x85, 0xc4, 0xf3, 0x94, 0xca, 0xb6,
    0xd3, 0x0b, 0xbe, 0x8d, 0x48, 0x59, 0xee, 0x51, 0x1f, 0x60, 0x29, 0x57,
    0xb1, 0x54, 0x11, 0xac, 0x02, 0x76, 0x71, 0x45, 0x9e, 0x46, 0x44, 0x5c,
    0x9e, 0xa5, 0x8c, 0x18, 0x1e, 0x81, 0x8e, 0x95, 0xb8, 0xc3, 0xfb, 0x0b,
    0xf3, 0x27, 0x84, 0x09, 0xd3, 0xbe, 0x15, 0x2a, 0x3d, 0xa5, 0x04, 0x3e,
    0x06, 0x3d, 0xda, 0x65, 0xcd, 0xf5, 0xae, 0xa2, 0x0d, 0x53, 0xdf, 0xac,
    0xd4, 0x2f, 0x74, 0xf3};
constexpr u8 kKatServerFinishedMsg[] = {
    0x14, 0x00, 0x00, 0x20, 0x9b, 0x9b, 0x14, 0x1d, 0x90, 0x63, 0x37, 0xfb,
    0xd2, 0xcb, 0xdc, 0xe7, 0x1d, 0xf4, 0xde, 0xda, 0x4a, 0xb4, 0x2c, 0x30,
    0x95, 0x72, 0xcb, 0x7f, 0xff, 0xee, 0x54, 0x54, 0xb7, 0x8f, 0x07, 0x18};
constexpr u8 kKatServerHelloMsg[] = {
    0x02, 0x00, 0x00, 0x56, 0x03, 0x03, 0xa6, 0xaf, 0x06, 0xa4, 0x12, 0x18,
    0x60, 0xdc, 0x5e, 0x6e, 0x60, 0x24, 0x9c, 0xd3, 0x4c, 0x95, 0x93, 0x0c,
    0x8a, 0xc5, 0xcb, 0x14, 0x34, 0xda, 0xc1, 0x55, 0x77, 0x2e, 0xd3, 0xe2,
    0x69, 0x28, 0x00, 0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x33, 0x00, 0x24,
    0x00, 0x1d, 0x00, 0x20, 0xc9, 0x82, 0x88, 0x76, 0x11, 0x20, 0x95, 0xfe,
    0x66, 0x76, 0x2b, 0xdb, 0xf7, 0xc6, 0x72, 0xe1, 0x56, 0xd6, 0xcc, 0x25,
    0x3b, 0x83, 0x3d, 0xf1, 0xdd, 0x69, 0xb1, 0xb0, 0x4e, 0x75, 0x1f, 0x0f,
    0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};

constexpr u8 kRsaCertDer[] = {
    0x30, 0x82, 0x01, 0xd3, 0x30, 0x82, 0x01, 0x3c, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x04, 0x01, 0x23, 0x45, 0x67, 0x30, 0x0d, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x25,
    0x31, 0x23, 0x30, 0x21, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1a, 0x74,
    0x6c, 0x73, 0x31, 0x33, 0x2d, 0x6c, 0x6f, 0x6f, 0x70, 0x62, 0x61, 0x63,
    0x6b, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73,
    0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x30, 0x31,
    0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x25, 0x31,
    0x23, 0x30, 0x21, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1a, 0x74, 0x6c,
    0x73, 0x31, 0x33, 0x2d, 0x6c, 0x6f, 0x6f, 0x70, 0x62, 0x61, 0x63, 0x6b,
    0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74,
    0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x81, 0x8d, 0x00, 0x30, 0x81,
    0x89, 0x02, 0x81, 0x81, 0x00, 0xca, 0xcb, 0x53, 0xdf, 0xc4, 0xf0, 0x6c,
    0x48, 0x54, 0x55, 0xea, 0x09, 0x19, 0x2f, 0x5b, 0xf9, 0x51, 0xc4, 0xfd,
    0xe7, 0x6a, 0x22, 0xc1, 0xd9, 0x31, 0xda, 0xf4, 0x93, 0x5a, 0xb4, 0xf3,
    0x78, 0x66, 0x76, 0x67, 0xc5, 0xa9, 0xe0, 0x05, 0x7c, 0x16, 0xb1, 0x0f,
    0x71, 0x7b, 0x91, 0x1f, 0x3a, 0xdb, 0x6d, 0xbe, 0xe4, 0xde, 0x81, 0x9f,
    0x8a, 0x97, 0x4b, 0x49, 0x17, 0x25, 0xb9, 0x75, 0x6f, 0xb4, 0xd8, 0x79,
    0x72, 0x44, 0x52, 0xe7, 0x60, 0x0c, 0x89, 0x92, 0x43, 0x82, 0x4b, 0x05,
    0xd6, 0x87, 0x7a, 0x9f, 0x77, 0x5c, 0x09, 0x0a, 0x33, 0x94, 0x15, 0xaa,
    0xf7, 0x36, 0x2c, 0x02, 0x70, 0x10, 0xfc, 0x42, 0x86, 0x7a, 0xd0, 0x65,
    0x39, 0xff, 0xb9, 0x72, 0xc0, 0x0e, 0x7c, 0xf6, 0xd6, 0x42, 0xc5, 0xa9,
    0x35, 0x84, 0x02, 0xa7, 0xf3, 0xfc, 0xf1, 0x2c, 0x7c, 0x75, 0x45, 0x0b,
    0x65, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x10, 0x30, 0x0e, 0x30, 0x0c,
    0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
    0x0b, 0x05, 0x00, 0x03, 0x81, 0x81, 0x00, 0x36, 0x03, 0xce, 0x44, 0xfe,
    0xfd, 0xf2, 0x4b, 0x50, 0x74, 0xb1, 0x49, 0x1e, 0xf1, 0xf3, 0xf1, 0xf1,
    0xd5, 0x1e, 0xf1, 0xaf, 0xa2, 0xe5, 0xc8, 0x27, 0x7f, 0x4c, 0x62, 0x34,
    0x46, 0x96, 0xc5, 0xc7, 0xbb, 0x55, 0x9d, 0xce, 0x41, 0xba, 0xb9, 0x14,
    0x12, 0x50, 0xa0, 0x2f, 0x39, 0x26, 0x6d, 0xb5, 0x78, 0xed, 0x49, 0x6f,
    0xcc, 0x6e, 0x38, 0xc4, 0x50, 0x7a, 0xd4, 0x48, 0x0e, 0xb7, 0xb6, 0x1a,
    0x81, 0xe2, 0x3d, 0x87, 0x8a, 0x86, 0x71, 0xb0, 0x2a, 0x8e, 0x29, 0x98,
    0x31, 0x62, 0x77, 0xa5, 0xba, 0xd7, 0x8a, 0x2e, 0x27, 0x2a, 0xda, 0xa5,
    0xde, 0x52, 0xa5, 0xf1, 0xba, 0xfb, 0x2e, 0x2e, 0x2f, 0x39, 0x8b, 0x81,
    0xa0, 0x55, 0x62, 0x50, 0xfb, 0xb8, 0x6a, 0xac, 0xa3, 0xad, 0xe4, 0x0c,
    0x6c, 0x6c, 0xe2, 0x65, 0x68, 0xa1, 0xba, 0x4f, 0xbe, 0x06, 0x77, 0x5b,
    0xe7, 0x10, 0xac};
constexpr u8 kRsaModulus[128] = {
    0xca, 0xcb, 0x53, 0xdf, 0xc4, 0xf0, 0x6c, 0x48, 0x54, 0x55, 0xea, 0x09,
    0x19, 0x2f, 0x5b, 0xf9, 0x51, 0xc4, 0xfd, 0xe7, 0x6a, 0x22, 0xc1, 0xd9,
    0x31, 0xda, 0xf4, 0x93, 0x5a, 0xb4, 0xf3, 0x78, 0x66, 0x76, 0x67, 0xc5,
    0xa9, 0xe0, 0x05, 0x7c, 0x16, 0xb1, 0x0f, 0x71, 0x7b, 0x91, 0x1f, 0x3a,
    0xdb, 0x6d, 0xbe, 0xe4, 0xde, 0x81, 0x9f, 0x8a, 0x97, 0x4b, 0x49, 0x17,
    0x25, 0xb9, 0x75, 0x6f, 0xb4, 0xd8, 0x79, 0x72, 0x44, 0x52, 0xe7, 0x60,
    0x0c, 0x89, 0x92, 0x43, 0x82, 0x4b, 0x05, 0xd6, 0x87, 0x7a, 0x9f, 0x77,
    0x5c, 0x09, 0x0a, 0x33, 0x94, 0x15, 0xaa, 0xf7, 0x36, 0x2c, 0x02, 0x70,
    0x10, 0xfc, 0x42, 0x86, 0x7a, 0xd0, 0x65, 0x39, 0xff, 0xb9, 0x72, 0xc0,
    0x0e, 0x7c, 0xf6, 0xd6, 0x42, 0xc5, 0xa9, 0x35, 0x84, 0x02, 0xa7, 0xf3,
    0xfc, 0xf1, 0x2c, 0x7c, 0x75, 0x45, 0x0b, 0x65};
constexpr u8 kRsaPrivExp[128] = {
    0x81, 0x76, 0x18, 0x4f, 0x6c, 0x3c, 0x48, 0x04, 0x4c, 0xc2, 0xa4, 0x2b,
    0xb6, 0xc6, 0x43, 0x23, 0x01, 0x0e, 0x8f, 0x40, 0xe2, 0xc2, 0xd9, 0x99,
    0xbc, 0x78, 0x19, 0x56, 0xd0, 0xbb, 0x60, 0x0a, 0xe6, 0xee, 0x84, 0x04,
    0xee, 0x13, 0xb3, 0xac, 0xaa, 0x17, 0xd2, 0xd2, 0x11, 0x9e, 0x6d, 0x9f,
    0x77, 0x61, 0xb2, 0x52, 0x0d, 0xb2, 0x16, 0x95, 0xb5, 0x4c, 0x3c, 0x96,
    0xe8, 0x60, 0x63, 0x15, 0x0f, 0x9a, 0xb4, 0xb9, 0x57, 0x04, 0x78, 0x25,
    0x51, 0xc8, 0xb4, 0x65, 0x69, 0x2e, 0x45, 0x23, 0xcb, 0xe9, 0x51, 0x93,
    0xc4, 0x1c, 0x45, 0x1b, 0x1c, 0xd1, 0x96, 0xb7, 0x2b, 0x8f, 0x98, 0x25,
    0x64, 0xcc, 0x22, 0x80, 0x75, 0x4a, 0xb1, 0x78, 0xb8, 0x00, 0xe2, 0x54,
    0xfe, 0x17, 0x77, 0x4d, 0x3a, 0xa3, 0x94, 0x40, 0x8d, 0x72, 0xff, 0xd8,
    0x99, 0xa0, 0xf0, 0xcf, 0x47, 0xed, 0xaf, 0x41};
constexpr u8 kEcCertDer[] = {
    0x30, 0x82, 0x01, 0x3e, 0x30, 0x81, 0xe6, 0xa0, 0x03, 0x02, 0x01, 0x02,
    0x02, 0x04, 0x01, 0x23, 0x45, 0x67, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1f, 0x31, 0x1d, 0x30, 0x1b,
    0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x14, 0x74, 0x6c, 0x73, 0x31, 0x33,
    0x2d, 0x65, 0x63, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74,
    0x65, 0x73, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30,
    0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x34, 0x36,
    0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30,
    0x1f, 0x31, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x14,
    0x74, 0x6c, 0x73, 0x31, 0x33, 0x2d, 0x65, 0x63, 0x2e, 0x64, 0x75, 0x65,
    0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x30, 0x59, 0x30, 0x13,
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x94,
    0xf3, 0x45, 0xf3, 0xd3, 0x6d, 0xca, 0xda, 0x73, 0x5f, 0x82, 0x0d, 0x22,
    0x59, 0x6d, 0xf5, 0x64, 0xa6, 0x26, 0x82, 0xc6, 0x29, 0xb9, 0xfa, 0x0d,
    0xb9, 0x02, 0xbf, 0x8b, 0x9c, 0x72, 0x04, 0x42, 0xb3, 0x45, 0xbe, 0xb2,
    0xc5, 0xc6, 0x66, 0x53, 0x3a, 0x05, 0xdf, 0x28, 0x9c, 0xbc, 0x13, 0x0e,
    0x1f, 0xe8, 0x15, 0x3a, 0xd8, 0x89, 0x5c, 0x46, 0x5d, 0x66, 0xe1, 0xb3,
    0x3d, 0x46, 0x0c, 0xa3, 0x10, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55,
    0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00,
    0x30, 0x44, 0x02, 0x20, 0x2e, 0x5d, 0xfd, 0xaa, 0x26, 0x4d, 0x7a, 0xaf,
    0xd8, 0xad, 0xe9, 0xbc, 0xcc, 0x5b, 0x0d, 0x45, 0x38, 0x8a, 0x93, 0x69,
    0x83, 0xad, 0xdb, 0x4e, 0xd4, 0xa7, 0xda, 0xae, 0x66, 0xf1, 0x14, 0x44,
    0x02, 0x20, 0x25, 0x4d, 0xa2, 0x9f, 0xd0, 0x14, 0x3e, 0x1e, 0xbf, 0x77,
    0x3b, 0xc9, 0xd5, 0xb3, 0x72, 0xbe, 0x5b, 0x8e, 0x6f, 0x86, 0x9e, 0x38,
    0xb2, 0x1b, 0x4f, 0xaa, 0xe1, 0xad, 0x22, 0x42, 0xb8, 0x78};
constexpr u8 kEcPriv[32] = {
    0x82, 0xfb, 0x38, 0x09, 0x96, 0xfb, 0xb9, 0xb7, 0x47, 0x4d, 0xfe, 0x3b,
    0x50, 0x7b, 0xed, 0x26, 0x39, 0x7e, 0x51, 0xa8, 0x06, 0x5f, 0xe5, 0x94,
    0x3f, 0x8f, 0xc1, 0x70, 0xef, 0x96, 0x3a, 0xb3};
constexpr u8 kEcNonceR[32] = {
    0x9a, 0xd0, 0x5e, 0xb8, 0x07, 0xc2, 0x4c, 0xc7, 0xf5, 0xba, 0x50, 0x4a,
    0x6f, 0x49, 0xa9, 0x9a, 0x3c, 0x43, 0xe1, 0xd0, 0xb0, 0xd9, 0x51, 0xe3,
    0xd2, 0xc9, 0xf1, 0xb5, 0xc2, 0x3a, 0x03, 0x33};
constexpr u8 kEcNonceKInv[32] = {
    0xbe, 0xff, 0xd3, 0x71, 0x94, 0x02, 0xed, 0xee, 0x7f, 0x54, 0x00, 0x0a,
    0x6d, 0x39, 0x42, 0x6b, 0x53, 0x4a, 0x56, 0x46, 0xa9, 0xcf, 0xed, 0x10,
    0x9b, 0xbb, 0xd2, 0x3f, 0x26, 0xe0, 0x17, 0x61};
constexpr u8 kEcOrder[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
// Throwaway P-384 leaf cert (compressed 0x03 SPKI) + private scalar + fixed test nonce.
constexpr u8 kEcP384CertDer[] = {
    0x30, 0x81, 0xdf, 0x30, 0x81, 0xc5, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02,
    0x04, 0x01, 0x23, 0x45, 0x67, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x04, 0x03, 0x03, 0x30, 0x21, 0x31, 0x1f, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x16, 0x74, 0x6c, 0x73, 0x31, 0x32, 0x2d,
    0x70, 0x33, 0x38, 0x34, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e,
    0x74, 0x65, 0x73, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31,
    0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x34,
    0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
    0x30, 0x21, 0x31, 0x1f, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x16, 0x74, 0x6c, 0x73, 0x31, 0x32, 0x2d, 0x70, 0x33, 0x38, 0x34, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x30,
    0x46, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x32, 0x00, 0x03, 0x25,
    0xaa, 0x59, 0x52, 0x52, 0x01, 0x91, 0xbe, 0x55, 0x28, 0x93, 0x84, 0x3e,
    0x17, 0xdf, 0x57, 0x0e, 0x88, 0xa6, 0xd7, 0x2c, 0xb8, 0x5c, 0x8f, 0x73,
    0x2b, 0x23, 0xc1, 0xcd, 0xd8, 0x08, 0xb4, 0x30, 0x43, 0x97, 0x48, 0x97,
    0xd0, 0xb4, 0xe5, 0xa1, 0xf3, 0x75, 0x44, 0x53, 0xcb, 0x07, 0x13, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03, 0x03,
    0x09, 0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
constexpr u8 kEcP384Priv[48] = {
    0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x12, 0x34};
constexpr u8 kEcP384NonceR[48] = {
    0x3e, 0x31, 0xe7, 0xad, 0x63, 0xe4, 0xcc, 0x0c, 0xff, 0x1f, 0xd9, 0x99,
    0xe7, 0x62, 0x98, 0xee, 0x4e, 0x82, 0xd0, 0x10, 0x01, 0xc0, 0x2e, 0xd9,
    0x09, 0x0b, 0xf1, 0x7f, 0x10, 0x66, 0x84, 0xf0, 0x09, 0x90, 0xeb, 0x49,
    0x34, 0x74, 0x46, 0xd0, 0xd4, 0xc7, 0x94, 0x02, 0x52, 0x6d, 0x3b, 0x94};
constexpr u8 kEcP384NonceKInv[48] = {
    0xb1, 0x5c, 0x84, 0xf1, 0x35, 0x93, 0x5c, 0xff, 0x06, 0x1c, 0x55, 0xc6,
    0x98, 0x9f, 0xb8, 0x3d, 0xc4, 0x8c, 0x12, 0xc4, 0x5f, 0x35, 0x0b, 0x6c,
    0xee, 0x8a, 0xa6, 0xc3, 0x03, 0x14, 0x99, 0x17, 0xd5, 0x87, 0x6f, 0x7b,
    0xdb, 0x51, 0x16, 0x93, 0x87, 0x6e, 0x9f, 0xc4, 0xc8, 0xe3, 0x62, 0xa2};
constexpr u8 kEcP384Order[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2,
    0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73};
// clang-format on

using Bytes = std::vector<u8>;

bool Eq(const u8* a, const u8* b, size_t n)
{
    return std::memcmp(a, b, n) == 0;
}

template <size_t N> bool EqArr(const u8 (&a)[N], const u8* b)
{
    return std::memcmp(a, b, N) == 0;
}

void Append(Bytes& b, const u8* p, size_t n)
{
    b.insert(b.end(), p, p + n);
}
void Append(Bytes& b, const Bytes& o)
{
    b.insert(b.end(), o.begin(), o.end());
}
void P8(Bytes& b, u32 v)
{
    b.push_back(static_cast<u8>(v & 0xFF));
}
void P16(Bytes& b, u32 v)
{
    P8(b, v >> 8);
    P8(b, v);
}
void P24(Bytes& b, u32 v)
{
    P8(b, v >> 16);
    P16(b, v);
}
Bytes Hs(u8 type, const Bytes& body)
{
    Bytes m;
    P8(m, type);
    P24(m, static_cast<u32>(body.size()));
    Append(m, body);
    return m;
}
Bytes Rec(u8 type, const Bytes& payload)
{
    Bytes r;
    P8(r, type);
    P16(r, 0x0303);
    P16(r, static_cast<u32>(payload.size()));
    Append(r, payload);
    return r;
}
Bytes Sha(const Bytes& b)
{
    Bytes out(32);
    crypto::Sha256Hash(b.data(), static_cast<u32>(b.size()), out.data());
    return out;
}
u32 Len(const Bytes& b)
{
    return static_cast<u32>(b.size());
}

// ---------------------------------------------------------------------------
// Test-side signers
// ---------------------------------------------------------------------------

Bytes Mgf1(const u8* seed, u32 seed_len, u32 out_len)
{
    Bytes out;
    for (u32 counter = 0; out.size() < out_len; ++counter)
    {
        Bytes in(seed, seed + seed_len);
        P8(in, counter >> 24);
        P8(in, counter >> 16);
        P8(in, counter >> 8);
        P8(in, counter);
        Bytes h = Sha(in);
        Append(out, h);
    }
    out.resize(out_len);
    return out;
}

// RSASSA-PSS-SIGN (SHA-256, MGF1-SHA-256, 32-byte salt) over a 1024-bit key.
Bytes RsaPssSign(const u8 mhash[32])
{
    constexpr u32 kEmLen = 128;
    constexpr u32 kHLen = 32;
    u8 salt[32];
    for (u32 i = 0; i < 32; ++i)
        salt[i] = static_cast<u8>(0xA0 + i);
    Bytes mprime(8, 0);
    Append(mprime, mhash, 32);
    Append(mprime, salt, 32);
    Bytes h = Sha(mprime);
    Bytes db(kEmLen - kHLen - 1, 0);
    db[db.size() - 33] = 0x01;
    std::memcpy(db.data() + db.size() - 32, salt, 32);
    Bytes mask = Mgf1(h.data(), kHLen, Len(db));
    for (size_t i = 0; i < db.size(); ++i)
        db[i] = static_cast<u8>(db[i] ^ mask[i]);
    db[0] = static_cast<u8>(db[0] & 0x7F); // 8*emLen - emBits = 1
    Bytes em = db;
    Append(em, h);
    P8(em, 0xBC);

    crypto::BigInt n{}, d{}, m{}, s{};
    crypto::BigIntFromBytesBE(&n, kRsaModulus, sizeof(kRsaModulus));
    crypto::BigIntFromBytesBE(&d, kRsaPrivExp, sizeof(kRsaPrivExp));
    crypto::BigIntFromBytesBE(&m, em.data(), kEmLen);
    crypto::BigIntModExp(&s, m, d, n);
    Bytes sig(kEmLen);
    crypto::BigIntToBytesBE(s, sig.data(), kEmLen);
    return sig;
}

Bytes DerInt(const u8* be, u32 n)
{
    while (n > 1 && be[0] == 0)
    {
        ++be;
        --n;
    }
    Bytes v(be, be + n);
    if (v[0] & 0x80)
        v.insert(v.begin(), 0x00);
    Bytes out;
    P8(out, 0x02);
    P8(out, Len(v));
    Append(out, v);
    return out;
}

// ECDSA-P256-SHA256 with the fixed test nonce: s = k^-1 (e + r d) mod n.
Bytes EcdsaSignDigest(const u8 digest[32])
{
    crypto::BigInt n{}, r{}, d{}, kinv{}, e{}, t{}, t2{}, s{};
    crypto::BigIntFromBytesBE(&n, kEcOrder, 32);
    crypto::BigIntFromBytesBE(&r, kEcNonceR, 32);
    crypto::BigIntFromBytesBE(&d, kEcPriv, 32);
    crypto::BigIntFromBytesBE(&kinv, kEcNonceKInv, 32);
    crypto::BigIntFromBytesBE(&e, digest, 32);
    crypto::BigIntMod(&e, e, n);
    crypto::BigIntMul(&t, r, d);
    crypto::BigIntAdd(&t2, t, e);
    crypto::BigIntMod(&t2, t2, n);
    crypto::BigIntMul(&t, kinv, t2);
    crypto::BigIntMod(&s, t, n);
    u8 sb[32];
    crypto::BigIntToBytesBE(s, sb, 32);
    Bytes ri = DerInt(kEcNonceR, 32);
    Bytes si = DerInt(sb, 32);
    Bytes seq;
    Append(seq, ri);
    Append(seq, si);
    Bytes out;
    P8(out, 0x30);
    P8(out, Len(seq));
    Append(out, seq);
    return out;
}

// CertificateVerify signature over the §4.4.3 content for `transcript_hash`.
Bytes SignCertVerify(bool ec, const u8 transcript_hash[32])
{
    u8 content[kTls13CertVerifyContentBytes];
    Tls13CertVerifyContent(transcript_hash, true, content);
    u8 digest[32];
    crypto::Sha256Hash(content, sizeof(content), digest);
    return ec ? EcdsaSignDigest(digest) : RsaPssSign(digest);
}

// ECDSA-P384-SHA384 CertificateVerify signature with fixed test nonce.
Bytes SignCertVerifyP384(const u8 transcript_hash[32])
{
    u8 content[kTls13CertVerifyContentBytes];
    Tls13CertVerifyContent(transcript_hash, /*server=*/true, content);
    u8 digest[crypto::kSha384DigestBytes];
    crypto::Sha384Hash(content, sizeof(content), digest);
    crypto::BigInt n{}, r{}, d{}, kinv{}, e{}, t{}, t2{}, s{};
    crypto::BigIntFromBytesBE(&n, kEcP384Order, 48);
    crypto::BigIntFromBytesBE(&r, kEcP384NonceR, 48);
    crypto::BigIntFromBytesBE(&d, kEcP384Priv, 48);
    crypto::BigIntFromBytesBE(&kinv, kEcP384NonceKInv, 48);
    crypto::BigIntFromBytesBE(&e, digest, 48);
    crypto::BigIntMod(&e, e, n);
    crypto::BigIntMul(&t, r, d);
    crypto::BigIntAdd(&t2, t, e);
    crypto::BigIntMod(&t2, t2, n);
    crypto::BigIntMul(&t, kinv, t2);
    crypto::BigIntMod(&s, t, n);
    u8 sb[48];
    crypto::BigIntToBytesBE(s, sb, 48);
    Bytes ri = DerInt(kEcP384NonceR, 48);
    Bytes si = DerInt(sb, 48);
    Bytes seq;
    Append(seq, ri);
    Append(seq, si);
    Bytes out;
    P8(out, 0x30);
    P8(out, Len(seq));
    Append(out, seq);
    return out;
}

// ---------------------------------------------------------------------------
// Verifier hook + loopback transports
// ---------------------------------------------------------------------------

struct VerifyRec
{
    int calls = 0;
    bool accept = true;
    u32 last_chain_count = 0;
    u32 last_leaf_len = 0;
    std::string last_host;
};

bool TestVerifier(const u8*, u32 leaf_len, const u8* const*, const u32*, u32 chain_count, const char* host, void* ctx)
{
    auto* v = static_cast<VerifyRec*>(ctx);
    ++v->calls;
    v->last_leaf_len = leaf_len;
    v->last_chain_count = chain_count;
    v->last_host = host != nullptr ? host : "";
    return v->accept;
}

struct LoopServer
{
    virtual ~LoopServer() = default;
    virtual i64 Write(const u8* buf, u32 len) = 0;
    Bytes out;
    size_t consumed = 0;
    int writes = 0;
    // When non-zero, every transport read returns at most this many bytes, so
    // records reach the client split at arbitrary (TCP-segment-like) offsets.
    u32 read_chunk = 0;
    i64 Read(u8* buf, u32 len)
    {
        const size_t avail = out.size() - consumed;
        if (avail == 0)
            return 0; // EOF: the server has nothing more to say
        if (read_chunk != 0 && len > read_chunk)
            len = read_chunk;
        const u32 n = len < avail ? len : static_cast<u32>(avail);
        std::memcpy(buf, out.data() + consumed, n);
        consumed += n;
        return n;
    }
};

i64 PipeRead(void* ctx, u8* buf, u32 len)
{
    return static_cast<LoopServer*>(ctx)->Read(buf, len);
}
i64 PipeWrite(void* ctx, const u8* buf, u32 len)
{
    auto* s = static_cast<LoopServer*>(ctx);
    ++s->writes;
    return s->Write(buf, len);
}

// Split a client write into records.
struct RecSpan
{
    u8 type;
    const u8* payload;
    u32 len;
    const u8* whole;
    u32 whole_len;
};
std::vector<RecSpan> SplitRecords(const u8* buf, u32 len)
{
    std::vector<RecSpan> v;
    u32 off = 0;
    while (off + 5 <= len)
    {
        const u32 pl = (static_cast<u32>(buf[off + 3]) << 8) | buf[off + 4];
        if (off + 5 + pl > len)
            break;
        v.push_back({buf[off], buf + off + 5, pl, buf + off, 5 + pl});
        off += 5 + pl;
    }
    return v;
}

// ---------------------------------------------------------------------------
// ClientHello capture (shared by both synthetic servers)
// ---------------------------------------------------------------------------

struct ClientHelloInfo
{
    bool ok = false;
    Bytes msg; // full handshake message
    u8 random[32] = {};
    Bytes session_id;
    std::vector<u16> suites;
    std::vector<u16> ext_types;
    std::vector<u16> versions;
    std::vector<u16> sig_algs;
    std::vector<u16> groups;
    std::string sni;
    bool has_x25519_share = false;
    u8 x25519_share[32] = {};
    bool has_p256_share = false;
    u8 p256_share[65] = {};
    u32 key_share_entries = 0;
    bool has_cookie = false;
    Bytes cookie;
    bool has_psk_modes = false;
    Bytes psk_modes;
    bool has_psk = false;
    bool psk_is_last = false;
    Bytes psk_ticket;
    u32 psk_obfuscated_age = 0;
    Bytes psk_binder;
    u32 psk_trunc_len = 0;
};

u32 R16(const u8* p)
{
    return (static_cast<u32>(p[0]) << 8) | p[1];
}

u32 R32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) | p[3];
}

ClientHelloInfo ParseClientHello(const u8* rec, u32 len)
{
    ClientHelloInfo ci;
    if (len < 5 + 4 || rec[0] != 22)
        return ci;
    const u8* p = rec + 5;
    const u32 plen = R16(rec + 3);
    if (plen + 5 != len || p[0] != 1)
        return ci;
    const u32 blen = (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) | p[3];
    if (blen + 4 != plen)
        return ci;
    ci.msg.assign(p, p + plen);
    const u8* b = p + 4;
    u32 off = 0;
    auto need = [&](u32 n) { return off + n <= blen; };
    if (!need(2 + 32 + 1))
        return ci;
    off += 2;
    std::memcpy(ci.random, b + off, 32);
    off += 32;
    const u32 sid = b[off++];
    if (!need(sid + 2))
        return ci;
    ci.session_id.assign(b + off, b + off + sid);
    off += sid;
    const u32 cs = R16(b + off);
    off += 2;
    if (!need(cs + 1))
        return ci;
    for (u32 i = 0; i + 1 < cs; i += 2)
        ci.suites.push_back(static_cast<u16>(R16(b + off + i)));
    off += cs;
    const u32 comp = b[off++];
    if (!need(comp + 2))
        return ci;
    off += comp;
    const u32 el = R16(b + off);
    off += 2;
    if (off + el != blen)
        return ci;
    u32 eo = 0;
    const u8* e = b + off;
    while (eo + 4 <= el)
    {
        const u32 et = R16(e + eo);
        const u32 elen = R16(e + eo + 2);
        eo += 4;
        if (eo + elen > el)
            return ci;
        const u8* d = e + eo;
        ci.ext_types.push_back(static_cast<u16>(et));
        if (et == 0x0000 && elen >= 5)
            ci.sni.assign(reinterpret_cast<const char*>(d + 5), elen - 5);
        else if (et == 0x002B && elen >= 1)
        {
            for (u32 i = 1; i + 1 < elen; i += 2)
                ci.versions.push_back(static_cast<u16>(R16(d + i)));
        }
        else if (et == 0x000D && elen >= 2)
        {
            for (u32 i = 2; i + 1 < elen; i += 2)
                ci.sig_algs.push_back(static_cast<u16>(R16(d + i)));
        }
        else if (et == 0x000A && elen >= 2)
        {
            for (u32 i = 2; i + 1 < elen; i += 2)
                ci.groups.push_back(static_cast<u16>(R16(d + i)));
        }
        else if (et == 0x0033 && elen >= 2)
        {
            u32 so = 2;
            while (so + 4 <= elen)
            {
                const u32 grp = R16(d + so);
                const u32 kl = R16(d + so + 2);
                so += 4;
                if (so + kl > elen)
                    break;
                ++ci.key_share_entries;
                if (grp == 0x0017 && kl == 65)
                {
                    ci.has_p256_share = true;
                    std::memcpy(ci.p256_share, d + so, 65);
                }
                if (grp == 0x001D && kl == 32)
                {
                    ci.has_x25519_share = true;
                    std::memcpy(ci.x25519_share, d + so, 32);
                }
                so += kl;
            }
        }
        else if (et == 0x002C && elen >= 2)
        {
            const u32 ckl = R16(d);
            if (2 + ckl == elen)
            {
                ci.has_cookie = true;
                ci.cookie.assign(d + 2, d + 2 + ckl);
            }
        }
        else if (et == 0x002D && elen >= 1)
        {
            const u32 ml = d[0];
            if (1 + ml == elen)
            {
                ci.has_psk_modes = true;
                ci.psk_modes.assign(d + 1, d + 1 + ml);
            }
        }
        else if (et == 0x0029 && elen >= 6)
        {
            const u32 idl = R16(d);
            if (2 + idl + 2 <= elen && idl >= 6)
            {
                const u32 tlen = R16(d + 2);
                const u32 bind_len = R16(d + 2 + idl);
                if (2 + tlen + 4 <= idl && 2 + idl + 2 + bind_len == elen && bind_len >= 1)
                {
                    ci.psk_ticket.assign(d + 4, d + 4 + tlen);
                    ci.psk_obfuscated_age = R32(d + 4 + tlen);
                    const u32 b0len = d[2 + idl + 2];
                    if (1 + b0len <= bind_len)
                        ci.psk_binder.assign(d + 2 + idl + 3, d + 2 + idl + 3 + b0len);
                    ci.psk_is_last = (eo + elen == el);
                    ci.psk_trunc_len = static_cast<u32>(ci.msg.size()) - (2u + bind_len);
                    ci.has_psk = true;
                }
            }
        }
        eo += elen;
    }
    ci.ok = true;
    return ci;
}

// ---------------------------------------------------------------------------
// Synthetic TLS 1.3 server
// ---------------------------------------------------------------------------

struct Srv13Opts
{
    bool use_ec = false;
    bool tamper_sig = false;
    u16 force_sig_alg = 0;
    bool tamper_finished = false;
    bool tamper_flight_tag = false;
    bool zero_key_share = false;
    bool hrr = false;
    u16 hrr_group = 0x001D;
    bool hrr_omit_group = false;
    Bytes hrr_cookie;
    bool hrr_with_psk = false;
    bool hrr_wrong_cipher = false;
    bool hrr_send_ccs = false;
    bool hrr_fragmented = false;
    bool double_hrr = false;
    // Server side of secp256r1 key exchange: the ServerHello carries a 65-byte point and the shared secret is the
    // X coordinate of server_p256_priv * the client share.
    bool p256_server = false;
    // With hrr_group = secp256r1: answer ClientHello2 (one P-256 share) with an x25519 ServerHello whose secret is
    // computed from ClientHello1's x25519 share. A client that does not bind the ServerHello group to the HRR
    // selection would carry on with it.
    bool answer_p256_hrr_with_x25519 = false;
    // With p256_server and a first-flight ClientHello that has no P-256 share: send the whole server flight anyway
    // (secret derived from the client's x25519 share) so only the client's group check can stop the handshake.
    bool unsolicited_full_flight = false;
    bool wrong_session_echo = false;
    bool coalesce = true;
    bool fragment_cert = false;
    bool send_compat_ccs = true;
    bool send_cert_request = false;
    bool truncate_after_sh = false;
    bool bad_ee = false;
    bool malformed_cert = false;
    bool extra_intermediate = false;
    bool trailing_after_finished = false;
    bool unsolicited_ee_ext = false;
    bool unsolicited_cert_ext = false;
    bool unsolicited_sh_ext = false;
    bool fragment_sh = false;
    bool has_expected_psk = false;
    u8 expected_psk[32] = {};
    Bytes expected_ticket;
    bool verify_psk_binder = false;
    bool accept_psk = false;
    bool force_sh_psk = false;
    u16 force_sh_psk_id = 0;
    bool ignore_psk_and_omit_cv = false;
};

struct Tls13TestServer : LoopServer
{
    Srv13Opts o;
    ClientHelloInfo ch;
    ClientHelloInfo ch1;
    ClientHelloInfo ch2;
    u8 server_priv[32];
    u8 server_pub[32];
    u8 server_p256_priv[32];
    u8 server_p256_pub[65];
    u8 server_random[32];
    Transcript tr{};
    Tls13KeySchedule ks{};
    Tls13TrafficKeys hs_w{}, hs_r{}, app_w{}, app_r{};
    u8 srv_app_secret[32] = {};
    u8 cli_app_secret[32] = {};
    u8 res_master[32] = {};
    u8 hash_sf[32] = {};
    int stage = 0;
    u32 hrr_count = 0;
    bool psk_offered_to_server = false;
    bool psk_binder_ok = false;
    bool psk_accepted_by_server = false;
    Bytes app_received;
    int client_key_updates = 0;
    bool failed = false;
    std::string why;

    explicit Tls13TestServer(Srv13Opts opts = {}) : o(opts)
    {
        for (u32 i = 0; i < 32; ++i)
        {
            server_priv[i] = static_cast<u8>(0x55 + i);
            server_random[i] = static_cast<u8>(0xC0 + i);
        }
        crypto::X25519Base(server_pub, server_priv);
        for (u32 i = 0; i < 32; ++i)
            server_p256_priv[i] = static_cast<u8>(0x21 + 5 * i);
        crypto::P256PublicKey(server_p256_priv, server_p256_pub);
    }

    void Fail(const char* w)
    {
        failed = true;
        why = w;
    }

    Bytes EncHs(Tls13TrafficKeys* k, const Bytes& plain)
    {
        Bytes r(plain.size() + 64);
        const u32 n = Tls13EncryptRecord(k, 22, plain.data(), Len(plain), r.data(), Len(r));
        r.resize(n);
        return r;
    }

    i64 Write(const u8* buf, u32 len) override
    {
        if (failed)
            return -1;
        for (const RecSpan& rs : SplitRecords(buf, len))
        {
            if (rs.type == 20)
                continue;
            if (stage == 0)
                HandleClientHello(rs.whole, rs.whole_len);
            else if (stage == 1)
                HandleClientFinished(rs.whole, rs.whole_len);
            else
                HandleApp(rs.whole, rs.whole_len);
            if (failed)
                return -1;
        }
        return static_cast<i64>(len);
    }

    void HandleClientHello(const u8* buf, u32 len)
    {
        ch = ParseClientHello(buf, len);
        if (!ch.ok ||
            (!ch.has_x25519_share && !((o.p256_server || o.answer_p256_hrr_with_x25519) && ch.has_p256_share)))
        {
            Fail("bad ClientHello");
            return;
        }
        if (hrr_count == 0)
            ch1 = ch;
        else
            ch2 = ch;

        const bool send_hrr_now = o.hrr && (hrr_count == 0 || (o.double_hrr && hrr_count == 1));
        if (send_hrr_now)
        {
            if (hrr_count == 0)
            {
                Transcript ch1_tr{};
                TranscriptInit(&ch1_tr);
                TranscriptUpdate(&ch1_tr, ch.msg.data(), Len(ch.msg));
                u8 ch1_hash[32];
                TranscriptSnapshot(&ch1_tr, ch1_hash);
                u8 mh[36] = {0xFE, 0x00, 0x00, 0x20};
                std::memcpy(mh + 4, ch1_hash, 32);
                TranscriptInit(&tr);
                TranscriptUpdate(&tr, mh, sizeof(mh));
            }
            Bytes hrr;
            P16(hrr, 0x0303);
            static const u8 kHrrRandom[32] = {0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                              0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                              0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};
            Append(hrr, kHrrRandom, 32);
            Bytes sid = ch.session_id;
            if (o.wrong_session_echo && !sid.empty())
                sid[0] = static_cast<u8>(sid[0] ^ 0xFF);
            P8(hrr, Len(sid));
            Append(hrr, sid);
            P16(hrr, o.hrr_wrong_cipher ? 0x1302u : 0x1301u);
            P8(hrr, 0);
            Bytes ext;
            P16(ext, 0x002B);
            P16(ext, 2);
            P16(ext, 0x0304);
            if (!o.hrr_omit_group)
            {
                P16(ext, 0x0033);
                P16(ext, 2);
                P16(ext, o.hrr_group);
            }
            if (!o.hrr_cookie.empty())
            {
                P16(ext, 0x002C);
                P16(ext, static_cast<u16>(2u + Len(o.hrr_cookie)));
                P16(ext, static_cast<u16>(Len(o.hrr_cookie)));
                Append(ext, o.hrr_cookie);
            }
            if (o.hrr_with_psk)
            {
                P16(ext, 0x0029);
                P16(ext, 2);
                P16(ext, 0);
            }
            if (o.unsolicited_sh_ext)
            {
                P16(ext, 0x0A0A);
                P16(ext, 2);
                P16(ext, 0x1234);
            }
            P16(hrr, Len(ext));
            Append(hrr, ext);
            const Bytes hrr_msg = Hs(2, hrr);
            TranscriptUpdate(&tr, hrr_msg.data(), Len(hrr_msg));
            if (o.fragment_sh || o.hrr_fragmented)
            {
                out = Rec(22, Bytes(hrr_msg.begin(), hrr_msg.begin() + 10));
                Append(out, Rec(22, Bytes(hrr_msg.begin() + 10, hrr_msg.end())));
            }
            else
            {
                out = Rec(22, hrr_msg);
            }
            if (o.hrr_send_ccs && !ch.session_id.empty())
            {
                const u8 ccs[6] = {20, 3, 3, 0, 1, 1};
                Append(out, ccs, 6);
            }
            consumed = 0;
            ++hrr_count;
            return;
        }

        if (hrr_count == 0)
            TranscriptInit(&tr);

        psk_offered_to_server = ch.has_psk;
        if (ch.has_psk && o.has_expected_psk && ch.psk_ticket == o.expected_ticket)
        {
            Transcript btr = tr;
            TranscriptUpdate(&btr, ch.msg.data(), ch.psk_trunc_len);
            u8 trunc_hash[32];
            TranscriptSnapshot(&btr, trunc_hash);
            u8 expected_binder[32];
            Tls13ComputeResumptionBinder(o.expected_psk, trunc_hash, expected_binder);
            psk_binder_ok = (ch.psk_binder == Bytes(expected_binder, expected_binder + 32));
            if (o.accept_psk && psk_binder_ok)
                psk_accepted_by_server = true;
        }
        if (o.verify_psk_binder && !psk_binder_ok)
        {
            Fail("psk binder mismatch");
            return;
        }
        const bool emit_sh_psk = psk_accepted_by_server || o.force_sh_psk;

        TranscriptUpdate(&tr, ch.msg.data(), Len(ch.msg));
        stage = 1;
        // ServerHello.
        Bytes sh;
        P16(sh, 0x0303);
        Append(sh, server_random, 32);
        Bytes sid = ch.session_id;
        if (o.wrong_session_echo && !sid.empty())
            sid[0] = static_cast<u8>(sid[0] ^ 0xFF);
        P8(sh, Len(sid));
        Append(sh, sid);
        P16(sh, 0x1301);
        P8(sh, 0);
        Bytes ext;
        P16(ext, 0x002B);
        P16(ext, 2);
        P16(ext, 0x0304);
        P16(ext, 0x0033);
        if (o.p256_server)
        {
            P16(ext, 2 + 2 + 65);
            P16(ext, 0x0017);
            P16(ext, 65);
            Append(ext, server_p256_pub, 65);
        }
        else
        {
            P16(ext, 36);
            P16(ext, 0x001D);
            P16(ext, 32);
            if (o.zero_key_share)
                ext.insert(ext.end(), 32, 0);
            else
                Append(ext, server_pub, 32);
        }
        if (emit_sh_psk)
        {
            P16(ext, 0x0029);
            P16(ext, 2);
            P16(ext, o.force_sh_psk_id);
        }
        if (o.unsolicited_sh_ext)
        {
            P16(ext, 0x0A0A);
            P16(ext, 2);
            P16(ext, 0x1234);
        }
        P16(sh, Len(ext));
        Append(sh, ext);
        const Bytes sh_msg = Hs(2, sh);
        if (o.fragment_sh)
        {
            out = Rec(22, Bytes(sh_msg.begin(), sh_msg.begin() + 10));
            Append(out, Rec(22, Bytes(sh_msg.begin() + 10, sh_msg.end())));
        }
        else
        {
            out = Rec(22, sh_msg);
        }
        consumed = 0;
        if (o.truncate_after_sh || (o.p256_server && !ch.has_p256_share && !o.unsolicited_full_flight))
            return;

        TranscriptUpdate(&tr, sh_msg.data(), Len(sh_msg));
        u8 hello_hash[32];
        TranscriptSnapshot(&tr, hello_hash);
        u8 shared[32];
        if (o.p256_server && ch.has_p256_share)
        {
            // After an HRR selecting secp256r1 the second ClientHello carries exactly one share: 65 bytes, 0x04-led.
            if (!ch.has_p256_share || ch.has_x25519_share || ch.key_share_entries != 1 || ch.p256_share[0] != 0x04 ||
                !crypto::P256Ecdh(server_p256_priv, ch.p256_share, shared))
            {
                Fail("bad secp256r1 client share");
                return;
            }
        }
        else
        {
            crypto::X25519(shared, server_priv, o.answer_p256_hrr_with_x25519 ? ch1.x25519_share : ch.x25519_share);
        }
        if (!Tls13DeriveHandshakeSecretsEx(&ks, psk_accepted_by_server ? o.expected_psk : nullptr, shared, hello_hash))
        {
            Fail("server key schedule");
            return;
        }
        Tls13DeriveTrafficKeys(ks.server_handshake_traffic_secret, &hs_w);
        Tls13DeriveTrafficKeys(ks.client_handshake_traffic_secret, &hs_r);

        if (o.send_compat_ccs && !ch.session_id.empty())
        {
            const u8 ccs[6] = {20, 3, 3, 0, 1, 1};
            Append(out, ccs, 6);
        }

        // EncryptedExtensions
        Bytes ee_body;
        if (o.bad_ee)
        {
            P16(ee_body, 5); // claims 5 bytes of extensions, carries 2
            P16(ee_body, 0);
        }
        else if (o.unsolicited_ee_ext)
        {
            P16(ee_body, 9); // unsolicited ALPN extension
            P16(ee_body, 0x0010);
            P16(ee_body, 5);
            P16(ee_body, 3);
            P8(ee_body, 2);
            P8(ee_body, 'h');
            P8(ee_body, '2');
        }
        else
        {
            P16(ee_body, 4); // one empty server_name ack extension
            P16(ee_body, 0x0000);
            P16(ee_body, 0);
        }
        const Bytes ee = Hs(8, ee_body);
        TranscriptUpdate(&tr, ee.data(), Len(ee));

        Bytes cr;
        if (o.send_cert_request)
        {
            Bytes crb;
            P8(crb, 0);
            P16(crb, 0);
            cr = Hs(13, crb);
            TranscriptUpdate(&tr, cr.data(), Len(cr));
        }

        Bytes cert;
        Bytes cv;
        if (!psk_accepted_by_server && !o.ignore_psk_and_omit_cv)
        {
            // Certificate
            const u8* der = o.use_ec ? kEcCertDer : kRsaCertDer;
            const u32 der_len = o.use_ec ? sizeof(kEcCertDer) : sizeof(kRsaCertDer);
            Bytes list;
            P24(list, der_len);
            Append(list, der, der_len);
            if (o.unsolicited_cert_ext)
            {
                P16(list, 5); // unsolicited status_request extension
                P16(list, 0x0005);
                P16(list, 1);
                P8(list, 0x01);
            }
            else
            {
                P16(list, 0);
            }
            if (o.extra_intermediate)
            {
                P24(list, sizeof(kEcCertDer));
                Append(list, kEcCertDer, sizeof(kEcCertDer));
                P16(list, 0);
            }
            Bytes cert_body;
            P8(cert_body, 0);
            P24(cert_body, Len(list) + (o.malformed_cert ? 1 : 0));
            Append(cert_body, list);
            cert = Hs(11, cert_body);
            TranscriptUpdate(&tr, cert.data(), Len(cert));

            // CertificateVerify
            u8 hash_cert[32];
            TranscriptSnapshot(&tr, hash_cert);
            Bytes sig = SignCertVerify(o.use_ec, hash_cert);
            if (o.tamper_sig)
                sig[sig.size() / 2] = static_cast<u8>(sig[sig.size() / 2] ^ 0x01);
            Bytes cv_body;
            P16(cv_body, o.force_sig_alg != 0 ? o.force_sig_alg : (o.use_ec ? 0x0403u : 0x0804u));
            P16(cv_body, Len(sig));
            Append(cv_body, sig);
            cv = Hs(15, cv_body);
            TranscriptUpdate(&tr, cv.data(), Len(cv));
        }

        // Finished
        u8 hash_cv[32];
        TranscriptSnapshot(&tr, hash_cv);
        Bytes fin_body(32);
        Tls13FinishedVerifyData(ks.server_handshake_traffic_secret, hash_cv, fin_body.data());
        if (o.tamper_finished)
            fin_body[0] = static_cast<u8>(fin_body[0] ^ 0x80);
        Bytes fin = Hs(20, fin_body);
        TranscriptUpdate(&tr, fin.data(), Len(fin));
        TranscriptSnapshot(&tr, hash_sf);
        if (o.trailing_after_finished)
        {
            const u8 junk[4] = {0x04, 0x00, 0x00, 0x00}; // an empty NewSessionTicket-shaped header
            Append(fin, junk, 4);
        }

        // Records
        std::vector<Bytes> plains;
        if (o.coalesce && !o.fragment_cert)
        {
            Bytes all;
            Append(all, ee);
            Append(all, cr);
            Append(all, cert);
            Append(all, cv);
            Append(all, fin);
            plains.push_back(all);
        }
        else
        {
            plains.push_back(ee);
            if (!cr.empty())
                plains.push_back(cr);
            if (!cert.empty())
            {
                if (o.fragment_cert)
                {
                    const size_t half = cert.size() / 2;
                    plains.push_back(Bytes(cert.begin(), cert.begin() + static_cast<long>(half)));
                    plains.push_back(Bytes(cert.begin() + static_cast<long>(half), cert.end()));
                }
                else
                    plains.push_back(cert);
            }
            if (!cv.empty())
                plains.push_back(cv);
            plains.push_back(fin);
        }
        bool first = true;
        for (const Bytes& p : plains)
        {
            Bytes r = EncHs(&hs_w, p);
            if (first && o.tamper_flight_tag)
                r.back() = static_cast<u8>(r.back() ^ 0x01);
            first = false;
            Append(out, r);
        }
    }

    void HandleClientFinished(const u8* buf, u32 len)
    {
        stage = 2;
        bool got_fin = false;
        for (const RecSpan& rs : SplitRecords(buf, len))
        {
            if (rs.type == 20)
                continue;
            if (rs.type != 23)
            {
                Fail("unexpected client record");
                return;
            }
            Bytes pt(rs.whole_len);
            u32 plen = 0;
            u8 ct = 0;
            if (!Tls13DecryptRecord(&hs_r, rs.whole, rs.whole_len, pt.data(), Len(pt), &plen, &ct) || ct != 22 ||
                plen != 36 || pt[0] != 20 || pt[3] != 32)
            {
                Fail("bad client Finished record");
                return;
            }
            if (!Tls13VerifyFinished(ks.client_handshake_traffic_secret, hash_sf, pt.data() + 4, 32))
            {
                Fail("client Finished verify_data mismatch");
                return;
            }
            TranscriptUpdate(&tr, pt.data(), plen);
            got_fin = true;
        }
        if (!got_fin)
        {
            Fail("no client Finished");
            return;
        }
        u8 hash_cf[32];
        TranscriptSnapshot(&tr, hash_cf);
        Tls13DeriveSecret(ks.master_secret, "res master", hash_cf, res_master);
        Tls13DeriveApplicationSecrets(&ks, hash_sf);
        std::memcpy(srv_app_secret, ks.server_application_traffic_secret, 32);
        std::memcpy(cli_app_secret, ks.client_application_traffic_secret, 32);
        Tls13DeriveTrafficKeys(srv_app_secret, &app_w);
        Tls13DeriveTrafficKeys(cli_app_secret, &app_r);
    }

    void HandleApp(const u8* buf, u32 len)
    {
        for (const RecSpan& rs : SplitRecords(buf, len))
        {
            if (rs.type != 23)
            {
                Fail("unexpected record type after handshake");
                return;
            }
            Bytes pt(rs.whole_len);
            u32 plen = 0;
            u8 ct = 0;
            if (!Tls13DecryptRecord(&app_r, rs.whole, rs.whole_len, pt.data(), Len(pt), &plen, &ct))
            {
                Fail("client app record decrypt failed");
                return;
            }
            if (ct == 23)
                app_received.insert(app_received.end(), pt.begin(), pt.begin() + plen);
            else if (ct == 22 && plen == 5 && pt[0] == 24)
            {
                ++client_key_updates;
                Tls13NextTrafficSecret(cli_app_secret);
                Tls13DeriveTrafficKeys(cli_app_secret, &app_r);
            }
        }
    }

    // ---- server-initiated post-handshake traffic ----
    void SendApp(const Bytes& data)
    {
        Bytes r(data.size() + 64);
        const u32 n = Tls13EncryptRecord(&app_w, 23, data.data(), Len(data), r.data(), Len(r));
        r.resize(n);
        Append(out, r);
    }
    void SendKeyUpdate(bool requested)
    {
        const Bytes m = Hs(24, Bytes{static_cast<u8>(requested ? 1 : 0)});
        Append(out, EncHs(&app_w, m));
        Tls13NextTrafficSecret(srv_app_secret);
        Tls13DeriveTrafficKeys(srv_app_secret, &app_w);
    }
    void SendTicket() { SendCustomTicket(7200u, 0x1234u, Bytes{}, Bytes{1, 2, 3, 4}, false, 0); }
    void SendCustomTicket(u32 lifetime, u32 age_add, const Bytes& nonce, const Bytes& ticket, bool has_ed, u32 max_ed)
    {
        Append(out, EncHs(&app_w, TicketMsg(lifetime, age_add, nonce, ticket, has_ed, max_ed)));
    }
    // The NewSessionTicket handshake message (header + body), unencrypted.
    static Bytes TicketMsg(u32 lifetime, u32 age_add, const Bytes& nonce, const Bytes& ticket, bool has_ed, u32 max_ed)
    {
        Bytes b;
        P16(b, static_cast<u16>((lifetime >> 16) & 0xFFFF));
        P16(b, static_cast<u16>(lifetime & 0xFFFF));
        P16(b, static_cast<u16>((age_add >> 16) & 0xFFFF));
        P16(b, static_cast<u16>(age_add & 0xFFFF));
        P8(b, Len(nonce));
        Append(b, nonce);
        P16(b, static_cast<u16>(Len(ticket)));
        Append(b, ticket);
        if (has_ed)
        {
            P16(b, 8);
            P16(b, 0x002A);
            P16(b, 4);
            P16(b, static_cast<u16>((max_ed >> 16) & 0xFFFF));
            P16(b, static_cast<u16>(max_ed & 0xFFFF));
        }
        else
        {
            P16(b, 0);
        }
        return Hs(4, b);
    }
    void DeriveTicketPsk(const Bytes& nonce, u8 out_psk[32]) const
    {
        EXPECT_TRUE(Tls13DeriveResumptionPsk(res_master, nonce.empty() ? nullptr : nonce.data(),
                                             static_cast<u8>(nonce.size()), out_psk));
    }
    void SendAlert(u8 level, u8 desc)
    {
        Bytes r(64);
        const u8 al[2] = {level, desc};
        const u32 n = Tls13EncryptRecord(&app_w, 21, al, 2, r.data(), Len(r));
        r.resize(n);
        Append(out, r);
    }
};

// ---------------------------------------------------------------------------
// Synthetic TLS 1.2 RSA server (fallback path)
// ---------------------------------------------------------------------------

struct Tls12TestServer : LoopServer
{
    bool downgrade_sentinel = false;
    bool sentinel_tls11 = false;
    bool with_extensions = true;
    bool fragment_sh = false;
    bool inject_sv_13_ext = false;
    bool oversize_hs_record = false; // first flight: one handshake record larger than the client's buffer
    ClientHelloInfo ch;
    Transcript tr{};
    u8 server_random[32];
    u8 master[48] = {};
    u8 ckey[16] = {}, skey[16] = {}, civ[4] = {}, siv[4] = {};
    int stage = 0;
    Bytes app_received;
    bool failed = false;
    u64 srv_seq = 1; // first app record after Finished(seq 0)
    u64 cli_seq = 1;

    Tls12TestServer()
    {
        for (u32 i = 0; i < 32; ++i)
            server_random[i] = static_cast<u8>(0xA0 + i);
    }

    i64 Write(const u8* buf, u32 len) override
    {
        if (failed)
            return -1;
        if (stage == 0)
        {
            stage = 1;
            failed = !FirstFlight(buf, len);
        }
        else if (stage == 1)
        {
            stage = 2;
            failed = !SecondFlight(buf, len);
        }
        else
        {
            failed = !App(buf, len);
        }
        return failed ? -1 : static_cast<i64>(len);
    }

    static void Mix(Transcript* t, u8 type, const Bytes& body)
    {
        const Bytes m = Hs(type, body);
        TranscriptUpdate(t, m.data(), Len(m));
    }

    bool FirstFlight(const u8* buf, u32 len)
    {
        ch = ParseClientHello(buf, len);
        if (!ch.ok)
            return false;
        if (downgrade_sentinel)
        {
            const u8 s[8] = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, static_cast<u8>(sentinel_tls11 ? 0 : 1)};
            std::memcpy(server_random + 24, s, 8);
        }
        TranscriptInit(&tr);
        TranscriptUpdate(&tr, ch.msg.data(), Len(ch.msg));
        Bytes sh;
        P16(sh, 0x0303);
        Append(sh, server_random, 32);
        P8(sh, 0);
        P16(sh, 0x009C);
        P8(sh, 0);
        if (inject_sv_13_ext)
        {
            // Hostile: advertises supported_versions=0x0304 alongside TLS 1.2 cipher 0x009C.
            P16(sh, 6);
            P16(sh, 0x002B);
            P16(sh, 2);
            P16(sh, 0x0304);
        }
        else if (with_extensions)
        {
            P16(sh, 5); // renegotiation_info (empty)
            P16(sh, 0xFF01);
            P16(sh, 1);
            P8(sh, 0);
        }
        Bytes list;
        P24(list, sizeof(kRsaCertDer));
        Append(list, kRsaCertDer, sizeof(kRsaCertDer));
        Bytes cert;
        P24(cert, Len(list));
        Append(cert, list);
        Mix(&tr, 2, sh);
        Mix(&tr, 11, cert);
        Mix(&tr, 14, Bytes{});
        Bytes flight;
        Append(flight, Hs(2, sh));
        Append(flight, Hs(11, cert));
        Append(flight, Hs(14, Bytes{}));
        if (oversize_hs_record)
        {
            // A valid ServerHello record (TLS 1.2 is negotiated), then a
            // handshake record of legal TLS 1.2 ciphertext size (<= 2^14 +
            // 2048) but one byte past the client's kTls13RecordMax inbound
            // record buffer used by the TLS 1.2 handshake loop.
            out = Rec(22, Hs(2, sh));
            Append(out, Rec(22, Bytes(kTls13RecordMax - 4, 0x16)));
        }
        else if (fragment_sh)
        {
            out = Rec(22, Bytes(flight.begin(), flight.begin() + 10));
            Append(out, Rec(22, Bytes(flight.begin() + 10, flight.end())));
        }
        else
        {
            out = Rec(22, flight);
        }
        consumed = 0;
        return true;
    }

    static bool Dbg(int line)
    {
        std::fprintf(stderr, "srv12 SecondFlight fail at line %d\n", line);
        return false;
    }

    bool SecondFlight(const u8* buf, u32 len)
    {
        auto recs = SplitRecords(buf, len);
        if (recs.size() != 3 || recs[0].type != 22 || recs[1].type != 20 || recs[2].type != 22)
            return Dbg(__LINE__);
        const u8* hs = recs[0].payload;
        if (hs[0] != 16)
            return Dbg(__LINE__);
        const u8* cke = hs + 4;
        const u32 ct_len = R16(cke);
        if (ct_len != 128)
            return Dbg(__LINE__);
        crypto::BigInt n{}, d{}, ct{}, m{};
        crypto::BigIntFromBytesBE(&n, kRsaModulus, 128);
        crypto::BigIntFromBytesBE(&d, kRsaPrivExp, 128);
        crypto::BigIntFromBytesBE(&ct, cke + 2, 128);
        crypto::BigIntModExp(&m, ct, d, n);
        u8 em[128];
        crypto::BigIntToBytesBE(m, em, 128);
        if (em[0] != 0 || em[1] != 2)
            return Dbg(__LINE__);
        u32 i = 2;
        while (i < 128 && em[i] != 0)
            ++i;
        if (i < 10 || i >= 128 || 128 - (i + 1) != 48)
            return Dbg(__LINE__);
        u8 pms[48];
        std::memcpy(pms, em + i + 1, 48);
        TranscriptUpdate(&tr, recs[0].payload, recs[0].len);

        TlsMasterSecret(pms, ch.random, server_random, master);
        u8 kb[kKeyBlockBytes];
        TlsKeyBlock(master, server_random, ch.random, kb);
        std::memcpy(ckey, kb, 16);
        std::memcpy(skey, kb + 16, 16);
        std::memcpy(civ, kb + 32, 4);
        std::memcpy(siv, kb + 36, 4);

        u8 fin[64];
        u32 fin_len = 0;
        u8 fct = 0;
        if (!TlsDecryptRecord(ckey, civ, 0, recs[2].whole, recs[2].whole_len, fin, sizeof(fin), &fin_len, &fct) ||
            fct != 22 || fin_len != 16 || fin[0] != 20)
            return Dbg(__LINE__);
        // Verify the client's verify_data against our own transcript.
        u8 th[32];
        TranscriptSnapshot(&tr, th);
        u8 expect[kVerifyDataBytes];
        TlsFinishedVerifyData(master, th, true, expect);
        if (!Eq(expect, fin + 4, kVerifyDataBytes))
            return Dbg(__LINE__);
        TranscriptUpdate(&tr, fin, fin_len);

        out.clear();
        consumed = 0;
        const u8 ccs[1] = {1};
        u8 rec[128];
        u32 n1 = TlsWrapRecord(20, ccs, 1, rec, sizeof(rec));
        Append(out, rec, n1);
        n1 = TlsBuildEncryptedFinished(master, tr, skey, siv, 0, false, rec, sizeof(rec));
        Append(out, rec, n1);
        return n1 != 0;
    }

    bool App(const u8* buf, u32 len)
    {
        for (const RecSpan& rs : SplitRecords(buf, len))
        {
            u8 pt[256];
            u32 plen = 0;
            u8 ct = 0;
            if (!TlsDecryptRecord(ckey, civ, cli_seq, rs.whole, rs.whole_len, pt, sizeof(pt), &plen, &ct) || ct != 23)
                return false;
            ++cli_seq;
            app_received.insert(app_received.end(), pt, pt + plen);
        }
        return true;
    }

    void SendApp(const Bytes& data) { SendRecord(23, data); }
    // One AES-GCM protected record of any content type (23 = application
    // data, 21 = alert), sized for a full 16 KiB plaintext.
    void SendRecord(u8 type, const Bytes& data)
    {
        Bytes rec(data.size() + 64);
        const u32 n = TlsEncryptRecord(skey, siv, srv_seq++, type, data.data(), Len(data), rec.data(), Len(rec));
        EXPECT_TRUE(n > 0u);
        Append(out, rec.data(), n);
    }
};

// ---------------------------------------------------------------------------
// Handshake drivers
// ---------------------------------------------------------------------------

constexpr const char* kHost = "tls13-loopback.duetos.test";

struct Material
{
    u8 client_random[32];
    u8 pms[48];
    u8 x25519_priv[32];
    u8 session_id[32];
    Material()
    {
        for (u32 i = 0; i < 32; ++i)
        {
            client_random[i] = static_cast<u8>(0x30 + i);
            x25519_priv[i] = static_cast<u8>(0x11 + i);
            session_id[i] = static_cast<u8>(0x70 + i);
        }
        for (u32 i = 0; i < 48; ++i)
            pms[i] = static_cast<u8>(0x90 + i);
        pms[0] = 3;
        pms[1] = 3;
    }
};

bool Handshake(LoopServer& srv, TlsSocketState& sock, const char* host = kHost, const Material& m = Material())
{
    TlsTransport t{PipeRead, PipeWrite, &srv};
    return TlsSocketHandshakeWithKeys(&sock, t, host, m.client_random, m.pms, m.x25519_priv, m.session_id);
}

// As Handshake, but also seeds a P-256 ephemeral scalar (the production TlsSocketHandshake always does).
bool HandshakeP256(LoopServer& srv, TlsSocketState& sock, const char* host = kHost, const Material& m = Material())
{
    TlsTransport t{PipeRead, PipeWrite, &srv};
    u8 p256_priv[32];
    for (u32 i = 0; i < 32; ++i)
        p256_priv[i] = static_cast<u8>(0x66 + i);
    return TlsSocketHandshakeWithKeysP256(&sock, t, host, m.client_random, m.pms, m.x25519_priv, m.session_id,
                                          p256_priv);
}

std::unique_ptr<TlsSocketState> NewSock()
{
    return std::make_unique<TlsSocketState>();
}

Bytes RecvAll(TlsSocketState& s, u32 cap = 20000)
{
    Bytes buf(cap);
    const i64 n = TlsSocketRecv(&s, buf.data(), cap);
    if (n < 0)
        return Bytes{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    buf.resize(static_cast<size_t>(n));
    return buf;
}

Bytes ToBytes(const std::string& s)
{
    return Bytes(s.begin(), s.end());
}

// ===========================================================================
// 1. RFC 8448 §3 known answers
// ===========================================================================

void TestRfc8448KeySchedule()
{
    // HkdfLabel wire encoding: Derive-Secret(early, "derived", "") (RFC 8448 §3).
    u8 empty_hash[32];
    const u8 dummy = 0;
    crypto::Sha256Hash(&dummy, 0, empty_hash);
    u8 derived[32];
    EXPECT_TRUE(Tls13DeriveSecret(kKatEarlySecret, "derived", empty_hash, derived));
    EXPECT_TRUE(EqArr(kKatDerivedEmpty, derived));

    // Direct HkdfExpandLabel: 32-byte output with context == empty hash.
    u8 hkdf_out[32];
    EXPECT_TRUE(Tls13HkdfExpandLabel(kKatEarlySecret, "derived", empty_hash, 32, hkdf_out, 32));
    EXPECT_TRUE(EqArr(kKatDerivedEmpty, hkdf_out));
    // Label / output bounds fail closed.
    EXPECT_FALSE(Tls13HkdfExpandLabel(kKatEarlySecret, "derived", empty_hash, 32, hkdf_out, 0));
    EXPECT_FALSE(Tls13HkdfExpandLabel(kKatEarlySecret, "derived", empty_hash, 32, hkdf_out, 255 * 32 + 1));
    EXPECT_FALSE(Tls13HkdfExpandLabel(kKatEarlySecret, nullptr, empty_hash, 32, hkdf_out, 32));
    EXPECT_FALSE(Tls13HkdfExpandLabel(kKatEarlySecret, "a-label-that-is-way-too-long-for-the-wire-format", nullptr, 0,
                                      hkdf_out, 32));

    // Early secret.
    u8 early[32];
    Tls13DeriveEarlySecret(early);
    EXPECT_TRUE(EqArr(kKatEarlySecret, early));

    // Transcript-Hash(ClientHello..ServerHello) from the RFC's own messages.
    Transcript tr{};
    TranscriptInit(&tr);
    TranscriptUpdate(&tr, kKatClientHello, sizeof(kKatClientHello));
    TranscriptUpdate(&tr, kKatServerHelloMsg, sizeof(kKatServerHelloMsg));
    u8 hello_hash[32];
    TranscriptSnapshot(&tr, hello_hash);
    EXPECT_TRUE(EqArr(kKatHelloHash, hello_hash));

    // X25519 shared secret from the RFC's key pairs (both directions).
    u8 shared[32], shared2[32], pub[32];
    crypto::X25519Base(pub, kKatClientPriv);
    EXPECT_TRUE(EqArr(kKatClientPub, pub));
    crypto::X25519Base(pub, kKatServerPriv);
    EXPECT_TRUE(EqArr(kKatServerPub, pub));
    crypto::X25519(shared, kKatClientPriv, kKatServerPub);
    crypto::X25519(shared2, kKatServerPriv, kKatClientPub);
    EXPECT_TRUE(EqArr(kKatSharedSecret, shared));
    EXPECT_TRUE(EqArr(kKatSharedSecret, shared2));

    // Handshake secret + traffic secrets + master secret.
    Tls13KeySchedule ks{};
    EXPECT_TRUE(Tls13DeriveHandshakeSecrets(&ks, shared, hello_hash));
    EXPECT_TRUE(EqArr(kKatHandshakeSecret, ks.handshake_secret));
    EXPECT_TRUE(EqArr(kKatClientHsTraffic, ks.client_handshake_traffic_secret));
    EXPECT_TRUE(EqArr(kKatServerHsTraffic, ks.server_handshake_traffic_secret));
    EXPECT_TRUE(EqArr(kKatMasterSecret, ks.master_secret));
    EXPECT_TRUE(EqArr(kKatEarlySecret, ks.early_secret));

    // traffic_key / traffic_iv (handshake, both directions).
    Tls13TrafficKeys k{};
    EXPECT_TRUE(Tls13DeriveTrafficKeys(ks.server_handshake_traffic_secret, &k));
    EXPECT_TRUE(EqArr(kKatServerHsKey, k.key));
    EXPECT_TRUE(EqArr(kKatServerHsIv, k.iv));
    EXPECT_EQ(k.seq, 0ull);
    EXPECT_TRUE(Tls13DeriveTrafficKeys(ks.client_handshake_traffic_secret, &k));
    EXPECT_TRUE(EqArr(kKatClientHsKey, k.key));
    EXPECT_TRUE(EqArr(kKatClientHsIv, k.iv));

    // finished_key + verify_data. The server's Finished covers CH..CertificateVerify.
    u8 fk[32];
    EXPECT_TRUE(Tls13DeriveFinishedKey(ks.server_handshake_traffic_secret, fk));
    EXPECT_TRUE(EqArr(kKatServerFinishedKey, fk));
    EXPECT_TRUE(Tls13DeriveFinishedKey(ks.client_handshake_traffic_secret, fk));
    EXPECT_TRUE(EqArr(kKatClientFinishedKey, fk));
    TranscriptUpdate(&tr, kKatEncryptedExtensionsMsg, sizeof(kKatEncryptedExtensionsMsg));
    TranscriptUpdate(&tr, kKatCertificateMsg, sizeof(kKatCertificateMsg));
    TranscriptUpdate(&tr, kKatCertificateVerifyMsg, sizeof(kKatCertificateVerifyMsg));
    u8 hash_cv[32];
    TranscriptSnapshot(&tr, hash_cv);
    u8 vd[32];
    EXPECT_TRUE(Tls13FinishedVerifyData(ks.server_handshake_traffic_secret, hash_cv, vd));
    EXPECT_TRUE(EqArr(kKatServerFinishedVerify, vd));
    EXPECT_TRUE(Tls13VerifyFinished(ks.server_handshake_traffic_secret, hash_cv, vd, 32));
    u8 bad_vd[32];
    std::memcpy(bad_vd, vd, 32);
    bad_vd[31] ^= 1;
    EXPECT_FALSE(Tls13VerifyFinished(ks.server_handshake_traffic_secret, hash_cv, bad_vd, 32));
    EXPECT_FALSE(Tls13VerifyFinished(ks.server_handshake_traffic_secret, hash_cv, vd, 31)); // length must be 32
    EXPECT_FALSE(Tls13VerifyFinished(ks.client_handshake_traffic_secret, hash_cv, vd, 32)); // wrong base key

    // Application secrets (hash through server Finished) + keys + IVs.
    TranscriptUpdate(&tr, kKatServerFinishedMsg, sizeof(kKatServerFinishedMsg));
    u8 hash_sf[32];
    TranscriptSnapshot(&tr, hash_sf);
    EXPECT_TRUE(EqArr(kKatFinishedHash, hash_sf));
    EXPECT_TRUE(Tls13DeriveApplicationSecrets(&ks, hash_sf));
    EXPECT_TRUE(EqArr(kKatClientApTraffic, ks.client_application_traffic_secret));
    EXPECT_TRUE(EqArr(kKatServerApTraffic, ks.server_application_traffic_secret));
    EXPECT_TRUE(Tls13DeriveTrafficKeys(ks.server_application_traffic_secret, &k));
    EXPECT_TRUE(EqArr(kKatServerApKey, k.key));
    EXPECT_TRUE(EqArr(kKatServerApIv, k.iv));
    EXPECT_TRUE(Tls13DeriveTrafficKeys(ks.client_application_traffic_secret, &k));
    EXPECT_TRUE(EqArr(kKatClientApKey, k.key));
    EXPECT_TRUE(EqArr(kKatClientApIv, k.iv));

    // The client's Finished verify_data (RFC 8448: same hash through server Finished).
    EXPECT_TRUE(Tls13FinishedVerifyData(ks.client_handshake_traffic_secret, hash_sf, vd));
    EXPECT_TRUE(EqArr(kKatClientFinishedVerify, vd));

    // KeyUpdate secret derivation changes the secret and is deterministic.
    u8 s1[32], s2[32];
    std::memcpy(s1, ks.client_application_traffic_secret, 32);
    std::memcpy(s2, s1, 32);
    EXPECT_TRUE(Tls13NextTrafficSecret(s1));
    EXPECT_TRUE(Tls13NextTrafficSecret(s2));
    EXPECT_TRUE(Eq(s1, s2, 32));
    EXPECT_FALSE(Eq(s1, ks.client_application_traffic_secret, 32));

    // RFC 8446 §7.4.2: an all-zero (low-order point) shared secret is rejected.
    const u8 zero[32] = {0};
    Tls13KeySchedule zks{};
    EXPECT_FALSE(Tls13DeriveHandshakeSecrets(&zks, zero, hello_hash));
    u8 all_zero_ks[sizeof(zks)] = {0};
    EXPECT_TRUE(Eq(reinterpret_cast<const u8*>(&zks), all_zero_ks, sizeof(zks))); // left wiped
    // ... and the X25519 function really does map a low-order point to zero.
    const u8 low_order[32] = {0}; // u = 0, a point of order 4 -> shared == 0
    u8 lo_shared[32];
    crypto::X25519(lo_shared, kKatClientPriv, low_order);
    EXPECT_TRUE(Eq(lo_shared, zero, 32));
}

void TestRfc8448Records()
{
    // Server -> client application record decrypts (seq 0) to the RFC payload.
    Tls13TrafficKeys sr{};
    std::memcpy(sr.key, kKatServerApKey, 16);
    std::memcpy(sr.iv, kKatServerApIv, 12);
    sr.seq = 1; // the RFC's server sent a NewSessionTicket (seq 0) before this record
    u8 pt[128];
    u32 plen = 0;
    u8 ct = 0;
    EXPECT_TRUE(Tls13DecryptRecord(&sr, kKatServerAppRecord, sizeof(kKatServerAppRecord), pt, sizeof(pt), &plen, &ct));
    EXPECT_EQ(ct, 23);
    EXPECT_EQ(plen, static_cast<u32>(sizeof(kKatAppPayload)));
    EXPECT_TRUE(Eq(pt, kKatAppPayload, sizeof(kKatAppPayload)));
    EXPECT_EQ(sr.seq, 2ull);

    // Client -> server: encryption is bit-exact with the RFC record, seq advances.
    Tls13TrafficKeys cw{};
    std::memcpy(cw.key, kKatClientApKey, 16);
    std::memcpy(cw.iv, kKatClientApIv, 12);
    u8 rec[128];
    const u32 n = Tls13EncryptRecord(&cw, 23, kKatAppPayload, sizeof(kKatAppPayload), rec, sizeof(rec));
    EXPECT_EQ(n, static_cast<u32>(sizeof(kKatClientAppRecord)));
    EXPECT_TRUE(Eq(rec, kKatClientAppRecord, n));
    EXPECT_EQ(cw.seq, 1ull);

    // The second record uses seq 1 (different nonce => different ciphertext) and round-trips.
    u8 rec2[128];
    const u32 n2 = Tls13EncryptRecord(&cw, 23, kKatAppPayload, sizeof(kKatAppPayload), rec2, sizeof(rec2));
    EXPECT_EQ(n2, n);
    EXPECT_FALSE(Eq(rec + 5, rec2 + 5, n - 5));
    Tls13TrafficKeys cr{};
    std::memcpy(cr.key, kKatClientApKey, 16);
    std::memcpy(cr.iv, kKatClientApIv, 12);
    EXPECT_TRUE(Tls13DecryptRecord(&cr, rec, n, pt, sizeof(pt), &plen, &ct));
    EXPECT_TRUE(Tls13DecryptRecord(&cr, rec2, n2, pt, sizeof(pt), &plen, &ct));
    EXPECT_EQ(cr.seq, 2ull);
    // Replaying the first record at seq 2 must fail (wrong sequence number).
    EXPECT_FALSE(Tls13DecryptRecord(&cr, rec, n, pt, sizeof(pt), &plen, &ct));
    EXPECT_EQ(cr.seq, 2ull);

    // Tampered tag / ciphertext / header / AAD: reject, seq untouched.
    Tls13TrafficKeys t{};
    std::memcpy(t.key, kKatServerApKey, 16);
    std::memcpy(t.iv, kKatServerApIv, 12);
    t.seq = 1; // the NewSessionTicket consumed seq 0
    u8 bad[sizeof(kKatServerAppRecord)];
    std::memcpy(bad, kKatServerAppRecord, sizeof(bad));
    bad[sizeof(bad) - 1] ^= 1; // tag
    EXPECT_FALSE(Tls13DecryptRecord(&t, bad, sizeof(bad), pt, sizeof(pt), &plen, &ct));
    std::memcpy(bad, kKatServerAppRecord, sizeof(bad));
    bad[10] ^= 1; // ciphertext
    EXPECT_FALSE(Tls13DecryptRecord(&t, bad, sizeof(bad), pt, sizeof(pt), &plen, &ct));
    std::memcpy(bad, kKatServerAppRecord, sizeof(bad));
    bad[2] = 0x01; // legacy_version
    EXPECT_FALSE(Tls13DecryptRecord(&t, bad, sizeof(bad), pt, sizeof(pt), &plen, &ct));
    std::memcpy(bad, kKatServerAppRecord, sizeof(bad));
    bad[0] = 22; // outer type must be application_data
    EXPECT_FALSE(Tls13DecryptRecord(&t, bad, sizeof(bad), pt, sizeof(pt), &plen, &ct));
    std::memcpy(bad, kKatServerAppRecord, sizeof(bad));
    bad[4] ^= 1; // length (and so the AAD) changed
    EXPECT_FALSE(Tls13DecryptRecord(&t, bad, sizeof(bad), pt, sizeof(pt), &plen, &ct));
    EXPECT_EQ(t.seq, 1ull);
    // Short / truncated / overlong records.
    EXPECT_FALSE(Tls13DecryptRecord(&t, kKatServerAppRecord, 5 + 16, pt, sizeof(pt), &plen, &ct));
    EXPECT_FALSE(
        Tls13DecryptRecord(&t, kKatServerAppRecord, sizeof(kKatServerAppRecord) - 1, pt, sizeof(pt), &plen, &ct));
    EXPECT_FALSE(Tls13DecryptRecord(&t, kKatServerAppRecord, sizeof(kKatServerAppRecord), pt, 10, &plen, &ct)); // cap
    EXPECT_FALSE(Tls13DecryptRecord(&t, nullptr, 0, pt, sizeof(pt), &plen, &ct));
    // The untouched record still decrypts afterwards (state not poisoned).
    EXPECT_TRUE(Tls13DecryptRecord(&t, kKatServerAppRecord, sizeof(kKatServerAppRecord), pt, sizeof(pt), &plen, &ct));

    // Sequence exhaustion fails closed in both directions.
    Tls13TrafficKeys ex{};
    std::memcpy(ex.key, kKatServerApKey, 16);
    std::memcpy(ex.iv, kKatServerApIv, 12);
    ex.seq = ~0ull;
    EXPECT_EQ(Tls13EncryptRecord(&ex, 23, kKatAppPayload, 4, rec, sizeof(rec)), 0u);
    EXPECT_FALSE(Tls13DecryptRecord(&ex, kKatServerAppRecord, sizeof(kKatServerAppRecord), pt, sizeof(pt), &plen, &ct));
    ex.seq = ~0ull - 1; // the last usable record number
    EXPECT_TRUE(Tls13EncryptRecord(&ex, 23, kKatAppPayload, 4, rec, sizeof(rec)) > 0u);
    EXPECT_EQ(ex.seq, ~0ull);
    EXPECT_EQ(Tls13EncryptRecord(&ex, 23, kKatAppPayload, 4, rec, sizeof(rec)), 0u); // now exhausted

    // Encrypt argument validation: oversize plaintext, small cap, null.
    Tls13TrafficKeys v{};
    std::memcpy(v.key, kKatServerApKey, 16);
    std::memcpy(v.iv, kKatServerApIv, 12);
    std::vector<u8> big(kTls13MaxPlaintext + 1, 0x42), out(kTls13RecordMax + 64);
    EXPECT_EQ(Tls13EncryptRecord(&v, 23, big.data(), static_cast<u32>(big.size()), out.data(), Len(out)), 0u);
    EXPECT_TRUE(Tls13EncryptRecord(&v, 23, big.data(), kTls13MaxPlaintext, out.data(), Len(out)) ==
                kTls13MaxPlaintext + 22);
    EXPECT_EQ(Tls13EncryptRecord(&v, 23, big.data(), 100, out.data(), 100), 0u); // cap too small
    EXPECT_EQ(Tls13EncryptRecord(&v, 23, nullptr, 5, out.data(), Len(out)), 0u);
    EXPECT_EQ(Tls13EncryptRecord(nullptr, 23, big.data(), 5, out.data(), Len(out)), 0u);
    EXPECT_TRUE(Tls13EncryptRecord(&v, 23, nullptr, 0, out.data(), Len(out)) == 22u); // empty record is legal

    // TLSInnerPlaintext padding: zero padding after the content type is stripped.
    {
        Tls13TrafficKeys w{}, r{};
        std::memcpy(w.key, kKatServerApKey, 16);
        std::memcpy(w.iv, kKatServerApIv, 12);
        r = w;
        Bytes inner = {'h', 'i', 22 /*handshake*/, 0, 0, 0, 0, 0}; // "hi" + type + 5 pad bytes
        Bytes wire;
        P8(wire, 23);
        P16(wire, 0x0303);
        P16(wire, Len(inner) + 16);
        u8 nonce[12];
        std::memcpy(nonce, w.iv, 12); // seq 0
        Bytes ct_buf(inner.size());
        u8 tag[16];
        EXPECT_TRUE(
            crypto::AesGcm128Encrypt(w.key, nonce, wire.data(), 5, inner.data(), Len(inner), ct_buf.data(), tag));
        Append(wire, ct_buf);
        Append(wire, tag, 16);
        u8 o[64];
        u32 ol = 0;
        u8 oc = 0;
        EXPECT_TRUE(Tls13DecryptRecord(&r, wire.data(), Len(wire), o, sizeof(o), &ol, &oc));
        EXPECT_EQ(oc, 22);
        EXPECT_EQ(ol, 2u);
        EXPECT_TRUE(o[0] == 'h' && o[1] == 'i');

        // All-zero inner plaintext (no content type) is rejected.
        Bytes zinner(8, 0);
        Bytes zwire;
        P8(zwire, 23);
        P16(zwire, 0x0303);
        P16(zwire, Len(zinner) + 16);
        Bytes zct(zinner.size());
        EXPECT_TRUE(
            crypto::AesGcm128Encrypt(w.key, nonce, zwire.data(), 5, zinner.data(), Len(zinner), zct.data(), tag));
        Append(zwire, zct);
        Append(zwire, tag, 16);
        Tls13TrafficKeys r2 = w;
        EXPECT_FALSE(Tls13DecryptRecord(&r2, zwire.data(), Len(zwire), o, sizeof(o), &ol, &oc));
        EXPECT_EQ(r2.seq, 0ull);
    }
}

void TestRfc8448Replay()
{
    // Replay the RFC's server flight through Tls13Client with the RFC's
    // client key share + ClientHello. Everything the client does is
    // deterministic, so its final flight must equal the RFC's client Finished
    // record byte for byte.
    auto c = std::make_unique<Tls13Client>();
    VerifyRec vr;
    u8 client_random[32];
    std::memcpy(client_random, kKatClientHello + 6, 32);
    EXPECT_TRUE(Tls13ClientInitRaw(c.get(), client_random, nullptr, 0, kKatClientPriv, kKatClientHello,
                                   sizeof(kKatClientHello), "rsa", TestVerifier, &vr));
    EXPECT_TRUE(c->state == Tls13State::WaitServerHello);

    u8 out[256];
    u32 out_len = 99;
    EXPECT_TRUE(Tls13ClientFeedRecord(c.get(), kKatServerHelloRecord, sizeof(kKatServerHelloRecord), out, sizeof(out),
                                      &out_len) == Tls13Result::NeedMore);
    EXPECT_EQ(out_len, 0u);
    EXPECT_TRUE(c->state == Tls13State::WaitEncryptedExtensions);
    EXPECT_TRUE(EqArr(kKatHandshakeSecret, c->ks.handshake_secret));

    const Tls13Result r = Tls13ClientFeedRecord(c.get(), kKatServerFlightRecord, sizeof(kKatServerFlightRecord), out,
                                                sizeof(out), &out_len);
    EXPECT_TRUE(r == Tls13Result::Established);
    EXPECT_TRUE(c->state == Tls13State::Established);
    EXPECT_EQ(vr.calls, 1);
    EXPECT_EQ(vr.last_chain_count, 0u);
    EXPECT_EQ(vr.last_host, std::string("rsa"));
    EXPECT_EQ(out_len, static_cast<u32>(sizeof(kKatClientFinishedRecord)));
    EXPECT_TRUE(Eq(out, kKatClientFinishedRecord, sizeof(kKatClientFinishedRecord)));
    EXPECT_TRUE(c->session.active);
    EXPECT_TRUE(EqArr(kKatClientApKey, c->session.write.key));
    EXPECT_TRUE(EqArr(kKatClientApIv, c->session.write.iv));
    EXPECT_TRUE(EqArr(kKatServerApKey, c->session.read.key));
    EXPECT_TRUE(EqArr(kKatServerApIv, c->session.read.iv));

    // Application data both ways with the RFC's records.
    u8 rec[128];
    EXPECT_EQ(Tls13EncryptRecord(&c->session.write, 23, kKatAppPayload, sizeof(kKatAppPayload), rec, sizeof(rec)),
              static_cast<u32>(sizeof(kKatClientAppRecord)));
    EXPECT_TRUE(Eq(rec, kKatClientAppRecord, sizeof(kKatClientAppRecord)));
    u8 pt[128];
    u32 plen = 0;
    u8 ctype = 0;
    c->session.read.seq = 1; // the RFC server's NewSessionTicket used seq 0
    EXPECT_TRUE(Tls13DecryptRecord(&c->session.read, kKatServerAppRecord, sizeof(kKatServerAppRecord), pt, sizeof(pt),
                                   &plen, &ctype));
    EXPECT_TRUE(plen == sizeof(kKatAppPayload) && Eq(pt, kKatAppPayload, plen));
    // Established clients refuse further handshake records.
    EXPECT_TRUE(Tls13ClientFeedRecord(c.get(), kKatServerHelloRecord, sizeof(kKatServerHelloRecord), out, sizeof(out),
                                      &out_len) == Tls13Result::Failed);

    // ---- hostile variants of the same replay ----
    auto fresh = [&](VerifyRec* v) -> std::unique_ptr<Tls13Client>
    {
        auto cc = std::make_unique<Tls13Client>();
        EXPECT_TRUE(Tls13ClientInitRaw(cc.get(), client_random, nullptr, 0, kKatClientPriv, kKatClientHello,
                                       sizeof(kKatClientHello), "rsa", TestVerifier, v));
        return cc;
    };
    auto feed_sh = [&](Tls13Client* cc) {
        return Tls13ClientFeedRecord(cc, kKatServerHelloRecord, sizeof(kKatServerHelloRecord), out, sizeof(out),
                                     &out_len);
    };

    // (a) certificate verifier rejects -> Failed, no Finished emitted.
    {
        VerifyRec rej;
        rej.accept = false;
        auto cc = fresh(&rej);
        EXPECT_TRUE(feed_sh(cc.get()) == Tls13Result::NeedMore);
        EXPECT_TRUE(Tls13ClientFeedRecord(cc.get(), kKatServerFlightRecord, sizeof(kKatServerFlightRecord), out,
                                          sizeof(out), &out_len) == Tls13Result::Failed);
        EXPECT_EQ(out_len, 0u);
        EXPECT_EQ(rej.calls, 1);
        EXPECT_FALSE(cc->session.active);
    }
    // (b) no verifier installed at all -> fail closed.
    {
        auto cc = std::make_unique<Tls13Client>();
        EXPECT_TRUE(Tls13ClientInitRaw(cc.get(), client_random, nullptr, 0, kKatClientPriv, kKatClientHello,
                                       sizeof(kKatClientHello), "rsa", nullptr, nullptr));
        EXPECT_TRUE(feed_sh(cc.get()) == Tls13Result::NeedMore);
        EXPECT_TRUE(Tls13ClientFeedRecord(cc.get(), kKatServerFlightRecord, sizeof(kKatServerFlightRecord), out,
                                          sizeof(out), &out_len) == Tls13Result::Failed);
    }
    // (c) every single-bit corruption of the encrypted flight (spread over the
    //     record) is caught by the AEAD.
    for (u32 pos = 5; pos < sizeof(kKatServerFlightRecord); pos += 37)
    {
        VerifyRec v;
        auto cc = fresh(&v);
        EXPECT_TRUE(feed_sh(cc.get()) == Tls13Result::NeedMore);
        std::vector<u8> bad(kKatServerFlightRecord, kKatServerFlightRecord + sizeof(kKatServerFlightRecord));
        bad[pos] ^= 0x04;
        EXPECT_TRUE(Tls13ClientFeedRecord(cc.get(), bad.data(), Len(bad), out, sizeof(out), &out_len) ==
                    Tls13Result::Failed);
        EXPECT_EQ(v.calls, 0); // never reached the certificate stage
    }
    // (d) the wrong X25519 private key derives different handshake keys.
    {
        VerifyRec v;
        u8 other[32];
        std::memcpy(other, kKatClientPriv, 32);
        other[5] ^= 1; // (bit 0 of byte 0 is cleared by X25519 clamping)
        auto cc = std::make_unique<Tls13Client>();
        EXPECT_TRUE(Tls13ClientInitRaw(cc.get(), client_random, nullptr, 0, other, kKatClientHello,
                                       sizeof(kKatClientHello), "rsa", TestVerifier, &v));
        EXPECT_TRUE(feed_sh(cc.get()) == Tls13Result::NeedMore);
        EXPECT_TRUE(Tls13ClientFeedRecord(cc.get(), kKatServerFlightRecord, sizeof(kKatServerFlightRecord), out,
                                          sizeof(out), &out_len) == Tls13Result::Failed);
    }
    // (e) a modified ClientHello changes the transcript, so the server's
    //     (RFC) Finished no longer verifies.
    {
        VerifyRec v;
        std::vector<u8> ch(kKatClientHello, kKatClientHello + sizeof(kKatClientHello));
        ch[100] ^= 1;
        auto cc = std::make_unique<Tls13Client>();
        EXPECT_TRUE(Tls13ClientInitRaw(cc.get(), client_random, nullptr, 0, kKatClientPriv, ch.data(), Len(ch), "rsa",
                                       TestVerifier, &v));
        EXPECT_TRUE(feed_sh(cc.get()) == Tls13Result::NeedMore);
        // Different transcript => different handshake secret => the encrypted flight fails AEAD.
        EXPECT_TRUE(Tls13ClientFeedRecord(cc.get(), kKatServerFlightRecord, sizeof(kKatServerFlightRecord), out,
                                          sizeof(out), &out_len) == Tls13Result::Failed);
    }
    // (f) record delivered in two halves is malformed (feed is record-granular).
    {
        VerifyRec v;
        auto cc = fresh(&v);
        EXPECT_TRUE(feed_sh(cc.get()) == Tls13Result::NeedMore);
        EXPECT_TRUE(Tls13ClientFeedRecord(cc.get(), kKatServerFlightRecord, 300, out, sizeof(out), &out_len) ==
                    Tls13Result::Failed);
    }
    // (g) out buffer too small for the final flight fails closed, no session.
    {
        VerifyRec v;
        auto cc = fresh(&v);
        EXPECT_TRUE(feed_sh(cc.get()) == Tls13Result::NeedMore);
        EXPECT_TRUE(Tls13ClientFeedRecord(cc.get(), kKatServerFlightRecord, sizeof(kKatServerFlightRecord), out, 20,
                                          &out_len) == Tls13Result::Failed);
        EXPECT_FALSE(cc->session.active);
    }
    // (h) ServerHello with an all-zero (low-order) key share: shared secret == 0 -> rejected.
    {
        VerifyRec v;
        auto cc = fresh(&v);
        std::vector<u8> sh(kKatServerHelloRecord, kKatServerHelloRecord + sizeof(kKatServerHelloRecord));
        // The key_share value is the 32 bytes after "00 33 00 24 00 1d 00 20".
        size_t at = 0;
        for (size_t i = 0; i + 8 < sh.size(); ++i)
        {
            if (sh[i] == 0x00 && sh[i + 1] == 0x33 && sh[i + 2] == 0x00 && sh[i + 3] == 0x24)
            {
                at = i + 8;
                break;
            }
        }
        EXPECT_TRUE(at != 0);
        std::memset(sh.data() + at, 0, 32);
        EXPECT_TRUE(Tls13ClientFeedRecord(cc.get(), sh.data(), Len(sh), out, sizeof(out), &out_len) ==
                    Tls13Result::Failed);
        EXPECT_TRUE(cc->state == Tls13State::Failed);
    }
    // (i) the RFC CertificateVerify signature verifies against the RFC leaf with
    //     the transcript hash through the Certificate, and not with any other.
    {
        Transcript t2{};
        TranscriptInit(&t2);
        TranscriptUpdate(&t2, kKatClientHello, sizeof(kKatClientHello));
        TranscriptUpdate(&t2, kKatServerHelloMsg, sizeof(kKatServerHelloMsg));
        TranscriptUpdate(&t2, kKatEncryptedExtensionsMsg, sizeof(kKatEncryptedExtensionsMsg));
        TranscriptUpdate(&t2, kKatCertificateMsg, sizeof(kKatCertificateMsg));
        u8 h[32];
        TranscriptSnapshot(&t2, h);
        u16 alg = 0;
        const u8* sig = nullptr;
        u32 sig_len = 0;
        EXPECT_TRUE(Tls13ParseCertVerify(kKatCertificateVerifyMsg + 4, sizeof(kKatCertificateVerifyMsg) - 4, &alg, &sig,
                                         &sig_len));
        EXPECT_EQ(alg, 0x0804);
        Tls13Certificate cert{};
        EXPECT_TRUE(Tls13ParseCertificate(kKatCertificateMsg + 4, sizeof(kKatCertificateMsg) - 4, &cert));
        EXPECT_TRUE(Tls13VerifyCertificateVerify(cert.leaf, cert.leaf_len, alg, sig, sig_len, h));
        h[0] ^= 1;
        EXPECT_FALSE(Tls13VerifyCertificateVerify(cert.leaf, cert.leaf_len, alg, sig, sig_len, h));
    }
}

// ===========================================================================
// 2. Rust-backed parsers through the C++ wrappers
// ===========================================================================

void TestParsersViaWrappers()
{
    // RFC 8448 ServerHello (message bytes after the 4-byte header).
    Tls13ServerHello sh{};
    EXPECT_TRUE(Tls13ParseServerHello(kKatServerHelloMsg + 4, sizeof(kKatServerHelloMsg) - 4, &sh));
    EXPECT_EQ(sh.legacy_version, 0x0303);
    EXPECT_EQ(sh.selected_version, kVersionTls13);
    EXPECT_EQ(sh.cipher, kCipherTlsAes128GcmSha256);
    EXPECT_TRUE(sh.has_key_share);
    EXPECT_FALSE(sh.is_hrr);
    EXPECT_EQ(sh.key_share_group, kGroupX25519);
    EXPECT_TRUE(EqArr(kKatServerPub, sh.key_share));
    EXPECT_EQ(sh.session_id_len, 0);
    // Every strict prefix of the ServerHello is rejected.
    for (u32 n = 0; n + 1 < sizeof(kKatServerHelloMsg) - 4; ++n)
    {
        Tls13ServerHello t{};
        const bool ok = Tls13ParseServerHello(kKatServerHelloMsg + 4, n, &t);
        // Only the 38-byte "TLS 1.2-style, no extensions" prefix is a legal hello.
        EXPECT_EQ(ok, n == 38);
    }
    EXPECT_FALSE(Tls13ParseServerHello(nullptr, 5, &sh));
    EXPECT_FALSE(Tls13ParseServerHello(kKatServerHelloMsg + 4, 10, nullptr));

    // EncryptedExtensions + Certificate + CertificateVerify from the RFC.
    // RFC 8448 §3's EncryptedExtensions contains supported_groups (0x000A),
    // record_size_limit (0x001C), and server_name (0x0000): it must be
    // accepted when all three are permitted, and rejected under the default
    // mask (our ClientHello never offers record_size_limit).
    constexpr u32 kRfc8448EeMask = kTls13EeServerName | kTls13EeSupportedGroups | kTls13EeRecordSizeLimit;
    EXPECT_FALSE(Tls13ParseEncryptedExtensions(kKatEncryptedExtensionsMsg + 4, sizeof(kKatEncryptedExtensionsMsg) - 4));
    EXPECT_TRUE(Tls13ParseEncryptedExtensions(kKatEncryptedExtensionsMsg + 4, sizeof(kKatEncryptedExtensionsMsg) - 4,
                                              kRfc8448EeMask));
    for (u32 n = 0; n < sizeof(kKatEncryptedExtensionsMsg) - 4; ++n)
        EXPECT_FALSE(Tls13ParseEncryptedExtensions(kKatEncryptedExtensionsMsg + 4, n, kRfc8448EeMask));
    Tls13Certificate cert{};
    EXPECT_TRUE(Tls13ParseCertificate(kKatCertificateMsg + 4, sizeof(kKatCertificateMsg) - 4, &cert));
    EXPECT_EQ(cert.leaf_len, 0x1B0u); // 432-byte RSA-1024 certificate
    EXPECT_EQ(cert.inter_count, 0u);
    for (u32 n = 0; n < sizeof(kKatCertificateMsg) - 4; n += 7)
        EXPECT_FALSE(Tls13ParseCertificate(kKatCertificateMsg + 4, n, &cert));
    u16 alg = 0;
    const u8* sig = nullptr;
    u32 sig_len = 0;
    EXPECT_TRUE(
        Tls13ParseCertVerify(kKatCertificateVerifyMsg + 4, sizeof(kKatCertificateVerifyMsg) - 4, &alg, &sig, &sig_len));
    EXPECT_EQ(alg, kSigRsaPssRsaeSha256);
    EXPECT_EQ(sig_len, 128u);
    EXPECT_FALSE(
        Tls13ParseCertVerify(kKatCertificateVerifyMsg + 4, sizeof(kKatCertificateVerifyMsg) - 5, &alg, &sig, &sig_len));

    // TLSInnerPlaintext stripping.
    u8 ct = 0;
    u32 pl = 0;
    const u8 p1[] = {'a', 'b', 23};
    EXPECT_TRUE(Tls13StripInnerPlaintext(p1, 3, &ct, &pl) && ct == 23 && pl == 2);
    const u8 p2[] = {22, 0, 0, 0};
    EXPECT_TRUE(Tls13StripInnerPlaintext(p2, 4, &ct, &pl) && ct == 22 && pl == 0);
    const u8 p3[] = {0, 0, 0};
    EXPECT_FALSE(Tls13StripInnerPlaintext(p3, 3, &ct, &pl));
    EXPECT_FALSE(Tls13StripInnerPlaintext(p3, 0, &ct, &pl));

    // ServerHello HRR cookie + PSK selected_identity parsing.
    {
        Bytes hrr;
        P16(hrr, 0x0303);
        const u8 hrr_rnd[32] = {0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};
        Append(hrr, hrr_rnd, 32);
        P8(hrr, 0);
        P16(hrr, 0x1301);
        P8(hrr, 0);
        Bytes ext;
        P16(ext, 0x002B);
        P16(ext, 2);
        P16(ext, 0x0304);
        P16(ext, 0x0033);
        P16(ext, 2);
        P16(ext, 0x001D);
        P16(ext, 0x002C);
        P16(ext, 5);
        P16(ext, 3);
        P8(ext, 0xDE);
        P8(ext, 0xAD);
        P8(ext, 0x01);
        P16(hrr, Len(ext));
        Append(hrr, ext);

        Tls13ServerHello parsed{};
        EXPECT_TRUE(Tls13ParseServerHello(hrr.data(), Len(hrr), &parsed));
        EXPECT_TRUE(parsed.is_hrr);
        EXPECT_TRUE(parsed.has_cookie);
        EXPECT_EQ(parsed.cookie_len, 3u);
        EXPECT_EQ(parsed.cookie[0], 0xDE);
        EXPECT_EQ(parsed.cookie[2], 0x01);
        EXPECT_FALSE(parsed.has_psk);

        // HRR carrying pre_shared_key (41) MUST fail closed.
        Bytes bad_hrr;
        P16(bad_hrr, 0x0303);
        Append(bad_hrr, hrr_rnd, 32);
        P8(bad_hrr, 0);
        P16(bad_hrr, 0x1301);
        P8(bad_hrr, 0);
        Bytes bad_ext = ext;
        P16(bad_ext, 0x0029);
        P16(bad_ext, 2);
        P16(bad_ext, 0);
        P16(bad_hrr, Len(bad_ext));
        Append(bad_hrr, bad_ext);
        EXPECT_FALSE(Tls13ParseServerHello(bad_hrr.data(), Len(bad_hrr), &parsed));

        // Non-HRR TLS 1.3 ServerHello with PSK selected_identity = 0.
        Bytes psk_sh;
        P16(psk_sh, 0x0303);
        psk_sh.insert(psk_sh.end(), 32, 0x77);
        P8(psk_sh, 0);
        P16(psk_sh, 0x1301);
        P8(psk_sh, 0);
        Bytes psk_ext;
        P16(psk_ext, 0x002B);
        P16(psk_ext, 2);
        P16(psk_ext, 0x0304);
        P16(psk_ext, 0x0033);
        P16(psk_ext, 36);
        P16(psk_ext, 0x001D);
        P16(psk_ext, 32);
        psk_ext.insert(psk_ext.end(), 32, 0x11);
        P16(psk_ext, 0x0029);
        P16(psk_ext, 2);
        P16(psk_ext, 0);
        P16(psk_sh, Len(psk_ext));
        Append(psk_sh, psk_ext);
        Tls13ServerHello psk_parsed{};
        EXPECT_TRUE(Tls13ParseServerHello(psk_sh.data(), Len(psk_sh), &psk_parsed));
        EXPECT_FALSE(psk_parsed.is_hrr);
        EXPECT_FALSE(psk_parsed.has_cookie);
        EXPECT_TRUE(psk_parsed.has_psk);
        EXPECT_EQ(psk_parsed.psk_identity, 0u);
    }

    // NewSessionTicket parsing + PSK/binder derivation + bounds handling.
    {
        Bytes nst;
        P16(nst, 0);
        P16(nst, 1800);
        P16(nst, 0xCAFE);
        P16(nst, 0xBABE);
        P8(nst, 3); // nonce_len = 3
        P8(nst, 0x10);
        P8(nst, 0x20);
        P8(nst, 0x30);
        P16(nst, 5); // ticket_len = 5
        for (u8 i = 1; i <= 5; ++i)
            P8(nst, i);
        // Extensions: unknown ext (0x0034, len 1) + early_data (0x002A, len 4)
        P16(nst, 13);
        P16(nst, 0x0034);
        P16(nst, 1);
        P8(nst, 0x99);
        P16(nst, 0x002A);
        P16(nst, 4);
        P16(nst, 0);
        P16(nst, 16384);

        Tls13NewSessionTicket pt{};
        EXPECT_TRUE(Tls13ParseNewSessionTicket(nst.data(), Len(nst), &pt));
        EXPECT_EQ(pt.ticket_lifetime, 1800u);
        EXPECT_EQ(pt.ticket_age_add, 0xCAFEBABEu);
        EXPECT_EQ(pt.nonce_len, 3u);
        EXPECT_EQ(pt.ticket_len, 5u);
        EXPECT_TRUE(pt.has_early_data);
        EXPECT_EQ(pt.max_early_data, 16384u);

        // Truncated prefix must fail.
        for (u32 n = 0; n < Len(nst); ++n)
            EXPECT_FALSE(Tls13ParseNewSessionTicket(nst.data(), n, &pt));
        // Trailing byte must fail.
        Bytes trailing = nst;
        P8(trailing, 0);
        EXPECT_FALSE(Tls13ParseNewSessionTicket(trailing.data(), Len(trailing), &pt));

        // Tls13ProcessNewSessionTicket happy + lifetime=0 + >512B ticket + 255B nonce.
        u8 rms[32]{};
        for (u32 i = 0; i < 32; ++i)
            rms[i] = static_cast<u8>(0x21 + i);
        Tls13ResumptionTicket rt{};
        EXPECT_TRUE(Tls13ProcessNewSessionTicket(rms, nst.data(), Len(nst), 42u, &rt));
        EXPECT_TRUE(rt.valid);
        EXPECT_EQ(rt.received_tick, 42ull);
        EXPECT_EQ(rt.ticket_len, 5u);
        u8 direct_psk[32]{};
        EXPECT_TRUE(Tls13DeriveResumptionPsk(rms, pt.nonce, pt.nonce_len, direct_psk));
        EXPECT_TRUE(Eq(rt.psk, direct_psk, 32));

        // 255-byte nonce works cleanly (kMaxContext raised from 64 to 255).
        Bytes max_nonce(255, 0x5A);
        u8 big_psk[32]{};
        EXPECT_TRUE(Tls13DeriveResumptionPsk(rms, max_nonce.data(), 255, big_psk));

        // Valid 0-lifetime ticket returns true with valid=false (non-fatal skip).
        Bytes zero_life = nst;
        zero_life[2] = 0;
        zero_life[3] = 0;
        EXPECT_TRUE(Tls13ProcessNewSessionTicket(rms, zero_life.data(), Len(zero_life), 1u, &rt));
        EXPECT_FALSE(rt.valid);

        // Valid >512B ticket returns true with valid=false.
        Bytes big_tkt;
        P16(big_tkt, 0);
        P16(big_tkt, 600);
        P16(big_tkt, 0);
        P16(big_tkt, 1);
        P8(big_tkt, 0);
        P16(big_tkt, kTls13MaxTicketBytes + 1);
        big_tkt.insert(big_tkt.end(), kTls13MaxTicketBytes + 1, 0x33);
        P16(big_tkt, 0);
        EXPECT_TRUE(Tls13ProcessNewSessionTicket(rms, big_tkt.data(), Len(big_tkt), 1u, &rt));
        EXPECT_FALSE(rt.valid);
    }
}

void TestDowngradeSentinel()
{
    u8 r[32] = {0};
    EXPECT_FALSE(Tls13HasDowngradeSentinel(r));
    const u8 d12[8] = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01};
    const u8 d11[8] = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00};
    std::memcpy(r + 24, d12, 8);
    EXPECT_TRUE(Tls13HasDowngradeSentinel(r));
    std::memcpy(r + 24, d11, 8);
    EXPECT_TRUE(Tls13HasDowngradeSentinel(r));
    r[31] = 0x02;
    EXPECT_FALSE(Tls13HasDowngradeSentinel(r));
    std::memcpy(r + 24, d12, 8);
    r[24] = 0x45; // 'D' -> 'E'
    EXPECT_FALSE(Tls13HasDowngradeSentinel(r));
    // The sentinel only counts at the END of the random.
    u8 early[32] = {0};
    std::memcpy(early, d12, 8);
    EXPECT_FALSE(Tls13HasDowngradeSentinel(early));
    EXPECT_FALSE(Tls13HasDowngradeSentinel(nullptr));
}

// ===========================================================================
// 3. Leaf key parsing + CertificateVerify signatures
// ===========================================================================

void TestLeafKeysAndSignatures()
{
    auto rsa = std::make_unique<Tls13LeafKey>();
    auto ecp = std::make_unique<Tls13LeafKey>();
    EXPECT_TRUE(Tls13ParseLeafKey(kRsaCertDer, sizeof(kRsaCertDer), rsa.get()));
    EXPECT_TRUE(rsa->type == LeafKeyType::Rsa);
    EXPECT_EQ(rsa->rsa.n_bytes, 128u);
    EXPECT_TRUE(Tls13ParseLeafKey(kEcCertDer, sizeof(kEcCertDer), ecp.get()));
    EXPECT_TRUE(ecp->type == LeafKeyType::EcP256);

    // Malformed / truncated / trailing-garbage certificates.
    auto junk = std::make_unique<Tls13LeafKey>();
    EXPECT_FALSE(Tls13ParseLeafKey(kEcCertDer, sizeof(kEcCertDer) - 1, junk.get()));
    for (u32 n = 0; n < sizeof(kEcCertDer); n += 13)
        EXPECT_FALSE(Tls13ParseLeafKey(kEcCertDer, n, junk.get()));
    std::vector<u8> trailing(kEcCertDer, kEcCertDer + sizeof(kEcCertDer));
    trailing.push_back(0);
    EXPECT_FALSE(Tls13ParseLeafKey(trailing.data(), Len(trailing), junk.get()));
    const u8 garbage[] = {0x30, 0x03, 0x02, 0x01, 0x00};
    EXPECT_FALSE(Tls13ParseLeafKey(garbage, sizeof(garbage), junk.get()));
    EXPECT_FALSE(Tls13ParseLeafKey(nullptr, 10, junk.get()));
    EXPECT_FALSE(Tls13ParseLeafKey(kEcCertDer, sizeof(kEcCertDer), nullptr));
    // An EC point that is not on the curve is refused.
    {
        std::vector<u8> bad(kEcCertDer, kEcCertDer + sizeof(kEcCertDer));
        // The uncompressed point is the 65 bytes starting at the 0x04 following "03 42 00".
        size_t at = 0;
        for (size_t i = 0; i + 4 < bad.size(); ++i)
        {
            if (bad[i] == 0x03 && bad[i + 1] == 0x42 && bad[i + 2] == 0x00 && bad[i + 3] == 0x04)
            {
                at = i + 4;
                break;
            }
        }
        EXPECT_TRUE(at != 0);
        bad[at + 63] ^= 0x01; // perturb the last byte of Y
        EXPECT_FALSE(Tls13ParseLeafKey(bad.data(), Len(bad), junk.get()));
    }

    u8 hash[32];
    for (u32 i = 0; i < 32; ++i)
        hash[i] = static_cast<u8>(i * 7 + 1);

    // ---- RSA-PSS ----
    const Bytes rsig = SignCertVerify(false, hash);
    EXPECT_TRUE(Tls13VerifySignature(*rsa, kSigRsaPssRsaeSha256, rsig.data(), Len(rsig), hash));
    EXPECT_TRUE(Tls13VerifyCertificateVerify(kRsaCertDer, sizeof(kRsaCertDer), kSigRsaPssRsaeSha256, rsig.data(),
                                             Len(rsig), hash));
    Bytes tampered = rsig;
    tampered[40] ^= 1;
    EXPECT_FALSE(Tls13VerifySignature(*rsa, kSigRsaPssRsaeSha256, tampered.data(), Len(tampered), hash));
    u8 other_hash[32];
    std::memcpy(other_hash, hash, 32);
    other_hash[3] ^= 1;
    EXPECT_FALSE(Tls13VerifySignature(*rsa, kSigRsaPssRsaeSha256, rsig.data(), Len(rsig), other_hash));
    EXPECT_FALSE(Tls13VerifySignature(*rsa, kSigRsaPssRsaeSha256, rsig.data(), Len(rsig) - 1, hash)); // short
    EXPECT_FALSE(Tls13VerifySignature(*rsa, kSigRsaPssRsaeSha256, nullptr, 0, hash));
    // Key-type mismatch in either direction fails closed.
    EXPECT_FALSE(Tls13VerifySignature(*rsa, kSigEcdsaSecp256r1Sha256, rsig.data(), Len(rsig), hash));
    EXPECT_FALSE(Tls13VerifySignature(*ecp, kSigRsaPssRsaeSha256, rsig.data(), Len(rsig), hash));
    // rsa_pkcs1_sha256 (0x0401) and unknown schemes are never acceptable for CertificateVerify.
    EXPECT_FALSE(Tls13VerifySignature(*rsa, 0x0401, rsig.data(), Len(rsig), hash));
    EXPECT_FALSE(Tls13VerifySignature(*rsa, 0x0000, rsig.data(), Len(rsig), hash));
    EXPECT_FALSE(Tls13VerifySignature(*rsa, 0x0805, rsig.data(), Len(rsig), hash));
    // Signing over the CLIENT context string must not verify as a server signature.
    {
        u8 content[kTls13CertVerifyContentBytes];
        Tls13CertVerifyContent(hash, /*server=*/false, content);
        u8 digest[32];
        crypto::Sha256Hash(content, sizeof(content), digest);
        const Bytes csig = RsaPssSign(digest);
        EXPECT_FALSE(Tls13VerifySignature(*rsa, kSigRsaPssRsaeSha256, csig.data(), Len(csig), hash));
    }

    // ---- ECDSA P-256 ----
    const Bytes esig = SignCertVerify(true, hash);
    EXPECT_TRUE(Tls13VerifySignature(*ecp, kSigEcdsaSecp256r1Sha256, esig.data(), Len(esig), hash));
    EXPECT_TRUE(Tls13VerifyCertificateVerify(kEcCertDer, sizeof(kEcCertDer), kSigEcdsaSecp256r1Sha256, esig.data(),
                                             Len(esig), hash));
    for (size_t pos : {size_t{4}, esig.size() / 2, esig.size() - 1})
    {
        Bytes t = esig;
        t[pos] ^= 1;
        EXPECT_FALSE(Tls13VerifySignature(*ecp, kSigEcdsaSecp256r1Sha256, t.data(), Len(t), hash));
    }
    EXPECT_FALSE(Tls13VerifySignature(*ecp, kSigEcdsaSecp256r1Sha256, esig.data(), Len(esig), other_hash));
    EXPECT_FALSE(Tls13VerifySignature(*ecp, kSigEcdsaSecp256r1Sha256, esig.data(), Len(esig) - 1, hash));
    Bytes trailing_sig = esig;
    trailing_sig.push_back(0);
    EXPECT_FALSE(Tls13VerifySignature(*ecp, kSigEcdsaSecp256r1Sha256, trailing_sig.data(), Len(trailing_sig), hash));
    EXPECT_FALSE(Tls13VerifySignature(*rsa, kSigEcdsaSecp256r1Sha256, esig.data(), Len(esig), hash));
    const u8 not_der[] = {1, 2, 3, 4, 5};
    EXPECT_FALSE(Tls13VerifySignature(*ecp, kSigEcdsaSecp256r1Sha256, not_der, sizeof(not_der), hash));
    // r = 0 and s = 0 are out of range.
    const u8 zero_rs[] = {0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00};
    EXPECT_FALSE(Tls13VerifySignature(*ecp, kSigEcdsaSecp256r1Sha256, zero_rs, sizeof(zero_rs), hash));
    // Negative INTEGER (high bit, no pad) is rejected by the DER decoder.
    const u8 neg[] = {0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01};
    EXPECT_FALSE(Tls13VerifySignature(*ecp, kSigEcdsaSecp256r1Sha256, neg, sizeof(neg), hash));

    // ---- ECDSA P-384 (0x0503, compressed SPKI) ----
    auto ecp384 = std::make_unique<Tls13LeafKey>();
    EXPECT_TRUE(Tls13ParseLeafKey(kEcP384CertDer, sizeof(kEcP384CertDer), ecp384.get()));
    EXPECT_TRUE(ecp384->type == LeafKeyType::EcP384);
    const Bytes e384sig = SignCertVerifyP384(hash);
    EXPECT_TRUE(Tls13VerifySignature(*ecp384, kSigEcdsaSecp384r1Sha384, e384sig.data(), Len(e384sig), hash));
    EXPECT_TRUE(Tls13VerifyCertificateVerify(kEcP384CertDer, sizeof(kEcP384CertDer), kSigEcdsaSecp384r1Sha384,
                                             e384sig.data(), Len(e384sig), hash));
    // Tampered byte and wrong transcript hash reject.
    {
        Bytes bad = e384sig;
        bad[bad.size() / 2] ^= 0x01;
        EXPECT_FALSE(Tls13VerifySignature(*ecp384, kSigEcdsaSecp384r1Sha384, bad.data(), Len(bad), hash));
    }
    EXPECT_FALSE(Tls13VerifySignature(*ecp384, kSigEcdsaSecp384r1Sha384, e384sig.data(), Len(e384sig), other_hash));
    // Mismatched curve / scheme combinations MUST fail closed.
    EXPECT_FALSE(Tls13VerifySignature(*ecp384, kSigEcdsaSecp256r1Sha256, e384sig.data(), Len(e384sig), hash));
    EXPECT_FALSE(Tls13VerifySignature(*ecp, kSigEcdsaSecp384r1Sha384, esig.data(), Len(esig), hash));
    EXPECT_FALSE(Tls13VerifySignature(*rsa, kSigEcdsaSecp384r1Sha384, e384sig.data(), Len(e384sig), hash));
    EXPECT_FALSE(Tls13VerifySignature(*ecp384, kSigRsaPssRsaeSha256, rsig.data(), Len(rsig), hash));
}

void TestClientHelloBuilder()
{
    u8 random[32], pub[32], priv[32];
    u8 sid[32];
    for (u32 i = 0; i < 32; ++i)
    {
        random[i] = static_cast<u8>(i);
        priv[i] = static_cast<u8>(0x40 + i);
        sid[i] = static_cast<u8>(0x80 + i);
    }
    crypto::X25519Base(pub, priv);
    u8 buf[600];
    const u32 n = Tls13BuildClientHello(random, sid, 32, pub, "example.test", buf, sizeof(buf));
    EXPECT_TRUE(n > 100u);
    EXPECT_EQ(buf[0], 1);
    EXPECT_EQ(static_cast<u32>(buf[1]) << 16 | static_cast<u32>(buf[2]) << 8 | buf[3], n - 4);
    Bytes rec = Rec(22, Bytes(buf, buf + n));
    ClientHelloInfo ci = ParseClientHello(rec.data(), Len(rec));
    EXPECT_TRUE(ci.ok);
    EXPECT_TRUE(Eq(ci.random, random, 32));
    EXPECT_EQ(ci.session_id.size(), 32u);
    EXPECT_EQ(ci.suites.size(), 4u);
    EXPECT_EQ(ci.suites[0], 0x1301);
    EXPECT_EQ(ci.suites[1], 0xC02B);
    EXPECT_EQ(ci.suites[2], 0xC02F);
    EXPECT_EQ(ci.suites[3], 0x009C);
    EXPECT_EQ(ci.sni, std::string("example.test"));
    EXPECT_TRUE(ci.versions.size() == 2 && ci.versions[0] == 0x0304 && ci.versions[1] == 0x0303);
    // supported_groups = { x25519, secp256r1 }; the only key_share is still x25519.
    EXPECT_TRUE(ci.groups.size() == 2 && ci.groups[0] == 0x001D && ci.groups[1] == 0x0017);
    EXPECT_TRUE(ci.has_x25519_share && !ci.has_p256_share && ci.key_share_entries == 1);
    // One signature_algorithms list for every ClientHello builder (BS46): the
    // production hello offers ecdsa_secp521r1_sha512, which the TLS 1.3
    // CertificateVerify path verifies, exactly like the 0-RTT hello does.
    const std::vector<u16> kExpectSigAlgs = {0x0804, 0x0403, 0x0503, 0x0603, 0x0401, 0x0501};
    EXPECT_TRUE(ci.sig_algs == kExpectSigAlgs);
    {
        u8 buf0[600];
        const u32 n0 = Tls13BuildClientHello0Rtt(random, sid, 32, pub, "example.test", false, false, nullptr, false, 0,
                                                 buf0, sizeof(buf0));
        EXPECT_TRUE(n0 > 100u);
        Bytes rec0 = Rec(22, Bytes(buf0, buf0 + n0));
        ClientHelloInfo ci0 = ParseClientHello(rec0.data(), Len(rec0));
        EXPECT_TRUE(ci0.ok);
        EXPECT_TRUE(ci0.sig_algs == kExpectSigAlgs);
    }
    EXPECT_TRUE(ci.has_x25519_share && Eq(ci.x25519_share, pub, 32));
    // Without SNI the extension is omitted; empty session id is allowed.
    const u32 n2 = Tls13BuildClientHello(random, nullptr, 0, pub, "", buf, sizeof(buf));
    EXPECT_TRUE(n2 > 0u && n2 + 32 < n);
    Bytes rec2 = Rec(22, Bytes(buf, buf + n2));
    ClientHelloInfo ci2 = ParseClientHello(rec2.data(), Len(rec2));
    EXPECT_TRUE(ci2.ok && ci2.sni.empty() && ci2.session_id.empty());
    // Capacity / argument validation: every too-small cap fails, never overruns.
    for (u32 cap = 0; cap < n; cap += 11)
        EXPECT_EQ(Tls13BuildClientHello(random, sid, 32, pub, "example.test", buf, cap), 0u);
    EXPECT_EQ(Tls13BuildClientHello(random, sid, 33, pub, "x", buf, sizeof(buf)), 0u);
    EXPECT_EQ(Tls13BuildClientHello(nullptr, sid, 32, pub, "x", buf, sizeof(buf)), 0u);
    std::string long_host(300, 'a');
    EXPECT_EQ(Tls13BuildClientHello(random, sid, 32, pub, long_host.c_str(), buf, sizeof(buf)), 0u);
}

// ===========================================================================
// 4. End-to-end TLS 1.3 loopback through TlsSocket
// ===========================================================================

struct VerifierScope
{
    VerifyRec rec;
    explicit VerifierScope(bool accept = true)
    {
        rec.accept = accept;
        TlsSocketSetVerifier(TestVerifier, &rec);
    }
    ~VerifierScope() { TlsSocketSetVerifier(nullptr, nullptr); }
};

void ExpectEstablished13(TlsSocketState& s)
{
    EXPECT_TRUE(s.version == kVersionTls13);
    EXPECT_TRUE(s.t13.active);
    EXPECT_TRUE(ConnectionIsEstablished(&s.conn));
}

void TestLoopbackHappyPaths()
{
    TlsSocketClearSessionCache();
    for (int variant = 0; variant < 2; ++variant)
    {
        const bool ec = (variant == 1);
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = ec;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        EXPECT_FALSE(srv.failed);
        ExpectEstablished13(*sock);
        EXPECT_EQ(srv.stage, 2);
        EXPECT_EQ(srv.writes, 2); // ClientHello + the client's final flight
        EXPECT_EQ(vs.rec.calls, 1);
        EXPECT_EQ(vs.rec.last_host, std::string(kHost));
        EXPECT_EQ(vs.rec.last_chain_count, 0u);
        EXPECT_EQ(vs.rec.last_leaf_len,
                  ec ? static_cast<u32>(sizeof(kEcCertDer)) : static_cast<u32>(sizeof(kRsaCertDer)));
        // The ClientHello the server saw offers TLS 1.3 + 1.2 with our key share + SNI.
        EXPECT_TRUE(srv.ch.ok);
        EXPECT_EQ(srv.ch.sni, std::string(kHost));
        EXPECT_EQ(srv.ch.suites.size(), 4u);
        EXPECT_TRUE(srv.ch.versions.size() == 2 && srv.ch.versions[0] == 0x0304 && srv.ch.versions[1] == 0x0303);
        EXPECT_EQ(srv.ch.session_id.size(), 32u);
        u8 expect_pub[32];
        crypto::X25519Base(expect_pub, Material().x25519_priv);
        EXPECT_TRUE(Eq(srv.ch.x25519_share, expect_pub, 32));
        // The TLS 1.2 half of the connection was scrubbed.
        u8 zeros[32] = {0};
        EXPECT_TRUE(Eq(sock->conn.master_secret, zeros, 32));
        EXPECT_TRUE(Eq(sock->conn.pre_master_secret, zeros, 32));

        // client -> server
        const Bytes c2s = ToBytes("GET / HTTP/1.1\r\nHost: tls13-loopback.duetos.test\r\n\r\n");
        EXPECT_EQ(TlsSocketSend(sock.get(), c2s.data(), Len(c2s)), static_cast<i64>(c2s.size()));
        EXPECT_TRUE(srv.app_received == c2s);
        // a second record keeps the sequence in lock-step
        EXPECT_EQ(TlsSocketSend(sock.get(), c2s.data(), 5), 5);
        EXPECT_EQ(srv.app_received.size(), c2s.size() + 5);
        EXPECT_FALSE(srv.failed);

        // server -> client, two back-to-back records
        srv.SendApp(ToBytes("HTTP/1.1 200 OK\r\n"));
        srv.SendApp(ToBytes("body"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("HTTP/1.1 200 OK\r\n"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("body"));

        // NewSessionTickets and an empty application record are skipped.
        srv.SendTicket();
        srv.SendTicket();
        srv.SendApp(Bytes{});
        srv.SendApp(ToBytes("after-tickets"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("after-tickets"));

        // A full-size (16 KiB) record exercises the heap receive path.
        Bytes big(16384);
        for (size_t i = 0; i < big.size(); ++i)
            big[i] = static_cast<u8>(i * 31 + 7);
        srv.SendApp(big);
        EXPECT_TRUE(RecvAll(*sock, 16384) == big);

        // KeyUpdate (update_not_requested): receive keys rotate, send keys do not.
        srv.SendKeyUpdate(false);
        srv.SendApp(ToBytes("ku-no-request"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("ku-no-request"));
        EXPECT_EQ(srv.client_key_updates, 0);
        EXPECT_EQ(TlsSocketSend(sock.get(), c2s.data(), 3), 3);
        EXPECT_FALSE(srv.failed);

        // KeyUpdate (update_requested): the client answers with its own KeyUpdate
        // and rotates its send keys; both directions keep working afterwards.
        srv.SendKeyUpdate(true);
        srv.SendApp(ToBytes("ku-requested"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("ku-requested"));
        EXPECT_EQ(srv.client_key_updates, 1);
        const size_t before = srv.app_received.size();
        EXPECT_EQ(TlsSocketSend(sock.get(), c2s.data(), 9), 9);
        EXPECT_EQ(srv.app_received.size(), before + 9);
        EXPECT_FALSE(srv.failed);
        srv.SendApp(ToBytes("post-ku"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("post-ku"));

        // Stream semantics: a record larger than the caller's buffer is delivered
        // across several TlsSocketRecv calls, in order, with nothing lost; the
        // next record then follows. 16 KiB is the largest legal record.
        {
            Bytes pattern(16384);
            for (size_t i = 0; i < pattern.size(); ++i)
                pattern[i] = static_cast<u8>(i * 13 + 5);
            srv.SendApp(pattern);
            srv.SendApp(ToBytes("next-record"));
            Bytes got;
            u8 chunk[1000];
            while (got.size() < pattern.size())
            {
                const i64 n = TlsSocketRecv(sock.get(), chunk, sizeof(chunk));
                EXPECT_TRUE(n > 0 && n <= static_cast<i64>(sizeof(chunk)));
                if (n <= 0)
                    break;
                got.insert(got.end(), chunk, chunk + n);
            }
            EXPECT_TRUE(got == pattern);
            EXPECT_TRUE(sock->t13.active);
            EXPECT_TRUE(RecvAll(*sock) == ToBytes("next-record"));
            // zero-length caller buffer is invalid, never EOF
            EXPECT_EQ(TlsSocketRecv(sock.get(), chunk, 0), -1);
            EXPECT_TRUE(sock->t13.active);
            // Buffered plaintext is scrubbed once drained.
            u8 zeros16[64] = {0};
            EXPECT_TRUE(Eq(sock->conn.hs_reasm, zeros16, sizeof(zeros16)));
            EXPECT_EQ(sock->conn.hs_reasm_len, 0u);
        }
        // A close_notify behind a partially consumed record is only seen after the data.
        {
            srv.SendApp(ToBytes("0123456789"));
            srv.SendAlert(1, 0);
            u8 four[4];
            EXPECT_EQ(TlsSocketRecv(sock.get(), four, 4), 4);
            EXPECT_TRUE(Eq(four, reinterpret_cast<const u8*>("0123"), 4));
            u8 six[16];
            EXPECT_EQ(TlsSocketRecv(sock.get(), six, sizeof(six)), 6);
            EXPECT_TRUE(Eq(six, reinterpret_cast<const u8*>("456789"), 6));
            EXPECT_EQ(TlsSocketRecv(sock.get(), six, sizeof(six)), 0); // orderly EOF
        }
        u8 tiny[10];

        // Close wipes everything.
        TlsSocketClose(sock.get());
        u8 zero_session[sizeof(Tls13Session)] = {0};
        EXPECT_TRUE(Eq(reinterpret_cast<const u8*>(&sock->t13), zero_session, sizeof(zero_session)));
        EXPECT_EQ(TlsSocketSend(sock.get(), c2s.data(), 1), -1);
        EXPECT_EQ(TlsSocketRecv(sock.get(), tiny, sizeof(tiny)), -1);
    }
    TlsSocketClearSessionCache();
}

void TestLoopbackShapes()
{
    struct Shape
    {
        const char* name;
        Srv13Opts o;
        u32 expect_chain;
    };
    std::vector<Shape> shapes;
    {
        Srv13Opts o;
        o.use_ec = true;
        o.coalesce = false; // one record per handshake message
        shapes.push_back({"one-record-per-message", o, 0});
        o.coalesce = true;
        o.fragment_cert = true; // Certificate split across two records
        shapes.push_back({"fragmented-certificate", o, 0});
        o.fragment_cert = false;
        o.send_compat_ccs = false; // server omits the compat CCS
        shapes.push_back({"no-compat-ccs", o, 0});
        o.send_compat_ccs = true;
        o.extra_intermediate = true; // Certificate carries leaf + 1 intermediate
        shapes.push_back({"with-intermediate", o, 1});
    }
    for (const Shape& sh : shapes)
    {
        VerifierScope vs;
        Tls13TestServer srv(sh.o);
        auto sock = NewSock();
        const bool ok = Handshake(srv, *sock);
        if (!ok)
            std::fprintf(stderr, "shape '%s' failed: %s\n", sh.name, srv.why.c_str());
        EXPECT_TRUE(ok);
        EXPECT_FALSE(srv.failed);
        EXPECT_EQ(vs.rec.last_chain_count, sh.expect_chain);
        if (ok)
        {
            const Bytes m = ToBytes(sh.name);
            EXPECT_EQ(TlsSocketSend(sock.get(), m.data(), Len(m)), static_cast<i64>(m.size()));
            EXPECT_TRUE(srv.app_received == m);
            srv.SendApp(m);
            EXPECT_TRUE(RecvAll(*sock) == m);
        }
    }
}

void TestPostHandshakeEdges()
{
    VerifierScope vs;
    Srv13Opts o;
    o.use_ec = true;

    // close_notify -> orderly EOF, then the connection is dead.
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        srv.SendApp(ToBytes("last"));
        srv.SendAlert(1, 0);
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("last"));
        u8 b[16];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), 0);
        EXPECT_EQ(TlsSocketSend(sock.get(), b, 4), -1);
    }
    // fatal alert -> error.
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        srv.SendAlert(2, 40); // handshake_failure
        u8 b[16];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_FALSE(sock->t13.active);
    }
    // tampered application record -> bad_record_mac, keys scrubbed, state dead.
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        srv.SendApp(ToBytes("payload"));
        srv.out.back() ^= 0x01;
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_FALSE(sock->t13.active);
        EXPECT_TRUE(sock->conn.state == State::Failed);
        u8 zk[16] = {0};
        EXPECT_TRUE(Eq(sock->t13.read.key, zk, 16));
        EXPECT_EQ(TlsSocketSend(sock.get(), b, 4), -1);
    }
    // replayed (wrong sequence number) record.
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        srv.SendApp(ToBytes("one"));
        const Bytes first(srv.out.begin() + static_cast<long>(srv.consumed), srv.out.end());
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("one"));
        Append(srv.out, first); // replay the identical record: client now expects seq 1
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_FALSE(sock->t13.active);
    }
    // an unexpected post-handshake handshake message (a second Certificate) is fatal.
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        Append(srv.out, srv.EncHs(&srv.app_w, Hs(11, Bytes{0, 0, 0, 0})));
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
    }
    // a plaintext (unprotected) record after the handshake is rejected.
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        Append(srv.out, Rec(23, ToBytes("plaintext-injection!!")));
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
    }
    // Transport EOF without close_notify is a truncation (RFC 8446 §6.1): an
    // error, never the orderly 0, and the session is retired.
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        srv.SendApp(ToBytes("partial-body"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("partial-body"));
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_FALSE(sock->t13.active);
        EXPECT_TRUE(sock->conn.state == State::Failed);
        u8 zk[16] = {0};
        EXPECT_TRUE(Eq(sock->t13.read.key, zk, 16));
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_EQ(TlsSocketSend(sock.get(), b, 4), -1);
    }
    // A record truncated mid-payload (transport EOF inside the record) retires
    // the session so a retry cannot resume decryption mid-record.
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        srv.SendApp(ToBytes("will-be-cut"));
        srv.out.resize(srv.out.size() - 3);
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_FALSE(sock->t13.active);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }
    // Send-side sequence exhaustion fails closed and never sends.
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        const int writes = srv.writes;
        sock->t13.write.seq = ~0ull;
        const u8 m[3] = {1, 2, 3};
        EXPECT_EQ(TlsSocketSend(sock.get(), m, 3), -1);
        EXPECT_EQ(srv.writes, writes);
    }
    // Argument validation.
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        u8 b[8];
        EXPECT_EQ(TlsSocketSend(nullptr, b, 4), -1);
        EXPECT_EQ(TlsSocketSend(sock.get(), nullptr, 4), -1);
        EXPECT_EQ(TlsSocketRecv(nullptr, b, 4), -1);
        EXPECT_EQ(TlsSocketRecv(sock.get(), nullptr, 4), -1);
    }
}

struct NegCase
{
    const char* name;
    Srv13Opts o;
    bool expect_conn_failed; // conn.state == Failed (vs a bare transport false)
};

void TestLoopbackNegative()
{
    std::vector<NegCase> cases;
    auto add = [&](const char* name, auto&& mutate, bool conn_failed = true)
    {
        Srv13Opts o;
        o.use_ec = true; // ECDSA signing is the cheap path
        mutate(o);
        cases.push_back({name, o, conn_failed});
    };
    add("tampered-ecdsa-signature", [](Srv13Opts& o) { o.tamper_sig = true; });
    add("tampered-rsa-signature",
        [](Srv13Opts& o)
        {
            o.use_ec = false;
            o.tamper_sig = true;
        });
    add("ecdsa-alg-on-rsa-cert",
        [](Srv13Opts& o)
        {
            o.use_ec = false;
            o.force_sig_alg = 0x0403;
        });
    add("rsa-pss-alg-on-ec-cert", [](Srv13Opts& o) { o.force_sig_alg = 0x0804; });
    add("rsa-pkcs1-alg-forbidden",
        [](Srv13Opts& o)
        {
            o.use_ec = false;
            o.force_sig_alg = 0x0401;
        });
    add("unknown-sig-alg", [](Srv13Opts& o) { o.force_sig_alg = 0x0809; });
    add("tampered-server-finished", [](Srv13Opts& o) { o.tamper_finished = true; });
    add("tampered-flight-aead-tag", [](Srv13Opts& o) { o.tamper_flight_tag = true; });
    add("all-zero-x25519-key-share", [](Srv13Opts& o) { o.zero_key_share = true; });
    add("hrr-unsupported-group",
        [](Srv13Opts& o)
        {
            o.hrr = true;
            o.hrr_group = 0x0017;
        });
    add("hrr-empty-noop",
        [](Srv13Opts& o)
        {
            o.hrr = true;
            o.hrr_omit_group = true;
        });
    add("hrr-session-id-echo-mismatch",
        [](Srv13Opts& o)
        {
            o.hrr = true;
            o.wrong_session_echo = true;
        });
    add("hrr-with-pre-shared-key",
        [](Srv13Opts& o)
        {
            o.hrr = true;
            o.hrr_with_psk = true;
        });
    add("hrr-wrong-cipher",
        [](Srv13Opts& o)
        {
            o.hrr = true;
            o.hrr_wrong_cipher = true;
        });
    add("serverhello-unexpected-psk", [](Srv13Opts& o) { o.force_sh_psk = true; });
    add("session-id-echo-mismatch", [](Srv13Opts& o) { o.wrong_session_echo = true; });
    add("certificate-request-unsupported", [](Srv13Opts& o) { o.send_cert_request = true; });
    add("malformed-encrypted-extensions", [](Srv13Opts& o) { o.bad_ee = true; });
    add("malformed-certificate-list", [](Srv13Opts& o) { o.malformed_cert = true; });
    add("data-after-server-finished", [](Srv13Opts& o) { o.trailing_after_finished = true; });
    add("server-stops-after-serverhello", [](Srv13Opts& o) { o.truncate_after_sh = true; }, false);

    TlsSocketClearSessionCache();
    for (const NegCase& nc : cases)
    {
        VerifierScope vs;
        Tls13TestServer srv(nc.o);
        auto sock = NewSock();
        const bool ok = Handshake(srv, *sock);
        if (ok)
            std::fprintf(stderr, "NEGATIVE CASE ACCEPTED: %s\n", nc.name);
        EXPECT_FALSE(ok);
        EXPECT_EQ(srv.writes, 1); // we never wrote ClientHello2 / Finished
        EXPECT_EQ(srv.stage, nc.o.hrr ? 0 : 1);
        EXPECT_EQ(sock->version, 0);
        EXPECT_FALSE(sock->t13.active);
        if (nc.expect_conn_failed)
        {
            EXPECT_TRUE(sock->conn.state == State::Failed);
        }
        u8 b[8] = {0};
        EXPECT_EQ(TlsSocketSend(sock.get(), b, 4), -1);
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
    }

    // The certificate verifier rejecting the chain aborts before any client flight.
    {
        VerifierScope vs(/*accept=*/false);
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_EQ(vs.rec.calls, 1);
        EXPECT_EQ(srv.writes, 1);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }
    // No verifier installed: fail closed, never send Finished.
    {
        TlsSocketSetVerifier(nullptr, nullptr);
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_EQ(srv.writes, 1);
    }
    // Garbage / alert / empty first server record.
    {
        struct Junk : LoopServer
        {
            Bytes reply;
            i64 Write(const u8*, u32 len) override
            {
                if (writes == 1)
                {
                    out = reply;
                    consumed = 0;
                }
                return len;
            }
        };
        VerifierScope vs;
        const std::vector<Bytes> replies = {
            Rec(21, Bytes{2, 40}),                        // plaintext fatal alert
            Rec(23, Bytes(40, 0x55)),                     // application data before ServerHello
            Rec(22, Bytes{2, 0, 0, 9, 3, 3}),             // truncated ServerHello
            Rec(22, Bytes{1, 0, 0, 0}),                   // a ClientHello where ServerHello belongs
            Rec(22, Hs(2, Bytes(10, 0x00))),              // too-short ServerHello body
            Bytes{0x16, 0x03, 0x03, 0xFF, 0xFF, 1, 2, 3}, // record length beyond the buffer, then EOF
            Bytes{},                                      // immediate EOF
        };
        for (const Bytes& rp : replies)
        {
            Junk j;
            j.reply = rp;
            auto sock = NewSock();
            EXPECT_FALSE(Handshake(j, *sock));
            EXPECT_EQ(j.writes, 1);
        }
    }
}

// ===========================================================================
// 5. TLS 1.2 fallback + downgrade protection
// ===========================================================================

void TestTls12Fallback()
{
    for (int with_ext = 0; with_ext < 2; ++with_ext)
    {
        VerifierScope vs;
        Tls12TestServer srv;
        srv.with_extensions = (with_ext == 1);
        auto sock = NewSock();
        const bool ok12 = Handshake(srv, *sock);
        if (!ok12)
            std::fprintf(stderr, "TLS 1.2 fallback failed: conn.err=%s state=%d srv.stage=%d srv.failed=%d\n",
                         sock->conn.err != nullptr ? sock->conn.err : "(none)", static_cast<int>(sock->conn.state),
                         srv.stage, srv.failed ? 1 : 0);
        EXPECT_TRUE(ok12);
        EXPECT_FALSE(srv.failed);
        EXPECT_TRUE(sock->version == kVersionTls12);
        EXPECT_FALSE(sock->t13.active);
        EXPECT_TRUE(ConnectionIsEstablished(&sock->conn));
        EXPECT_EQ(srv.writes, 2);
        EXPECT_EQ(vs.rec.calls, 1);
        EXPECT_EQ(vs.rec.last_host, std::string(kHost));
        // The very same ClientHello offered both protocols.
        EXPECT_TRUE(srv.ch.ok && srv.ch.versions.size() == 2 && srv.ch.versions[0] == 0x0304);
        EXPECT_EQ(srv.ch.suites.size(), 4u);
        // pre-master secret scrubbed after use.
        u8 zeros[48] = {0};
        EXPECT_TRUE(Eq(sock->conn.pre_master_secret, zeros, 48));

        const Bytes c2s = ToBytes("tls12 client to server");
        EXPECT_EQ(TlsSocketSend(sock.get(), c2s.data(), Len(c2s)), static_cast<i64>(c2s.size()));
        EXPECT_TRUE(srv.app_received == c2s);
        srv.SendApp(ToBytes("tls12 server to client"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("tls12 server to client"));
        EXPECT_FALSE(srv.failed);

        TlsSocketClose(sock.get());
        u8 z16[16] = {0};
        EXPECT_TRUE(Eq(sock->conn.client_write_key, z16, 16));
        EXPECT_TRUE(Eq(sock->conn.server_write_key, z16, 16));
        EXPECT_TRUE(Eq(sock->conn.master_secret, zeros, 48));
        EXPECT_EQ(sock->version, 0);
        EXPECT_EQ(TlsSocketSend(sock.get(), c2s.data(), 3), -1);
    }
    // RFC 8446 §4.1.3: a TLS 1.2 (or 1.1) ServerHello bearing the downgrade
    // sentinel is an active downgrade attack: abort before ClientKeyExchange.
    for (int v = 0; v < 2; ++v)
    {
        VerifierScope vs;
        Tls12TestServer srv;
        srv.downgrade_sentinel = true;
        srv.sentinel_tls11 = (v == 1);
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_EQ(srv.writes, 1);
        EXPECT_EQ(vs.rec.calls, 0);
        EXPECT_TRUE(sock->conn.state == State::Failed);
        EXPECT_EQ(sock->version, 0);
    }
    // A hostile TLS 1.2 server flight (e.g. certificate rejected) still fails as before.
    {
        VerifierScope vs(/*accept=*/false);
        Tls12TestServer srv;
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_EQ(srv.writes, 1);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }
}

void TestSelfTests()
{
    const u32 before = g_selftest_probe_fails.load();
    Tls13SelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(), before);
    // TlsSocketSelfTest runs Tls13SelfTest AND the TLS 1.2 loopback (the
    // ClientHello now offers 1.3; the loopback server answers 1.2).
    TlsSocketSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(), before);
    TlsSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(), before);
}

void TestClientStartApi()
{
    // Tls13ClientStart builds the hello, seeds the transcript and arms the state machine.
    auto c = std::make_unique<Tls13Client>();
    Material m;
    u8 ch[600];
    const u32 n = Tls13ClientStart(c.get(), m.client_random, m.session_id, 32, m.x25519_priv, "host.test", nullptr,
                                   nullptr, ch, sizeof(ch));
    EXPECT_TRUE(n > 100u);
    EXPECT_TRUE(c->state == Tls13State::WaitServerHello);
    EXPECT_EQ(c->session_id_len, 32u);
    // No verifier => the Certificate stage fails closed. Use the synthetic server.
    Srv13Opts so;
    so.use_ec = true;
    Tls13TestServer srv(so);
    srv.consumed = 0;
    Bytes rec = Rec(22, Bytes(ch, ch + n));
    srv.Write(rec.data(), Len(rec));
    EXPECT_FALSE(srv.failed);
    u8 out[600];
    u32 out_len = 0;
    // Feed server records one at a time (as TlsSocket does).
    size_t off = 0;
    Tls13Result r = Tls13Result::NeedMore;
    while (off + 5 <= srv.out.size() && r == Tls13Result::NeedMore)
    {
        const u32 rl = 5 + R16(srv.out.data() + off + 3);
        r = Tls13ClientFeedRecord(c.get(), srv.out.data() + off, rl, out, sizeof(out), &out_len);
        off += rl;
    }
    EXPECT_TRUE(r == Tls13Result::Failed);
    EXPECT_TRUE(c->state == Tls13State::Failed);
    // After failure every further feed is refused and secrets stay wiped.
    EXPECT_TRUE(Tls13ClientFeedRecord(c.get(), srv.out.data(), 5, out, sizeof(out), &out_len) == Tls13Result::Failed);
    u8 zeros[sizeof(c->ks)] = {0};
    EXPECT_TRUE(Eq(reinterpret_cast<const u8*>(&c->ks), zeros, sizeof(zeros)));
    // Argument validation.
    EXPECT_EQ(Tls13ClientStart(nullptr, m.client_random, m.session_id, 32, m.x25519_priv, "h", nullptr, nullptr, ch,
                               sizeof(ch)),
              0u);
    EXPECT_EQ(
        Tls13ClientStart(c.get(), m.client_random, m.session_id, 32, m.x25519_priv, "h", nullptr, nullptr, ch, 20), 0u);
    EXPECT_FALSE(Tls13ClientInitRaw(c.get(), m.client_random, nullptr, 0, m.x25519_priv, ch, 2, "", nullptr, nullptr));
}

void TestReviewFixCycle1()
{
    // 1. Fragmented TLS 1.2 ServerHello carrying DOWNGRD\x01 or DOWNGRD\x00
    //    must be rejected — never silently downgraded to TLS 1.2!
    for (int v = 0; v < 2; ++v)
    {
        VerifierScope vs;
        Tls12TestServer srv;
        srv.downgrade_sentinel = true;
        srv.sentinel_tls11 = (v == 1);
        srv.fragment_sh = true;
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_EQ(srv.writes, 1);
        EXPECT_EQ(vs.rec.calls, 0);
        EXPECT_TRUE(sock->conn.state == State::Failed);
        EXPECT_EQ(sock->version, 0);
        // Secrets must be wiped on failure.
        u8 zeros[48] = {0};
        EXPECT_TRUE(Eq(sock->conn.pre_master_secret, zeros, 48));
    }

    // 1b. Direct ConnectionStartWithClientHello + ConnectionFeed with a
    //     fragmented ServerHello carrying DOWNGRD\x01 also rejects via
    //     Connection::check_tls13_downgrade (belt-and-braces).
    {
        auto conn = std::make_unique<Connection>();
        Material m;
        u8 pub[32];
        crypto::X25519Base(pub, m.x25519_priv);
        u8 ch_msg[512];
        const u32 ch_msg_len =
            Tls13BuildClientHello(m.client_random, m.session_id, 32, pub, kHost, ch_msg, sizeof(ch_msg));
        EXPECT_TRUE(ch_msg_len > 0u);
        u8 ch_rec[600];
        EXPECT_TRUE(ConnectionStartWithClientHello(conn.get(), m.client_random, m.pms, kHost, ch_msg, ch_msg_len,
                                                   ch_rec, sizeof(ch_rec)) > 0u);
        EXPECT_TRUE(conn->check_tls13_downgrade);
        // Build a ServerHello carrying DOWNGRD\x01 split across 2 TLS records.
        Bytes sh;
        P16(sh, 0x0303);
        u8 sr[32] = {};
        const u8 d12[8] = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01};
        std::memcpy(sr + 24, d12, 8);
        Append(sh, sr, 32);
        P8(sh, 0);
        P16(sh, 0x009C);
        P8(sh, 0);
        Bytes sh_msg = Hs(2, sh);
        Bytes wire = Rec(22, Bytes(sh_msg.begin(), sh_msg.begin() + 10));
        Append(wire, Rec(22, Bytes(sh_msg.begin() + 10, sh_msg.end())));
        u8 out[64];
        auto rand_nz = []() -> u8 { return 0x42; };
        EXPECT_EQ(ConnectionFeed(conn.get(), wire.data(), Len(wire), out, sizeof(out), rand_nz), 0u);
        EXPECT_TRUE(conn->state == State::Failed);
    }

    // 1c. Valid fragmented ServerHello (both TLS 1.2 without sentinel and TLS 1.3) still works!
    {
        VerifierScope vs;
        Tls12TestServer srv;
        srv.fragment_sh = true;
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        EXPECT_EQ(sock->version, kVersionTls12);
    }
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.fragment_sh = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        EXPECT_EQ(sock->version, kVersionTls13);
    }

    // 2. Malformed ServerHello (supported_versions=0x0304 + TLS 1.2 cipher 0x009C)
    //    must ABORT (no silent TLS 1.2 fallback), both single-record and fragmented.
    for (int frag = 0; frag < 2; ++frag)
    {
        VerifierScope vs;
        Tls12TestServer srv;
        srv.inject_sv_13_ext = true;
        srv.fragment_sh = (frag == 1);
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_EQ(srv.writes, 1);
        EXPECT_EQ(vs.rec.calls, 0);
        EXPECT_TRUE(sock->conn.state == State::Failed);
        EXPECT_EQ(sock->version, 0);
        u8 zeros[48] = {0};
        EXPECT_TRUE(Eq(sock->conn.pre_master_secret, zeros, 48));
    }

    // 3. KeyUpdate with trailing coalesced bytes in the same record is rejected
    //    (RFC 8446 §5.1: KeyUpdate must align with record boundary).
    for (int kind = 0; kind < 2; ++kind)
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        Bytes coalesced = Hs(24, Bytes{0}); // KeyUpdate(update_not_requested)
        if (kind == 0)
            Append(coalesced, Hs(24, Bytes{0})); // second coalesced KeyUpdate
        else
            Append(coalesced, Hs(4, Bytes(16, 0))); // trailing NewSessionTicket
        Append(srv.out, srv.EncHs(&srv.app_w, coalesced));
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_FALSE(sock->t13.active);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }

    // 4. Zero-length post-handshake Handshake record is rejected (RFC 8446 §5.1).
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        Append(srv.out, srv.EncHs(&srv.app_w, Bytes{}));
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_FALSE(sock->t13.active);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }

    // 5. Post-handshake plaintext ChangeCipherSpec is rejected (RFC 8446 §5).
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        const u8 ccs[6] = {20, 3, 3, 0, 1, 1};
        Append(srv.out, ccs, 6);
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_FALSE(sock->t13.active);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }

    // 6. Truncated TLS record returns error (<0), NOT clean EOF (0):
    //    both mid-header (2 bytes) and mid-payload (header + partial ciphertext).
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        // (a) mid-header truncation
        {
            Tls13TestServer srv(o);
            auto sock = NewSock();
            EXPECT_TRUE(Handshake(srv, *sock));
            const u8 partial_hdr[2] = {23, 3};
            Append(srv.out, partial_hdr, sizeof(partial_hdr));
            u8 b[64];
            EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        }
        // (b) mid-payload truncation
        {
            Tls13TestServer srv(o);
            auto sock = NewSock();
            EXPECT_TRUE(Handshake(srv, *sock));
            const u8 partial_rec[12] = {23, 3, 3, 0, 40, 1, 2, 3, 4, 5, 6, 7};
            Append(srv.out, partial_rec, sizeof(partial_rec));
            u8 b[64];
            EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        }
    }

    // 7. Unsolicited extensions in ServerHello, EncryptedExtensions, and
    //    CertificateEntry are all rejected end-to-end.
    for (int which = 0; which < 3; ++which)
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        if (which == 0)
            o.unsolicited_sh_ext = true;
        else if (which == 1)
            o.unsolicited_ee_ext = true;
        else
            o.unsolicited_cert_ext = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_EQ(srv.writes, 1);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }

    // 8. Secrets wiped on mid-handshake transport EOF (both TLS 1.3 and 1.2).
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.truncate_after_sh = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_TRUE(sock->conn.state == State::Failed);
        u8 zeros[48] = {0};
        EXPECT_TRUE(Eq(sock->conn.pre_master_secret, zeros, 48));
    }

    // 9. Plaintext record > 16384 B rejected in Tls13ClientFeedRecord;
    //    stale *out_len cleared and out wiped on trailing data after server Finished.
    {
        auto c = std::make_unique<Tls13Client>();
        Material m;
        u8 ch[600];
        EXPECT_TRUE(Tls13ClientStart(c.get(), m.client_random, m.session_id, 32, m.x25519_priv, kHost, nullptr, nullptr,
                                     ch, sizeof(ch)) > 0u);
        Bytes big_pt(5 + kTls13MaxPlaintext + 1, 0);
        big_pt[0] = kContentHandshake;
        big_pt[1] = 3;
        big_pt[2] = 3;
        const u32 plen = kTls13MaxPlaintext + 1;
        big_pt[3] = static_cast<u8>((plen >> 8) & 0xFF);
        big_pt[4] = static_cast<u8>(plen & 0xFF);
        u8 out[64];
        u32 out_len = 99;
        EXPECT_TRUE(Tls13ClientFeedRecord(c.get(), big_pt.data(), Len(big_pt), out, sizeof(out), &out_len) ==
                    Tls13Result::Failed);
        EXPECT_EQ(out_len, 0u);
    }
    {
        // Trailing bytes after server Finished: *out_len must be 0 and out zeroed.
        auto c = std::make_unique<Tls13Client>();
        VerifyRec vr;
        Material m;
        u8 ch[600];
        const u32 n = Tls13ClientStart(c.get(), m.client_random, m.session_id, 32, m.x25519_priv, kHost, TestVerifier,
                                       &vr, ch, sizeof(ch));
        EXPECT_TRUE(n > 0u);
        Srv13Opts o;
        o.use_ec = true;
        o.trailing_after_finished = true;
        Tls13TestServer srv(o);
        Bytes rec = Rec(22, Bytes(ch, ch + n));
        srv.Write(rec.data(), Len(rec));
        u8 out[256];
        std::memset(out, 0xCC, sizeof(out));
        u32 out_len = 123;
        size_t off = 0;
        Tls13Result r = Tls13Result::NeedMore;
        while (off + 5 <= srv.out.size() && r == Tls13Result::NeedMore)
        {
            const u32 rl = 5 + R16(srv.out.data() + off + 3);
            r = Tls13ClientFeedRecord(c.get(), srv.out.data() + off, rl, out, sizeof(out), &out_len);
            off += rl;
        }
        EXPECT_TRUE(r == Tls13Result::Failed);
        EXPECT_EQ(out_len, 0u);
        u8 z[64] = {0};
        EXPECT_TRUE(Eq(out, z, 64)); // Client Finished bytes wiped
    }

    // 10. TlsSocketSend chunks payloads larger than 8170 B cleanly (16 KiB send).
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        Bytes big(16384);
        for (size_t i = 0; i < big.size(); ++i)
            big[i] = static_cast<u8>(i * 29 + 3);
        EXPECT_EQ(TlsSocketSend(sock.get(), big.data(), Len(big)), static_cast<i64>(big.size()));
        EXPECT_TRUE(srv.app_received == big);
        EXPECT_FALSE(srv.failed);
    }
}

void TestHrrLoopback()
{
    TlsSocketClearSessionCache();

    // 1. Happy HRR with cookie + server compat CCS + ECDSA cert + app-data.
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.hrr = true;
        o.hrr_cookie = Bytes{0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02};
        o.hrr_send_ccs = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        EXPECT_FALSE(srv.failed);
        ExpectEstablished13(*sock);
        EXPECT_EQ(srv.hrr_count, 1u);
        EXPECT_EQ(srv.writes, 3); // CH1 -> CH2 -> ClientFinished
        EXPECT_TRUE(srv.ch1.ok && srv.ch2.ok);
        EXPECT_FALSE(srv.ch1.has_cookie);
        EXPECT_TRUE(srv.ch2.has_cookie && srv.ch2.cookie == o.hrr_cookie);
        EXPECT_TRUE(srv.ch1.session_id == srv.ch2.session_id);
        EXPECT_TRUE(Eq(srv.ch1.random, srv.ch2.random, 32));
        EXPECT_TRUE(Eq(srv.ch1.x25519_share, srv.ch2.x25519_share, 32));
        EXPECT_EQ(vs.rec.calls, 1);

        const Bytes m = ToBytes("hrr-app-roundtrip");
        EXPECT_EQ(TlsSocketSend(sock.get(), m.data(), Len(m)), static_cast<i64>(m.size()));
        EXPECT_TRUE(srv.app_received == m);
        srv.SendApp(m);
        EXPECT_TRUE(RecvAll(*sock) == m);
    }

    // 2. Fragmented HRR without cookie (key_share-only HRR).
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.hrr = true;
        o.hrr_fragmented = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        EXPECT_FALSE(srv.failed);
        EXPECT_EQ(srv.hrr_count, 1u);
        EXPECT_EQ(srv.writes, 3);
        EXPECT_FALSE(srv.ch2.has_cookie);
    }

    // 3. Middlebox CCS deduplication: Tls13Client emits compat CCS before CH2
    //    when session_id_len == 32, and does NOT emit a second CCS before ClientFinished.
    {
        auto c = std::make_unique<Tls13Client>();
        Material m;
        u8 ch[600];
        const u32 ch_len = Tls13ClientStart(
            c.get(), m.client_random, m.session_id, 32, m.x25519_priv, kHost,
            [](const u8*, u32, const u8* const*, const u32*, u32, const char*, void*) { return true; }, nullptr, ch,
            sizeof(ch));
        EXPECT_TRUE(ch_len > 0u);
        EXPECT_FALSE(c->client_ccs_sent);

        Srv13Opts o;
        o.use_ec = true;
        o.hrr = true;
        o.hrr_cookie = Bytes{0x11, 0x22, 0x33};
        Tls13TestServer srv(o);
        srv.consumed = 0;
        const Bytes rec1 = Rec(22, Bytes(ch, ch + ch_len));
        EXPECT_EQ(srv.Write(rec1.data(), Len(rec1)), static_cast<i64>(rec1.size()));

        u8 out[2048];
        u32 out_len = 0;
        const u32 r1_len = 5u + R16(srv.out.data() + 3);
        const Tls13Result res1 = Tls13ClientFeedRecord(c.get(), srv.out.data(), r1_len, out, sizeof(out), &out_len);
        EXPECT_TRUE(res1 == Tls13Result::NeedMore);
        EXPECT_TRUE(c->hrr_seen);
        EXPECT_TRUE(c->client_ccs_sent);
        const std::vector<RecSpan> ch2_recs = SplitRecords(out, out_len);
        EXPECT_EQ(ch2_recs.size(), 2u);
        EXPECT_EQ(ch2_recs[0].type, 20); // middlebox CCS emitted once
        EXPECT_EQ(ch2_recs[1].type, 22); // ClientHello2

        srv.out.clear();
        srv.consumed = 0;
        EXPECT_EQ(srv.Write(out, out_len), static_cast<i64>(out_len));
        EXPECT_FALSE(srv.failed);
        size_t off = 0;
        Tls13Result res2 = Tls13Result::NeedMore;
        while (off + 5 <= srv.out.size() && res2 == Tls13Result::NeedMore)
        {
            const u32 rl = 5u + R16(srv.out.data() + off + 3);
            res2 = Tls13ClientFeedRecord(c.get(), srv.out.data() + off, rl, out, sizeof(out), &out_len);
            off += rl;
        }
        EXPECT_TRUE(res2 == Tls13Result::Established);
        const std::vector<RecSpan> fin_recs = SplitRecords(out, out_len);
        EXPECT_EQ(fin_recs.size(), 1u);
        EXPECT_EQ(fin_recs[0].type, 23); // only ClientFinished; no duplicate CCS!
        Tls13ClientWipe(c.get());
    }

    // 4. Double HelloRetryRequest MUST fail closed at writes == 2 (before Finished).
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.hrr = true;
        o.double_hrr = true;
        o.hrr_cookie = Bytes{0xAA, 0xBB};
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_EQ(srv.writes, 2); // CH1 -> HRR1 -> CH2 -> HRR2 -> Fail
        EXPECT_EQ(srv.stage, 0);
        EXPECT_TRUE(sock->conn.state == State::Failed);
        EXPECT_EQ(vs.rec.calls, 0);
    }
}

// An HRR that selects secp256r1 (a group we advertise in supported_groups) must complete: ClientHello2 carries one
// 65-byte secp256r1 share, the ServerHello answers with a 65-byte point and the (EC)DHE secret is the X coordinate.
// Before secp256r1 was advertised the HRR failed closed; advertising it without this path would regress P-256-
// preferring servers (RFC 8446 section 4.1.4 makes refusing a listed group a client defect).
void TestHrrSecp256r1()
{
    // 1. Happy path: HRR(secp256r1) -> CH2(one P-256 share) -> ServerHello(P-256) -> Established + app data.
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.hrr = true;
        o.hrr_group = 0x0017;
        o.p256_server = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(HandshakeP256(srv, *sock));
        EXPECT_FALSE(srv.failed);
        if (srv.failed)
            std::fprintf(stderr, "server: %s\n", srv.why.c_str());
        ExpectEstablished13(*sock);
        EXPECT_EQ(srv.hrr_count, 1u);
        EXPECT_EQ(srv.writes, 3); // CH1 -> CH2 -> ClientFinished
        EXPECT_TRUE(srv.ch1.has_x25519_share && !srv.ch1.has_p256_share);
        EXPECT_TRUE(srv.ch2.has_p256_share && !srv.ch2.has_x25519_share && srv.ch2.key_share_entries == 1);
        EXPECT_EQ(srv.ch2.p256_share[0], 0x04);
        EXPECT_TRUE(srv.ch2.groups.size() == 2 && srv.ch2.groups[1] == 0x0017);
        // The TLS 1.2 machine's P-256 copy is dead as soon as TLS 1.3 is committed.
        u8 zeros[32] = {};
        EXPECT_EQ(std::memcmp(sock->conn.client_p256_priv, zeros, 32), 0);
        EXPECT_FALSE(sock->conn.client_p256_priv_set);

        const Bytes m = ToBytes("hrr-p256-roundtrip");
        EXPECT_EQ(TlsSocketSend(sock.get(), m.data(), Len(m)), static_cast<i64>(m.size()));
        EXPECT_TRUE(srv.app_received == m);
        srv.SendApp(m);
        EXPECT_TRUE(RecvAll(*sock) == m);
    }

    // 2. Without a seeded scalar the same HRR fails closed (writes == 1: ClientHello2 never sent).
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.hrr = true;
        o.hrr_group = 0x0017;
        o.p256_server = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_EQ(srv.writes, 1);
    }

    // 3. HRR selects secp256r1 but the ServerHello answers with an x25519 share: wrong group, rejected.
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.hrr = true;
        o.hrr_group = 0x0017;
        o.answer_p256_hrr_with_x25519 = true; // CH2 gets an x25519 ServerHello computed from CH1's share
        Tls13TestServer srv(o);
        auto sock = NewSock();
        const bool ok = HandshakeP256(srv, *sock);
        EXPECT_FALSE(ok);
        EXPECT_FALSE(sock->t13.active);
        EXPECT_EQ(srv.hrr_count, 1u);
        EXPECT_TRUE(srv.ch2.has_p256_share); // the client really sent CH2, so the ServerHello was answered
        EXPECT_FALSE(srv.failed);
        EXPECT_TRUE(sock->conn.err != nullptr &&
                    std::strcmp(sock->conn.err, "server did not select the offered key share group") == 0);
    }

    // 4. No HRR: the client offered only x25519, the server answers with a secp256r1 share and a full flight.
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.p256_server = true;
        o.unsolicited_full_flight = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        const bool ok = HandshakeP256(srv, *sock);
        EXPECT_FALSE(ok);
        EXPECT_FALSE(sock->t13.active);
        EXPECT_FALSE(srv.ch1.has_p256_share);
        EXPECT_FALSE(srv.failed);
        EXPECT_TRUE(sock->conn.err != nullptr &&
                    std::strcmp(sock->conn.err, "server did not select the offered key share group") == 0);
    }
}

void TestPskResumptionLoopbackAndCache()
{
    TlsSocketClearSessionCache();

    // 1. 1-RTT -> NewSessionTicket -> close wipes resumption_master_secret ->
    //    cached PSK resumption (0 cert verifier calls).
    Bytes ticket1 = {0x54, 0x4B, 0x54, 0x2D, 0x30, 0x31, 0x2D, 0x41, 0x42, 0x43};
    Bytes nonce1 = {'n', 'c', '1'};
    u8 psk1[32]{};
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock, kHost));
        EXPECT_EQ(vs.rec.calls, 1);

        // resumption_master_secret is populated on active session.
        u8 zeros[32] = {0};
        EXPECT_FALSE(Eq(sock->t13.resumption_master_secret, zeros, 32));
        srv.DeriveTicketPsk(nonce1, psk1);

        srv.SendCustomTicket(3600u, 0xA1B2C3D4u, nonce1, ticket1, true, 4096u);
        srv.SendApp(ToBytes("ticket-delivered"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("ticket-delivered"));

        TlsSocketClose(sock.get());
        EXPECT_TRUE(Eq(sock->t13.resumption_master_secret, zeros, 32));
    }

    // 2. Resumed connection hits cache, puts pre_shared_key strictly last,
    //    passes server binder check, skips Certificate/CertificateVerify.
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.has_expected_psk = true;
        std::memcpy(o.expected_psk, psk1, 32);
        o.expected_ticket = ticket1;
        o.verify_psk_binder = true;
        o.accept_psk = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock, kHost));
        EXPECT_FALSE(srv.failed);
        ExpectEstablished13(*sock);
        EXPECT_TRUE(srv.psk_offered_to_server);
        EXPECT_TRUE(srv.psk_binder_ok);
        EXPECT_TRUE(srv.psk_accepted_by_server);
        EXPECT_TRUE(srv.ch1.has_psk_modes && srv.ch1.psk_modes == Bytes{1});
        EXPECT_TRUE(srv.ch1.psk_is_last);
        EXPECT_EQ(vs.rec.calls, 0);

        const Bytes msg = ToBytes("resumed-data");
        EXPECT_EQ(TlsSocketSend(sock.get(), msg.data(), Len(msg)), static_cast<i64>(msg.size()));
        EXPECT_TRUE(srv.app_received == msg);
        srv.SendApp(msg);
        EXPECT_TRUE(RecvAll(*sock) == msg);
        TlsSocketClose(sock.get());
    }

    // 3. Combined HRR + PSK resumption: ClientHello2 MUST recompute PSK binder
    //    over Transcript(message_hash || HRR || Truncate(CH2))!
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.hrr = true;
        o.hrr_cookie = Bytes{0x52, 0x45, 0x54, 0x52, 0x59};
        o.hrr_send_ccs = true;
        o.has_expected_psk = true;
        std::memcpy(o.expected_psk, psk1, 32);
        o.expected_ticket = ticket1;
        o.verify_psk_binder = true;
        o.accept_psk = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock, kHost));
        EXPECT_FALSE(srv.failed);
        EXPECT_EQ(srv.hrr_count, 1u);
        EXPECT_TRUE(srv.ch1.has_psk && srv.ch2.has_psk && srv.ch2.psk_is_last);
        EXPECT_TRUE(srv.ch2.has_cookie && srv.ch2.cookie == o.hrr_cookie);
        EXPECT_FALSE(srv.ch1.psk_binder == srv.ch2.psk_binder);
        EXPECT_TRUE(srv.psk_binder_ok);
        EXPECT_TRUE(srv.psk_accepted_by_server);
        EXPECT_EQ(vs.rec.calls, 0);

        const Bytes msg = ToBytes("hrr-psk-ok");
        EXPECT_EQ(TlsSocketSend(sock.get(), msg.data(), Len(msg)), static_cast<i64>(msg.size()));
        srv.SendApp(msg);
        EXPECT_TRUE(RecvAll(*sock) == msg);
        TlsSocketClose(sock.get());
    }

    // 4. Case-insensitive hostname lookup hits cache too.
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.has_expected_psk = true;
        std::memcpy(o.expected_psk, psk1, 32);
        o.expected_ticket = ticket1;
        o.verify_psk_binder = true;
        o.accept_psk = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock, "TLS13-LOOPBACK.DUETOS.TEST"));
        EXPECT_TRUE(srv.psk_accepted_by_server);
        EXPECT_EQ(vs.rec.calls, 0);
    }

    // 5. Server ignores PSK -> falls back cleanly to 1-RTT full handshake
    //    (verifies Certificate/CertificateVerify and evicts ignored ticket).
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.has_expected_psk = true;
        std::memcpy(o.expected_psk, psk1, 32);
        o.expected_ticket = ticket1;
        o.verify_psk_binder = true;
        o.accept_psk = false; // ignore PSK
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock, kHost));
        EXPECT_FALSE(srv.failed);
        EXPECT_TRUE(srv.psk_offered_to_server);
        EXPECT_FALSE(srv.psk_accepted_by_server);
        EXPECT_EQ(vs.rec.calls, 1);

        // Because server ignored PSK, the rejected ticket was evicted.
        Srv13Opts o2;
        o2.use_ec = true;
        Tls13TestServer srv2(o2);
        auto sock2 = NewSock();
        EXPECT_TRUE(Handshake(srv2, *sock2, kHost));
        EXPECT_FALSE(srv2.psk_offered_to_server);
    }

    // 6. Negative PSK / NST hostiles + TlsSocketClearSessionCache:
    auto seedTicket = [&](const char* host)
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock, host));
        srv.DeriveTicketPsk(nonce1, psk1);
        srv.SendCustomTicket(3600u, 0x01020304u, nonce1, ticket1, false, 0u);
        srv.SendApp(ToBytes("ok"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("ok"));
        TlsSocketClose(sock.get());
    };

    // 6a. Server does not select PSK in ServerHello, yet omits Certificate/CV -> FAIL.
    seedTicket(kHost);
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.ignore_psk_and_omit_cv = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock, kHost));
        EXPECT_EQ(srv.writes, 1);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }

    // 6b. Server selects out-of-range psk_identity = 1 -> FAIL.
    seedTicket(kHost);
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        o.has_expected_psk = true;
        std::memcpy(o.expected_psk, psk1, 32);
        o.expected_ticket = ticket1;
        o.force_sh_psk = true;
        o.force_sh_psk_id = 1;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock, kHost));
        EXPECT_EQ(srv.writes, 1);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }

    // 6c. TlsSocketClearSessionCache removes the ticket.
    seedTicket(kHost);
    TlsSocketClearSessionCache();
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock, kHost));
        EXPECT_FALSE(srv.psk_offered_to_server);
        EXPECT_EQ(vs.rec.calls, 1);
    }

    // 6d. Malformed post-handshake NewSessionTicket in TlsSocketRecv fails closed.
    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock, kHost));
        // Type 4 (NewSessionTicket) with truncated 3-byte body (needs >= 12).
        const Bytes bad_nst = Hs(4, Bytes{0x00, 0x01, 0x02});
        Append(srv.out, srv.EncHs(&srv.app_w, bad_nst));
        u8 b[16]{};
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_FALSE(sock->t13.active);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }

    // 7. Bounded 8-slot LRU eviction: seeding 9 distinct hosts evicts host0
    //    while host1..host8 remain cached and offer PSK.
    TlsSocketClearSessionCache();
    const char* lru_hosts[9] = {"lru0.duetos.test", "lru1.duetos.test", "lru2.duetos.test",
                                "lru3.duetos.test", "lru4.duetos.test", "lru5.duetos.test",
                                "lru6.duetos.test", "lru7.duetos.test", "lru8.duetos.test"};
    for (int i = 0; i < 9; ++i)
        seedTicket(lru_hosts[i]);

    {
        VerifierScope vs;
        Srv13Opts o;
        o.use_ec = true;
        Tls13TestServer srv0(o);
        auto s0 = NewSock();
        EXPECT_TRUE(Handshake(srv0, *s0, lru_hosts[0]));
        EXPECT_FALSE(srv0.psk_offered_to_server); // lru0 was evicted
        EXPECT_EQ(vs.rec.calls, 1);

        Tls13TestServer srv8(o);
        auto s8 = NewSock();
        EXPECT_TRUE(Handshake(srv8, *s8, lru_hosts[8]));
        EXPECT_TRUE(srv8.psk_offered_to_server); // lru8 survived in cache
    }
    TlsSocketClearSessionCache();
}

} // namespace

// ===========================================================================
// Deep-pass H3: TLS record streaming (BS5 / BS6 / BS21 / BS22)
// ===========================================================================

// BS5: the TLS 1.2 handshake must survive a server flight whose records reach
// the client split at arbitrary byte offsets (TCP segment boundaries), and
// ConnectionFeed must treat an incomplete trailing record as "wait for more".
void TestTls12SplitFlight()
{
    const u32 kChunks[] = {1, 2, 3, 5, 7, 13, 64, 1000};
    for (const u32 chunk : kChunks)
    {
        VerifierScope vs;
        Tls12TestServer srv;
        srv.read_chunk = chunk;
        auto sock = NewSock();
        const bool ok = Handshake(srv, *sock);
        if (!ok)
            std::fprintf(stderr, "TLS 1.2 split flight (chunk=%u) failed: %s\n", chunk,
                         sock->conn.err != nullptr ? sock->conn.err : "(none)");
        EXPECT_TRUE(ok);
        EXPECT_TRUE(sock->version == kVersionTls12);
        srv.SendApp(ToBytes("split-flight data"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("split-flight data"));
    }

    // Direct ConnectionFeed: a valid ServerHello record re-fed as a growing
    // prefix (the documented re-feed contract) never fails on a partial
    // header or a partial payload.
    {
        auto conn = std::make_unique<Connection>();
        Material m;
        u8 pub[32];
        crypto::X25519Base(pub, m.x25519_priv);
        u8 ch_msg[512];
        const u32 ch_msg_len =
            Tls13BuildClientHello(m.client_random, m.session_id, 32, pub, kHost, ch_msg, sizeof(ch_msg));
        u8 ch_rec[600];
        EXPECT_TRUE(ConnectionStartWithClientHello(conn.get(), m.client_random, m.pms, kHost, ch_msg, ch_msg_len,
                                                   ch_rec, sizeof(ch_rec)) > 0u);
        Bytes sh;
        P16(sh, 0x0303);
        u8 sr[32];
        for (u32 i = 0; i < 32; ++i)
            sr[i] = static_cast<u8>(0x10 + i);
        Append(sh, sr, 32);
        P8(sh, 0);
        P16(sh, 0x009C);
        P8(sh, 0);
        const Bytes wire = Rec(22, Hs(2, sh));
        u8 out[64];
        auto rand_nz = []() -> u8 { return 0x42; };
        for (u32 k = 1; k <= Len(wire); ++k)
        {
            EXPECT_EQ(ConnectionFeed(conn.get(), wire.data(), k, out, sizeof(out), rand_nz), 0u);
            EXPECT_TRUE(conn->state == State::SentClientHello);
        }
        EXPECT_EQ(conn->server_flight_consumed, Len(wire));
    }

    // A record header announcing more than 2^14 + 2048 bytes is a
    // record_overflow, not an incomplete record to wait on forever.
    {
        auto conn = std::make_unique<Connection>();
        Material m;
        u8 ch_rec[600];
        EXPECT_TRUE(ConnectionStart(conn.get(), m.client_random, m.pms, kHost, ch_rec, sizeof(ch_rec)) > 0u);
        const u8 hdr[5] = {22, 0x03, 0x03, 0x48, 0x01}; // length 18433
        u8 out[64];
        auto rand_nz = []() -> u8 { return 0x42; };
        EXPECT_EQ(ConnectionFeed(conn.get(), hdr, sizeof(hdr), out, sizeof(out), rand_nz), 0u);
        EXPECT_TRUE(conn->state == State::Failed);
    }
}

// BS6 + BS21: TLS 1.2 receive path — a full 16 KiB record drained through a
// small caller buffer, an empty record that is not EOF, and close_notify as
// an orderly EOF.
void TestTls12RecvStream()
{
    VerifierScope vs;
    {
        Tls12TestServer srv;
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        Bytes big(16384);
        for (size_t i = 0; i < big.size(); ++i)
            big[i] = static_cast<u8>((i * 7u + 3u) & 0xFF);
        srv.SendApp(big);
        Bytes got;
        for (int i = 0; i < 64 && got.size() < big.size(); ++i)
        {
            u8 b[1024];
            const i64 n = TlsSocketRecv(sock.get(), b, sizeof(b));
            EXPECT_TRUE(n > 0);
            if (n <= 0)
                break;
            got.insert(got.end(), b, b + n);
        }
        EXPECT_TRUE(got == big);

        // An empty application_data record (legal in TLS 1.2) is skipped, not
        // reported as EOF.
        srv.SendApp(Bytes{});
        srv.SendApp(ToBytes("after-empty"));
        EXPECT_TRUE(RecvAll(*sock, 64) == ToBytes("after-empty"));

        // Authenticated close_notify -> 0 (EOF), connection retired.
        srv.SendApp(ToBytes("last"));
        srv.SendRecord(21, Bytes{1, 0});
        EXPECT_TRUE(RecvAll(*sock, 64) == ToBytes("last"));
        u8 b[16];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), 0);
        EXPECT_EQ(sock->version, 0);
        EXPECT_EQ(TlsSocketSend(sock.get(), b, 4), -1);
        u8 z16[16] = {0};
        EXPECT_TRUE(Eq(sock->conn.server_write_key, z16, 16));
    }
    // A fatal alert stays an error.
    {
        Tls12TestServer srv;
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        srv.SendRecord(21, Bytes{2, 40});
        u8 b[16];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_TRUE(sock->conn.state == State::Failed);
    }
    // Transport EOF without close_notify after data is a truncation (RFC 5246
    // §7.2.1): an error, never the orderly 0, and the connection is retired.
    {
        Tls12TestServer srv;
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        srv.SendApp(ToBytes("partial-body"));
        EXPECT_TRUE(RecvAll(*sock, 64) == ToBytes("partial-body"));
        u8 b[16];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_TRUE(sock->conn.state == State::Failed);
        EXPECT_EQ(sock->version, 0);
        u8 z16[16] = {0};
        EXPECT_TRUE(Eq(sock->conn.server_write_key, z16, 16));
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_EQ(TlsSocketSend(sock.get(), b, 4), -1);
    }
    // A record truncated mid-payload retires the connection at the point of
    // the error: later calls fail closed instead of decrypting mid-record.
    {
        Tls12TestServer srv;
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        srv.SendApp(ToBytes("will-be-cut"));
        srv.out.resize(srv.out.size() - 3);
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_TRUE(sock->conn.state == State::Failed);
        EXPECT_EQ(sock->version, 0);
        u8 z16[16] = {0};
        EXPECT_TRUE(Eq(sock->conn.server_write_key, z16, 16));
        srv.SendApp(ToBytes("late"));
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
    }
    // A TLS 1.2 handshake record larger than the inbound record buffer fails
    // the handshake closed instead of overrunning or waiting forever.
    {
        Tls12TestServer srv;
        srv.oversize_hs_record = true;
        auto sock = NewSock();
        EXPECT_FALSE(Handshake(srv, *sock));
        EXPECT_TRUE(sock->conn.state == State::Failed);
        EXPECT_FALSE(ConnectionIsEstablished(&sock->conn));
        u8 b[16];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
    }
}

// A TLS 1.3 KeyUpdate split across handshake records is reassembled
// (RFC 8446 §5.1) and the receive keys rotate exactly once, after the last
// fragment; a requested update is still answered.
void TestTls13FragmentedKeyUpdate()
{
    VerifierScope vs;
    Srv13Opts o;
    o.use_ec = true;
    const std::vector<std::vector<u32>> kSplits = {{1}, {2}, {4}, {1, 3}};
    for (const bool requested : {false, true})
    {
        for (const auto& cuts : kSplits)
        {
            Tls13TestServer srv(o);
            auto sock = NewSock();
            EXPECT_TRUE(Handshake(srv, *sock));
            const Bytes ku = Hs(24, Bytes{static_cast<u8>(requested ? 1 : 0)});
            u32 prev = 0;
            for (const u32 cut : cuts)
            {
                Append(srv.out, srv.EncHs(&srv.app_w, Bytes(ku.begin() + prev, ku.begin() + cut)));
                prev = cut;
            }
            Append(srv.out, srv.EncHs(&srv.app_w, Bytes(ku.begin() + prev, ku.end())));
            Tls13NextTrafficSecret(srv.srv_app_secret);
            Tls13DeriveTrafficKeys(srv.srv_app_secret, &srv.app_w);
            srv.SendApp(ToBytes("after-split-ku"));
            EXPECT_TRUE(RecvAll(*sock) == ToBytes("after-split-ku"));
            EXPECT_TRUE(sock->t13.active);
            EXPECT_EQ(srv.client_key_updates, requested ? 1 : 0);
            const u8 m[5] = {'h', 'e', 'l', 'l', 'o'};
            EXPECT_EQ(TlsSocketSend(sock.get(), m, 5), 5);
            EXPECT_FALSE(srv.failed);
        }
    }
}

// BS22: a TLS 1.3 NewSessionTicket split across several handshake records is
// reassembled (RFC 8446 §5.1), not treated as a fatal protocol error.
void TestTls13FragmentedTicket()
{
    VerifierScope vs;
    Srv13Opts o;
    o.use_ec = true;
    const Bytes nst = Tls13TestServer::TicketMsg(7200u, 0x1234u, Bytes{9, 9}, Bytes(40, 0x5A), false, 0);
    // Split at every offset class: inside the 4-byte header, right after it,
    // and inside the body; then three fragments.
    const std::vector<std::vector<u32>> kSplits = {{2}, {4}, {11}, {1, 3, 20}};
    for (const auto& cuts : kSplits)
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        u32 prev = 0;
        for (const u32 cut : cuts)
        {
            Append(srv.out, srv.EncHs(&srv.app_w, Bytes(nst.begin() + prev, nst.begin() + cut)));
            prev = cut;
        }
        Append(srv.out, srv.EncHs(&srv.app_w, Bytes(nst.begin() + prev, nst.end())));
        srv.SendApp(ToBytes("after-ticket"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("after-ticket"));
        EXPECT_TRUE(sock->t13.active);
    }
    // An oversized (never-cached) ticket split across records is discarded
    // without killing the connection.
    {
        const Bytes big = Tls13TestServer::TicketMsg(7200u, 1u, Bytes{}, Bytes(3000, 0x33), false, 0);
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        Append(srv.out, srv.EncHs(&srv.app_w, Bytes(big.begin(), big.begin() + 1500)));
        Append(srv.out, srv.EncHs(&srv.app_w, Bytes(big.begin() + 1500, big.end())));
        srv.SendApp(ToBytes("after-big"));
        EXPECT_TRUE(RecvAll(*sock) == ToBytes("after-big"));
    }
    // A partial handshake message followed by application data interleaves
    // record types mid-message: fatal (RFC 8446 §5.1).
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        Append(srv.out, srv.EncHs(&srv.app_w, Bytes(nst.begin(), nst.begin() + 6)));
        srv.SendApp(ToBytes("interleaved"));
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
        EXPECT_FALSE(sock->t13.active);
    }
    // A record whose handshake message has a known non-ticket type and does
    // not fit is still fatal (only tickets may be skipped).
    {
        Tls13TestServer srv(o);
        auto sock = NewSock();
        EXPECT_TRUE(Handshake(srv, *sock));
        const u8 cert_hdr[4] = {11, 0x00, 0x10, 0x00}; // Certificate, 4096-byte body
        Append(srv.out, srv.EncHs(&srv.app_w, Bytes(cert_hdr, cert_hdr + 4)));
        u8 b[64];
        EXPECT_EQ(TlsSocketRecv(sock.get(), b, sizeof(b)), -1);
    }
}

int main()
{
    TestRfc8448KeySchedule();
    TestRfc8448Records();
    TestRfc8448Replay();
    TestParsersViaWrappers();
    TestDowngradeSentinel();
    TestLeafKeysAndSignatures();
    TestClientHelloBuilder();
    TestLoopbackHappyPaths();
    TestLoopbackShapes();
    TestPostHandshakeEdges();
    TestLoopbackNegative();
    TestTls12Fallback();
    TestSelfTests();
    TestClientStartApi();
    TestReviewFixCycle1();
    TestHrrLoopback();
    TestHrrSecp256r1();
    TestPskResumptionLoopbackAndCache();
    TestTls12SplitFlight();
    TestTls12RecvStream();
    TestTls13FragmentedTicket();
    TestTls13FragmentedKeyUpdate();
    return duetos_host_test::finish_main("tls13");
}
