// tests/host/test_tls12_ecdhe.cpp
//
// Hosted regression suite for Wave 6 Slice 2:
//   1. SEC1 compressed EC point decompression (0x02 / 0x03) for NIST P-256
//      and P-384 in `kernel/net/ec.cpp`, plus negative cases (quadratic
//      non-residue, x >= p, wrong lengths, invalid form prefixes).
//   2. Rust-backed `TlsParseServerKeyExchange` (`duetos_tls_parse_server_key_exchange`
//      in `kernel/net/tls_rust/src/lib.rs`) for valid X25519 params and
//      every malformed/truncated/trailing-byte boundary.
//   3. Full TLS 1.2 ECDHE over X25519 handshakes + bidirectional encrypted
//      application-data round-trips for:
//        * 0xC02B TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (P-256 uncompressed,
//          P-256 compressed 0x02 SPKI, and P-384 compressed 0x03 SPKI + SHA-384)
//        * 0xC02F TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (RSA PKCS#1 v1.5
//          SHA-256 0x0401, RSA PKCS#1 v1.5 SHA-384 0x0501, and RSA-PSS
//          SHA-256 0x0804)
//   4. Security rejections: forged SKE signatures, cross-suite signature
//      schemes, curve/hash mismatch, leaf key-type mismatch, missing SKE
//      before SHD under ECDHE, unexpected SKE under 0x009C, duplicate SKE,
//      out-of-order SKE, all-zero X25519 low-order server public key, and
//      RFC 8446 §4.1.3 downgrade sentinels on ECDHE ServerHello.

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
#include "net/ec.h"
#include "net/socket.h"
#include "net/tls.h"
#include "net/tls13.h"
#include "net/tls_socket.h"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

using namespace duetos;
using namespace duetos::net::tls;

// ---------------------------------------------------------------------------
// Hosted kernel stubs (mirrors test_tls13.cpp)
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
    static u64 s = 0xD1B54A32D192ED03ull;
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
// Throwaway test certificates, keys, and signers
// ---------------------------------------------------------------------------

namespace
{

// clang-format off
// RSA-1024 test cert + keypair (same throwaway test material as test_tls13.cpp).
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

// P-256 uncompressed leaf cert + private scalar + fixed test nonce.
constexpr u8 kP256CertDer[] = {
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
// Same P-256 key encoded in COMPRESSED SEC1 0x02 (even Y) form inside SPKI.
constexpr u8 kP256CertCompDer[] = {
    0x30, 0x81, 0xd4, 0x30, 0x81, 0xba, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02,
    0x04, 0x01, 0x23, 0x45, 0x67, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x22, 0x31, 0x20, 0x30, 0x1e, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x17, 0x74, 0x6c, 0x73, 0x31, 0x32, 0x2d,
    0x70, 0x32, 0x35, 0x36, 0x63, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73,
    0x2e, 0x74, 0x65, 0x73, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30,
    0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d,
    0x34, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x5a, 0x30, 0x22, 0x31, 0x20, 0x30, 0x1e, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0c, 0x17, 0x74, 0x6c, 0x73, 0x31, 0x32, 0x2d, 0x70, 0x32, 0x35, 0x36,
    0x63, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73,
    0x74, 0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    0x03, 0x22, 0x00, 0x02, 0x94, 0xf3, 0x45, 0xf3, 0xd3, 0x6d, 0xca, 0xda,
    0x73, 0x5f, 0x82, 0x0d, 0x22, 0x59, 0x6d, 0xf5, 0x64, 0xa6, 0x26, 0x82,
    0xc6, 0x29, 0xb9, 0xfa, 0x0d, 0xb9, 0x02, 0xbf, 0x8b, 0x9c, 0x72, 0x04,
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    0x03, 0x09, 0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
constexpr u8 kP256Priv[32] = {
    0x82, 0xfb, 0x38, 0x09, 0x96, 0xfb, 0xb9, 0xb7, 0x47, 0x4d, 0xfe, 0x3b,
    0x50, 0x7b, 0xed, 0x26, 0x39, 0x7e, 0x51, 0xa8, 0x06, 0x5f, 0xe5, 0x94,
    0x3f, 0x8f, 0xc1, 0x70, 0xef, 0x96, 0x3a, 0xb3};
constexpr u8 kP256NonceR[32] = {
    0x9a, 0xd0, 0x5e, 0xb8, 0x07, 0xc2, 0x4c, 0xc7, 0xf5, 0xba, 0x50, 0x4a,
    0x6f, 0x49, 0xa9, 0x9a, 0x3c, 0x43, 0xe1, 0xd0, 0xb0, 0xd9, 0x51, 0xe3,
    0xd2, 0xc9, 0xf1, 0xb5, 0xc2, 0x3a, 0x03, 0x33};
constexpr u8 kP256NonceKInv[32] = {
    0xbe, 0xff, 0xd3, 0x71, 0x94, 0x02, 0xed, 0xee, 0x7f, 0x54, 0x00, 0x0a,
    0x6d, 0x39, 0x42, 0x6b, 0x53, 0x4a, 0x56, 0x46, 0xa9, 0xcf, 0xed, 0x10,
    0x9b, 0xbb, 0xd2, 0x3f, 0x26, 0xe0, 0x17, 0x61};
constexpr u8 kP256Order[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};

// P-384 leaf cert with COMPRESSED SEC1 0x03 (odd Y) SPKI + private scalar + fixed test nonce.
constexpr u8 kP384CertCompDer[] = {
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
constexpr u8 kP384Priv[48] = {
    0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x12, 0x34};
constexpr u8 kP384NonceR[48] = {
    0x3e, 0x31, 0xe7, 0xad, 0x63, 0xe4, 0xcc, 0x0c, 0xff, 0x1f, 0xd9, 0x99,
    0xe7, 0x62, 0x98, 0xee, 0x4e, 0x82, 0xd0, 0x10, 0x01, 0xc0, 0x2e, 0xd9,
    0x09, 0x0b, 0xf1, 0x7f, 0x10, 0x66, 0x84, 0xf0, 0x09, 0x90, 0xeb, 0x49,
    0x34, 0x74, 0x46, 0xd0, 0xd4, 0xc7, 0x94, 0x02, 0x52, 0x6d, 0x3b, 0x94};
constexpr u8 kP384NonceKInv[48] = {
    0xb1, 0x5c, 0x84, 0xf1, 0x35, 0x93, 0x5c, 0xff, 0x06, 0x1c, 0x55, 0xc6,
    0x98, 0x9f, 0xb8, 0x3d, 0xc4, 0x8c, 0x12, 0xc4, 0x5f, 0x35, 0x0b, 0x6c,
    0xee, 0x8a, 0xa6, 0xc3, 0x03, 0x14, 0x99, 0x17, 0xd5, 0x87, 0x6f, 0x7b,
    0xdb, 0x51, 0x16, 0x93, 0x87, 0x6e, 0x9f, 0xc4, 0xc8, 0xe3, 0x62, 0xa2};
constexpr u8 kP384Order[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2,
    0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73};

constexpr u8 kPkcs1Sha384Prefix[] = {
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30};
// clang-format on

using Bytes = std::vector<u8>;

u32 Len(const Bytes& b)
{
    return static_cast<u32>(b.size());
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
u32 R16(const u8* p)
{
    return (static_cast<u32>(p[0]) << 8) | p[1];
}
Bytes Hs(u8 type, const Bytes& body)
{
    Bytes m;
    P8(m, type);
    P24(m, Len(body));
    Append(m, body);
    return m;
}
Bytes Rec(u8 type, const Bytes& payload)
{
    Bytes r;
    P8(r, type);
    P16(r, 0x0303);
    P16(r, Len(payload));
    Append(r, payload);
    return r;
}
Bytes Sha256(const Bytes& b)
{
    Bytes out(32);
    crypto::Sha256Hash(b.data(), Len(b), out.data());
    return out;
}
Bytes Sha384(const Bytes& b)
{
    Bytes out(48);
    crypto::Sha384Hash(b.data(), Len(b), out.data());
    return out;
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

Bytes EcdsaSignGeneric(const u8* order, const u8* priv, const u8* nonce_r, const u8* nonce_kinv, u32 width,
                       const u8* digest, u32 digest_len)
{
    crypto::BigInt n{}, r{}, d{}, kinv{}, e{}, t{}, t2{}, s{};
    crypto::BigIntFromBytesBE(&n, order, width);
    crypto::BigIntFromBytesBE(&r, nonce_r, width);
    crypto::BigIntFromBytesBE(&d, priv, width);
    crypto::BigIntFromBytesBE(&kinv, nonce_kinv, width);
    crypto::BigIntFromBytesBE(&e, digest, digest_len);
    crypto::BigIntMod(&e, e, n);
    crypto::BigIntMul(&t, r, d);
    crypto::BigIntAdd(&t2, t, e);
    crypto::BigIntMod(&t2, t2, n);
    crypto::BigIntMul(&t, kinv, t2);
    crypto::BigIntMod(&s, t, n);
    Bytes sb(width);
    crypto::BigIntToBytesBE(s, sb.data(), width);
    Bytes ri = DerInt(nonce_r, width);
    Bytes si = DerInt(sb.data(), width);
    Bytes seq;
    Append(seq, ri);
    Append(seq, si);
    Bytes out;
    P8(out, 0x30);
    P8(out, Len(seq));
    Append(out, seq);
    return out;
}

Bytes RsaPkcs1Sign(const u8* prefix, u32 prefix_len, const u8* digest, u32 digest_len)
{
    constexpr u32 kMod = sizeof(kRsaModulus);
    const u32 ps_len = kMod - 3u - prefix_len - digest_len;
    Bytes em;
    P8(em, 0x00);
    P8(em, 0x01);
    em.insert(em.end(), ps_len, 0xFF);
    P8(em, 0x00);
    Append(em, prefix, prefix_len);
    Append(em, digest, digest_len);
    crypto::BigInt n{}, d{}, m{}, s{};
    crypto::BigIntFromBytesBE(&n, kRsaModulus, kMod);
    crypto::BigIntFromBytesBE(&d, kRsaPrivExp, kMod);
    crypto::BigIntFromBytesBE(&m, em.data(), kMod);
    crypto::BigIntModExp(&s, m, d, n);
    Bytes sig(kMod);
    crypto::BigIntToBytesBE(s, sig.data(), kMod);
    return sig;
}

Bytes Mgf1Sha256(const u8* seed, u32 seed_len, u32 out_len)
{
    Bytes out;
    for (u32 counter = 0; out.size() < out_len; ++counter)
    {
        Bytes in(seed, seed + seed_len);
        P8(in, counter >> 24);
        P8(in, counter >> 16);
        P8(in, counter >> 8);
        P8(in, counter);
        Append(out, Sha256(in));
    }
    out.resize(out_len);
    return out;
}

Bytes RsaPssSha256Sign(const u8 mhash[32])
{
    constexpr u32 kEmLen = sizeof(kRsaModulus);
    constexpr u32 kHLen = 32;
    u8 salt[32];
    for (u32 i = 0; i < 32; ++i)
        salt[i] = static_cast<u8>(0xB0 + i);
    Bytes mprime(8, 0);
    Append(mprime, mhash, 32);
    Append(mprime, salt, 32);
    Bytes h = Sha256(mprime);
    Bytes db(kEmLen - kHLen - 1, 0);
    db[db.size() - 33] = 0x01;
    std::memcpy(db.data() + db.size() - 32, salt, 32);
    Bytes mask = Mgf1Sha256(h.data(), kHLen, Len(db));
    for (size_t i = 0; i < db.size(); ++i)
        db[i] = static_cast<u8>(db[i] ^ mask[i]);
    db[0] = static_cast<u8>(db[0] & 0x7F);
    Bytes em = db;
    Append(em, h);
    P8(em, 0xBC);
    crypto::BigInt n{}, d{}, m{}, s{};
    crypto::BigIntFromBytesBE(&n, kRsaModulus, kEmLen);
    crypto::BigIntFromBytesBE(&d, kRsaPrivExp, kEmLen);
    crypto::BigIntFromBytesBE(&m, em.data(), kEmLen);
    crypto::BigIntModExp(&s, m, d, n);
    Bytes sig(kEmLen);
    crypto::BigIntToBytesBE(s, sig.data(), kEmLen);
    return sig;
}

// ===========================================================================
// 1. Compressed SEC1 EC Point Decompression (P-256 and P-384)
// ===========================================================================

void TestCompressedEcDecompression()
{
    using namespace duetos::net::ec;

    // P-256 KAT (uncompressed Y ends in 0xb7 -> odd -> 0x03).
    static constexpr u8 k256Pub[65] = {0x04, 0x98, 0x10, 0x79, 0xe5, 0xae, 0x83, 0x18, 0xfa, 0x0f, 0xf6, 0xea, 0x4d,
                                       0xb3, 0xd5, 0xea, 0x7a, 0xc1, 0xf4, 0x81, 0xa8, 0x39, 0x34, 0x0a, 0x91, 0x54,
                                       0x7d, 0xe1, 0x85, 0x69, 0x6b, 0x5c, 0x58, 0xb0, 0x1e, 0x07, 0xad, 0xb4, 0x2a,
                                       0x45, 0x54, 0x13, 0xfd, 0x66, 0xb7, 0x2b, 0xd7, 0xc6, 0x00, 0x89, 0xe1, 0xad,
                                       0xa5, 0xa2, 0x04, 0x3a, 0x61, 0xde, 0xf5, 0x91, 0xf9, 0xef, 0x0e, 0x13, 0xb7};
    static constexpr u8 k256Hash[32] = {0xe8, 0xed, 0x26, 0x26, 0xda, 0xcb, 0x42, 0x89, 0xfc, 0xbb, 0x43,
                                        0x3c, 0x6a, 0xf9, 0xc0, 0xa5, 0x24, 0x2c, 0x01, 0x19, 0x2a, 0x9e,
                                        0x2f, 0xdd, 0x42, 0x7b, 0x1a, 0x3c, 0xef, 0xdc, 0x60, 0x8c};
    static constexpr u8 k256R[32] = {0x6d, 0xa2, 0x79, 0xad, 0x0f, 0x49, 0x0c, 0x1c, 0xdc, 0x97, 0x27,
                                     0x86, 0xda, 0x34, 0x6b, 0xa1, 0x3b, 0x05, 0x50, 0x5d, 0x19, 0x98,
                                     0x99, 0x6b, 0xcd, 0x81, 0xc8, 0x5e, 0x0b, 0x17, 0xd0, 0x16};
    static constexpr u8 k256S[32] = {0xb9, 0xc9, 0xe2, 0xd8, 0xfc, 0xd1, 0xa4, 0xd8, 0x67, 0x6b, 0x5f,
                                     0xce, 0x00, 0x16, 0xc4, 0x8b, 0xc4, 0xa4, 0xd5, 0xb3, 0xae, 0x7f,
                                     0x32, 0x33, 0x2c, 0x53, 0xfc, 0xa7, 0x17, 0xc3, 0xe7, 0xc3};

    // P-384 KAT (uncompressed Y ends in 0x6d -> odd -> 0x03).
    static constexpr u8 k384Pub[97] = {
        0x04, 0xda, 0x36, 0xe2, 0xa5, 0xbf, 0x31, 0xfb, 0x71, 0x4c, 0xdb, 0x59, 0x9d, 0x5a, 0xc4, 0xec, 0xd3,
        0x9d, 0x19, 0xa6, 0x27, 0x2d, 0x50, 0x70, 0x2a, 0x6d, 0xfa, 0x52, 0xe3, 0xf8, 0x85, 0xac, 0x8d, 0xcc,
        0xf0, 0x16, 0xdd, 0x87, 0xdf, 0x6c, 0xc8, 0x51, 0x7e, 0x4c, 0x47, 0xb6, 0xdd, 0xe1, 0xf3, 0x60, 0xf7,
        0x17, 0x8e, 0x02, 0x15, 0xc5, 0x5e, 0x64, 0x7a, 0x55, 0x54, 0x8e, 0xd0, 0xe4, 0xd6, 0x11, 0x0f, 0xe8,
        0x9f, 0x97, 0x8c, 0x0a, 0xc4, 0x1e, 0x69, 0xa0, 0x08, 0x81, 0x1f, 0x07, 0xbc, 0x77, 0x27, 0x80, 0x2c,
        0xd8, 0x98, 0x6f, 0xa8, 0x3a, 0xf6, 0x58, 0x62, 0x6e, 0x7a, 0x39, 0x6d};
    static constexpr u8 k384Hash[48] = {0xc9, 0x31, 0xb3, 0x87, 0x96, 0xb7, 0xeb, 0x35, 0x21, 0x1f, 0x65, 0x15,
                                        0x81, 0x5c, 0x74, 0x3a, 0xc5, 0x5e, 0x1d, 0x15, 0xea, 0xca, 0x72, 0xa6,
                                        0x3a, 0xc8, 0x2a, 0x41, 0x9e, 0x3d, 0x2d, 0xf0, 0x14, 0xf2, 0xcb, 0xbb,
                                        0x64, 0x7f, 0xba, 0xa9, 0x4d, 0xc0, 0x19, 0x3e, 0x4c, 0x8a, 0x48, 0x08};
    static constexpr u8 k384R[48] = {0xac, 0xd8, 0xb0, 0xf6, 0xbf, 0xda, 0x0a, 0xcf, 0x31, 0xbd, 0x67, 0x13,
                                     0x07, 0xbf, 0xa4, 0x92, 0x1d, 0x7b, 0x17, 0x36, 0xbe, 0xf9, 0x77, 0xa7,
                                     0x4d, 0x07, 0x0d, 0xce, 0x0e, 0x75, 0x58, 0xcb, 0xfd, 0xef, 0x36, 0x9b,
                                     0x45, 0x42, 0xec, 0x2a, 0x44, 0xd7, 0xbd, 0xff, 0xc8, 0xe9, 0x67, 0x76};
    static constexpr u8 k384S[48] = {0x2b, 0xad, 0xcb, 0x19, 0xc4, 0x0c, 0x96, 0xfc, 0x11, 0xb5, 0x20, 0x51,
                                     0xae, 0xdf, 0x85, 0x01, 0xa1, 0x29, 0x31, 0x0c, 0x3d, 0x88, 0x7f, 0x79,
                                     0x4f, 0xf8, 0x9c, 0x9f, 0x9b, 0x9c, 0xb4, 0xd5, 0x91, 0x37, 0x79, 0xf7,
                                     0x25, 0x08, 0xf0, 0x98, 0x04, 0xa6, 0x22, 0x3a, 0x27, 0xbc, 0x45, 0x2b};

    Curve c256{}, c384{};
    EXPECT_TRUE(GetCurve(CurveId::P256, &c256));
    EXPECT_TRUE(GetCurve(CurveId::P384, &c384));

    // P-256: 0x04, 0x03 (matches KAT), 0x02 (even Y = p - y).
    Point q256{}, q256_03{}, q256_02{};
    EXPECT_TRUE(ParsePublicKey(c256, k256Pub, sizeof(k256Pub), &q256));
    u8 comp256[33];
    comp256[0] = 0x03;
    std::memcpy(comp256 + 1, k256Pub + 1, 32);
    EXPECT_TRUE(ParsePublicKey(c256, comp256, sizeof(comp256), &q256_03));
    EXPECT_EQ(crypto::BigIntCompare(q256_03.x, q256.x), 0);
    EXPECT_EQ(crypto::BigIntCompare(q256_03.y, q256.y), 0);
    EXPECT_TRUE(EcdsaVerify(c256, q256_03, k256Hash, sizeof(k256Hash), k256R, sizeof(k256R), k256S, sizeof(k256S)));

    comp256[0] = 0x02;
    EXPECT_TRUE(ParsePublicKey(c256, comp256, sizeof(comp256), &q256_02));
    crypto::BigInt neg_y256{};
    crypto::BigIntSub(&neg_y256, c256.p, q256.y);
    EXPECT_EQ(crypto::BigIntCompare(q256_02.x, q256.x), 0);
    EXPECT_EQ(crypto::BigIntCompare(q256_02.y, neg_y256), 0);
    EXPECT_EQ(q256_02.y.limbs[0] & 1u, 0u);
    // -Q must NOT verify Q's signature!
    EXPECT_FALSE(EcdsaVerify(c256, q256_02, k256Hash, sizeof(k256Hash), k256R, sizeof(k256R), k256S, sizeof(k256S)));

    // P-384: 0x04, 0x03 (matches KAT), 0x02 (even Y = p - y).
    Point q384{}, q384_03{}, q384_02{};
    EXPECT_TRUE(ParsePublicKey(c384, k384Pub, sizeof(k384Pub), &q384));
    u8 comp384[49];
    comp384[0] = 0x03;
    std::memcpy(comp384 + 1, k384Pub + 1, 48);
    EXPECT_TRUE(ParsePublicKey(c384, comp384, sizeof(comp384), &q384_03));
    EXPECT_EQ(crypto::BigIntCompare(q384_03.x, q384.x), 0);
    EXPECT_EQ(crypto::BigIntCompare(q384_03.y, q384.y), 0);
    EXPECT_TRUE(EcdsaVerify(c384, q384_03, k384Hash, sizeof(k384Hash), k384R, sizeof(k384R), k384S, sizeof(k384S)));

    comp384[0] = 0x02;
    EXPECT_TRUE(ParsePublicKey(c384, comp384, sizeof(comp384), &q384_02));
    crypto::BigInt neg_y384{};
    crypto::BigIntSub(&neg_y384, c384.p, q384.y);
    EXPECT_EQ(crypto::BigIntCompare(q384_02.x, q384.x), 0);
    EXPECT_EQ(crypto::BigIntCompare(q384_02.y, neg_y384), 0);
    EXPECT_EQ(q384_02.y.limbs[0] & 1u, 0u);

    // Negative cases: non-residue x = 1 on both P-256 and P-384.
    Point junk{};
    u8 nonres256[33] = {};
    nonres256[0] = 0x02;
    nonres256[32] = 0x01;
    EXPECT_FALSE(ParsePublicKey(c256, nonres256, sizeof(nonres256), &junk));
    nonres256[0] = 0x03;
    EXPECT_FALSE(ParsePublicKey(c256, nonres256, sizeof(nonres256), &junk));

    u8 nonres384[49] = {};
    nonres384[0] = 0x02;
    nonres384[48] = 0x01;
    EXPECT_FALSE(ParsePublicKey(c384, nonres384, sizeof(nonres384), &junk));

    // x >= p (x == p and x == 2^256 - 1).
    u8 x_ge_p256[33];
    x_ge_p256[0] = 0x02;
    crypto::BigIntToBytesBE(c256.p, x_ge_p256 + 1, 32);
    EXPECT_FALSE(ParsePublicKey(c256, x_ge_p256, sizeof(x_ge_p256), &junk));
    std::memset(x_ge_p256 + 1, 0xFF, 32);
    EXPECT_FALSE(ParsePublicKey(c256, x_ge_p256, sizeof(x_ge_p256), &junk));

    u8 x_ge_p384[49];
    x_ge_p384[0] = 0x03;
    crypto::BigIntToBytesBE(c384.p, x_ge_p384 + 1, 48);
    EXPECT_FALSE(ParsePublicKey(c384, x_ge_p384, sizeof(x_ge_p384), &junk));

    // Wrong lengths & bad prefixes.
    EXPECT_FALSE(ParsePublicKey(c256, nullptr, 33, &junk));
    EXPECT_FALSE(ParsePublicKey(c256, comp256, 33, nullptr));
    EXPECT_FALSE(ParsePublicKey(c256, comp256, 0, &junk));
    EXPECT_FALSE(ParsePublicKey(c256, comp256, 32, &junk));
    EXPECT_FALSE(ParsePublicKey(c256, k256Pub, 33, &junk)); // 0x04 with compressed len
    u8 bad_buf[97] = {};
    std::memcpy(bad_buf + 1, k256Pub + 1, 32);
    bad_buf[0] = 0x02;
    EXPECT_FALSE(ParsePublicKey(c256, bad_buf, 34, &junk));
    EXPECT_FALSE(ParsePublicKey(c256, bad_buf, 65, &junk));
    const u8 bad_pfx[] = {0x00, 0x01, 0x05, 0x06, 0x07, 0xFF};
    for (u8 p : bad_pfx)
    {
        bad_buf[0] = p;
        EXPECT_FALSE(ParsePublicKey(c256, bad_buf, 33, &junk));
        EXPECT_FALSE(ParsePublicKey(c256, bad_buf, 65, &junk));
        EXPECT_FALSE(ParsePublicKey(c384, bad_buf, 49, &junk));
        EXPECT_FALSE(ParsePublicKey(c384, bad_buf, 97, &junk));
    }

    // Kernel boot self-test must pass with zero failure probes.
    const u32 before = g_selftest_probe_fails.load();
    EcSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(), before);
}

// ===========================================================================
// 2. TlsParseServerKeyExchange + ClientHello builder
// ===========================================================================

Bytes BuildSkeRaw(u8 curve_type, u16 named_curve, const Bytes& pubkey, u16 sig_scheme, const Bytes& sig)
{
    Bytes b;
    P8(b, curve_type);
    P16(b, named_curve);
    P8(b, Len(pubkey));
    Append(b, pubkey);
    P16(b, sig_scheme);
    P16(b, Len(sig));
    Append(b, sig);
    return b;
}

void TestSkeParserAndClientHello()
{
    Bytes pk(32);
    for (u32 i = 0; i < 32; ++i)
        pk[i] = static_cast<u8>(0x40 + i);
    Bytes sig = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};
    Bytes good = BuildSkeRaw(3, 0x001D, pk, kSigSchemeEcdsaSecp256r1Sha256, sig);

    ServerKeyExchangeView ske{};
    EXPECT_TRUE(TlsParseServerKeyExchange(good.data(), Len(good), &ske));
    EXPECT_EQ(ske.named_curve, 0x001Du);
    EXPECT_EQ(ske.sig_scheme, kSigSchemeEcdsaSecp256r1Sha256);
    EXPECT_EQ(ske.params_len, 36u);
    EXPECT_EQ(ske.sig_len, Len(sig));
    EXPECT_EQ(std::memcmp(ske.server_pubkey, pk.data(), 32), 0);
    EXPECT_EQ(ske.signature, good.data() + 40);

    // Every truncated prefix fails.
    for (u32 n = 0; n < Len(good); ++n)
        EXPECT_FALSE(TlsParseServerKeyExchange(good.data(), n, &ske));
    // Trailing garbage fails.
    Bytes trailing = good;
    trailing.push_back(0x00);
    EXPECT_FALSE(TlsParseServerKeyExchange(trailing.data(), Len(trailing), &ske));
    // Bad curve_type / named_curve / pubkey len / zero sig_len / nulls.
    EXPECT_FALSE(TlsParseServerKeyExchange(BuildSkeRaw(1, 0x001D, pk, 0x0403, sig).data(), Len(good), &ske));
    EXPECT_FALSE(TlsParseServerKeyExchange(BuildSkeRaw(2, 0x001D, pk, 0x0403, sig).data(), Len(good), &ske));
    EXPECT_FALSE(TlsParseServerKeyExchange(BuildSkeRaw(3, 0x0017, pk, 0x0403, sig).data(), Len(good), &ske));
    EXPECT_FALSE(TlsParseServerKeyExchange(BuildSkeRaw(3, 0x0018, pk, 0x0403, sig).data(), Len(good), &ske));
    Bytes short_pk(31, 0x11);
    Bytes bad_pk = BuildSkeRaw(3, 0x001D, short_pk, 0x0403, sig);
    EXPECT_FALSE(TlsParseServerKeyExchange(bad_pk.data(), Len(bad_pk), &ske));
    Bytes zero_sig = BuildSkeRaw(3, 0x001D, pk, 0x0403, {});
    EXPECT_FALSE(TlsParseServerKeyExchange(zero_sig.data(), Len(zero_sig), &ske));
    EXPECT_FALSE(TlsParseServerKeyExchange(nullptr, Len(good), &ske));
    EXPECT_FALSE(TlsParseServerKeyExchange(good.data(), Len(good), nullptr));

    // Direct TLS 1.2 ClientHello builder checks.
    u8 cr[kClientRandomBytes] = {};
    u8 buf[400];
    const u32 n0 = TlsBuildClientHelloBody(cr, buf, sizeof(buf));
    EXPECT_EQ(n0, 79u);
    EXPECT_EQ(R16(buf + 35), 6u);
    EXPECT_EQ(R16(buf + 37), kCipherTlsEcdheEcdsaAes128GcmSha256);
    EXPECT_EQ(R16(buf + 39), kCipherTlsEcdheRsaAes128GcmSha256);
    EXPECT_EQ(R16(buf + 41), kCipherTlsRsaAes128GcmSha256);
    const u32 n1 = TlsBuildClientHelloBodyWithSni(cr, "ecdhe.duetos.test", buf, sizeof(buf));
    EXPECT_EQ(n1, 79u + 9u + 17u);
    EXPECT_EQ(TlsBuildClientHelloBodyWithSni(cr, "ecdhe.duetos.test", buf, n1 - 1), 0u);
}

// ===========================================================================
// 3 & 4. Synthetic TLS 1.2 ECDHE server + end-to-end & security tests
// ===========================================================================

enum class ServerKeyKind : u8
{
    EcP256,
    EcP256Compressed,
    EcP384Compressed,
    Rsa1024,
};

struct Srv12Opts
{
    u16 cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
    ServerKeyKind cert_kind = ServerKeyKind::EcP256;
    u16 sig_scheme = kSigSchemeEcdsaSecp256r1Sha256;
    bool tamper_ske_sig = false;
    bool omit_ske = false;
    bool duplicate_ske = false;
    bool ske_before_cert = false;
    bool force_ske_under_rsa = false;
    bool zero_server_x25519 = false;
    bool downgrade_sentinel = false;
    bool sentinel_tls11 = false;
    bool fragment_sh = false;
    bool split_records = false;
    // secp256r1 ECDHE: the server answers with named_curve 0x0017 and a 65-byte uncompressed point.
    bool use_p256 = false;
    bool p256_compressed_point = false; // 33-byte 0x02 point under named_curve 0x0017 (must be rejected)
    bool p256_sign_36_only = false;     // sign only the first 36 bytes of the 69-byte params (must be rejected)
    bool p256_off_curve = false;        // valid-length 0x04 point that is not on the curve (must be rejected)
};

struct EcdheTestServer
{
    Srv12Opts o;
    Transcript tr{};
    u8 client_random[32] = {};
    u8 server_random[32] = {};
    u8 server_priv[32] = {};
    u8 server_pub[32] = {};
    u8 server_p256_priv[32] = {};
    u8 server_p256_pub[65] = {};
    bool saw_p256_cke = false;
    u8 master_secret[48] = {};
    u8 client_key[16] = {};
    u8 server_key[16] = {};
    u8 client_iv[4] = {};
    u8 server_iv[4] = {};
    u64 client_seq = 0;
    u64 server_seq = 0;
    Bytes out;
    size_t consumed = 0;
    int writes = 0;
    int stage = 0;
    bool failed = false;

    explicit EcdheTestServer(Srv12Opts opts = {}) : o(opts)
    {
        for (u32 i = 0; i < 32; ++i)
        {
            server_priv[i] = static_cast<u8>(0x61 + i);
            server_random[i] = static_cast<u8>(0x90 + i);
        }
        if (o.downgrade_sentinel)
        {
            const u8 sent[8] = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, static_cast<u8>(o.sentinel_tls11 ? 0 : 1)};
            std::memcpy(server_random + 24, sent, 8);
        }
        crypto::X25519Base(server_pub, server_priv);
        for (u32 i = 0; i < 32; ++i)
            server_p256_priv[i] = static_cast<u8>(0x11 + 3 * i);
        crypto::P256PublicKey(server_p256_priv, server_p256_pub);
    }

    Bytes SignSkeParams(const Bytes& params) const
    {
        Bytes msg;
        Append(msg, client_random, 32);
        Append(msg, server_random, 32);
        Append(msg, params);
        switch (o.sig_scheme)
        {
        case kSigSchemeEcdsaSecp256r1Sha256:
        {
            Bytes d = Sha256(msg);
            return EcdsaSignGeneric(kP256Order, kP256Priv, kP256NonceR, kP256NonceKInv, 32, d.data(), 32);
        }
        case kSigSchemeEcdsaSecp384r1Sha384:
        {
            Bytes d = Sha384(msg);
            return EcdsaSignGeneric(kP384Order, kP384Priv, kP384NonceR, kP384NonceKInv, 48, d.data(), 48);
        }
        case kSigSchemeRsaPkcs1Sha256:
        {
            Bytes d = Sha256(msg);
            return RsaPkcs1Sign(crypto::kPkcs1Sha256DigestPrefix, crypto::kPkcs1Sha256DigestPrefixLen, d.data(), 32);
        }
        case kSigSchemeRsaPkcs1Sha384:
        {
            Bytes d = Sha384(msg);
            return RsaPkcs1Sign(kPkcs1Sha384Prefix, sizeof(kPkcs1Sha384Prefix), d.data(), 48);
        }
        case kSigSchemeRsaPssRsaeSha256:
        {
            Bytes d = Sha256(msg);
            return RsaPssSha256Sign(d.data());
        }
        default:
            return {0xAA, 0xBB, 0xCC, 0xDD};
        }
    }

    i64 Write(const u8* buf, u32 len)
    {
        ++writes;
        if (failed)
            return -1;
        if (stage == 0)
            return HandleClientHello(buf, len) ? static_cast<i64>(len) : -1;
        if (stage == 1)
            return HandleClientFlight2(buf, len) ? static_cast<i64>(len) : -1;
        return -1;
    }

    i64 Read(u8* buf, u32 len)
    {
        const size_t avail = out.size() - consumed;
        if (avail == 0)
            return 0;
        const u32 n = len < avail ? len : static_cast<u32>(avail);
        std::memcpy(buf, out.data() + consumed, n);
        consumed += n;
        return n;
    }

    bool HandleClientHello(const u8* buf, u32 len)
    {
        stage = 1;
        RecordView rv{};
        if (!TlsPeekRecord(buf, len, &rv) || rv.type != kContentHandshake)
            return false;
        HandshakeView hv{};
        if (!TlsPeekHandshake(rv.payload, rv.length, &hv) || hv.type != kHandshakeClientHello || hv.length < 34)
            return false;
        std::memcpy(client_random, hv.body + 2, 32);
        TranscriptInit(&tr);
        TranscriptUpdate(&tr, rv.payload, rv.length);

        // ServerHello
        Bytes sh_body;
        P16(sh_body, 0x0303);
        Append(sh_body, server_random, 32);
        P8(sh_body, 0);
        P16(sh_body, o.cipher);
        P8(sh_body, 0);
        const Bytes sh_msg = Hs(kHandshakeServerHello, sh_body);

        // Certificate
        const u8* der = nullptr;
        u32 der_len = 0;
        switch (o.cert_kind)
        {
        case ServerKeyKind::EcP256:
            der = kP256CertDer;
            der_len = sizeof(kP256CertDer);
            break;
        case ServerKeyKind::EcP256Compressed:
            der = kP256CertCompDer;
            der_len = sizeof(kP256CertCompDer);
            break;
        case ServerKeyKind::EcP384Compressed:
            der = kP384CertCompDer;
            der_len = sizeof(kP384CertCompDer);
            break;
        case ServerKeyKind::Rsa1024:
            der = kRsaCertDer;
            der_len = sizeof(kRsaCertDer);
            break;
        }
        Bytes cert_body;
        P24(cert_body, der_len + 3);
        P24(cert_body, der_len);
        Append(cert_body, der, der_len);
        const Bytes cert_msg = Hs(kHandshakeCertificate, cert_body);

        // ServerKeyExchange
        Bytes ske_msg;
        if ((IsEcdheCipher(o.cipher) && !o.omit_ske) || o.force_ske_under_rsa)
        {
            Bytes params;
            P8(params, 3); // named_curve
            if (o.use_p256)
            {
                P16(params, 0x0017);
                if (o.p256_compressed_point)
                {
                    P8(params, 33);
                    P8(params, 0x02);
                    params.insert(params.end(), 32, 0x55);
                }
                else
                {
                    u8 pt[65];
                    std::memcpy(pt, server_p256_pub, 65);
                    if (o.p256_off_curve)
                        pt[64] ^= 0x01;
                    P8(params, 65);
                    Append(params, pt, 65);
                }
            }
            else
            {
                P16(params, 0x001D);
                P8(params, 32);
                if (o.zero_server_x25519)
                    params.insert(params.end(), 32, 0x00);
                else
                    Append(params, server_pub, 32);
            }

            Bytes sig =
                o.p256_sign_36_only ? SignSkeParams(Bytes(params.begin(), params.begin() + 36)) : SignSkeParams(params);
            if (o.tamper_ske_sig && !sig.empty())
                sig[sig.size() / 2] ^= 0x01;

            Bytes ske_body = params;
            P16(ske_body, o.sig_scheme);
            P16(ske_body, Len(sig));
            Append(ske_body, sig);
            ske_msg = Hs(kHandshakeServerKeyExchange, ske_body);
        }

        const Bytes shd_msg = Hs(kHandshakeServerHelloDone, {});

        std::vector<Bytes> msgs;
        msgs.push_back(sh_msg);
        if (o.ske_before_cert && !ske_msg.empty())
        {
            msgs.push_back(ske_msg);
            msgs.push_back(cert_msg);
        }
        else
        {
            msgs.push_back(cert_msg);
            if (!ske_msg.empty())
                msgs.push_back(ske_msg);
            if (o.duplicate_ske && !ske_msg.empty())
                msgs.push_back(ske_msg);
        }
        msgs.push_back(shd_msg);

        for (const Bytes& m : msgs)
            TranscriptUpdate(&tr, m.data(), Len(m));

        out.clear();
        consumed = 0;
        if (o.fragment_sh)
        {
            Append(out, Rec(kContentHandshake, Bytes(sh_msg.begin(), sh_msg.begin() + 12)));
            Append(out, Rec(kContentHandshake, Bytes(sh_msg.begin() + 12, sh_msg.end())));
            for (size_t i = 1; i < msgs.size(); ++i)
                Append(out, Rec(kContentHandshake, msgs[i]));
        }
        else if (o.split_records)
        {
            for (const Bytes& m : msgs)
                Append(out, Rec(kContentHandshake, m));
        }
        else
        {
            Bytes flight;
            for (const Bytes& m : msgs)
                Append(flight, m);
            Append(out, Rec(kContentHandshake, flight));
        }
        return true;
    }

    bool HandleClientFlight2(const u8* buf, u32 len)
    {
        stage = 2;
        RecordView cke_rv{};
        if (!TlsPeekRecord(buf, len, &cke_rv) || cke_rv.type != kContentHandshake)
            return false;
        HandshakeView cke_hv{};
        if (!TlsPeekHandshake(cke_rv.payload, cke_rv.length, &cke_hv) || cke_hv.type != kHandshakeClientKeyExchange)
            return false;
        u8 shared_pms[32];
        if (o.use_p256)
        {
            // RFC 8422 §5.7: ClientKeyExchange = 1-byte length (65) || uncompressed point.
            if (cke_hv.length != 66 || cke_hv.body[0] != 65 || cke_hv.body[1] != 0x04)
                return false;
            saw_p256_cke = true;
            if (!crypto::P256Ecdh(server_p256_priv, cke_hv.body + 1, shared_pms))
                return false;
        }
        else
        {
            if (cke_hv.length != 33 || cke_hv.body[0] != 32)
                return false;
            crypto::X25519(shared_pms, server_priv, cke_hv.body + 1);
        }
        TranscriptUpdate(&tr, cke_rv.payload, cke_rv.length);
        TlsMasterSecretEx(shared_pms, 32, client_random, server_random, master_secret);
        u8 kb[kKeyBlockBytes];
        TlsKeyBlock(master_secret, server_random, client_random, kb);
        std::memcpy(client_key, kb + 0, 16);
        std::memcpy(server_key, kb + 16, 16);
        std::memcpy(client_iv, kb + 32, 4);
        std::memcpy(server_iv, kb + 36, 4);

        const u32 cke_total = 5u + cke_rv.length;
        RecordView ccs_rv{};
        if (!TlsPeekRecord(buf + cke_total, len - cke_total, &ccs_rv) || ccs_rv.type != kContentChangeCipherSpec ||
            ccs_rv.length != 1 || ccs_rv.payload[0] != 0x01)
            return false;
        const u32 ccs_total = 5u + ccs_rv.length;
        const u8* fin_rec = buf + cke_total + ccs_total;
        const u32 fin_len = len - cke_total - ccs_total;
        u8 cfin_pt[64];
        u32 cfin_len = 0;
        u8 ctype = 0;
        if (!TlsDecryptRecord(client_key, client_iv, client_seq, fin_rec, fin_len, cfin_pt, sizeof(cfin_pt), &cfin_len,
                              &ctype))
            return false;
        if (ctype != kContentHandshake || cfin_len != 16 || cfin_pt[0] != kHandshakeFinished)
            return false;
        u8 th[32];
        TranscriptSnapshot(&tr, th);
        u8 want_vd[kVerifyDataBytes];
        TlsFinishedVerifyData(master_secret, th, /*is_client=*/true, want_vd);
        if (std::memcmp(cfin_pt + 4, want_vd, kVerifyDataBytes) != 0)
            return false;
        ++client_seq;
        TranscriptUpdate(&tr, cfin_pt, cfin_len);

        // Reply: server CCS + encrypted Finished.
        out.clear();
        consumed = 0;
        const u8 ccs[1] = {0x01};
        u8 rec[128];
        const u32 r1 = TlsWrapRecord(kContentChangeCipherSpec, ccs, 1, rec, sizeof(rec));
        Append(out, rec, r1);
        const u32 r2 = TlsBuildEncryptedFinished(master_secret, tr, server_key, server_iv, server_seq++,
                                                 /*is_client=*/false, rec, sizeof(rec));
        Append(out, rec, r2);
        return true;
    }

    static i64 TrRead(void* ctx, u8* buf, u32 len) { return static_cast<EcdheTestServer*>(ctx)->Read(buf, len); }
    static i64 TrWrite(void* ctx, const u8* buf, u32 len)
    {
        return static_cast<EcdheTestServer*>(ctx)->Write(buf, len);
    }
};

bool AcceptAnyVerifier(const u8*, u32, const u8* const*, const u32*, u32, const char*, void*)
{
    return true;
}

struct VerifierGuard
{
    VerifierGuard() { TlsSocketSetVerifier(AcceptAnyVerifier, nullptr); }
    ~VerifierGuard() { TlsSocketSetVerifier(nullptr, nullptr); }
};

bool DriveHandshake(EcdheTestServer& srv, TlsSocketState& sock, const char* host = "ecdhe.duetos.test",
                    bool seed_p256 = true)
{
    TlsTransport tr{&EcdheTestServer::TrRead, &EcdheTestServer::TrWrite, &srv};
    u8 cr[32], pms[48], xpriv[32], sid[32], p256priv[32];
    for (u32 i = 0; i < 32; ++i)
    {
        cr[i] = static_cast<u8>(0x10 + i);
        xpriv[i] = static_cast<u8>(0x20 + i);
        sid[i] = static_cast<u8>(0x30 + i);
        p256priv[i] = static_cast<u8>(0x71 + i);
    }
    pms[0] = 0x03;
    pms[1] = 0x03;
    for (u32 i = 2; i < 48; ++i)
        pms[i] = static_cast<u8>(0x40 + i);
    return TlsSocketHandshakeWithKeysP256(&sock, tr, host, cr, pms, xpriv, sid, seed_p256 ? p256priv : nullptr);
}

void VerifyBidirectionalAppData(EcdheTestServer& srv, TlsSocketState& sock)
{
    // Ephemeral X25519 private key must be wiped after handshake.
    u8 zeros[32] = {};
    EXPECT_EQ(std::memcmp(sock.conn.client_x25519_priv, zeros, 32), 0);
    EXPECT_FALSE(sock.conn.client_x25519_priv_set);
    // The unused / spent P-256 ephemeral must not survive the handshake either (x25519 server: wiped at SKE;
    // secp256r1 server: wiped after the premaster).
    EXPECT_EQ(std::memcmp(sock.conn.client_p256_priv, zeros, 32), 0);
    EXPECT_FALSE(sock.conn.client_p256_priv_set);

    // Client -> Server encrypted app record.
    const u8 c2s[] = "GET /ecdhe-pfs HTTP/1.1\r\n\r\n";
    u8 wire[256];
    const u32 c2s_n = ConnectionEncryptApp(&sock.conn, c2s, sizeof(c2s) - 1, wire, sizeof(wire));
    EXPECT_TRUE(c2s_n > 0u);
    u8 pt[256];
    u32 pt_len = 0;
    u8 ctype = 0;
    EXPECT_TRUE(TlsDecryptRecord(srv.client_key, srv.client_iv, srv.client_seq++, wire, c2s_n, pt, sizeof(pt), &pt_len,
                                 &ctype));
    EXPECT_EQ(ctype, kContentApplicationData);
    EXPECT_EQ(pt_len, sizeof(c2s) - 1);
    EXPECT_EQ(std::memcmp(pt, c2s, pt_len), 0);

    // Server -> Client encrypted app record.
    const u8 s2c[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
    const u32 s2c_n = TlsEncryptRecord(srv.server_key, srv.server_iv, srv.server_seq++, kContentApplicationData, s2c,
                                       sizeof(s2c) - 1, wire, sizeof(wire));
    EXPECT_TRUE(s2c_n > 0u);
    EXPECT_TRUE(ConnectionDecryptApp(&sock.conn, wire, s2c_n, pt, sizeof(pt), &pt_len));
    EXPECT_EQ(pt_len, sizeof(s2c) - 1);
    EXPECT_EQ(std::memcmp(pt, s2c, pt_len), 0);

    TlsSocketClose(&sock);
}

void TestEcdheHappyPaths()
{
    VerifierGuard vg;

    // 1. 0xC02B ECDHE-ECDSA with uncompressed P-256 leaf + SHA-256 (0x0403).
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP256;
        o.sig_scheme = kSigSchemeEcdsaSecp256r1Sha256;
        EcdheTestServer srv(o);
        auto sock = std::make_unique<TlsSocketState>();
        EXPECT_TRUE(DriveHandshake(srv, *sock));
        EXPECT_EQ(sock->version, kVersionTls12);
        EXPECT_EQ(sock->conn.negotiated_cipher, kCipherTlsEcdheEcdsaAes128GcmSha256);
        VerifyBidirectionalAppData(srv, *sock);
    }

    // 2. 0xC02B ECDHE-ECDSA with COMPRESSED 0x02 P-256 leaf + split records.
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP256Compressed;
        o.sig_scheme = kSigSchemeEcdsaSecp256r1Sha256;
        o.split_records = true;
        EcdheTestServer srv(o);
        auto sock = std::make_unique<TlsSocketState>();
        EXPECT_TRUE(DriveHandshake(srv, *sock));
        EXPECT_EQ(sock->version, kVersionTls12);
        EXPECT_EQ(sock->conn.negotiated_cipher, kCipherTlsEcdheEcdsaAes128GcmSha256);
        VerifyBidirectionalAppData(srv, *sock);
    }

    // 3. 0xC02B ECDHE-ECDSA with COMPRESSED 0x03 P-384 leaf + SHA-384 (0x0503).
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP384Compressed;
        o.sig_scheme = kSigSchemeEcdsaSecp384r1Sha384;
        EcdheTestServer srv(o);
        auto sock = std::make_unique<TlsSocketState>();
        EXPECT_TRUE(DriveHandshake(srv, *sock));
        EXPECT_EQ(sock->version, kVersionTls12);
        EXPECT_EQ(sock->conn.negotiated_cipher, kCipherTlsEcdheEcdsaAes128GcmSha256);
        VerifyBidirectionalAppData(srv, *sock);
    }

    // 4. 0xC02F ECDHE-RSA with PKCS#1 v1.5 SHA-256 (0x0401), PKCS#1 v1.5 SHA-384
    //    (0x0501), and RSA-PSS SHA-256 (0x0804).
    const u16 rsa_schemes[] = {kSigSchemeRsaPkcs1Sha256, kSigSchemeRsaPkcs1Sha384, kSigSchemeRsaPssRsaeSha256};
    for (u16 scheme : rsa_schemes)
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheRsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::Rsa1024;
        o.sig_scheme = scheme;
        EcdheTestServer srv(o);
        auto sock = std::make_unique<TlsSocketState>();
        EXPECT_TRUE(DriveHandshake(srv, *sock));
        EXPECT_EQ(sock->version, kVersionTls12);
        EXPECT_EQ(sock->conn.negotiated_cipher, kCipherTlsEcdheRsaAes128GcmSha256);
        VerifyBidirectionalAppData(srv, *sock);
    }
}

void ExpectRejectedBeforeCke(const Srv12Opts& o)
{
    EcdheTestServer srv(o);
    auto sock = std::make_unique<TlsSocketState>();
    EXPECT_FALSE(DriveHandshake(srv, *sock));
    EXPECT_EQ(sock->conn.state, State::Failed);
    EXPECT_EQ(sock->version, 0u);
    EXPECT_EQ(srv.writes, 1); // ClientHello ONLY; never transmitted CKE
    u8 zeros[32] = {};
    EXPECT_EQ(std::memcmp(sock->conn.client_x25519_priv, zeros, 32), 0);
    EXPECT_EQ(std::memcmp(sock->conn.client_p256_priv, zeros, 32), 0);
    EXPECT_FALSE(sock->conn.client_p256_priv_set);
}

void TestEcdheSecurityRejections()
{
    VerifierGuard vg;

    // 1. Forged SKE signature rejected across ECDSA P-256, P-384, and all 3 RSA schemes.
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP256;
        o.sig_scheme = kSigSchemeEcdsaSecp256r1Sha256;
        o.tamper_ske_sig = true;
        ExpectRejectedBeforeCke(o);

        o.cert_kind = ServerKeyKind::EcP384Compressed;
        o.sig_scheme = kSigSchemeEcdsaSecp384r1Sha384;
        ExpectRejectedBeforeCke(o);
    }
    for (u16 scheme : {kSigSchemeRsaPkcs1Sha256, kSigSchemeRsaPkcs1Sha384, kSigSchemeRsaPssRsaeSha256})
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheRsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::Rsa1024;
        o.sig_scheme = scheme;
        o.tamper_ske_sig = true;
        ExpectRejectedBeforeCke(o);
    }

    // 2. Cross-suite signature schemes rejected:
    //    - RSA signature schemes under 0xC02B (ECDHE-ECDSA)
    //    - ECDSA signature schemes under 0xC02F (ECDHE-RSA)
    for (u16 rsa_scheme : {kSigSchemeRsaPkcs1Sha256, kSigSchemeRsaPssRsaeSha256})
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP256;
        o.sig_scheme = rsa_scheme;
        ExpectRejectedBeforeCke(o);
    }
    for (u16 ec_scheme : {kSigSchemeEcdsaSecp256r1Sha256, kSigSchemeEcdsaSecp384r1Sha384})
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheRsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::Rsa1024;
        o.sig_scheme = ec_scheme;
        ExpectRejectedBeforeCke(o);
    }
    // Curve/hash mismatch (P-256 cert claiming 0x0503; P-384 cert claiming 0x0403).
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP256;
        o.sig_scheme = kSigSchemeEcdsaSecp384r1Sha384;
        ExpectRejectedBeforeCke(o);

        o.cert_kind = ServerKeyKind::EcP384Compressed;
        o.sig_scheme = kSigSchemeEcdsaSecp256r1Sha256;
        ExpectRejectedBeforeCke(o);
    }

    // 3. Leaf key-type mismatch (RSA cert under 0xC02B; EC cert under 0xC02F / 0x009C).
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::Rsa1024;
        o.sig_scheme = kSigSchemeRsaPkcs1Sha256;
        ExpectRejectedBeforeCke(o);

        o.cipher = kCipherTlsEcdheRsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP256;
        o.sig_scheme = kSigSchemeEcdsaSecp256r1Sha256;
        ExpectRejectedBeforeCke(o);

        o.cipher = kCipherTlsRsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP256;
        ExpectRejectedBeforeCke(o);
    }

    // 4. Missing SKE before SHD under ECDHE (both 0xC02B and 0xC02F).
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP256;
        o.omit_ske = true;
        ExpectRejectedBeforeCke(o);

        o.cipher = kCipherTlsEcdheRsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::Rsa1024;
        ExpectRejectedBeforeCke(o);
    }

    // 5. Unexpected SKE under 0x009C (RSA key exchange).
    {
        Srv12Opts o;
        o.cipher = kCipherTlsRsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::Rsa1024;
        o.sig_scheme = kSigSchemeRsaPkcs1Sha256;
        o.force_ske_under_rsa = true;
        ExpectRejectedBeforeCke(o);
    }

    // 6. Duplicate SKE and out-of-order SKE (before Certificate).
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP256;
        o.sig_scheme = kSigSchemeEcdsaSecp256r1Sha256;
        o.duplicate_ske = true;
        ExpectRejectedBeforeCke(o);

        o.duplicate_ske = false;
        o.ske_before_cert = true;
        ExpectRejectedBeforeCke(o);
    }

    // 7. All-zero low-order X25519 server public key (validly signed!) -> RFC 7748 §6.1 reject.
    {
        Srv12Opts o;
        o.cipher = kCipherTlsEcdheEcdsaAes128GcmSha256;
        o.cert_kind = ServerKeyKind::EcP256;
        o.sig_scheme = kSigSchemeEcdsaSecp256r1Sha256;
        o.zero_server_x25519 = true;
        ExpectRejectedBeforeCke(o);
    }

    // 8. TLS 1.3 downgrade sentinels (DOWNGRD\x01 and DOWNGRD\x00) still rejected
    //    on ECDHE ServerHello (both single-record and fragmented).
    for (u16 suite : {kCipherTlsEcdheEcdsaAes128GcmSha256, kCipherTlsEcdheRsaAes128GcmSha256})
    {
        for (int frag = 0; frag < 2; ++frag)
        {
            for (int tls11 = 0; tls11 < 2; ++tls11)
            {
                Srv12Opts o;
                o.cipher = suite;
                o.cert_kind =
                    (suite == kCipherTlsEcdheEcdsaAes128GcmSha256) ? ServerKeyKind::EcP256 : ServerKeyKind::Rsa1024;
                o.sig_scheme = (suite == kCipherTlsEcdheEcdsaAes128GcmSha256) ? kSigSchemeEcdsaSecp256r1Sha256
                                                                              : kSigSchemeRsaPkcs1Sha256;
                o.downgrade_sentinel = true;
                o.sentinel_tls11 = (tls11 == 1);
                o.fragment_sh = (frag == 1);
                ExpectRejectedBeforeCke(o);
            }
        }
    }
    // 9. ConnectionDecryptApp bad_record_mac transitions to Failed AND wipes
    //    master_secret + traffic keys/IV salts (NB #6 defense-in-depth).
    {
        auto conn = std::make_unique<Connection>();
        conn->state = State::Established;
        std::memset(conn->pre_master_secret, 0x11, sizeof(conn->pre_master_secret));
        std::memset(conn->master_secret, 0x22, sizeof(conn->master_secret));
        std::memset(conn->client_write_key, 0x33, sizeof(conn->client_write_key));
        std::memset(conn->server_write_key, 0x44, sizeof(conn->server_write_key));
        std::memset(conn->client_iv_salt, 0x55, sizeof(conn->client_iv_salt));
        std::memset(conn->server_iv_salt, 0x66, sizeof(conn->server_iv_salt));
        conn->server_seq = 0;

        const u8 msg[] = "secret-wipe-test";
        u8 rec[128];
        const u32 rec_len = TlsEncryptRecord(conn->server_write_key, conn->server_iv_salt, 0, kContentApplicationData,
                                             msg, sizeof(msg) - 1, rec, sizeof(rec));
        EXPECT_TRUE(rec_len > 0u);
        rec[rec_len - 1] ^= 0x01; // tamper GCM tag -> bad_record_mac
        u8 pt[64];
        u32 pt_len = 0;
        EXPECT_FALSE(ConnectionDecryptApp(conn.get(), rec, rec_len, pt, sizeof(pt), &pt_len));
        EXPECT_EQ(conn->state, State::Failed);
        u8 zeros48[48] = {};
        EXPECT_EQ(std::memcmp(conn->pre_master_secret, zeros48, sizeof(conn->pre_master_secret)), 0);
        EXPECT_EQ(std::memcmp(conn->master_secret, zeros48, sizeof(conn->master_secret)), 0);
        EXPECT_EQ(std::memcmp(conn->client_write_key, zeros48, sizeof(conn->client_write_key)), 0);
        EXPECT_EQ(std::memcmp(conn->server_write_key, zeros48, sizeof(conn->server_write_key)), 0);
        EXPECT_EQ(std::memcmp(conn->client_iv_salt, zeros48, sizeof(conn->client_iv_salt)), 0);
        EXPECT_EQ(std::memcmp(conn->server_iv_salt, zeros48, sizeof(conn->server_iv_salt)), 0);
    }
}

// Locate extension `type` in a ClientHello body (starting at legacy_version).
bool FindHelloExt(const u8* body, u32 len, u16 type, const u8** data, u32* dlen)
{
    u32 o = 2 + 32;
    if (o + 1 > len)
        return false;
    o += 1u + body[o];
    if (o + 2 > len)
        return false;
    o += 2u + R16(body + o);
    if (o + 1 > len)
        return false;
    o += 1u + body[o];
    if (o + 2 > len)
        return false;
    const u32 ext_total = R16(body + o);
    o += 2;
    if (o + ext_total > len)
        return false;
    const u32 end = o + ext_total;
    while (o + 4 <= end)
    {
        const u32 t = R16(body + o);
        const u32 l = R16(body + o + 2);
        o += 4;
        if (o + l > end)
            return false;
        if (t == type)
        {
            *data = body + o;
            *dlen = l;
            return true;
        }
        o += l;
    }
    return false;
}

void ExpectGroupsExt(const u8* hello_body, u32 len, const char* what)
{
    const u8* d = nullptr;
    u32 dl = 0;
    const bool found = FindHelloExt(hello_body, len, 0x000A, &d, &dl);
    EXPECT_TRUE(found);
    if (!found)
    {
        std::fprintf(stderr, "no supported_groups in %s\n", what);
        return;
    }
    // supported_groups = { x25519 (0x001D), secp256r1 (0x0017) } in every builder.
    const u8 want[] = {0x00, 0x04, 0x00, 0x1D, 0x00, 0x17};
    EXPECT_EQ(dl, sizeof(want));
    if (dl == sizeof(want))
        EXPECT_EQ(std::memcmp(d, want, sizeof(want)), 0);
}

void TestClientHelloAdvertisesSecp256r1()
{
    u8 cr[kClientRandomBytes] = {};
    u8 buf[512];
    u32 n = TlsBuildClientHelloBodyWithSni(cr, "ecdhe.duetos.test", buf, sizeof(buf));
    EXPECT_TRUE(n > 0u);
    ExpectGroupsExt(buf, n, "TlsBuildClientHelloBodyWithSni");
    n = TlsBuildClientHelloBody(cr, buf, sizeof(buf));
    EXPECT_TRUE(n > 0u);
    ExpectGroupsExt(buf, n, "TlsBuildClientHelloBody");

    u8 pub[32];
    for (u32 i = 0; i < 32; ++i)
        pub[i] = static_cast<u8>(0x80 + i);
    u8 sid[32] = {};
    u8 msg[2048];
    n = Tls13BuildClientHelloOpts(cr, sid, 32, pub, "ecdhe.duetos.test", nullptr, 0, nullptr, 0, nullptr, false, msg,
                                  sizeof(msg));
    EXPECT_TRUE(n > 4u);
    ExpectGroupsExt(msg + 4, n - 4, "Tls13BuildClientHelloOpts");
    // The key_share stays a single x25519 entry (no secp256r1 share in the first flight).
    const u8* ks = nullptr;
    u32 ksl = 0;
    EXPECT_TRUE(FindHelloExt(msg + 4, n - 4, 0x0033, &ks, &ksl));
    EXPECT_EQ(ksl, 2u + 2u + 2u + 32u);
    EXPECT_EQ(R16(ks + 2), 0x001Du);

    n = Tls13BuildClientHello0Rtt(cr, sid, 32, pub, "ecdhe.duetos.test", false, false, nullptr, false, 0, msg,
                                  sizeof(msg));
    EXPECT_TRUE(n > 4u);
    ExpectGroupsExt(msg + 4, n - 4, "Tls13BuildClientHello0Rtt");
}

void TestSecp256r1SkeParser()
{
    Bytes pt(65);
    pt[0] = 0x04;
    for (u32 i = 1; i < 65; ++i)
        pt[i] = static_cast<u8>(i);
    const Bytes sig = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};
    Bytes good = BuildSkeRaw(3, 0x0017, pt, kSigSchemeEcdsaSecp256r1Sha256, sig);
    ServerKeyExchangeView ske{};
    EXPECT_TRUE(TlsParseServerKeyExchange(good.data(), Len(good), &ske));
    EXPECT_EQ(ske.named_curve, 0x0017u);
    EXPECT_EQ(ske.params_len, 69u);
    EXPECT_EQ(ske.point_len, 65u);
    EXPECT_EQ(std::memcmp(ske.server_pubkey, pt.data(), 65), 0);
    EXPECT_EQ(ske.signature, good.data() + 73);
    for (u32 n = 0; n < Len(good); ++n)
        EXPECT_FALSE(TlsParseServerKeyExchange(good.data(), n, &ske));
    // Compressed prefix, 33-byte compressed form and a 32-byte (x25519-length) body under 0x0017 are rejected.
    Bytes compressed = pt;
    compressed[0] = 0x02;
    EXPECT_FALSE(TlsParseServerKeyExchange(BuildSkeRaw(3, 0x0017, compressed, 0x0403, sig).data(),
                                           Len(BuildSkeRaw(3, 0x0017, compressed, 0x0403, sig)), &ske));
    Bytes c33(33, 0x11);
    c33[0] = 0x02;
    const Bytes c33_ske = BuildSkeRaw(3, 0x0017, c33, 0x0403, sig);
    EXPECT_FALSE(TlsParseServerKeyExchange(c33_ske.data(), Len(c33_ske), &ske));
    // A 65-byte point under x25519 is rejected.
    const Bytes wrong_group = BuildSkeRaw(3, 0x001D, pt, 0x0403, sig);
    EXPECT_FALSE(TlsParseServerKeyExchange(wrong_group.data(), Len(wrong_group), &ske));
}

void TestSecp256r1Ecdhe()
{
    VerifierGuard vg;

    // 0xC02B (ECDSA) and 0xC02F (RSA) both complete over secp256r1 and round-trip app data.
    for (int rsa = 0; rsa < 2; ++rsa)
    {
        Srv12Opts o;
        o.use_p256 = true;
        if (rsa != 0)
        {
            o.cipher = kCipherTlsEcdheRsaAes128GcmSha256;
            o.cert_kind = ServerKeyKind::Rsa1024;
            o.sig_scheme = kSigSchemeRsaPssRsaeSha256;
        }
        EcdheTestServer srv(o);
        auto sock = std::make_unique<TlsSocketState>();
        EXPECT_TRUE(DriveHandshake(srv, *sock));
        EXPECT_TRUE(srv.saw_p256_cke);
        EXPECT_EQ(sock->version, kVersionTls12);
        EXPECT_EQ(sock->conn.server_group, kNamedGroupSecp256r1);
        VerifyBidirectionalAppData(srv, *sock);
    }

    // The server selects secp256r1 but the caller seeded no P-256 scalar: fail closed before any CKE.
    {
        Srv12Opts o;
        o.use_p256 = true;
        EcdheTestServer srv(o);
        auto sock = std::make_unique<TlsSocketState>();
        EXPECT_FALSE(DriveHandshake(srv, *sock, "ecdhe.duetos.test", false));
        EXPECT_EQ(sock->conn.state, State::Failed);
        EXPECT_EQ(srv.writes, 1);
        EXPECT_FALSE(srv.saw_p256_cke);
    }

    // Hostile SKE shapes, each validly signed except where noted: compressed point, off-curve point, and a signature
    // over only the first 36 bytes of the 69-byte params.
    {
        Srv12Opts o;
        o.use_p256 = true;
        o.p256_compressed_point = true;
        ExpectRejectedBeforeCke(o);
    }
    {
        Srv12Opts o;
        o.use_p256 = true;
        o.p256_off_curve = true;
        ExpectRejectedBeforeCke(o);
    }
    {
        Srv12Opts o;
        o.use_p256 = true;
        o.p256_sign_36_only = true;
        ExpectRejectedBeforeCke(o);
    }
}

void TestBuiltInSelfTests()
{
    const u32 before = g_selftest_probe_fails.load();
    TlsSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(), before);
    TlsSocketSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(), before);
}

} // namespace

int main()
{
    TestCompressedEcDecompression();
    TestSkeParserAndClientHello();
    TestEcdheHappyPaths();
    TestEcdheSecurityRejections();
    TestClientHelloAdvertisesSecp256r1();
    TestSecp256r1SkeParser();
    TestSecp256r1Ecdhe();
    TestBuiltInSelfTests();
    return duetos_host_test::finish_main("tls12_ecdhe");
}
