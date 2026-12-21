#pragma once
//
// tests/host/doq_test_server.h - in-process RFC 9000 / RFC 9001 / RFC 9250 DoQ test server.
//
// Drives real QUIC v1 Initial / Handshake / 1-RTT packet protection (using kernel/net/quic.h)
// and real TLS 1.3 CRYPTO-frame handshake messages (X25519 ECDHE, EncryptedExtensions with
// ALPN + quic_transport_parameters, Certificate, ECDSA-P256 / RSA-PSS CertificateVerify,
// Finished) plus RFC 9250 2-byte length-prefixed DNS answers over STREAM 0.
//
// Throwaway test-only signing keys (fixed-nonce ECDSA P-256 and 2048-bit RSA leaves
// issued by the throwaway kTestRootCaDer test CA below); never used in production code.

#include "crypto/aes_gcm.h"
#include "crypto/bigint.h"
#include "crypto/sha256.h"
#include "crypto/x25519.h"
#include "net/doh.h"
#include "net/doq.h"
#include "net/quic.h"
#include "net/tls.h"
#include "net/tls13.h"
#include "net/x509_verify.h"

#include <cstring>
#include <deque>
#include <string>
#include <vector>

namespace doq_test
{

using namespace duetos;
using namespace duetos::net;
using Bytes = std::vector<u8>;

// Throwaway test-only certificates & private keys: ECDSA-P256 root CAs plus CA-issued
// ECDSA-P256 and RSA-2048 leaf certs valid 2026..2046, verifiable via x509::VerifyWithAnchor.
inline constexpr u64 kTestNowUnix = 1906502400ull; // 2030-06-01 00:00:00 UTC

// clang-format off
// notBefore=Dec 21 01:27:45 2026 GMT | notAfter=Dec 16 01:27:45 2046 GMT
inline constexpr u8 kTestRootCaDer[] = {
    0x30, 0x82, 0x01, 0x76, 0x30, 0x82, 0x01, 0x1c, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x02, 0x10, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x22, 0x31, 0x20, 0x30, 0x1e, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x17, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53,
    0x20, 0x44, 0x6f, 0x51, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f,
    0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31,
    0x32, 0x32, 0x31, 0x30, 0x31, 0x32, 0x37, 0x34, 0x35, 0x5a, 0x17, 0x0d,
    0x34, 0x36, 0x31, 0x32, 0x31, 0x36, 0x30, 0x31, 0x32, 0x37, 0x34, 0x35,
    0x5a, 0x30, 0x22, 0x31, 0x20, 0x30, 0x1e, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0c, 0x17, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53, 0x20, 0x44, 0x6f, 0x51,
    0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43,
    0x41, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00, 0x04, 0xc9, 0x5a, 0x5c, 0xce, 0xf9, 0x22, 0xc1, 0x14,
    0x28, 0xf6, 0x85, 0xca, 0x36, 0xd7, 0x56, 0xe7, 0xa1, 0xe0, 0xa6, 0x4f,
    0x62, 0xaf, 0x09, 0x3b, 0x35, 0xfe, 0xa1, 0x76, 0x7c, 0x6d, 0x3a, 0xf6,
    0x20, 0x46, 0xc1, 0x7d, 0xd7, 0x54, 0xb7, 0xfb, 0x89, 0xd3, 0x2d, 0xde,
    0xd1, 0xeb, 0x0f, 0x68, 0x11, 0x97, 0xf1, 0xb0, 0xd0, 0x43, 0x56, 0xb0,
    0xe3, 0x1e, 0x86, 0x8b, 0x00, 0x4c, 0xf0, 0x80, 0xa3, 0x42, 0x30, 0x40,
    0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05,
    0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f,
    0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb1, 0x26, 0xc1, 0xe9,
    0x1e, 0x64, 0xd2, 0x88, 0x2e, 0x20, 0xd3, 0xaf, 0xcb, 0x1a, 0xc3, 0xea,
    0x0b, 0x61, 0x93, 0x60, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00,
    0xc6, 0xd5, 0xed, 0xeb, 0x94, 0xf0, 0x38, 0x31, 0x5a, 0x8f, 0x45, 0x72,
    0x5a, 0x3a, 0x06, 0x3b, 0xb9, 0xe5, 0x80, 0x8a, 0x86, 0xc2, 0x92, 0x34,
    0xa7, 0x26, 0x65, 0xe6, 0xf6, 0xd8, 0x97, 0x42, 0x02, 0x20, 0x20, 0xff,
    0x73, 0xbb, 0x9a, 0xb7, 0x96, 0x96, 0x18, 0xa4, 0x2f, 0x4d, 0xd3, 0x68,
    0x78, 0x76, 0xb2, 0x8b, 0xaf, 0xda, 0x0e, 0x3d, 0xc0, 0x63, 0x5c, 0x27,
    0x9e, 0x37, 0x4a, 0xe0, 0x6c, 0x24
};
inline constexpr u8 kUntrustedRootCaDer[] = {
    0x30, 0x82, 0x01, 0x80, 0x30, 0x82, 0x01, 0x26, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x02, 0x10, 0x02, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x1c, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53,
    0x20, 0x44, 0x6f, 0x51, 0x20, 0x55, 0x6e, 0x74, 0x72, 0x75, 0x73, 0x74,
    0x65, 0x64, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e,
    0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x32, 0x31, 0x30, 0x31, 0x32, 0x37,
    0x34, 0x35, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x32, 0x31, 0x36, 0x30,
    0x31, 0x32, 0x37, 0x34, 0x35, 0x5a, 0x30, 0x27, 0x31, 0x25, 0x30, 0x23,
    0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x1c, 0x44, 0x75, 0x65, 0x74, 0x4f,
    0x53, 0x20, 0x44, 0x6f, 0x51, 0x20, 0x55, 0x6e, 0x74, 0x72, 0x75, 0x73,
    0x74, 0x65, 0x64, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30,
    0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42,
    0x00, 0x04, 0xa6, 0x05, 0x72, 0x1e, 0x81, 0x06, 0x1d, 0xb8, 0xff, 0xe2,
    0xa6, 0x48, 0x76, 0x50, 0xe3, 0x6e, 0x06, 0xf9, 0x49, 0x20, 0x98, 0x38,
    0xd7, 0x47, 0xeb, 0x12, 0xbe, 0x80, 0xcb, 0xe3, 0xe6, 0x87, 0x8f, 0x22,
    0xdb, 0xf5, 0x87, 0x39, 0x43, 0x86, 0x18, 0xce, 0xfc, 0xe1, 0xff, 0xb1,
    0x97, 0xe1, 0x42, 0xf7, 0xb7, 0x33, 0x7f, 0xba, 0x26, 0x2c, 0xcd, 0xb3,
    0x08, 0x32, 0x50, 0xcb, 0x18, 0xde, 0xa3, 0x42, 0x30, 0x40, 0x30, 0x0f,
    0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03,
    0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
    0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x1d, 0x06, 0x03, 0x55,
    0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x32, 0xcb, 0xf7, 0xe1, 0xc4, 0x81,
    0x8d, 0x35, 0x0b, 0x1c, 0xda, 0x3d, 0xf6, 0x0a, 0x7e, 0xd8, 0x27, 0x89,
    0x7e, 0xc0, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
    0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xec, 0xc0,
    0xb8, 0x30, 0x43, 0x4b, 0xc9, 0x41, 0x24, 0xb8, 0x29, 0x09, 0x2e, 0x64,
    0x2a, 0x5c, 0x41, 0xf5, 0x5c, 0x08, 0xd3, 0xfd, 0x4f, 0xa5, 0x0c, 0x76,
    0x50, 0x3b, 0x35, 0x3c, 0x59, 0xae, 0x02, 0x20, 0x0b, 0x75, 0x38, 0x18,
    0x49, 0x23, 0x7b, 0x82, 0xfb, 0xa3, 0x6d, 0xef, 0x65, 0xde, 0x27, 0x99,
    0x1a, 0x2e, 0x82, 0x1c, 0x9d, 0x5b, 0x44, 0xa6, 0xdf, 0xed, 0x46, 0x1a,
    0x9f, 0xad, 0x0b, 0xa6
};
inline constexpr u8 kEcCertDer[] = {
    0x30, 0x82, 0x01, 0xca, 0x30, 0x82, 0x01, 0x6f, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x02, 0x20, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x22, 0x31, 0x20, 0x30, 0x1e, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x17, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53,
    0x20, 0x44, 0x6f, 0x51, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f,
    0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31,
    0x32, 0x32, 0x31, 0x30, 0x31, 0x32, 0x37, 0x34, 0x35, 0x5a, 0x17, 0x0d,
    0x34, 0x36, 0x31, 0x32, 0x31, 0x36, 0x30, 0x31, 0x32, 0x37, 0x34, 0x35,
    0x5a, 0x30, 0x1f, 0x31, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0c, 0x14, 0x74, 0x6c, 0x73, 0x31, 0x33, 0x2d, 0x65, 0x63, 0x2e, 0x64,
    0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x30, 0x59,
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    0x04, 0x91, 0x84, 0x9d, 0x1d, 0x05, 0x15, 0xdf, 0x34, 0x80, 0x5c, 0x34,
    0xd9, 0xfd, 0x6d, 0xd1, 0x5a, 0x46, 0xc1, 0x83, 0x7a, 0x88, 0x14, 0xe2,
    0x27, 0xf9, 0xf8, 0x36, 0xc1, 0xa5, 0x91, 0x33, 0xb5, 0x19, 0x06, 0xb6,
    0x49, 0xe2, 0x36, 0x5b, 0xde, 0xec, 0x2e, 0xf4, 0x6c, 0x40, 0x64, 0x34,
    0xc2, 0xc9, 0x72, 0x7f, 0x8f, 0xb1, 0xe7, 0xc6, 0x59, 0x3d, 0x13, 0xf4,
    0x90, 0xa5, 0x55, 0x79, 0xe8, 0xa3, 0x81, 0x97, 0x30, 0x81, 0x94, 0x30,
    0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30,
    0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
    0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25,
    0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
    0x03, 0x01, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x18, 0x30,
    0x16, 0x82, 0x14, 0x74, 0x6c, 0x73, 0x31, 0x33, 0x2d, 0x65, 0x63, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x30,
    0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x39, 0xbb,
    0x2e, 0x01, 0x17, 0xa4, 0xfd, 0xce, 0x3c, 0x40, 0xa1, 0x17, 0xb7, 0xee,
    0xfd, 0xb9, 0x3a, 0x86, 0x23, 0x8e, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d,
    0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xb1, 0x26, 0xc1, 0xe9, 0x1e,
    0x64, 0xd2, 0x88, 0x2e, 0x20, 0xd3, 0xaf, 0xcb, 0x1a, 0xc3, 0xea, 0x0b,
    0x61, 0x93, 0x60, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x04, 0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0xb1,
    0x97, 0x32, 0x16, 0x81, 0xb7, 0x0b, 0x5c, 0x91, 0x43, 0x24, 0x8b, 0xe0,
    0xcd, 0xe6, 0x7d, 0x68, 0x61, 0xee, 0xc3, 0x8b, 0x24, 0x91, 0x84, 0xbd,
    0x4a, 0x3d, 0xd9, 0xac, 0xc9, 0xef, 0xfd, 0x02, 0x21, 0x00, 0x9b, 0x2c,
    0x48, 0x04, 0x8d, 0xfa, 0x71, 0xaf, 0xdf, 0xd5, 0xf4, 0x7a, 0xae, 0xeb,
    0x8b, 0x9c, 0x8c, 0x05, 0x58, 0x66, 0xcb, 0xd0, 0x3a, 0x00, 0xa0, 0xe5,
    0x48, 0x58, 0xbe, 0x1d, 0xc1, 0xb2
};
inline constexpr u8 kEcPriv[32] = {
    0x88, 0x36, 0xae, 0x87, 0x76, 0x0b, 0xeb, 0x33, 0x5e, 0xa1, 0x37, 0x84,
    0xb5, 0x80, 0xa5, 0xed, 0xd0, 0xa8, 0xe3, 0xac, 0xfb, 0x9d, 0xfe, 0x46,
    0x65, 0xf0, 0x7a, 0xc9, 0xf9, 0x86, 0x1e, 0x49
};
inline constexpr u8 kRsaCertDer[] = {
    0x30, 0x82, 0x02, 0x95, 0x30, 0x82, 0x02, 0x3c, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x02, 0x20, 0x02, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x22, 0x31, 0x20, 0x30, 0x1e, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x17, 0x44, 0x75, 0x65, 0x74, 0x4f, 0x53,
    0x20, 0x44, 0x6f, 0x51, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f,
    0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31,
    0x32, 0x32, 0x31, 0x30, 0x31, 0x32, 0x37, 0x34, 0x36, 0x5a, 0x17, 0x0d,
    0x34, 0x36, 0x31, 0x32, 0x31, 0x36, 0x30, 0x31, 0x32, 0x37, 0x34, 0x36,
    0x5a, 0x30, 0x20, 0x31, 0x1e, 0x30, 0x1c, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0c, 0x15, 0x74, 0x6c, 0x73, 0x31, 0x33, 0x2d, 0x72, 0x73, 0x61, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x30,
    0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30,
    0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xf0, 0xae, 0x19, 0x2a,
    0xb6, 0x57, 0xc0, 0x51, 0x8e, 0x88, 0x4e, 0x94, 0xd6, 0x98, 0x38, 0x19,
    0xc7, 0x72, 0x91, 0xe3, 0xf1, 0x0e, 0x5e, 0x6a, 0xd4, 0xc4, 0x1c, 0x91,
    0xf9, 0xbd, 0x4e, 0x3e, 0x52, 0xe1, 0x54, 0xbf, 0x58, 0xe2, 0x0e, 0x91,
    0x87, 0xaa, 0xc2, 0xc9, 0x0c, 0x20, 0x0f, 0xf3, 0xce, 0x88, 0x42, 0x17,
    0xb6, 0xdd, 0xec, 0x8f, 0x49, 0xdc, 0x76, 0x97, 0xd5, 0xca, 0xb1, 0x56,
    0xe4, 0xf9, 0x85, 0x3d, 0x1e, 0xd3, 0x0b, 0x5a, 0xe9, 0x16, 0xe6, 0x60,
    0x69, 0x69, 0xab, 0x00, 0x06, 0x4d, 0xc2, 0x6b, 0x76, 0x7f, 0xb6, 0xff,
    0x5e, 0x79, 0x63, 0xed, 0x39, 0x72, 0xb3, 0x47, 0xb5, 0x77, 0x68, 0x42,
    0x59, 0x1b, 0x22, 0x51, 0x5f, 0x40, 0x80, 0x13, 0xcc, 0x3d, 0xbf, 0x91,
    0xd3, 0x04, 0xf0, 0x0e, 0xbc, 0xa9, 0x0e, 0xc4, 0x86, 0xe1, 0x2b, 0x20,
    0x69, 0x3f, 0x0f, 0x84, 0xd7, 0x0d, 0xd7, 0x37, 0xaa, 0x50, 0x75, 0x57,
    0xa6, 0x3a, 0xd0, 0x55, 0xb7, 0xb8, 0x62, 0x7a, 0xdb, 0x80, 0x55, 0x08,
    0x78, 0xa1, 0x70, 0xc5, 0x04, 0x63, 0x23, 0x8f, 0x21, 0x1d, 0xc4, 0x85,
    0xde, 0xbf, 0xed, 0x41, 0xec, 0x22, 0xa8, 0xb1, 0x6c, 0x7e, 0x97, 0x69,
    0xb3, 0x50, 0xe0, 0xa7, 0x3c, 0xea, 0xd2, 0xcd, 0x64, 0xc8, 0xa0, 0xc8,
    0xc4, 0xbb, 0x18, 0x19, 0x46, 0x40, 0xfb, 0xc8, 0x4a, 0x1f, 0x95, 0x90,
    0xb7, 0x71, 0x19, 0xf3, 0xb1, 0x73, 0x95, 0xe4, 0xea, 0x5a, 0x52, 0x26,
    0xca, 0x54, 0x15, 0x44, 0xd3, 0x6e, 0xfb, 0x3a, 0xd6, 0x0e, 0x39, 0xb7,
    0x94, 0x07, 0xb1, 0xf3, 0x21, 0x65, 0x90, 0x44, 0x6e, 0x08, 0xca, 0x50,
    0x4a, 0x63, 0xfc, 0x04, 0x55, 0x6d, 0x6e, 0xca, 0x5e, 0x8a, 0xc4, 0xf6,
    0x06, 0xb0, 0x9d, 0x36, 0xd1, 0x3c, 0xaf, 0x55, 0x77, 0xc1, 0x78, 0xb7,
    0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x81, 0x98, 0x30, 0x81, 0x95, 0x30,
    0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30,
    0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
    0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25,
    0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
    0x03, 0x01, 0x30, 0x20, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x19, 0x30,
    0x17, 0x82, 0x15, 0x74, 0x6c, 0x73, 0x31, 0x33, 0x2d, 0x72, 0x73, 0x61,
    0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74,
    0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x72,
    0x64, 0xc0, 0x28, 0x9d, 0xc2, 0x8b, 0x77, 0x4d, 0xab, 0x6a, 0x11, 0x72,
    0x73, 0xab, 0x1d, 0xae, 0x62, 0x8f, 0x20, 0x30, 0x1f, 0x06, 0x03, 0x55,
    0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xb1, 0x26, 0xc1, 0xe9,
    0x1e, 0x64, 0xd2, 0x88, 0x2e, 0x20, 0xd3, 0xaf, 0xcb, 0x1a, 0xc3, 0xea,
    0x0b, 0x61, 0x93, 0x60, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x27,
    0x45, 0x2a, 0x8d, 0x8b, 0x82, 0x31, 0x67, 0x43, 0x95, 0x2a, 0x8e, 0x81,
    0x76, 0xc4, 0x9a, 0xb3, 0xfe, 0x8d, 0x72, 0x86, 0xd5, 0x28, 0xa3, 0xc2,
    0xd9, 0x32, 0x32, 0x68, 0xc5, 0x2f, 0x5d, 0x02, 0x20, 0x58, 0x37, 0xc1,
    0x9b, 0xe2, 0xc9, 0xfa, 0xb8, 0x71, 0xc4, 0x46, 0x50, 0x16, 0x30, 0xf9,
    0x0d, 0x2b, 0x5e, 0xb8, 0x97, 0xa6, 0x71, 0x01, 0x68, 0x73, 0x85, 0xcc,
    0x13, 0x04, 0x82, 0x2f, 0xb5
};
inline constexpr u8 kRsaModulus[256] = {
    0xf0, 0xae, 0x19, 0x2a, 0xb6, 0x57, 0xc0, 0x51, 0x8e, 0x88, 0x4e, 0x94,
    0xd6, 0x98, 0x38, 0x19, 0xc7, 0x72, 0x91, 0xe3, 0xf1, 0x0e, 0x5e, 0x6a,
    0xd4, 0xc4, 0x1c, 0x91, 0xf9, 0xbd, 0x4e, 0x3e, 0x52, 0xe1, 0x54, 0xbf,
    0x58, 0xe2, 0x0e, 0x91, 0x87, 0xaa, 0xc2, 0xc9, 0x0c, 0x20, 0x0f, 0xf3,
    0xce, 0x88, 0x42, 0x17, 0xb6, 0xdd, 0xec, 0x8f, 0x49, 0xdc, 0x76, 0x97,
    0xd5, 0xca, 0xb1, 0x56, 0xe4, 0xf9, 0x85, 0x3d, 0x1e, 0xd3, 0x0b, 0x5a,
    0xe9, 0x16, 0xe6, 0x60, 0x69, 0x69, 0xab, 0x00, 0x06, 0x4d, 0xc2, 0x6b,
    0x76, 0x7f, 0xb6, 0xff, 0x5e, 0x79, 0x63, 0xed, 0x39, 0x72, 0xb3, 0x47,
    0xb5, 0x77, 0x68, 0x42, 0x59, 0x1b, 0x22, 0x51, 0x5f, 0x40, 0x80, 0x13,
    0xcc, 0x3d, 0xbf, 0x91, 0xd3, 0x04, 0xf0, 0x0e, 0xbc, 0xa9, 0x0e, 0xc4,
    0x86, 0xe1, 0x2b, 0x20, 0x69, 0x3f, 0x0f, 0x84, 0xd7, 0x0d, 0xd7, 0x37,
    0xaa, 0x50, 0x75, 0x57, 0xa6, 0x3a, 0xd0, 0x55, 0xb7, 0xb8, 0x62, 0x7a,
    0xdb, 0x80, 0x55, 0x08, 0x78, 0xa1, 0x70, 0xc5, 0x04, 0x63, 0x23, 0x8f,
    0x21, 0x1d, 0xc4, 0x85, 0xde, 0xbf, 0xed, 0x41, 0xec, 0x22, 0xa8, 0xb1,
    0x6c, 0x7e, 0x97, 0x69, 0xb3, 0x50, 0xe0, 0xa7, 0x3c, 0xea, 0xd2, 0xcd,
    0x64, 0xc8, 0xa0, 0xc8, 0xc4, 0xbb, 0x18, 0x19, 0x46, 0x40, 0xfb, 0xc8,
    0x4a, 0x1f, 0x95, 0x90, 0xb7, 0x71, 0x19, 0xf3, 0xb1, 0x73, 0x95, 0xe4,
    0xea, 0x5a, 0x52, 0x26, 0xca, 0x54, 0x15, 0x44, 0xd3, 0x6e, 0xfb, 0x3a,
    0xd6, 0x0e, 0x39, 0xb7, 0x94, 0x07, 0xb1, 0xf3, 0x21, 0x65, 0x90, 0x44,
    0x6e, 0x08, 0xca, 0x50, 0x4a, 0x63, 0xfc, 0x04, 0x55, 0x6d, 0x6e, 0xca,
    0x5e, 0x8a, 0xc4, 0xf6, 0x06, 0xb0, 0x9d, 0x36, 0xd1, 0x3c, 0xaf, 0x55,
    0x77, 0xc1, 0x78, 0xb7
};
inline constexpr u8 kRsaPrivExp[256] = {
    0x67, 0x3d, 0xbf, 0x44, 0xef, 0xa7, 0xef, 0xb2, 0xec, 0x69, 0xb3, 0x0f,
    0xac, 0x87, 0xea, 0x54, 0xc0, 0x95, 0xf8, 0x57, 0xe7, 0x71, 0x0a, 0xf6,
    0x57, 0xa3, 0x72, 0x3f, 0xf9, 0xf9, 0x87, 0x05, 0x3c, 0x07, 0x35, 0x93,
    0xc9, 0x1c, 0x5b, 0x34, 0x79, 0x16, 0x3a, 0x6d, 0x04, 0x7b, 0x02, 0x6c,
    0xca, 0x94, 0xef, 0x88, 0xfd, 0xa3, 0xef, 0xd4, 0x3d, 0x52, 0x49, 0x3a,
    0xf3, 0x75, 0xf9, 0xa1, 0x75, 0x22, 0x45, 0xd1, 0xc4, 0x95, 0xb2, 0x22,
    0xc2, 0xa6, 0xd4, 0x96, 0xd9, 0xd0, 0xfe, 0x8d, 0xc9, 0xa6, 0x74, 0x76,
    0x25, 0x84, 0x3e, 0x6b, 0x07, 0xcb, 0x19, 0x9e, 0xca, 0x8c, 0x55, 0xb4,
    0x36, 0x76, 0xec, 0xad, 0xbd, 0x4c, 0x62, 0xe9, 0xb5, 0xea, 0xd4, 0xa5,
    0xe9, 0x70, 0x39, 0x6b, 0x63, 0xb2, 0x14, 0x09, 0xb6, 0x4a, 0xec, 0xaf,
    0x47, 0xce, 0x71, 0xf1, 0xfa, 0xc3, 0x96, 0xb3, 0x47, 0x99, 0x54, 0xee,
    0xa9, 0x29, 0x3b, 0xb7, 0xce, 0x50, 0x8d, 0xe1, 0x79, 0x5e, 0x52, 0xb4,
    0x69, 0x43, 0xcb, 0x50, 0xf0, 0x11, 0xbe, 0x80, 0xed, 0xad, 0xc8, 0x93,
    0x01, 0x1e, 0x96, 0x00, 0xde, 0xaf, 0xf2, 0x5f, 0xc7, 0xa8, 0x4a, 0x35,
    0x8e, 0xef, 0x93, 0x87, 0xdf, 0x4a, 0x12, 0x5b, 0x33, 0x8e, 0x7a, 0x5b,
    0x55, 0xbb, 0x22, 0xec, 0xea, 0x0e, 0x51, 0x92, 0x55, 0xdd, 0x37, 0x70,
    0x96, 0x74, 0x21, 0x23, 0xa5, 0x6a, 0x3c, 0xb3, 0x6e, 0xa9, 0x48, 0x71,
    0xee, 0x24, 0x36, 0x86, 0xe2, 0xd2, 0xbf, 0xb4, 0xad, 0x7b, 0x46, 0x49,
    0xae, 0x66, 0x34, 0x9e, 0xa0, 0xa3, 0x25, 0xe4, 0x3f, 0xa9, 0x46, 0xe9,
    0x91, 0x09, 0x0d, 0x53, 0xab, 0x5b, 0x69, 0x56, 0x96, 0x11, 0xd6, 0x43,
    0x68, 0x2b, 0x5c, 0x04, 0x58, 0xab, 0x61, 0x78, 0x6b, 0x8b, 0x36, 0x86,
    0x16, 0x73, 0xd6, 0x21
};
inline constexpr u8 kEcNonceR[32] = {
    0x9a, 0xd0, 0x5e, 0xb8, 0x07, 0xc2, 0x4c, 0xc7, 0xf5, 0xba, 0x50, 0x4a,
    0x6f, 0x49, 0xa9, 0x9a, 0x3c, 0x43, 0xe1, 0xd0, 0xb0, 0xd9, 0x51, 0xe3,
    0xd2, 0xc9, 0xf1, 0xb5, 0xc2, 0x3a, 0x03, 0x33};
inline constexpr u8 kEcNonceKInv[32] = {
    0xbe, 0xff, 0xd3, 0x71, 0x94, 0x02, 0xed, 0xee, 0x7f, 0x54, 0x00, 0x0a,
    0x6d, 0x39, 0x42, 0x6b, 0x53, 0x4a, 0x56, 0x46, 0xa9, 0xcf, 0xed, 0x10,
    0x9b, 0xbb, 0xd2, 0x3f, 0x26, 0xe0, 0x17, 0x61};
inline constexpr u8 kEcOrder[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};

inline constexpr u8 kHrrRandom[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02,
    0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};
// clang-format on

inline void P8(Bytes& b, u32 v)
{
    b.push_back(static_cast<u8>(v & 0xFFu));
}
inline void P16(Bytes& b, u32 v)
{
    P8(b, v >> 8);
    P8(b, v);
}
inline void P24(Bytes& b, u32 v)
{
    P8(b, v >> 16);
    P16(b, v);
}
inline void Append(Bytes& b, const u8* p, size_t n)
{
    b.insert(b.end(), p, p + n);
}
inline void Append(Bytes& b, const Bytes& o)
{
    b.insert(b.end(), o.begin(), o.end());
}
inline Bytes Hs(u8 type, const Bytes& body)
{
    Bytes m;
    P8(m, type);
    P24(m, static_cast<u32>(body.size()));
    Append(m, body);
    return m;
}
inline Bytes Sha256Bytes(const Bytes& in)
{
    Bytes out(32);
    crypto::Sha256Hash(in.data(), static_cast<u32>(in.size()), out.data());
    return out;
}
inline Bytes Mgf1(const u8* seed, u32 seed_len, u32 out_len)
{
    Bytes out;
    for (u32 counter = 0; out.size() < out_len; ++counter)
    {
        Bytes in(seed, seed + seed_len);
        P8(in, counter >> 24);
        P8(in, counter >> 16);
        P8(in, counter >> 8);
        P8(in, counter);
        Append(out, Sha256Bytes(in));
    }
    out.resize(out_len);
    return out;
}
inline Bytes RsaPssSign(const u8 mhash[32])
{
    constexpr u32 kEmLen = 256;
    constexpr u32 kHLen = 32;
    u8 salt[32];
    for (u32 i = 0; i < 32; ++i)
        salt[i] = static_cast<u8>(0xA0u + i);
    Bytes mprime(8, 0);
    Append(mprime, mhash, 32);
    Append(mprime, salt, 32);
    Bytes h = Sha256Bytes(mprime);
    Bytes db(kEmLen - kHLen - 1, 0);
    db[db.size() - 33] = 0x01;
    std::memcpy(db.data() + db.size() - 32, salt, 32);
    Bytes mask = Mgf1(h.data(), kHLen, static_cast<u32>(db.size()));
    for (size_t i = 0; i < db.size(); ++i)
        db[i] = static_cast<u8>(db[i] ^ mask[i]);
    db[0] = static_cast<u8>(db[0] & 0x7Fu);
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
inline Bytes DerInt(const u8* be, u32 n)
{
    while (n > 1 && be[0] == 0)
    {
        ++be;
        --n;
    }
    Bytes v(be, be + n);
    if (v[0] & 0x80u)
        v.insert(v.begin(), 0x00);
    Bytes out;
    P8(out, 0x02);
    P8(out, static_cast<u32>(v.size()));
    Append(out, v);
    return out;
}
inline Bytes EcdsaSignDigest(const u8 digest[32])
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
    P8(out, static_cast<u32>(seq.size()));
    Append(out, seq);
    return out;
}
inline Bytes SignServerCertVerify(bool use_rsa, const u8 transcript_hash[32])
{
    u8 content[tls::kTls13CertVerifyContentBytes];
    tls::Tls13CertVerifyContent(transcript_hash, /*server=*/true, content);
    u8 digest[32];
    crypto::Sha256Hash(content, sizeof(content), digest);
    return use_rsa ? RsaPssSign(digest) : EcdsaSignDigest(digest);
}

struct AnchorVerifyCtx
{
    const u8* anchor_der = kTestRootCaDer;
    u32 anchor_len = sizeof(kTestRootCaDer);
    u64 now_unix = kTestNowUnix;
    u32 calls = 0;
    bool (*on_verify_hook)(void* hook_ctx) = nullptr;
    void* hook_ctx = nullptr;
};

inline bool RealX509AnchorVerify(const u8* leaf_der, u32 leaf_len, const u8* const* chain_ders, const u32* chain_lens,
                                 u32 chain_count, const char* hostname, void* ctx)
{
    auto* c = static_cast<AnchorVerifyCtx*>(ctx);
    ++c->calls;
    if (c->on_verify_hook != nullptr)
        (void)c->on_verify_hook(c->hook_ctx);
    return x509::VerifyWithAnchor(leaf_der, leaf_len, chain_ders, chain_lens, chain_count, hostname, c->now_unix,
                                  c->anchor_der, c->anchor_len);
}

struct ServerConfig
{
    bool use_rsa = false;
    bool send_hrr = false;
    bool coalesce_init_hs = true;
    bool fragment_hs_crypto = false;
    bool fragment_stream_resp = false;
    const char* reply_alpn = "doq";
    bool omit_alpn = false;
    bool omit_quic_tp = false;
    bool bad_orig_dcid_tp = false;
    bool bad_initial_scid_tp = false;
    bool zero_bidi_streams_tp = false;
    bool tamper_cert_verify = false;
    bool tamper_server_finished = false;
    bool inject_ee_in_initial = false;
    bool send_stream_in_handshake = false;
    bool tamper_initial_tag = false;
    bool tamper_hs_tag = false;
    bool tamper_1rtt_tag = false;
    bool set_1rtt_key_phase = false;
    bool send_close_on_initial = false;
    bool send_nonzero_dns_txid = false;
    bool trailing_stream_bytes = false;
    bool answer_nxdomain = false;
    bool drop_first_initial = false;
    bool replay_hs_packet = false;
    bool silent = false;
    bool require_client_fin = true;
    bool gate_hs_flight_on_ack = false;
    bool withhold_all_hs_until_probe = false;
    bool drop_first_client_fin_and_send_preconfirm_ncid = false;
    bool retransmit_hs_crypto_after_fin = false;
    bool send_extra_hs_crypto_after_fin = false;
    bool send_1rtt_control_frames = false;
    bool send_1rtt_reset_stream0 = false;
    bool send_ncid_in_handshake = false;
    bool inject_ooo_init_trailing = false;
    bool inject_ooo_hs_trailing = false;
    bool wrong_dns_qname = false;
    bool wrong_dns_qtype = false;
    bool set_dns_tc = false;
    bool set_dns_opcode = false;
    bool uppercase_dns_qname = false;
    bool send_nonempty_server_init_token = false;
    bool send_hrr_x25519 = false;
    bool send_1rtt_key_update = false;
    bool send_1rtt_cert_request = false;
    bool send_1rtt_new_session_ticket = false;
    bool coalesce_bad_hs_before_init = false;
    bool standalone_reorder_hs_before_init = false;
    bool standalone_early_1rtt_before_hs = false;
    bool tamper_then_valid_1rtt = false;
    bool coalesce_reserved_bit_init_before_valid = false;
    bool send_multi_nst_over_4k = false;
    bool send_malformed_nst = false;
    bool send_nst_bad_early_data = false;
    bool send_unsent_ack_pn = false;
    bool send_max_stream_data_stream4 = false;
    u8 answer_ipv4[4] = {93, 184, 216, 34};
    u8 answer_ipv6[16] = {0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01,
                          0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46};
};

struct DoqTestServer
{
    ServerConfig cfg{};
    quic::QuicConnectionId orig_dcid{};
    quic::QuicConnectionId client_scid{};
    quic::QuicConnectionId server_scid{};
    quic::QuicInitialSecrets init_secrets{};
    quic::QuicPacketKeys hs_server_keys{};
    quic::QuicPacketKeys hs_client_keys{};
    quic::QuicPacketKeys app_server_keys{};
    quic::QuicPacketKeys app_client_keys{};
    tls::Tls13KeySchedule tls_ks{};
    tls::Transcript tr{};
    bool init_ready = false;
    bool hrr_sent = false;
    bool hs_sent = false;
    bool client_fin_verified = false;
    bool close_received = false;
    u64 close_error_code = 0xFFFFu;
    u64 srv_init_pn = 0;
    u64 srv_hs_pn = 0;
    u64 srv_app_pn = 0;
    u64 srv_init_crypto_off = 0;
    u64 last_cli_init_pn = 0;
    u32 initial_dgrams_seen = 0;
    u32 client_initial_len = 0;
    u32 hs_packets_seen = 0;
    u32 hs_acks_seen = 0;
    u32 hs_pings_seen = 0;
    u64 last_hs_first_ack_range = 0;
    bool path_response_matched = false;
    usize last_1rtt_plain_len = 0;
    bool dropped_first_fin = false;
    Bytes pending_hs_tail;
    std::string observed_sni;
    std::string observed_alpn;
    bool observed_client_tp_valid = false;
    std::deque<Bytes> outbox;

    DoqTestServer() { Reset(); }

    void Reset(const ServerConfig& c = ServerConfig{})
    {
        cfg = c;
        orig_dcid = {};
        client_scid = {};
        server_scid = {};
        server_scid.len = 8;
        for (u8 i = 0; i < 8; ++i)
            server_scid.bytes[i] = static_cast<u8>(0xC1u + i);
        init_secrets = {};
        hs_server_keys = {};
        hs_client_keys = {};
        app_server_keys = {};
        app_client_keys = {};
        tls_ks = {};
        tls::TranscriptInit(&tr);
        init_ready = false;
        hrr_sent = false;
        hs_sent = false;
        client_fin_verified = false;
        close_received = false;
        close_error_code = 0xFFFFu;
        srv_init_pn = 0;
        srv_hs_pn = 0;
        srv_app_pn = 0;
        srv_init_crypto_off = 0;
        last_cli_init_pn = 0;
        initial_dgrams_seen = 0;
        client_initial_len = 0;
        hs_packets_seen = 0;
        hs_acks_seen = 0;
        hs_pings_seen = 0;
        last_hs_first_ack_range = 0;
        path_response_matched = false;
        last_1rtt_plain_len = 0;
        dropped_first_fin = false;
        pending_hs_tail.clear();
        observed_sni.clear();
        observed_alpn.clear();
        observed_client_tp_valid = false;
        outbox.clear();
    }

    static bool ParseClientHello(const u8* ch, usize len, u8 out_x25519[32], std::string* out_sni,
                                 std::string* out_alpn, Bytes* out_tp, Bytes* out_cookie)
    {
        if (len < 4 + 2 + 32 + 1 || ch[0] != tls::kHandshakeClientHello)
            return false;
        usize off = 4 + 2 + 32;
        const usize sid_len = ch[off++];
        if (sid_len > len - off)
            return false;
        off += sid_len;
        if (len - off < 2)
            return false;
        const usize cs_len = (static_cast<usize>(ch[off]) << 8) | ch[off + 1];
        off += 2;
        if (cs_len > len - off)
            return false;
        off += cs_len;
        if (len - off < 1)
            return false;
        const usize comp_len = ch[off++];
        if (comp_len > len - off)
            return false;
        off += comp_len;
        if (len - off < 2)
            return false;
        const usize ext_len = (static_cast<usize>(ch[off]) << 8) | ch[off + 1];
        off += 2;
        if (ext_len != len - off)
            return false;
        bool got_ks = false;
        while (off + 4 <= len)
        {
            const u16 ty = static_cast<u16>((static_cast<u16>(ch[off]) << 8) | ch[off + 1]);
            const usize elen = (static_cast<usize>(ch[off + 2]) << 8) | ch[off + 3];
            off += 4;
            if (elen > len - off)
                return false;
            const u8* ed = ch + off;
            off += elen;
            if (ty == 0x0000 && elen >= 5)
            {
                const usize hlen = (static_cast<usize>(ed[3]) << 8) | ed[4];
                if (5 + hlen == elen)
                    out_sni->assign(reinterpret_cast<const char*>(ed + 5), hlen);
            }
            else if (ty == tls::kExtAlpn && elen >= 4)
            {
                const u8 plen = ed[2];
                if (3u + plen <= elen)
                    out_alpn->assign(reinterpret_cast<const char*>(ed + 3), plen);
            }
            else if (ty == 0x0033 && elen >= 6 + 32)
            {
                const u16 grp = static_cast<u16>((static_cast<u16>(ed[2]) << 8) | ed[3]);
                const u16 klen = static_cast<u16>((static_cast<u16>(ed[4]) << 8) | ed[5]);
                if (grp == tls::kGroupX25519 && klen == 32 && 6u + 32u <= elen)
                {
                    std::memcpy(out_x25519, ed + 6, 32);
                    got_ks = true;
                }
            }
            else if (ty == 0x002C && elen >= 2)
            {
                const usize clen = (static_cast<usize>(ed[0]) << 8) | ed[1];
                if (2 + clen == elen)
                    out_cookie->assign(ed + 2, ed + 2 + clen);
            }
            else if (ty == tls::kExtQuicTransportParams)
            {
                out_tp->assign(ed, ed + elen);
            }
        }
        return got_ks;
    }

    Bytes ProtectInitial(const Bytes& plaintext, bool tamper)
    {
        Bytes pt = plaintext;
        while (pt.size() < 4)
            pt.push_back(0);
        static constexpr u8 kBadToken[4] = {0xAAu, 0xBBu, 0xCCu, 0xDDu};
        quic::QuicLongHeader hdr{};
        hdr.type = quic::QuicPacketType::Initial;
        hdr.version = quic::kQuicVersion1;
        hdr.dcid = client_scid;
        hdr.scid = server_scid;
        if (cfg.send_nonempty_server_init_token)
        {
            std::memcpy(hdr.token, kBadToken, sizeof(kBadToken));
            hdr.token_len = sizeof(kBadToken);
        }
        Bytes out(1500);
        usize olen = 0;
        if (!quic::QuicProtectInitialPacket(init_secrets.server, hdr, srv_init_pn++, 2, pt.data(), pt.size(),
                                            out.data(), out.size(), &olen))
            return {};
        out.resize(olen);
        if (tamper && !out.empty())
            out.back() ^= 0x01u;
        return out;
    }

    Bytes ProtectHandshake(const Bytes& plaintext, bool tamper)
    {
        Bytes pt = plaintext;
        while (pt.size() < 4)
            pt.push_back(0);
        quic::QuicLongHeader hdr{};
        hdr.type = quic::QuicPacketType::Handshake;
        hdr.version = quic::kQuicVersion1;
        hdr.dcid = client_scid;
        hdr.scid = server_scid;
        Bytes out(1500);
        usize olen = 0;
        if (!quic::QuicProtectHandshakePacket(hs_server_keys, hdr, srv_hs_pn++, 2, pt.data(), pt.size(), out.data(),
                                              out.size(), &olen))
            return {};
        out.resize(olen);
        if (tamper && !out.empty())
            out.back() ^= 0x01u;
        return out;
    }

    Bytes Protect1Rtt(const Bytes& plaintext, bool tamper, bool key_phase)
    {
        Bytes pt = plaintext;
        while (pt.size() < 4)
            pt.push_back(0);
        quic::QuicShortHeader hdr{};
        hdr.dcid = client_scid;
        hdr.spin_bit = false;
        hdr.key_phase = key_phase;
        Bytes out(1500);
        usize olen = 0;
        if (!quic::QuicProtectShortPacket(app_server_keys, hdr, srv_app_pn++, 2, pt.data(), pt.size(), out.data(),
                                          out.size(), &olen))
            return {};
        out.resize(olen);
        if (tamper && !out.empty())
            out.back() ^= 0x01u;
        return out;
    }

    // Build an authenticated Server Initial packet with illegal RFC 9000 §17.2 non-zero reserved bits (0x0C).
    Bytes ProtectInitialWithReservedBits(const Bytes& plaintext)
    {
        Bytes pt = plaintext;
        while (pt.size() < 4)
            pt.push_back(0);
        constexpr u8 kPnLen = 2u;
        const u64 pn_val = srv_init_pn++;
        quic::QuicLongHeader hdr{};
        hdr.type = quic::QuicPacketType::Initial;
        hdr.version = quic::kQuicVersion1;
        hdr.dcid = client_scid;
        hdr.scid = server_scid;
        hdr.pn_len = kPnLen;
        hdr.payload_length = static_cast<u64>(kPnLen) + pt.size() + quic::kQuicAeadTagLen;
        Bytes pkt(1500);
        usize hlen = 0;
        if (!quic::QuicBuildLongHeader(hdr, pkt.data(), pkt.size(), &hlen))
            return {};
        pkt[0] = static_cast<u8>(pkt[0] | 0x0Cu); // illegal reserved bits, authenticated in AAD
        pkt[hlen] = static_cast<u8>((pn_val >> 8) & 0xFFu);
        pkt[hlen + 1u] = static_cast<u8>(pn_val & 0xFFu);
        const usize aad_len = hlen + kPnLen;
        u8 nonce[quic::kQuicIvLen] = {};
        std::memcpy(nonce, init_secrets.server.iv, quic::kQuicIvLen);
        for (u32 b = 0; b < 8u; ++b)
            nonce[quic::kQuicIvLen - 1u - b] ^= static_cast<u8>((pn_val >> (b * 8u)) & 0xFFu);
        if (!crypto::AesGcm128Encrypt(init_secrets.server.key, nonce, pkt.data(), static_cast<u32>(aad_len), pt.data(),
                                      static_cast<u32>(pt.size()), pkt.data() + aad_len,
                                      pkt.data() + aad_len + pt.size()))
            return {};
        const usize total_len = aad_len + pt.size() + quic::kQuicAeadTagLen;
        u8 mask[5] = {};
        if (!quic::QuicComputeHeaderProtectionMask(init_secrets.server.hp, pkt.data() + hlen + 4u, mask))
            return {};
        pkt[0] ^= static_cast<u8>(mask[0] & 0x0Fu);
        for (u8 i = 0; i < kPnLen; ++i)
            pkt[hlen + i] ^= mask[1u + i];
        pkt.resize(total_len);
        return pkt;
    }

    // Build a structurally valid RFC 8446 §4.6.1 NewSessionTicket handshake message
    // (or intentionally malformed / illegal max_early_data_size variants for negative tests).
    static Bytes BuildNewSessionTicket(usize ticket_len, bool include_early_data, u32 max_early_data, bool malformed)
    {
        if (malformed)
        {
            Bytes bad(16, 0x42u); // declares 66-byte nonce with only 7 bytes remaining
            return Hs(tls::kHandshakeNewSessionTicket, bad);
        }
        Bytes body;
        // ticket_lifetime = 3600 s
        P8(body, 0x00u);
        P8(body, 0x00u);
        P8(body, 0x0Eu);
        P8(body, 0x10u);
        // ticket_age_add = 0x11223344
        P8(body, 0x11u);
        P8(body, 0x22u);
        P8(body, 0x33u);
        P8(body, 0x44u);
        // ticket_nonce (8 bytes)
        P8(body, 8u);
        for (u8 i = 0; i < 8u; ++i)
            P8(body, static_cast<u8>(0xA0u + i));
        // ticket (ticket_len bytes)
        P16(body, static_cast<u32>(ticket_len));
        for (usize i = 0; i < ticket_len; ++i)
            P8(body, static_cast<u8>(0x30u + (i & 0x3Fu)));
        if (include_early_data)
        {
            P16(body, 8u); // extensions length
            P16(body, tls::kExtEarlyData);
            P16(body, 4u);
            P8(body, static_cast<u8>((max_early_data >> 24) & 0xFFu));
            P8(body, static_cast<u8>((max_early_data >> 16) & 0xFFu));
            P8(body, static_cast<u8>((max_early_data >> 8) & 0xFFu));
            P8(body, static_cast<u8>(max_early_data & 0xFFu));
        }
        else
        {
            P16(body, 0u); // empty extensions
        }
        return Hs(tls::kHandshakeNewSessionTicket, body);
    }

    static Bytes EncodeCryptoFrame(u64 offset, const u8* data, usize len)
    {
        quic::QuicFrame cf{};
        cf.type = quic::kQuicFrameCrypto;
        cf.offset = offset;
        cf.data = data;
        cf.data_len = len;
        Bytes out(len + 32);
        usize w = 0;
        if (!quic::QuicEncodeFrame(cf, out.data(), out.size(), &w))
            return {};
        out.resize(w);
        return out;
    }

    Bytes BuildEncryptedExtensions()
    {
        Bytes exts;
        if (!cfg.omit_alpn && cfg.reply_alpn != nullptr)
        {
            const u8 alen = static_cast<u8>(std::strlen(cfg.reply_alpn));
            P16(exts, tls::kExtAlpn);
            P16(exts, 2u + 1u + alen);
            P16(exts, 1u + alen);
            P8(exts, alen);
            Append(exts, reinterpret_cast<const u8*>(cfg.reply_alpn), alen);
        }
        if (!cfg.omit_quic_tp)
        {
            quic::QuicTransportParams tp{};
            tp.has_original_dcid = true;
            tp.original_dcid = orig_dcid;
            if (cfg.bad_orig_dcid_tp)
                tp.original_dcid.bytes[0] ^= 0xFFu;
            tp.has_initial_scid = true;
            tp.initial_scid = server_scid;
            if (cfg.bad_initial_scid_tp)
                tp.initial_scid.bytes[0] ^= 0xFFu;
            tp.has_max_idle_timeout = true;
            tp.max_idle_timeout = 10000u;
            tp.has_max_udp_payload_size = true;
            tp.max_udp_payload_size = 1452u;
            tp.has_initial_max_data = true;
            tp.initial_max_data = 16384u;
            tp.has_initial_max_stream_data_bidi_local = true;
            tp.initial_max_stream_data_bidi_local = 4096u;
            tp.has_initial_max_stream_data_bidi_remote = true;
            tp.initial_max_stream_data_bidi_remote = 4096u;
            tp.has_initial_max_streams_bidi = true;
            tp.initial_max_streams_bidi = cfg.zero_bidi_streams_tp ? 0u : 4u;

            u8 tp_buf[256] = {};
            usize tp_len = 0;
            (void)quic::QuicEncodeTransportParams(tp, tp_buf, sizeof(tp_buf), &tp_len);
            P16(exts, tls::kExtQuicTransportParams);
            P16(exts, static_cast<u32>(tp_len));
            Append(exts, tp_buf, tp_len);
        }
        Bytes body;
        P16(body, static_cast<u32>(exts.size()));
        Append(body, exts);
        return Hs(tls::kHandshakeEncryptedExtensions, body);
    }

    bool OnClientDatagram(const u8* dgram, usize len)
    {
        if (len == 0)
            return false;

        const bool is_long = ((dgram[0] & 0x80u) != 0u);
        if (is_long)
        {
            quic::QuicLongHeader peek{};
            usize hlen = 0;
            if (!quic::QuicParseLongHeader(dgram, len, &peek, &hlen))
                return false;

            if (peek.type == quic::QuicPacketType::Initial)
            {
                ++initial_dgrams_seen;
                client_initial_len = static_cast<u32>(len);
                if (cfg.silent)
                    return true;
                if (!init_ready)
                {
                    orig_dcid = peek.dcid;
                    client_scid = peek.scid;
                    if (!quic::QuicDeriveInitialSecrets(orig_dcid.bytes, orig_dcid.len, &init_secrets))
                        return false;
                    init_ready = true;
                }
                if (cfg.drop_first_initial && initial_dgrams_seen == 1u)
                    return true; // simulate dropped Initial packet

                quic::QuicLongHeader hdr{};
                u64 pn = 0;
                u8 plain[1500] = {};
                usize pt_len = 0;
                if (!quic::QuicUnprotectInitialPacket(init_secrets.client, dgram, len, last_cli_init_pn, &hdr, &pn,
                                                      plain, sizeof(plain), &pt_len))
                    return false;
                last_cli_init_pn = pn;

                if (cfg.send_close_on_initial)
                {
                    quic::QuicFrame cc{};
                    cc.type = quic::kQuicFrameConnectionCloseTransport;
                    cc.error_code = 0x0Au; // PROTOCOL_VIOLATION
                    Bytes cc_buf(32);
                    usize cw = 0;
                    (void)quic::QuicEncodeFrame(cc, cc_buf.data(), cc_buf.size(), &cw);
                    cc_buf.resize(cw);
                    outbox.push_back(ProtectInitial(cc_buf, false));
                    return true;
                }

                // Extract CRYPTO frame carrying ClientHello.
                Bytes ch;
                usize foff = 0;
                while (foff < pt_len)
                {
                    quic::QuicFrame fr{};
                    usize fc = 0;
                    if (!quic::QuicDecodeFrame(plain + foff, pt_len - foff, &fr, &fc) || fc == 0)
                        return false;
                    foff += fc;
                    if (fr.type == quic::kQuicFrameCrypto)
                        ch.assign(fr.data, fr.data + fr.data_len);
                }
                if (ch.empty())
                    return true;

                u8 cli_pub[32] = {};
                Bytes cli_tp;
                Bytes cli_cookie;
                if (!ParseClientHello(ch.data(), ch.size(), cli_pub, &observed_sni, &observed_alpn, &cli_tp,
                                      &cli_cookie))
                    return false;
                quic::QuicTransportParams parsed_cli_tp{};
                observed_client_tp_valid =
                    quic::QuicDecodeTransportParams(cli_tp.data(), cli_tp.size(), &parsed_cli_tp) &&
                    parsed_cli_tp.has_initial_scid && parsed_cli_tp.initial_scid.len == client_scid.len &&
                    std::memcmp(parsed_cli_tp.initial_scid.bytes, client_scid.bytes, client_scid.len) == 0;

                if ((cfg.send_hrr || cfg.send_hrr_x25519) && !hrr_sent)
                {
                    // Replace CH1 in transcript with synthetic message_hash, then send HRR with cookie.
                    u8 ch1_h[32];
                    crypto::Sha256Hash(ch.data(), static_cast<u32>(ch.size()), ch1_h);
                    u8 mh[4 + 32] = {0xFE, 0x00, 0x00, 0x20};
                    std::memcpy(mh + 4, ch1_h, 32);
                    tls::TranscriptInit(&tr);
                    tls::TranscriptUpdate(&tr, mh, sizeof(mh));

                    Bytes hrr_body;
                    P16(hrr_body, 0x0303);
                    Append(hrr_body, kHrrRandom, 32);
                    P8(hrr_body, 0);
                    P16(hrr_body, tls::kCipherTlsAes128GcmSha256);
                    P8(hrr_body, 0);
                    Bytes exts;
                    P16(exts, 0x002B);
                    P16(exts, 2);
                    P16(exts, tls::kVersionTls13);
                    if (cfg.send_hrr_x25519)
                    {
                        P16(exts, 0x0033);
                        P16(exts, 2);
                        P16(exts, tls::kGroupX25519);
                    }
                    P16(exts, 0x002C);
                    P16(exts, 6);
                    P16(exts, 4);
                    static constexpr u8 kCookie[4] = {0xD0, 0x9E, 0x92, 0x50};
                    Append(exts, kCookie, 4);
                    P16(hrr_body, static_cast<u32>(exts.size()));
                    Append(hrr_body, exts);
                    Bytes hrr_msg = Hs(tls::kHandshakeServerHello, hrr_body);
                    tls::TranscriptUpdate(&tr, hrr_msg.data(), static_cast<u32>(hrr_msg.size()));

                    Bytes cf = EncodeCryptoFrame(srv_init_crypto_off, hrr_msg.data(), hrr_msg.size());
                    srv_init_crypto_off += hrr_msg.size();
                    outbox.push_back(ProtectInitial(cf, false));
                    hrr_sent = true;
                    return true;
                }

                if (cfg.send_hrr && hrr_sent)
                {
                    static constexpr u8 kCookie[4] = {0xD0, 0x9E, 0x92, 0x50};
                    if (cli_cookie.size() != 4 || std::memcmp(cli_cookie.data(), kCookie, 4) != 0)
                        return false;
                }
                else
                {
                    tls::TranscriptInit(&tr);
                }
                tls::TranscriptUpdate(&tr, ch.data(), static_cast<u32>(ch.size()));

                // Server X25519 key pair.
                u8 srv_priv[32];
                u8 srv_pub[32];
                u8 srv_rand[32];
                for (u32 i = 0; i < 32; ++i)
                {
                    srv_priv[i] = static_cast<u8>(0x53u + i);
                    srv_rand[i] = static_cast<u8>(0xB1u + i);
                }
                crypto::X25519Base(srv_pub, srv_priv);

                Bytes sh_body;
                P16(sh_body, 0x0303);
                Append(sh_body, srv_rand, 32);
                P8(sh_body, 0); // empty legacy_session_id_echo
                P16(sh_body, tls::kCipherTlsAes128GcmSha256);
                P8(sh_body, 0);
                Bytes sh_exts;
                P16(sh_exts, 0x002B);
                P16(sh_exts, 2);
                P16(sh_exts, tls::kVersionTls13);
                P16(sh_exts, 0x0033);
                P16(sh_exts, 36);
                P16(sh_exts, tls::kGroupX25519);
                P16(sh_exts, 32);
                Append(sh_exts, srv_pub, 32);
                P16(sh_body, static_cast<u32>(sh_exts.size()));
                Append(sh_body, sh_exts);
                Bytes sh_msg = Hs(tls::kHandshakeServerHello, sh_body);
                tls::TranscriptUpdate(&tr, sh_msg.data(), static_cast<u32>(sh_msg.size()));

                u8 shared[32];
                crypto::X25519(shared, srv_priv, cli_pub);
                u8 hello_h[32];
                tls::TranscriptSnapshot(&tr, hello_h);
                if (!tls::Tls13DeriveHandshakeSecrets(&tls_ks, shared, hello_h))
                    return false;
                if (!quic::QuicDerivePacketKeys(tls_ks.server_handshake_traffic_secret, &hs_server_keys) ||
                    !quic::QuicDerivePacketKeys(tls_ks.client_handshake_traffic_secret, &hs_client_keys))
                    return false;

                // Build EncryptedExtensions, Certificate, CertificateVerify, Finished.
                Bytes ee_msg = BuildEncryptedExtensions();
                if (cfg.inject_ee_in_initial)
                {
                    // Attack: append plaintext EncryptedExtensions into Initial CRYPTO stream after ServerHello.
                    Bytes bad_init = sh_msg;
                    Append(bad_init, ee_msg);
                    Bytes cf = EncodeCryptoFrame(srv_init_crypto_off, bad_init.data(), bad_init.size());
                    outbox.push_back(ProtectInitial(cf, false));
                    return true;
                }

                tls::TranscriptUpdate(&tr, ee_msg.data(), static_cast<u32>(ee_msg.size()));

                const u8* cert_der = cfg.use_rsa ? kRsaCertDer : kEcCertDer;
                const u32 cert_len =
                    cfg.use_rsa ? static_cast<u32>(sizeof(kRsaCertDer)) : static_cast<u32>(sizeof(kEcCertDer));
                Bytes cert_body;
                P8(cert_body, 0); // empty context
                P24(cert_body, 3u + cert_len + 2u);
                P24(cert_body, cert_len);
                Append(cert_body, cert_der, cert_len);
                P16(cert_body, 0);
                Bytes cert_msg = Hs(tls::kHandshakeCertificate, cert_body);
                tls::TranscriptUpdate(&tr, cert_msg.data(), static_cast<u32>(cert_msg.size()));

                u8 cv_hash[32];
                tls::TranscriptSnapshot(&tr, cv_hash);
                Bytes sig = SignServerCertVerify(cfg.use_rsa, cv_hash);
                if (cfg.tamper_cert_verify && !sig.empty())
                    sig.back() ^= 0x01u;
                Bytes cv_body;
                P16(cv_body, cfg.use_rsa ? tls::kSigRsaPssRsaeSha256 : tls::kSigEcdsaSecp256r1Sha256);
                P16(cv_body, static_cast<u32>(sig.size()));
                Append(cv_body, sig);
                Bytes cv_msg = Hs(tls::kHandshakeCertificateVerify, cv_body);
                tls::TranscriptUpdate(&tr, cv_msg.data(), static_cast<u32>(cv_msg.size()));

                u8 fin_hash[32];
                tls::TranscriptSnapshot(&tr, fin_hash);
                u8 sfin_vd[32];
                if (!tls::Tls13FinishedVerifyData(tls_ks.server_handshake_traffic_secret, fin_hash, sfin_vd))
                    return false;
                if (cfg.tamper_server_finished)
                    sfin_vd[31] ^= 0x01u;
                Bytes sfin_msg = Hs(tls::kHandshakeFinished, Bytes(sfin_vd, sfin_vd + 32));
                tls::TranscriptUpdate(&tr, sfin_msg.data(), static_cast<u32>(sfin_msg.size()));

                u8 hs_done_hash[32];
                tls::TranscriptSnapshot(&tr, hs_done_hash);
                if (!tls::Tls13DeriveApplicationSecrets(&tls_ks, hs_done_hash))
                    return false;
                if (!quic::QuicDerivePacketKeys(tls_ks.server_application_traffic_secret, &app_server_keys) ||
                    !quic::QuicDerivePacketKeys(tls_ks.client_application_traffic_secret, &app_client_keys))
                    return false;

                Bytes init_cf = EncodeCryptoFrame(srv_init_crypto_off, sh_msg.data(), sh_msg.size());
                if (cfg.inject_ooo_init_trailing)
                {
                    // Attack (RFC 9001 §4.1.3): out-of-order trailing bytes past a gap after ServerHello.
                    static constexpr u8 kExtra[4] = {0x08u, 0x00u, 0x00u, 0x00u};
                    Append(init_cf,
                           EncodeCryptoFrame(srv_init_crypto_off + sh_msg.size() + 8u, kExtra, sizeof(kExtra)));
                }
                srv_init_crypto_off += sh_msg.size();
                Bytes init_pkt = ProtectInitial(init_cf, cfg.tamper_initial_tag);

                Bytes hs_stream;
                Append(hs_stream, ee_msg);
                Append(hs_stream, cert_msg);
                Append(hs_stream, cv_msg);
                Append(hs_stream, sfin_msg);

                if (cfg.send_stream_in_handshake)
                {
                    // Attack: embed forbidden STREAM frame inside Handshake packet.
                    static constexpr u8 kJunk[4] = {1, 2, 3, 4};
                    quic::QuicFrame sf{};
                    sf.type = quic::kQuicFrameStreamBase;
                    sf.stream_id = 0;
                    sf.data = kJunk;
                    sf.data_len = sizeof(kJunk);
                    sf.stream_has_length = true;
                    Bytes sf_buf(32);
                    usize sw = 0;
                    (void)quic::QuicEncodeFrame(sf, sf_buf.data(), sf_buf.size(), &sw);
                    sf_buf.resize(sw);
                    Bytes hs_pkt = ProtectHandshake(sf_buf, false);
                    outbox.push_back(init_pkt);
                    outbox.push_back(hs_pkt);
                    hs_sent = true;
                    return true;
                }

                if (cfg.send_ncid_in_handshake)
                {
                    // Attack (RFC 9000 Table 3): NEW_CONNECTION_ID forbidden in Handshake packet.
                    quic::QuicFrame ncid{};
                    ncid.type = quic::kQuicFrameNewConnectionId;
                    ncid.sequence_number = 1;
                    ncid.retire_prior_to = 0;
                    ncid.new_cid.len = 8;
                    for (u8 i = 0; i < 8; ++i)
                        ncid.new_cid.bytes[i] = static_cast<u8>(0xE0u + i);
                    Bytes nbuf(64);
                    usize nw = 0;
                    (void)quic::QuicEncodeFrame(ncid, nbuf.data(), nbuf.size(), &nw);
                    nbuf.resize(nw);
                    outbox.push_back(init_pkt);
                    outbox.push_back(ProtectHandshake(nbuf, false));
                    hs_sent = true;
                    return true;
                }

                if (cfg.withhold_all_hs_until_probe)
                {
                    // Send only Initial (ServerHello); hold entire Handshake flight until client sends
                    // a Handshake timeout probe (RFC 9000 §8.1 / §13.2.1).
                    pending_hs_tail = ProtectHandshake(EncodeCryptoFrame(0, hs_stream.data(), hs_stream.size()), false);
                    outbox.push_back(init_pkt);
                }
                else if (cfg.gate_hs_flight_on_ack)
                {
                    // Simulate RFC 9000 §8.1 anti-amplification: send Initial + first half of Handshake,
                    // withholding the remainder until the client transmits a Handshake ACK/probe.
                    const usize split = hs_stream.size() / 2;
                    Bytes p0 = ProtectHandshake(EncodeCryptoFrame(0, hs_stream.data(), split), false);
                    pending_hs_tail = ProtectHandshake(
                        EncodeCryptoFrame(split, hs_stream.data() + split, hs_stream.size() - split), false);
                    outbox.push_back(init_pkt);
                    outbox.push_back(p0);
                }
                else if (cfg.fragment_hs_crypto)
                {
                    outbox.push_back(init_pkt);
                    // Split into 3 chunks and deliver OUT OF ORDER: chunk 2, chunk 0, chunk 1.
                    const usize c0 = hs_stream.size() / 3;
                    const usize c1 = (hs_stream.size() * 2) / 3;
                    Bytes p2 =
                        ProtectHandshake(EncodeCryptoFrame(c1, hs_stream.data() + c1, hs_stream.size() - c1), false);
                    Bytes p0 = ProtectHandshake(EncodeCryptoFrame(0, hs_stream.data(), c0), false);
                    Bytes p1 = ProtectHandshake(EncodeCryptoFrame(c0, hs_stream.data() + c0, c1 - c0), false);
                    outbox.push_back(p2);
                    outbox.push_back(p0);
                    outbox.push_back(p1);
                }
                else
                {
                    Bytes hs_cf = EncodeCryptoFrame(0, hs_stream.data(), hs_stream.size());
                    if (cfg.inject_ooo_hs_trailing)
                    {
                        static constexpr u8 kExtra[4] = {0x04u, 0x00u, 0x00u, 0x00u};
                        Append(hs_cf, EncodeCryptoFrame(hs_stream.size() + 8u, kExtra, sizeof(kExtra)));
                    }
                    Bytes hs_pkt = ProtectHandshake(hs_cf, cfg.tamper_hs_tag);
                    if (cfg.replay_hs_packet)
                    {
                        outbox.push_back(init_pkt);
                        // Send the exact same protected Handshake packet twice (same PN).
                        outbox.push_back(hs_pkt);
                        outbox.push_back(hs_pkt);
                    }
                    else if (cfg.retransmit_hs_crypto_after_fin)
                    {
                        // Fresh-PN consistent retransmission of already-consumed [0..64) bytes.
                        Bytes dup_cf =
                            EncodeCryptoFrame(0, hs_stream.data(), 64u < hs_stream.size() ? 64u : hs_stream.size());
                        Bytes dup_pkt = ProtectHandshake(dup_cf, false);
                        outbox.push_back(init_pkt);
                        outbox.push_back(hs_pkt);
                        outbox.push_back(dup_pkt);
                    }
                    else if (cfg.send_extra_hs_crypto_after_fin)
                    {
                        static constexpr u8 kExtra[4] = {0x04u, 0x00u, 0x00u, 0x00u};
                        Bytes extra_pkt =
                            ProtectHandshake(EncodeCryptoFrame(hs_stream.size(), kExtra, sizeof(kExtra)), false);
                        outbox.push_back(init_pkt);
                        outbox.push_back(hs_pkt);
                        outbox.push_back(extra_pkt);
                    }
                    else if (cfg.coalesce_reserved_bit_init_before_valid)
                    {
                        // B2: authenticated Initial with illegal 0x0C reserved bits coalesced BEFORE
                        // valid Initial + Handshake; client MUST abort with QuicProtocolError, not skip!
                        Bytes bad_init = ProtectInitialWithReservedBits(Bytes{0x01u, 0x00u, 0x00u, 0x00u});
                        Bytes coalesced = bad_init;
                        Append(coalesced, init_pkt);
                        Append(coalesced, hs_pkt);
                        outbox.push_back(coalesced);
                    }
                    else if (cfg.standalone_reorder_hs_before_init)
                    {
                        // B1: separate UDP datagrams arriving reordered: Handshake BEFORE Initial, then valid flight.
                        outbox.push_back(hs_pkt);
                        outbox.push_back(init_pkt);
                        outbox.push_back(hs_pkt);
                    }
                    else if (cfg.standalone_early_1rtt_before_hs)
                    {
                        // B1: early 1-RTT packet arrives in its own datagram before Handshake completes.
                        Bytes early_1rtt = Protect1Rtt(Bytes{0x01u, 0x00u, 0x00u, 0x00u}, false, false);
                        outbox.push_back(init_pkt);
                        outbox.push_back(early_1rtt);
                        outbox.push_back(hs_pkt);
                    }
                    else if (cfg.send_unsent_ack_pn)
                    {
                        // I4: Handshake ACK acknowledging unsent PN 99 (client has sent 0 Handshake PNs).
                        quic::QuicFrame ack{};
                        ack.type = quic::kQuicFrameAck;
                        ack.largest_acked = 99u;
                        ack.ack_delay = 0u;
                        ack.first_ack_range = 0u;
                        Bytes abuf(32);
                        usize aw = 0;
                        (void)quic::QuicEncodeFrame(ack, abuf.data(), abuf.size(), &aw);
                        abuf.resize(aw);
                        outbox.push_back(init_pkt);
                        outbox.push_back(ProtectHandshake(abuf, false));
                    }
                    else if (cfg.coalesce_bad_hs_before_init)
                    {
                        // Prepend an unavailable-key Handshake packet BEFORE valid Initial + Handshake
                        // (kept well within the 1500-byte UDP datagram MTU).
                        Bytes dummy_hs = ProtectHandshake(Bytes{0x01u, 0x00u, 0x00u, 0x00u}, false);
                        Bytes coalesced = dummy_hs;
                        Append(coalesced, init_pkt);
                        Append(coalesced, hs_pkt);
                        outbox.push_back(coalesced);
                    }
                    else if (cfg.coalesce_init_hs)
                    {
                        Bytes coalesced = init_pkt;
                        Append(coalesced, hs_pkt);
                        outbox.push_back(coalesced);
                    }
                    else
                    {
                        outbox.push_back(init_pkt);
                        outbox.push_back(hs_pkt);
                    }
                }
                hs_sent = true;
                return true;
            }

            if (cfg.silent)
                return true;
            if (peek.type == quic::QuicPacketType::Handshake)
            {
                ++hs_packets_seen;
                quic::QuicLongHeader hdr{};
                u64 pn = 0;
                u8 plain[1500] = {};
                usize pt_len = 0;
                if (!quic::QuicUnprotectHandshakePacket(hs_client_keys, dgram, len, 0, &hdr, &pn, plain, sizeof(plain),
                                                        &pt_len))
                    return false;
                bool saw_ack = false;
                bool saw_ping = false;
                bool saw_fin = false;
                usize foff = 0;
                while (foff < pt_len)
                {
                    quic::QuicFrame fr{};
                    usize fc = 0;
                    if (!quic::QuicDecodeFrame(plain + foff, pt_len - foff, &fr, &fc) || fc == 0)
                        return false;
                    foff += fc;
                    if (fr.type == quic::kQuicFrameAck || fr.type == quic::kQuicFrameAckEcn)
                    {
                        saw_ack = true;
                        last_hs_first_ack_range = fr.first_ack_range;
                    }
                    if (fr.type == quic::kQuicFramePing)
                        saw_ping = true;
                    if (fr.type == quic::kQuicFrameCrypto && fr.data_len == 36 && fr.data[0] == tls::kHandshakeFinished)
                    {
                        saw_fin = true;
                        if (!(cfg.drop_first_client_fin_and_send_preconfirm_ncid && !dropped_first_fin))
                        {
                            u8 h[32];
                            tls::TranscriptSnapshot(&tr, h);
                            if (tls::Tls13VerifyFinished(tls_ks.client_handshake_traffic_secret, h, fr.data + 4, 32))
                                client_fin_verified = true;
                        }
                    }
                }
                if (saw_ack)
                    ++hs_acks_seen;
                if (saw_ping)
                    ++hs_pings_seen;
                if ((saw_ack || saw_ping) && !pending_hs_tail.empty())
                {
                    outbox.push_back(std::move(pending_hs_tail));
                    pending_hs_tail.clear();
                }
                if (saw_fin && cfg.drop_first_client_fin_and_send_preconfirm_ncid && !dropped_first_fin)
                {
                    // Drop the first Client Finished and send a pre-confirmation 1-RTT packet carrying
                    // NEW_CONNECTION_ID + NEW_TOKEN (NO HANDSHAKE_DONE, NO ACK, NO STREAM 0).
                    dropped_first_fin = true;
                    Bytes pt;
                    quic::QuicFrame ncid{};
                    ncid.type = quic::kQuicFrameNewConnectionId;
                    ncid.sequence_number = 1;
                    ncid.retire_prior_to = 0;
                    ncid.new_cid.len = 8;
                    for (u8 i = 0; i < 8; ++i)
                        ncid.new_cid.bytes[i] = static_cast<u8>(0xF0u + i);
                    Bytes nbuf(64);
                    usize nw = 0;
                    (void)quic::QuicEncodeFrame(ncid, nbuf.data(), nbuf.size(), &nw);
                    nbuf.resize(nw);
                    Append(pt, nbuf);

                    static constexpr u8 kTok[4] = {0x11, 0x22, 0x33, 0x44};
                    quic::QuicFrame nt{};
                    nt.type = quic::kQuicFrameNewToken;
                    nt.data = kTok;
                    nt.data_len = sizeof(kTok);
                    Bytes tbuf(32);
                    usize tw = 0;
                    (void)quic::QuicEncodeFrame(nt, tbuf.data(), tbuf.size(), &tw);
                    tbuf.resize(tw);
                    Append(pt, tbuf);
                    outbox.push_back(Protect1Rtt(pt, false, false));
                }
                return true;
            }
            return false;
        }

        // 1-RTT Short Header packet from client.
        quic::QuicShortHeader shdr{};
        u64 pn = 0;
        u8 plain[1500] = {};
        usize pt_len = 0;
        if (!quic::QuicUnprotectShortPacket(app_client_keys, server_scid.len, dgram, len, 0, &shdr, &pn, plain,
                                            sizeof(plain), &pt_len))
            return false;

        usize foff = 0;
        while (foff < pt_len)
        {
            quic::QuicFrame fr{};
            usize fc = 0;
            if (!quic::QuicDecodeFrame(plain + foff, pt_len - foff, &fr, &fc) || fc == 0)
                return false;
            foff += fc;
            if (fr.type == quic::kQuicFramePathResponse)
            {
                bool ok = true;
                for (u32 i = 0; i < 8u; ++i)
                {
                    if (fr.path_data[i] != static_cast<u8>(0x70u + i))
                        ok = false;
                }
                if (ok)
                    path_response_matched = true;
                continue;
            }
            if (fr.type == quic::kQuicFrameConnectionCloseApp || fr.type == quic::kQuicFrameConnectionCloseTransport)
            {
                close_received = true;
                close_error_code = fr.error_code;
                continue;
            }
            if (fr.type >= quic::kQuicFrameStreamBase && fr.type <= quic::kQuicFrameStreamMax && fr.stream_id == 0)
            {
                last_1rtt_plain_len = pt_len;
                if (cfg.require_client_fin && !client_fin_verified)
                    return true; // wait until client retransmits and verifies Client Finished

                if (cfg.send_1rtt_reset_stream0)
                {
                    quic::QuicFrame rs{};
                    rs.type = quic::kQuicFrameResetStream;
                    rs.stream_id = 0;
                    rs.error_code = 0x02u;
                    rs.final_size = 0;
                    Bytes rbuf(32);
                    usize rw = 0;
                    (void)quic::QuicEncodeFrame(rs, rbuf.data(), rbuf.size(), &rw);
                    rbuf.resize(rw);
                    outbox.push_back(Protect1Rtt(rbuf, false, false));
                    return true;
                }
                if (cfg.send_max_stream_data_stream4)
                {
                    quic::QuicFrame msd{};
                    msd.type = quic::kQuicFrameMaxStreamData;
                    msd.stream_id = 4u;
                    msd.max_data = 4096u;
                    Bytes mbuf(32);
                    usize mw = 0;
                    (void)quic::QuicEncodeFrame(msd, mbuf.data(), mbuf.size(), &mw);
                    mbuf.resize(mw);
                    outbox.push_back(Protect1Rtt(mbuf, false, false));
                    return true;
                }
                if (cfg.send_malformed_nst || cfg.send_nst_bad_early_data)
                {
                    Bytes nst =
                        BuildNewSessionTicket(/*ticket_len=*/32u, /*include_early_data=*/cfg.send_nst_bad_early_data,
                                              /*max_early_data=*/0x00001000u, /*malformed=*/cfg.send_malformed_nst);
                    outbox.push_back(Protect1Rtt(EncodeCryptoFrame(0, nst.data(), nst.size()), false, false));
                    return true;
                }
                if (cfg.send_1rtt_key_update || cfg.send_1rtt_cert_request)
                {
                    const u8 mtype =
                        cfg.send_1rtt_key_update ? tls::kHandshakeKeyUpdate : tls::kHandshakeCertificateRequest;
                    Bytes body = cfg.send_1rtt_key_update ? Bytes{0x00u} : Bytes{0x00u, 0x00u, 0x00u};
                    Bytes msg = Hs(mtype, body);
                    outbox.push_back(Protect1Rtt(EncodeCryptoFrame(0, msg.data(), msg.size()), false, false));
                    return true;
                }

                const u8* q_dns = nullptr;
                usize q_len = 0;
                if (!doq::DoqDecodeStreamMessage(fr.data, fr.data_len, &q_dns, &q_len))
                    return false;
                if (q_len < 17)
                    return false;
                const u16 qtype = static_cast<u16>((static_cast<u16>(q_dns[q_len - 4]) << 8) | q_dns[q_len - 3]);
                Bytes dns_resp(q_dns, q_dns + q_len);
                if (cfg.send_nonzero_dns_txid)
                {
                    dns_resp[0] = 0x12u;
                    dns_resp[1] = 0x34u;
                }
                if (cfg.uppercase_dns_qname)
                {
                    for (usize i = 12; i < q_len - 4; ++i)
                    {
                        if (dns_resp[i] >= 'a' && dns_resp[i] <= 'z')
                            dns_resp[i] = static_cast<u8>(dns_resp[i] - ('a' - 'A'));
                    }
                }
                if (cfg.wrong_dns_qname && q_len > 14)
                    dns_resp[13] ^= 0x01u;
                if (cfg.wrong_dns_qtype)
                {
                    const u16 other = (qtype == static_cast<u16>(doh::DohRecordType::A))
                                          ? static_cast<u16>(doh::DohRecordType::AAAA)
                                          : static_cast<u16>(doh::DohRecordType::A);
                    dns_resp[q_len - 4] = static_cast<u8>((other >> 8) & 0xFFu);
                    dns_resp[q_len - 3] = static_cast<u8>(other & 0xFFu);
                }
                if (cfg.answer_nxdomain)
                {
                    dns_resp[2] = 0x81u;
                    dns_resp[3] = 0x83u; // NXDOMAIN
                }
                else
                {
                    dns_resp[2] = 0x81u;
                    dns_resp[3] = 0x80u;
                    dns_resp[7] = 1u;
                    P8(dns_resp, 0xC0u);
                    P8(dns_resp, 0x0Cu);
                    P16(dns_resp, qtype);
                    P16(dns_resp, 1u);
                    P8(dns_resp, 0);
                    P8(dns_resp, 0);
                    P8(dns_resp, 1);
                    P8(dns_resp, 0x2Cu);
                    if (qtype == static_cast<u16>(doh::DohRecordType::AAAA))
                    {
                        P16(dns_resp, 16u);
                        Append(dns_resp, cfg.answer_ipv6, 16);
                    }
                    else
                    {
                        P16(dns_resp, 4u);
                        Append(dns_resp, cfg.answer_ipv4, 4);
                    }
                }
                if (cfg.set_dns_tc)
                    dns_resp[2] |= 0x02u; // TC=1
                if (cfg.set_dns_opcode)
                    dns_resp[2] |= 0x08u; // OPCODE=1 (IQUERY)

                Bytes stream_payload(2 + dns_resp.size());
                usize slen = 0;
                if (!doq::DoqEncodeStreamMessage(dns_resp.data(), dns_resp.size(), stream_payload.data(),
                                                 stream_payload.size(), &slen))
                    return false;
                stream_payload.resize(slen);
                if (cfg.trailing_stream_bytes)
                    stream_payload.push_back(0xEEu);

                auto send_chunk = [&](usize off, usize clen, bool fin)
                {
                    quic::QuicFrame sf{};
                    sf.type = quic::kQuicFrameStreamBase;
                    sf.stream_id = 0;
                    sf.offset = off;
                    sf.data = stream_payload.data() + off;
                    sf.data_len = clen;
                    sf.stream_has_offset = (off != 0);
                    sf.stream_has_length = true;
                    sf.stream_fin = fin;
                    Bytes fbuf(clen + 32);
                    usize fw = 0;
                    (void)quic::QuicEncodeFrame(sf, fbuf.data(), fbuf.size(), &fw);
                    fbuf.resize(fw);
                    outbox.push_back(Protect1Rtt(fbuf, cfg.tamper_1rtt_tag, cfg.set_1rtt_key_phase));
                };

                if (cfg.fragment_stream_resp && stream_payload.size() >= 9)
                {
                    const usize c0 = stream_payload.size() / 3;
                    const usize c1 = (stream_payload.size() * 2) / 3;
                    // Out-of-order: chunk 2 (FIN), chunk 0, chunk 1.
                    send_chunk(c1, stream_payload.size() - c1, true);
                    send_chunk(0, c0, false);
                    send_chunk(c0, c1 - c0, false);
                }
                else
                {
                    Bytes pt;
                    if (cfg.send_1rtt_control_frames)
                    {
                        auto push_f = [&](const quic::QuicFrame& f)
                        {
                            Bytes fb(96);
                            usize fw = 0;
                            (void)quic::QuicEncodeFrame(f, fb.data(), fb.size(), &fw);
                            fb.resize(fw);
                            Append(pt, fb);
                        };
                        quic::QuicFrame ncid{};
                        ncid.type = quic::kQuicFrameNewConnectionId;
                        ncid.sequence_number = 1;
                        ncid.retire_prior_to = 0;
                        ncid.new_cid.len = 8;
                        for (u8 i = 0; i < 8; ++i)
                            ncid.new_cid.bytes[i] = static_cast<u8>(0xD0u + i);
                        for (u32 i = 0; i < 16; ++i)
                            ncid.stateless_reset_token[i] = static_cast<u8>(0xA0u + i);
                        push_f(ncid);

                        static constexpr u8 kTok[6] = {1, 2, 3, 4, 5, 6};
                        quic::QuicFrame nt{};
                        nt.type = quic::kQuicFrameNewToken;
                        nt.data = kTok;
                        nt.data_len = sizeof(kTok);
                        push_f(nt);

                        quic::QuicFrame msd{};
                        msd.type = quic::kQuicFrameMaxStreamData;
                        msd.stream_id = 0;
                        msd.max_data = 8192;
                        push_f(msd);

                        quic::QuicFrame msb{};
                        msb.type = quic::kQuicFrameMaxStreamsBidi;
                        msb.max_streams = 8;
                        push_f(msb);

                        quic::QuicFrame db{};
                        db.type = quic::kQuicFrameDataBlocked;
                        db.max_data = 16384;
                        push_f(db);

                        quic::QuicFrame pc{};
                        pc.type = quic::kQuicFramePathChallenge;
                        for (u32 i = 0; i < 8; ++i)
                            pc.path_data[i] = static_cast<u8>(0x70u + i);
                        push_f(pc);
                    }
                    if (cfg.send_multi_nst_over_4k)
                    {
                        // B3: 6 valid 800-byte RFC 8446 §4.6.1 NewSessionTicket messages (> 4800 B cumulative)
                        // in separate 1-RTT packets before the DNS response.
                        u64 off_nst = 0;
                        for (u32 k = 0; k < 6u; ++k)
                        {
                            Bytes nst = BuildNewSessionTicket(/*ticket_len=*/780u, /*include_early_data=*/(k == 0u),
                                                              /*max_early_data=*/0xFFFFFFFFu, /*malformed=*/false);
                            outbox.push_back(
                                Protect1Rtt(EncodeCryptoFrame(off_nst, nst.data(), nst.size()), false, false));
                            off_nst += nst.size();
                        }
                    }
                    if (cfg.send_1rtt_new_session_ticket)
                    {
                        Bytes nst = BuildNewSessionTicket(/*ticket_len=*/32u, /*include_early_data=*/true,
                                                          /*max_early_data=*/0xFFFFFFFFu, /*malformed=*/false);
                        Append(pt, EncodeCryptoFrame(0, nst.data(), nst.size()));
                    }
                    // Include HANDSHAKE_DONE + STREAM 0 in one 1-RTT packet.
                    P8(pt, static_cast<u8>(quic::kQuicFrameHandshakeDone));
                    quic::QuicFrame sf{};
                    sf.type = quic::kQuicFrameStreamBase;
                    sf.stream_id = 0;
                    sf.offset = 0;
                    sf.data = stream_payload.data();
                    sf.data_len = stream_payload.size();
                    sf.stream_has_length = true;
                    sf.stream_fin = true;
                    Bytes fbuf(stream_payload.size() + 32);
                    usize fw = 0;
                    (void)quic::QuicEncodeFrame(sf, fbuf.data(), fbuf.size(), &fw);
                    fbuf.resize(fw);
                    Append(pt, fbuf);
                    if (cfg.tamper_then_valid_1rtt)
                        outbox.push_back(Protect1Rtt(pt, /*tamper=*/true, false));
                    outbox.push_back(Protect1Rtt(pt, cfg.tamper_1rtt_tag, cfg.set_1rtt_key_phase));
                }
            }
        }
        return true;
    }
};

inline i64 InMemoryDoqSend(void* ctx, const u8* data, u32 len)
{
    auto* srv = static_cast<DoqTestServer*>(ctx);
    return srv->OnClientDatagram(data, len) ? static_cast<i64>(len) : -1;
}

inline i64 InMemoryDoqRecv(void* ctx, u8* buf, u32 cap)
{
    auto* srv = static_cast<DoqTestServer*>(ctx);
    if (srv->outbox.empty())
        return 0; // timeout -> triggers client retry or Timeout
    const Bytes pkt = std::move(srv->outbox.front());
    srv->outbox.pop_front();
    if (pkt.size() > cap)
        return -1;
    std::memcpy(buf, pkt.data(), pkt.size());
    return static_cast<i64>(pkt.size());
}

} // namespace doq_test
