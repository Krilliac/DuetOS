/*
 * DuetOS — ChaCha20-Poly1305 (RFC 8439) security adapter.
 *
 * Thin fail-closed adapter over `crypto::ChaCha20Poly1305Seal` / `Open`
 * so the kernel carries a single AEAD implementation. See
 * chacha20_poly1305.h for the public contract.
 */

#include "security/chacha20_poly1305.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/chacha20_poly1305.h"
#include "crypto/wipe.h"
#include "util/types.h"

namespace duetos::security
{

static_assert(kChaCha20KeyBytes == crypto::kChaCha20KeyBytes, "security/crypto AEAD key size drift");
static_assert(kChaCha20NonceBytes == crypto::kChaCha20NonceBytes, "security/crypto AEAD nonce size drift");
static_assert(kPoly1305TagBytes == crypto::kPoly1305TagBytes, "security/crypto AEAD tag size drift");

namespace
{

bool BytesEq(const u8* a, const u8* b, u32 n)
{
    u8 diff = 0;
    for (u32 i = 0; i < n; ++i)
        diff |= static_cast<u8>(a[i] ^ b[i]);
    return diff == 0;
}

} // namespace

bool ChaCha20Poly1305Encrypt(const u8 key[kChaCha20KeyBytes], const u8 nonce[kChaCha20NonceBytes], const u8* ad,
                             u32 ad_len, const u8* pt, u32 pt_len, u8* ct, u8 tag[kPoly1305TagBytes])
{
    if (crypto::ChaCha20Poly1305Seal(key, nonce, ad, ad_len, pt, pt_len, ct, tag))
        return true;
    // Never leave stale bytes in a caller's tag buffer that could be sealed as a MAC.
    if (tag != nullptr)
        crypto::VolatileZero(tag, kPoly1305TagBytes);
    return false;
}

bool ChaCha20Poly1305Decrypt(const u8 key[kChaCha20KeyBytes], const u8 nonce[kChaCha20NonceBytes], const u8* ad,
                             u32 ad_len, const u8* ct, u32 ct_len, const u8 tag[kPoly1305TagBytes], u8* pt)
{
    return crypto::ChaCha20Poly1305Open(key, nonce, ad, ad_len, ct, ct_len, tag, pt);
}

void ChaCha20Poly1305SelfTest()
{
    arch::SerialWrite("[chacha20poly1305] self-test: RFC 8439 vectors\n");

    // RFC 8439 §2.8.2 — AEAD test vector.
    static const u8 kKey[32] = {0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a,
                                0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95,
                                0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f};
    static const u8 kNonce[12] = {0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
    static const u8 kAd[12] = {0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};
    static const char kPlaintext[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
                                     "the future, sunscreen would be it.";
    const u32 pt_len = static_cast<u32>(sizeof(kPlaintext) - 1);

    static const u8 kExpectedCt[114] = {
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2, 0xa4,
        0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe,
        0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde,
        0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f,
        0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa,
        0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b,
        0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16};
    static const u8 kExpectedTag[16] = {0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
                                        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91};

    u8 ct[114];
    u8 tag[16];
    if (!ChaCha20Poly1305Encrypt(kKey, kNonce, kAd, 12, reinterpret_cast<const u8*>(kPlaintext), pt_len, ct, tag))
        duetos::core::Panic("chacha20poly1305", "self-test: encrypt rejected valid arguments");
    if (!BytesEq(ct, kExpectedCt, pt_len))
        duetos::core::Panic("chacha20poly1305", "self-test: ciphertext mismatch");
    if (!BytesEq(tag, kExpectedTag, 16))
        duetos::core::Panic("chacha20poly1305", "self-test: tag mismatch");

    // Round-trip decrypt: must succeed and reproduce plaintext.
    u8 pt2[114];
    if (!ChaCha20Poly1305Decrypt(kKey, kNonce, kAd, 12, ct, pt_len, tag, pt2))
        duetos::core::Panic("chacha20poly1305", "self-test: decrypt rejected its own output");
    if (!BytesEq(pt2, reinterpret_cast<const u8*>(kPlaintext), pt_len))
        duetos::core::Panic("chacha20poly1305", "self-test: decrypted plaintext mismatch");

    // Tampered tag — single bit flip — must reject.
    u8 bad_tag[16];
    for (u32 i = 0; i < 16; ++i)
        bad_tag[i] = tag[i];
    bad_tag[0] ^= 0x01;
    if (ChaCha20Poly1305Decrypt(kKey, kNonce, kAd, 12, ct, pt_len, bad_tag, pt2))
        duetos::core::Panic("chacha20poly1305", "self-test: tampered tag accepted");

    // Tampered ciphertext — single bit flip — must reject.
    u8 bad_ct[114];
    for (u32 i = 0; i < pt_len; ++i)
        bad_ct[i] = ct[i];
    bad_ct[0] ^= 0x01;
    if (ChaCha20Poly1305Decrypt(kKey, kNonce, kAd, 12, bad_ct, pt_len, tag, pt2))
        duetos::core::Panic("chacha20poly1305", "self-test: tampered ciphertext accepted");

    // Tampered AD — single bit flip — must reject.
    u8 bad_ad[12];
    for (u32 i = 0; i < 12; ++i)
        bad_ad[i] = kAd[i];
    bad_ad[0] ^= 0x01;
    if (ChaCha20Poly1305Decrypt(kKey, kNonce, bad_ad, 12, ct, pt_len, tag, pt2))
        duetos::core::Panic("chacha20poly1305", "self-test: tampered AD accepted");

    // Invalid arguments (null AD with non-zero length) must refuse and zero
    // the tag rather than leave stale bytes a caller could seal.
    u8 refused_tag[16];
    for (u32 i = 0; i < 16; ++i)
        refused_tag[i] = 0xA5;
    if (ChaCha20Poly1305Encrypt(kKey, kNonce, nullptr, 12, reinterpret_cast<const u8*>(kPlaintext), pt_len, ct,
                                refused_tag))
        duetos::core::Panic("chacha20poly1305", "self-test: encrypt accepted null AD with non-zero length");
    for (u32 i = 0; i < 16; ++i)
    {
        if (refused_tag[i] != 0)
            duetos::core::Panic("chacha20poly1305", "self-test: refused encrypt left a non-zero tag");
    }

    arch::SerialWrite("[chacha20poly1305] self-test: PASS\n");
}

} // namespace duetos::security
