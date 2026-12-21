/*
 * DuetOS — duet-pkg pure cryptographic & pin-verification core.
 *
 * Header-only (static inline) freestanding C11 / C++23 module shared by the
 * on-target ring-3 binary (`userland/native-apps/duet-pkg/duet-pkg.c`) and
 * the host regression test (`tests/host/test_duet_pkg_core.cpp`).
 *
 * Crypto provenance: clean-room reference of FIPS 180-4 §6.2 SHA-256
 * (64-byte block, 32-byte digest, §4.2.2 K constants). Constant-time digest
 * comparison via bitwise XOR accumulation.
 */
#ifndef DUET_PKG_CORE_H
#define DUET_PKG_CORE_H

#include <stddef.h>
#include <stdint.h>

#define DUETPKG_SHA256_BYTES 32u
#define DUETPKG_SHA256_BLOCK_BYTES 64u
#define DUETPKG_SHA256_HEX_LEN 64u
#define DUETPKG_MAX_PACKAGE_BYTES (4u * 1024u * 1024u)

typedef struct DuetPkgSha256Ctx
{
    uint32_t h[8];
    uint64_t bytes_processed;
    uint8_t buf[DUETPKG_SHA256_BLOCK_BYTES];
    uint32_t buf_len;
} DuetPkgSha256Ctx;

typedef enum DuetPkgVerifyStatus
{
    DUETPKG_VERIFY_OK = 0,
    DUETPKG_VERIFY_BAD_PIN = 1,
    DUETPKG_VERIFY_HASH_MISMATCH = 2,
    DUETPKG_VERIFY_BAD_ARG = 3
} DuetPkgVerifyStatus;

static const uint32_t kDuetPkgSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static inline uint32_t DuetPkgRotR(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static inline void DuetPkgSha256Init(DuetPkgSha256Ctx* c)
{
    c->h[0] = 0x6a09e667u;
    c->h[1] = 0xbb67ae85u;
    c->h[2] = 0x3c6ef372u;
    c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu;
    c->h[5] = 0x9b05688cu;
    c->h[6] = 0x1f83d9abu;
    c->h[7] = 0x5be0cd19u;
    c->bytes_processed = 0u;
    c->buf_len = 0u;
}

static inline void DuetPkgSha256Compress(DuetPkgSha256Ctx* c, const uint8_t block[DUETPKG_SHA256_BLOCK_BYTES])
{
    uint32_t w[64];
    for (uint32_t i = 0u; i < 16u; ++i)
    {
        const uint32_t b0 = (uint32_t)block[i * 4u + 0u];
        const uint32_t b1 = (uint32_t)block[i * 4u + 1u];
        const uint32_t b2 = (uint32_t)block[i * 4u + 2u];
        const uint32_t b3 = (uint32_t)block[i * 4u + 3u];
        w[i] = (b0 << 24u) | (b1 << 16u) | (b2 << 8u) | b3;
    }
    for (uint32_t i = 16u; i < 64u; ++i)
    {
        const uint32_t s0 = DuetPkgRotR(w[i - 15u], 7u) ^ DuetPkgRotR(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        const uint32_t s1 = DuetPkgRotR(w[i - 2u], 17u) ^ DuetPkgRotR(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = c->h[0];
    uint32_t b = c->h[1];
    uint32_t cc = c->h[2];
    uint32_t d = c->h[3];
    uint32_t e = c->h[4];
    uint32_t f = c->h[5];
    uint32_t g = c->h[6];
    uint32_t h = c->h[7];
    for (uint32_t i = 0u; i < 64u; ++i)
    {
        const uint32_t S1 = DuetPkgRotR(e, 6u) ^ DuetPkgRotR(e, 11u) ^ DuetPkgRotR(e, 25u);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t t1 = h + S1 + ch + kDuetPkgSha256K[i] + w[i];
        const uint32_t S0 = DuetPkgRotR(a, 2u) ^ DuetPkgRotR(a, 13u) ^ DuetPkgRotR(a, 22u);
        const uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        const uint32_t t2 = S0 + mj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
    c->h[5] += f;
    c->h[6] += g;
    c->h[7] += h;
}

static inline void DuetPkgSha256Update(DuetPkgSha256Ctx* c, const void* data, size_t len)
{
    if (len == 0u)
        return;
    const uint8_t* p = (const uint8_t*)data;
    c->bytes_processed += (uint64_t)len;
    while (len > 0u)
    {
        const size_t avail = (size_t)(DUETPKG_SHA256_BLOCK_BYTES - c->buf_len);
        const size_t take = (len < avail) ? len : avail;
        for (size_t i = 0u; i < take; ++i)
            c->buf[c->buf_len + i] = p[i];
        c->buf_len += (uint32_t)take;
        p += take;
        len -= take;
        if (c->buf_len == DUETPKG_SHA256_BLOCK_BYTES)
        {
            DuetPkgSha256Compress(c, c->buf);
            c->buf_len = 0u;
        }
    }
}

static inline void DuetPkgSha256Final(DuetPkgSha256Ctx* c, uint8_t out[DUETPKG_SHA256_BYTES])
{
    const uint64_t bit_len = c->bytes_processed * 8ULL;
    c->buf[c->buf_len++] = 0x80u;
    if (c->buf_len > 56u)
    {
        while (c->buf_len < DUETPKG_SHA256_BLOCK_BYTES)
            c->buf[c->buf_len++] = 0u;
        DuetPkgSha256Compress(c, c->buf);
        c->buf_len = 0u;
    }
    while (c->buf_len < 56u)
        c->buf[c->buf_len++] = 0u;
    for (uint32_t r = 8u; r > 0u; --r)
    {
        const uint32_t shift = (r - 1u) * 8u;
        c->buf[c->buf_len++] = (uint8_t)((bit_len >> shift) & 0xFFu);
    }
    DuetPkgSha256Compress(c, c->buf);
    for (uint32_t i = 0u; i < 8u; ++i)
    {
        out[i * 4u + 0u] = (uint8_t)(c->h[i] >> 24u);
        out[i * 4u + 1u] = (uint8_t)(c->h[i] >> 16u);
        out[i * 4u + 2u] = (uint8_t)(c->h[i] >> 8u);
        out[i * 4u + 3u] = (uint8_t)(c->h[i]);
    }
}

static inline void DuetPkgSha256OneShot(const void* data, size_t len, uint8_t out[DUETPKG_SHA256_BYTES])
{
    DuetPkgSha256Ctx c;
    DuetPkgSha256Init(&c);
    DuetPkgSha256Update(&c, data, len);
    DuetPkgSha256Final(&c, out);
}

static inline int DuetPkgHexNibble(char ch)
{
    if (ch >= '0' && ch <= '9')
        return (int)(ch - '0');
    if (ch >= 'a' && ch <= 'f')
        return 10 + (int)(ch - 'a');
    if (ch >= 'A' && ch <= 'F')
        return 10 + (int)(ch - 'A');
    return -1;
}

/* Parse a strict 64-character ASCII hex SHA-256 digest (no prefix, no
 * whitespace, exact length). Returns 1 on success, 0 on error (and zeroes
 * `out` when non-null). */
static inline int DuetPkgParseSha256Hex(const char* hex, uint8_t out[DUETPKG_SHA256_BYTES])
{
    if (out != NULL)
    {
        for (uint32_t i = 0u; i < DUETPKG_SHA256_BYTES; ++i)
            out[i] = 0u;
    }
    if (hex == NULL || out == NULL)
        return 0;
    for (uint32_t i = 0u; i < DUETPKG_SHA256_BYTES; ++i)
    {
        const char c_hi = hex[i * 2u + 0u];
        if (c_hi == '\0')
            goto fail;
        const char c_lo = hex[i * 2u + 1u];
        if (c_lo == '\0')
            goto fail;
        const int hi = DuetPkgHexNibble(c_hi);
        const int lo = DuetPkgHexNibble(c_lo);
        if (hi < 0 || lo < 0)
            goto fail;
        out[i] = (uint8_t)(((unsigned int)hi << 4u) | (unsigned int)lo);
    }
    if (hex[DUETPKG_SHA256_HEX_LEN] != '\0')
        goto fail;
    return 1;
fail:
    for (uint32_t i = 0u; i < DUETPKG_SHA256_BYTES; ++i)
        out[i] = 0u;
    return 0;
}

/* Constant-time 32-byte digest comparison (no early exit). */
static inline int DuetPkgDigestEqual(const uint8_t a[DUETPKG_SHA256_BYTES], const uint8_t b[DUETPKG_SHA256_BYTES])
{
    uint8_t diff = 0u;
    for (uint32_t i = 0u; i < DUETPKG_SHA256_BYTES; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u ? 1 : 0;
}

static inline void DuetPkgDigestToHex(const uint8_t d[DUETPKG_SHA256_BYTES], char out[DUETPKG_SHA256_HEX_LEN + 1u])
{
    const char* hex = "0123456789abcdef";
    for (uint32_t i = 0u; i < DUETPKG_SHA256_BYTES; ++i)
    {
        out[i * 2u + 0u] = hex[(d[i] >> 4u) & 0x0Fu];
        out[i * 2u + 1u] = hex[d[i] & 0x0Fu];
    }
    out[DUETPKG_SHA256_HEX_LEN] = '\0';
}

/* Verify `data[0..len)` against an expected 64-hex SHA-256 pin. When
 * `out_digest` is non-null and the pin parses, writes the computed digest. */
static inline DuetPkgVerifyStatus DuetPkgVerifyPinned(const void* data, size_t len, const char* expected_hex,
                                                      uint8_t out_digest[DUETPKG_SHA256_BYTES])
{
    if ((data == NULL && len != 0u) || expected_hex == NULL)
        return DUETPKG_VERIFY_BAD_ARG;
    uint8_t expected[DUETPKG_SHA256_BYTES];
    if (!DuetPkgParseSha256Hex(expected_hex, expected))
        return DUETPKG_VERIFY_BAD_PIN;
    uint8_t got[DUETPKG_SHA256_BYTES];
    DuetPkgSha256OneShot(data, len, got);
    if (out_digest != NULL)
    {
        for (uint32_t i = 0u; i < DUETPKG_SHA256_BYTES; ++i)
            out_digest[i] = got[i];
    }
    return DuetPkgDigestEqual(got, expected) ? DUETPKG_VERIFY_OK : DUETPKG_VERIFY_HASH_MISMATCH;
}

#endif /* DUET_PKG_CORE_H */
