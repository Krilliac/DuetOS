/*
 * userland/libs/common/duet_hash.h -- MD5 (RFC 1321), SHA-1 and SHA-256
 * (FIPS 180-4) reference implementations shared by the freestanding
 * Win32 DLLs that expose message digests (bcrypt.dll's CNG hashes and
 * advapi32.dll's legacy CryptoAPI hashes), so both report identical
 * digests from one implementation.
 *
 * Header-only, static functions: each including DLL gets its own copy,
 * so there is no cross-DLL coupling at runtime. No libc, no allocation;
 * every function works on caller-owned state and is reentrant (no
 * globals beyond the const round tables). Update() takes an unsigned
 * int length; callers chunk larger inputs.
 */
#ifndef DUETOS_COMMON_DUET_HASH_H
#define DUETOS_COMMON_DUET_HASH_H

/* SHA-256 (FIPS 180-4). State lives in the caller's object, so
 * concurrent hashes never share a process-global singleton. */
typedef struct
{
    unsigned int h[8];
    unsigned char buf[64];
    unsigned long long bitlen;
    unsigned int buflen;
} Sha256;

static const unsigned int kSha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static unsigned int rotr32(unsigned int x, unsigned int n)
{
    return (x >> n) | (x << (32 - n));
}

static void Sha256Init(Sha256* s)
{
    s->h[0] = 0x6a09e667;
    s->h[1] = 0xbb67ae85;
    s->h[2] = 0x3c6ef372;
    s->h[3] = 0xa54ff53a;
    s->h[4] = 0x510e527f;
    s->h[5] = 0x9b05688c;
    s->h[6] = 0x1f83d9ab;
    s->h[7] = 0x5be0cd19;
    s->bitlen = 0;
    s->buflen = 0;
}

static void Sha256Block(Sha256* s, const unsigned char* p)
{
    unsigned int w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = ((unsigned int)p[i * 4] << 24) | ((unsigned int)p[i * 4 + 1] << 16) | ((unsigned int)p[i * 4 + 2] << 8) |
               (unsigned int)p[i * 4 + 3];
    for (int i = 16; i < 64; ++i)
    {
        unsigned int s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        unsigned int s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    unsigned int a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
    unsigned int e = s->h[4], f = s->h[5], g = s->h[6], hh = s->h[7];
    for (int i = 0; i < 64; ++i)
    {
        unsigned int S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        unsigned int ch = (e & f) ^ (~e & g);
        unsigned int t1 = hh + S1 + ch + kSha256K[i] + w[i];
        unsigned int S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        unsigned int mj = (a & b) ^ (a & c) ^ (b & c);
        unsigned int t2 = S0 + mj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    s->h[0] += a;
    s->h[1] += b;
    s->h[2] += c;
    s->h[3] += d;
    s->h[4] += e;
    s->h[5] += f;
    s->h[6] += g;
    s->h[7] += hh;
}

static void Sha256Update(Sha256* s, const unsigned char* p, unsigned int n)
{
    s->bitlen += (unsigned long long)n * 8;
    while (n > 0)
    {
        unsigned int take = 64 - s->buflen;
        if (take > n)
            take = n;
        for (unsigned int i = 0; i < take; ++i)
            s->buf[s->buflen + i] = p[i];
        s->buflen += take;
        p += take;
        n -= take;
        if (s->buflen == 64)
        {
            Sha256Block(s, s->buf);
            s->buflen = 0;
        }
    }
}

static void Sha256Final(Sha256* s, unsigned char* out32)
{
    s->buf[s->buflen++] = 0x80;
    if (s->buflen > 56)
    {
        while (s->buflen < 64)
            s->buf[s->buflen++] = 0;
        Sha256Block(s, s->buf);
        s->buflen = 0;
    }
    while (s->buflen < 56)
        s->buf[s->buflen++] = 0;
    unsigned long long bl = s->bitlen;
    for (int i = 7; i >= 0; --i)
        s->buf[56 + i] = (unsigned char)(bl >> ((7 - i) * 8));
    Sha256Block(s, s->buf);
    for (int i = 0; i < 8; ++i)
    {
        out32[i * 4 + 0] = (unsigned char)(s->h[i] >> 24);
        out32[i * 4 + 1] = (unsigned char)(s->h[i] >> 16);
        out32[i * 4 + 2] = (unsigned char)(s->h[i] >> 8);
        out32[i * 4 + 3] = (unsigned char)(s->h[i] >> 0);
    }
}

/* SHA-1 reference. ~50 lines. */
typedef struct
{
    unsigned int h[5];
    unsigned char buf[64];
    unsigned long long bitlen;
    unsigned int buflen;
} Sha1;

static unsigned int rotl32(unsigned int x, unsigned int n)
{
    return (x << n) | (x >> (32 - n));
}

static void Sha1Init(Sha1* s)
{
    s->h[0] = 0x67452301;
    s->h[1] = 0xEFCDAB89;
    s->h[2] = 0x98BADCFE;
    s->h[3] = 0x10325476;
    s->h[4] = 0xC3D2E1F0;
    s->buflen = 0;
    s->bitlen = 0;
}

static void Sha1Block(Sha1* s, const unsigned char* p)
{
    unsigned int w[80];
    for (int i = 0; i < 16; ++i)
        w[i] = ((unsigned int)p[i * 4] << 24) | ((unsigned int)p[i * 4 + 1] << 16) | ((unsigned int)p[i * 4 + 2] << 8) |
               (unsigned int)p[i * 4 + 3];
    for (int i = 16; i < 80; ++i)
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    unsigned int a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4];
    for (int i = 0; i < 80; ++i)
    {
        unsigned int f, k;
        if (i < 20)
        {
            f = (b & c) | (~b & d);
            k = 0x5A827999;
        }
        else if (i < 40)
        {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        }
        else if (i < 60)
        {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        }
        else
        {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        unsigned int t = rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = t;
    }
    s->h[0] += a;
    s->h[1] += b;
    s->h[2] += c;
    s->h[3] += d;
    s->h[4] += e;
}

static void Sha1Update(Sha1* s, const unsigned char* p, unsigned int n)
{
    s->bitlen += (unsigned long long)n * 8ULL;
    while (n)
    {
        unsigned int room = 64 - s->buflen;
        unsigned int take = n < room ? n : room;
        for (unsigned int i = 0; i < take; ++i)
            s->buf[s->buflen + i] = p[i];
        s->buflen += take;
        p += take;
        n -= take;
        if (s->buflen == 64)
        {
            Sha1Block(s, s->buf);
            s->buflen = 0;
        }
    }
}

static void Sha1Final(Sha1* s, unsigned char* out20)
{
    s->buf[s->buflen++] = 0x80;
    if (s->buflen > 56)
    {
        while (s->buflen < 64)
            s->buf[s->buflen++] = 0;
        Sha1Block(s, s->buf);
        s->buflen = 0;
    }
    while (s->buflen < 56)
        s->buf[s->buflen++] = 0;
    unsigned long long bl = s->bitlen;
    for (int i = 7; i >= 0; --i)
        s->buf[56 + i] = (unsigned char)(bl >> ((7 - i) * 8));
    Sha1Block(s, s->buf);
    for (int i = 0; i < 5; ++i)
    {
        out20[i * 4 + 0] = (unsigned char)(s->h[i] >> 24);
        out20[i * 4 + 1] = (unsigned char)(s->h[i] >> 16);
        out20[i * 4 + 2] = (unsigned char)(s->h[i] >> 8);
        out20[i * 4 + 3] = (unsigned char)(s->h[i] >> 0);
    }
}

/* MD5 reference. */
typedef struct
{
    unsigned int a, b, c, d;
    unsigned char buf[64];
    unsigned long long bitlen;
    unsigned int buflen;
} Md5;

static const unsigned int kMd5K[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};

static const unsigned int kMd5R[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                                       5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                                       4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                                       6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};

static void Md5Init(Md5* s)
{
    s->a = 0x67452301;
    s->b = 0xefcdab89;
    s->c = 0x98badcfe;
    s->d = 0x10325476;
    s->buflen = 0;
    s->bitlen = 0;
}

static void Md5Block(Md5* s, const unsigned char* p)
{
    unsigned int M[16];
    for (int i = 0; i < 16; ++i)
        M[i] = (unsigned int)p[i * 4] | ((unsigned int)p[i * 4 + 1] << 8) | ((unsigned int)p[i * 4 + 2] << 16) |
               ((unsigned int)p[i * 4 + 3] << 24);
    unsigned int a = s->a, b = s->b, c = s->c, d = s->d;
    for (int i = 0; i < 64; ++i)
    {
        unsigned int f, g;
        if (i < 16)
        {
            f = (b & c) | (~b & d);
            g = (unsigned int)i;
        }
        else if (i < 32)
        {
            f = (d & b) | (~d & c);
            g = (5u * (unsigned int)i + 1u) & 15u;
        }
        else if (i < 48)
        {
            f = b ^ c ^ d;
            g = (3u * (unsigned int)i + 5u) & 15u;
        }
        else
        {
            f = c ^ (b | ~d);
            g = (7u * (unsigned int)i) & 15u;
        }
        unsigned int t = d;
        d = c;
        c = b;
        b = b + rotl32(a + f + kMd5K[i] + M[g], kMd5R[i]);
        a = t;
    }
    s->a += a;
    s->b += b;
    s->c += c;
    s->d += d;
}

static void Md5Update(Md5* s, const unsigned char* p, unsigned int n)
{
    s->bitlen += (unsigned long long)n * 8ULL;
    while (n)
    {
        unsigned int room = 64 - s->buflen;
        unsigned int take = n < room ? n : room;
        for (unsigned int i = 0; i < take; ++i)
            s->buf[s->buflen + i] = p[i];
        s->buflen += take;
        p += take;
        n -= take;
        if (s->buflen == 64)
        {
            Md5Block(s, s->buf);
            s->buflen = 0;
        }
    }
}

static void Md5Final(Md5* s, unsigned char* out16)
{
    s->buf[s->buflen++] = 0x80;
    if (s->buflen > 56)
    {
        while (s->buflen < 64)
            s->buf[s->buflen++] = 0;
        Md5Block(s, s->buf);
        s->buflen = 0;
    }
    while (s->buflen < 56)
        s->buf[s->buflen++] = 0;
    unsigned long long bl = s->bitlen;
    for (int i = 0; i < 8; ++i)
        s->buf[56 + i] = (unsigned char)(bl >> (i * 8));
    Md5Block(s, s->buf);
    unsigned int v[4] = {s->a, s->b, s->c, s->d};
    for (int i = 0; i < 4; ++i)
    {
        out16[i * 4 + 0] = (unsigned char)(v[i] >> 0);
        out16[i * 4 + 1] = (unsigned char)(v[i] >> 8);
        out16[i * 4 + 2] = (unsigned char)(v[i] >> 16);
        out16[i * 4 + 3] = (unsigned char)(v[i] >> 24);
    }
}

#endif /* DUETOS_COMMON_DUET_HASH_H */
