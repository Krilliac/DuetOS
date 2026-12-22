#include "crypto/sha512.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/wipe.h"
#include "util/compiler.h"

/*
 * SHA-512 (FIPS 180-4 §5.3.5 / §6.4).
 *
 * Full 512-bit 64-bit-word SHA-2 block compression with 80 rounds,
 * 128-bit big-endian bit-length padding, and zero-allocation streaming
 * state. Sensitive stack buffers (message schedule `w`) and the caller's
 * `Sha512Ctx` are scrubbed with `ScopeWipe` on exit.
 */

namespace duetos::crypto
{

namespace
{

// SHA-512 round constants (first 64 bits of the fractional parts of the
// cube roots of the first 80 primes). FIPS 180-4 §4.2.3.
constexpr u64 K[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull, 0x3956c25bf348b538ull,
    0x59f111f1b605d019ull, 0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull, 0xd807aa98a3030242ull, 0x12835b0145706fbeull,
    0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull, 0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull,
    0xc19bf174cf692694ull, 0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull, 0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
    0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull, 0x983e5152ee66dfabull,
    0xa831c66d2db43210ull, 0xb00327c898fb213full, 0xbf597fc7beef0ee4ull, 0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
    0x06ca6351e003826full, 0x142929670a0e6e70ull, 0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull,
    0x53380d139d95b3dfull, 0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull, 0x92722c851482353bull,
    0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull, 0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull, 0xd192e819d6ef5218ull,
    0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull, 0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull,
    0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull, 0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull, 0x5b9cca4f7763e373ull,
    0x682e6ff3d6b2b8a3ull, 0x748f82ee5defb2fcull, 0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull, 0xca273eceea26619cull,
    0xd186b8c721c0c207ull, 0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull, 0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull,
    0x113f9804bef90daeull, 0x1b710b35131c471bull, 0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull,
    0x431d67c49c100d4cull, 0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull, 0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull};

DUETOS_NO_SANITIZE_WRAP inline u64 Ror64(u64 x, u32 n)
{
    return (x >> n) | (x << (64u - n));
}

DUETOS_NO_SANITIZE_WRAP void Sha512ProcessBlock(Sha512Ctx& ctx, const u8* block, u64 (&w)[80])
{
    for (u32 i = 0; i < 16; ++i)
    {
        const u8* p = block + i * 8;
        w[i] = (static_cast<u64>(p[0]) << 56) | (static_cast<u64>(p[1]) << 48) | (static_cast<u64>(p[2]) << 40) |
               (static_cast<u64>(p[3]) << 32) | (static_cast<u64>(p[4]) << 24) | (static_cast<u64>(p[5]) << 16) |
               (static_cast<u64>(p[6]) << 8) | static_cast<u64>(p[7]);
    }
    for (u32 i = 16; i < 80; ++i)
    {
        const u64 s0 = Ror64(w[i - 15], 1) ^ Ror64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        const u64 s1 = Ror64(w[i - 2], 19) ^ Ror64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    u64 a = ctx.state[0];
    u64 b = ctx.state[1];
    u64 c = ctx.state[2];
    u64 d = ctx.state[3];
    u64 e = ctx.state[4];
    u64 f = ctx.state[5];
    u64 g = ctx.state[6];
    u64 h = ctx.state[7];

    for (u32 i = 0; i < 80; ++i)
    {
        const u64 S1 = Ror64(e, 14) ^ Ror64(e, 18) ^ Ror64(e, 41);
        const u64 ch = (e & f) ^ (~e & g);
        const u64 t1 = h + S1 + ch + K[i] + w[i];
        const u64 S0 = Ror64(a, 28) ^ Ror64(a, 34) ^ Ror64(a, 39);
        const u64 maj = (a & b) ^ (a & c) ^ (b & c);
        const u64 t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx.state[0] += a;
    ctx.state[1] += b;
    ctx.state[2] += c;
    ctx.state[3] += d;
    ctx.state[4] += e;
    ctx.state[5] += f;
    ctx.state[6] += g;
    ctx.state[7] += h;
}

} // namespace

void Sha512Init(Sha512Ctx& ctx)
{
    // SHA-512 IV (FIPS 180-4 §5.3.5).
    ctx.state[0] = 0x6a09e667f3bcc908ull;
    ctx.state[1] = 0xbb67ae8584caa73bull;
    ctx.state[2] = 0x3c6ef372fe94f82bull;
    ctx.state[3] = 0xa54ff53a5f1d36f1ull;
    ctx.state[4] = 0x510e527fade682d1ull;
    ctx.state[5] = 0x9b05688c2b3e6c1full;
    ctx.state[6] = 0x1f83d9abfb41bd6bull;
    ctx.state[7] = 0x5be0cd19137e2179ull;
    ctx.length_low = 0;
    ctx.length_high = 0;
    ctx.buffered_bytes = 0;
    for (u32 i = 0; i < kSha512BlockBytes; ++i)
        ctx.block[i] = 0;
}

DUETOS_NO_SANITIZE_WRAP void Sha512Update(Sha512Ctx& ctx, const u8* data, u32 length)
{
    if (data == nullptr || length == 0 || ctx.buffered_bytes >= kSha512BlockBytes)
        return;
    // One message schedule for the whole call, wiped once on the way out. It is
    // left alone when the call only buffers bytes.
    u64 w[80];
    const bool hashes_a_block = static_cast<u64>(ctx.buffered_bytes) + length >= kSha512BlockBytes;
    ScopeWipe wipe_w{w, hashes_a_block ? sizeof(w) : 0};

    const u64 add_bits = static_cast<u64>(length) * 8u;
    const u64 before = ctx.length_low;
    ctx.length_low += add_bits;
    if (ctx.length_low < before)
        ++ctx.length_high; // carry into the high 64 bits

    u32 i = 0;
    if (ctx.buffered_bytes != 0)
    {
        const u32 want = kSha512BlockBytes - ctx.buffered_bytes;
        const u32 take = (length < want) ? length : want;
        for (u32 k = 0; k < take; ++k)
            ctx.block[ctx.buffered_bytes + k] = data[k];
        ctx.buffered_bytes += take;
        i = take;
        if (ctx.buffered_bytes == kSha512BlockBytes)
        {
            Sha512ProcessBlock(ctx, ctx.block, w);
            ctx.buffered_bytes = 0;
        }
    }
    while (length - i >= kSha512BlockBytes)
    {
        Sha512ProcessBlock(ctx, data + i, w);
        i += kSha512BlockBytes;
    }
    while (i < length)
        ctx.block[ctx.buffered_bytes++] = data[i++];
}

void Sha512Final(Sha512Ctx& ctx, u8 out[kSha512DigestBytes])
{
    ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
    if (out == nullptr || ctx.buffered_bytes >= kSha512BlockBytes)
        return;

    u64 w[80];
    ScopeWipe wipe_w{w, sizeof(w)};

    // SHA-512 uses a 128-bit big-endian bit-length trailer at the end of
    // the final padded 128-byte block.
    ctx.block[ctx.buffered_bytes++] = 0x80;
    if (ctx.buffered_bytes > kSha512BlockBytes - 16)
    {
        while (ctx.buffered_bytes < kSha512BlockBytes)
            ctx.block[ctx.buffered_bytes++] = 0;
        Sha512ProcessBlock(ctx, ctx.block, w);
        ctx.buffered_bytes = 0;
    }
    while (ctx.buffered_bytes < kSha512BlockBytes - 16)
        ctx.block[ctx.buffered_bytes++] = 0;

    // 128-bit big-endian bit length: high 64 bits then low 64 bits.
    for (u32 i = 0; i < 8; ++i)
        ctx.block[ctx.buffered_bytes++] = static_cast<u8>((ctx.length_high >> ((7u - i) * 8u)) & 0xFFu);
    for (u32 i = 0; i < 8; ++i)
        ctx.block[ctx.buffered_bytes++] = static_cast<u8>((ctx.length_low >> ((7u - i) * 8u)) & 0xFFu);
    Sha512ProcessBlock(ctx, ctx.block, w);

    // Output all 8 state words (64 bytes) big-endian.
    for (u32 i = 0; i < 8; ++i)
        for (u32 b = 0; b < 8; ++b)
            out[i * 8 + b] = static_cast<u8>((ctx.state[i] >> ((7u - b) * 8u)) & 0xFFu);
}

void Sha512Hash(const u8* data, u32 length, u8 out[kSha512DigestBytes])
{
    Sha512Ctx ctx;
    Sha512Init(ctx);
    Sha512Update(ctx, data, length);
    Sha512Final(ctx, out);
}

void Sha512SelfTest()
{
    // FIPS 180-4 KAT 1: empty string "".
    {
        u8 d[kSha512DigestBytes];
        Sha512Hash(nullptr, 0, d);
        [[maybe_unused]] const u8 want[kSha512DigestBytes] = {
            0xcf, 0x83, 0xe1, 0x35, 0x7e, 0xef, 0xb8, 0xbd, 0xf1, 0x54, 0x28, 0x50, 0xd6, 0x6d, 0x80, 0x07,
            0xd6, 0x20, 0xe4, 0x05, 0x0b, 0x57, 0x15, 0xdc, 0x83, 0xf4, 0xa9, 0x21, 0xd3, 0x6c, 0xe9, 0xce,
            0x47, 0xd0, 0xd1, 0x3c, 0x5d, 0x85, 0xf2, 0xb0, 0xff, 0x83, 0x18, 0xd2, 0x87, 0x7e, 0xec, 0x2f,
            0x63, 0xb9, 0x31, 0xbd, 0x47, 0x41, 0x7a, 0x81, 0xa5, 0x38, 0x32, 0x7a, 0xf9, 0x27, 0xda, 0x3e};
        for (u32 i = 0; i < kSha512DigestBytes; ++i)
            KASSERT(d[i] == want[i], "crypto/sha512", "sha512 KAT empty mismatch");
    }

    // FIPS 180-4 KAT 2: "abc".
    {
        const u8 msg[3] = {'a', 'b', 'c'};
        u8 d[kSha512DigestBytes];
        Sha512Hash(msg, 3, d);
        [[maybe_unused]] const u8 want[kSha512DigestBytes] = {
            0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
            0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
            0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
            0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f};
        for (u32 i = 0; i < kSha512DigestBytes; ++i)
            KASSERT(d[i] == want[i], "crypto/sha512", "sha512 KAT \"abc\" mismatch");
    }

    // FIPS 180-4 KAT 3: 896-bit (112-byte) 2-block vector, tested both
    // one-shot and via odd-sized streaming chunks.
    {
        const u8 msg[] = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                         "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        constexpr u32 msg_len = static_cast<u32>(sizeof(msg) - 1);
        static_assert(msg_len == 112, "FIPS 180-4 896-bit vector must be 112 bytes");

        [[maybe_unused]] const u8 want[kSha512DigestBytes] = {
            0x8e, 0x95, 0x9b, 0x75, 0xda, 0xe3, 0x13, 0xda, 0x8c, 0xf4, 0xf7, 0x28, 0x14, 0xfc, 0x14, 0x3f,
            0x8f, 0x77, 0x79, 0xc6, 0xeb, 0x9f, 0x7f, 0xa1, 0x72, 0x99, 0xae, 0xad, 0xb6, 0x88, 0x90, 0x18,
            0x50, 0x1d, 0x28, 0x9e, 0x49, 0x00, 0xf7, 0xe4, 0x33, 0x1b, 0x99, 0xde, 0xc4, 0xb5, 0x43, 0x3a,
            0xc7, 0xd3, 0x29, 0xee, 0xb6, 0xdd, 0x26, 0x54, 0x5e, 0x96, 0xe5, 0x5b, 0x87, 0x4b, 0xe9, 0x09};

        u8 d_oneshot[kSha512DigestBytes];
        Sha512Hash(msg, msg_len, d_oneshot);
        for (u32 i = 0; i < kSha512DigestBytes; ++i)
            KASSERT(d_oneshot[i] == want[i], "crypto/sha512", "sha512 KAT 896-bit mismatch");

        u8 d_stream[kSha512DigestBytes];
        Sha512Ctx ctx;
        Sha512Init(ctx);
        Sha512Update(ctx, msg, 0);
        Sha512Update(ctx, msg, 1);
        Sha512Update(ctx, msg + 1, 7);
        Sha512Update(ctx, msg + 8, 31);
        Sha512Update(ctx, msg + 39, 64);
        Sha512Update(ctx, msg + 103, msg_len - 103);
        Sha512Final(ctx, d_stream);
        for (u32 i = 0; i < kSha512DigestBytes; ++i)
            KASSERT(d_stream[i] == want[i], "crypto/sha512", "sha512 KAT 896-bit streaming mismatch");
    }

    arch::SerialWrite("[sha512-selftest] PASS (fips180-4 kats + streaming)\n");
}

} // namespace duetos::crypto
