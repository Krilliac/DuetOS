#include "crypto/aes.h"

#include "core/panic.h"
#include "crypto/wipe.h"

/*
 * Reference: FIPS 197 (Advanced Encryption Standard, NIST 2001).
 *
 * Constant-time software implementation: the S-box is a bitsliced
 * Boyar-Peralta circuit (see SubBytesConstTime), the column mix is
 * branchless GF(2^8) xtime, and nothing indexes memory with a secret
 * byte. Callers include the TLS 1.3 record layer (AES-128-GCM), the
 * TPM FDE path (AES-256-GCM) and Wi-Fi key unwrap, so a table-driven
 * S-box would leak key-dependent cache lines to any local observer
 * with a cycle counter.
 *
 * GAP: no AES-NI path. It would give both speed and constant time; add it
 * as assembly rows that run inside a KernelSimdSection (arch/x86_64/fpu.h)
 * and keep this code for the contexts where a section is refused.
 */

namespace duetos::crypto
{

namespace
{

// FIPS 197 Figure 7 — forward S-box. Reference only: AesSelfTest checks
// the constant-time circuit against it for all 256 inputs. The cipher
// itself never indexes it with secret data.
const u8 kSBox[256] = {
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76, 0xCA, 0x82, 0xC9,
    0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0, 0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F,
    0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15, 0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07,
    0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75, 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3,
    0x29, 0xE3, 0x2F, 0x84, 0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58,
    0xCF, 0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8, 0x51, 0xA3,
    0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2, 0xCD, 0x0C, 0x13, 0xEC, 0x5F,
    0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73, 0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88,
    0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB, 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC,
    0x62, 0x91, 0x95, 0xE4, 0x79, 0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A,
    0xAE, 0x08, 0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A, 0x70,
    0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E, 0xE1, 0xF8, 0x98, 0x11,
    0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF, 0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42,
    0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16};

// Round constants (Rcon[i] = x^(i-1) in GF(2^8) for i ≥ 1).
// AES-128 uses indices 1..10; AES-256 uses 1..7 (one Rcon use per
// 8-word stride). Index 0 is unused.
const u8 kRcon[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36};

// Multiply a byte by 2 in GF(2^8) modulo the AES polynomial
// x^8 + x^4 + x^3 + x + 1 (0x11B).
u8 XTime(u8 b)
{
    return static_cast<u8>((static_cast<u32>(b) << 1) ^ (((static_cast<u32>(b) >> 7) & 1u) * 0x1Bu));
}

// b * 09 = b * 8 + b
u8 GMul9(u8 b)
{
    return static_cast<u8>(XTime(XTime(XTime(b))) ^ b);
}

// b * 0B = b * 8 + b * 2 + b
u8 GMulB(u8 b)
{
    return static_cast<u8>(XTime(XTime(XTime(b))) ^ XTime(b) ^ b);
}

// b * 0D = b * 8 + b * 4 + b
u8 GMulD(u8 b)
{
    return static_cast<u8>(XTime(XTime(XTime(b))) ^ XTime(XTime(b)) ^ b);
}

// b * 0E = b * 8 + b * 4 + b * 2
u8 GMulE(u8 b)
{
    return static_cast<u8>(XTime(XTime(XTime(b))) ^ XTime(XTime(b)) ^ XTime(b));
}

// Constant-time S-box (S5). The S-box is computed, never looked up: the
// bytes are transposed into eight bit planes (plane b holds bit b of every
// input byte, one byte per lane) and run through the Boyar-Peralta
// 113-gate circuit for GF(2^8) inversion + the AES affine map (the same
// circuit BearSSL's aes_ct uses). Every input byte costs the same fixed
// sequence of AND/XOR/NOT on registers, with no secret-indexed memory
// access, so the cache-line timing channel of a 256-byte table is gone.
// Up to 16 bytes go through one evaluation (a whole AES state, or the
// four bytes of a key-schedule SubWord).
void SubBytesConstTime(u8* bytes, u32 count)
{
    u32 q[8] = {};
    ScopeWipe wipe_q{q, sizeof(q)};
    for (u32 i = 0; i < count; ++i)
        for (u32 b = 0; b < 8; ++b)
            q[b] |= ((static_cast<u32>(bytes[i]) >> b) & 1u) << i;

    // x0 is the most significant bit plane.
    const u32 x0 = q[7];
    const u32 x1 = q[6];
    const u32 x2 = q[5];
    const u32 x3 = q[4];
    const u32 x4 = q[3];
    const u32 x5 = q[2];
    const u32 x6 = q[1];
    const u32 x7 = q[0];

    // Top linear transformation.
    const u32 y14 = x3 ^ x5;
    const u32 y13 = x0 ^ x6;
    const u32 y9 = x0 ^ x3;
    const u32 y8 = x0 ^ x5;
    const u32 t0 = x1 ^ x2;
    const u32 y1 = t0 ^ x7;
    const u32 y4 = y1 ^ x3;
    const u32 y12 = y13 ^ y14;
    const u32 y2 = y1 ^ x0;
    const u32 y5 = y1 ^ x6;
    const u32 y3 = y5 ^ y8;
    const u32 t1 = x4 ^ y12;
    const u32 y15 = t1 ^ x5;
    const u32 y20 = t1 ^ x1;
    const u32 y6 = y15 ^ x7;
    const u32 y10 = y15 ^ t0;
    const u32 y11 = y20 ^ y9;
    const u32 y7 = x7 ^ y11;
    const u32 y17 = y10 ^ y11;
    const u32 y19 = y10 ^ y8;
    const u32 y16 = t0 ^ y11;
    const u32 y21 = y13 ^ y16;
    const u32 y18 = x0 ^ y16;

    // Non-linear section.
    const u32 t2 = y12 & y15;
    const u32 t3 = y3 & y6;
    const u32 t4 = t3 ^ t2;
    const u32 t5 = y4 & x7;
    const u32 t6 = t5 ^ t2;
    const u32 t7 = y13 & y16;
    const u32 t8 = y5 & y1;
    const u32 t9 = t8 ^ t7;
    const u32 t10 = y2 & y7;
    const u32 t11 = t10 ^ t7;
    const u32 t12 = y9 & y11;
    const u32 t13 = y14 & y17;
    const u32 t14 = t13 ^ t12;
    const u32 t15 = y8 & y10;
    const u32 t16 = t15 ^ t12;
    const u32 t17 = t4 ^ t14;
    const u32 t18 = t6 ^ t16;
    const u32 t19 = t9 ^ t14;
    const u32 t20 = t11 ^ t16;
    const u32 t21 = t17 ^ y20;
    const u32 t22 = t18 ^ y19;
    const u32 t23 = t19 ^ y21;
    const u32 t24 = t20 ^ y18;

    const u32 t25 = t21 ^ t22;
    const u32 t26 = t21 & t23;
    const u32 t27 = t24 ^ t26;
    const u32 t28 = t25 & t27;
    const u32 t29 = t28 ^ t22;
    const u32 t30 = t23 ^ t24;
    const u32 t31 = t22 ^ t26;
    const u32 t32 = t31 & t30;
    const u32 t33 = t32 ^ t24;
    const u32 t34 = t23 ^ t33;
    const u32 t35 = t27 ^ t33;
    const u32 t36 = t24 & t35;
    const u32 t37 = t36 ^ t34;
    const u32 t38 = t27 ^ t36;
    const u32 t39 = t29 & t38;
    const u32 t40 = t25 ^ t39;

    const u32 t41 = t40 ^ t37;
    const u32 t42 = t29 ^ t33;
    const u32 t43 = t29 ^ t40;
    const u32 t44 = t33 ^ t37;
    const u32 t45 = t42 ^ t41;
    const u32 z0 = t44 & y15;
    const u32 z1 = t37 & y6;
    const u32 z2 = t33 & x7;
    const u32 z3 = t43 & y16;
    const u32 z4 = t40 & y1;
    const u32 z5 = t29 & y7;
    const u32 z6 = t42 & y11;
    const u32 z7 = t45 & y17;
    const u32 z8 = t41 & y10;
    const u32 z9 = t44 & y12;
    const u32 z10 = t37 & y3;
    const u32 z11 = t33 & y4;
    const u32 z12 = t43 & y13;
    const u32 z13 = t40 & y5;
    const u32 z14 = t29 & y2;
    const u32 z15 = t42 & y9;
    const u32 z16 = t45 & y14;
    const u32 z17 = t41 & y8;

    // Bottom linear transformation.
    const u32 t46 = z15 ^ z16;
    const u32 t47 = z10 ^ z11;
    const u32 t48 = z5 ^ z13;
    const u32 t49 = z9 ^ z10;
    const u32 t50 = z2 ^ z12;
    const u32 t51 = z2 ^ z5;
    const u32 t52 = z7 ^ z8;
    const u32 t53 = z0 ^ z3;
    const u32 t54 = z6 ^ z7;
    const u32 t55 = z16 ^ z17;
    const u32 t56 = z12 ^ t48;
    const u32 t57 = t50 ^ t53;
    const u32 t58 = z4 ^ t46;
    const u32 t59 = z3 ^ t54;
    const u32 t60 = t46 ^ t57;
    const u32 t61 = z14 ^ t57;
    const u32 t62 = t52 ^ t58;
    const u32 t63 = t49 ^ t58;
    const u32 t64 = z4 ^ t59;
    const u32 t65 = t61 ^ t62;
    const u32 t66 = z1 ^ t63;
    const u32 s0 = t59 ^ t63;
    const u32 s6 = t56 ^ ~t62;
    const u32 s7 = t48 ^ ~t60;
    const u32 t67 = t64 ^ t65;
    const u32 s3 = t53 ^ t66;
    const u32 s4 = t51 ^ t66;
    const u32 s5 = t47 ^ t65;
    const u32 s1 = t64 ^ ~s3;
    const u32 s2 = t55 ^ ~t67;

    q[7] = s0;
    q[6] = s1;
    q[5] = s2;
    q[4] = s3;
    q[3] = s4;
    q[2] = s5;
    q[1] = s6;
    q[0] = s7;
    for (u32 i = 0; i < count; ++i)
    {
        u32 out = 0;
        for (u32 b = 0; b < 8; ++b)
            out |= ((q[b] >> i) & 1u) << b;
        bytes[i] = static_cast<u8>(out);
    }
}

u8 RotL8(u8 b, u32 n)
{
    return static_cast<u8>((static_cast<u32>(b) << n) | (static_cast<u32>(b) >> (8u - n)));
}

// Inverse of the AES affine map A (FIPS 197 §5.3.2):
// A^-1(b) = (b <<< 1) ^ (b <<< 3) ^ (b <<< 6) ^ 0x05.
u8 InvAffine(u8 b)
{
    return static_cast<u8>(RotL8(b, 1) ^ RotL8(b, 3) ^ RotL8(b, 6) ^ 0x05u);
}

// S(y) = A(y^-1), so y^-1 = A^-1(S(y)) and InvS(x) = (A^-1(x))^-1 =
// A^-1(S(A^-1(x))). Reuses the constant-time forward circuit; the affine
// steps are fixed rotations and XORs.
void InvSubBytesConstTime(u8* bytes, u32 count)
{
    for (u32 i = 0; i < count; ++i)
        bytes[i] = InvAffine(bytes[i]);
    SubBytesConstTime(bytes, count);
    for (u32 i = 0; i < count; ++i)
        bytes[i] = InvAffine(bytes[i]);
}

void AddRoundKey(u8 state[16], const u8 round_key[16])
{
    for (u32 i = 0; i < 16; ++i)
        state[i] ^= round_key[i];
}

void SubBytes(u8 state[16])
{
    SubBytesConstTime(state, 16);
}

void InvSubBytes(u8 state[16])
{
    InvSubBytesConstTime(state, 16);
}

// AES state layout: state[r + 4*c] (column-major). ShiftRows
// rotates row r left by r positions.
void ShiftRows(u8 s[16])
{
    u8 t;
    // Row 1: left by 1 (s[1], s[5], s[9], s[13]).
    t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    // Row 2: left by 2 (swap s[2]↔s[10], s[6]↔s[14]).
    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;
    // Row 3: left by 3 ≡ right by 1.
    t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

void InvShiftRows(u8 s[16])
{
    u8 t;
    // Row 1: right by 1.
    t = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t;
    // Row 2: right by 2.
    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;
    // Row 3: right by 3 ≡ left by 1.
    t = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t;
}

void MixColumns(u8 s[16])
{
    for (u32 c = 0; c < 4; ++c)
    {
        const u32 base = c * 4;
        const u8 a0 = s[base + 0];
        const u8 a1 = s[base + 1];
        const u8 a2 = s[base + 2];
        const u8 a3 = s[base + 3];
        s[base + 0] = static_cast<u8>(XTime(a0) ^ XTime(a1) ^ a1 ^ a2 ^ a3);
        s[base + 1] = static_cast<u8>(a0 ^ XTime(a1) ^ XTime(a2) ^ a2 ^ a3);
        s[base + 2] = static_cast<u8>(a0 ^ a1 ^ XTime(a2) ^ XTime(a3) ^ a3);
        s[base + 3] = static_cast<u8>(XTime(a0) ^ a0 ^ a1 ^ a2 ^ XTime(a3));
    }
}

void InvMixColumns(u8 s[16])
{
    for (u32 c = 0; c < 4; ++c)
    {
        const u32 base = c * 4;
        const u8 a0 = s[base + 0];
        const u8 a1 = s[base + 1];
        const u8 a2 = s[base + 2];
        const u8 a3 = s[base + 3];
        s[base + 0] = static_cast<u8>(GMulE(a0) ^ GMulB(a1) ^ GMulD(a2) ^ GMul9(a3));
        s[base + 1] = static_cast<u8>(GMul9(a0) ^ GMulE(a1) ^ GMulB(a2) ^ GMulD(a3));
        s[base + 2] = static_cast<u8>(GMulD(a0) ^ GMul9(a1) ^ GMulE(a2) ^ GMulB(a3));
        s[base + 3] = static_cast<u8>(GMulB(a0) ^ GMulD(a1) ^ GMul9(a2) ^ GMulE(a3));
    }
}

// FIPS 197 §5.2 — Key Expansion. Generic over Nk (4 for AES-128,
// 8 for AES-256). Writes 4*(Nr+1) words = 16*(Nr+1) bytes into
// `ctx.round_keys`.
void AesKeyExpand(AesCtx& ctx, const u8* key, u32 key_bytes, u32 num_rounds)
{
    const u32 nk = key_bytes / 4;                 // 4 or 8
    const u32 total_words = (num_rounds + 1) * 4; // 44 or 60

    u8* rk = ctx.round_keys;
    for (u32 i = 0; i < key_bytes; ++i)
        rk[i] = key[i];

    for (u32 i = nk; i < total_words; ++i)
    {
        u8 t0 = rk[(i - 1) * 4 + 0];
        u8 t1 = rk[(i - 1) * 4 + 1];
        u8 t2 = rk[(i - 1) * 4 + 2];
        u8 t3 = rk[(i - 1) * 4 + 3];

        if (i % nk == 0)
        {
            // RotWord + SubWord + Rcon. The key bytes go through the same
            // constant-time S-box circuit as the cipher rounds.
            u8 word[4] = {t1, t2, t3, t0};
            ScopeWipe wipe_word{word, sizeof(word)};
            SubBytesConstTime(word, 4);
            t0 = static_cast<u8>(word[0] ^ kRcon[i / nk]);
            t1 = word[1];
            t2 = word[2];
            t3 = word[3];
        }
        else if (nk > 6 && (i % nk) == 4)
        {
            // SubWord only (AES-256 path, fires every 8 words at i%8==4).
            u8 word[4] = {t0, t1, t2, t3};
            ScopeWipe wipe_word{word, sizeof(word)};
            SubBytesConstTime(word, 4);
            t0 = word[0];
            t1 = word[1];
            t2 = word[2];
            t3 = word[3];
        }

        rk[i * 4 + 0] = static_cast<u8>(rk[(i - nk) * 4 + 0] ^ t0);
        rk[i * 4 + 1] = static_cast<u8>(rk[(i - nk) * 4 + 1] ^ t1);
        rk[i * 4 + 2] = static_cast<u8>(rk[(i - nk) * 4 + 2] ^ t2);
        rk[i * 4 + 3] = static_cast<u8>(rk[(i - nk) * 4 + 3] ^ t3);
    }

    ctx.num_rounds = num_rounds;
}

} // namespace

void AesKeyExpand128(AesCtx& ctx, const u8 key[kAes128KeyBytes])
{
    AesKeyExpand(ctx, key, kAes128KeyBytes, kAes128Rounds);
}

void AesKeyExpand256(AesCtx& ctx, const u8 key[kAes256KeyBytes])
{
    AesKeyExpand(ctx, key, kAes256KeyBytes, kAes256Rounds);
}

void AesEncryptBlock(const AesCtx& ctx, const u8 in[kAesBlockBytes], u8 out[kAesBlockBytes])
{
    if (in == nullptr || out == nullptr || (ctx.num_rounds != kAes128Rounds && ctx.num_rounds != kAes256Rounds))
        return;
    u8 state[16];
    ScopeWipe wipe_state{state, sizeof(state)};
    for (u32 i = 0; i < 16; ++i)
        state[i] = in[i];

    AddRoundKey(state, &ctx.round_keys[0]);

    for (u32 round = 1; round < ctx.num_rounds; ++round)
    {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(state, &ctx.round_keys[round * 16]);
    }

    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(state, &ctx.round_keys[ctx.num_rounds * 16]);

    for (u32 i = 0; i < 16; ++i)
        out[i] = state[i];
}

void AesDecryptBlock(const AesCtx& ctx, const u8 in[kAesBlockBytes], u8 out[kAesBlockBytes])
{
    if (in == nullptr || out == nullptr || (ctx.num_rounds != kAes128Rounds && ctx.num_rounds != kAes256Rounds))
        return;
    u8 state[16];
    ScopeWipe wipe_state{state, sizeof(state)};
    for (u32 i = 0; i < 16; ++i)
        state[i] = in[i];

    AddRoundKey(state, &ctx.round_keys[ctx.num_rounds * 16]);

    for (u32 round = ctx.num_rounds - 1; round >= 1; --round)
    {
        InvShiftRows(state);
        InvSubBytes(state);
        AddRoundKey(state, &ctx.round_keys[round * 16]);
        InvMixColumns(state);
    }

    InvShiftRows(state);
    InvSubBytes(state);
    AddRoundKey(state, &ctx.round_keys[0]);

    for (u32 i = 0; i < 16; ++i)
        out[i] = state[i];
}

void AesSelfTest()
{
    // The constant-time S-box circuit against the FIPS 197 table for all
    // 256 inputs, at the 16-lane width SubBytes uses and at the 4-lane
    // width the key schedule uses, plus InvS(S(x)) == x for every x.
    for (u32 base = 0; base < 256; base += 16)
    {
        u8 block[16];
        for (u32 i = 0; i < 16; ++i)
            block[i] = static_cast<u8>(base + i);
        SubBytesConstTime(block, 16);
        for (u32 i = 0; i < 16; ++i)
            KASSERT(block[i] == kSBox[base + i], "crypto/aes", "constant-time S-box differs from FIPS 197 table");
        InvSubBytesConstTime(block, 16);
        for (u32 i = 0; i < 16; ++i)
            KASSERT(block[i] == static_cast<u8>(base + i), "crypto/aes", "constant-time inverse S-box round trip");
        for (u32 quarter = 0; quarter < 16; quarter += 4)
        {
            u8 word[4];
            for (u32 i = 0; i < 4; ++i)
                word[i] = static_cast<u8>(base + quarter + i);
            SubBytesConstTime(word, 4);
            for (u32 i = 0; i < 4; ++i)
                KASSERT(word[i] == kSBox[base + quarter + i], "crypto/aes", "constant-time SubWord differs");
        }
    }

    // FIPS 197 Appendix B — AES-128 worked example.
    //   Plaintext: 32 43 F6 A8 88 5A 30 8D 31 31 98 A2 E0 37 07 34
    //   Key:       2B 7E 15 16 28 AE D2 A6 AB F7 15 88 09 CF 4F 3C
    //   Cipher:    39 25 84 1D 02 DC 09 FB DC 11 85 97 19 6A 0B 32
    {
        const u8 key[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
                            0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};
        const u8 pt[16] = {0x32, 0x43, 0xF6, 0xA8, 0x88, 0x5A, 0x30, 0x8D,
                           0x31, 0x31, 0x98, 0xA2, 0xE0, 0x37, 0x07, 0x34};
        [[maybe_unused]] const u8 want[16] = {0x39, 0x25, 0x84, 0x1D, 0x02, 0xDC, 0x09, 0xFB,
                                              0xDC, 0x11, 0x85, 0x97, 0x19, 0x6A, 0x0B, 0x32};
        AesCtx ctx;
        AesKeyExpand128(ctx, key);
        u8 ct[16];
        AesEncryptBlock(ctx, pt, ct);
        for (u32 i = 0; i < 16; ++i)
            KASSERT(ct[i] == want[i], "crypto/aes", "AES-128 FIPS 197 Appendix B encrypt mismatch");
        u8 rt[16];
        AesDecryptBlock(ctx, ct, rt);
        for (u32 i = 0; i < 16; ++i)
            KASSERT(rt[i] == pt[i], "crypto/aes", "AES-128 FIPS 197 Appendix B decrypt mismatch");
    }

    // FIPS 197 Appendix C.1 — AES-128 with key 00..0F, plaintext 00..FF.
    //   Cipher: 69 C4 E0 D8 6A 7B 04 30 D8 CD B7 80 70 B4 C5 5A
    {
        const u8 key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                            0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
        const u8 pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                           0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
        [[maybe_unused]] const u8 want[16] = {0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30,
                                              0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5, 0x5A};
        AesCtx ctx;
        AesKeyExpand128(ctx, key);
        u8 ct[16];
        AesEncryptBlock(ctx, pt, ct);
        for (u32 i = 0; i < 16; ++i)
            KASSERT(ct[i] == want[i], "crypto/aes", "AES-128 FIPS 197 Appendix C.1 encrypt mismatch");
        u8 rt[16];
        AesDecryptBlock(ctx, ct, rt);
        for (u32 i = 0; i < 16; ++i)
            KASSERT(rt[i] == pt[i], "crypto/aes", "AES-128 FIPS 197 Appendix C.1 decrypt mismatch");
    }

    // FIPS 197 Appendix C.3 — AES-256 with key 00..1F, plaintext 00..FF.
    //   Cipher: 8E A2 B7 CA 51 67 45 BF EA FC 49 90 4B 49 60 89
    {
        const u8 key[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
                            0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                            0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
        const u8 pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                           0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
        [[maybe_unused]] const u8 want[16] = {0x8E, 0xA2, 0xB7, 0xCA, 0x51, 0x67, 0x45, 0xBF,
                                              0xEA, 0xFC, 0x49, 0x90, 0x4B, 0x49, 0x60, 0x89};
        AesCtx ctx;
        AesKeyExpand256(ctx, key);
        u8 ct[16];
        AesEncryptBlock(ctx, pt, ct);
        for (u32 i = 0; i < 16; ++i)
            KASSERT(ct[i] == want[i], "crypto/aes", "AES-256 FIPS 197 Appendix C.3 encrypt mismatch");
        u8 rt[16];
        AesDecryptBlock(ctx, ct, rt);
        for (u32 i = 0; i < 16; ++i)
            KASSERT(rt[i] == pt[i], "crypto/aes", "AES-256 FIPS 197 Appendix C.3 decrypt mismatch");
    }
}

} // namespace duetos::crypto
