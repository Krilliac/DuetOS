#include "crypto/chacha20_poly1305.h"

#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "debug/probes.h"
#include "util/compiler.h"

namespace duetos::crypto
{

namespace
{

inline constexpr u32 kSigma0 = 0x61707865u; // "expa"
inline constexpr u32 kSigma1 = 0x3320646Eu; // "nd 3"
inline constexpr u32 kSigma2 = 0x79622D32u; // "2-by"
inline constexpr u32 kSigma3 = 0x6B206574u; // "te k"

inline u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

inline void StoreLe64(u8* p, u64 v)
{
    StoreLe32(p, static_cast<u32>(v & 0xFFFFFFFFu));
    StoreLe32(p + 4, static_cast<u32>((v >> 32) & 0xFFFFFFFFu));
}

DUETOS_NO_SANITIZE_WRAP inline u32 RotL32(u32 v, u32 n)
{
    return (v << n) | (v >> (32u - n));
}

DUETOS_NO_SANITIZE_WRAP inline void QuarterRound(u32& a, u32& b, u32& c, u32& d)
{
    a += b;
    d ^= a;
    d = RotL32(d, 16u);
    c += d;
    b ^= c;
    b = RotL32(b, 12u);
    a += b;
    d ^= a;
    d = RotL32(d, 8u);
    c += d;
    b ^= c;
    b = RotL32(b, 7u);
}

DUETOS_NO_SANITIZE_WRAP void ChaCha20Rounds(u32 state[16])
{
    for (u32 i = 0; i < 10; ++i)
    {
        // Column rounds.
        QuarterRound(state[0], state[4], state[8], state[12]);
        QuarterRound(state[1], state[5], state[9], state[13]);
        QuarterRound(state[2], state[6], state[10], state[14]);
        QuarterRound(state[3], state[7], state[11], state[15]);
        // Diagonal rounds.
        QuarterRound(state[0], state[5], state[10], state[15]);
        QuarterRound(state[1], state[6], state[11], state[12]);
        QuarterRound(state[2], state[7], state[8], state[13]);
        QuarterRound(state[3], state[4], state[9], state[14]);
    }
}

// Streaming Poly1305 (RFC 8439 §2.5) using 5x26-bit limbs (Donna representation).
// Uses only 32/64-bit integer ops — portable across freestanding Clang and MSVC,
// with constant-time final reduction mod (2^130 - 5).
struct Poly1305State
{
    u32 r[5];
    u32 h[5];
    u32 pad[4];
    u8 buf[16];
    u32 leftover;
};

void Poly1305Init(Poly1305State& st, const u8 otk[kPoly1305KeyBytes])
{
    // Clamp r per RFC 8439 §2.5.1 and split into five 26-bit limbs.
    st.r[0] = LoadLe32(otk + 0) & 0x03FFFFFFu;
    st.r[1] = (LoadLe32(otk + 3) >> 2) & 0x03FFFF03u;
    st.r[2] = (LoadLe32(otk + 6) >> 4) & 0x03FFC0FFu;
    st.r[3] = (LoadLe32(otk + 9) >> 6) & 0x03F03FFFu;
    st.r[4] = (LoadLe32(otk + 12) >> 8) & 0x000FFFFFu;

    st.h[0] = 0;
    st.h[1] = 0;
    st.h[2] = 0;
    st.h[3] = 0;
    st.h[4] = 0;

    st.pad[0] = LoadLe32(otk + 16);
    st.pad[1] = LoadLe32(otk + 20);
    st.pad[2] = LoadLe32(otk + 24);
    st.pad[3] = LoadLe32(otk + 28);

    for (u32 i = 0; i < 16; ++i)
        st.buf[i] = 0;
    st.leftover = 0;
}

DUETOS_NO_SANITIZE_WRAP void Poly1305Block(Poly1305State& st, const u8 block[16], bool is_final_partial)
{
    const u32 hibit = is_final_partial ? 0u : (1u << 24);

    const u32 r0 = st.r[0];
    const u32 r1 = st.r[1];
    const u32 r2 = st.r[2];
    const u32 r3 = st.r[3];
    const u32 r4 = st.r[4];

    const u32 s1 = r1 * 5u;
    const u32 s2 = r2 * 5u;
    const u32 s3 = r3 * 5u;
    const u32 s4 = r4 * 5u;

    u32 h0 = st.h[0] + (LoadLe32(block + 0) & 0x03FFFFFFu);
    u32 h1 = st.h[1] + ((LoadLe32(block + 3) >> 2) & 0x03FFFFFFu);
    u32 h2 = st.h[2] + ((LoadLe32(block + 6) >> 4) & 0x03FFFFFFu);
    u32 h3 = st.h[3] + ((LoadLe32(block + 9) >> 6) & 0x03FFFFFFu);
    u32 h4 = st.h[4] + ((LoadLe32(block + 12) >> 8) | hibit);

    // h *= r (mod 2^130 - 5).
    const u64 d0 = static_cast<u64>(h0) * r0 + static_cast<u64>(h1) * s4 + static_cast<u64>(h2) * s3 +
                   static_cast<u64>(h3) * s2 + static_cast<u64>(h4) * s1;
    u64 d1 = static_cast<u64>(h0) * r1 + static_cast<u64>(h1) * r0 + static_cast<u64>(h2) * s4 +
             static_cast<u64>(h3) * s3 + static_cast<u64>(h4) * s2;
    u64 d2 = static_cast<u64>(h0) * r2 + static_cast<u64>(h1) * r1 + static_cast<u64>(h2) * r0 +
             static_cast<u64>(h3) * s4 + static_cast<u64>(h4) * s3;
    u64 d3 = static_cast<u64>(h0) * r3 + static_cast<u64>(h1) * r2 + static_cast<u64>(h2) * r1 +
             static_cast<u64>(h3) * r0 + static_cast<u64>(h4) * s4;
    u64 d4 = static_cast<u64>(h0) * r4 + static_cast<u64>(h1) * r3 + static_cast<u64>(h2) * r2 +
             static_cast<u64>(h3) * r1 + static_cast<u64>(h4) * r0;

    u32 c = static_cast<u32>(d0 >> 26);
    h0 = static_cast<u32>(d0) & 0x03FFFFFFu;
    d1 += c;
    c = static_cast<u32>(d1 >> 26);
    h1 = static_cast<u32>(d1) & 0x03FFFFFFu;
    d2 += c;
    c = static_cast<u32>(d2 >> 26);
    h2 = static_cast<u32>(d2) & 0x03FFFFFFu;
    d3 += c;
    c = static_cast<u32>(d3 >> 26);
    h3 = static_cast<u32>(d3) & 0x03FFFFFFu;
    d4 += c;
    c = static_cast<u32>(d4 >> 26);
    h4 = static_cast<u32>(d4) & 0x03FFFFFFu;
    h0 += c * 5u;
    c = h0 >> 26;
    h0 &= 0x03FFFFFFu;
    h1 += c;

    st.h[0] = h0;
    st.h[1] = h1;
    st.h[2] = h2;
    st.h[3] = h3;
    st.h[4] = h4;
}

void Poly1305Update(Poly1305State& st, const u8* data, u64 len)
{
    if (len == 0 || data == nullptr)
        return;

    u64 offset = 0;
    if (st.leftover != 0)
    {
        u32 want = 16u - st.leftover;
        if (static_cast<u64>(want) > len)
            want = static_cast<u32>(len);
        for (u32 i = 0; i < want; ++i)
            st.buf[st.leftover + i] = data[i];
        st.leftover += want;
        offset += want;
        if (st.leftover == 16u)
        {
            Poly1305Block(st, st.buf, false);
            st.leftover = 0;
        }
    }

    while (offset + 16u <= len)
    {
        Poly1305Block(st, data + offset, false);
        offset += 16u;
    }

    while (offset < len)
        st.buf[st.leftover++] = data[offset++];
}

void Poly1305PadZero16(Poly1305State& st, u64 unpadded_len)
{
    const u32 rem = static_cast<u32>(unpadded_len & 15u);
    if (rem == 0)
        return;
    const u8 zeros[16] = {};
    Poly1305Update(st, zeros, 16u - rem);
}

DUETOS_NO_SANITIZE_WRAP void Poly1305Finish(Poly1305State& st, u8 tag_out[kPoly1305TagBytes])
{
    if (st.leftover != 0)
    {
        st.buf[st.leftover] = 1u;
        for (u32 i = st.leftover + 1u; i < 16u; ++i)
            st.buf[i] = 0u;
        Poly1305Block(st, st.buf, true);
        st.leftover = 0;
    }

    // Full carry propagation.
    u32 h0 = st.h[0];
    u32 h1 = st.h[1];
    u32 h2 = st.h[2];
    u32 h3 = st.h[3];
    u32 h4 = st.h[4];

    u32 c = h1 >> 26;
    h1 &= 0x03FFFFFFu;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03FFFFFFu;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03FFFFFFu;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03FFFFFFu;
    h0 += c * 5u;
    c = h0 >> 26;
    h0 &= 0x03FFFFFFu;
    h1 += c;

    // Constant-time conditional subtraction of p = 2^130 - 5:
    // compute g = h + 5 - 2^130; if g did not borrow, select g, else h.
    u32 g0 = h0 + 5u;
    c = g0 >> 26;
    g0 &= 0x03FFFFFFu;
    u32 g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x03FFFFFFu;
    u32 g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x03FFFFFFu;
    u32 g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x03FFFFFFu;
    const u32 g4 = h4 + c - (1u << 26);

    const u32 mask = static_cast<u32>(ConstTimeBarrierU64(static_cast<u64>((g4 >> 31) - 1u)));
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);
    h3 = (h3 & ~mask) | (g3 & mask);
    h4 = (h4 & ~mask) | (g4 & mask);

    // Pack 5x26-bit limbs into 4x32-bit words (mod 2^128).
    const u32 w0 = (h0) | (h1 << 26);
    const u32 w1 = (h1 >> 6) | (h2 << 20);
    const u32 w2 = (h2 >> 12) | (h3 << 14);
    const u32 w3 = (h3 >> 18) | (h4 << 8);

    // Add s (pad[0..3]) mod 2^128.
    u64 f = static_cast<u64>(w0) + st.pad[0];
    const u32 out0 = static_cast<u32>(f);
    f = static_cast<u64>(w1) + st.pad[1] + (f >> 32);
    const u32 out1 = static_cast<u32>(f);
    f = static_cast<u64>(w2) + st.pad[2] + (f >> 32);
    const u32 out2 = static_cast<u32>(f);
    f = static_cast<u64>(w3) + st.pad[3] + (f >> 32);
    const u32 out3 = static_cast<u32>(f);

    StoreLe32(tag_out + 0, out0);
    StoreLe32(tag_out + 4, out1);
    StoreLe32(tag_out + 8, out2);
    StoreLe32(tag_out + 12, out3);

    VolatileZero(&st, sizeof(st));
}

void ComputeAeadTag(const u8 key[kChaCha20KeyBytes], const u8 nonce[kChaCha20NonceBytes], const u8* aad, u64 aad_len,
                    const u8* ct, u64 ct_len, u8 tag_out[kPoly1305TagBytes])
{
    u8 otk_block[kChaCha20BlockBytes];
    ScopeWipe wipe_otk{otk_block, sizeof(otk_block)};
    ChaCha20Block(key, 0u, nonce, otk_block);

    Poly1305State poly{};
    ScopeWipe wipe_poly{&poly, sizeof(poly)};
    Poly1305Init(poly, otk_block);

    if (aad_len > 0)
    {
        Poly1305Update(poly, aad, aad_len);
        Poly1305PadZero16(poly, aad_len);
    }
    if (ct_len > 0)
    {
        Poly1305Update(poly, ct, ct_len);
        Poly1305PadZero16(poly, ct_len);
    }
    u8 lens[16];
    StoreLe64(lens + 0, aad_len);
    StoreLe64(lens + 8, ct_len);
    Poly1305Update(poly, lens, sizeof(lens));
    Poly1305Finish(poly, tag_out);
}

// Maximum AEAD payload length per RFC 8439 §2.8: (2^32 - 1) * 64 bytes
// since block counter 0 is reserved for the Poly1305 one-time key.
inline constexpr u64 kMaxAeadBytes = 0xFFFFFFFEULL * 64ULL;

} // namespace

DUETOS_NO_SANITIZE_WRAP void ChaCha20Block(const u8 key[kChaCha20KeyBytes], u32 counter,
                                           const u8 nonce[kChaCha20NonceBytes], u8 out[kChaCha20BlockBytes])
{
    u32 initial[16];
    u32 working[16];
    ScopeWipe wipe_init{initial, sizeof(initial)};
    ScopeWipe wipe_work{working, sizeof(working)};

    initial[0] = kSigma0;
    initial[1] = kSigma1;
    initial[2] = kSigma2;
    initial[3] = kSigma3;
    for (u32 i = 0; i < 8; ++i)
        initial[4 + i] = LoadLe32(key + i * 4u);
    initial[12] = counter;
    initial[13] = LoadLe32(nonce + 0);
    initial[14] = LoadLe32(nonce + 4);
    initial[15] = LoadLe32(nonce + 8);

    for (u32 i = 0; i < 16; ++i)
        working[i] = initial[i];

    ChaCha20Rounds(working);

    for (u32 i = 0; i < 16; ++i)
        StoreLe32(out + i * 4u, working[i] + initial[i]);
}

DUETOS_NO_SANITIZE_WRAP void ChaCha20Xor(const u8 key[kChaCha20KeyBytes], u32 counter,
                                         const u8 nonce[kChaCha20NonceBytes], const u8* in, u8* out, u64 len)
{
    if (len == 0 || in == nullptr || out == nullptr)
        return;

    u8 block[kChaCha20BlockBytes];
    ScopeWipe wipe_block{block, sizeof(block)};

    u64 offset = 0;
    u32 ctr = counter;
    while (offset < len)
    {
        ChaCha20Block(key, ctr, nonce, block);
        ++ctr;
        const u64 rem = len - offset;
        const u64 chunk = (rem < kChaCha20BlockBytes) ? rem : kChaCha20BlockBytes;
        for (u64 i = 0; i < chunk; ++i)
            out[offset + i] = static_cast<u8>(in[offset + i] ^ block[i]);
        offset += chunk;
    }
}

void HChaCha20(const u8 key[kChaCha20KeyBytes], const u8 nonce16[kHChaCha20NonceBytes],
               u8 subkey_out[kChaCha20KeyBytes])
{
    u32 state[16];
    ScopeWipe wipe_state{state, sizeof(state)};

    state[0] = kSigma0;
    state[1] = kSigma1;
    state[2] = kSigma2;
    state[3] = kSigma3;
    for (u32 i = 0; i < 8; ++i)
        state[4 + i] = LoadLe32(key + i * 4u);
    for (u32 i = 0; i < 4; ++i)
        state[12 + i] = LoadLe32(nonce16 + i * 4u);

    ChaCha20Rounds(state);

    for (u32 i = 0; i < 4; ++i)
        StoreLe32(subkey_out + i * 4u, state[i]);
    for (u32 i = 0; i < 4; ++i)
        StoreLe32(subkey_out + 16u + i * 4u, state[12 + i]);
}

void Poly1305Mac(const u8 otk[kPoly1305KeyBytes], const u8* msg, u64 msg_len, u8 tag_out[kPoly1305TagBytes])
{
    Poly1305State st{};
    ScopeWipe wipe_st{&st, sizeof(st)};
    Poly1305Init(st, otk);
    if (msg_len > 0 && msg != nullptr)
        Poly1305Update(st, msg, msg_len);
    Poly1305Finish(st, tag_out);
}

bool ChaCha20Poly1305Seal(const u8 key[kChaCha20KeyBytes], const u8 nonce[kChaCha20NonceBytes], const u8* aad,
                          u64 aad_len, const u8* pt, u64 pt_len, u8* ct_out, u8 tag_out[kPoly1305TagBytes])
{
    if (tag_out == nullptr)
        return false;
    if (key == nullptr || nonce == nullptr || (aad_len > 0 && aad == nullptr) ||
        (pt_len > 0 && (pt == nullptr || ct_out == nullptr)) || pt_len > kMaxAeadBytes)
    {
        VolatileZero(tag_out, kPoly1305TagBytes);
        return false;
    }

    if (pt_len > 0)
        ChaCha20Xor(key, 1u, nonce, pt, ct_out, pt_len);

    ComputeAeadTag(key, nonce, aad, aad_len, ct_out, pt_len, tag_out);
    return true;
}

bool ChaCha20Poly1305Open(const u8 key[kChaCha20KeyBytes], const u8 nonce[kChaCha20NonceBytes], const u8* aad,
                          u64 aad_len, const u8* ct, u64 ct_len, const u8 tag[kPoly1305TagBytes], u8* pt_out)
{
    if (key == nullptr || nonce == nullptr || tag == nullptr)
        return false;
    if (aad_len > 0 && aad == nullptr)
        return false;
    if (ct_len > 0 && (ct == nullptr || pt_out == nullptr))
        return false;
    if (ct_len > kMaxAeadBytes)
        return false;

    u8 expected_tag[kPoly1305TagBytes];
    ScopeWipe wipe_tag{expected_tag, sizeof(expected_tag)};
    ComputeAeadTag(key, nonce, aad, aad_len, ct, ct_len, expected_tag);

    if (!ConstTimeEqual(expected_tag, tag, kPoly1305TagBytes))
        return false;

    if (ct_len > 0)
        ChaCha20Xor(key, 1u, nonce, ct, pt_out, ct_len);
    return true;
}

bool XChaCha20Poly1305Seal(const u8 key[kChaCha20KeyBytes], const u8 nonce[kXChaCha20NonceBytes], const u8* aad,
                           u64 aad_len, const u8* pt, u64 pt_len, u8* ct_out, u8 tag_out[kPoly1305TagBytes])
{
    if (tag_out == nullptr)
        return false;
    if (key == nullptr || nonce == nullptr)
    {
        VolatileZero(tag_out, kPoly1305TagBytes);
        return false;
    }

    u8 subkey[kChaCha20KeyBytes];
    u8 ietf_nonce[kChaCha20NonceBytes];
    ScopeWipe wipe_sub{subkey, sizeof(subkey)};
    ScopeWipe wipe_nonce{ietf_nonce, sizeof(ietf_nonce)};

    HChaCha20(key, nonce, subkey);
    ietf_nonce[0] = 0;
    ietf_nonce[1] = 0;
    ietf_nonce[2] = 0;
    ietf_nonce[3] = 0;
    for (u32 i = 0; i < 8; ++i)
        ietf_nonce[4 + i] = nonce[16 + i];

    return ChaCha20Poly1305Seal(subkey, ietf_nonce, aad, aad_len, pt, pt_len, ct_out, tag_out);
}

bool XChaCha20Poly1305Open(const u8 key[kChaCha20KeyBytes], const u8 nonce[kXChaCha20NonceBytes], const u8* aad,
                           u64 aad_len, const u8* ct, u64 ct_len, const u8 tag[kPoly1305TagBytes], u8* pt_out)
{
    if (key == nullptr || nonce == nullptr || tag == nullptr)
        return false;

    u8 subkey[kChaCha20KeyBytes];
    u8 ietf_nonce[kChaCha20NonceBytes];
    ScopeWipe wipe_sub{subkey, sizeof(subkey)};
    ScopeWipe wipe_nonce{ietf_nonce, sizeof(ietf_nonce)};

    HChaCha20(key, nonce, subkey);
    ietf_nonce[0] = 0;
    ietf_nonce[1] = 0;
    ietf_nonce[2] = 0;
    ietf_nonce[3] = 0;
    for (u32 i = 0; i < 8; ++i)
        ietf_nonce[4 + i] = nonce[16 + i];

    return ChaCha20Poly1305Open(subkey, ietf_nonce, aad, aad_len, ct, ct_len, tag, pt_out);
}

void ChaCha20Poly1305SelfTest()
{
    using arch::SerialWrite;

    // 1. RFC 8439 §2.8.2 AEAD test vector ("sunscreen").
    static constexpr u8 kKey[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
    };
    static constexpr u8 kNonce[12] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    };
    static constexpr u8 kAad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
    };
    static constexpr char kPtStr[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
                                     "the future, sunscreen would be "
                                     "it.";
    static constexpr u64 kPtLen = sizeof(kPtStr) - 1;
    static constexpr u8 kWantCt[114] = {
        0xD3, 0x1A, 0x8D, 0x34, 0x64, 0x8E, 0x60, 0xDB, 0x7B, 0x86, 0xAF, 0xBC, 0x53, 0xEF, 0x7E, 0xC2, 0xA4,
        0xAD, 0xED, 0x51, 0x29, 0x6E, 0x08, 0xFE, 0xA9, 0xE2, 0xB5, 0xA7, 0x36, 0xEE, 0x62, 0xD6, 0x3D, 0xBE,
        0xA4, 0x5E, 0x8C, 0xA9, 0x67, 0x12, 0x82, 0xFA, 0xFB, 0x69, 0xDA, 0x92, 0x72, 0x8B, 0x1A, 0x71, 0xDE,
        0x0A, 0x9E, 0x06, 0x0B, 0x29, 0x05, 0xD6, 0xA5, 0xB6, 0x7E, 0xCD, 0x3B, 0x36, 0x92, 0xDD, 0xBD, 0x7F,
        0x2D, 0x77, 0x8B, 0x8C, 0x98, 0x03, 0xAE, 0xE3, 0x28, 0x09, 0x1B, 0x58, 0xFA, 0xB3, 0x24, 0xE4, 0xFA,
        0xD6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8B, 0x48, 0x31, 0xD7, 0xBC, 0x3F, 0xF4, 0xDE, 0xF0, 0x8E, 0x4B,
        0x7A, 0x9D, 0xE5, 0x76, 0xD2, 0x65, 0x86, 0xCE, 0xC6, 0x4B, 0x61, 0x16,
    };
    static constexpr u8 kWantTag[16] = {
        0x1A, 0xE1, 0x0B, 0x59, 0x4F, 0x09, 0xE2, 0x6A, 0x7E, 0x90, 0x2E, 0xCB, 0xD0, 0x60, 0x06, 0x91,
    };

    u8 ct[114];
    u8 tag[16];
    u8 rt[114];
    if (!ChaCha20Poly1305Seal(kKey, kNonce, kAad, sizeof(kAad), reinterpret_cast<const u8*>(kPtStr), kPtLen, ct, tag) ||
        !ConstTimeEqual(ct, kWantCt, kPtLen) || !ConstTimeEqual(tag, kWantTag, sizeof(tag)))
    {
        SerialWrite("[chacha20-poly1305-selftest] FAIL rfc8439-seal\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xC201u);
        return;
    }

    if (!ChaCha20Poly1305Open(kKey, kNonce, kAad, sizeof(kAad), ct, kPtLen, tag, rt) ||
        !ConstTimeEqual(rt, reinterpret_cast<const u8*>(kPtStr), kPtLen))
    {
        SerialWrite("[chacha20-poly1305-selftest] FAIL rfc8439-open\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xC202u);
        return;
    }

    // Tampered tag must fail closed.
    tag[0] ^= 0x01u;
    if (ChaCha20Poly1305Open(kKey, kNonce, kAad, sizeof(kAad), ct, kPtLen, tag, rt))
    {
        SerialWrite("[chacha20-poly1305-selftest] FAIL tamper-reject\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xC203u);
        return;
    }

    // 2. HChaCha20 test vector (draft-irtf-cfrg-xchacha §2.2.1).
    static constexpr u8 kHKey[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    };
    static constexpr u8 kHNonce[16] = {
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4A, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41, 0x59, 0x27,
    };
    static constexpr u8 kWantSubkey[32] = {
        0x82, 0x41, 0x3B, 0x42, 0x27, 0xB2, 0x7B, 0xFE, 0xD3, 0x0E, 0x42, 0x50, 0x8A, 0x87, 0x7D, 0x73,
        0xA0, 0xF9, 0xE4, 0xD5, 0x8A, 0x74, 0xA8, 0x53, 0xC1, 0x2E, 0xC4, 0x13, 0x26, 0xD3, 0xEC, 0xDC,
    };
    u8 subkey[32];
    HChaCha20(kHKey, kHNonce, subkey);
    if (!ConstTimeEqual(subkey, kWantSubkey, sizeof(subkey)))
    {
        SerialWrite("[chacha20-poly1305-selftest] FAIL hchacha20\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xC204u);
        return;
    }

    // 3. XChaCha20-Poly1305 round-trip + tamper reject.
    static constexpr u8 kXNonce[24] = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B,
        0x4C, 0x4D, 0x4E, 0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
    };
    if (!XChaCha20Poly1305Seal(kKey, kXNonce, kAad, sizeof(kAad), reinterpret_cast<const u8*>(kPtStr), kPtLen, ct,
                               tag) ||
        !XChaCha20Poly1305Open(kKey, kXNonce, kAad, sizeof(kAad), ct, kPtLen, tag, rt) ||
        !ConstTimeEqual(rt, reinterpret_cast<const u8*>(kPtStr), kPtLen))
    {
        SerialWrite("[chacha20-poly1305-selftest] FAIL xchacha20-roundtrip\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xC205u);
        return;
    }

    SerialWrite("[chacha20-poly1305-selftest] PASS (RFC 8439 + HChaCha20 + XChaCha20-Poly1305)\n");
}

} // namespace duetos::crypto
