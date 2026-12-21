/*
 * DuetOS — secrets-at-rest envelope implementation.
 *
 * See persistence.h for the public contract and envelope layout.
 * Pairs Argon2id (KEK derivation) with ChaCha20-Poly1305 (AEAD on
 * the records). Both primitives are KAT-verified at boot before
 * this layer's own self-test runs.
 */

#include "security/persistence.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "security/argon2id.h"
#include "security/chacha20_poly1305.h"
#include "util/random.h"
#include "util/string.h"
#include "util/types.h"

#if defined(_MSC_VER)
#include <atomic>
#endif

namespace duetos::security
{

namespace
{

constexpr u8 kMagic[4] = {'D', 'S', 'E', 'C'};
constexpr u32 kKekBytes = kChaCha20KeyBytes; // 32
// Fail-closed caps for untrusted header KDF parameters prior to AEAD auth
// so a forged envelope cannot force maximal Argon2id RAM/CPU expenditure.
constexpr u32 kPersistenceMaxMemKib = 512;
constexpr u32 kPersistenceMaxTimeCost = 16;
constexpr u32 kPersistenceMaxParallelism = 4;

// Set (atomically) when PersistenceEncode refuses on an unseeded pool or
// PersistenceArmDeferredSeal() is called; serves purely as the "a seal was
// dropped" marker that PersistenceTakeDeferredSeal claims after seeding.
// Encoders run concurrently (auth and rbac re-seal on every mutation), so a
// plain bool would be a data race.
constinit u32 g_refused_unseeded = 0;

// Dedicated once-per-boot WARN latch for PersistenceEncode's first refusal
// (kept separate from g_refused_unseeded so a seal-side
// PersistenceArmDeferredSeal() never suppresses PersistenceEncode's WARN).
constinit u32 g_warned_unseeded = 0;

// Atomic exchange on g_refused_unseeded. GCC/Clang builtin in the kernel;
// std::atomic_ref under MSVC (host tests), the rcu.h pattern. acq_rel: the
// arming store must be visible to the claim in PersistenceTakeDeferredSeal.
u32 ExchangeRefusedUnseeded(u32 value)
{
#if defined(_MSC_VER)
    return std::atomic_ref<u32>(g_refused_unseeded).exchange(value, std::memory_order_acq_rel);
#else
    return __atomic_exchange_n(&g_refused_unseeded, value, __ATOMIC_ACQ_REL);
#endif
}

u32 ExchangeWarnedUnseeded(u32 value)
{
#if defined(_MSC_VER)
    return std::atomic_ref<u32>(g_warned_unseeded).exchange(value, std::memory_order_acq_rel);
#else
    return __atomic_exchange_n(&g_warned_unseeded, value, __ATOMIC_ACQ_REL);
#endif
}

constinit PersistenceDeferredSealHandler g_deferred_seal_handler = nullptr;

void StoreDeferredSealHandler(PersistenceDeferredSealHandler handler)
{
#if defined(_MSC_VER)
    std::atomic_ref<PersistenceDeferredSealHandler>(g_deferred_seal_handler).store(handler, std::memory_order_release);
#else
    __atomic_store_n(&g_deferred_seal_handler, handler, __ATOMIC_RELEASE);
#endif
}

PersistenceDeferredSealHandler LoadDeferredSealHandler()
{
#if defined(_MSC_VER)
    return std::atomic_ref<PersistenceDeferredSealHandler>(g_deferred_seal_handler).load(std::memory_order_acquire);
#else
    return __atomic_load_n(&g_deferred_seal_handler, __ATOMIC_ACQUIRE);
#endif
}

bool ValidatePersistenceParams(const PersistenceParams& p)
{
    if (p.parallelism == 0 || p.parallelism > kPersistenceMaxParallelism)
        return false;
    if (p.time_cost == 0 || p.time_cost > kPersistenceMaxTimeCost)
        return false;
    if (p.memory_kib < kArgon2idMinMemKib * p.parallelism || p.memory_kib > kPersistenceMaxMemKib)
        return false;
    return true;
}

inline void StoreLE32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
    p[2] = static_cast<u8>(v >> 16);
    p[3] = static_cast<u8>(v >> 24);
}

inline u32 LoadLE32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

using duetos::core::StrLen;

u32 BoundedStrLenU32(const char* s)
{
    const usize len = StrLen(s);
    constexpr usize kMaxU32 = static_cast<usize>(~u32{0});
    return len > kMaxU32 ? ~u32{0} : static_cast<u32>(len);
}

// Pack the cleartext header (everything that precedes the
// ciphertext). Returns the number of bytes written
// (= kPersistenceHeaderBytes).
u32 PackHeader(u8 hdr[kPersistenceHeaderBytes], u32 record_count, u32 record_size, const u8 salt[kPersistenceSaltBytes],
               const PersistenceParams& p, const u8 nonce[kPersistenceNonceBytes])
{
    u32 off = 0;
    for (u32 i = 0; i < 4; ++i)
        hdr[off++] = kMagic[i];
    StoreLE32(hdr + off, kPersistenceFormatVersion);
    off += 4;
    StoreLE32(hdr + off, record_count);
    off += 4;
    StoreLE32(hdr + off, record_size);
    off += 4;
    for (u32 i = 0; i < kPersistenceSaltBytes; ++i)
        hdr[off++] = salt[i];
    StoreLE32(hdr + off, p.memory_kib);
    off += 4;
    StoreLE32(hdr + off, p.time_cost);
    off += 4;
    StoreLE32(hdr + off, p.parallelism);
    off += 4;
    StoreLE32(hdr + off, 0); // reserved
    off += 4;
    for (u32 i = 0; i < kPersistenceNonceBytes; ++i)
        hdr[off++] = nonce[i];
    return off;
}

// Inverse: parse header from `in` into output fields.
bool UnpackHeader(const u8* in, u32 in_len, u32* record_count, u32* record_size, u8 salt[kPersistenceSaltBytes],
                  PersistenceParams* p, u8 nonce[kPersistenceNonceBytes])
{
    if (in_len < kPersistenceHeaderBytes)
        return false;
    for (u32 i = 0; i < 4; ++i)
        if (in[i] != kMagic[i])
            return false;
    if (LoadLE32(in + 4) != kPersistenceFormatVersion)
        return false;
    *record_count = LoadLE32(in + 8);
    *record_size = LoadLE32(in + 12);
    for (u32 i = 0; i < kPersistenceSaltBytes; ++i)
        salt[i] = in[16 + i];
    p->memory_kib = LoadLE32(in + 32);
    p->time_cost = LoadLE32(in + 36);
    p->parallelism = LoadLE32(in + 40);
    // in[44..47] = reserved, ignored on read.
    for (u32 i = 0; i < kPersistenceNonceBytes; ++i)
        nonce[i] = in[48 + i];
    return true;
}

bool DeriveKek(const char* password, u32 password_len, const u8 salt[kPersistenceSaltBytes], const PersistenceParams& p,
               u8 kek[kKekBytes])
{
    Argon2idParamsRuntime ap{};
    ap.memory_kib = p.memory_kib;
    ap.time_cost = p.time_cost;
    ap.parallelism = p.parallelism;
    ap.tag_len = kKekBytes;
    return Argon2idDerive(reinterpret_cast<const u8*>(password), password_len, salt, kPersistenceSaltBytes, nullptr, 0,
                          nullptr, 0, ap, kek);
}

// Seal with caller-supplied salt + nonce. Arguments are already
// validated by the caller (PersistenceEncode, or the boot self-test's
// fixed-vector leg). `total` = header + payload + MAC bytes.
bool EncodeWithMaterial(const u8* records, u32 record_count, u32 record_size, const char* password, u32 password_len,
                        const PersistenceParams& kdf_params, const u8 salt[kPersistenceSaltBytes],
                        const u8 nonce[kPersistenceNonceBytes], u8* out, u32 total, u32* out_len)
{
    const u32 payload_bytes = record_count * record_size;
    PackHeader(out, record_count, record_size, salt, kdf_params, nonce);

    u8 kek[kKekBytes];
    crypto::ScopeWipe wipe_kek{kek, sizeof(kek)};
    if (!DeriveKek(password, password_len, salt, kdf_params, kek))
    {
        crypto::VolatileZero(out, total);
        KLOG_WARN("persistence", "encode: KEK derivation failed");
        return false;
    }

    u8* ct = out + kPersistenceHeaderBytes;
    u8* mac = ct + payload_bytes;
    if (!ChaCha20Poly1305Encrypt(kek, nonce, out, kPersistenceHeaderBytes, records, payload_bytes, ct, mac))
    {
        // Never hand back a header with an unwritten ciphertext / tag.
        crypto::VolatileZero(out, total);
        KLOG_WARN("persistence", "encode: AEAD rejected its arguments");
        return false;
    }

    if (out_len != nullptr)
        *out_len = total;
    return true;
}

} // namespace

u32 PersistenceEncodedSize(u32 record_count, u32 record_size)
{
    if (record_count == 0 || record_size == 0 || record_count > 0xFFFFu || record_size > 0xFFFFu)
        return 0;
    return kPersistenceHeaderBytes + record_count * record_size + kPersistenceMacBytes;
}

bool PersistenceEncode(const u8* records, u32 record_count, u32 record_size, const char* password, u32 password_len,
                       const PersistenceParams& kdf_params, u8* out, u32 out_capacity, u32* out_len)
{
    if (records == nullptr || out == nullptr || password == nullptr)
        return false;
    if (record_count == 0 || record_size == 0)
        return false;
    // u32-overflow guard on record_count * record_size.
    if (record_count > 0xFFFFu || record_size > 0xFFFFu)
        return false;
    if (!ValidatePersistenceParams(kdf_params))
        return false;
    const u32 payload_bytes = record_count * record_size;
    const u32 total = kPersistenceHeaderBytes + payload_bytes + kPersistenceMacBytes;
    if (out_capacity < total)
        return false;

    // Fail closed while the entropy pool is unseeded (Splitmix-tier CPU
    // with no TPM / virtio-rng credit yet). A TSC-only seed makes the
    // salt and nonce modelable, and a repeated (salt, nonce) pair under
    // one password reuses the ChaCha20 keystream across envelopes.
    // Callers (auth / rbac re-seal on every mutation) discard the result,
    // so the WARN names the operator-visible consequence: changes stay
    // RAM-only until a re-seal after seeding (PersistenceTakeDeferredSeal);
    // with no hardware RNG at all the next boot reloads whatever older
    // sealed store is on disk. WARN once per boot (every mutation
    // retries); repeats DEBUG.
    //
    // Arm the deferred-seal marker BEFORE the deciding seeded check. Both
    // checks take g_rng_lock, as does the credit that seeds the pool, so a
    // refusal here (second check still unseeded) is ordered before the
    // seeding, and the seeding before any PersistenceTakeDeferredSeal that
    // saw the pool seeded: that claim always observes this arming. Arming
    // after the check instead would let a Take that ran between the check
    // and the arming miss a dropped seal. When the pool seeds between the
    // two checks the encode proceeds and the marker costs at most one
    // redundant re-seal.
    if (!duetos::core::RandomIsSeeded())
    {
        (void)ExchangeRefusedUnseeded(1u);
        if (!duetos::core::RandomIsSeeded())
        {
            if (ExchangeWarnedUnseeded(1u) == 0u)
            {
                KLOG_WARN("persistence",
                          "encode refused: entropy pool not seeded (no CPU RNG, no jitter, no TPM/virtio-rng credit "
                          "yet); secret-store changes stay RAM-only until a credited entropy source seeds the pool "
                          "and the stores are re-sealed");
            }
            else
            {
                KLOG_DEBUG("persistence", "encode refused: entropy pool not seeded");
            }
            return false;
        }
    }

    u8 salt[kPersistenceSaltBytes];
    duetos::core::RandomFillBytes(salt, kPersistenceSaltBytes);
    u8 nonce[kPersistenceNonceBytes];
    duetos::core::RandomFillBytes(nonce, kPersistenceNonceBytes);

    return EncodeWithMaterial(records, record_count, record_size, password, password_len, kdf_params, salt, nonce, out,
                              total, out_len);
}

bool PersistenceDecode(const u8* in, u32 in_len, const char* password, u32 password_len, u8* records_out,
                       u32 records_out_capacity, u32* records_out_count, u32* record_size_out)
{
    if (in == nullptr || records_out == nullptr || password == nullptr)
        return false;
    u32 record_count = 0, record_size = 0;
    u8 salt[kPersistenceSaltBytes];
    u8 nonce[kPersistenceNonceBytes];
    PersistenceParams p{};
    if (!UnpackHeader(in, in_len, &record_count, &record_size, salt, &p, nonce))
        return false;
    if (record_count == 0 || record_size == 0)
        return false;
    if (record_count > 0xFFFFu || record_size > 0xFFFFu)
        return false;
    if (!ValidatePersistenceParams(p))
        return false;

    const u32 payload_bytes = record_count * record_size;
    const u32 total = kPersistenceHeaderBytes + payload_bytes + kPersistenceMacBytes;
    if (total > in_len)
        return false;
    if (records_out_capacity < payload_bytes)
        return false;

    u8 kek[kKekBytes];
    crypto::ScopeWipe wipe_kek{kek, sizeof(kek)};
    if (!DeriveKek(password, password_len, salt, p, kek))
    {
        KLOG_WARN("persistence", "decode: KEK derivation failed");
        return false;
    }

    const u8* ct = in + kPersistenceHeaderBytes;
    const u8* mac = ct + payload_bytes;
    if (!ChaCha20Poly1305Decrypt(kek, nonce, in, kPersistenceHeaderBytes, ct, payload_bytes, mac, records_out))
    {
        crypto::VolatileZero(records_out, payload_bytes);
        return false;
    }
    if (records_out_count != nullptr)
        *records_out_count = record_count;
    if (record_size_out != nullptr)
        *record_size_out = record_size;
    return true;
}

namespace
{

bool BytesEq(const u8* a, const u8* b, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        if (a[i] != b[i])
            return false;
    return true;
}

} // namespace

void PersistenceArmDeferredSeal()
{
    (void)ExchangeRefusedUnseeded(1u);
}

bool PersistenceTakeDeferredSeal()
{
    // Seeded is monotonic (credit never decreases). Every refusal armed the
    // marker before a seeded check that came before the seeding (see
    // PersistenceEncode), so once this has seen the pool seeded its claim
    // covers every seal dropped so far, and no later encode can refuse.
    if (!duetos::core::RandomIsSeeded())
        return false;
    return ExchangeRefusedUnseeded(0u) != 0u;
}

void PersistenceSetDeferredSealHandler(PersistenceDeferredSealHandler handler)
{
    StoreDeferredSealHandler(handler);
}

bool PersistenceFlushDeferredSeals()
{
    const PersistenceDeferredSealHandler handler = LoadDeferredSealHandler();
    if (handler == nullptr)
        return false;
    if (!PersistenceTakeDeferredSeal())
        return false;
    if (!handler())
    {
        // Re-arm so a subsequent flush can retry if the failure was transient
        // (e.g. temporary allocation/write failure).
        (void)ExchangeRefusedUnseeded(1u);
        KLOG_WARN("persistence", "deferred seal handler failed; re-armed marker for retry");
        return false;
    }
    return true;
}

void PersistenceSelfTest()
{
    arch::SerialWrite("[persistence] self-test: envelope round-trip + tamper rejection\n");

    // 3 records of 24 bytes each = 72 bytes plaintext. Sized to
    // match PasswordHashRecordV2 but the persistence layer itself
    // is content-agnostic — fakes here are fine.
    constexpr u32 kRecCount = 3;
    constexpr u32 kRecSize = 24;
    u8 plaintext[kRecCount * kRecSize];
    for (u32 i = 0; i < kRecCount * kRecSize; ++i)
        plaintext[i] = static_cast<u8>(0xAA ^ i);

    // Small KDF params so the boot self-test stays fast. The
    // production path uses the V2 record's own per-install params.
    PersistenceParams p{};
    p.memory_kib = 32;
    p.time_cost = 2;
    p.parallelism = 1;

    const char* pw = "the right password";
    const u32 pw_len = BoundedStrLenU32(pw);

    const u32 cap = PersistenceEncodedSize(kRecCount, kRecSize);
    u8 envelope[kPersistenceHeaderBytes + kRecCount * kRecSize + kPersistenceMacBytes];
    constexpr u32 kEnvelopeBytes = static_cast<u32>(sizeof(envelope));
    KASSERT(cap == kEnvelopeBytes, "security/persistence", "envelope size mismatch (header math broke)");

    u32 written = 0;
    const bool seeded = duetos::core::RandomIsSeeded();
    if (seeded)
    {
        KASSERT(PersistenceEncode(plaintext, kRecCount, kRecSize, pw, pw_len, p, envelope, kEnvelopeBytes, &written),
                "security/persistence", "encode failed");
    }
    else
    {
        // Unseeded pool: the public encoder must refuse, and the
        // envelope format is still exercised through a fixed test
        // salt + nonce (never used for real secrets).
        KASSERT(!PersistenceEncode(plaintext, kRecCount, kRecSize, pw, pw_len, p, envelope, kEnvelopeBytes, &written),
                "security/persistence", "encode accepted an unseeded entropy pool");
        u8 test_salt[kPersistenceSaltBytes];
        u8 test_nonce[kPersistenceNonceBytes];
        for (u32 i = 0; i < kPersistenceSaltBytes; ++i)
            test_salt[i] = static_cast<u8>(0x5A ^ i);
        for (u32 i = 0; i < kPersistenceNonceBytes; ++i)
            test_nonce[i] = static_cast<u8>(0xC3 ^ i);
        KASSERT(EncodeWithMaterial(plaintext, kRecCount, kRecSize, pw, pw_len, p, test_salt, test_nonce, envelope,
                                   kEnvelopeBytes, &written),
                "security/persistence", "fixed-vector encode failed");
    }
    KASSERT(written == kEnvelopeBytes, "security/persistence", "encode wrote wrong number of bytes");

    // Sanity: ciphertext != plaintext (otherwise the AEAD is a
    // no-op — would catch a regression where we skip the
    // ChaCha20 XOR by mistake).
    bool any_diff = false;
    for (u32 i = 0; i < kRecCount * kRecSize; ++i)
        if (envelope[kPersistenceHeaderBytes + i] != plaintext[i])
            any_diff = true;
    KASSERT(any_diff, "security/persistence", "ciphertext equals plaintext (cipher inactive?)");

    // Round-trip decrypt: must succeed and yield byte-identical bytes.
    u8 recovered[kRecCount * kRecSize];
    constexpr u32 kPlaintextBytes = static_cast<u32>(sizeof(recovered));
    u32 got_count = 0, got_size = 0;
    KASSERT(PersistenceDecode(envelope, kEnvelopeBytes, pw, pw_len, recovered, kPlaintextBytes, &got_count, &got_size),
            "security/persistence", "decode rejected its own envelope");
    KASSERT(got_count == kRecCount, "security/persistence", "decode returned wrong record_count");
    KASSERT(got_size == kRecSize, "security/persistence", "decode returned wrong record_size");
    KASSERT(BytesEq(recovered, plaintext, kPlaintextBytes), "security/persistence", "round-trip plaintext mismatch");

    // Tampered MAC.
    {
        u8 tampered[sizeof(envelope)];
        for (u32 i = 0; i < kEnvelopeBytes; ++i)
            tampered[i] = envelope[i];
        tampered[kEnvelopeBytes - 1] ^= 0x01;
        KASSERT(
            !PersistenceDecode(tampered, kEnvelopeBytes, pw, pw_len, recovered, kPlaintextBytes, &got_count, &got_size),
            "security/persistence", "tampered MAC accepted");
    }

    // Tampered ciphertext.
    {
        u8 tampered[sizeof(envelope)];
        for (u32 i = 0; i < kEnvelopeBytes; ++i)
            tampered[i] = envelope[i];
        tampered[kPersistenceHeaderBytes + 4] ^= 0x01;
        KASSERT(
            !PersistenceDecode(tampered, kEnvelopeBytes, pw, pw_len, recovered, kPlaintextBytes, &got_count, &got_size),
            "security/persistence", "tampered ciphertext accepted");
    }

    // Tampered header byte (record_count field) — covered by the
    // AEAD's associated-data MAC.
    {
        u8 tampered[sizeof(envelope)];
        for (u32 i = 0; i < kEnvelopeBytes; ++i)
            tampered[i] = envelope[i];
        tampered[8] ^= 0x01; // first byte of record_count
        KASSERT(
            !PersistenceDecode(tampered, kEnvelopeBytes, pw, pw_len, recovered, kPlaintextBytes, &got_count, &got_size),
            "security/persistence", "tampered header accepted");
    }

    // Wrong password.
    {
        const char* wrong = "the wrong password";
        KASSERT(!PersistenceDecode(envelope, kEnvelopeBytes, wrong, BoundedStrLenU32(wrong), recovered, kPlaintextBytes,
                                   &got_count, &got_size),
                "security/persistence", "wrong password accepted");
    }

    // Truncated input.
    {
        KASSERT(!PersistenceDecode(envelope, 10, pw, pw_len, recovered, kPlaintextBytes, &got_count, &got_size),
                "security/persistence", "truncated input accepted");
    }

    arch::SerialWrite(seeded ? "[persistence] self-test: PASS (seeded)\n"
                             : "[persistence] self-test: PASS (unseeded pool: public encode refused)\n");
}

} // namespace duetos::security
