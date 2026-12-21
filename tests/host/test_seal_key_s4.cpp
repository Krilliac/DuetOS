// test_seal_key_s4.cpp - hosted unit test for the sealed install root key
// and the durable auth store (sealing lane, slice 4).
//
// Covers kernel TUs: kernel/security/seal_key.cpp, seal_store.cpp
// (format, HKDF subkeys, provisioning, TPM / passphrase unlock, metadata
// MAC, binding, the AUTH.DUE envelope, the epoch / NV-counter acceptance
// matrix, every crash window of the stage -> increment -> rename save, the
// passphrase attempt bound, the TPM anchor that keeps a counter-bound
// install from reading as unbound or fresh, key wiping, and the fail-closed
// refusal when the platform has no seeded randomness),
// over a fake system volume and a fake TPM (PCR policy + NV counter).
// Known-answer vectors: RFC 5869 A.1 (HKDF-SHA256), RFC 8439 2.8.2
// (ChaCha20-Poly1305), RFC 9106 5.3 (Argon2id); the subkey and AUTH.DUE
// golden bytes were computed independently with Python `cryptography`.

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "crypto/hkdf.h"
#include "crypto/hmac.h"
#include "log/klog.h"
#include "security/argon2id.h"
#include "security/chacha20_poly1305.h"
#include "security/seal_key.h"
#include "seal_fake_s4.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return bytes == 0 ? nullptr : std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

using namespace duetos_host_test;

#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

namespace
{

bool AllZero(const void* p, std::size_t n)
{
    const auto* b = static_cast<const u8*>(p);
    for (std::size_t i = 0; i < n; ++i)
    {
        if (b[i] != 0)
            return false;
    }
    return true;
}

} // namespace

namespace
{

Bytes FromHex(const char* hex)
{
    Bytes out;
    for (std::size_t i = 0; hex[i] != '\0' && hex[i + 1] != '\0'; i += 2)
    {
        const char pair[3] = {hex[i], hex[i + 1], '\0'};
        out.push_back(static_cast<u8>(std::strtoul(pair, nullptr, 16)));
    }
    return out;
}

seal::SealScratch* Scratch()
{
    static seal::SealScratch* s = new seal::SealScratch{};
    return s;
}

constexpr char kPass[] = "correct horse battery staple";

// Scripted passphrase prompt: "<timeout>" answers false.
std::vector<std::string> g_answers;
u32 g_prompt_calls = 0;

bool ScriptPrompt(void*, u32 attempt, char* out, u32 cap, u32* out_len)
{
    ++g_prompt_calls;
    EXPECT_EQ(attempt, g_prompt_calls);
    if (g_prompt_calls > g_answers.size() || g_answers[g_prompt_calls - 1] == "<timeout>")
        return false;
    const std::string& a = g_answers[g_prompt_calls - 1];
    const std::size_t n = a.size() < cap - 1 ? a.size() : cap - 1;
    std::memcpy(out, a.data(), n);
    out[n] = '\0';
    *out_len = static_cast<u32>(a.size()); // may exceed the cap: over-long input
    return true;
}

seal::SealUnlockResult UnlockTpm(const seal::SealBinding& b, seal::SealUnlocked* u)
{
    return seal::SealKeyUnlock(Platform(), b, nullptr, nullptr, u, nullptr);
}

seal::SealStoreLoadResult Load(seal::SealUnlocked* u, std::string* text)
{
    u8 plain[seal::kStoreMaxPayloadBytes];
    u32 len = 0;
    const auto r = seal::SealStoreLoad(Platform(), u, Scratch(), plain, sizeof(plain), &len);
    if (text != nullptr)
        text->assign(reinterpret_cast<const char*>(plain), len);
    return r;
}

seal::SealStoreSaveResult Save(seal::SealUnlocked* u, const std::string& text)
{
    return seal::SealStoreSave(Platform(), u, Scratch(), reinterpret_cast<const u8*>(text.data()),
                               static_cast<u32>(text.size()));
}

// Fresh fake, TPM-mode key provisioned and the (empty) store loaded.
void ProvisionTpm(Fake& f, const seal::SealBinding& b, seal::SealUnlocked* u)
{
    g_fake = &f;
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, u),
              seal::SealProvisionResult::Provisioned);
    EXPECT_EQ(Load(u, nullptr), seal::SealStoreLoadResult::NoStore);
}

void TestKnownVectors()
{
    // RFC 5869 A.1.
    const Bytes ikm(22, 0x0B);
    const Bytes salt = FromHex("000102030405060708090a0b0c");
    const Bytes info = FromHex("f0f1f2f3f4f5f6f7f8f9");
    u8 okm[42];
    EXPECT_TRUE(duetos::crypto::HkdfSha256(salt.data(), 13, ikm.data(), 22, info.data(), 10, okm, 42));
    EXPECT_TRUE(Bytes(okm, okm + 42) ==
                FromHex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));

    // RFC 8439 2.8.2.
    Bytes key(32);
    for (u32 i = 0; i < 32; ++i)
        key[i] = static_cast<u8>(0x80 + i);
    const Bytes nonce = FromHex("070000004041424344454647");
    const Bytes aad = FromHex("50515253c0c1c2c3c4c5c6c7");
    const char* text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
                       "sunscreen would be it.";
    const u32 n = static_cast<u32>(std::strlen(text));
    Bytes ct(n);
    u8 tag[16];
    EXPECT_TRUE(duetos::security::ChaCha20Poly1305Encrypt(key.data(), nonce.data(), aad.data(), 12,
                                                          reinterpret_cast<const u8*>(text), n, ct.data(), tag));
    EXPECT_TRUE(ct == FromHex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69"
                              "da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675"
                              "945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"));
    EXPECT_TRUE(Bytes(tag, tag + 16) == FromHex("1ae10b594f09e26a7e902ecbd0600691"));

    // RFC 9106 5.3 (the passphrase KDF primitive).
    const Bytes pw(32, 0x01), s(16, 0x02), secret(8, 0x03), ad(12, 0x04);
    duetos::security::Argon2idParamsRuntime ap{32, 3, 4, 32};
    u8 tag32[32];
    EXPECT_TRUE(
        duetos::security::Argon2idDerive(pw.data(), 32, s.data(), 16, secret.data(), 8, ad.data(), 12, ap, tag32));
    EXPECT_TRUE(Bytes(tag32, tag32 + 32) ==
                FromHex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));

    // Subkeys: HKDF(salt = install id, ikm = IRK, info = label) - golden
    // values from an independent implementation.
    u8 irk[32], iid[16], k[32];
    for (u32 i = 0; i < 32; ++i)
        irk[i] = static_cast<u8>(i);
    for (u32 i = 0; i < 16; ++i)
        iid[i] = static_cast<u8>(0xA0 + i);
    seal::SealDeriveKey(irk, iid, seal::SealKeyPurpose::Meta, k);
    EXPECT_TRUE(Bytes(k, k + 32) == FromHex("b03b750a4d1a005ad234d77d939b8f4c1ffd972db5f6eb188492ec0ba4cd0f42"));
    seal::SealDeriveKey(irk, iid, seal::SealKeyPurpose::AuthStore, k);
    EXPECT_TRUE(Bytes(k, k + 32) == FromHex("83a5f5eb3774b5b92c6ef828b214b54f3823923244089f1667dfec0175ad64c9"));

    // AUTH.DUE golden envelope (epoch 0x0102030405060708, nonce 11..1c).
    u8 n12[12];
    for (u32 i = 0; i < 12; ++i)
        n12[i] = static_cast<u8>(0x11 + i);
    const char* payload = "DAUT-test-payload";
    u8 out[128];
    u32 out_len = 0;
    EXPECT_TRUE(seal::SealStoreEncode(k, 0x0102030405060708ULL, n12, reinterpret_cast<const u8*>(payload), 17, out,
                                      sizeof(out), &out_len));
    const Bytes golden = FromHex("4455455441555448030000000000000008070605040302011112131415161718191a1b1c11000000"
                                 "496f0a5a2256068511e1de8ab6721b13e1ad9be16470937b73d59714249f2c8adf");
    EXPECT_TRUE(Bytes(out, out + out_len) == golden);
    u8 back[64];
    u32 back_len = 0;
    u64 epoch = 0;
    EXPECT_TRUE(seal::SealStoreDecode(k, golden.data(), static_cast<u32>(golden.size()), &epoch, back, sizeof(back),
                                      &back_len));
    EXPECT_EQ(epoch, 0x0102030405060708ULL);
    EXPECT_EQ(back_len, 17u);
    EXPECT_EQ(std::memcmp(back, payload, 17), 0);
}

void TestStoreTamper()
{
    u8 k[32];
    for (u32 i = 0; i < 32; ++i)
        k[i] = static_cast<u8>(3 * i + 1);
    u8 n12[12] = {};
    const char* payload = "accounts accounts accounts";
    const u32 plen = static_cast<u32>(std::strlen(payload));
    u8 file[128];
    u32 len = 0;
    REQUIRE(seal::SealStoreEncode(k, 7, n12, reinterpret_cast<const u8*>(payload), plen, file, sizeof(file), &len));
    // Every single-byte flip anywhere fails, and leaves the output alone.
    for (u32 i = 0; i < len; ++i)
    {
        u8 copy[128];
        std::memcpy(copy, file, len);
        copy[i] ^= 0x01;
        u8 plain[64];
        std::memset(plain, 0xEE, sizeof(plain));
        u64 epoch = 0;
        u32 out_len = 0;
        EXPECT_FALSE(seal::SealStoreDecode(k, copy, len, &epoch, plain, sizeof(plain), &out_len));
        EXPECT_EQ(plain[0], 0xEE);
    }
    u8 plain[64];
    u64 epoch = 0;
    u32 out_len = 0;
    EXPECT_FALSE(seal::SealStoreDecode(k, file, len - 1, &epoch, plain, sizeof(plain), &out_len)); // truncated
    k[0] ^= 1;
    EXPECT_FALSE(seal::SealStoreDecode(k, file, len, &epoch, plain, sizeof(plain), &out_len)); // wrong key
    k[0] ^= 1;
    EXPECT_FALSE(seal::SealStoreDecode(k, file, len, &epoch, plain, 4, &out_len)); // output too small
    EXPECT_TRUE(seal::SealStoreDecode(k, file, len, &epoch, plain, sizeof(plain), &out_len));
}

} // namespace

namespace
{

seal::SealStoreCandidate Absent()
{
    return {false, false, 0};
}
seal::SealStoreCandidate Valid(u64 epoch)
{
    return {true, true, epoch};
}
seal::SealStoreCandidate Corrupt()
{
    return {true, false, 0};
}

void TestEpochMatrix()
{
    using V = seal::SealEpochVerdict;
    const u64 base = 41;
    const u64 c = 45;
    // Counter-bound: only epoch == counter is ever accepted.
    EXPECT_EQ(seal::SealEpochDecide(Valid(c), Absent(), true, true, c, base), V::UseMain);
    EXPECT_EQ(seal::SealEpochDecide(Valid(c), Valid(c + 1), true, true, c, base), V::UseMain); // staged not committed
    EXPECT_EQ(seal::SealEpochDecide(Valid(c - 1), Absent(), true, true, c, base), V::RolledBack); // never counter - 1
    EXPECT_EQ(seal::SealEpochDecide(Valid(c - 1), Valid(c), true, true, c, base), V::CommitStaged);
    EXPECT_EQ(seal::SealEpochDecide(Valid(c - 1), Valid(c + 1), true, true, c, base), V::RolledBack);
    EXPECT_EQ(seal::SealEpochDecide(Valid(c - 1), Valid(c - 1), true, true, c, base), V::RolledBack);
    EXPECT_EQ(seal::SealEpochDecide(Valid(c + 1), Absent(), true, true, c, base), V::RolledBack); // ahead of the TPM
    EXPECT_EQ(seal::SealEpochDecide(Absent(), Valid(c), true, true, c, base), V::CommitStaged);   // torn rename
    EXPECT_EQ(seal::SealEpochDecide(Corrupt(), Valid(c), true, true, c, base), V::CommitStaged);
    EXPECT_EQ(seal::SealEpochDecide(Corrupt(), Absent(), true, true, c, base), V::Unreadable);
    EXPECT_EQ(seal::SealEpochDecide(Corrupt(), Valid(c + 1), true, true, c, base), V::Unreadable);
    EXPECT_EQ(seal::SealEpochDecide(Absent(), Absent(), true, true, base, base), V::NoStore);
    EXPECT_EQ(seal::SealEpochDecide(Absent(), Valid(base + 1), true, true, base, base), V::NoStore); // first save torn
    EXPECT_EQ(seal::SealEpochDecide(Absent(), Absent(), true, true, c, base), V::RolledBack);        // deleted
    EXPECT_EQ(seal::SealEpochDecide(Absent(), Valid(c + 1), true, true, c, base), V::RolledBack);
    EXPECT_EQ(seal::SealEpochDecide(Valid(c), Absent(), true, false, c, base), V::CounterError);
    EXPECT_EQ(seal::SealEpochDecide(Absent(), Absent(), true, false, base, base), V::CounterError);
    // Unbound: the rename commits; file epochs are not checked.
    EXPECT_EQ(seal::SealEpochDecide(Valid(3), Valid(4), false, false, 0, 0), V::UseMain);
    EXPECT_EQ(seal::SealEpochDecide(Valid(3), Absent(), false, false, 0, 0), V::UseMain);
    EXPECT_EQ(seal::SealEpochDecide(Absent(), Valid(4), false, false, 0, 0), V::CommitStaged);
    EXPECT_EQ(seal::SealEpochDecide(Corrupt(), Valid(4), false, false, 0, 0), V::Unreadable);
    EXPECT_EQ(seal::SealEpochDecide(Absent(), Corrupt(), false, false, 0, 0), V::Unreadable);
    EXPECT_EQ(seal::SealEpochDecide(Absent(), Absent(), false, false, 0, 0), V::NoStore);
}

void TestTpmProvisionAndUnlock()
{
    Fake f;
    g_fake = &f;
    const seal::SealBinding b = Binding(1);
    seal::SealUnlocked u{};
    REQUIRE(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &u) ==
            seal::SealProvisionResult::Provisioned);
    EXPECT_TRUE(u.meta.counter_bound);
    EXPECT_EQ(u.meta.counter_base, 41u);
    EXPECT_EQ(f.files.count(seal::kSealKeyPath), 1u);
    EXPECT_EQ(f.files.count(seal::kSealKeyStaging), 0u); // staged, then renamed
    EXPECT_EQ(f.files[seal::kSealKeyPath].size(), static_cast<std::size_t>(seal::kSealKeyFileBytes));
    const Bytes key_file = f.files[seal::kSealKeyPath];

    seal::SealUnlocked v{};
    EXPECT_EQ(UnlockTpm(b, &v), seal::SealUnlockResult::Unlocked);
    EXPECT_EQ(std::memcmp(u.k_auth, v.k_auth, 32), 0);
    EXPECT_TRUE(v.meta.counter_bound);
    EXPECT_FALSE(v.epoch_known);

    // Never re-provisioned over an existing key file.
    seal::SealUnlocked w{};
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &w),
              seal::SealProvisionResult::AlreadyProvisioned);
    EXPECT_TRUE(f.files[seal::kSealKeyPath] == key_file);

    // PCR change (firmware / kernel update), no TPM, foreign volume.
    f.pcr_state = 2;
    EXPECT_EQ(UnlockTpm(b, &w), seal::SealUnlockResult::PolicyMismatch);
    EXPECT_TRUE(AllZero(&w, sizeof(w)));
    f.pcr_state = 1;
    f.tpm_present = false;
    EXPECT_EQ(UnlockTpm(b, &w), seal::SealUnlockResult::NoTpm);
    f.tpm_present = true;
    EXPECT_EQ(UnlockTpm(Binding(2), &w), seal::SealUnlockResult::WrongVolume); // the file copied elsewhere
    EXPECT_TRUE(AllZero(&w, sizeof(w)));

    // Tampering: metadata flips fail the MAC (or the format), blob flips the TPM.
    const u32 offsets[] = {20, 24, 39, 40, 55, 56, 63, 936, 967};
    for (u32 off : offsets)
    {
        f.files[seal::kSealKeyPath] = key_file;
        f.files[seal::kSealKeyPath][off] ^= 0x01;
        const auto r = UnlockTpm(b, &w);
        EXPECT_TRUE(r == seal::SealUnlockResult::Tampered || r == seal::SealUnlockResult::Malformed);
        EXPECT_TRUE(AllZero(&w, sizeof(w)));
    }
    f.files[seal::kSealKeyPath] = key_file;
    f.files[seal::kSealKeyPath][168] ^= 0x01; // sealed PCR state inside the private blob
    EXPECT_EQ(UnlockTpm(b, &w), seal::SealUnlockResult::PolicyMismatch);
    f.files[seal::kSealKeyPath] = key_file;
    f.files[seal::kSealKeyPath][0] ^= 0x01;
    EXPECT_EQ(UnlockTpm(b, &w), seal::SealUnlockResult::Malformed);
    f.files[seal::kSealKeyPath] = key_file;
    f.files[seal::kSealKeyPath].pop_back();
    EXPECT_EQ(UnlockTpm(b, &w), seal::SealUnlockResult::Malformed);
    f.files[seal::kSealKeyPath] = key_file;
    f.read_error = true;
    EXPECT_EQ(UnlockTpm(b, &w), seal::SealUnlockResult::ReadError);
    f.read_error = false;
    f.files.erase(seal::kSealKeyPath);
    EXPECT_EQ(UnlockTpm(b, &w), seal::SealUnlockResult::NoKeyFile);
}

void TestTpmRefusesDefineSpace()
{
    // Owner password set by another OS: provision without rollback
    // protection, recorded in the authenticated metadata.
    Fake f;
    g_fake = &f;
    f.define_refused = true;
    const seal::SealBinding b = Binding(3);
    seal::SealUnlocked u{};
    REQUIRE(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &u) ==
            seal::SealProvisionResult::Provisioned);
    EXPECT_FALSE(u.meta.counter_bound);
    EXPECT_EQ(u.meta.counter_base, 0u);
    EXPECT_EQ(Load(&u, nullptr), seal::SealStoreLoadResult::NoStore);
    EXPECT_EQ(Save(&u, "one"), seal::SealStoreSaveResult::Saved);
    EXPECT_EQ(Save(&u, "two"), seal::SealStoreSaveResult::Saved);
    seal::SealUnlocked v{};
    REQUIRE(UnlockTpm(b, &v) == seal::SealUnlockResult::Unlocked);
    EXPECT_FALSE(v.meta.counter_bound);
    std::string text;
    EXPECT_EQ(Load(&v, &text), seal::SealStoreLoadResult::Ok);
    EXPECT_EQ(text, std::string("two"));
    EXPECT_EQ(v.epoch, 2u);

    // NV space exhausted is the same refusal; transient / foreign errors
    // provision nothing (retry next boot).
    Fake g;
    g_fake = &g;
    g.ensure_error = TpmNvError::NvSpaceExhausted;
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &u),
              seal::SealProvisionResult::Provisioned);
    EXPECT_FALSE(u.meta.counter_bound);
    const TpmNvError transient[] = {TpmNvError::NvBusy, TpmNvError::Lockout, TpmNvError::IndexMismatch,
                                    TpmNvError::Transport, TpmNvError::Corrupt};
    for (TpmNvError e : transient)
    {
        Fake h;
        g_fake = &h;
        h.ensure_error = e;
        EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &u),
                  seal::SealProvisionResult::CounterUnavailable);
        EXPECT_TRUE(h.files.empty());
    }
    Fake none;
    g_fake = &none;
    none.tpm_present = false;
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &u),
              seal::SealProvisionResult::TpmUnavailable);
}

void TestCounterBoundMonotonic()
{
    // Clearing the bit in the file: alone it leaves an unbound file with a
    // counter base (malformed); with the base zeroed too it is well formed,
    // the TPM anchor refuses it (the counter exists), and where the anchor
    // is silent (counter gone) the metadata MAC still catches it.
    Fake f;
    seal::SealUnlocked u{};
    ProvisionTpm(f, Binding(4), &u);
    const Bytes key_file = f.files[seal::kSealKeyPath];
    f.files[seal::kSealKeyPath][16] &= static_cast<u8>(~1u);
    seal::SealUnlocked v{};
    EXPECT_EQ(UnlockTpm(Binding(4), &v), seal::SealUnlockResult::Malformed);
    std::memset(f.files[seal::kSealKeyPath].data() + 56, 0, 8);
    EXPECT_EQ(UnlockTpm(Binding(4), &v), seal::SealUnlockResult::Downgraded);
    f.counter_defined = false;
    EXPECT_EQ(UnlockTpm(Binding(4), &v), seal::SealUnlockResult::Tampered);
    f.counter_defined = true;
    f.files[seal::kSealKeyPath] = key_file;
    REQUIRE(UnlockTpm(Binding(4), &v) == seal::SealUnlockResult::Unlocked);

    // Any counter error on a bound store is RAM-only, never a file-only
    // epoch fallback.
    EXPECT_EQ(Save(&u, "x"), seal::SealStoreSaveResult::Saved);
    const TpmNvError errors[] = {TpmNvError::NotDefined, TpmNvError::IndexMismatch, TpmNvError::AuthFailed,
                                 TpmNvError::Uninitialized, TpmNvError::Transport};
    for (TpmNvError e : errors)
    {
        f.read_error_code = e;
        EXPECT_EQ(Load(&v, nullptr), seal::SealStoreLoadResult::CounterError);
        EXPECT_FALSE(v.epoch_known);
        EXPECT_EQ(Save(&v, "y"), seal::SealStoreSaveResult::EpochUnknown);
    }
    f.read_error_code = TpmNvError::None;
    ++f.counter; // someone else incremented: value mismatch
    EXPECT_EQ(Load(&v, nullptr), seal::SealStoreLoadResult::RolledBack);
    EXPECT_EQ(f.files.count(seal::kStorePath), 1u); // kept
}

} // namespace

namespace
{

// A fresh boot: unlock the key file again and load the store.
seal::SealStoreLoadResult Reboot(const seal::SealBinding& b, seal::SealUnlocked* u, std::string* text)
{
    SealUnlockedWipe(u);
    if (UnlockTpm(b, u) != seal::SealUnlockResult::Unlocked)
        return seal::SealStoreLoadResult::IoError;
    return Load(u, text);
}

void TestStoreRoundTripAndReplay()
{
    Fake f;
    const seal::SealBinding b = Binding(6);
    seal::SealUnlocked u{};
    ProvisionTpm(f, b, &u);
    EXPECT_EQ(u.epoch, 41u);
    EXPECT_EQ(Save(&u, "v1"), seal::SealStoreSaveResult::Saved);
    EXPECT_EQ(f.counter, 42u);
    EXPECT_EQ(f.files.count(seal::kStoreStaging), 0u);
    std::string text;
    EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::Ok);
    EXPECT_EQ(text, std::string("v1"));
    EXPECT_EQ(u.epoch, 42u);
    const Bytes v1 = f.files[seal::kStorePath];
    EXPECT_EQ(Save(&u, "v2"), seal::SealStoreSaveResult::Saved);
    EXPECT_EQ(f.counter, 43u);

    // Replay of the older (still authentic) file: one step back is refused.
    f.files[seal::kStorePath] = v1;
    EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::RolledBack);
    EXPECT_TRUE(text.empty());
    EXPECT_TRUE(f.files[seal::kStorePath] == v1); // kept, never overwritten by load
    EXPECT_TRUE(u.epoch_known);                   // an admin replace may commit counter + 1
    EXPECT_EQ(u.epoch, 43u);

    // Deleting the store after a commit is a rollback, never a first boot.
    f.files.erase(seal::kStorePath);
    EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::RolledBack);

    // A corrupted store does not authenticate (kept, RAM-only).
    f.files[seal::kStorePath] = v1;
    f.files[seal::kStorePath][50] ^= 0x40;
    EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::Unreadable);

    // The replace (what auth issues for an admin) commits over the kept file.
    EXPECT_EQ(Save(&u, "replaced"), seal::SealStoreSaveResult::Saved);
    EXPECT_EQ(f.counter, 44u);
    EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::Ok);
    EXPECT_EQ(text, std::string("replaced"));
}

void TestCrashWindows()
{
    const seal::SealBinding b = Binding(7);
    std::string text;
    {
        // 1. Staged, then the increment never landed: the old store stands.
        Fake f;
        seal::SealUnlocked u{};
        ProvisionTpm(f, b, &u);
        EXPECT_EQ(Save(&u, "old"), seal::SealStoreSaveResult::Saved);
        f.increment_mode = 1;
        EXPECT_EQ(Save(&u, "new"), seal::SealStoreSaveResult::CounterError);
        EXPECT_EQ(Save(&u, "newer"), seal::SealStoreSaveResult::EpochUnknown); // no more saves this boot
        EXPECT_EQ(f.files.count(seal::kStoreStaging), 1u);
        EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::Ok);
        EXPECT_EQ(text, std::string("old"));
        EXPECT_EQ(f.files.count(seal::kStoreStaging), 0u); // the uncommitted copy is dropped
        EXPECT_EQ(Save(&u, "after"), seal::SealStoreSaveResult::Saved);
    }
    {
        // 2. The increment landed but its reply was lost: the staged copy
        //    is the committed one and the next boot commits it.
        Fake f;
        seal::SealUnlocked u{};
        ProvisionTpm(f, b, &u);
        EXPECT_EQ(Save(&u, "old"), seal::SealStoreSaveResult::Saved);
        f.increment_mode = 2;
        EXPECT_EQ(Save(&u, "new"), seal::SealStoreSaveResult::CounterError);
        EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::Ok);
        EXPECT_EQ(text, std::string("new"));
        EXPECT_EQ(f.files.count(seal::kStoreStaging), 0u);
        EXPECT_EQ(u.epoch, f.counter);
    }
    {
        // 3. Crash after the increment, before the rename.
        Fake f;
        seal::SealUnlocked u{};
        ProvisionTpm(f, b, &u);
        EXPECT_EQ(Save(&u, "old"), seal::SealStoreSaveResult::Saved);
        f.fail_rename = 1;
        EXPECT_EQ(Save(&u, "new"), seal::SealStoreSaveResult::WriteFailed);
        EXPECT_EQ(Save(&u, "newer"), seal::SealStoreSaveResult::EpochUnknown); // must not overwrite the staged copy
        EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::Ok);
        EXPECT_EQ(text, std::string("new"));
    }
    {
        // 4. Torn rename: AUTH.DUE unlinked, AUTH.DUE.tmp kept.
        Fake f;
        seal::SealUnlocked u{};
        ProvisionTpm(f, b, &u);
        EXPECT_EQ(Save(&u, "old"), seal::SealStoreSaveResult::Saved);
        f.fail_rename = 2;
        EXPECT_EQ(Save(&u, "new"), seal::SealStoreSaveResult::WriteFailed);
        EXPECT_EQ(f.files.count(seal::kStorePath), 0u);
        EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::Ok);
        EXPECT_EQ(text, std::string("new"));
        EXPECT_EQ(f.files.count(seal::kStorePath), 1u);
        // ... and if that commit fails too, the boot refuses to go on.
        f.increment_mode = 2;
        EXPECT_EQ(Save(&u, "x"), seal::SealStoreSaveResult::CounterError);
        f.files.erase(seal::kStorePath);
        f.fail_rename = 1;
        EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::IoError);
        EXPECT_FALSE(u.epoch_known);
    }
    {
        // 5. The staging write fails: nothing moved, saving may continue.
        Fake f;
        seal::SealUnlocked u{};
        ProvisionTpm(f, b, &u);
        f.fail_write_path = 1;
        const u64 before = f.counter;
        EXPECT_EQ(Save(&u, "a"), seal::SealStoreSaveResult::WriteFailed);
        EXPECT_EQ(f.counter, before);
        EXPECT_TRUE(u.epoch_known);
        EXPECT_EQ(Save(&u, "b"), seal::SealStoreSaveResult::Saved);
    }
    {
        // 6. The very first save (migration) torn before the increment.
        Fake f;
        seal::SealUnlocked u{};
        ProvisionTpm(f, b, &u);
        f.increment_mode = 1;
        EXPECT_EQ(Save(&u, "first"), seal::SealStoreSaveResult::CounterError);
        EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::NoStore);
        EXPECT_EQ(f.files.count(seal::kStoreStaging), 0u);
    }
    {
        // 7. Unbound store, torn rename: the staged copy is committed.
        Fake f;
        f.define_refused = true;
        seal::SealUnlocked u{};
        ProvisionTpm(f, b, &u);
        EXPECT_EQ(Save(&u, "old"), seal::SealStoreSaveResult::Saved);
        f.fail_rename = 2;
        EXPECT_EQ(Save(&u, "new"), seal::SealStoreSaveResult::WriteFailed);
        EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::Ok);
        EXPECT_EQ(text, std::string("new"));
    }
}

void TestPassphrase()
{
    Fake f;
    g_fake = &f;
    f.tpm_present = false;
    const seal::SealBinding b = Binding(8);
    seal::SealUnlocked u{};
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Passphrase, "short", 5, b, &u),
              seal::SealProvisionResult::NoTpmNoPassphrase);
    EXPECT_TRUE(f.files.empty());
    REQUIRE(seal::SealKeyProvision(Platform(), seal::SealMode::Passphrase, kPass, sizeof(kPass) - 1, b, &u) ==
            seal::SealProvisionResult::Provisioned);
    EXPECT_FALSE(u.meta.counter_bound);
    EXPECT_EQ(u.meta.mode, seal::SealMode::Passphrase);
    const Bytes key_file = f.files[seal::kSealKeyPath];
    seal::SealMode mode{};
    EXPECT_TRUE(seal::SealKeyFileMode(key_file.data(), static_cast<u32>(key_file.size()), &mode));
    EXPECT_EQ(mode, seal::SealMode::Passphrase);
    // The passphrase is nowhere in the file.
    EXPECT_TRUE(std::search(key_file.begin(), key_file.end(), kPass, kPass + 8) == key_file.end());

    // Five wrong answers: five prompts, then RAM-only; a sixth is never asked.
    seal::SealUnlocked v{};
    u32 attempts = 0;
    g_answers = {"wrong-one!", "wrong-two!", "wrong-3333", std::string(200, 'x'), "wrong-five"};
    g_prompt_calls = 0;
    EXPECT_EQ(seal::SealKeyUnlock(Platform(), b, ScriptPrompt, nullptr, &v, &attempts),
              seal::SealUnlockResult::WrongPassphrase);
    EXPECT_EQ(g_prompt_calls, seal::kPassphraseMaxAttempts);
    EXPECT_EQ(attempts, seal::kPassphraseMaxAttempts);
    EXPECT_TRUE(AllZero(&v, sizeof(v)));

    // Right on the third try.
    g_answers = {"nope-nope", "still-no!", kPass};
    g_prompt_calls = 0;
    EXPECT_EQ(seal::SealKeyUnlock(Platform(), b, ScriptPrompt, nullptr, &v, &attempts),
              seal::SealUnlockResult::Unlocked);
    EXPECT_EQ(attempts, 3u);
    EXPECT_EQ(std::memcmp(u.k_auth, v.k_auth, 32), 0);

    // Timeout / empty answer stops at once.
    g_answers = {"<timeout>"};
    g_prompt_calls = 0;
    EXPECT_EQ(seal::SealKeyUnlock(Platform(), b, ScriptPrompt, nullptr, &v, &attempts),
              seal::SealUnlockResult::NeedPassphrase);
    EXPECT_EQ(attempts, 0u);
    EXPECT_EQ(g_prompt_calls, 1u);

    // Store round trip under the passphrase-derived key; then the file is
    // tamper-checked: a counter_bound bit or a weaker KDF is refused.
    EXPECT_EQ(Load(&v, nullptr), seal::SealStoreLoadResult::NoStore);
    EXPECT_EQ(Save(&v, "accounts"), seal::SealStoreSaveResult::Saved);
    seal::SealUnlocked w{};
    EXPECT_EQ(
        seal::SealKeyUnlockBytes(Platform(), key_file.data(), static_cast<u32>(key_file.size()), nullptr, 0, b, &w),
        seal::SealUnlockResult::NeedPassphrase);
    Bytes bad = key_file;
    bad[16] |= 1u; // counter_bound on a passphrase file
    EXPECT_EQ(
        seal::SealKeyUnlockBytes(Platform(), bad.data(), static_cast<u32>(bad.size()), kPass, sizeof(kPass) - 1, b, &w),
        seal::SealUnlockResult::Malformed);
    bad = key_file;
    bad[68] = 1; // time cost 1: below the floor
    EXPECT_EQ(
        seal::SealKeyUnlockBytes(Platform(), bad.data(), static_cast<u32>(bad.size()), kPass, sizeof(kPass) - 1, b, &w),
        seal::SealUnlockResult::Malformed);
    bad = key_file;
    bad[100] ^= 1; // nonce (associated data of the wrap)
    EXPECT_EQ(
        seal::SealKeyUnlockBytes(Platform(), bad.data(), static_cast<u32>(bad.size()), kPass, sizeof(kPass) - 1, b, &w),
        seal::SealUnlockResult::WrongPassphrase);
    bad = key_file;
    bad[30] ^= 1; // volume id: inside the wrap's associated data
    EXPECT_EQ(
        seal::SealKeyUnlockBytes(Platform(), bad.data(), static_cast<u32>(bad.size()), kPass, sizeof(kPass) - 1, b, &w),
        seal::SealUnlockResult::WrongPassphrase);
    EXPECT_EQ(seal::SealKeyUnlockBytes(Platform(), key_file.data(), static_cast<u32>(key_file.size()), kPass,
                                       sizeof(kPass) - 1, Binding(9), &w),
              seal::SealUnlockResult::WrongVolume);

    // Confirmation compare.
    EXPECT_TRUE(seal::SealPassphraseEqual("abcdefgh", 8, "abcdefgh", 8));
    EXPECT_FALSE(seal::SealPassphraseEqual("abcdefgh", 8, "abcdefgX", 8));
    EXPECT_FALSE(seal::SealPassphraseEqual("abcdefgh", 8, "abcdefghi", 9));
    EXPECT_FALSE(seal::SealPassphraseEqual("abcdefgh", 8, nullptr, 0));
}

void TestLegacyPassphraseRewrap()
{
    Fake f;
    g_fake = &f;
    f.tpm_present = false;
    const seal::SealBinding b = Binding(12);
    seal::SealUnlocked provisioned{};
    REQUIRE(seal::SealKeyProvision(Platform(), seal::SealMode::Passphrase, kPass, sizeof(kPass) - 1, b, &provisioned) ==
            seal::SealProvisionResult::Provisioned);

    auto get_u32 = [](const Bytes& buf, std::size_t off) -> u32
    {
        return static_cast<u32>(buf[off]) | (static_cast<u32>(buf[off + 1]) << 8) |
               (static_cast<u32>(buf[off + 2]) << 16) | (static_cast<u32>(buf[off + 3]) << 24);
    };
    auto put_u32 = [](Bytes& buf, std::size_t off, u32 v)
    {
        buf[off] = static_cast<u8>(v & 0xFFu);
        buf[off + 1] = static_cast<u8>((v >> 8) & 0xFFu);
        buf[off + 2] = static_cast<u8>((v >> 16) & 0xFFu);
        buf[off + 3] = static_cast<u8>((v >> 24) & 0xFFu);
    };

    Bytes modern = f.files[seal::kSealKeyPath];
    EXPECT_EQ(get_u32(modern, 64), seal::kPassKdfMemoryKib);
    EXPECT_EQ(get_u32(modern, 68), seal::kPassKdfTimeCost);
    EXPECT_EQ(get_u32(modern, 64), 65536u);
    EXPECT_EQ(get_u32(modern, 68), 3u);

    // Recover IRK from the provisioned file so we can forge a legacy
    // 1024 KiB / t=8 file with the same IRK and binding.
    u8 kek[32]{};
    u8 irk[seal::kIrkBytes]{};
    duetos::security::Argon2idParamsRuntime p_mod{get_u32(modern, 64), get_u32(modern, 68), get_u32(modern, 72), 32};
    REQUIRE(duetos::security::Argon2idDerive(reinterpret_cast<const u8*>(kPass), sizeof(kPass) - 1, modern.data() + 80,
                                             16, nullptr, 0, nullptr, 0, p_mod, kek));
    REQUIRE(duetos::security::ChaCha20Poly1305Decrypt(kek, modern.data() + 96, modern.data(), 112, modern.data() + 112,
                                                      seal::kIrkBytes, modern.data() + 144, irk));

    Bytes legacy = modern;
    put_u32(legacy, 64, 1024u);
    put_u32(legacy, 68, 8u);
    put_u32(legacy, 72, 1u);
    duetos::security::Argon2idParamsRuntime p_leg{1024u, 8u, 1u, 32};
    REQUIRE(duetos::security::Argon2idDerive(reinterpret_cast<const u8*>(kPass), sizeof(kPass) - 1, legacy.data() + 80,
                                             16, nullptr, 0, nullptr, 0, p_leg, kek));
    REQUIRE(duetos::security::ChaCha20Poly1305Encrypt(kek, legacy.data() + 96, legacy.data(), 112, irk, seal::kIrkBytes,
                                                      legacy.data() + 112, legacy.data() + 144));
    u8 k_meta[32]{};
    seal::SealDeriveKey(irk, legacy.data() + 40, seal::SealKeyPurpose::Meta, k_meta);
    duetos::crypto::HmacSha256(k_meta, sizeof(k_meta), legacy.data(), static_cast<u32>(legacy.size() - 32),
                               legacy.data() + legacy.size() - 32);
    f.files[seal::kSealKeyPath] = legacy;

    seal::SealUnlocked u{};
    u32 attempts = 0;
    g_answers = {kPass};
    g_prompt_calls = 0;
    REQUIRE(seal::SealKeyUnlock(Platform(), b, ScriptPrompt, nullptr, &u, &attempts) ==
            seal::SealUnlockResult::Unlocked);
    EXPECT_EQ(std::memcmp(u.k_auth, provisioned.k_auth, 32), 0);

    // On-disk file was best-effort re-wrapped onto 64 MiB / t=3 with fresh salt+nonce.
    const Bytes& after = f.files[seal::kSealKeyPath];
    EXPECT_EQ(get_u32(after, 64), 65536u);
    EXPECT_EQ(get_u32(after, 68), 3u);
    EXPECT_TRUE(std::memcmp(after.data() + 80, legacy.data() + 80, 16) != 0);
    EXPECT_TRUE(std::memcmp(after.data() + 96, legacy.data() + 96, 12) != 0);
    EXPECT_EQ(f.files.count(seal::kSealKeyStaging), 0u);

    seal::SealUnlocked v{};
    g_answers = {kPass};
    g_prompt_calls = 0;
    REQUIRE(seal::SealKeyUnlock(Platform(), b, ScriptPrompt, nullptr, &v, &attempts) ==
            seal::SealUnlockResult::Unlocked);
    EXPECT_EQ(std::memcmp(v.k_auth, provisioned.k_auth, 32), 0);
}

// The TPM anchor (seal_key.h): once this TPM holds the rollback counter, a
// disk writer can neither swap in an unbound key file of his own nor delete
// the files to get a silent fresh start.
void TestTpmAnchor()
{
    const seal::SealBinding b = Binding(11);
    Fake victim; // the real install: TPM-mode, counter-bound, one save
    seal::SealUnlocked u{};
    ProvisionTpm(victim, b, &u);
    REQUIRE(u.meta.counter_bound);
    EXPECT_EQ(Save(&u, "real accounts"), seal::SealStoreSaveResult::Saved);
    const Bytes real_key = victim.files[seal::kSealKeyPath];
    const Bytes real_store = victim.files[seal::kStorePath];

    // 1. Offline: a passphrase-mode key file around the attacker's own IRK
    //    (same binding, read in clear from SYSVOL.DAT) plus his AUTH.DUE.
    Fake forge;
    forge.tpm_present = false;
    g_fake = &forge;
    seal::SealUnlocked a{};
    REQUIRE(seal::SealKeyProvision(Platform(), seal::SealMode::Passphrase, kPass, sizeof(kPass) - 1, b, &a) ==
            seal::SealProvisionResult::Provisioned);
    EXPECT_EQ(Load(&a, nullptr), seal::SealStoreLoadResult::NoStore);
    EXPECT_EQ(Save(&a, "attacker accounts"), seal::SealStoreSaveResult::Saved);
    g_fake = &victim;
    victim.files[seal::kSealKeyPath] = forge.files[seal::kSealKeyPath];
    victim.files[seal::kStorePath] = forge.files[seal::kStorePath];
    seal::SealUnlocked v{};
    u32 attempts = 0;
    g_answers = {kPass};
    g_prompt_calls = 0;
    EXPECT_EQ(seal::SealKeyUnlock(Platform(), b, ScriptPrompt, nullptr, &v, &attempts),
              seal::SealUnlockResult::Downgraded);
    EXPECT_EQ(g_prompt_calls, 0u); // refused before any prompt
    EXPECT_TRUE(AllZero(&v, sizeof(v)));
    const Bytes forged_pass = victim.files[seal::kSealKeyPath];
    EXPECT_EQ(seal::SealKeyUnlockBytes(Platform(), forged_pass.data(), static_cast<u32>(forged_pass.size()), kPass,
                                       sizeof(kPass) - 1, b, &v),
              seal::SealUnlockResult::Downgraded);

    // 2. A TPM-mode file without the counter flag (one made where the TPM
    //    refused NV_DefineSpace, or by an owner-hierarchy user) is refused
    //    the same way, before the TPM is asked to unseal.
    Fake unbound;
    unbound.define_refused = true;
    unbound.pcr_state = victim.pcr_state;
    g_fake = &unbound;
    REQUIRE(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &a) ==
            seal::SealProvisionResult::Provisioned);
    EXPECT_FALSE(a.meta.counter_bound);
    g_fake = &victim;
    victim.files[seal::kSealKeyPath] = unbound.files[seal::kSealKeyPath];
    EXPECT_EQ(UnlockTpm(b, &v), seal::SealUnlockResult::Downgraded);
    EXPECT_TRUE(AllZero(&v, sizeof(v)));
    // The counter state unreadable: fail closed, never "no counter".
    victim.read_error_code = TpmNvError::NvBusy;
    EXPECT_EQ(UnlockTpm(b, &v), seal::SealUnlockResult::AnchorUnknown);
    victim.read_error_code = TpmNvError::None;

    // The real files still open and restore the real accounts.
    victim.files[seal::kSealKeyPath] = real_key;
    victim.files[seal::kStorePath] = real_store;
    std::string text;
    EXPECT_EQ(Reboot(b, &v, &text), seal::SealStoreLoadResult::Ok);
    EXPECT_EQ(text, std::string("real accounts"));

    // 3. Deletion of both files: no silent re-provision while the counter
    //    exists; passphrase mode never; an explicit re-provision binds to
    //    the live counter and starts an empty store.
    victim.files.clear();
    seal::SealUnlocked w{};
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &w),
              seal::SealProvisionResult::CounterExists);
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Passphrase, kPass, sizeof(kPass) - 1, b, &w, true),
              seal::SealProvisionResult::CounterExists);
    EXPECT_TRUE(victim.files.empty());
    EXPECT_TRUE(AllZero(&w, sizeof(w)));
    victim.read_error_code = TpmNvError::Transport;
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &w, true),
              seal::SealProvisionResult::CounterUnavailable);
    victim.read_error_code = TpmNvError::None;
    victim.ensure_error = TpmNvError::AuthFailed; // never an unbound key over a live counter
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &w, true),
              seal::SealProvisionResult::CounterUnavailable);
    victim.ensure_error = TpmNvError::None;
    EXPECT_TRUE(victim.files.empty());
    REQUIRE(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &w, true) ==
            seal::SealProvisionResult::Provisioned);
    EXPECT_TRUE(w.meta.counter_bound);
    EXPECT_EQ(w.meta.counter_base, victim.counter);
    EXPECT_EQ(Load(&w, nullptr), seal::SealStoreLoadResult::NoStore);

    // 4. A TPM that holds no counter (first boot, or NV_DefineSpace refused
    //    at install) leaves an unbound file usable: the owner decision.
    Fake fresh;
    g_fake = &fresh;
    REQUIRE(seal::SealKeyProvision(Platform(), seal::SealMode::Passphrase, kPass, sizeof(kPass) - 1, b, &a) ==
            seal::SealProvisionResult::Provisioned);
    g_answers = {kPass};
    g_prompt_calls = 0;
    EXPECT_EQ(seal::SealKeyUnlock(Platform(), b, ScriptPrompt, nullptr, &v, &attempts),
              seal::SealUnlockResult::Unlocked);
    EXPECT_EQ(g_prompt_calls, 1u);
}

void TestWipe()
{
    Fake f;
    const seal::SealBinding b = Binding(10);
    seal::SealUnlocked u{};
    ProvisionTpm(f, b, &u);
    EXPECT_FALSE(AllZero(u.k_auth, sizeof(u.k_auth)));
    EXPECT_EQ(Save(&u, "secret accounts"), seal::SealStoreSaveResult::Saved);
    EXPECT_TRUE(AllZero(Scratch(), sizeof(seal::SealScratch))); // save leaves no ciphertext image behind
    std::string text;
    EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::Ok);
    EXPECT_TRUE(AllZero(Scratch(), sizeof(seal::SealScratch))); // nor plaintext copies

    // A failed load hands back a zeroed buffer.
    f.files[seal::kStorePath][45] ^= 1;
    u8 plain[256];
    std::memset(plain, 0xAB, sizeof(plain));
    u32 len = 7;
    EXPECT_EQ(seal::SealStoreLoad(Platform(), &u, Scratch(), plain, sizeof(plain), &len),
              seal::SealStoreLoadResult::Unreadable);
    EXPECT_EQ(len, 0u);
    EXPECT_TRUE(AllZero(plain, sizeof(plain)));
    EXPECT_TRUE(AllZero(Scratch(), sizeof(seal::SealScratch)));

    // A failed unlock leaves no key in `out`; the wipe clears a live one.
    seal::SealUnlocked w{};
    std::memset(&w, 0xCD, sizeof(w));
    f.pcr_state = 99;
    EXPECT_EQ(UnlockTpm(b, &w), seal::SealUnlockResult::PolicyMismatch);
    EXPECT_TRUE(AllZero(&w, sizeof(w)));
    seal::SealUnlockedWipe(&u);
    EXPECT_TRUE(AllZero(&u, sizeof(u)));
}

// No seeded randomness (SealPlatform::random false): no root key, salt,
// wrap nonce or store nonce is made from it. Provisioning writes nothing and
// leaves the TPM counter undefined; a save stages nothing, leaves the counter
// and AUTH.DUE alone and keeps the epoch, so a later seeded save commits.
void TestNoEntropyFailsClosed()
{
    const seal::SealBinding b = Binding(11);
    {
        Fake f;
        g_fake = &f;
        f.random_draws_left = 0;
        seal::SealUnlocked u{};
        std::memset(&u, 0xCD, sizeof(u));
        EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, b, &u),
                  seal::SealProvisionResult::NoEntropy);
        EXPECT_TRUE(f.files.empty());
        EXPECT_EQ(f.writes, 0u);
        EXPECT_FALSE(f.counter_defined); // refused before NV_DefineSpace: the retry is no CounterExists
        EXPECT_TRUE(AllZero(&u, sizeof(u)));
    }
    // Passphrase mode: the IRK, salt and nonce draws each fail closed.
    for (int ok_draws = 0; ok_draws < 3; ++ok_draws)
    {
        Fake f;
        g_fake = &f;
        f.tpm_present = false;
        f.random_draws_left = ok_draws;
        seal::SealUnlocked u{};
        EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Passphrase, kPass, sizeof(kPass) - 1, b, &u),
                  seal::SealProvisionResult::NoEntropy);
        EXPECT_TRUE(f.files.empty());
        EXPECT_EQ(f.writes, 0u);
        EXPECT_EQ(f.random_draws, static_cast<u32>(ok_draws));
    }
    // Fail ONLY one draw at a time (0 = IRK, 1 = salt, 2 = wrap nonce) while
    // all other draws succeed, so an ignored failure on an earlier draw (e.g.
    // salt at fail_idx == 1) cannot be masked by a later draw failing too.
    for (int fail_idx = 0; fail_idx < 3; ++fail_idx)
    {
        Fake f;
        g_fake = &f;
        f.tpm_present = false;
        f.random_draws_left = -1;
        f.fail_random_at = fail_idx;
        seal::SealUnlocked u{};
        std::memset(&u, 0xCD, sizeof(u));
        EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Passphrase, kPass, sizeof(kPass) - 1, b, &u),
                  seal::SealProvisionResult::NoEntropy);
        EXPECT_TRUE(f.files.empty());
        EXPECT_EQ(f.writes, 0u);
        EXPECT_TRUE(AllZero(&u, sizeof(u)));
    }
    // A bad passphrase still reports NoTpmNoPassphrase, before any draw.
    {
        Fake f;
        g_fake = &f;
        f.tpm_present = false;
        f.random_draws_left = 0;
        seal::SealUnlocked u{};
        EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Passphrase, "short", 5, b, &u),
                  seal::SealProvisionResult::NoTpmNoPassphrase);
    }

    Fake f;
    seal::SealUnlocked u{};
    ProvisionTpm(f, b, &u);
    EXPECT_EQ(Save(&u, "v1"), seal::SealStoreSaveResult::Saved);
    const Bytes v1 = f.files[seal::kStorePath];
    const u64 counter = f.counter;
    const u32 writes = f.writes;
    f.random_draws_left = 0;
    EXPECT_EQ(Save(&u, "v2"), seal::SealStoreSaveResult::NoEntropy);
    EXPECT_EQ(f.counter, counter);
    EXPECT_EQ(f.writes, writes);
    EXPECT_EQ(f.files.count(seal::kStoreStaging), 0u);
    EXPECT_TRUE(f.files[seal::kStorePath] == v1);
    EXPECT_TRUE(u.epoch_known);
    EXPECT_EQ(u.epoch, counter);
    f.random_draws_left = -1; // a hardware RNG seeded the pool later this boot
    EXPECT_EQ(Save(&u, "v2"), seal::SealStoreSaveResult::Saved);
    EXPECT_EQ(f.counter, counter + 1);
    std::string text;
    EXPECT_EQ(Reboot(b, &u, &text), seal::SealStoreLoadResult::Ok);
    EXPECT_EQ(text, std::string("v2"));
}

} // namespace

int main()
{
    TestKnownVectors();
    TestStoreTamper();
    TestEpochMatrix();
    TestTpmProvisionAndUnlock();
    TestTpmRefusesDefineSpace();
    TestCounterBoundMonotonic();
    TestStoreRoundTripAndReplay();
    TestCrashWindows();
    TestPassphrase();
    TestLegacyPassphraseRewrap();
    TestTpmAnchor();
    TestWipe();
    TestNoEntropyFailsClosed();
    return finish_main("seal_key_s4");
}
