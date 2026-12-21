// test_auth_guest_record.cpp -- the built-in guest account is disabled: no
// password opens it, a refusal costs what any other refusal costs, and
// seeding it at boot runs no password derivation (a 64 MiB Argon2id derive
// whose password was thrown away).
//
// Argon2idDerive is replaced by a cheap counting stand-in, so the test counts
// derivations instead of timing them. Real auth.cpp, password_hash.cpp and
// persistence.cpp. Reuses the host stubs of test_auth_persist_wave22.cpp (its
// main() is compiled out by DUETOS_W2G_AUTH_WINDOW_TEST, which this target
// defines).

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "test_auth_persist_wave22.cpp"
#pragma GCC diagnostic pop

#include "crypto/sha256.h"
#include "security/argon2id.h"

namespace
{
unsigned g_derives = 0;
} // namespace

namespace duetos::security
{

// Deterministic in (password, salt, tag length): the right password still
// verifies and a wrong one still does not.
bool Argon2idDerive(const u8* password, u32 password_len, const u8* salt, u32 salt_len, const u8*, u32, const u8*, u32,
                    const Argon2idParamsRuntime& params, u8* out)
{
    ++g_derives;
    u8 block[duetos::crypto::kSha256DigestBytes] = {};
    for (u32 done = 0, counter = 0; done < params.tag_len; ++counter)
    {
        duetos::crypto::Sha256Ctx ctx{};
        duetos::crypto::Sha256Init(ctx);
        duetos::crypto::Sha256Update(ctx, reinterpret_cast<const u8*>(&counter), sizeof(counter));
        duetos::crypto::Sha256Update(ctx, salt, salt_len);
        duetos::crypto::Sha256Update(ctx, password, password_len);
        duetos::crypto::Sha256Final(ctx, block);
        for (u32 i = 0; i < sizeof(block) && done < params.tag_len; ++i, ++done)
            out[done] = block[i];
    }
    return true;
}

} // namespace duetos::security

namespace
{

void TestSeedingDerivesOnlyTheAdminRecord()
{
    g_derives = 0;
    ResetCleanAuth();
    const unsigned at_init = g_derives;

    // AuthInit also seals the fresh table; measure what one seal costs.
    g_derives = 0;
    EXPECT_TRUE(duetos::core::AuthSavePersisted());
    const unsigned per_save = g_derives;

    std::printf("derivations: AuthInit=%u, one save=%u\n", at_init, per_save);
    EXPECT_EQ(at_init - per_save, 1u);
}

void TestGuestRefusesEveryPasswordAtFullCost()
{
    ResetCleanAuth();
    g_derives = 0;
    EXPECT_FALSE(duetos::core::AuthVerify("nosuchuser", "x"));
    const unsigned refusal_cost = g_derives;
    EXPECT_EQ(refusal_cost, 1u);

    const char* const attempts[] = {"", "guest", "password"};
    for (const char* attempt : attempts)
    {
        g_derives = 0;
        EXPECT_FALSE(duetos::core::AuthVerify("guest", attempt));
        EXPECT_EQ(g_derives, refusal_cost);
    }
}

} // namespace

int main()
{
    TestSeedingDerivesOnlyTheAdminRecord();
    TestGuestRefusesEveryPasswordAtFullCost();
    return ::duetos_host_test::finish_main("tests/host/test_auth_guest_record.cpp");
}
