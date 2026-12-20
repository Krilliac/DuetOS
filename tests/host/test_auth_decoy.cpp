// test_auth_decoy.cpp -- the login decoy record (verified against unknown
// users, locked accounts and password-less accounts) must have the same KDF
// algorithm and cost as a record PasswordHashCreateV2 stamps on a new
// account, so refusal timing does not reveal whether a name exists.
//
// Reuses the host stubs of test_auth_persist_wave22.cpp (its main() is
// compiled out by DUETOS_W2G_AUTH_WINDOW_TEST, which this target defines).

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "test_auth_persist_wave22.cpp"
#pragma GCC diagnostic pop

namespace duetos::core
{
duetos::security::PasswordHashRecordV2 AuthDecoyRecordForTest(); // auth.cpp, DUETOS_HOST_TEST only
}

namespace
{

namespace sec = duetos::security;

void TestDecoyMatchesNewRecordCost()
{
    ResetCleanAuth();
    const sec::PasswordHashRecordV2 decoy = duetos::core::AuthDecoyRecordForTest();

    sec::PasswordHashRecordV2 fresh{};
    sec::PasswordHashCreateV2("probe-pw", 8u, &fresh);
    EXPECT_TRUE(fresh.algorithm == sec::PasswordAlgorithm::Argon2id); // host derive did not fall back

    EXPECT_EQ(decoy.version, sec::kPasswordRecordV2Version);
    EXPECT_TRUE(decoy.algorithm == fresh.algorithm);
    EXPECT_TRUE(std::memcmp(&decoy.params, &fresh.params, sizeof(decoy.params)) == 0);
    const sec::Argon2idParams want = sec::PasswordArgon2idDefaults();
    EXPECT_EQ(decoy.params.argon2id.memory_kib, want.memory_kib);
    EXPECT_EQ(decoy.params.argon2id.time_cost, want.time_cost);
    EXPECT_FALSE(sec::PasswordHashVerifyV2("", 0u, decoy));

    // Unknown user and wrong password still refuse through the decoy path.
    EXPECT_FALSE(duetos::core::AuthVerify("nosuchuser", "x"));
    EXPECT_FALSE(duetos::core::AuthVerify("admin", "wrong"));

    // Each AuthInit re-draws the decoy.
    ResetCleanAuth();
    const sec::PasswordHashRecordV2 decoy2 = duetos::core::AuthDecoyRecordForTest();
    EXPECT_TRUE(std::memcmp(decoy.salt, decoy2.salt, sizeof(decoy.salt)) != 0);
}

} // namespace

int main()
{
    TestDecoyMatchesNewRecordCost();
    return ::duetos_host_test::finish_main("tests/host/test_auth_decoy.cpp");
}
