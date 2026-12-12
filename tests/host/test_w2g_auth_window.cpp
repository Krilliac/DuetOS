// Lane w2g (deep-pass review of A-S3): the boot self-test credential window.
//
// Built with DUETOS_BOOT_SELFTESTS=1 so AuthInit opens the window the way a
// debug kernel does. Reuses the host stubs of test_auth_persist_wave22.cpp
// (its own main() is compiled out by DUETOS_W2G_AUTH_WINDOW_TEST).
//
// Pins:
//   - inside the window admin holds kAuthBootSelfTestPassword;
//   - AuthEndBootSelfTestWindow installs a fresh one-time password, ends any
//     session opened inside the window, and the self-test credential is
//     refused afterwards;
//   - the window never reopens (a later AuthInit seeds a one-time password);
//   - the one-time password still needs the forced change before a login.

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "test_auth_persist_wave22.cpp"
#pragma GCC diagnostic pop

namespace
{

void TestSelfTestWindowLifecycle()
{
    using namespace duetos::core;
    static_assert(kBootSelfTests, "this test must be built with DUETOS_BOOT_SELFTESTS=1");

    g_crypto_serial.clear();
    ResetCleanAuth();

    // Inside the window: the self-test credential works and no one-time
    // password is offered yet.
    {
        char buf[32] = {};
        EXPECT_FALSE(AuthFirstBootAdminPassword(buf, sizeof(buf)));
        EXPECT_TRUE(AuthSelfTestAdminPassword(buf, sizeof(buf)));
        EXPECT_TRUE(std::string(buf) == kAuthBootSelfTestPassword);
    }
    EXPECT_FALSE(AuthPasswordChangeRequired("admin"));
    EXPECT_TRUE(AuthLogin("admin", kAuthBootSelfTestPassword));
    EXPECT_TRUE(AuthIsAdmin());
    EXPECT_EQ(g_crypto_serial.find("first-boot admin one-time password: "), std::string::npos);

    // Closing the window: fresh one-time password, session from inside the
    // window ended, window credential refused.
    AuthEndBootSelfTestWindow();
    EXPECT_FALSE(AuthIsAuthenticated());
    EXPECT_FALSE(AuthVerify("admin", kAuthBootSelfTestPassword));
    EXPECT_FALSE(AuthLogin("admin", kAuthBootSelfTestPassword));
    (void)AuthUnlockUser("admin");
    char otp[32] = {};
    EXPECT_TRUE(AuthFirstBootAdminPassword(otp, sizeof(otp)));
    EXPECT_EQ(std::strlen(otp), size_t{16});
    EXPECT_NE(g_crypto_serial.find(std::string("first-boot admin one-time password: ") + otp), std::string::npos);
    EXPECT_TRUE(AuthPasswordChangeRequired("admin"));
    EXPECT_FALSE(AuthLogin("admin", otp));
    {
        char st[32] = {};
        EXPECT_TRUE(AuthSelfTestAdminPassword(st, sizeof(st)));
        EXPECT_TRUE(std::string(st) == otp);
    }

    // Idempotent: a second call changes nothing.
    AuthEndBootSelfTestWindow();
    {
        char again[32] = {};
        EXPECT_TRUE(AuthFirstBootAdminPassword(again, sizeof(again)));
        EXPECT_TRUE(std::string(again) == otp);
    }

    // The window never reopens: a later AuthInit seeds a one-time password.
    ResetCleanAuth();
    EXPECT_FALSE(AuthVerify("admin", kAuthBootSelfTestPassword));
    (void)AuthUnlockUser("admin");
    {
        char st[32] = {};
        char fresh[32] = {};
        EXPECT_TRUE(AuthFirstBootAdminPassword(fresh, sizeof(fresh)));
        EXPECT_TRUE(AuthSelfTestAdminPassword(st, sizeof(st)));
        EXPECT_TRUE(std::string(st) == fresh);
        EXPECT_TRUE(std::string(fresh) != otp);
    }
}

} // namespace

int main()
{
    TestSelfTestWindowLifecycle();
    return ::duetos_host_test::finish_main("tests/host/test_w2g_auth_window.cpp");
}
