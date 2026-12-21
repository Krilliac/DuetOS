// Per-user FAT document path scheme (kernel/apps/user_scope.h): verifies
// collision-resistant SHA-256 paths (including former FNV-1a 32 colliding pairs)
// and "#duetos-owner:" header verification.
#include "apps/user_scope.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace duetos::core
{
[[noreturn]] void Panic(const char* msg, const char* detail)
{
    std::fprintf(stderr, "PANIC: %s (%s)\n", msg ? msg : "", detail ? detail : "");
    std::abort();
}
} // namespace duetos::core

using duetos::apps::user_scope::kUserScopePathCap;
using duetos::apps::user_scope::UserScopedPath;
using duetos::apps::user_scope::VerifyAndStripDocOwner;

static int g_fail = 0;
static void Check(bool ok, const char* what)
{
    if (!ok)
    {
        std::printf("FAIL: %s\n", what);
        ++g_fail;
    }
}

int main()
{
    char p[kUserScopePathCap] = {};
    char q[kUserScopePathCap] = {};
    Check(UserScopedPath("NOTES", "a", false, p, sizeof(p)) &&
              std::strcmp(p, "NOTES/CA978112CA1BBDCAFAC231B39A23DC4DA786EFF8147C4E72B9807785AFEE48BB.TXT") == 0,
          "sha256 'a' vector");
    Check(UserScopedPath("CALENDAR", "foobar", true, p, sizeof(p)) &&
              std::strcmp(p, "CALENDAR/C3AB8FF13720E8AD9047DD39466B3C8974E592C2FA383D4A3960714CAEF0C4F2.TMP") == 0,
          "sha256 'foobar' temp vector");
    // Former FNV-1a 32 colliding pairs (db:s03:05, db:s04:02).
    Check(UserScopedPath("NOTES", "u2wzx", false, p, sizeof(p)) &&
              UserScopedPath("NOTES", "ud6cd", false, q, sizeof(q)) && std::strcmp(p, q) != 0,
          "u2wzx vs ud6cd distinct");
    Check(UserScopedPath("CALENDAR", "gwzx", false, p, sizeof(p)) &&
              UserScopedPath("CALENDAR", "16cd", false, q, sizeof(q)) && std::strcmp(p, q) != 0,
          "gwzx vs 16cd distinct");
    Check(UserScopedPath("NOTES", "a/b\\c:d", false, p, sizeof(p)) && std::strchr(p + 6, '/') == nullptr &&
              std::strchr(p, '\\') == nullptr && std::strchr(p, ':') == nullptr,
          "hostile name never becomes a path component");
    Check(!UserScopedPath("NOTES", "", false, p, sizeof(p)), "empty user refused");
    Check(!UserScopedPath("NOTES", nullptr, false, p, sizeof(p)), "null user refused");
    Check(!UserScopedPath(nullptr, "a", false, p, sizeof(p)), "null dir refused");
    Check(!UserScopedPath("TOOLONGDIR", "a", false, p, sizeof(p)), "non-8.3 dir refused");
    Check(!UserScopedPath("NOTES", "a", false, p, 74), "short cap refused");
    Check(UserScopedPath("NOTES", "a", false, p, 75), "exact cap accepted");
    Check(UserScopedPath("CALENDAR", "a", false, p, kUserScopePathCap), "longest dir fits the cap");

    // Owner header verification.
    const char* body = nullptr;
    duetos::u32 blen = 0;
    bool had_hdr = false;
    const char ok_doc[] = "#duetos-owner:alice\nsecret";
    Check(
        VerifyAndStripDocOwner("alice", ok_doc, static_cast<duetos::u32>(sizeof(ok_doc) - 1), &body, &blen, &had_hdr) &&
            had_hdr && blen == 6 && std::memcmp(body, "secret", 6) == 0,
        "matching owner header stripped");
    Check(!VerifyAndStripDocOwner("bob", ok_doc, static_cast<duetos::u32>(sizeof(ok_doc) - 1), &body, &blen, &had_hdr),
          "mismatched owner header refused");
    const char bad_doc[] = "#duetos-owner:alice";
    Check(!VerifyAndStripDocOwner("alice", bad_doc, static_cast<duetos::u32>(sizeof(bad_doc) - 1), &body, &blen,
                                  &had_hdr),
          "unterminated owner header refused");
    const char legacy[] = "plain note";
    Check(
        VerifyAndStripDocOwner("alice", legacy, static_cast<duetos::u32>(sizeof(legacy) - 1), &body, &blen, &had_hdr) &&
            !had_hdr && blen == 10,
        "legacy headerless doc accepted");

    if (g_fail == 0)
        std::printf("test_user_scope: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
