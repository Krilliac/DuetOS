// Per-user FAT document path scheme (kernel/apps/user_scope.h): pins the
// on-disk names Notes already uses and the rules Calendar / Browser
// bookmarks share.
#include "apps/user_scope.h"

#include <cstdio>
#include <cstring>

using duetos::apps::user_scope::kUserScopePathCap;
using duetos::apps::user_scope::UserScopedPath;

static int g_fail = 0;
static void Check(bool ok, const char* what)
{
    if (!ok)
    {
        std::printf("FAIL: %s\n", what);
        ++g_fail;
    }
}

// Independent FNV-1a 32 + hex, the Notes scheme as it was before the helper.
static void Expect(const char* dir, const char* user, bool temp, char* out)
{
    unsigned h = 0x811C9DC5u;
    for (const char* p = user; *p != '\0'; ++p)
    {
        h ^= static_cast<unsigned char>(*p);
        h *= 0x01000193u;
    }
    std::snprintf(out, 32, "%s/%08X.%s", dir, h, temp ? "TMP" : "TXT");
}

int main()
{
    char p[kUserScopePathCap];
    char want[32];
    Check(UserScopedPath("NOTES", "a", false, p, sizeof(p)) && std::strcmp(p, "NOTES/E40C292C.TXT") == 0,
          "fnv 'a' vector");
    Check(UserScopedPath("CALENDAR", "foobar", true, p, sizeof(p)) && std::strcmp(p, "CALENDAR/BF9CF968.TMP") == 0,
          "fnv 'foobar' temp vector");
    const char* users[] = {"admin", "guest", "alice", "bob", "x"};
    for (const char* u : users)
    {
        Expect("NOTES", u, false, want);
        Check(UserScopedPath("NOTES", u, false, p, sizeof(p)) && std::strcmp(p, want) == 0, "notes txt matches scheme");
        Expect("BOOKMARK", u, true, want);
        Check(UserScopedPath("BOOKMARK", u, true, p, sizeof(p)) && std::strcmp(p, want) == 0, "bookmark tmp matches");
    }
    char q[kUserScopePathCap];
    Check(UserScopedPath("CALENDAR", "alice", false, p, sizeof(p)) &&
              UserScopedPath("CALENDAR", "bob", false, q, sizeof(q)) && std::strcmp(p, q) != 0,
          "distinct users, distinct files");
    Check(UserScopedPath("NOTES", "a/b\\c:d", false, p, sizeof(p)) && std::strchr(p + 6, '/') == nullptr &&
              std::strchr(p, '\\') == nullptr && std::strchr(p, ':') == nullptr,
          "hostile name never becomes a path component");
    Check(!UserScopedPath("NOTES", "", false, p, sizeof(p)), "empty user refused");
    Check(!UserScopedPath("NOTES", nullptr, false, p, sizeof(p)), "null user refused");
    Check(!UserScopedPath(nullptr, "a", false, p, sizeof(p)), "null dir refused");
    Check(!UserScopedPath("TOOLONGDIR", "a", false, p, sizeof(p)), "non-8.3 dir refused");
    Check(!UserScopedPath("NOTES", "a", false, p, 18), "short cap refused");
    Check(UserScopedPath("NOTES", "a", false, p, 19), "exact cap accepted");
    Check(UserScopedPath("CALENDAR", "a", false, p, kUserScopePathCap), "longest dir fits the cap");
    if (g_fail == 0)
        std::printf("test_user_scope: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
