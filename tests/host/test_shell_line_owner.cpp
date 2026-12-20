// Hosted test: ownership of shell env / alias slots
// (kernel/shell/shell_line_owner.h + shell_config_table.h, opus-sec-authz:1).
// The kernel's EnvSet / AliasSet / EnvFind / AliasFind (shell_state.cpp) are
// thin wrappers over exactly these templates, so this runs the real table
// logic against an explicit ShellLineView instead of the live auth session.
#include "shell/shell_config_table.h"

#include <cstdio>
#include <cstring>

using namespace duetos::core::shell::internal;

namespace
{
constexpr duetos::u8 kLocal = 0;
constexpr duetos::u8 kSerial = 1;
constexpr duetos::u8 kRemote = 2;

struct Slot
{
    bool in_use;
    duetos::u64 owner;
    char name[32];
    char value[96];
};

int g_fail = 0;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            std::printf("FAIL line %d: %s\n", __LINE__, #c);                                                           \
            ++g_fail;                                                                                                  \
        }                                                                                                              \
    } while (0)

// A line on `channel` while session `gen` (opened on `session_channel`) is active.
ShellLineView View(duetos::u8 channel, duetos::u8 session_channel, duetos::u64 gen, bool seed_open = false,
                   bool active = true)
{
    ShellLineView v{};
    v.seed_window_open = seed_open;
    v.line_is_local = channel == kLocal;
    v.session_active = active;
    v.owns_session = active && channel == session_channel;
    v.session_generation = gen;
    v.channel = channel;
    return v;
}

bool Set(Slot (&t)[8], const char* name, const char* value, const ShellLineView& v)
{
    duetos::u64 owner = kShellOwnerNone;
    Slot* s = ShellCfgClaim(t, name, v, &owner);
    if (s == nullptr)
        return false;
    std::strncpy(s->name, name, sizeof(s->name) - 1);
    std::strncpy(s->value, value, sizeof(s->value) - 1);
    ShellCfgPublish(s, owner);
    return true;
}

const char* Get(Slot (&t)[8], const char* name, const ShellLineView& v)
{
    const Slot* s = ShellCfgFind(t, name, v);
    return s ? s->value : nullptr;
}

// Pure predicate pins.
static_assert(ShellLineWriteOwner(false, true, false, false, 0, 0) == kShellOwnerNone);
static_assert(ShellLineWriteOwner(true, true, false, false, 0, 0) == kShellOwnerSystem);
static_assert(ShellLineWriteOwner(true, false, true, false, 7, 1) == kShellOwnerNone);
static_assert(ShellLineWriteOwner(false, true, true, true, 7, 0) == ShellSessionOwnerWord(7, 0));
static_assert(!ShellConfigSlotVisible(kShellOwnerNone, true, 7, 0));
static_assert(ShellConfigSlotVisible(kShellOwnerSystem, false, 0, 1));
static_assert(!ShellConfigSlotVisible(ShellSessionOwnerWord(7, kLocal), true, 7, kSerial));
static_assert(!ShellConfigSlotVisible(ShellSessionOwnerWord(7, kLocal), true, 8, kLocal));
static_assert(ShellConfigSlotVisible(ShellSessionOwnerWord(7, kLocal), true, 7, kLocal));
} // namespace

int main()
{
    Slot t[8] = {};

    // Boot window: /etc/profile seeds a global alias.
    CHECK(Set(t, "ll", "ls -l", View(kLocal, kLocal, 0, /*seed_open=*/true, /*active=*/false)));
    // After boot, a no-session Local line (deleted session user, injected
    // desktop keys) cannot seed.
    CHECK(!Set(t, "evil0", "x", View(kLocal, kLocal, 0, false, false)));

    // The exploited state: Local session generation 7 open.
    const ShellLineView local7 = View(kLocal, kLocal, 7);
    const ShellLineView serial7 = View(kSerial, kLocal, 7);
    const ShellLineView remote7 = View(kRemote, kLocal, 7);
    const ShellLineView local8 = View(kLocal, kLocal, 8);

    // (a) a Serial write is refused, (b) a Remote write is refused.
    CHECK(!Set(t, "useradd", "useradd pwn", serial7));
    CHECK(!Set(t, "zz", "useradd pwn", remote7));
    CHECK(Get(t, "useradd", local7) == nullptr);
    CHECK(Get(t, "zz", local7) == nullptr);

    // (c) a Local write is visible to Local gen 7, invisible to Serial gen 7
    // and to Local gen 8.
    CHECK(Set(t, "a", "echo hi", local7));
    CHECK(Get(t, "a", local7) != nullptr && std::strcmp(Get(t, "a", local7), "echo hi") == 0);
    CHECK(Get(t, "a", serial7) == nullptr);
    CHECK(Get(t, "a", remote7) == nullptr);
    CHECK(Get(t, "a", local8) == nullptr);
    // The masking lookup is task-independent and over-inclusive.
    CHECK(ShellCfgFindAnyForMasking(t, "a") != nullptr);
    CHECK(ShellCfgFindAnyForMasking(t, "nope") == nullptr);

    // Seeds are visible to everyone; a session slot shadows a seed and a
    // session line cannot unset the seed.
    CHECK(Get(t, "ll", serial7) != nullptr && Get(t, "ll", local8) != nullptr);
    CHECK(Set(t, "ll", "ls -la", local7));
    CHECK(std::strcmp(Get(t, "ll", local7), "ls -la") == 0);
    CHECK(std::strcmp(Get(t, "ll", serial7), "ls -l") == 0);
    CHECK(ShellCfgUnset(t, "ll", local7));
    CHECK(std::strcmp(Get(t, "ll", local7), "ls -l") == 0);
    CHECK(!ShellCfgUnset(t, "ll", local7)); // the seed itself is not the line's to remove
    CHECK(!ShellCfgUnset(t, "a", serial7));
    CHECK(Get(t, "a", local7) != nullptr);

    // A Serial session (gen 9 on Serial) writes its own slots; Local never sees them.
    const ShellLineView serial9 = View(kSerial, kSerial, 9);
    const ShellLineView local9 = View(kLocal, kSerial, 9);
    CHECK(Set(t, "s", "serial-alias", serial9));
    CHECK(Get(t, "s", serial9) != nullptr);
    CHECK(Get(t, "s", local9) == nullptr);
    CHECK(!Set(t, "s2", "x", local9)); // Local line does not own a Serial session

    // Stale slots (session gone) are reclaimed when the table is full.
    Slot full[8] = {};
    for (int i = 0; i < 8; ++i)
    {
        char n[8] = {'n', static_cast<char>('0' + i), 0};
        CHECK(Set(full, n, "v", local7));
    }
    CHECK(!Set(full, "extra", "v", local7)); // genuinely full for the live session
    CHECK(Set(full, "extra", "v", local8));  // old session's slots swept
    CHECK(Get(full, "extra", local8) != nullptr);

    // (d) after the wipe only seeds remain, and the bytes are zeroed.
    ShellCfgWipeSessionOwned(t);
    CHECK(Get(t, "ll", local8) != nullptr);
    CHECK(Get(t, "a", local7) == nullptr);
    CHECK(Get(t, "s", serial9) == nullptr);
    for (const Slot& s : t)
    {
        if (!s.in_use)
        {
            CHECK(s.owner == kShellOwnerNone && s.name[0] == '\0' && s.value[0] == '\0');
        }
    }

    // (e) a no-session write after the seed window is refused.
    CHECK(!Set(t, "late", "x", View(kLocal, kLocal, 0, false, false)));

    if (g_fail == 0)
        std::printf("test_shell_line_owner: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
