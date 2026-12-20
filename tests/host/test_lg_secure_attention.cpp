// LG-input-keyboard (RBAC v1 Secure Attention Key): the pure halves.
//
//   kernel/drivers/input/secure_attention_key.h   SakFilter: which key events
//       become the Secure Attention Key, and which can never become it
//   kernel/security/secure_attention_policy.h     SakMenuKey: what a key does
//       on the kernel's secure screen
//
// The wiring into Ps2KeyboardReadEvent is pinned by test_lg_ps2_modifiers.cpp
// and the broker prompt's behaviour by test_lg_broker_sak_prompt.cpp.
#include "host_test_helper.h"

#include "drivers/input/secure_attention_key.h"
#include "security/secure_attention_policy.h"

#include <initializer_list>

using namespace duetos::drivers::input;
using duetos::u16;
using duetos::u8;
using duetos::security::SakMenuAction;
using duetos::security::SakMenuKey;

namespace
{

KeyEvent Key(u16 code, u8 mods, bool release = false, u8 source = kKeySourceLocal)
{
    KeyEvent ev{};
    ev.code = code;
    ev.modifiers = mods;
    ev.is_release = release;
    ev.source = source;
    return ev;
}

constexpr u8 kCtrlAlt = static_cast<u8>(kKeyModCtrl | kKeyModAlt);

void TestChordMintsExactlyOneSak()
{
    SakFilter f{};
    KeyEvent out = f.Apply(Key(kKeyDelete, kCtrlAlt));
    EXPECT_EQ(out.code, u16{kKeySecureAttention});
    EXPECT_FALSE(out.is_release);
    EXPECT_EQ(out.modifiers, kCtrlAlt);

    // Typematic repeat of the held Delete: swallowed, never a second SAK and
    // never a Delete key.
    for (int i = 0; i < 5; ++i)
    {
        out = f.Apply(Key(kKeyDelete, kCtrlAlt));
        EXPECT_EQ(out.code, u16{kKeyNone});
    }
    // Its release is swallowed too, even if Ctrl/Alt went up first.
    out = f.Apply(Key(kKeyDelete, 0, true));
    EXPECT_EQ(out.code, u16{kKeyNone});
    EXPECT_FALSE(out.is_release);

    // The next chord is a new SAK.
    out = f.Apply(Key(kKeyDelete, static_cast<u8>(kCtrlAlt | kKeyModShift)));
    EXPECT_EQ(out.code, u16{kKeySecureAttention});
}

void TestOnlyTheFullChordCounts()
{
    SakFilter f{};
    EXPECT_EQ(f.Apply(Key(kKeyDelete, 0)).code, u16{kKeyDelete});
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kKeyModCtrl)).code, u16{kKeyDelete});
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kKeyModAlt)).code, u16{kKeyDelete});
    EXPECT_EQ(f.Apply(Key(kKeyDelete, static_cast<u8>(kKeyModShift | kKeyModMeta))).code, u16{kKeyDelete});
    // A plain Delete's release passes through as a release.
    const KeyEvent rel = f.Apply(Key(kKeyDelete, 0, true));
    EXPECT_EQ(rel.code, u16{kKeyDelete});
    EXPECT_TRUE(rel.is_release);
    // Other keys with Ctrl+Alt are ordinary hotkeys.
    EXPECT_EQ(f.Apply(Key('k', kCtrlAlt)).code, u16{'k'});
    EXPECT_EQ(f.Apply(Key(kKeyInsert, kCtrlAlt)).code, u16{kKeyInsert});
    EXPECT_EQ(f.Apply(Key(kKeyBackspace, kCtrlAlt)).code, u16{kKeyBackspace});
}

void TestRemoteInputCannotRaiseIt()
{
    SakFilter f{};
    // drsh desktop channel / virtio-console: Ctrl+Alt+Del stays a Delete key.
    KeyEvent out = f.Apply(Key(kKeyDelete, kCtrlAlt, false, kKeySourceRemote));
    EXPECT_EQ(out.code, u16{kKeyDelete});
    EXPECT_EQ(out.source, kKeySourceRemote);
    out = f.Apply(Key(kKeyDelete, kCtrlAlt, true, kKeySourceRemote));
    EXPECT_EQ(out.code, u16{kKeyDelete});
    EXPECT_TRUE(out.is_release);

    // A remote Delete release must not end a local chord's swallow window,
    // and a remote Delete press must not either.
    out = f.Apply(Key(kKeyDelete, kCtrlAlt));
    EXPECT_EQ(out.code, u16{kKeySecureAttention});
    (void)f.Apply(Key(kKeyDelete, 0, true, kKeySourceRemote));
    (void)f.Apply(Key(kKeyDelete, 0, false, kKeySourceRemote));
    out = f.Apply(Key(kKeyDelete, kCtrlAlt)); // still the held local key repeating
    EXPECT_EQ(out.code, u16{kKeyNone});
}

void TestInjectedSakCodeIsNeutralised()
{
    SakFilter f{};
    // Whatever an injector claims about its source, the code itself is never
    // accepted from outside the filter.
    KeyEvent out = f.Apply(Key(kKeySecureAttention, kCtrlAlt, false, kKeySourceLocal));
    EXPECT_EQ(out.code, u16{kKeyNone});
    out = f.Apply(Key(kKeySecureAttention, 0, false, kKeySourceRemote));
    EXPECT_EQ(out.code, u16{kKeyNone});
    out = f.Apply(Key(kKeySecureAttention, 0, true, kKeySourceLocal));
    EXPECT_EQ(out.code, u16{kKeyNone});
    EXPECT_FALSE(out.is_release);
    EXPECT_FALSE(f.chord_delete_down);
}

void TestLostReleaseDoesNotEatLaterDeletes()
{
    SakFilter f{};
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});
    // The release never arrives (inject ring overflow). A later plain Delete
    // is a real key again.
    EXPECT_EQ(f.Apply(Key(kKeyDelete, 0)).code, u16{kKeyDelete});
    EXPECT_FALSE(f.chord_delete_down);
    const KeyEvent rel = f.Apply(Key(kKeyDelete, 0, true));
    EXPECT_EQ(rel.code, u16{kKeyDelete});
    EXPECT_TRUE(rel.is_release);
}

void TestMenuPolicy()
{
    const u8 L = kKeySourceLocal;
    const u8 R = kKeySourceRemote;
    EXPECT_TRUE(SakMenuKey(kKeyEsc, false, L, false, false) == SakMenuAction::Dismiss);
    EXPECT_TRUE(SakMenuKey(kKeyEsc, false, L, true, true) == SakMenuAction::Dismiss);
    EXPECT_TRUE(SakMenuKey(kKeyEnter, false, L, true, false) == SakMenuAction::AnswerRequest);
    EXPECT_TRUE(SakMenuKey(kKeyEnter, false, L, false, true) == SakMenuAction::None);
    EXPECT_TRUE(SakMenuKey('l', false, L, false, true) == SakMenuAction::Lock);
    EXPECT_TRUE(SakMenuKey('L', false, L, true, true) == SakMenuAction::Lock);
    EXPECT_TRUE(SakMenuKey('l', false, L, true, false) == SakMenuAction::None);
    EXPECT_TRUE(SakMenuKey(kKeySecureAttention, false, L, false, false) == SakMenuAction::Repaint);
    // Releases and unrelated keys do nothing.
    EXPECT_TRUE(SakMenuKey(kKeyEsc, true, L, true, true) == SakMenuAction::None);
    EXPECT_TRUE(SakMenuKey('x', false, L, true, true) == SakMenuAction::None);
    EXPECT_TRUE(SakMenuKey(kKeyNone, false, L, true, true) == SakMenuAction::None);
    // Nothing a remote injector sends acts on the secure screen.
    for (u16 code : {u16{kKeyEsc}, u16{kKeyEnter}, u16{'l'}, u16{'L'}, u16{kKeySecureAttention}})
        EXPECT_TRUE(SakMenuKey(code, false, R, true, true) == SakMenuAction::None);
}

} // namespace

int main()
{
    TestChordMintsExactlyOneSak();
    TestOnlyTheFullChordCounts();
    TestRemoteInputCannotRaiseIt();
    TestInjectedSakCodeIsNeutralised();
    TestLostReleaseDoesNotEatLaterDeletes();
    TestMenuPolicy();
    return ::duetos_host_test::finish_main("lg_secure_attention");
}
