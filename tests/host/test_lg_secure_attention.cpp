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

KeyEvent Key(u16 code, u8 mods, bool release = false, InputSource source = kKeySourceLocal)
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

// The inject ring drops its oldest event when full, a PS/2 byte can be lost,
// and a USB keyboard can be unplugged with Delete held: the chord's Delete
// release never arrives. The next real Ctrl+Alt+Del must still be the SAK.
void TestLostReleaseDoesNotEatALaterChord()
{
    // Ctrl released and pressed again (a modifier-only event shows it up).
    SakFilter f{};
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});
    (void)f.Apply(Key(kKeyNone, kKeyModAlt, true)); // Ctrl up
    (void)f.Apply(Key(kKeyNone, kCtrlAlt));         // Ctrl down again
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});

    // Any other local key seen without the full chord ends the window too.
    f = SakFilter{};
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});
    EXPECT_EQ(f.Apply(Key('x', 0)).code, u16{'x'});
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});

    // Ctrl and Alt still held: other keys do not end it, repeats stay swallowed.
    f = SakFilter{};
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});
    EXPECT_EQ(f.Apply(Key('x', kCtrlAlt)).code, u16{'x'});
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeyNone});

    // Events that are not from a local keyboard never end the window.
    f = SakFilter{};
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});
    (void)f.Apply(Key('x', 0, false, kKeySourceRemote));
    (void)f.Apply(Key('x', 0, false, kKeySourceOnScreen));
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeyNone});

    // The broker's deferred-prompt wake-up is a kernel-made kKeyNone event
    // with an empty modifier mask. Any process can cause one by filing an
    // elevation request, so it must not read as "Ctrl and Alt are up" and
    // re-arm a chord the user is still holding.
    f = SakFilter{};
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});
    const KeyEvent wake = f.Apply(Key(kKeyNone, 0, false, kKeySourceInternal));
    EXPECT_EQ(wake.code, u16{kKeyNone});
    EXPECT_TRUE(f.chord_delete_down);
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeyNone});

    // The normal order "Ctrl up, then Delete up" still swallows the release
    // of the key that formed the chord, exactly once.
    f = SakFilter{};
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});
    (void)f.Apply(Key(kKeyNone, kKeyModAlt, true));
    EXPECT_TRUE(f.SwallowsDeleteRelease());
    KeyEvent out = f.Apply(Key(kKeyDelete, kKeyModAlt, true));
    EXPECT_EQ(out.code, u16{kKeyNone});
    EXPECT_FALSE(out.is_release);
    EXPECT_FALSE(f.SwallowsDeleteRelease());
    out = f.Apply(Key(kKeyDelete, 0, true));
    EXPECT_EQ(out.code, u16{kKeyDelete});
    EXPECT_TRUE(out.is_release);
}

// The on-screen keyboard is typed with the pointer, and the mouse queue has
// no provenance (a drsh desktop client feeds it), so its keys are not a
// local keyboard: no SAK, no effect on a local chord's swallow window.
void TestOnScreenKeyboardCannotRaiseIt()
{
    SakFilter f{};
    KeyEvent out = f.Apply(Key(kKeyDelete, kCtrlAlt, false, kKeySourceOnScreen));
    EXPECT_EQ(out.code, u16{kKeyDelete});
    EXPECT_EQ(out.source, kKeySourceOnScreen);
    EXPECT_FALSE(f.chord_delete_down);
    out = f.Apply(Key(kKeyDelete, kCtrlAlt, true, kKeySourceOnScreen));
    EXPECT_EQ(out.code, u16{kKeyDelete});
    EXPECT_TRUE(out.is_release);

    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});
    (void)f.Apply(Key(kKeyDelete, 0, true, kKeySourceOnScreen));
    (void)f.Apply(Key(kKeyDelete, 0, false, kKeySourceOnScreen));
    EXPECT_EQ(f.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeyNone}); // the local key repeating
}

// An injected keypad Del (kKeyKeypadDelete: HID usage 0x63 on a USB or
// Bluetooth keyboard) follows the PS/2 keypad Del rule: the chord's Delete
// with Ctrl+Alt held on a local device, no key at all otherwise.
void TestInjectedKeypadDelete()
{
    SakFilter f{};
    KeyEvent out = f.Apply(Key(kKeyKeypadDelete, 0));
    EXPECT_EQ(out.code, u16{kKeyNone}); // not a key on its own
    out = f.Apply(Key(kKeyKeypadDelete, 0, true));
    EXPECT_EQ(out.code, u16{kKeyNone});
    EXPECT_FALSE(out.is_release);
    out = f.Apply(Key(kKeyKeypadDelete, kKeyModCtrl)); // Ctrl only
    EXPECT_EQ(out.code, u16{kKeyNone});
    EXPECT_FALSE(f.chord_delete_down);

    out = f.Apply(Key(kKeyKeypadDelete, kCtrlAlt));
    EXPECT_EQ(out.code, u16{kKeySecureAttention});
    EXPECT_EQ(out.modifiers, kCtrlAlt);
    out = f.Apply(Key(kKeyKeypadDelete, kCtrlAlt)); // a repeat of the held key
    EXPECT_EQ(out.code, u16{kKeyNone});
    out = f.Apply(Key(kKeyKeypadDelete, 0, true)); // its release, mods already up
    EXPECT_EQ(out.code, u16{kKeyNone});
    EXPECT_FALSE(out.is_release);
    EXPECT_FALSE(f.SwallowsDeleteRelease());
    out = f.Apply(Key(kKeyKeypadDelete, kCtrlAlt));
    EXPECT_EQ(out.code, u16{kKeySecureAttention}); // a second chord

    // Remote and on-screen sources cannot form it, and it never reaches a
    // consumer as a key from them either.
    for (InputSource source : {kKeySourceRemote, kKeySourceOnScreen, kKeySourceInternal})
    {
        SakFilter g{};
        out = g.Apply(Key(kKeyKeypadDelete, kCtrlAlt, false, source));
        EXPECT_EQ(out.code, u16{kKeyNone});
        EXPECT_FALSE(g.chord_delete_down);
        EXPECT_EQ(out.source, source);
    }
    // A non-local keypad release does not end a local chord's swallow window.
    SakFilter h{};
    EXPECT_EQ(h.Apply(Key(kKeyDelete, kCtrlAlt)).code, u16{kKeySecureAttention});
    out = h.Apply(Key(kKeyKeypadDelete, 0, true, kKeySourceRemote));
    EXPECT_EQ(out.code, u16{kKeyNone});
    EXPECT_TRUE(h.SwallowsDeleteRelease());
}

void TestMenuPolicy()
{
    const InputSource L = kKeySourceLocal;
    const InputSource R = kKeySourceRemote;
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
    // Nor does the on-screen keyboard.
    for (u16 code : {u16{kKeyEsc}, u16{kKeyEnter}, u16{'l'}, u16{'L'}, u16{kKeySecureAttention}})
        EXPECT_TRUE(SakMenuKey(code, false, kKeySourceOnScreen, true, true) == SakMenuAction::None);
}

// Another task raised the login gate while the menu was up: the gate is on
// screen, so no key may act on the menu (Enter must not start an elevation
// prompt) and every event, of any kind or source, is handed to the gate.
void TestLoginGateTakesOverTheMenu()
{
    for (InputSource source : {kKeySourceLocal, kKeySourceRemote, kKeySourceOnScreen})
        for (bool release : {false, true})
            for (u16 code : {u16{kKeyEsc}, u16{kKeyEnter}, u16{'l'}, u16{'x'}, u16{kKeyNone}, u16{kKeySecureAttention}})
                EXPECT_TRUE(SakMenuKey(code, release, source, true, true, true) == SakMenuAction::YieldToGate);
    // Gate down: unchanged.
    EXPECT_TRUE(SakMenuKey(kKeyEnter, false, kKeySourceLocal, true, true, false) == SakMenuAction::AnswerRequest);
}

} // namespace

int main()
{
    TestChordMintsExactlyOneSak();
    TestOnlyTheFullChordCounts();
    TestRemoteInputCannotRaiseIt();
    TestInjectedSakCodeIsNeutralised();
    TestLostReleaseDoesNotEatLaterDeletes();
    TestLostReleaseDoesNotEatALaterChord();
    TestOnScreenKeyboardCannotRaiseIt();
    TestInjectedKeypadDelete();
    TestMenuPolicy();
    TestLoginGateTakesOverTheMenu();
    return ::duetos_host_test::finish_main("lg_secure_attention");
}
