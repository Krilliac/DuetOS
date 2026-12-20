// test_osk_input_line.cpp - on-screen keyboard keys keep their input line.
//
// The default OSK sink injects into the kernel keyboard queue. The mouse
// reader dispatches a drsh desktop client's click on the Remote line, but the
// queued key is dispatched later by the kbd reader, which binds the Remote
// line only for an event tagged Remote. An untagged OSK key therefore turned
// a Remote click into a Local keystroke: console authority for shell lines,
// "physical presence" for the owner password prompts, and a Local secure
// attention chord through the sticky modifiers.
//
// This drives the real press path (osk.cpp) and the real conversion the
// kernel sink uses (OskToKeyEvent, osk_key_event.h):
//   - a key pressed while the feed is Remote is queued Remote, press and
//     release;
//   - modifiers a Remote feed armed make the next key Remote even when a
//     Local pointer presses it (and the other way round);
//   - the mark goes away once no modifier is active, so the console's own
//     OSK use stays on the Local line;
//   - a key from the Local line is tagged OnScreen, never Local, so it cannot
//     form a local keyboard chord (LG Secure Attention Key).

#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/osk.h"
#include "drivers/video/osk_key_event.h"
#include "host_test_helper.h"

namespace
{

using namespace duetos::drivers::video;
using duetos::u16;
using duetos::u32;
using duetos::drivers::input::InputSource;
using duetos::drivers::input::KeyEvent;
using duetos::drivers::input::SecureAttentionChordAllowed;

// What the kernel keyboard queue would receive: the sink's conversion.
struct Queue
{
    KeyEvent ev[32] = {};
    u32 count = 0;
};

void QueueSink(const OskEmittedKey& ev, void* ctx)
{
    auto* q = static_cast<Queue*>(ctx);
    const KeyEvent ke = OskToKeyEvent(ev);
    if (ke.code == kOskKeyNone)
    {
        return;
    }
    if (q->count < 32)
    {
        q->ev[q->count] = ke;
    }
    ++q->count;
}

bool FindKey(OskLayer layer, OskKeyKind kind, char ch, u32* out_row, u32* out_col)
{
    for (u32 r = 0; r < kOskMaxRows; ++r)
    {
        const OskLayoutRow& row = OskLayerRow(layer, r);
        for (u32 c = 0; c < row.count; ++c)
        {
            if (row.keys[c].kind == kind && (kind != OskKeyKind::Char || row.keys[c].ch == ch))
            {
                *out_row = r;
                *out_col = c;
                return true;
            }
        }
    }
    return false;
}

constexpr u32 kFbW = 1024u;
constexpr u32 kFbH = 768u;
constexpr u32 kTaskbarH = 44u;

// One pointer click (press edge, release edge) on a key, fed on `line` the
// way the kernel OskHandleMouse feeds it: the line is recorded first.
void Click(OskState& st, InputSource line, OskKeyKind kind, char ch)
{
    u32 r = 0;
    u32 c = 0;
    const OskLayer layer = OskEffectiveLayer(st);
    const bool found = FindKey(layer, kind, ch, &r, &c);
    EXPECT_TRUE(found);
    if (!found)
    {
        return;
    }
    const OskRect panel = ComputeOskRect(kFbW, kFbH, kTaskbarH);
    const OskRect key = ComputeOskKeyRect(panel, layer, r, c);
    const u32 x = key.x + key.w / 2u;
    const u32 y = key.y + key.h / 2u;
    st.feed_source = line;
    EXPECT_TRUE(OskFeedMouse(st, x, y, true, false, kFbW, kFbH, kTaskbarH));
    st.feed_source = line;
    EXPECT_TRUE(OskFeedMouse(st, x, y, false, true, kFbW, kFbH, kTaskbarH));
}

// Clicks a key that emits and returns the press event the queue received
// (and checks the release carries the same line).
KeyEvent ClickKey(OskState& st, Queue& q, InputSource line, OskKeyKind kind, char ch)
{
    const u32 before = q.count;
    Click(st, line, kind, ch);
    EXPECT_EQ(q.count, before + 2u);
    if (q.count != before + 2u || q.count > 32u)
    {
        return KeyEvent{};
    }
    const KeyEvent press = q.ev[before];
    const KeyEvent release = q.ev[before + 1u];
    EXPECT_FALSE(press.is_release);
    EXPECT_TRUE(release.is_release);
    EXPECT_TRUE(release.source == press.source);
    EXPECT_EQ(release.code, press.code);
    return press;
}

void Start(OskState& st, Queue& q)
{
    st.Show();
    st.emit_fn = &QueueSink;
    st.emit_ctx = &q;
}

// A Local click stays on the Local line (the kbd reader binds Remote only for
// Remote), tagged OnScreen: never a local keyboard key (LG Secure Attention).
void TestLocalClickStaysLocal()
{
    OskState st{};
    Queue q{};
    Start(st, q);
    const KeyEvent ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'a');
    EXPECT_EQ(ev.code, static_cast<u16>('a'));
    EXPECT_TRUE(ev.source == InputSource::OnScreen);
    EXPECT_TRUE(ev.source == duetos::drivers::input::kKeySourceOnScreen);
}

// The laundering path: a Remote click must reach the queue tagged Remote.
void TestRemoteClickIsQueuedRemote()
{
    OskState st{};
    Queue q{};
    Start(st, q);
    KeyEvent ev = ClickKey(st, q, InputSource::Remote, OskKeyKind::Char, 'a');
    EXPECT_EQ(ev.code, static_cast<u16>('a'));
    EXPECT_TRUE(ev.source == InputSource::Remote);
    EXPECT_TRUE(ev.source == duetos::drivers::input::kKeySourceRemote);
    // Named keys too (Enter submits a shell line, a prompt password).
    ev = ClickKey(st, q, InputSource::Remote, OskKeyKind::Enter, '\0');
    EXPECT_EQ(ev.code, kOskKeyEnter);
    EXPECT_TRUE(ev.source == InputSource::Remote);
    // No modifier was involved, so the next Local click is off the Remote line again.
    ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'b');
    EXPECT_TRUE(ev.source == InputSource::OnScreen);
}

// Ctrl+Alt+K (secure attention) through the sticky modifiers.
void TestRemoteArmedModifiersTaintTheChord()
{
    OskState st{};
    Queue q{};
    Start(st, q);
    // A Remote client arms Ctrl and Alt; the console's pointer presses K.
    Click(st, InputSource::Remote, OskKeyKind::Ctrl, '\0');
    Click(st, InputSource::Remote, OskKeyKind::Alt, '\0');
    EXPECT_TRUE(st.CtrlActive() && st.AltActive());
    EXPECT_EQ(q.count, 0u);
    KeyEvent ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'k');
    EXPECT_EQ(ev.code, static_cast<u16>('k'));
    EXPECT_TRUE((ev.modifiers & kOskModCtrl) != 0u && (ev.modifiers & kOskModAlt) != 0u);
    EXPECT_TRUE(ev.source == InputSource::Remote);
    EXPECT_FALSE(SecureAttentionChordAllowed(ev.source));
    // The one-shot modifiers are spent: the mark goes with them.
    EXPECT_FALSE(st.CtrlActive() || st.AltActive());
    EXPECT_FALSE(st.modifier_remote);
    ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'k');
    EXPECT_TRUE(ev.source == InputSource::OnScreen);

    // The other way round: Local arms, Remote presses K.
    Click(st, InputSource::Local, OskKeyKind::Ctrl, '\0');
    Click(st, InputSource::Local, OskKeyKind::Alt, '\0');
    ev = ClickKey(st, q, InputSource::Remote, OskKeyKind::Char, 'k');
    EXPECT_TRUE(ev.source == InputSource::Remote);
    EXPECT_FALSE(SecureAttentionChordAllowed(ev.source));

    // Mixed: Local arms Ctrl, Remote arms Alt, Local presses K.
    Click(st, InputSource::Local, OskKeyKind::Ctrl, '\0');
    Click(st, InputSource::Remote, OskKeyKind::Alt, '\0');
    ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'k');
    EXPECT_TRUE(ev.source == InputSource::Remote);

    // All Local: the line is Local, but the key was typed with the pointer,
    // not on a local keyboard (LG): OnScreen, and the chord is refused.
    Click(st, InputSource::Local, OskKeyKind::Ctrl, '\0');
    Click(st, InputSource::Local, OskKeyKind::Alt, '\0');
    ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'k');
    EXPECT_TRUE((ev.modifiers & kOskModCtrl) != 0u && (ev.modifiers & kOskModAlt) != 0u);
    EXPECT_TRUE(ev.source == InputSource::OnScreen);
    EXPECT_FALSE(SecureAttentionChordAllowed(ev.source));
}

// Locked modifiers and CapsLock outlive a key press: the mark stays until a
// change leaves no modifier active.
void TestLockedModifierKeepsTheMark()
{
    OskState st{};
    Queue q{};
    Start(st, q);
    Click(st, InputSource::Remote, OskKeyKind::Ctrl, '\0'); // Sticky
    Click(st, InputSource::Remote, OskKeyKind::Ctrl, '\0'); // Locked
    EXPECT_TRUE(st.ctrl_state == OskModState::Locked);
    KeyEvent ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'c');
    EXPECT_TRUE(ev.source == InputSource::Remote);
    ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'c');
    EXPECT_TRUE(ev.source == InputSource::Remote); // still locked, still marked
    // The console turns the lock off: nothing remote-armed is left.
    Click(st, InputSource::Local, OskKeyKind::Ctrl, '\0');
    EXPECT_FALSE(st.CtrlActive());
    EXPECT_FALSE(st.modifier_remote);
    ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'c');
    EXPECT_TRUE(ev.source == InputSource::OnScreen);

    // CapsLock set remotely.
    Click(st, InputSource::Remote, OskKeyKind::CapsLock, '\0');
    EXPECT_TRUE(st.caps_lock);
    ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'a');
    EXPECT_TRUE(ev.source == InputSource::Remote);
    Click(st, InputSource::Local, OskKeyKind::CapsLock, '\0');
    EXPECT_FALSE(st.caps_lock);
    ev = ClickKey(st, q, InputSource::Local, OskKeyKind::Char, 'a');
    EXPECT_TRUE(ev.source == InputSource::OnScreen);

    // ResetModifiers (hide / self-test teardown) drops the mark.
    Click(st, InputSource::Remote, OskKeyKind::Alt, '\0');
    EXPECT_TRUE(st.modifier_remote);
    st.ResetModifiers();
    EXPECT_FALSE(st.modifier_remote);
    EXPECT_TRUE(st.EmitSource() == InputSource::Remote); // the feed itself is still Remote
    st.feed_source = InputSource::Local;
    EXPECT_TRUE(st.EmitSource() == InputSource::Local);
}

// The conversion alone: a Remote emitted key is a Remote queue event, and a
// Local one (the default) is OnScreen; no emitted key comes out Local.
void TestConversionCopiesTheLine()
{
    OskEmittedKey ev{};
    ev.keycode = static_cast<u16>('x');
    ev.from_char_key = true;
    EXPECT_TRUE(OskToKeyEvent(ev).source == InputSource::OnScreen);
    ev.source = InputSource::Remote;
    const KeyEvent ke = OskToKeyEvent(ev);
    EXPECT_TRUE(ke.source == InputSource::Remote);
    EXPECT_EQ(ke.code, static_cast<u16>('x'));
    static_assert(OskToKeyEvent(OskEmittedKey{'\0', kOskKeyEnter, 0u, true, false, InputSource::Remote}).source ==
                      InputSource::Remote,
                  "OskToKeyEvent must carry the emitted key's line");
    static_assert(OskToKeyEvent(OskEmittedKey{'\0', kOskKeyEnter, 0u, true, false, InputSource::Local}).source ==
                      InputSource::OnScreen,
                  "an OSK key from a Local line is OnScreen, never a local keyboard key");
}

} // namespace

int main()
{
    TestLocalClickStaysLocal();
    TestRemoteClickIsQueuedRemote();
    TestRemoteArmedModifiersTaintTheChord();
    TestLockedModifierKeepsTheMark();
    TestConversionCopiesTheLine();
    return duetos_host_test::finish_main("osk_input_line");
}
