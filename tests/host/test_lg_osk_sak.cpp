// LG-input-keyboard (RBAC v1 Secure Attention Key, review fix): the on-screen
// keyboard cannot raise the Secure Attention Key.
//
// The OSK has Ctrl, Alt and Del keys and is driven by the pointer. A key a
// Remote pointer line pressed is queued Remote (L07 line attribution,
// osk_key_event.h); every other OSK key carries `kKeySourceOnScreen`. Neither
// is accepted as a local keyboard by `SakFilter` (the one mint of
// `kKeySecureAttention`) or `SakMenuKey` (the secure screen's key policy).
//
// This test runs the real OSK state machine (kernel/drivers/video/osk.cpp)
// into the VERBATIM kernel sink `DefaultKernelOskSink` (extracted from the
// same file by CMake), captures what the sink hands to
// `KeyboardInjectEvent`, and feeds that through the real `SakFilter`.
#include "host_test_helper.h"

#include "drivers/input/ps2kbd.h"
#include "drivers/input/secure_attention_key.h"
#include "drivers/video/osk.h"
#include "drivers/video/osk_key_event.h"
#include "security/secure_attention_policy.h"

#include <vector>

namespace
{
std::vector<duetos::drivers::input::KeyEvent> g_injected;
}

namespace duetos::drivers::input
{
// The kernel keyboard queue's producer side, captured.
void KeyboardInjectEvent(const KeyEvent& ev)
{
    g_injected.push_back(ev);
}
} // namespace duetos::drivers::input

namespace duetos::drivers::video
{
namespace
{
// The sink reads and clears the kernel's OSK instance by this name.
constinit OskState g_osk = {};

#include "lg_osk_default_sink.inc"
} // namespace
} // namespace duetos::drivers::video

namespace
{

using namespace duetos::drivers::video;
using namespace duetos::drivers::input;
using duetos::u16;
using duetos::u32;
using duetos::u8;
using duetos::security::SakMenuAction;
using duetos::security::SakMenuKey;

bool FindKey(OskLayer layer, OskKeyKind kind, u32* out_row, u32* out_col)
{
    for (u32 r = 0; r < kOskMaxRows; ++r)
    {
        const OskLayoutRow& row = OskLayerRow(layer, r);
        for (u32 c = 0; c < row.count; ++c)
        {
            if (row.keys[c].kind == kind)
            {
                *out_row = r;
                *out_col = c;
                return true;
            }
        }
    }
    return false;
}

void Tap(OskKeyKind kind)
{
    u32 r = 0;
    u32 c = 0;
    const bool found = FindKey(OskEffectiveLayer(g_osk), kind, &r, &c);
    EXPECT_TRUE(found);
    if (found)
    {
        (void)OskTapKey(g_osk, r, c);
    }
}

void ResetOsk()
{
    g_osk = OskState{};
    g_osk.Show();
    g_osk.emit_fn = &DefaultKernelOskSink;
    g_osk.emit_ctx = nullptr;
    g_injected.clear();
}

// Ctrl, Alt, Del tapped on the OSK: the queue gets a Delete key with the
// Ctrl and Alt bits. Through the filter it stays a Delete key.
void TestOskCtrlAltDelIsNotTheSecureAttentionKey()
{
    ResetOsk();
    Tap(OskKeyKind::Ctrl);
    Tap(OskKeyKind::Alt);
    EXPECT_TRUE(g_osk.CtrlActive());
    EXPECT_TRUE(g_osk.AltActive());
    Tap(OskKeyKind::Delete);

    // The sink produced the chord-shaped press (and the key's release).
    u32 chord_presses = 0;
    u32 delete_releases = 0;
    for (const KeyEvent& ev : g_injected)
    {
        EXPECT_EQ(ev.source, kKeySourceOnScreen);
        if (ev.code != kKeyDelete)
        {
            continue;
        }
        if (ev.is_release)
        {
            ++delete_releases;
        }
        else if ((ev.modifiers & kKeyModCtrl) != 0 && (ev.modifiers & kKeyModAlt) != 0)
        {
            ++chord_presses;
        }
    }
    EXPECT_EQ(chord_presses, 1u);
    EXPECT_EQ(delete_releases, 1u);

    SakFilter f{};
    u32 deletes_out = 0;
    for (const KeyEvent& ev : g_injected)
    {
        const KeyEvent out = f.Apply(ev);
        EXPECT_TRUE(out.code != kKeySecureAttention);
        EXPECT_FALSE(f.SwallowsDeleteRelease());
        if (out.code == kKeyDelete)
        {
            ++deletes_out;
        }
    }
    EXPECT_EQ(deletes_out, 2u); // the press and the release, both delivered as Delete
}

// Every key the OSK can type is tagged, so nothing typed on it acts on the
// secure screen (which a local keyboard raised) either.
void TestOskKeysDoNothingOnTheSecureScreen()
{
    ResetOsk();
    Tap(OskKeyKind::Esc);
    Tap(OskKeyKind::Enter);
    EXPECT_TRUE(g_injected.size() >= 4u);
    bool saw_esc = false;
    bool saw_enter = false;
    for (const KeyEvent& ev : g_injected)
    {
        EXPECT_EQ(ev.source, kKeySourceOnScreen);
        saw_esc = saw_esc || (ev.code == kKeyEsc && !ev.is_release);
        saw_enter = saw_enter || (ev.code == kKeyEnter && !ev.is_release);
        EXPECT_TRUE(SakMenuKey(ev.code, ev.is_release, ev.source, true, true) == SakMenuAction::None);
    }
    EXPECT_TRUE(saw_esc);
    EXPECT_TRUE(saw_enter);
}

// An OSK Delete tapped while a local keyboard's chord key is still down does
// not end that chord's swallow window.
void TestOskDeleteDoesNotDisturbALocalChord()
{
    ResetOsk();
    SakFilter f{};
    KeyEvent local{};
    local.code = kKeyDelete;
    local.modifiers = static_cast<u8>(kKeyModCtrl | kKeyModAlt);
    local.source = kKeySourceLocal;
    EXPECT_EQ(f.Apply(local).code, u16{kKeySecureAttention});
    Tap(OskKeyKind::Delete);
    EXPECT_TRUE(g_injected.size() >= 2u);
    for (const KeyEvent& ev : g_injected)
    {
        EXPECT_EQ(f.Apply(ev).code, u16{kKeyDelete});
    }
    EXPECT_EQ(f.Apply(local).code, u16{kKeyNone}); // still the held local key repeating
}

// Both properties at once (merge of L07 and LG): with the feeding pointer
// line Remote, the verbatim sink queues every key Remote (the kbd reader then
// dispatches it on the Remote line), and the chord still never becomes the
// Secure Attention Key.
void TestRemoteFedOskKeysStayRemoteAndCannotMintTheSak()
{
    ResetOsk();
    g_osk.feed_source = InputSource::Remote;
    Tap(OskKeyKind::Ctrl);
    Tap(OskKeyKind::Alt);
    Tap(OskKeyKind::Delete);
    bool saw_chord = false;
    SakFilter f{};
    for (const KeyEvent& ev : g_injected)
    {
        EXPECT_EQ(ev.source, kKeySourceRemote);
        saw_chord = saw_chord || (ev.code == kKeyDelete && !ev.is_release && (ev.modifiers & kKeyModCtrl) != 0 &&
                                  (ev.modifiers & kKeyModAlt) != 0);
        EXPECT_TRUE(f.Apply(ev).code != kKeySecureAttention);
        EXPECT_TRUE(SakMenuKey(ev.code, ev.is_release, ev.source, true, true) == SakMenuAction::None);
    }
    EXPECT_TRUE(saw_chord);
    // Back on a Local pointer line: OnScreen again, never Local.
    g_injected.clear();
    g_osk.feed_source = InputSource::Local;
    Tap(OskKeyKind::Esc);
    EXPECT_TRUE(!g_injected.empty());
    for (const KeyEvent& ev : g_injected)
    {
        EXPECT_EQ(ev.source, kKeySourceOnScreen);
    }
}

} // namespace

int main()
{
    TestRemoteFedOskKeysStayRemoteAndCannotMintTheSak();
    TestOskCtrlAltDelIsNotTheSecureAttentionKey();
    TestOskKeysDoNothingOnTheSecureScreen();
    TestOskDeleteDoesNotDisturbALocalChord();
    return ::duetos_host_test::finish_main("lg_osk_sak");
}
