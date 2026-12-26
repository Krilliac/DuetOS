// Settings keyboard routing (kernel/apps/settings.cpp SettingsFeedChar).
// Lane LG-apps-screenshot-calc.
//
//   E-B43: the digit keys '0'..'5' were always taken as panel switches before
//          the active sub-panel saw them, so the Keyboard panel's layout keys
//          '1'..'5', the Mouse panel's cursor-shape keys '1'..'5' and its '0'
//          reset could not be reached ('0' on the Mouse panel instead jumped
//          to General and ran General's reset).
//
// Routing under test: Tab steps to the next panel from anywhere; a digit goes
// to the active sub-panel first and switches panels only when the panel does
// not claim it.
//
// SettingsFeedChar, SettingsRegisterPanel and the panel registry are cut from
// settings.cpp, and the Keyboard panel's real key handler from
// settings_keyboard.cpp, by tests/host/CMakeLists.txt.

#include "accessibility/speech_output.h"
#include "apps/settings.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/notify.h"
#include "host_test_helper.h"

#include <string>

namespace
{
// Recorded effects.
int g_layout_sets = 0;
duetos::drivers::input::KeyboardLayout g_layout = duetos::drivers::input::KeyboardLayout::US;
int g_typematic_sets = 0;
std::string g_general_chars; // chars that reached General's dispatch
std::string g_mouse_chars;   // chars the Mouse panel claimed
std::string g_plain_chars;   // chars the digit-free panels claimed
} // namespace

namespace
{
bool g_trial_pending = false;
int g_trial_keeps = 0;
} // namespace

namespace duetos::drivers::input
{
bool Ps2KeyboardSetLayout(KeyboardLayout layout)
{
    ++g_layout_sets;
    g_layout = layout;
    return true;
}
bool Ps2KeyboardSetTypematic(u8, u8)
{
    ++g_typematic_sets;
    return true;
}
} // namespace duetos::drivers::input

namespace duetos::drivers::video
{
void NotifyShow(const char*) {}
} // namespace duetos::drivers::video

// Only the engine is substituted. Preserve its clamps, including the upper
// clamp that would turn an unsigned volume underflow into full volume.
namespace duetos::accessibility::speech
{
static u32 rate = 100U, volume = 50U;
u32 SpeechRate()
{
    return rate;
}
void SpeechSetRate(u32 pct)
{
    rate = pct < kSpeechRateMinPct ? kSpeechRateMinPct : (pct > kSpeechRateMaxPct ? kSpeechRateMaxPct : pct);
}
u32 SpeechVolume()
{
    return volume;
}
void SpeechSetVolume(u32 pct)
{
    volume = pct > 100U ? 100U : pct;
}
} // namespace duetos::accessibility::speech

namespace duetos::apps::settings
{

// settings_display.cpp: keeps a resolution that is on trial, if one is.
bool SettingsDisplayKeepTrial()
{
    if (!g_trial_pending)
    {
        return false;
    }
    g_trial_pending = false;
    ++g_trial_keeps;
    return true;
}

// settings_keyboard.cpp's typematic state and its real panel key handler.
constinit u8 g_rate_idx = 0xB;
constinit u8 g_delay_idx = 1;
namespace kbd
{
#include "lg_settings_kbd_key.inc"
} // namespace kbd

namespace
{
#include "lg_settings_panel_slots.inc"

// General's char dispatch (settings.cpp DispatchByChar binds the same keys
// to theme / opacity / reset actions).
bool DispatchByChar(char c)
{
    switch (c)
    {
    case 't':
    case 'T':
    case 'h':
    case 'H':
    case '-':
    case '_':
    case '+':
    case '=':
    case '0':
        g_general_chars.push_back(c);
        return true;
    default:
        return false;
    }
}
} // namespace

#include "lg_settings_register_panel.inc"

#include "lg_settings_feed_char.inc"

} // namespace duetos::apps::settings

namespace
{

using namespace duetos::apps::settings;
using duetos::drivers::input::KeyboardLayout;

// The Mouse panel's key set (settings_mouse.cpp Key): shapes '1'..'7' and
// '9', '0' reset, plus punctuation / letters.
bool MouseKey(char c)
{
    if ((c >= '0' && c <= '7') || c == '9' || c == '[' || c == ']' || c == 'b')
    {
        g_mouse_chars.push_back(c);
        return true;
    }
    return false;
}

// A panel that binds no digits (Display / Sound / Date-Time today).
bool PlainKey(char c)
{
    if (c == 'v' || c == '[')
    {
        g_plain_chars.push_back(c);
        return true;
    }
    return false;
}

void ResetAll()
{
    g_layout_sets = 0;
    g_typematic_sets = 0;
    g_layout = KeyboardLayout::US;
    g_general_chars.clear();
    g_mouse_chars.clear();
    g_plain_chars.clear();
    g_trial_pending = false;
    g_trial_keeps = 0;
    SettingsRegisterPanel(Panel::Display, nullptr, PlainKey);
    SettingsRegisterPanel(Panel::Sound, nullptr, PlainKey);
    SettingsRegisterPanel(Panel::Keyboard, nullptr, kbd::Key);
    SettingsRegisterPanel(Panel::Mouse, nullptr, MouseKey);
    SettingsRegisterPanel(Panel::DateTime, nullptr, PlainKey);
    g_active_panel = Panel::General;
}

// From General every digit switches panels, as before.
void TestGeneralDigitsSwitch()
{
    ResetAll();
    const Panel want[6] = {Panel::General,  Panel::Display, Panel::Sound,
                           Panel::Keyboard, Panel::Mouse,   Panel::DateTime};
    for (char c = '1'; c <= '5'; ++c)
    {
        g_active_panel = Panel::General;
        EXPECT_TRUE(SettingsFeedChar(c));
        EXPECT_TRUE(g_active_panel == want[c - '0']);
    }
    EXPECT_EQ(g_layout_sets, 0);
    EXPECT_TRUE(g_mouse_chars.empty());
    // '0' on General stays on General and runs General's reset.
    g_active_panel = Panel::General;
    EXPECT_TRUE(SettingsFeedChar('0'));
    EXPECT_TRUE(g_active_panel == Panel::General);
    EXPECT_TRUE(g_general_chars == "0");
    // General's own keys.
    EXPECT_TRUE(SettingsFeedChar('t'));
    EXPECT_TRUE(g_general_chars == "0t");
    EXPECT_FALSE(SettingsFeedChar('z'));
}

// E-B43: on the Keyboard panel the layout keys reach the panel.
void TestKeyboardLayoutKeysReachable()
{
    ResetAll();
    const KeyboardLayout want[8] = {KeyboardLayout::US,      KeyboardLayout::US, KeyboardLayout::UK,
                                    KeyboardLayout::Dvorak,  KeyboardLayout::DE, KeyboardLayout::FR,
                                    KeyboardLayout::Colemak, KeyboardLayout::ES};
    for (char c = '1'; c <= '7'; ++c)
    {
        g_active_panel = Panel::Keyboard;
        const int before = g_layout_sets;
        EXPECT_TRUE(SettingsFeedChar(c));
        EXPECT_TRUE(g_active_panel == Panel::Keyboard); // no panel switch
        EXPECT_EQ(g_layout_sets, before + 1);
        EXPECT_TRUE(g_layout == want[c - '0']);
    }
    // The panel's letter keys still work.
    g_active_panel = Panel::Keyboard;
    EXPECT_TRUE(SettingsFeedChar('f'));
    EXPECT_EQ(g_typematic_sets, 1);
    // '0' is not a Keyboard-panel key: it still returns to General (and runs
    // General's reset, the documented alias).
    EXPECT_TRUE(SettingsFeedChar('0'));
    EXPECT_TRUE(g_active_panel == Panel::General);
    EXPECT_TRUE(g_general_chars == "0");
    EXPECT_EQ(g_layout_sets, 7);
}

// E-B43: on the Mouse panel the shape keys and the '0' reset reach the panel.
void TestMouseDigitKeysReachable()
{
    ResetAll();
    g_active_panel = Panel::Mouse;
    for (char c = '0'; c <= '5'; ++c)
    {
        EXPECT_TRUE(SettingsFeedChar(c));
        EXPECT_TRUE(g_active_panel == Panel::Mouse);
    }
    EXPECT_TRUE(g_mouse_chars == "012345");
    // '0' did not leak into General's reset.
    EXPECT_TRUE(g_general_chars.empty());
    EXPECT_TRUE(SettingsFeedChar('7'));
    EXPECT_TRUE(SettingsFeedChar('['));
    EXPECT_TRUE(g_mouse_chars == "0123457[");
}

// A panel that binds no digits still switches on them.
void TestUnclaimedDigitsStillSwitch()
{
    ResetAll();
    g_active_panel = Panel::Display;
    EXPECT_TRUE(SettingsFeedChar('4'));
    EXPECT_TRUE(g_active_panel == Panel::Mouse);
    g_active_panel = Panel::DateTime;
    EXPECT_TRUE(SettingsFeedChar('3'));
    EXPECT_TRUE(g_active_panel == Panel::Keyboard);
    EXPECT_EQ(g_layout_sets, 0); // the switching keystroke is not also a layout key
    g_active_panel = Panel::Sound;
    EXPECT_TRUE(SettingsFeedChar('0'));
    EXPECT_TRUE(g_active_panel == Panel::General);
    // Panel keys, then General fall-through for keys the panel leaves.
    g_general_chars.clear();
    g_active_panel = Panel::Sound;
    EXPECT_TRUE(SettingsFeedChar('v'));
    EXPECT_TRUE(g_plain_chars == "v");
    EXPECT_TRUE(SettingsFeedChar('t'));
    EXPECT_TRUE(g_general_chars == "t");
    EXPECT_TRUE(g_active_panel == Panel::Sound);
    // A panel with no key handler at all.
    SettingsRegisterPanel(Panel::Display, nullptr, nullptr);
    g_active_panel = Panel::Display;
    EXPECT_TRUE(SettingsFeedChar('2'));
    EXPECT_TRUE(g_active_panel == Panel::Sound);
}

void TestNarratorStepsOnDisplay()
{
    using namespace duetos::accessibility::speech;
    ResetAll();
    SettingsRegisterPanel(Panel::Display, nullptr, [](char c) { return StepNarrator(c) != NarratorSetting::None; });
    EXPECT_TRUE(SettingsFeedChar('1'));
    SpeechSetRate(100U);
    SpeechSetVolume(50U);
    EXPECT_TRUE(SettingsFeedChar('D'));
    EXPECT_EQ(SpeechRate(), 90U);
    EXPECT_EQ(SpeechVolume(), 50U);
    EXPECT_TRUE(SettingsFeedChar('f'));
    EXPECT_EQ(SpeechRate(), 100U);
    EXPECT_TRUE(SettingsFeedChar('C'));
    EXPECT_EQ(SpeechVolume(), 40U);
    EXPECT_TRUE(SettingsFeedChar('v'));
    EXPECT_EQ(SpeechVolume(), 50U);
    // Values can be set to arbitrary percentages from the shell.
    SpeechSetRate(55U);
    SpeechSetVolume(3U);
    EXPECT_TRUE(SettingsFeedChar('d'));
    EXPECT_TRUE(SettingsFeedChar('c'));
    EXPECT_TRUE(SettingsFeedChar('c'));
    EXPECT_EQ(SpeechRate(), kSpeechRateMinPct);
    EXPECT_EQ(SpeechVolume(), 0U);
    SpeechSetRate(299U);
    SpeechSetVolume(97U);
    EXPECT_TRUE(SettingsFeedChar('F'));
    EXPECT_TRUE(SettingsFeedChar('V'));
    EXPECT_EQ(SpeechRate(), kSpeechRateMaxPct);
    EXPECT_EQ(SpeechVolume(), 100U);
    for (char c : std::string("lro[]+-mkwbyu,.th012345"))
        EXPECT_TRUE(StepNarrator(c) == NarratorSetting::None);
    EXPECT_TRUE(SettingsFeedChar('3'));
    EXPECT_TRUE(SettingsFeedChar('d'));
    EXPECT_TRUE(SettingsFeedChar('f'));
    EXPECT_EQ(g_typematic_sets, 2);
    EXPECT_EQ(SpeechRate(), kSpeechRateMaxPct);
}

// Tab is the panel switch no panel can shadow: it steps and wraps.
void TestTabCyclesPanels()
{
    ResetAll();
    const Panel order[7] = {Panel::Display,  Panel::Sound,   Panel::Keyboard, Panel::Mouse,
                            Panel::DateTime, Panel::General, Panel::Display};
    for (const Panel next : order)
    {
        EXPECT_TRUE(SettingsFeedChar('\t'));
        EXPECT_TRUE(g_active_panel == next);
    }
    EXPECT_EQ(g_layout_sets, 0);
    EXPECT_TRUE(g_mouse_chars.empty());
    EXPECT_TRUE(g_plain_chars.empty());
    EXPECT_TRUE(g_general_chars.empty());
    // Keyboard-only path off the Mouse panel, which claims every digit 0..5.
    g_active_panel = Panel::Mouse;
    EXPECT_TRUE(SettingsFeedChar('\t'));
    EXPECT_TRUE(g_active_panel == Panel::DateTime);
}

// m-display r2-5: a resolution on trial says "Press K to keep it" in a toast
// and goes back by itself after 10 s. The trial does not end when the user
// steps to another panel, so K must not end up there: after Apply, Tab, K
// nothing was kept and the screen went back.
void TestKKeepsATrialFromEveryPanel()
{
    for (unsigned index = 0; index < static_cast<unsigned>(Panel::kCount); ++index)
    {
        const Panel panel = static_cast<Panel>(index);
        ResetAll();
        g_active_panel = panel;
        g_trial_pending = true;
        EXPECT_TRUE(SettingsFeedChar(panel == Panel::Mouse ? 'K' : 'k'));
        EXPECT_EQ(g_trial_keeps, 1);
        EXPECT_TRUE(g_active_panel == panel);
        EXPECT_TRUE(g_plain_chars.empty());
        EXPECT_TRUE(g_general_chars.empty());
    }

    // Nothing on trial: the key goes where it went before.
    ResetAll();
    g_active_panel = Panel::Sound;
    EXPECT_FALSE(SettingsFeedChar('k'));
    EXPECT_EQ(g_trial_keeps, 0);
    // And only K answers a trial.
    g_trial_pending = true;
    EXPECT_TRUE(SettingsFeedChar('v'));
    EXPECT_EQ(g_trial_keeps, 0);
    EXPECT_TRUE(g_plain_chars == std::string("v"));
}

} // namespace

int main()
{
    TestGeneralDigitsSwitch();
    TestKeyboardLayoutKeysReachable();
    TestMouseDigitKeysReachable();
    TestUnclaimedDigitsStillSwitch();
    TestNarratorStepsOnDisplay();
    TestTabCyclesPanels();
    TestKKeepsATrialFromEveryPanel();
    return duetos_host_test::finish_main("lg_apps_settings_keys");
}
