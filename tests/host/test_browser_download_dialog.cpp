// tests/host/test_browser_download_dialog.cpp
//
// The browser's "Save download" dialog opens when a server's answer lands, so a
// page chooses the moment. A press or a key that was meant for something else
// must not answer it. Runs the real QueueDownloadConfirm / OnDownloadConfirm
// (kernel/apps/browser.cpp) against the real dialog state machine
// (kernel/drivers/video/dialog.cpp).

#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/dialog.h"
#include "host_test_helper.h"

#include <cstring>
#include <initializer_list>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
u64 g_now = 1000;
u32 g_double_click_ticks = 50;
u32 g_saved = 0;
u32 g_freed = 0;
char g_said[96] = {};
u64 g_session = 7;      // its generation
bool g_muted = false;   // toasts of this task go nowhere
u32 g_closed_notes = 0; // "... was closed when the screen locked"
u8 g_payload[16] = {};
} // namespace

namespace duetos::arch
{
u64 TimerTicks()
{
    return g_now;
}
} // namespace duetos::arch

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 3;
}
} // namespace duetos::sched

namespace duetos::core
{
struct SessionStandIn
{
    u64 generation;
};
SessionStandIn AuthCurrentSession()
{
    return {g_session};
}
} // namespace duetos::core

namespace duetos::sync
{
struct SpinLock
{
};
struct SpinLockGuard
{
    explicit SpinLockGuard(SpinLock&) {}
    ~SpinLockGuard() {}
};
} // namespace duetos::sync

namespace duetos::drivers::input
{
InputSource CurrentDesktopInputSource()
{
    return InputSource::Local;
}
} // namespace duetos::drivers::input

namespace duetos::drivers::video
{
struct FramebufferInfo
{
    u32 width;
    u32 height;
};
FramebufferInfo FramebufferGet()
{
    return FramebufferInfo{1024, 768};
}
void FramebufferDropSnapshot() {}
void NotifyMuteTask(u64 task)
{
    g_muted = task != 0;
}
void NotifyShowFor(const char*, u32)
{
    ++g_closed_notes;
}
void SoundCueChime() {}
void SoundCueError() {}
void CompositorLock() {}
void CompositorUnlock() {}
u32 WindowDoubleClickTicks()
{
    return g_double_click_ticks;
}
u32 WindowTopmostAt(u32, u32)
{
    return 1; // the browser fills the screen
}

namespace
{
#include "bdd_dialog_state.inc"
#include "bdd_dialog_resolve.inc"
} // namespace
#include "bdd_dialog_open.inc"

#include "bdd_dialog_drain.inc"

#include "bdd_dialog_feed_key.inc"

#include "bdd_dialog_feed_char.inc"

#include "bdd_dialog_on_press.inc"

#include "bdd_dialog_dismiss.inc"
} // namespace duetos::drivers::video

namespace duetos::crypto
{
void VolatileZero(void* p, unsigned long long n)
{
    std::memset(p, 0, static_cast<size_t>(n));
}
} // namespace duetos::crypto

namespace duetos::core
{
bool AuthLocalConsoleIsAdmin()
{
    return true;
}
} // namespace duetos::core

namespace duetos::mm
{
void KFree(void*)
{
    ++g_freed;
}
} // namespace duetos::mm

namespace duetos::apps::browser
{
namespace
{
constexpr u32 kUrlCap = 256;

#include "bdd_str_len.inc"
#include "bdd_str_append.inc"
#include "bdd_str_copy_cap.inc"

void NoticeSet(const char* s)
{
    StrCopyCap(g_said, sizeof(g_said), s);
}
bool IsReservedDownloadLeaf(const char*)
{
    return false;
}
bool FetchEpochCurrentLocked(u32)
{
    return true;
}
bool SaveDownloadAs(const u8*, u32, const char*, const char*)
{
    ++g_saved;
    return true;
}

#include "bdd_pending.inc"
#include "bdd_on_confirm.inc"
#include "bdd_queue_confirm.inc"
} // namespace
} // namespace duetos::apps::browser

#include "mouse_reader_steps.h"

namespace
{
namespace video = duetos::drivers::video;
namespace input = duetos::drivers::input;

// A server's answer lands while the user is doing something else.
void Lands()
{
    g_double_click_ticks = 50;
    g_saved = 0;
    g_said[0] = '\0';
    video::DialogDismiss();
    duetos::apps::browser::g_pending_dl = {};
    g_now += 5000;
    EXPECT_TRUE(duetos::apps::browser::QueueDownloadConfirm(g_payload, sizeof(g_payload), "gift.bin", 1, "http://a/b"));
    EXPECT_TRUE(video::DialogIsActive());
}

void PressSave()
{
    const video::DialogRect b = video::DialogComputeLayout(1024, 768).ok_btn;
    EXPECT_TRUE(video::DialogOnPress(b.x + 5, b.y + 5));
    (void)video::DialogDrainResolved();
}
void PressCancel()
{
    const video::DialogRect b = video::DialogComputeLayout(1024, 768).cancel_btn;
    EXPECT_TRUE(video::DialogOnPress(b.x + 5, b.y + 5));
    (void)video::DialogDrainResolved();
}
void Key(u16 k)
{
    EXPECT_TRUE(video::DialogFeedKey(k, false, 0));
    (void)video::DialogDrainResolved();
}
void Char(char c)
{
    EXPECT_TRUE(video::DialogFeedChar(c));
    (void)video::DialogDrainResolved();
}

void TestAPressMeantForThePageDoesNotSave()
{
    Lands();
    g_now += 10;
    PressSave();
    EXPECT_EQ(g_saved, 0u);
    EXPECT_TRUE(video::DialogIsActive());

    // Somebody who keeps clicking never answers it, however long it is up.
    for (u32 i = 0; i < 40; ++i)
    {
        g_now += 30;
        PressSave();
    }
    EXPECT_EQ(g_saved, 0u);
    EXPECT_TRUE(video::DialogIsActive());

    // A press after a pause is an answer.
    g_now += 60;
    PressSave();
    EXPECT_EQ(g_saved, 1u);
    EXPECT_FALSE(video::DialogIsActive());
}

void TestAKeyMeantForSomethingElseDoesNotSave()
{
    const u16 keys[] = {static_cast<u16>(input::kKeyEnter), 0x0D, '='};
    for (const u16 k : keys)
    {
        Lands();
        Key(k);
        EXPECT_EQ(g_saved, 0u);
        EXPECT_TRUE(video::DialogIsActive());
    }
    Lands();
    Char('\n');
    EXPECT_EQ(g_saved, 0u);
    // Typing goes on, then Enter ends the line.
    for (const char c : {'h', 'e', 'l', 'l', 'o'})
    {
        g_now += 30;
        Key(static_cast<u16>(c));
        Char(c);
    }
    g_now += 30;
    Key(input::kKeyEnter);
    Char('\n');
    EXPECT_EQ(g_saved, 0u);
    EXPECT_TRUE(video::DialogIsActive());
    g_now += 60;
    Key(input::kKeyEnter);
    EXPECT_EQ(g_saved, 1u);
}

void TestThePauseIsAtLeastADoubleClick()
{
    Lands();
    g_double_click_ticks = 120;
    g_now += 100;
    PressSave();
    EXPECT_EQ(g_saved, 0u);
    g_now += 121;
    PressSave();
    EXPECT_EQ(g_saved, 1u);

    // A very short double-click time does not take the pause away.
    Lands();
    g_double_click_ticks = 5;
    g_now += 20;
    PressSave();
    EXPECT_EQ(g_saved, 0u);
}

void TestEscapeAlwaysLeaves()
{
    Lands();
    Key(input::kKeyEsc);
    EXPECT_FALSE(video::DialogIsActive());
    EXPECT_EQ(g_saved, 0u);
    EXPECT_STREQ(g_said, "Download cancelled");

    Lands();
    g_now += 60;
    PressCancel();
    EXPECT_FALSE(video::DialogIsActive());
    EXPECT_EQ(g_saved, 0u);
}

// Save was pressed, and the session changed before the answer was acted on: the
// download was not the new user's to save, and they are told nothing about it.
void TestAnotherSessionDoesNotSave()
{
    Lands();
    g_now += 60;
    const video::DialogRect b = video::DialogComputeLayout(1024, 768).ok_btn;
    EXPECT_TRUE(video::DialogOnPress(b.x + 5, b.y + 5));
    ++g_session;
    EXPECT_TRUE(video::DialogDrainResolved());
    EXPECT_EQ(g_saved, 0u);
    EXPECT_FALSE(video::DialogIsActive());
    EXPECT_FALSE(g_muted);
    EXPECT_EQ(g_closed_notes, 0u);
}

u32 g_answers = 0;
void OnAnswer(video::DialogResult r, const char*, void*)
{
    if (r == video::DialogResult::Ok)
        ++g_answers;
}

// A dialog the user asked for (delete, overwrite) answers at once, also right
// after a download dialog was taken away.
void TestOtherDialogsAnswerAtOnce()
{
    Lands();
    video::DialogDismiss();
    g_answers = 0;
    EXPECT_TRUE(video::MessageBoxOpen("T", "B", OnAnswer, nullptr));
    Key(input::kKeyEnter);
    EXPECT_EQ(g_answers, 1u);
    EXPECT_TRUE(video::MessageBoxOpen("T", "B", OnAnswer, nullptr));
    PressSave();
    EXPECT_EQ(g_answers, 2u);
    EXPECT_TRUE(video::InputBoxOpen("T", "B", "x", OnAnswer, nullptr));
    Char('y');
    Key(input::kKeyEnter);
    EXPECT_EQ(g_answers, 3u);
}

// R6-1: Save and Cancel, double-clicked. The press that answers the dialog
// takes it away; the page behind it does not get the one that follows.
void TestADoubleClickOnTheDialogStaysWithIt()
{
    const video::DialogRect buttons[] = {video::DialogComputeLayout(1024, 768).ok_btn,
                                         video::DialogComputeLayout(1024, 768).cancel_btn};
    for (const video::DialogRect& b : buttons)
    {
        Lands();
        mouse_reader::Reader r;
        r.in_front = [&] { return video::DialogIsActive() && video::DialogOnPress(r.cx, r.cy); };
        u32 behind = 0;
        r.apps = [&](u8 raw, u8) { behind += (raw & input::kMouseButtonLeft) != 0 ? 1u : 0u; };
        g_now += 400;
        r.Click(b.x + 5, b.y + 5);
        (void)video::DialogDrainResolved();
        EXPECT_FALSE(video::DialogIsActive());
        g_now += 15;
        r.Click(b.x + 5, b.y + 5);
        g_now += 15;
        r.Click(b.x + 6, b.y + 3);
        EXPECT_EQ(behind, 0u);
        g_now += 60;
        r.Click(b.x + 5, b.y + 5);
        EXPECT_EQ(behind, 1u);
        EXPECT_EQ(g_saved, &b == &buttons[0] ? 1u : 0u);
    }
}
} // namespace

int main()
{
    TestAPressMeantForThePageDoesNotSave();
    TestAKeyMeantForSomethingElseDoesNotSave();
    TestThePauseIsAtLeastADoubleClick();
    TestEscapeAlwaysLeaves();
    TestAnotherSessionDoesNotSave();
    TestOtherDialogsAnswerAtOnce();
    TestADoubleClickOnTheDialogStaysWithIt();
    return ::duetos_host_test::finish_main("test_browser_download_dialog");
}
