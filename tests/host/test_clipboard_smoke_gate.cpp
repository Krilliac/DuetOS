// userland/apps/clipboard_smoke against a fake user32. The boot battery starts
// it while the login gate may still be up, and the kernel then refuses the
// clipboard to everyone: the row has to wait for the sign-in, and to report
// SKIP (neither PASS nor FAIL) when nobody signs in.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "windows.h" // fake_win

#define __cdecl
#define FALSE 0
#define TRUE 1
#define CF_TEXT 1u
#define CF_UNICODETEXT 13u
#define GMEM_MOVEABLE 2u
typedef char16_t WCHAR;
typedef void* HGLOBAL;

namespace
{
constexpr DWORD kNever = 0xFFFFFFFFu;

struct FakeClipboard
{
    DWORD gate_opens_at_ms = 0;
    bool set_broken = false;
    DWORD now_ms = 0;
    std::u16string wide;
    std::string narrow;
    void* owned = nullptr;
    bool Refused() const { return now_ms < gate_opens_at_ms; }
} g_clip;
} // namespace

[[maybe_unused]] static void Sleep(DWORD ms)
{
    g_clip.now_ms += ms;
}
static BOOL OpenClipboard(void*)
{
    return TRUE;
}
static BOOL CloseClipboard()
{
    return TRUE;
}
static BOOL EmptyClipboard()
{
    if (g_clip.Refused())
        return FALSE;
    g_clip.wide.clear();
    return TRUE;
}
static BOOL IsClipboardFormatAvailable(UINT)
{
    return !g_clip.Refused() && !g_clip.wide.empty();
}
static int CountClipboardFormats()
{
    return IsClipboardFormatAvailable(CF_TEXT) ? 2 : 0;
}
static HGLOBAL GlobalAlloc(UINT, size_t n)
{
    return std::malloc(n);
}
static void* GlobalLock(HGLOBAL h)
{
    return h;
}
static BOOL GlobalUnlock(HGLOBAL)
{
    return TRUE;
}
static HANDLE SetClipboardData(UINT, HANDLE h)
{
    std::free(g_clip.owned);
    g_clip.owned = h;
    if (g_clip.Refused() || g_clip.set_broken)
        return nullptr;
    g_clip.wide = static_cast<const WCHAR*>(h);
    return h;
}
static HANDLE GetClipboardData(UINT format)
{
    if (!IsClipboardFormatAvailable(format))
        return nullptr;
    if (format == CF_UNICODETEXT)
        return g_clip.wide.data();
    g_clip.narrow.clear();
    for (const char16_t c : g_clip.wide)
        g_clip.narrow.push_back(static_cast<char>(c == 0x20AC ? 0x80 : c));
    return g_clip.narrow.data();
}

#include "clipboard_smoke/clipboard_smoke.c"

static int g_failed = 0;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #c);                                           \
            ++g_failed;                                                                                                \
        }                                                                                                              \
    } while (0)

static int Writes(const char* text)
{
    int n = 0;
    for (const std::string& w : g_fake_win.writes)
        n += w.find(text) != std::string::npos;
    return n;
}

static void Run(DWORD gate_opens_at_ms, bool set_broken)
{
    std::free(g_clip.owned);
    g_clip = FakeClipboard{};
    g_clip.gate_opens_at_ms = gate_opens_at_ms;
    g_clip.set_broken = set_broken;
    g_fake_win = FakeWin{};
    g_smoke_failures = 0;
    mainCRTStartup();
}

int main()
{
    // Nobody has to sign in: no wait, every check runs.
    Run(0, false);
    CHECK(g_clip.now_ms == 0);
    CHECK(Writes("FAIL") == 0);
    CHECK(Writes("[ring3-clipboard-smoke] PASS") == 1);
    CHECK(g_fake_win.exit_code == 0);

    // Signed in after 20 s: the same checks run then.
    Run(20000, false);
    CHECK(Writes("FAIL") == 0);
    CHECK(Writes("Unicode round trip") == 1);
    CHECK(Writes("[ring3-clipboard-smoke] PASS") == 1);

    // Nobody signs in: a bounded wait (the battery watchdog gives up after
    // 10 minutes), then one SKIP line and no verdict on checks that never ran.
    Run(kNever, false);
    CHECK(g_clip.now_ms >= 30000 && g_clip.now_ms <= 300000);
    CHECK(Writes("FAIL") == 0);
    CHECK(Writes("[ring3-clipboard-smoke] PASS") == 0);
    CHECK(Writes("[ring3-clipboard-smoke] SKIP") == 1);
    CHECK(g_fake_win.exit_code == 0);

    // A real defect behind an open gate still fails the row.
    Run(0, true);
    CHECK(Writes("[ring3-clipboard-smoke] FAIL") == 1);
    CHECK(g_fake_win.exit_code == 1);

    std::free(g_clip.owned);
    if (g_failed == 0)
        std::printf("test_clipboard_smoke_gate: PASS\n");
    return g_failed == 0 ? 0 : 1;
}
