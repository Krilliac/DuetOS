// The navigation worker renders the fetched bytes while it still owns them:
// the fetch_in_flight token is held, CompositorLock is held, the logout epoch
// was checked under that same hold, and the buffer is live.
//
// Compiled verbatim from kernel/apps/browser.cpp:
//   the publish block of DoFetch (from the post-network CompositorLock() to
//   the favicon kick) and FetchWorker, which releases the token.
// The renderer, the shell chrome and the filesystem are stand-ins that record
// what they were handed; the tab's page record and the log-safe address are the
// real page_source.h and url_origin.h. The last case links the real HTML parser: the worker
// frees the response buffer right after RenderPage, so the DOM must own every
// string it keeps.

#include "host_test_helper.h"

#include "apps/browser/fetch_policy.h"
#include "apps/browser/page_source.h"
#include "apps/browser/url_origin.h"
#include "apps/text_edit_core.h"
#include "util/string.h"
#include "util/types.h"
#include "web/dom.h"
#include "web/html.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace
{
// Lock, buffer and call ledger the stand-ins write.
int g_lock_depth = 0;
int g_lock_errors = 0; // recursive lock or unbalanced unlock
duetos::u8* g_raw = nullptr;
int g_raw_frees = 0;
int g_render_calls = 0;
bool g_render_locked = false;
bool g_render_token_held = false;
bool g_render_buffer_live = false;
const char* g_render_ptr = nullptr;
std::string g_render_bytes;
bool g_render_fails = false;
bool g_logout_during_render = false;
bool g_source_alloc_fails = false;
std::string g_log; // every WARN line of the run
int g_status_writes = 0;
std::string g_status;
int g_tab_saves = 0;
int g_favicon_calls = 0;
bool g_favicon_locked = false;
bool g_should_download = false; // what the response headers ask for
bool g_queue_accepts = false;   // the confirm prompt opened and owns the buffer
int g_queue_calls = 0;
const duetos::u8* g_queue_ptr = nullptr;
duetos::u32 g_queue_len = 0;
duetos::u32 g_session_epoch = 0;
std::vector<std::string> g_worker_events;
bool g_worker_token = false;
} // namespace

namespace duetos::core
{
// util/string.h's checked wrappers panic through this; nothing here overruns.
void BoundsCheckedFailed(const char*, duetos::usize, duetos::usize)
{
    std::abort();
}
} // namespace duetos::core

namespace duetos::drivers::video
{
void CompositorLock()
{
    if (g_lock_depth != 0)
        ++g_lock_errors;
    ++g_lock_depth;
}
void CompositorUnlock()
{
    if (g_lock_depth != 1)
        ++g_lock_errors;
    --g_lock_depth;
}
} // namespace duetos::drivers::video

namespace duetos::mm
{
void KFree(void* p)
{
    if (p == g_raw)
        ++g_raw_frees;
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::fs::fat32
{
struct Volume
{
};
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
} // namespace duetos::fs::fat32

namespace duetos::sched
{
void SchedExit()
{
    g_worker_events.push_back("exit");
}
} // namespace duetos::sched

#define KLOG_WARN_S(subsystem, message, key, value) (g_log += std::string(message) + " " + (key) + "=" + (value) + "\n")

namespace duetos::apps::browser
{
namespace
{
constexpr u32 kUrlCap = 256;
constexpr u32 kTab = 1;
#include "browser_fetch_publish_cap.inc"

enum class Mode : u8
{
    View = 0,
    UrlEdit = 1,
};

struct SpkiPin
{
    u8 bytes[4];
};
enum class ImagePrewarm
{
    Sync,
    Queue,
};
struct BrowserState
{
    Mode mode;
    bool stop_requested;
    bool fetch_in_flight;
    bool truncated;
    bool page_redirected;
    bool page_has_spki;
    bool render_ready;
    bool last_fetch_failed;
    u16 status_code;
    SpkiPin page_leaf_spki;
    char url[kUrlCap];
    u32 url_len;
    u32 render_viewport_w;
    const void* render_dl;
};
BrowserState g_state{};
duetos::apps::LineEdit g_url_edit{};

void* SourceAlloc(u64 bytes)
{
    return g_source_alloc_fails ? nullptr : std::malloc(bytes);
}
void SourceFree(void* p)
{
    std::free(p);
}
PageStore g_pages(SourceAlloc, SourceFree);

struct PrivTab
{
    bool IsArmed() const { return false; }
    void OnNavigation(bool) {}
};
PrivTab g_priv{};
bool g_priv_confirm = false;

bool FetchEpochCurrentLocked(u32 epoch)
{
    if (g_lock_depth != 1)
        ++g_lock_errors;
    return epoch == g_session_epoch;
}
void StatusSet(const char* s)
{
    ++g_status_writes;
    g_status = s;
}
char g_notice[128] = {}; // the band at the bottom of the pane
void SaveActiveTabRuntime(u32)
{
    ++g_tab_saves;
}
void SyncActiveTabFromState(const char*) {}
bool PageOnArmedOrigin(const char*, bool, bool, const SpkiPin&)
{
    return false;
}
void PrivBindingTeardownCurrent() {}
u32 StrLen(const char* s)
{
    return static_cast<u32>(std::strlen(s));
}
void StrCopyCap(char* dst, u32 cap, const char* src)
{
    u32 i = 0;
    for (; i + 1u < cap && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}
#include "browser_fetch_str_eqi.inc"
#include "browser_fetch_url_bar.inc"

bool ShouldDownload(const char*, const char*)
{
    return g_should_download;
}
u32 NextDownloadIndex(const fs::fat32::Volume*)
{
    return 0u;
}
void DeriveDownloadFilename(const char*, const char*, const char*, u32, char*, u32) {}
bool QueueDownloadConfirm(u8* raw, u32 got, const char*, u32, const char*)
{
    if (g_lock_depth != 1)
        ++g_lock_errors;
    ++g_queue_calls;
    g_queue_ptr = raw;
    g_queue_len = got;
    std::strcpy(g_notice, g_queue_accepts ? "Download awaiting confirmation..." : "download refused: admin required");
    return g_queue_accepts;
}
void HistoryPush(const char*) {}

void RenderPage(const char* html, u32 len, const char*, u32, ImagePrewarm)
{
    ++g_render_calls;
    g_render_locked = (g_lock_depth == 1);
    g_render_token_held = g_state.fetch_in_flight;
    g_render_buffer_live = (g_raw_frees == 0);
    g_render_ptr = html;
    g_render_bytes.assign(html, len); // ASan: a short or freed buffer dies here
    if (g_logout_during_render)
        ++g_session_epoch; // BrowserResetForLogout ran while a page script parked
    if (!g_render_fails)
    {
        g_state.render_ready = true;
        g_state.render_dl = &g_state;
    }
}
void FetchAndStoreActiveTabFavicon(u32, const char*)
{
    ++g_favicon_calls;
    g_favicon_locked = (g_lock_depth != 0);
}

// DoFetch's locals at the publish point. The address carries what must never
// reach a log line: credentials, a path, a query and a fragment.
constexpr char kPageUrl[] = "http://user:pw@example.test/reset/tok-1?code=tok-2#tok-3";

// What the network half of DoFetch found out about the response.
struct Fetched
{
    const char* url = kPageUrl;
    u16 code = 200;
    bool truncated = false;
    bool decoded = true;
    u32 fetch_cap = kHtmlFetchCap;
};

void PublishFetched(u32 epoch, u8* raw, u32 got, const Fetched& in = Fetched{})
{
    const char* url = in.url;
    char final_url[kUrlCap] = "";
    char content_type[8] = "";
    char content_disp[8] = "";
    const u16 code = in.code;
    const bool truncated = in.truncated;
    const bool decoded = in.decoded;
    const u32 fetch_cap = in.fetch_cap;
    const bool redirected = false;
    const bool has_spki = false;
    const SpkiPin leaf_spki{};
    const bool is_history_replay = false;
    const u32 active_tab_id = kTab;
#include "browser_fetch_publish_span.inc"
}

void DoFetch(const char*)
{
    g_worker_events.push_back(g_worker_token ? "fetch:token-held" : "fetch:token-free");
}
void ReleaseFetchInFlight()
{
    g_worker_token = false;
    g_worker_events.push_back("release");
}
#include "browser_fetch_worker.inc"

constexpr char kPage[] = "<html><head><title>t</title></head><body><p class=\"a\">alpha &amp; beta gamma "
                         "delta epsilon zeta eta theta</p><!--c--><script>var x = 1;</script></body></html>";
constexpr u32 kPageLen = static_cast<u32>(sizeof(kPage) - 1u);

u8* ResetWorld()
{
    g_state = BrowserState{};
    g_pages.Clear();
    g_source_alloc_fails = false;
    g_log.clear();
    g_state.fetch_in_flight = true; // StartFetch took the token
    g_lock_depth = 0;
    g_lock_errors = 0;
    g_raw_frees = 0;
    g_render_calls = 0;
    g_render_ptr = nullptr;
    g_render_bytes.clear();
    g_render_fails = false;
    g_logout_during_render = false;
    g_status_writes = 0;
    g_status.clear();
    g_tab_saves = 0;
    g_favicon_calls = 0;
    g_should_download = false;
    g_queue_accepts = false;
    g_queue_calls = 0;
    g_queue_ptr = nullptr;
    g_queue_len = 0;
    g_notice[0] = '\0';
    g_session_epoch = 5;
    g_raw = static_cast<u8*>(std::malloc(kPageLen)); // exact size, no NUL
    std::memcpy(g_raw, kPage, kPageLen);
    return g_raw;
}

bool TabHasSource()
{
    const PageSource* page = g_pages.Find(kTab);
    return page != nullptr && page->bytes != nullptr;
}

void ExpectBalancedAndFreedOnce()
{
    EXPECT_EQ(g_lock_errors, 0);
    EXPECT_EQ(g_lock_depth, 0);
    EXPECT_EQ(g_raw_frees, 1);
}

void TestRenderedBufferIsOwnedAndLockedWhileRendered()
{
    u8* raw = ResetWorld();
    PublishFetched(5u, raw, kPageLen);
    EXPECT_EQ(g_render_calls, 1);
    EXPECT_TRUE(g_render_locked);
    EXPECT_TRUE(g_render_token_held);
    EXPECT_TRUE(g_render_buffer_live);
    // The worker's private response buffer; never one another task can rewrite.
    EXPECT_TRUE(g_render_ptr == reinterpret_cast<const char*>(raw));
    EXPECT_TRUE(g_render_bytes == std::string(kPage, kPageLen));
    // The tab's record keeps the address and a copy of its own of all the bytes.
    const PageSource* page = g_pages.Find(kTab);
    EXPECT_TRUE(page != nullptr && page->bytes != nullptr);
    if (page != nullptr && page->bytes != nullptr)
    {
        EXPECT_TRUE(std::string(page->url) == kPageUrl);
        EXPECT_TRUE(page->bytes != reinterpret_cast<const char*>(raw));
        EXPECT_TRUE(std::string(page->bytes, page->len) == std::string(kPage, kPageLen));
        EXPECT_EQ(page->truncatedKib, 0u);
    }
    EXPECT_TRUE(g_log.empty());
    // The token is the worker's to release, not the publish block's.
    EXPECT_TRUE(g_state.fetch_in_flight);
    EXPECT_EQ(g_favicon_calls, 1);
    EXPECT_FALSE(g_favicon_locked); // network I/O
    ExpectBalancedAndFreedOnce();
}

void TestTruncatedSourceSaysSo()
{
    u8* raw = ResetWorld();
    PublishFetched(5u, raw, kPageLen, Fetched{.truncated = true});
    const PageSource* page = g_pages.Find(kTab);
    EXPECT_TRUE(page != nullptr);
    if (page != nullptr)
        EXPECT_EQ(page->truncatedKib, 384u);
    ExpectBalancedAndFreedOnce();
}

// No memory for the tab's copy: the page still shows, and the log names the
// site only.
void TestNoMemoryForSourceStillRenders()
{
    u8* raw = ResetWorld();
    g_source_alloc_fails = true;
    PublishFetched(5u, raw, kPageLen);
    EXPECT_EQ(g_render_calls, 1);
    EXPECT_FALSE(TabHasSource());
    EXPECT_TRUE(g_log == "no memory to keep the page source site=http://example.test\n");
    ExpectBalancedAndFreedOnce();
}

void TestStaleEpochRendersNothing()
{
    u8* raw = ResetWorld();
    PublishFetched(4u, raw, kPageLen); // a logout landed during the fetch
    EXPECT_EQ(g_render_calls, 0);
    EXPECT_TRUE(g_pages.Find(kTab) == nullptr);
    EXPECT_EQ(g_state.status_code, 0);
    EXPECT_EQ(g_status_writes, 0);
    EXPECT_EQ(g_tab_saves, 0);
    EXPECT_EQ(g_favicon_calls, 0);
    ExpectBalancedAndFreedOnce();
}

void TestStopClickRendersNothing()
{
    u8* raw = ResetWorld();
    g_state.stop_requested = true;
    PublishFetched(5u, raw, kPageLen);
    EXPECT_EQ(g_render_calls, 0);
    EXPECT_FALSE(TabHasSource());
    EXPECT_TRUE(g_status == "Stopped");
    EXPECT_EQ(g_favicon_calls, 0);
    ExpectBalancedAndFreedOnce();
}

void TestLogoutDuringRenderPublishesNothingMore()
{
    u8* raw = ResetWorld();
    g_logout_during_render = true;
    g_render_fails = true; // would otherwise write a status line
    PublishFetched(5u, raw, kPageLen);
    EXPECT_EQ(g_render_calls, 1);
    EXPECT_EQ(g_status_writes, 0);
    EXPECT_EQ(g_tab_saves, 0);
    EXPECT_EQ(g_favicon_calls, 0);
    ExpectBalancedAndFreedOnce();
}

void TestRenderFailureReportsAndFrees()
{
    u8* raw = ResetWorld();
    g_render_fails = true;
    PublishFetched(5u, raw, kPageLen);
    EXPECT_TRUE(g_state.last_fetch_failed);
    EXPECT_TRUE(g_status == "Page too complex or large to render");
    EXPECT_TRUE(g_log == "RenderPage produced no display list site=http://example.test\n");
    EXPECT_EQ(g_favicon_calls, 0);
    ExpectBalancedAndFreedOnce();

    raw = ResetWorld();
    g_render_fails = true;
    PublishFetched(5u, raw, kPageLen, Fetched{.url = "http://example.test:8080/cb?token=secret"});
    EXPECT_TRUE(g_log == "RenderPage produced no display list site=http://example.test:8080\n");
    ExpectBalancedAndFreedOnce();
}

// A body that is neither the page nor the file asked for is refused in words,
// on the failure page (the only place the status text is drawn), and nothing
// is rendered, saved or kept from it.
void TestRefusedBodySaysWhy()
{
    struct Case
    {
        bool download;
        Fetched in;
        const char* status;
    };
    const Case cases[] = {
        {true, Fetched{.code = 404}, "download skipped (non-2xx response)"},
        {false, Fetched{.decoded = false}, "Unsupported or damaged compressed page"},
        {true, Fetched{.decoded = false}, "Unsupported or damaged compressed page"},
        {true, Fetched{.truncated = true}, "Download too large (limit 384 KiB)"},
        {true, Fetched{.truncated = true, .fetch_cap = 64u * 1024u}, "Download too large (limit 64 KiB)"},
    };
    for (const Case& c : cases)
    {
        u8* raw = ResetWorld();
        g_should_download = c.download;
        PublishFetched(5u, raw, kPageLen, c.in);
        EXPECT_STREQ(g_status.c_str(), c.status);
        EXPECT_TRUE(g_state.last_fetch_failed);
        EXPECT_EQ(g_render_calls, 0);
        EXPECT_FALSE(TabHasSource());
        EXPECT_EQ(g_queue_calls, 0);
        EXPECT_EQ(g_favicon_calls, 0);
        ExpectBalancedAndFreedOnce();
    }
}

// The confirm prompt owns the buffer once it is open; if it did not open, the
// worker still has to free it.
void TestDownloadBufferHasOneOwner()
{
    for (const bool accepted : {true, false})
    {
        u8* raw = ResetWorld();
        g_should_download = true;
        g_queue_accepts = accepted;
        PublishFetched(5u, raw, kPageLen);
        EXPECT_EQ(g_queue_calls, 1);
        EXPECT_TRUE(g_queue_ptr == raw);
        EXPECT_EQ(g_queue_len, kPageLen);
        EXPECT_EQ(g_state.last_fetch_failed, !accepted);
        // The failure page gives the reason too, not the load's last status.
        EXPECT_STREQ(g_status.c_str(), accepted ? "" : "download refused: admin required");
        EXPECT_EQ(g_render_calls, 0);
        EXPECT_EQ(g_lock_errors, 0);
        EXPECT_EQ(g_lock_depth, 0);
        EXPECT_EQ(g_raw_frees, accepted ? 0 : 1);
        if (accepted)
            std::free(raw);
    }
}

void TestWorkerReleasesTokenAfterFetch()
{
    g_worker_events.clear();
    g_worker_token = true;
    char url[] = "http://example.test/";
    FetchWorker(url);
    const std::vector<std::string> want = {"fetch:token-held", "release", "exit"};
    EXPECT_TRUE(g_worker_events == want);
}

// Every string in the DOM, so ASan sees any pointer left into the input.
void WalkDom(const duetos::web::Node* n, std::string& out)
{
    for (; n != nullptr; n = n->nextSibling)
    {
        if (n->tag != nullptr)
            out += n->tag;
        if (n->text != nullptr)
            out += n->text;
        for (const duetos::web::Attr* a = n->attrs; a != nullptr; a = a->next)
        {
            if (a->name != nullptr)
                out += a->name;
            if (a->value != nullptr)
                out += a->value;
        }
        WalkDom(n->firstChild, out);
        if (n->templateContent != nullptr)
            WalkDom(n->templateContent, out);
    }
}

void TestDomOutlivesResponseBuffer()
{
    static u8 arena_buf[64 * 1024];
    duetos::web::Arena arena(arena_buf, sizeof(arena_buf));
    char* html = static_cast<char*>(std::malloc(kPageLen));
    std::memcpy(html, kPage, kPageLen);
    const duetos::web::Node* doc = duetos::web::ParseHtml(html, kPageLen, arena);
    std::free(html); // what DoFetch does with raw after RenderPage
    EXPECT_TRUE(doc != nullptr);
    if (doc == nullptr)
        return;
    std::string text;
    WalkDom(doc, text);
    EXPECT_TRUE(text.find("alpha & beta") != std::string::npos);
    EXPECT_TRUE(text.find("classa") != std::string::npos);
    EXPECT_TRUE(text.find("var x = 1;") != std::string::npos);
}

} // namespace
} // namespace duetos::apps::browser

int main()
{
    using namespace duetos::apps::browser;
    TestRenderedBufferIsOwnedAndLockedWhileRendered();
    TestTruncatedSourceSaysSo();
    TestNoMemoryForSourceStillRenders();
    TestStaleEpochRendersNothing();
    TestStopClickRendersNothing();
    TestLogoutDuringRenderPublishesNothingMore();
    TestRenderFailureReportsAndFrees();
    TestRefusedBodySaysWhy();
    TestDownloadBufferHasOneOwner();
    TestWorkerReleasesTokenAfterFetch();
    TestDomOutlivesResponseBuffer();
    g_pages.Clear(); // LeakSanitizer: the store has no destructor
    return duetos_host_test::finish_main("browser_fetch_publish");
}
