// Review W2 (cycle 2): browser image loading must not hold the navigation
// token, stale image results must be cancelled by navigation, the fetch
// worker must publish RenderPage's page state under CompositorLock, and the
// toolbar's Reload / stop-X button must do what it shows.
//
// kernel/apps/browser.cpp is a freestanding kernel TU (scheduler, compositor,
// network stack) that no host test links, so this is a source contract over
// the functions that own each invariant. Each check names the hazard it pins.

#include "host_test_helper.h"

#include <fstream>
#include <sstream>
#include <string>

namespace
{

std::string ReadRepoSource(const char* rel)
{
    std::ifstream in(std::string(DUETOS_SOURCE_DIR) + "/" + rel, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Body (from the opening brace to its match) of the first definition whose
// signature line is exactly `signature` at column 0. Empty if not found.
std::string FunctionBody(const std::string& src, const std::string& signature)
{
    const std::string needle = "\n" + signature + "\n{";
    const std::size_t at = src.find(needle);
    if (at == std::string::npos)
        return {};
    const std::size_t open = at + needle.size() - 1;
    int depth = 0;
    for (std::size_t i = open; i < src.size(); ++i)
    {
        if (src[i] == '{')
            ++depth;
        else if (src[i] == '}' && --depth == 0)
            return src.substr(open, i - open + 1);
    }
    return {};
}

bool Has(const std::string& body, const char* s)
{
    return body.find(s) != std::string::npos;
}

std::size_t Count(const std::string& body, const char* s)
{
    std::size_t n = 0;
    for (std::size_t at = body.find(s); at != std::string::npos; at = body.find(s, at + 1))
        ++n;
    return n;
}

// True when the first `call` in `body` sits inside a CompositorLock() ..
// CompositorUnlock() pair (the nearest lock before it is newer than the
// nearest unlock before it, and an unlock follows it).
bool CallIsUnderCompositorLock(const std::string& body, const char* call)
{
    const std::size_t at = body.find(call);
    if (at == std::string::npos)
        return false;
    const std::string before = body.substr(0, at);
    const std::size_t lock = before.rfind("CompositorLock()");
    const std::size_t unlock = before.rfind("CompositorUnlock()");
    if (lock == std::string::npos)
        return false;
    if (unlock != std::string::npos && unlock > lock)
        return false;
    return body.find("CompositorUnlock()", at) != std::string::npos;
}

void TestImageWorkerHasItsOwnToken(const std::string& src)
{
    const std::string kick = FunctionBody(src, "void KickImageFetch()");
    EXPECT_FALSE(kick.empty());
    // The image batch must not take the navigation token: doing so blocked
    // StartFetch / link / bookmark / history / tab clicks for a whole batch.
    EXPECT_FALSE(Has(kick, "fetch_in_flight = true"));
    EXPECT_TRUE(Has(kick, "g_img_in_flight = true"));
    // The batch remembers the generation it was cut at, for cancellation.
    EXPECT_TRUE(Has(kick, "g_img_job_gen = g_img_gen"));

    const std::string worker = FunctionBody(src, "void ImageFetchWorker(void* /*arg*/)");
    EXPECT_FALSE(worker.empty());
    EXPECT_FALSE(Has(worker, "ReleaseFetchInFlight"));
    EXPECT_TRUE(Has(worker, "g_img_in_flight = false"));
    EXPECT_TRUE(CallIsUnderCompositorLock(worker, "g_img_in_flight = false"));
    // Decoding happens with no lock held, so it must not bump the shared
    // arena that RenderPage resets: a private arena is used instead.
    EXPECT_TRUE(Has(worker, "DecodeImage(url, decode_arena)"));
    EXPECT_FALSE(Has(worker, "DecodeImage(url)"));
    // Generation re-checked under the lock before the fetch AND before the
    // publish, so a navigation in between discards the stale result.
    EXPECT_EQ(Count(worker, "ImageJobCheckLocked(url)"), 2u);
    EXPECT_TRUE(CallIsUnderCompositorLock(worker, "++g_images.count"));

    const std::string check = FunctionBody(src, "ImageJobVerdict ImageJobCheckLocked(const char* url)");
    EXPECT_TRUE(Has(check, "g_img_job_gen != g_img_gen"));
}

void TestNavigationCancelsImages(const std::string& src)
{
    const std::string cancel = FunctionBody(src, "void ImageFetchCancelLocked()");
    EXPECT_TRUE(Has(cancel, "++g_img_gen"));
    EXPECT_TRUE(Has(cancel, "g_img_queue.count = 0"));

    const std::string start = FunctionBody(src, "void StartFetch(const char* url)");
    EXPECT_FALSE(start.empty());
    const std::size_t cancel_at = start.find("ImageFetchCancelLocked()");
    const std::size_t token_at = start.find("g_state.fetch_in_flight = true");
    EXPECT_TRUE(cancel_at != std::string::npos);
    EXPECT_TRUE(token_at != std::string::npos);
    EXPECT_TRUE(cancel_at < token_at);
}

void TestRenderPagePublishedUnderLock(const std::string& src)
{
    const std::string fetch = FunctionBody(src, "void DoFetch(const char* url)");
    EXPECT_FALSE(fetch.empty());
    // RenderPage rewrites g_state's page fields and the image cache, which
    // the painter and the click / timer paths read under CompositorLock.
    EXPECT_TRUE(CallIsUnderCompositorLock(fetch, "RenderPage("));
    // ... and nothing inside that lock may block on the network.
    EXPECT_TRUE(Has(fetch, "RenderPage(g_state.body, g_state.body_len, effective_url, vw, ImagePrewarm::Queue)"));
}

void TestReloadStopX(const std::string& src)
{
    const std::string click = FunctionBody(src, "void ClickReload()");
    EXPECT_FALSE(click.empty());
    // The stop X drawn while a navigation is in flight must stop it, not
    // fall through to Reload() (which ignores the click while in flight).
    EXPECT_TRUE(Has(click, "g_state.stop_requested = true"));
    const std::string fetch = FunctionBody(src, "void DoFetch(const char* url)");
    EXPECT_TRUE(Has(fetch, "NavStopRequested()"));
    EXPECT_TRUE(CallIsUnderCompositorLock(fetch, "const bool stopped = g_state.stop_requested;"));
    const std::string start = FunctionBody(src, "void StartFetch(const char* url)");
    EXPECT_TRUE(Has(start, "g_state.stop_requested = false"));
    // The button is not drawn as live when there is nothing to reload.
    EXPECT_FALSE(Has(src, "((i == 1) ? canFwd : true)"));
    EXPECT_TRUE(Has(src, "const bool canReload = g_state.fetch_in_flight || g_state.history_idx != 0;"));
}

} // namespace

int main()
{
    const std::string src = ReadRepoSource("kernel/apps/browser.cpp");
    EXPECT_TRUE(src.size() > 100000u);
    TestImageWorkerHasItsOwnToken(src);
    TestNavigationCancelsImages(src);
    TestRenderPagePublishedUnderLock(src);
    TestReloadStopX(src);
    return duetos_host_test::finish_main("browser_image_fetch_token");
}
