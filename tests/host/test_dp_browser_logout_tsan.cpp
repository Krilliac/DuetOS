// Deep Pass FIX-dp-apps-logout browser + concurrency TSan suite:
//   dual:s02:4+2: BrowserResetForLogout scrubs and clears g_downloads
//   db:s02:00:    logout disarms privileged authority and defers runtime teardown
//                 until fetch_in_flight unwinds
//   db:s02:01:    OnSetCookie uses atomic CookieSetFromHeaderIfEpoch; FetchUrl
//                 skips CookieJarSave() after session/jar change
//   db:s02:02,
//   gm:s02:01:    downloads require 2xx + confirmation + admin, save under
//                 DOWNLOAD subdir with no-clobber naming, reject reserved names,
//                 and never call Fat32DeleteAtPath
//   gm:s02:03:    AssistantWorker uses per-job query copy + epoch fence;
//                 real multithreaded TSan stress on AssistantRemoteQuery vs
//                 AssistantRemoteConfigure / AssistantRemoteTeardown

#include "apps/browser/assistant_backend.h"
#include "host_test_helper.h"
#include "security/persistence.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>

namespace
{
std::mutex g_spin_mtx;
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin_mtx.lock();
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin_mtx.unlock();
}
} // namespace duetos::sync

namespace duetos::security
{
bool PersistenceEncode(const u8*, u32, u32, const char*, u32, const PersistenceParams&, u8*, u32, u32*)
{
    return false;
}
bool PersistenceDecode(const u8*, u32, const char*, u32, u8*, u32, u32*, u32*)
{
    return false;
}
} // namespace duetos::security

namespace
{

std::string ReadSrc(const char* rel)
{
    std::ifstream in(std::string(DUETOS_SOURCE_DIR) + "/" + rel, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string FuncBody(const std::string& src, const std::string& sig)
{
    const std::string needle = "\n" + sig + "\n{";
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

bool Has(const std::string& s, const char* needle)
{
    return s.find(needle) != std::string::npos;
}

bool Before(const std::string& s, const char* a, const char* b)
{
    const std::size_t pa = s.find(a);
    const std::size_t pb = s.find(b);
    return pa != std::string::npos && pb != std::string::npos && pa < pb;
}

bool FakeTransport(const duetos::apps::browser::RemoteLlmRequest& req, char* respBuf, duetos::u32 respCap,
                   duetos::u32* respLen, duetos::u32* httpStatus, void*)
{
    if (req.url == nullptr || req.apiKey == nullptr || req.bodyJson == nullptr || respBuf == nullptr || respCap < 32u)
        return false;
    if (req.url[0] == '\0' || req.apiKeyLen == 0u)
        return false;
    static constexpr const char kReply[] = "{\"content\":\"hello\"}";
    const duetos::u32 n = static_cast<duetos::u32>(sizeof(kReply) - 1u);
    std::memcpy(respBuf, kReply, n);
    *respLen = n;
    *httpStatus = 200u;
    return true;
}

void TestAssistantRemoteConcurrencyTsan()
{
    using namespace duetos::apps::browser;
    AssistantSecretRecord rec{};
    std::strcpy(rec.apiKey, "sk-test-secret-key-0123456789");
    rec.apiKeyLen = static_cast<duetos::u32>(std::strlen(rec.apiKey));
    std::strcpy(rec.endpointUrl, "https://api.example.com/v1/chat");
    std::strcpy(rec.model, "test-model");

    std::atomic<bool> stop{false};
    std::thread mutator(
        [&]
        {
            for (int i = 0; i < 400; ++i)
            {
                (void)AssistantRemoteConfigure(rec, &FakeTransport, nullptr);
                AssistantRemoteTeardown();
            }
            stop.store(true, std::memory_order_release);
        });

    std::thread querier(
        [&]
        {
            char out[128] = {};
            while (!stop.load(std::memory_order_acquire))
            {
                (void)AssistantRemoteQuery("hello", out, sizeof(out));
            }
        });

    mutator.join();
    querier.join();
    AssistantRemoteTeardown();
    EXPECT_FALSE(AssistantRemoteIsConfigured());
}

void TestBrowserLogoutAndDownloadContracts()
{
    const std::string b = ReadSrc("kernel/apps/browser.cpp");
    const std::string reset = FuncBody(b, "void BrowserResetForLogout()");
    EXPECT_TRUE(!reset.empty());
    EXPECT_TRUE(Has(reset, "ScrubBytes(&g_downloads, sizeof(g_downloads));"));
    EXPECT_TRUE(Has(reset, "g_downloads.Clear();"));

    EXPECT_TRUE(Has(reset, "g_priv.Disarm();"));
    EXPECT_TRUE(Has(reset, "g_logout_teardown_pending = true;"));
    EXPECT_TRUE(Has(b, "CompleteDeferredLogoutTeardownLocked()"));
    const std::string release = FuncBody(b, "void ReleaseFetchInFlight()");
    const std::string tick = FuncBody(b, "bool BrowserTick(duetos::u64 now_ms)");
    EXPECT_TRUE(Has(release, "CompleteDeferredLogoutTeardownLocked()"));
    EXPECT_TRUE(Has(tick, "CompleteDeferredLogoutTeardownLocked()"));
    // Unpark must NOT destroy JS context before MNetFetch returns into MakeResult.
    const std::string unpark = FuncBody(b, "bool PrivFetchUnparkLocked(const PrivFetchPark& p)");
    EXPECT_FALSE(Has(unpark, "CompleteDeferredLogoutTeardownLocked()"));

    const std::string on_cookie = FuncBody(b, "void OnSetCookie(const char* header_value, void* ctx)");
    EXPECT_TRUE(Has(on_cookie, "CookieSetFromHeaderIfEpoch("));
    EXPECT_TRUE(Has(b, "CookieJarEpoch()"));
    const std::string cookies_cpp = ReadSrc("kernel/net/cookies.cpp");
    EXPECT_TRUE(Has(cookies_cpp, "CookieSetFromHeaderIfEpoch("));
    EXPECT_TRUE(Has(cookies_cpp, "++g_jar_epoch;"));

    const std::string save_as =
        FuncBody(b, "bool SaveDownloadAs(const u8* data, u32 len, const char* filename, const char* source_url)");
    EXPECT_TRUE(!save_as.empty());
    EXPECT_FALSE(Has(save_as, "Fat32DeleteAtPath("));
    EXPECT_TRUE(Has(save_as, "AuthLocalConsoleIsAdmin()"));
    EXPECT_TRUE(Has(b, "COOKIES.TXT"));
    EXPECT_TRUE(Has(b, "SESSION.CFG"));
    const std::string do_fetch = FuncBody(b, "void DoFetch(const char* url_arg)");
    EXPECT_TRUE(Has(do_fetch, "code >= 200u && code < 300u"));
    EXPECT_TRUE(Has(do_fetch, "QueueDownloadConfirm("));

    const std::string assist = FuncBody(b, "void AssistantWorker(void* arg_v)");
    EXPECT_TRUE(!assist.empty());
    EXPECT_TRUE(Has(assist, "FetchEpochCurrentLocked("));
    EXPECT_TRUE(Before(assist, "CompositorLock()", "StrCopyCap(g_state.assistant_reply"));
}

} // namespace

int main()
{
    TestAssistantRemoteConcurrencyTsan();
    TestBrowserLogoutAndDownloadContracts();
    return duetos_host_test::finish_main("dp_browser_logout_tsan");
}
