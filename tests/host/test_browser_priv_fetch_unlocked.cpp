// Brokered fetch (window.duetos.net.fetch) must never do network I/O under
// CompositorLock. The net.fetch native runs inside page JS, and every JS entry
// (page-load <script> inside RenderPage, click / key handlers, JS timers) runs
// under CompositorLock, so the browser's executor (PrivFetchExec) used to hold
// the compositor -- and with it every window's input and paint -- across a
// DNS + TCP + TLS + HTTP round trip.
//
// The JS engine has no Promise, so the call stays synchronous: PrivFetchExec
// parks the page on the fetch_in_flight token, drops CompositorLock for the
// transport, re-takes it and re-validates the arm epoch / tab / JS context
// before the response may reach the page.
//
// kernel/apps/browser.cpp is a freestanding kernel TU (scheduler, compositor,
// network stack) that no host test links, and the native that calls the
// executor (kernel/web/priv_binding.cpp) is not in any host build either, so
// this is a source contract over the functions that own each invariant. Each
// check names the hazard it pins.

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

// Offset of `s` in `body`, or npos.
std::size_t At(const std::string& body, const char* s)
{
    return body.find(s);
}

// True when a < b and both were found.
bool Before(std::size_t a, std::size_t b)
{
    return a != std::string::npos && b != std::string::npos && a < b;
}

const char* const kExecSig =
    "bool PrivFetchExec(const duetos::web::priv::FetchReq& req, duetos::web::priv::FetchRes* out, void* /*ctx*/)";
const char* const kTransportSig =
    "bool PrivFetchTransport(const duetos::web::priv::FetchReq& req, bool https, const char* host, u16 port,";

// The transport helper's signature wraps; match its first line only.
std::string TransportBody(const std::string& src)
{
    const std::size_t at = src.find(std::string("\n") + kTransportSig);
    if (at == std::string::npos)
        return {};
    const std::size_t open = src.find("\n{", at);
    if (open == std::string::npos)
        return {};
    int depth = 0;
    for (std::size_t i = open + 1; i < src.size(); ++i)
    {
        if (src[i] == '{')
            ++depth;
        else if (src[i] == '}' && --depth == 0)
            return src.substr(open + 1, i - open);
    }
    return {};
}

// Hazard: the brokered fetch's DNS/TCP/TLS/HTTP ran with CompositorLock held.
void TestNetworkIoRunsUnlocked(const std::string& src)
{
    const std::string exec = FunctionBody(src, kExecSig);
    EXPECT_TRUE(!exec.empty());
    // No network primitive is called directly by the (locked) executor body.
    EXPECT_FALSE(Has(exec, "OpenTransport("));
    EXPECT_FALSE(Has(exec, "HttpRequest("));
    EXPECT_FALSE(Has(exec, "CloseTransport("));
    // Unlock -> transport -> re-lock, in that order.
    const std::size_t unlock = At(exec, "CompositorUnlock()");
    const std::size_t io = At(exec, "PrivFetchTransport(");
    const std::size_t relock = At(exec, "CompositorLock()");
    EXPECT_TRUE(Before(unlock, io));
    EXPECT_TRUE(Before(io, relock));
    // The page is parked before the lock is dropped and re-validated after it
    // is re-taken.
    EXPECT_TRUE(Before(At(exec, "PrivFetchParkLocked()"), unlock));
    EXPECT_TRUE(Before(relock, At(exec, "PrivFetchUnparkLocked(")));

    // All the network I/O lives in the helper, which never touches the lock.
    const std::string io_body = TransportBody(src);
    EXPECT_TRUE(!io_body.empty());
    EXPECT_TRUE(Has(io_body, "OpenTransport("));
    EXPECT_TRUE(Has(io_body, "HttpRequest("));
    EXPECT_TRUE(Has(io_body, "CloseTransport("));
    EXPECT_FALSE(Has(io_body, "CompositorLock()"));
    EXPECT_FALSE(Has(io_body, "CompositorUnlock()"));
    EXPECT_FALSE(Has(io_body, "g_state"));
}

// Hazard: while unlocked, another thread runs JS on (or destroys) the context
// the suspended script is executing in. The park takes the fetch_in_flight
// token that every page-touching path is gated on, and only releases it when
// it took it (a page-load script runs inside a navigation that owns it).
void TestParkHoldsTheNavigationToken(const std::string& src)
{
    const std::string park = FunctionBody(src, "PrivFetchPark PrivFetchParkLocked()");
    EXPECT_TRUE(Has(park, "p.took_token = !g_state.fetch_in_flight;"));
    EXPECT_TRUE(Has(park, "g_state.fetch_in_flight = true;"));
    const std::string unpark = FunctionBody(src, "bool PrivFetchUnparkLocked(const PrivFetchPark& p)");
    EXPECT_TRUE(Has(unpark, "if (p.took_token)"));
    EXPECT_TRUE(Has(unpark, "g_state.fetch_in_flight = false;"));

    // The gates the park relies on.
    const std::string tick = FunctionBody(src, "bool BrowserTick(duetos::u64 now_ms)");
    EXPECT_TRUE(Before(At(tick, "if (g_state.fetch_in_flight)"), At(tick, "JsDomContextRunTimers(")));
    const std::string mouse =
        FunctionBody(src, "void BrowserMouseInput(duetos::u32 cx, duetos::u32 cy, duetos::u8 button_mask)");
    EXPECT_TRUE(Before(At(mouse, "!g_state.fetch_in_flight"), At(mouse, "JsDomContextDispatchClick(")));
    EXPECT_TRUE(Has(FunctionBody(src, "void StartFetch(const char* url)"), "if (g_state.fetch_in_flight)"));
    EXPECT_TRUE(Has(FunctionBody(src, "void BrowserCloseTab()"), "g_state.fetch_in_flight"));
    EXPECT_TRUE(Has(FunctionBody(src, "void BrowserNewTab()"), "g_state.fetch_in_flight"));
    EXPECT_TRUE(Has(FunctionBody(src, "void BrowserCycleTab(bool reverse)"), "g_state.fetch_in_flight"));
    // Arming installs window.duetos on the live context: never while parked.
    // The only user arm path is the confirm click in BrowserMouseInput; the
    // condition guarding its PrivArm() call must include both the affordance
    // re-check and !fetch_in_flight (other clauses, e.g. the dialog's
    // describe/entry checks, may sit alongside them).
    const std::size_t armCall = At(mouse, "PrivArm();");
    EXPECT_TRUE(armCall != std::string::npos);
    const std::size_t armIf = (armCall == std::string::npos) ? std::string::npos : mouse.rfind("if (", armCall);
    EXPECT_TRUE(armIf != std::string::npos);
    const std::string armCond = (armIf == std::string::npos) ? std::string() : mouse.substr(armIf, armCall - armIf);
    EXPECT_TRUE(Has(armCond, "PrivArmAffordanceVisible()"));
    EXPECT_TRUE(Has(armCond, "!g_state.fetch_in_flight"));
    EXPECT_TRUE(At(mouse.substr(armCall == std::string::npos ? 0 : armCall + 1), "PrivArm();") == std::string::npos);
}

// Hazard: a kill switch (or any arm-state / tab / context change) lands while
// unlocked and the response still reaches the page.
void TestRevalidatedAfterRelock(const std::string& src)
{
    const std::string unpark = FunctionBody(src, "bool PrivFetchUnparkLocked(const PrivFetchPark& p)");
    EXPECT_TRUE(Has(unpark, "p.epoch == g_priv_epoch"));
    EXPECT_TRUE(Has(unpark, "g_priv.IsArmed()"));
    EXPECT_TRUE(Has(unpark, "p.tab_id == ActiveTabHandleId()"));
    EXPECT_TRUE(Has(unpark, "p.page_ctx == g_state.page_ctx"));
    EXPECT_TRUE(Has(unpark, "p.active_ctx == duetos::web::JsDomContextActive()"));

    const std::string exec = FunctionBody(src, kExecSig);
    const std::size_t check = At(exec, "if (!PrivFetchUnparkLocked(park))");
    EXPECT_TRUE(check != std::string::npos);
    const std::string failed = exec.substr(check == std::string::npos ? 0 : check);
    EXPECT_TRUE(Before(At(failed, "VolatileZero(out->body"), At(failed, "return false;")));
    EXPECT_TRUE(Has(failed, "out->bodyLen = 0;"));

    // Every arm-state change bumps the epoch.
    EXPECT_TRUE(Has(FunctionBody(src, "void PrivArm()"), "++g_priv_epoch;"));
    EXPECT_TRUE(Has(FunctionBody(src, "void PrivDisarm()"), "++g_priv_epoch;"));
    EXPECT_TRUE(Has(FunctionBody(src, "void StartFetch(const char* url)"), "++g_priv_epoch;"));
}

// Hazard: the kill switch's sandboxed re-render is silently dropped because
// Reload() refuses while fetch_in_flight is owned (now also by a parked fetch).
void TestKillSwitchReloadDeferred(const std::string& src)
{
    const std::string disarm = FunctionBody(src, "void PrivDisarm()");
    EXPECT_TRUE(Has(disarm, "g_priv_reload_pending = true;"));
    const std::string tick = FunctionBody(src, "bool BrowserTick(duetos::u64 now_ms)");
    const std::size_t gate = At(tick, "if (g_state.fetch_in_flight)");
    const std::size_t pending = At(tick, "if (g_priv_reload_pending)");
    EXPECT_TRUE(Before(gate, pending));
    EXPECT_TRUE(Before(pending, At(tick, "Reload();")));
}

} // namespace

int main()
{
    const std::string src = ReadRepoSource("kernel/apps/browser.cpp");
    EXPECT_TRUE(!src.empty());
    TestNetworkIoRunsUnlocked(src);
    TestParkHoldsTheNavigationToken(src);
    TestRevalidatedAfterRelock(src);
    TestKillSwitchReloadDeferred(src);
    return duetos_host_test::finish_main("browser_priv_fetch_unlocked");
}
