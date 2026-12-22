// Two browser workers (the page and its images) open their first HTTPS
// connection at the same time (audit browser-8). When the shipped
// InstallTlsVerifierOnce returns, a certificate verifier must be installed:
// without one the handshake that follows refuses every peer. Run under tsan
// too: the first case is the race itself.
#include "host_test_helper.h"

#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>

namespace
{
std::mutex g_verifyLock;
int (*g_verifyFn)() = nullptr;
std::atomic<bool> g_holdFirst{false};
std::atomic<bool> g_otherDone{false};
} // namespace

namespace net::tls
{
// As in net/tls_socket.cpp, under its lock; before that, the first worker can
// be made to lose the CPU.
void TlsSocketSetVerifier(int (*fn)(), void*)
{
    for (int i = 0; g_holdFirst.load() && !g_otherDone.load() && i < 2000; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    std::lock_guard<std::mutex> g(g_verifyLock);
    g_verifyFn = fn;
}
void TlsSocketSetInterruptCheck(int (*)()) {}
void TlsSocketSetIdleLimit(int (*)()) {}
void TlsRevocationInstallDefault() {}
} // namespace net::tls

namespace
{
int BrowserCertVerify()
{
    return 1;
}
int BrowserFetchInterrupted()
{
    return 0;
}
int BrowserFetchIdleTicks()
{
    return 0;
}

#include "browser_tls_install.inc"

bool HaveVerifier()
{
    std::lock_guard<std::mutex> g(g_verifyLock);
    return g_verifyFn != nullptr;
}

void TwoWorkers(bool holdFirst)
{
    g_otherDone = false;
    g_holdFirst = holdFirst;
    std::atomic<int> ready{0};
    std::atomic<bool> without{false};
    auto worker = [&](bool second)
    {
        ready.fetch_add(1, std::memory_order_relaxed);
        while (ready.load(std::memory_order_relaxed) < 2)
        {
        }
        if (second && holdFirst)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        // The second worker arrives while the first is still held.
        if (second)
            g_holdFirst = false;
        InstallTlsVerifierOnce();
        if (!HaveVerifier())
            without = true;
        if (second)
            g_otherDone = true;
    };
    std::thread first(worker, false);
    std::thread second(worker, true);
    first.join();
    second.join();
    EXPECT_FALSE(without.load());
    EXPECT_TRUE(HaveVerifier());
}
} // namespace

int main()
{
    TwoWorkers(true);  // the very first connections of this boot
    TwoWorkers(false); // and later ones
    return ::duetos_host_test::finish_main("browser_tls_install");
}
