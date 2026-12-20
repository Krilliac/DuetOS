// Hosted test: elevation-prompt origin formatting and the per-pid prompt
// cooldown table (kernel/security/broker_origin.h, broker_cooldown.h;
// opus-sec-authz:6).
#include "security/broker_cooldown.h"
#include "security/broker_origin.h"

#include <cstdio>
#include <cstring>

using duetos::security::BrokerFormatOrigin;
using duetos::security::kBrokerPromptCooldownNs;
using duetos::security::PromptCooldownTable;

static int g_fail = 0;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                                          \
            ++g_fail;                                                                                                  \
        }                                                                                                              \
    } while (0)

int main()
{
    char buf[32];
    BrokerFormatOrigin(buf, sizeof(buf), 42, "debugger.exe");
    CHECK(std::strcmp(buf, "pid 42: debugger.exe") == 0);

    BrokerFormatOrigin(buf, sizeof(buf), 18446744073709551615ull, "a-very-long-image-name-that-overflows.exe");
    CHECK(std::strncmp(buf, "pid 18446744073709551615: ", 26) == 0);
    CHECK(std::strlen(buf) == sizeof(buf) - 1);

    BrokerFormatOrigin(buf, sizeof(buf), 7, nullptr);
    CHECK(std::strcmp(buf, "pid 7: (unnamed)") == 0);
    BrokerFormatOrigin(buf, sizeof(buf), 7, "");
    CHECK(std::strcmp(buf, "pid 7: (unnamed)") == 0);

    BrokerFormatOrigin(buf, sizeof(buf), 3, "a\x1b[2Jb\n");
    CHECK(std::strcmp(buf, "pid 3: a?[2Jb?") == 0);

    char one[1] = {'x'};
    BrokerFormatOrigin(one, sizeof(one), 1, "x");
    CHECK(one[0] == '\0');
    BrokerFormatOrigin(nullptr, 0, 1, "x"); // must not crash

    // Cooldown table.
    PromptCooldownTable t{};
    const unsigned long long now = 1000;
    CHECK(!t.CoolingDown(5, now));
    t.Arm(5, now, kBrokerPromptCooldownNs);
    CHECK(t.CoolingDown(5, now + 1));
    CHECK(!t.CoolingDown(6, now + 1));                          // other pids unaffected
    CHECK(t.CoolingDown(5, now + kBrokerPromptCooldownNs - 1)); // still cooling just before expiry
    CHECK(!t.CoolingDown(5, now + kBrokerPromptCooldownNs));    // expires; row freed
    CHECK(!t.CoolingDown(5, now + 1));
    // Eviction: nine pids with ascending deadlines; the soonest-to-expire row goes.
    PromptCooldownTable e{};
    for (unsigned long long p = 1; p <= 8; ++p)
        e.Arm(p, now + p, kBrokerPromptCooldownNs);
    e.Arm(9, now + 100, kBrokerPromptCooldownNs);
    CHECK(e.CoolingDown(9, now + 101));
    CHECK(!e.CoolingDown(1, now + 101)); // evicted (earliest deadline)
    CHECK(e.CoolingDown(8, now + 101));

    if (g_fail == 0)
        std::printf("test_broker_origin: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
