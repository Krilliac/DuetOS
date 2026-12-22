// An AML evaluation runs firmware bytecode on a kernel stack of 128 KiB. The
// depth of its calls and operands comes from the firmware, so the evaluator
// has to stop by stack use, whatever the bytecode asks for. This test measures
// the stack at the deepest of a long chain of method calls.

#include "host_test_helper.h"

#include "aml_eval_host_stubs.h"

#include <cstdio>
#include <string>

using namespace duetos;
using namespace duetos::aml_test;
using acpi::AmlValue;

// Locals must live on the real stack for the measurement, as in the kernel.
extern "C" const char* __asan_default_options()
{
    return "detect_stack_use_after_return=0";
}

namespace
{

std::string ChainName(int i)
{
    char b[16];
    std::snprintf(b, sizeof(b), "M%03d", i);
    return b;
}

// M000 .. M<n-1>: each returns the next one's value plus 1; the last returns 1.
void BuildChain(int n)
{
    g_objects.clear();
    for (int i = 0; i < n; ++i)
    {
        const Bytes value = i + 1 < n ? Cat({{0x72}, Seg(ChainName(i + 1).c_str()), Int(1), {0x00}}) : Int(1);
        AddMethod(("\\_SB_." + ChainName(i)).c_str(), 0, Return(value));
    }
}

u64 StackUsedBy(const char* path, AmlValue* out, bool* ok)
{
    g_lowest_stack = ~0ull;
    g_method_calls = 0;
    const u64 top = reinterpret_cast<u64>(__builtin_frame_address(0));
    *ok = acpi::AmlEvaluate(path, nullptr, 0, out).has_value();
    return g_method_calls != 0 ? top - g_lowest_stack : 0;
}

void TestDeepCallsStopBeforeTheStackEnds()
{
    BuildChain(12);
    AmlValue out{};
    bool ok = false;
    const u64 used = StackUsedBy("\\_SB_.M000", &out, &ok);
    std::printf("12 nested calls: %llu bytes, %u started, ok=%d\n", static_cast<unsigned long long>(used),
                g_method_calls, ok ? 1 : 0);
    EXPECT_TRUE(g_method_calls > 0u);
    EXPECT_TRUE(used < 128u * 1024u);
    EXPECT_TRUE(!ok || out.integer == 12u); // a value, or a clean failure; never a wrong value
}

void TestOrdinaryNestingStillRuns()
{
    BuildChain(3);
    AmlValue out{};
    bool ok = false;
    const u64 used = StackUsedBy("\\_SB_.M000", &out, &ok);
    std::printf("3 nested calls: %llu bytes\n", static_cast<unsigned long long>(used));
    EXPECT_TRUE(ok);
    EXPECT_EQ(out.integer, 3u);
    EXPECT_EQ(g_method_calls, 3u);
}

} // namespace

int main()
{
    TestDeepCallsStopBeforeTheStackEnds();
    TestOrdinaryNestingStillRuns();
    return ::duetos_host_test::finish_main("test_aml_eval_stack");
}
