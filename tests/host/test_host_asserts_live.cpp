// test_host_asserts_live.cpp - guard for tests/host/CMakeLists.txt's
// -UNDEBUG floor.
//
// Covers: tests/host/CMakeLists.txt (add_compile_options(-UNDEBUG)).
//
// Several host suites use bare assert() as their only check and return 0
// unconditionally (test_config_proposal, test_inferred_gap,
// test_net_protocol_state_smp, test_net_stack_restart). A Release /
// RelWithDebInfo / MinSizeRel configure appends -DNDEBUG, which would make
// them pass while checking nothing. This target is registered with NDEBUG
// explicitly defined; the directory-wide -UNDEBUG must override it.

#include <cassert>
#include <cstdio>

int main()
{
#ifdef NDEBUG
    std::printf("FAIL: host_asserts_live: NDEBUG reached the TU; assert() is a no-op in host tests "
                "(tests/host/CMakeLists.txt must add -UNDEBUG before any target)\n");
    return 1;
#else
    assert(sizeof(int) >= 2); // live assert: keeps <cassert> load-bearing
    std::printf("PASS: host_asserts_live\n");
    return 0;
#endif
}
