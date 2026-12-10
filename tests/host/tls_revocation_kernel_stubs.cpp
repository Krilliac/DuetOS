// tests/host/tls_revocation_kernel_stubs.cpp
//
// Host definitions for kernel symbols referenced by the TUs that
// test_tls_revocation compiles WITHOUT the fuzz host_shim include path
// (kernel/util/datetime.cpp needs the real util/result.h, whose Err carries a
// source location the shim's Result lacks). Compiled with the kernel include
// path only, next to datetime.cpp; the shim-built TUs get their inline Panic
// from tests/fuzz/host_shim/core/panic.h instead.

#include "core/panic.h"

#include <cstdio>
#include <cstdlib>

namespace duetos::core
{

[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem != nullptr ? subsystem : "?", message != nullptr ? message : "?");
    std::abort();
}

[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "PANIC %s: %s (0x%llx)\n", subsystem != nullptr ? subsystem : "?",
                 message != nullptr ? message : "?", static_cast<unsigned long long>(value));
    std::abort();
}

} // namespace duetos::core
