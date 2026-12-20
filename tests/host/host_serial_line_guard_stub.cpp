// Shared host-test stub for duetos::arch::SerialLineGuard
// (kernel/arch/x86_64/serial.h).
//
// Compiled once into the `host_serial_line_guard_stub` static library linked
// via `host_test_helper`, so a host test that compiles a kernel TU holding a
// SerialLineGuard scope (security/auth.cpp, drivers/gpu/gpu.cpp,
// drivers/storage/block.cpp, ...) resolves the guard without duplicating
// stubs. No host target compiles the real kernel/arch/x86_64/serial.cpp.
//
// The host tests are single-writer for serial output (each test's own
// SerialWrite stub appends to a buffer or drops the text), so the guard has
// nothing to serialise: the constructor and destructor are no-ops.
//
// Tests that define SerialLineGuard themselves keep working: this object
// lives in a static archive, so the linker only pulls it in when the
// constructor/destructor are still undefined after the test's own objects.
// Referencing both private members keeps Clang 22+
// `-Werror,-Wunused-private-field` clean without modifying serial.h.

#include "arch/x86_64/serial.h"

namespace duetos::arch
{

SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false)
{
    (void)m_flags;
    (void)m_owned;
}

SerialLineGuard::~SerialLineGuard()
{
    (void)m_flags;
    (void)m_owned;
}

} // namespace duetos::arch
