#pragma once

#include "util/types.h"

namespace duetos::core
{

/// Fill [user_buf, user_buf + len) of the current process with random bytes:
/// the shared body of getrandom(2) and SYS_RANDOM_BYTES.
///
/// The bytes are made with interrupts on, so the time the CPU runs without
/// them is one 256-byte copy whatever `len` is. Up to 256 bytes are never cut
/// short by `stop`; after each further 256 a true result of `stop` ends the
/// call. Returns the number of bytes written: less than `len` after a stop or
/// an unwritable page, 0 when the first page is not writable.
///
/// Context: system call of a user task, no spinlock held. No allocation; the
/// only copy outside the user buffer is wiped before return.
u64 RandomFillUser(u64 user_buf, u64 len, bool (*stop)());

} // namespace duetos::core
