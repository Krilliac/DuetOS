// Hosted test (w2h2 fix cycle): the runtime HPET watchdog's Backwards path.
// Readers saw time up to a watchdog period past its last sample; when the
// HPET then jumps back, the replacement clocksource must start above every
// value MonotonicNs() returned. Same fixture as
// test_timekeeper_hpet_watchdog_w2h2.cpp (included below), separate binary
// because the demotion is one-way per process.

#define W2H2_HPET_BACKWARDS 1
#include "test_timekeeper_hpet_watchdog_w2h2.cpp"
