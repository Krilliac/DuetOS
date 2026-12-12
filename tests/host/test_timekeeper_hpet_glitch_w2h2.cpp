// Hosted test (w2h2): one forward glitch of the HPET (a single read 300 s
// ahead, e.g. a torn 64-bit counter read) must stay one bad value.
// MonotonicNs() must not clamp later reads to it and freeze the clock until
// the counter catches up. Same fixture as
// test_timekeeper_hpet_watchdog_w2h2.cpp (included below).

#define W2H2_HPET_GLITCH 1
#include "test_timekeeper_hpet_watchdog_w2h2.cpp"
