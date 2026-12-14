// Hosted test (w3u-a5, deep-pass U15): the invariant-TSC scenario of
// test_timekeeper_s3_resume_w3u_a5.cpp -- the TSC is the clocksource and
// restarts at 0 on wake, which without a rebase underflowed
// `ReadTsc() - g_tsc_boot` into a ~584-year forward jump.
#define W3U_A5_TSC_SCENARIO 1
#include "test_timekeeper_s3_resume_w3u_a5.cpp"
