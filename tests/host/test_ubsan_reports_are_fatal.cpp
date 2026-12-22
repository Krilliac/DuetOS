// Guard for -fno-sanitize-recover=undefined in the ASan+UBSan lane: without it
// UBSan prints its report and the test still exits 0, so CI stays green.
//
// This program overflows a signed integer and then returns 0. CTest runs it
// with WILL_FAIL: it passes only when the report ends the process.

#include <climits>
#include <cstdio>

int main(int argc, char** argv)
{
    (void)argv;
    volatile int value = INT_MAX;
    value = value + argc; // undefined: signed overflow
    std::printf("UBSan did not stop the process (value=%d)\n", value);
    return 0;
}
