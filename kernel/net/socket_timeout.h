#pragma once

/* SO_SNDTIMEO / SO_RCVTIMEO conversion: Winsock counts milliseconds in a
 * DWORD, the socket layer counts scheduler ticks. C as well as C++, so the
 * hosted ws2_32 tests answer their mocked syscall with the kernel's own rule.
 * Pure functions, no state. */

/* Milliseconds to ticks, rounded up so a short timeout never becomes "none".
 * A negative result is -errno. */
static inline long long DuetSockTimeoutTicks(unsigned int ms, unsigned long long hz)
{
    if ((int)ms < 0)
        return -22; /* -EINVAL */
    return (long long)(((unsigned long long)ms * hz + 999u) / 1000u);
}

/* Ticks back to the milliseconds getsockopt reports. */
static inline unsigned int DuetSockTimeoutMs(unsigned long long ticks, unsigned long long hz)
{
    return (unsigned int)(ticks * 1000u / hz);
}
