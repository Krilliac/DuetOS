#pragma once

/* SO_SNDTIMEO / SO_RCVTIMEO conversion: Winsock counts milliseconds in a
 * DWORD, the socket layer counts scheduler ticks. C as well as C++, so the
 * hosted ws2_32 tests answer their mocked syscall with the kernel's own rule.
 * Pure functions, no state. */

/* The DWORD value that means "no timeout", as 0 does (Winsock INFINITE). */
#define DUET_SOCK_TIMEOUT_INFINITE_MS 0xFFFFFFFFu
/* Largest read-back. A larger value would look like -errno in a PE32 caller's
 * 32-bit return register. */
#define DUET_SOCK_TIMEOUT_MAX_MS 0xFFFFF000u

/* Milliseconds to ticks, rounded up so a short timeout never becomes "none".
 * Every DWORD is a valid value; 0 ticks = no timeout. */
static inline unsigned long long DuetSockTimeoutTicks(unsigned int ms, unsigned long long hz)
{
    if (ms == DUET_SOCK_TIMEOUT_INFINITE_MS)
        return 0;
    return (ms * hz + 999u) / 1000u; /* ms is promoted to hz's width */
}

/* Ticks back to the milliseconds getsockopt reports. */
static inline unsigned long long DuetSockTimeoutMs(unsigned long long ticks, unsigned long long hz)
{
    const unsigned long long ms = ticks * 1000u / hz;
    return ms > DUET_SOCK_TIMEOUT_MAX_MS ? DUET_SOCK_TIMEOUT_MAX_MS : ms;
}
