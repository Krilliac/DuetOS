// COM1 receive ring between the UART interrupt and the serial-input task.
#include "arch/x86_64/serial_rx_ring.h"

#include <cstdio>

using namespace duetos;
using namespace duetos::arch;

static int g_fail = 0;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            std::printf("FAIL: %s:%d %s\n", __FILE__, __LINE__, #c);                                                   \
            ++g_fail;                                                                                                  \
        }                                                                                                              \
    } while (0)

int main()
{
    static SerialRxRing r{};
    CHECK(SerialRxRingPop(r) == -1);

    // Bytes come out in order and unsigned: 0xFF is a byte, not "empty".
    SerialRxRingPush(r, 'a');
    SerialRxRingPush(r, 0xFF);
    CHECK(SerialRxRingPop(r) == 'a');
    CHECK(SerialRxRingPop(r) == 0xFF);
    CHECK(SerialRxRingPop(r) == -1);

    // A full ring drops the newest bytes, counts them, and keeps the oldest.
    for (u32 i = 0; i < kSerialRxRingBytes + 5; ++i)
        SerialRxRingPush(r, static_cast<u8>(i));
    CHECK(r.dropped == 5);
    for (u32 i = 0; i < kSerialRxRingBytes; ++i)
        CHECK(SerialRxRingPop(r) == static_cast<i32>(static_cast<u8>(i)));
    CHECK(SerialRxRingPop(r) == -1);

    // The free-running cursors survive their 32-bit wrap.
    static SerialRxRing w{};
    w.head = w.tail = 0xFFFFFFFEu;
    for (u8 i = 0; i < 6; ++i)
        SerialRxRingPush(w, i);
    for (i32 i = 0; i < 6; ++i)
        CHECK(SerialRxRingPop(w) == i);
    CHECK(SerialRxRingPop(w) == -1);
    CHECK(w.dropped == 0);

    // What was read or thrown away is gone from memory: it can be a password.
    static SerialRxRing p{};
    for (const char* c = "secret"; *c != '\0'; ++c)
        SerialRxRingPush(p, static_cast<u8>(*c));
    CHECK(SerialRxRingPop(p) == 's');
    SerialRxRingClear(p);
    CHECK(SerialRxRingPop(p) == -1);
    u32 left = 0;
    for (const u8 b : p.bytes)
        left += b != 0;
    CHECK(left == 0);
    SerialRxRingPush(p, 'x');
    CHECK(SerialRxRingPop(p) == 'x');

    if (g_fail == 0)
        std::printf("test_serial_rx_ring: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
