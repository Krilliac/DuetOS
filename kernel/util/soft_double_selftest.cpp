#include "util/soft_double.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"

/*
 * DuetOS -- binary64 boot self-test: one vector per operation. The thorough
 * comparison with a hardware FPU is tests/host/test_soft_double.cpp; this one
 * shows that the kernel's own compiler flags give the same results.
 */

namespace duetos::core
{

namespace
{

void Expect(Sf64 actual, u64 expected, const char* what)
{
    if (actual.bits == expected)
        return;
    arch::SerialWrite("[util/soft_double] FAIL ");
    arch::SerialWrite(what);
    arch::SerialWrite(" got=");
    arch::SerialWriteHex(actual.bits);
    arch::SerialWrite(" want=");
    arch::SerialWriteHex(expected);
    arch::SerialWrite("\n");
    ::duetos::core::Panic("util/soft_double", "self-test regression");
}

} // namespace

void Sf64SelfTest()
{
    const Sf64 tenth = Sf64FromDecimal("1", 1, -1);
    const Sf64 fifth = Sf64FromDecimal("0.2", 3, 0);
    const Sf64 three = Sf64FromI64(3);
    Expect(tenth, 0x3FB999999999999AULL, "0.1");
    Expect(Sf64Add(tenth, fifth), 0x3FD3333333333334ULL, "0.1+0.2");
    Expect(Sf64Sub(tenth, fifth), 0xBFB999999999999AULL, "0.1-0.2");
    Expect(Sf64Mul(tenth, three), 0x3FD3333333333334ULL, "0.1*3");
    Expect(Sf64Div(kSf64Zero, kSf64Zero), kSf64NaN.bits, "0/0");
    Expect(Sf64Div(Sf64FromI64(-1), three), 0xBFD5555555555555ULL, "-1/3");
    Expect(Sf64Rem(Sf64FromDecimal("1", 1, 300), Sf64FromI64(7)), 0x3FF0000000000000ULL, "1e300%7");
    Expect(Sf64Sqrt(Sf64FromI64(2)), 0x3FF6A09E667F3BCDULL, "sqrt 2");
    Expect(Sf64Exp(Sf64FromI64(1)), 0x4005BF0A8B145769ULL, "exp 1");
    Expect(Sf64Log(Sf64FromI64(10)), 0x40026BB1BBB55516ULL, "log 10");
    Expect(Sf64Sin(Sf64FromDecimal("1", 1, 22)), 0xBFEB453AB76BF397ULL, "sin 1e22");
    Expect(Sf64FromDecimal("5", 1, -324), 1, "5e-324");
    Expect(Sf64FromDecimal("17976931348623157", 17, 292), 0x7FEFFFFFFFFFFFFFULL, "largest");
    char digits[kSf64ShortestMax] = {};
    i32 point = 0;
    const u32 n = Sf64ShortestDigits(Sf64Add(tenth, fifth), digits, point);
    Expect(Sf64{n}, 17, "digits of 0.1+0.2");
    Expect(Sf64{static_cast<u64>(digits[16])}, '4', "last digit of 0.1+0.2");
    arch::SerialWrite("[util/soft_double] self-test PASS\n");
}

} // namespace duetos::core
