// LG-win32-userland-libs cycle 2: PE32 copies of B11 and B13.
//   B13: Duet32WideToAscii must fail (return 0) on a code unit above 0xFF
//        instead of masking it (U+0100 would become NUL).
//   B11: PE32 WriteFile must resolve OVERLAPPED Offset=OffsetHigh=0xFFFFFFFF
//        to EOF (the shipping i386 source is checked; it cannot be built here).
#include "host_test_helper.h"

#include "../../userland/libs/kernel32_32/kernel32_32_paths.h"

#include <fstream>
#include <sstream>
#include <string>

#ifndef LGWIN_K32_32_SRC
#error "LGWIN_K32_32_SRC must be defined"
#endif

using namespace duetos_host_test;

int main()
{
    {
        const unsigned short wide[] = {'/', 'd', 0x0100, 'x', 0};
        char out[16];
        EXPECT_EQ(Duet32WideToAscii(wide, out, static_cast<int>(sizeof(out))), 0);
        const unsigned short wide2[] = {'/', 'd', 0x0141, 0};
        EXPECT_EQ(Duet32WideToAscii(wide2, out, static_cast<int>(sizeof(out))), 0);
        const unsigned short latin1[] = {'/', 0x00E9, 0};
        EXPECT_EQ(Duet32WideToAscii(latin1, out, static_cast<int>(sizeof(out))), 2);
        EXPECT_EQ(static_cast<unsigned char>(out[1]), 0xE9u);
        const unsigned short longer[] = {'/', 'a', 'b', 'c', 0};
        char tiny[4];
        EXPECT_EQ(Duet32WideToAscii(longer, tiny, static_cast<int>(sizeof(tiny))), 0);
        EXPECT_EQ(tiny[0], 0);
    }
    {
        std::ifstream f(LGWIN_K32_32_SRC);
        std::stringstream ss;
        ss << f.rdbuf();
        const std::string src = ss.str();
        EXPECT_TRUE(!src.empty());
        // The call itself (not the comment that mentions it): the EOF size is
        // queried through syscall 24 and fed into the positional offset.
        EXPECT_TRUE(src.find("duet_syscall2(24 /* SYS_FILE_FSTAT */, h_low, (unsigned)(unsigned long)&eof_size)") !=
                    std::string::npos);
        EXPECT_TRUE(src.find("off_lo = (unsigned)(eof_size & 0xFFFFFFFFull);") != std::string::npos);
        EXPECT_TRUE(src.find("it writes at the cursor like a plain write") == std::string::npos);
    }
    return finish_main("lgwin_pe32_residual");
}
