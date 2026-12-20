/* LG-win32-userland-libs (triage-E B18): the PE32 ucrtbase calloc must not let
 * n * sz wrap 32 bits. ucrtbase_32.c is i386-only (int 0x80, 32-bit pointer
 * casts) so it cannot be linked here; the test (1) proves the shared checked
 * multiply it calls and (2) asserts calloc() in the shipping source goes
 * through that helper. */
#include "w2a_c_check.h"

#include "../../userland/libs/common/duet_checked_mul.h"

#include <stdlib.h>

static void test_checked_mul_semantics(void)
{
    unsigned int out = 0xDEADBEEFu;
    W2A_EXPECT(duet_mul_size32_checked(0u, 0xFFFFFFFFu, &out) == 1 && out == 0u);
    W2A_EXPECT(duet_mul_size32_checked(0xFFFFFFFFu, 0u, &out) == 1 && out == 0u);
    W2A_EXPECT(duet_mul_size32_checked(1u, 0xFFFFFFFFu, &out) == 1 && out == 0xFFFFFFFFu);
    W2A_EXPECT(duet_mul_size32_checked(0x10000u, 0xFFFFu, &out) == 1 && out == 0xFFFF0000u);
    out = 0xDEADBEEFu;
    W2A_EXPECT(duet_mul_size32_checked(0x10000u, 0x10000u, &out) == 0); /* wraps to 0 */
    W2A_EXPECT(out == 0xDEADBEEFu);
    W2A_EXPECT(duet_mul_size32_checked(0x80000001u, 2u, &out) == 0); /* wraps to 2 */
    W2A_EXPECT(duet_mul_size32_checked(0xFFFFFFFFu, 0xFFFFFFFFu, &out) == 0);
    W2A_EXPECT(duet_mul_size32_checked(65537u, 65537u, &out) == 0); /* wraps to 131073 */
}

static void test_calloc_source_uses_checked_mul(void)
{
    FILE* f = fopen(LGWIN_UCRT32_SRC, "rb");
    W2A_EXPECT(f != (FILE*)0);
    if (!f)
        return;
    static char buf[1 << 20];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    const char* c = strstr(buf, "void* calloc(size_t n, size_t sz)");
    W2A_EXPECT(c != (const char*)0);
    if (!c)
        return;
    const char* end = strstr(c, "\n}\n");
    W2A_EXPECT(end != (const char*)0);
    if (!end)
        return;
    char body[2048];
    size_t len = (size_t)(end - c);
    if (len >= sizeof(body))
        len = sizeof(body) - 1;
    memcpy(body, c, len);
    body[len] = 0;
    W2A_EXPECT(strstr(body, "duet_mul_size32_checked(") != (char*)0);
    W2A_EXPECT(strstr(body, "n * sz") == (char*)0);
}

int main(void)
{
    test_checked_mul_semantics();
    test_calloc_source_uses_checked_mul();
    return w2a_finish("lgwin_ucrt32_calloc");
}
