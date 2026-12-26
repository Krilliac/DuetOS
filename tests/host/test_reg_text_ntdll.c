/* Registry text at the NT level: NtSetValueKey and NtQueryValueKey exchange UTF-16
 * for the text types while the store holds UTF-8, as in advapi32. */
#include "reg_text_fake_store.h"

#define DUETOS_NTDLL_REG_VALUE_HOST_TEST 1
#define __declspec(x) static
#include "../../userland/libs/ntdll/ntdll_internal.h"
static long long ntdll_sys_reg_value(long long op, HANDLE key, const char* name, const void* buf,
                                     unsigned long long size, long long last)
{
    (void)key;
    return (long long)fake_registry(op, (unsigned long long)name, (unsigned long long)buf, size, last);
}
#include "../../userland/libs/ntdll/ntdll_reg.c"
#undef __declspec

int main(void)
{
    static wchar_t16 kName[] = {'v'};
    static wchar_t16 kText[] = {'a', 0x00E9, 0x65E5, 0xD83D, 0xDE00, 0};
    UNICODE_STRING name = {0};
    name.Length = name.MaximumLength = 2;
    name.Buffer = kName;
    unsigned char buf[FAKE_DATA_MAX * 2 + 20];
    ULONG got = 0;
    const HANDLE key = (HANDLE)0x600;

    W2A_EXPECT(NtSetValueKey(key, &name, 0, 1, kText, sizeof(kText)) == 0);
    W2A_EXPECT(fake_holds("v", "a\xC3\xA9\xE6\x97\xA5\xF0\x9F\x98\x80", 11u));
    memset(buf, 0xCC, sizeof(buf));
    W2A_EXPECT((unsigned)NtQueryValueKey(key, &name, 2, buf, 12 + sizeof(kText) - 1, &got) == 0xC0000023u);
    W2A_EXPECT(got == 12 + sizeof(kText) && buf[0] == 0xCC);
    W2A_EXPECT(NtQueryValueKey(key, &name, 2, buf, 12 + sizeof(kText), &got) == 0);
    W2A_EXPECT(buf[4] == 1 && buf[8] == sizeof(kText) && memcmp(buf + 12, kText, sizeof(kText)) == 0);
    W2A_EXPECT(buf[12 + sizeof(kText)] == 0xCC);

    fake_put("v", 1u, "DuetOS", 7u);
    W2A_EXPECT(NtQueryValueKey(key, &name, 2, buf, sizeof(buf), &got) == 0 && got == 12 + 14);
    static const unsigned char kBin[] = {0xE9, 0, 0xFF};
    W2A_EXPECT(NtSetValueKey(key, &name, 0, 3, (void*)kBin, 3) == 0 && fake_holds("v", kBin, 3u));
    W2A_EXPECT(NtQueryValueKey(key, &name, 2, buf, sizeof(buf), &got) == 0 && got == 15 && buf[14] == 0xFF);

    static wchar_t16 big[FAKE_DATA_MAX + 1];
    for (unsigned i = 0; i <= FAKE_DATA_MAX; ++i)
        big[i] = 'q';
    W2A_EXPECT(NtSetValueKey(key, &name, 0, 1, big, FAKE_DATA_MAX * 2) == 0);
    W2A_EXPECT(NtQueryValueKey(key, &name, 2, buf, sizeof(buf), &got) == 0 && got == FAKE_DATA_MAX * 2 + 12);
    W2A_EXPECT((unsigned)NtSetValueKey(key, &name, 0, 1, big, FAKE_DATA_MAX * 2 + 2) == 0xC000009Au);
    W2A_EXPECT((unsigned)NtSetValueKey(key, &name, 0, 1, (void*)0, 4) == 0xC000000Du);
    return w2a_finish("reg_text_ntdll");
}
