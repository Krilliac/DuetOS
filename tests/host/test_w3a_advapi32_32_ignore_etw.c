/* w3a-h10 / U26: the i386 advapi32_32 mirror of the app-compat `ignore_etw`
 * policy (`<exe>.duetcompat`, SYS_COMPAT_QUERY bit 1). With the bit set,
 * EventRegister / EventUnregister / EventWrite / EventWriteTransfer must
 * succeed as no-ops, EventEnabled must report FALSE, nothing may reach the
 * provider table, and the policy must be queried once and cached. With the
 * bit clear, EventRegister must still reach the real registry.
 * Includes the shipping advapi32_32_sec.c with DUETOS_ADVAPI32_32_SEC_HOST_TEST:
 * the compat query is a recorder, and the ETW state is pre-seeded so no path
 * reaches the int-0x80 heap allocator on the host. 32-bit handles ride in
 * host pointers. */
#include "w2a_c_check.h"

#define DUETOS_ADVAPI32_32_SEC_HOST_TEST 1
static unsigned int g_compat_queries = 0;
static unsigned int g_compat_bits = 0;
static unsigned sec32_compat_query_raw(void)
{
    ++g_compat_queries;
    return g_compat_bits;
}
#define __declspec(x)
#define __stdcall
#include "../../userland/libs/advapi32_32/advapi32_32_sec.c"
#undef __declspec

static const unsigned char k_provider_guid[16] = {0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
                                                  0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};

static void test_ignore_etw_set(DuetEtwState* st)
{
    g_sec32_compat_cache = 0;
    g_compat_queries = 0;
    g_compat_bits = 1u << 1; /* kCompatBitIgnoreEtw */

    unsigned long long handle = 0;
    W2A_EXPECT(EventRegister(k_provider_guid, (void*)0, (void*)0, &handle) == ERROR_SUCCESS);
    W2A_EXPECT(handle != 0);
    /* The no-op registration never reaches the provider registry. */
    W2A_EXPECT(duet_etw_find_provider(st, handle) == (DuetEtwProvider*)0);
    W2A_EXPECT(EventRegister(k_provider_guid, (void*)0, (void*)0, (unsigned long long*)0) == ERROR_INVALID_PARAMETER);

    DuetEtwEventDescriptor desc;
    memset(&desc, 0, sizeof(desc));
    desc.Id = 7;
    desc.Level = 4;
    W2A_EXPECT(EventEnabled(handle, &desc) == 0);
    W2A_EXPECT(EventWrite(handle, &desc, 0, (void*)0) == ERROR_SUCCESS);
    W2A_EXPECT(EventWriteTransfer(handle, &desc, (const void*)0, (const void*)0, 0, (void*)0) == ERROR_SUCCESS);
    /* Even a handle the registry never issued is accepted: the policy turns
     * every ETW write into a silent drop. */
    W2A_EXPECT(EventWrite(0xDEADBEEFull, &desc, 0, (void*)0) == ERROR_SUCCESS);
    W2A_EXPECT(EventUnregister(handle) == ERROR_SUCCESS);

    /* The policy is per-process and immutable: one kernel query, cached. */
    W2A_EXPECT(g_compat_queries == 1);
}

static void test_ignore_etw_clear(DuetEtwState* st)
{
    g_sec32_compat_cache = 0;
    g_compat_queries = 0;
    g_compat_bits = 0;

    unsigned long long handle = 0;
    W2A_EXPECT(EventRegister(k_provider_guid, (void*)0, (void*)0, &handle) == ERROR_SUCCESS);
    W2A_EXPECT(handle != 0);
    /* Without the policy the registration is real. */
    W2A_EXPECT(duet_etw_find_provider(st, handle) != (DuetEtwProvider*)0);
    W2A_EXPECT(EventUnregister(handle) == ERROR_SUCCESS);
    W2A_EXPECT(duet_etw_find_provider(st, handle) == (DuetEtwProvider*)0);
    W2A_EXPECT(g_compat_queries == 1);
}

int main(void)
{
    static DuetEtwState etw_storage;
    duet_etw_init(&etw_storage);
    g_sec32_etw = &etw_storage;

    test_ignore_etw_set(&etw_storage);
    test_ignore_etw_clear(&etw_storage);
    return w2a_finish("w3a_advapi32_32_ignore_etw");
}
