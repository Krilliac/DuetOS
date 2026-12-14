/* w3a-h10 / U26: the per-process app-compat `ignore_etw` policy
 * (`<exe>.duetcompat`, SYS_COMPAT_QUERY bit 1) reached only kernel32, so
 * advapi32's ETW entry points ran the real provider registry regardless.
 * With the bit set, EventRegister / EventUnregister / EventWrite /
 * EventWriteTransfer / EventSetInformation must succeed as no-ops,
 * EventEnabled must report FALSE, nothing may reach the provider table,
 * and the policy must be queried once and cached.
 * Includes the shipping advapi32.c with DUETOS_ADVAPI32_HOST_TEST mocks. */
#include "w2a_c_check.h"

#include <stdlib.h>

typedef unsigned int W2A_DWORD;

#define DUETOS_ADVAPI32_HOST_TEST 1
#define DUETOS_ADVAPI32_HOST_COMPAT 1
static void adv_set_last_error(W2A_DWORD err)
{
    g_w2a_last_error = err;
}
static long long adv_random_bytes(void* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}
static unsigned int g_compat_queries = 0;
static unsigned long long g_compat_bits = 0;
static unsigned long long adv_compat_query_raw(void)
{
    ++g_compat_queries;
    return g_compat_bits;
}
#define __declspec(x)
#include "../../userland/libs/advapi32/advapi32.c"
#undef __declspec

static const unsigned char k_provider_guid[16] = {0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
                                                  0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};

int main(void)
{
    /* Pre-seed the ETW state so no path can reach the int-0x80 heap
     * allocator on the host. */
    static DuetEtwState etw_storage;
    duet_etw_init(&etw_storage);
    g_adv_etw = &etw_storage;

    g_compat_bits = 1ull << 1; /* kCompatBitIgnoreEtw */

    unsigned long long handle = 0;
    W2A_EXPECT(EventRegister(k_provider_guid, (void*)0, (void*)0, &handle) == ERROR_SUCCESS);
    W2A_EXPECT(handle != 0);
    /* The no-op registration never reaches the provider registry. */
    W2A_EXPECT(duet_etw_find_provider(&etw_storage, handle) == (DuetEtwProvider*)0);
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
    W2A_EXPECT(EventSetInformation(handle, 2, (void*)0, 0) == ERROR_SUCCESS);
    W2A_EXPECT(EventUnregister(handle) == ERROR_SUCCESS);

    /* The policy is per-process and immutable: one kernel query, cached. */
    W2A_EXPECT(g_compat_queries == 1);
    return w2a_finish("w2a_advapi32_ignore_etw");
}
