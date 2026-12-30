/*
 * advapi32_answers.c - calls that used to bind to a constant 0
 * (ERROR_SUCCESS) in thunks_table.inc and left their outputs unwritten.
 */
typedef unsigned int DWORD;
typedef int BOOL;
typedef void* HANDLE;

#define ERROR_SUCCESS 0u
#define ERROR_GEN_FAILURE 31u
#define ERROR_NOT_SUPPORTED 50u
#define ERROR_INVALID_PARAMETER 87u

__declspec(dllexport) BOOL SystemFunction036(void* buf, DWORD len);

/* STUB: objects carry no security descriptor, so there is nothing to read or
 * change. Every output the caller gave is cleared. */
__declspec(dllexport) DWORD GetSecurityInfo(HANDLE handle, int object_type, DWORD info, void** owner, void** group,
                                            void** dacl, void** sacl, void** descriptor)
{
    (void)handle;
    (void)object_type;
    (void)info;
    void** const outs[5] = {owner, group, dacl, sacl, descriptor};
    for (int i = 0; i < 5; ++i)
    {
        if (outs[i] != (void**)0)
            *outs[i] = (void*)0;
    }
    return ERROR_NOT_SUPPORTED;
}

/* STUB: see GetSecurityInfo. A caller that restricts an object must learn
 * that the object was not restricted. */
__declspec(dllexport) DWORD SetSecurityInfo(HANDLE handle, int object_type, DWORD info, void* owner, void* group,
                                            void* dacl, void* sacl)
{
    (void)handle;
    (void)object_type;
    (void)info;
    (void)owner;
    (void)group;
    (void)dacl;
    (void)sacl;
    return ERROR_NOT_SUPPORTED;
}

/* The thread's ETW activity id: a GUID in two TLS slots (zero until set). */
typedef struct
{
    unsigned long long half[2];
} AdvActivityId;

#ifndef DUETOS_ADVAPI32_HOST_TEST
static long long adv_tls_call(long long nr, long long slot, unsigned long long value)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(nr), "D"(slot), "S"(value) : "memory");
    return rv;
}
#endif
#define ADV_TLS_ALLOC 34 /* SYS_TLS_ALLOC */
#define ADV_TLS_FREE 35  /* SYS_TLS_FREE */
#define ADV_TLS_GET 36   /* SYS_TLS_GET */
#define ADV_TLS_SET 37   /* SYS_TLS_SET */

/* TLS slot of each half, plus one; 0 = not allocated yet. Shared by all
 * threads, set once by compare-exchange. */
static int g_adv_activity_slot[2];

static int adv_activity_slot(int half)
{
    int slot = __atomic_load_n(&g_adv_activity_slot[half], __ATOMIC_ACQUIRE);
    if (slot != 0)
        return slot - 1;
    const long long fresh = adv_tls_call(ADV_TLS_ALLOC, 0, 0);
    if (fresh < 0 || fresh > 63)
        return -1;
    if (__atomic_compare_exchange_n(&g_adv_activity_slot[half], &slot, (int)fresh + 1, 0, __ATOMIC_ACQ_REL,
                                    __ATOMIC_ACQUIRE))
        return (int)fresh;
    (void)adv_tls_call(ADV_TLS_FREE, fresh, 0);
    return slot - 1;
}

/* EVENT_ACTIVITY_CTRL_*: GET_ID 1, SET_ID 2, CREATE_ID 3, GET_SET_ID 4,
 * CREATE_SET_ID 5. */
__declspec(dllexport) DWORD EventActivityIdControl(DWORD control, void* activity_id)
{
    AdvActivityId given;
    AdvActivityId current;
    AdvActivityId fresh;
    if (activity_id == (void*)0 || control < 1u || control > 5u)
        return ERROR_INVALID_PARAMETER;
    if (control == 3u || control == 5u)
    {
        if (!SystemFunction036(&fresh, (DWORD)sizeof(fresh)))
            return ERROR_GEN_FAILURE;
        /* RFC 9562 version 4, variant 1. */
        fresh.half[0] = (fresh.half[0] & 0x0FFFFFFFFFFFFFFFULL) | 0x4000000000000000ULL;
        fresh.half[1] = (fresh.half[1] & ~0xC0ULL) | 0x80ULL;
        if (control == 3u)
        {
            __builtin_memcpy(activity_id, &fresh, sizeof(fresh));
            return ERROR_SUCCESS;
        }
    }
    const int slots[2] = {adv_activity_slot(0), adv_activity_slot(1)};
    if (slots[0] < 0 || slots[1] < 0)
        return ERROR_GEN_FAILURE;
    __builtin_memcpy(&given, activity_id, sizeof(given));
    const AdvActivityId* next = control == 5u ? &fresh : &given;
    for (int i = 0; i < 2; ++i)
    {
        current.half[i] = (unsigned long long)adv_tls_call(ADV_TLS_GET, slots[i], 0);
        if (control != 1u)
            (void)adv_tls_call(ADV_TLS_SET, slots[i], next->half[i]);
    }
    if (control != 2u)
        __builtin_memcpy(activity_id, &current, sizeof(current));
    return ERROR_SUCCESS;
}
