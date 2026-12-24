/* ID3D12Device is free-threaded: programs create and release resources, fences
 * and lists from several threads, and every child holds a reference on its
 * device. A lost count leaks the device or frees it under its children.
 * Runs the shipping d3d12.c with the heap replaced by malloc. */
#include "w2a_c_check.h"

#include <pthread.h>
#include <stdlib.h>

#define dx_heap_alloc dxreal_heap_alloc
#define dx_heap_free dxreal_heap_free
#include "../../userland/libs/dx_shared.h"
#undef dx_heap_alloc
#undef dx_heap_free

static void* dx_heap_alloc(SIZE_T n)
{
    return malloc(n ? n : 1);
}
static void dx_heap_free(void* p)
{
    free(p);
}

#define __declspec(x)
#include "../../userland/libs/d3d12/d3d12.c"
#undef __declspec

#define THREADS 4
#define ROUNDS 100000
/* Far from zero: a lost count must show up as a number, not as a crash. */
#define START_REFS 1000000UL

typedef ULONG (*PfnRef)(void*);
typedef HRESULT (*PfnQuery)(void*, REFIID, void**);

static D12DeviceImpl* g_dev;
static D12FenceImpl* g_shared;
static pthread_barrier_t g_start;
static int g_empty_slots;

static ULONG com_release(void* o)
{
    return ((PfnRef)(*(void***)o)[2])(o);
}

/* The first object of its kind is created by all threads at once: nobody may
 * see a method table that another thread is still filling. */
static void* first_objects(void* arg)
{
    void* o[4] = {0};
    (void)arg;
    pthread_barrier_wait(&g_start);
    d12dev_CreateFence(g_dev, 0, 0, NULL, &o[0]);
    d12dev_CreateCommandAllocator(g_dev, 0, NULL, &o[1]);
    d12dev_CreateCommandQueue(g_dev, NULL, NULL, &o[2]);
    d12dev_CreateCommandList(g_dev, 0, 0, NULL, NULL, NULL, &o[3]);
    for (int i = 0; i < 4; ++i)
    {
        if (!o[i] || !__atomic_load_n(&(*(void***)o[i])[2], __ATOMIC_RELAXED) ||
            __atomic_load_n(&(*(void***)o[i])[2], __ATOMIC_RELAXED) == (void*)DX_HSTUB)
            __atomic_add_fetch(&g_empty_slots, 1, __ATOMIC_RELAXED);
    }
    pthread_barrier_wait(&g_start);
    for (int i = 0; i < 4; ++i)
        com_release(o[i]);
    return NULL;
}

static void* churn(void* arg)
{
    (void)arg;
    pthread_barrier_wait(&g_start);
    for (int i = 0; i < ROUNDS; ++i)
    {
        void* f = NULL;
        void* q = NULL;
        d12dev_CreateFence(g_dev, 0, 0, NULL, &f);
        com_release(f);
        /* A child and a device shared between threads, by QueryInterface. */
        ((PfnQuery)g_shared->lpVtbl[0])(g_shared, &kIID_IUnknown, &q);
        com_release(q);
        d12dev_QueryInterface(g_dev, &kIID_IUnknown, &q);
        com_release(q);
    }
    return NULL;
}

static void run(void* (*fn)(void*))
{
    pthread_t th[THREADS];
    for (int i = 0; i < THREADS; ++i)
        W2A_EXPECT(pthread_create(&th[i], NULL, fn, NULL) == 0);
    for (int i = 0; i < THREADS; ++i)
        pthread_join(th[i], NULL);
}

int main(void)
{
    void* f = NULL;
    pthread_barrier_init(&g_start, NULL, THREADS);
    g_dev = d12dev_alloc();
    g_dev->refcount = START_REFS;

    run(first_objects);
    printf("empty method slots seen: %d\n", g_empty_slots);
    W2A_EXPECT(g_empty_slots == 0);

    d12dev_CreateFence(g_dev, 0, 0, NULL, &f);
    g_shared = (D12FenceImpl*)f;
    g_shared->refcount = START_REFS;
    run(churn);
    printf("device refs %lu, shared fence refs %lu\n", (unsigned long)g_dev->refcount,
           (unsigned long)g_shared->refcount);
    W2A_EXPECT(g_shared->refcount == START_REFS);
    W2A_EXPECT(g_dev->refcount == START_REFS + 1);

    /* The last child frees nothing but itself; the last device reference
     * reports zero. */
    g_shared->refcount = 1;
    g_dev->refcount = 2;
    W2A_EXPECT(com_release(g_shared) == 0);
    W2A_EXPECT(d12dev_Release(g_dev) == 0);
    pthread_barrier_destroy(&g_start);
    return w2a_finish("d3d12_refcount_threads");
}
