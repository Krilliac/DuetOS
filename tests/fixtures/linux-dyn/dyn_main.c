/*
 * dyn_main.c — dynamically linked musl test ELF for the DuetOS Linux ABI.
 *
 * Runs under /lib/ld-musl-x86_64.so.1 (PT_INTERP) and exercises the pieces
 * a real musl program needs from the kernel: stdio over write(2), malloc
 * (brk + mmap), pthread_create/join (clone + futex + TLS), and dlopen of a
 * second shared object (openat/read/fstat/mmap/mprotect/munmap).
 *
 * Prints one "[linux-dyn] <step>: PASS|FAIL" line per step and a final
 * "[linux-dyn] RESULT PASS" only when every step passed. Exit status is 0
 * on full pass, 1 otherwise.
 */
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures;

static void report(const char* step, int ok)
{
    printf("[linux-dyn] %s: %s\n", step, ok ? "PASS" : "FAIL");
    fflush(stdout);
    if (!ok)
        ++g_failures;
}

static void* worker(void* arg)
{
    int* slot = (int*)arg;
    char* buf = (char*)malloc(4096);
    if (buf != NULL)
    {
        memset(buf, 0x5a, 4096);
        *slot = (buf[0] == 0x5a && buf[4095] == 0x5a) ? 42 : -1;
        free(buf);
    }
    return slot;
}

int main(int argc, char** argv)
{
    (void)argv;

    printf("[linux-dyn] start argc=%d fmt=%s %d 0x%x\n", argc, "printf", -7, 0xbeefu);
    fflush(stdout);
    report("printf", 1);

    /* malloc: a small and a 1 MiB block. */
    char* small = (char*)malloc(100);
    char* large = (char*)malloc(1u << 20);
    int malloc_ok = small != NULL && large != NULL;
    if (malloc_ok)
    {
        memset(small, 1, 100);
        memset(large, 2, 1u << 20);
        malloc_ok = small[99] == 1 && large[(1u << 20) - 1] == 2;
    }
    free(small);
    free(large);
    report("malloc", malloc_ok);

    /* pthreads: create, run malloc in the thread, join. */
    pthread_t th;
    int slot = 0;
    int create_rc = pthread_create(&th, NULL, worker, &slot);
    int thr_ok = create_rc == 0;
    if (thr_ok)
    {
        void* ret = NULL;
        int join_rc = pthread_join(th, &ret);
        thr_ok = join_rc == 0 && ret == &slot && slot == 42;
        if (!thr_ok)
            printf("[linux-dyn] pthread detail: join_rc=%d ret_ok=%d slot=%d\n", join_rc, ret == &slot, slot);
    }
    else
    {
        printf("[linux-dyn] pthread detail: create_rc=%d\n", create_rc);
    }
    report("pthread", thr_ok);

    /* dlopen of an in-tree shared object by absolute path. */
    int dl_ok = 0;
    void* h = dlopen("/usr/lib/libdynplugin.so", RTLD_NOW);
    if (h != NULL)
    {
        int (*add)(int, int) = (int (*)(int, int))dlsym(h, "dyn_plugin_add");
        int (*len)(void) = (int (*)(void))dlsym(h, "dyn_plugin_strlen_first");
        dl_ok = add != NULL && len != NULL && add(40, 2) == 42 && len() == 9;
        dlclose(h);
    }
    else
    {
        printf("[linux-dyn] dlopen error: %s\n", dlerror());
    }
    report("dlopen", dl_ok);

    printf("[linux-dyn] RESULT %s\n", g_failures == 0 ? "PASS" : "FAIL");
    fflush(stdout);
    return g_failures == 0 ? 0 : 1;
}
