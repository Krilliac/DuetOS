/* tests/host/vulkan_1_host.c -- the shipping vulkan-1.dll source for a host
 * test. Only its int 0x80 wrappers are replaced: they call
 * duet_vk_host_call(op, rdx, r10, r8, r9), which the test maps to DoVkCall. */
extern long long duet_vk_host_call(long long op, long long rdx, long long r10, long long r8, long long r9);

static inline long long vk_syscall2(long long op, long long a1, long long a2)
{
    (void)a1;
    return duet_vk_host_call(op, a2, 0, 0, 0);
}
static inline long long vk_syscall3(long long op, long long a1, long long a2, long long a3)
{
    (void)a1;
    return duet_vk_host_call(op, a2, a3, 0, 0);
}
static inline long long vk_syscall4(long long op, long long a1, long long a2, long long a3, long long a4)
{
    (void)a1;
    return duet_vk_host_call(op, a2, a3, a4, 0);
}
static inline long long vk_syscall5(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    (void)a1;
    return duet_vk_host_call(op, a2, a3, a4, a5);
}

#define DUETOS_VK_HOST_SYSCALLS 1
#include "../../userland/libs/vulkan_1/vulkan_1.c"
