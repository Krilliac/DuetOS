/*
 * userland/libs/vulkan_1/vulkan_1.c — DuetOS vulkan-1.dll v0.
 *
 * Win32 PE binaries that depend on Vulkan import their entries
 * from `vulkan-1.dll`. This DLL provides those exports as thin
 * thunks over `SYS_VK_CALL` (syscall 211) into the in-kernel
 * Vulkan ICD (see `kernel/subsystems/graphics/graphics_vk.cpp`).
 *
 * v0 scope — the trivial bind set:
 *   - vkCreateInstance / vkDestroyInstance
 *   - vkEnumeratePhysicalDevices
 *   - vkCreateDevice / vkDestroyDevice
 *   - vkGetDeviceQueue
 *   - vkDeviceWaitIdle / vkQueueWaitIdle
 *   - vkEnumerateInstanceVersion
 *   - vkGetInstanceProcAddr (string -> function-pointer table)
 *   - vkGetDeviceProcAddr   (same lookup, gated by device)
 *
 *   - vkCreateBuffer / vkAllocateMemory / vkBindBufferMemory / vkMapMemory
 *   - vkCreateImage / vkBindImageMemory
 *   - Command buffer record + submit (clear, draw, dispatch, binds)
 *   - Pipeline / render pass / descriptor layout + pool + set create
 *   - SPIR-V module create (kernel copies word stream)
 *
 * Out of scope for v0 (deferred to swapchain WSI / multi-queue):
 *   - vkCreateSwapchainKHR / vkAcquireNextImageKHR / vkQueuePresentKHR
 *     (DuetOS_Vk_CreateSurface + DuetOS_Vk_Present cover v0 WSI).
 *
 * Build: tools/build/build-stub-dll.sh with the 6th arg set to
 * `vulkan-1` so the embedded DLL file name uses the canonical
 * Windows dash form. The source dir / .c basename stay
 * `vulkan_1` because the build script's bash expansions don't
 * tolerate dashes.
 */

/* MSVC PE link-time marker: any TU that touches floating-point
 * (vkCmdClearColorImage takes a float[4] color) must define
 * `_fltused` for the linker to be happy. */
__attribute__((used)) int _fltused = 0;

/* ---------------------------------------------------------------- *
 * Minimal Win32 / Vulkan type aliases                              *
 * ---------------------------------------------------------------- */

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned int DWORD;
typedef unsigned int UINT32;
typedef int INT32;
typedef unsigned long long UINT64;
typedef unsigned long long SIZE_T;
typedef int INT;
typedef int BOOL;

#ifndef NULL
#define NULL ((void*)0)
#endif

/* VkResult — canonical Vulkan return codes used by the v0 surface. */
typedef int VkResult;
#define VK_SUCCESS 0
#define VK_NOT_READY 1
#define VK_TIMEOUT 2
#define VK_INCOMPLETE 5
#define VK_ERROR_OUT_OF_HOST_MEMORY (-1)
#define VK_ERROR_OUT_OF_DEVICE_MEMORY (-2)
#define VK_ERROR_INITIALIZATION_FAILED (-3)
#define VK_ERROR_DEVICE_LOST (-4)
#define VK_ERROR_EXTENSION_NOT_PRESENT (-7)
#define VK_ERROR_FEATURE_NOT_PRESENT (-8)
#define VK_ERROR_OUT_OF_DATE_KHR (-1000001004)

/* SYS_VK_CALL VkOp_WaitForFences ABI. Mirrors
 * kernel/subsystems/graphics/vk_fence_wait.h (userland must not include
 * kernel headers); tools/test/test-vk-wait-fences-abi.py pins both copies.
 * r10 = count | DUET_VK_WAIT_ANY_FLAG. One syscall blocks at most one
 * slice; DUET_VK_WAIT_RET_SLICE means "a full slice passed, re-issue". */
#define DUET_VK_WAIT_ANY_FLAG (1ULL << 32)
#define DUET_VK_WAIT_SLICE_NS 10000000ULL
#define DUET_VK_WAIT_RET_SUCCESS 1
#define DUET_VK_WAIT_RET_TIMEOUT 2
#define DUET_VK_WAIT_RET_SLICE 3
#define DUET_VK_WAIT_RET_CODE_MASK 3ULL
#define DUET_VK_WAIT_RET_ELAPSED_SHIFT 2U

/* Handles are 64-bit dispatchable per Vulkan spec; we use the same
 * id values the kernel ICD hands out, so a userland VkInstance is a
 * direct alias of the kernel-side u64 handle. */
typedef unsigned long long VkInstance;
typedef unsigned long long VkPhysicalDevice;
typedef unsigned long long VkDevice;
typedef unsigned long long VkQueue;

/* ---------------------------------------------------------------- *
 * SYS_VK_CALL syscall thunk (int 0x80)                             *
 *                                                                  *
 * Syscall number in `rax` (211), op-code in `rdi`. Per-op args     *
 * ride in rdx / r10 / r8 / r9 — these are what DoVkCall reads     *
 * from the trap frame. rsi is in the trampoline register list but  *
 * is NOT read by the kernel; every call site MUST pass 0 as the    *
 * first payload arg (a1) to fill the rsi slot, placing the real    *
 * arguments starting from a2 (rdx) onward.                        *
 * ---------------------------------------------------------------- */

#define DV_NO_BUILTIN __attribute__((no_builtin("memset", "memcpy", "memcmp", "memmove")))

#ifndef DUETOS_VK_HOST_SYSCALLS /* tests/host/vulkan_1_host.c brings its own */
static DV_NO_BUILTIN inline long long vk_syscall2(long long op, long long a1, long long a2)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)211), "D"(op), "S"(a1), "d"(a2) : "memory");
    return rv;
}

static DV_NO_BUILTIN inline long long vk_syscall3(long long op, long long a1, long long a2, long long a3)
{
    long long rv;
    register long long r10 __asm__("r10") = a3;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)211), "D"(op), "S"(a1), "d"(a2), "r"(r10) : "memory");
    return rv;
}

static DV_NO_BUILTIN inline long long vk_syscall4(long long op, long long a1, long long a2, long long a3, long long a4)
{
    long long rv;
    register long long r10 __asm__("r10") = a3;
    register long long r8 __asm__("r8") = a4;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)211), "D"(op), "S"(a1), "d"(a2), "r"(r10), "r"(r8)
                     : "memory");
    return rv;
}

static DV_NO_BUILTIN inline long long vk_syscall5(long long op, long long a1, long long a2, long long a3, long long a4,
                                                  long long a5)
{
    long long rv;
    register long long r10 __asm__("r10") = a3;
    register long long r8 __asm__("r8") = a4;
    register long long r9 __asm__("r9") = a5;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)211), "D"(op), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "memory");
    return rv;
}
#endif

/* SYS_VK_CALL op-codes — must stay in sync with VkOp in
 * kernel/syscall/syscall.h. */
enum
{
    VkOp_CreateInstance = 0,
    VkOp_DestroyInstance = 1,
    VkOp_EnumeratePhysicalDevices = 2,
    VkOp_CreateDevice = 3,
    VkOp_DestroyDevice = 4,
    VkOp_GetDeviceQueue = 5,
    VkOp_DeviceWaitIdle = 6,
    VkOp_QueueWaitIdle = 7,
    VkOp_GetInstanceVersion = 8,
    VkOp_GetStatsCounter = 9,
    VkOp_ClearFramebufferRgba = 10,
    VkOp_CreateSurfaceDuet = 11,
    VkOp_DestroySurface = 12,
    VkOp_Present = 13,
    VkOp_CreateShaderModule = 14,
    VkOp_AllocateMemory = 15,
    VkOp_FreeMemory = 16,
    VkOp_CreateBuffer = 17,
    VkOp_DestroyShaderModule = 18,
    VkOp_DestroyBuffer = 19,
    VkOp_BindBufferMemory = 20,
    VkOp_MapMemory = 21,
    VkOp_UnmapMemory = 22,
    VkOp_CreateImage = 23,
    VkOp_DestroyImage = 24,
    VkOp_BindImageMemory = 25,
    VkOp_CreateCommandPool = 26,
    VkOp_DestroyCommandPool = 27,
    VkOp_AllocateCommandBuffer = 28,
    VkOp_BeginCommandBuffer = 29,
    VkOp_EndCommandBuffer = 30,
    VkOp_CmdClearColorImage = 31,
    VkOp_QueueSubmit = 32,
    VkOp_CreatePipelineLayout = 33,
    VkOp_DestroyPipelineLayout = 34,
    VkOp_CreateRenderPass = 35,
    VkOp_DestroyRenderPass = 36,
    VkOp_CreateGraphicsPipeline = 37,
    VkOp_CreateComputePipeline = 38,
    VkOp_DestroyPipeline = 39,
    VkOp_CmdBindPipeline = 40,
    VkOp_CmdDraw = 41,
    VkOp_CmdDispatch = 42,
    VkOp_CmdBindVertexBuffer = 43,
    VkOp_CmdBindIndexBuffer = 44,
    VkOp_UpdateDescriptorSet = 45,
    VkOp_CreateDescriptorSetLayout = 46,
    VkOp_DestroyDescriptorSetLayout = 47,
    VkOp_CreateDescriptorPool = 48,
    VkOp_DestroyDescriptorPool = 49,
    VkOp_AllocateDescriptorSet = 50,
    VkOp_CmdBindDescriptorSet = 51,
    VkOp_FreeCommandBuffer = 52,
    VkOp_GetPhysicalDeviceProperties = 53,
    VkOp_GetPhysicalDeviceMemoryProperties = 54,
    VkOp_GetPhysicalDeviceQueueFamilyProperties = 55,
    VkOp_CreateImageView = 56,
    VkOp_DestroyImageView = 57,
    VkOp_CreateFramebuffer = 58,
    VkOp_DestroyFramebuffer = 59,
    VkOp_CreateFence = 60,
    VkOp_DestroyFence = 61,
    VkOp_WaitForFences = 62,
    VkOp_ResetFences = 63,
    VkOp_GetFenceStatus = 64,
    VkOp_CreateSemaphore = 65,
    VkOp_DestroySemaphore = 66,
    VkOp_CreateSampler = 67,
    VkOp_DestroySampler = 68,
    VkOp_CmdBeginRenderPass = 69,
    VkOp_CmdEndRenderPass = 70,
    VkOp_CmdNextSubpass = 71,
    VkOp_CmdDrawIndexed = 72,
    VkOp_CmdCopyBuffer = 73,
    VkOp_CmdCopyBufferToImage = 74,
    VkOp_CmdPipelineBarrier = 75,
    VkOp_CmdSetViewportScissor = 76,
    VkOp_ResetCommandBuffer = 77,
    VkOp_ResetCommandPool = 78,
    VkOp_QueueSubmitWithFence = 79,
    VkOp_CmdPushConstants = 80,
    VkOp_SetPipelineState = 81,
    VkOp_PresentClient = 82,
    VkOp_UpdateDescriptorSetSampled = 83,
    VkOp_CmdDrawInstanced = 84,
};

/* Additional Vulkan types we need for the create paths. */
typedef unsigned long long VkShaderModule;
typedef unsigned long long VkDeviceMemory;
typedef unsigned long long VkBuffer;
typedef unsigned long long VkImage;
typedef unsigned long long VkImageView;
typedef unsigned long long VkFramebuffer;
typedef unsigned long long VkFence;
typedef unsigned long long VkSemaphore;
typedef unsigned long long VkSampler;
typedef unsigned long long VkPipelineCache;
typedef unsigned long long VkSurfaceKHR;
typedef unsigned long long VkSwapchainKHR;
typedef unsigned long long VkDeviceSize;
typedef unsigned long long VkCommandPool;
typedef unsigned long long VkCommandBuffer;
typedef unsigned long long VkPipelineLayout;
typedef unsigned long long VkRenderPass;
typedef unsigned long long VkPipeline;
typedef unsigned long long VkDescriptorSetLayout;
typedef unsigned long long VkDescriptorPool;
typedef unsigned long long VkDescriptorSet;

/* Two u32 values in one syscall register. Unsigned: shifting a large value into
 * the sign bit of a long long is undefined. */
static inline long long dv_pack32(UINT32 hi, UINT32 lo)
{
    return (long long)(((UINT64)hi << 32) | (UINT64)lo);
}

static DV_NO_BUILTIN void dv_zero(void* dst, SIZE_T n)
{
    volatile BYTE* p = (volatile BYTE*)dst;
    for (SIZE_T i = 0; i < n; ++i)
        p[i] = 0;
}

static DV_NO_BUILTIN void dv_memcpy(void* dst, const void* src, SIZE_T n)
{
    volatile BYTE* d = (volatile BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    for (SIZE_T i = 0; i < n; ++i)
        d[i] = s[i];
}

static DV_NO_BUILTIN void dv_write_ext_prop(BYTE* dst, const char* name, UINT32 spec)
{
    dv_zero(dst, 260);
    for (UINT32 i = 0; i < 255 && name[i] != '\0'; ++i)
        dst[i] = (BYTE)name[i];
    *(UINT32*)(dst + 256) = spec;
}

/* ---------------------------------------------------------------- *
 * Vulkan entry points                                              *
 * ---------------------------------------------------------------- */

/* vkEnumerateInstanceVersion — Vulkan 1.1+ entry that returns the
 * implementation's supported API version as a packed u32
 * (variant << 29 | major << 22 | minor << 12 | patch). */
VkResult vkEnumerateInstanceVersion(UINT32* pApiVersion)
{
    const long long ok = vk_syscall2(VkOp_GetInstanceVersion, 0, (long long)(SIZE_T)pApiVersion);
    return (ok == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

/* vkEnumerateInstanceExtensionProperties / ...LayerProperties — the
 * two calls a Vulkan app makes BEFORE vkCreateInstance, to discover
 * what it may ask for. The v0 ICD negotiates no instance extensions
 * and exposes no layers, so both report a count of zero and succeed.
 *
 * They must EXIST even though they report nothing. Stock
 * `vulkaninfo.exe` resolves them with GetProcAddress and calls the
 * result without a NULL check (as the Vulkan loader contract permits
 * for core entry points) — with them absent from the export list it
 * called address 0 and died with an access violation at rip=0, on a
 * kernel whose Vulkan ICD was online and self-tested. Reporting zero
 * is both truthful and the shape every caller already handles: the
 * documented two-call idiom is "ask for the count, then allocate",
 * and a count of zero ends it. */
VkResult vkEnumerateInstanceExtensionProperties(const char* pLayerName, UINT32* pPropertyCount, void* pProperties)
{
    if (pPropertyCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (pLayerName != NULL && pLayerName[0] != '\0')
    {
        *pPropertyCount = 0;
        return VK_SUCCESS;
    }
    static const char* const kInstExtNames[3] = {
        "VK_KHR_surface",
        "VK_KHR_win32_surface",
        "VK_KHR_get_physical_device_properties2",
    };
    static const UINT32 kInstExtSpecs[3] = {25u, 6u, 1u};
    if (pProperties == NULL)
    {
        *pPropertyCount = 3u;
        return VK_SUCCESS;
    }
    const UINT32 cap = *pPropertyCount;
    const UINT32 give = (cap < 3u) ? cap : 3u;
    BYTE* out = (BYTE*)pProperties;
    for (UINT32 i = 0; i < give; ++i)
        dv_write_ext_prop(out + i * 260u, kInstExtNames[i], kInstExtSpecs[i]);
    *pPropertyCount = give;
    return (give < 3u) ? VK_INCOMPLETE : VK_SUCCESS;
}

VkResult vkEnumerateInstanceLayerProperties(UINT32* pPropertyCount, void* pProperties)
{
    (void)pProperties;
    if (pPropertyCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pPropertyCount = 0;
    return VK_SUCCESS;
}

/* The Vulkan `VkInstanceCreateInfo` struct is a tagged union with
 * a pNext chain. For v0 we ignore both — the kernel ICD has no
 * extensions to negotiate and the instance is a no-arg create. */
VkResult vkCreateInstance(const void* pCreateInfo, const void* pAllocator, VkInstance* pInstance)
{
    (void)pCreateInfo;
    (void)pAllocator;
    if (pInstance == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const long long ok = vk_syscall2(VkOp_CreateInstance, 0, (long long)(SIZE_T)pInstance);
    return (ok == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

void vkDestroyInstance(VkInstance instance, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall2(VkOp_DestroyInstance, 0, (long long)instance);
}

VkResult vkEnumeratePhysicalDevices(VkInstance instance, UINT32* pPhysicalDeviceCount,
                                    VkPhysicalDevice* pPhysicalDevices)
{
    if (pPhysicalDeviceCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const long long ok = vk_syscall4(VkOp_EnumeratePhysicalDevices, 0, (long long)instance,
                                     (long long)(SIZE_T)pPhysicalDeviceCount, (long long)(SIZE_T)pPhysicalDevices);
    return (ok == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

VkResult vkCreateDevice(VkPhysicalDevice physicalDevice, const void* pCreateInfo, const void* pAllocator,
                        VkDevice* pDevice)
{
    (void)pCreateInfo;
    (void)pAllocator;
    if (pDevice == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const long long ok = vk_syscall3(VkOp_CreateDevice, 0, (long long)physicalDevice, (long long)(SIZE_T)pDevice);
    return (ok == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

void vkDestroyDevice(VkDevice device, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall2(VkOp_DestroyDevice, 0, (long long)device);
}

void vkGetDeviceQueue(VkDevice device, UINT32 queueFamilyIndex, UINT32 queueIndex, VkQueue* pQueue)
{
    (void)queueFamilyIndex;
    (void)queueIndex;
    if (pQueue == NULL)
        return;
    (void)vk_syscall3(VkOp_GetDeviceQueue, 0, (long long)device, (long long)(SIZE_T)pQueue);
}

VkResult vkDeviceWaitIdle(VkDevice device)
{
    const long long ok = vk_syscall2(VkOp_DeviceWaitIdle, 0, (long long)device);
    return (ok == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

VkResult vkQueueWaitIdle(VkQueue queue)
{
    const long long ok = vk_syscall2(VkOp_QueueWaitIdle, 0, (long long)queue);
    return (ok == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

/* ---------------------------------------------------------------- *
 * vkGetInstanceProcAddr / vkGetDeviceProcAddr — string lookup.     *
 *                                                                  *
 * The Vulkan spec's preferred entry-point lookup. Returns a        *
 * function pointer to any Vulkan call by name; lets a caller       *
 * dlopen vulkan-1.dll, fetch one well-known entry by name, then    *
 * walk the rest indirectly. We match against the v0 set; unknown   *
 * names return NULL.                                               *
 * ---------------------------------------------------------------- */

typedef void (*PFN_vkVoidFunction)(void);

/* Forward declarations for the resource-create functions defined
 * after vkGetInstanceProcAddr — needed because the string-lookup
 * table refers to them by symbol. */
VkResult vkCreateShaderModule(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                              VkShaderModule* pShaderModule);
void vkDestroyShaderModule(VkDevice device, VkShaderModule module, const void* pAllocator);
VkResult vkAllocateMemory(VkDevice device, const void* pAllocateInfo, const void* pAllocator, VkDeviceMemory* pMemory);
void vkFreeMemory(VkDevice device, VkDeviceMemory memory, const void* pAllocator);
VkResult vkCreateBuffer(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkBuffer* pBuffer);
void vkDestroyBuffer(VkDevice device, VkBuffer buffer, const void* pAllocator);
VkResult vkBindBufferMemory(VkDevice device, VkBuffer buffer, VkDeviceMemory memory, VkDeviceSize memoryOffset);
VkResult vkMapMemory(VkDevice device, VkDeviceMemory memory, VkDeviceSize offset, VkDeviceSize size, DWORD flags,
                     void** ppData);
void vkUnmapMemory(VkDevice device, VkDeviceMemory memory);
VkResult vkCreateImage(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkImage* pImage);
void vkDestroyImage(VkDevice device, VkImage image, const void* pAllocator);
VkResult vkBindImageMemory(VkDevice device, VkImage image, VkDeviceMemory memory, VkDeviceSize memoryOffset);
VkResult vkCreateCommandPool(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkCommandPool* pPool);
void vkDestroyCommandPool(VkDevice device, VkCommandPool pool, const void* pAllocator);
VkResult vkAllocateCommandBuffers(VkDevice device, const void* pAllocateInfo, VkCommandBuffer* pCommandBuffers);
VkResult vkBeginCommandBuffer(VkCommandBuffer cb, const void* pBeginInfo);
VkResult vkEndCommandBuffer(VkCommandBuffer cb);
void vkCmdClearColorImage(VkCommandBuffer cb, VkImage image, DWORD imageLayout, const void* pColor, UINT32 rangeCount,
                          const void* pRanges);
VkResult vkQueueSubmit(VkQueue queue, UINT32 submitCount, const void* pSubmits, UINT64 fence);
VkResult vkCreatePipelineLayout(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                                VkPipelineLayout* pPipelineLayout);
void vkDestroyPipelineLayout(VkDevice device, VkPipelineLayout layout, const void* pAllocator);
VkResult vkCreateRenderPass(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                            VkRenderPass* pRenderPass);
void vkDestroyRenderPass(VkDevice device, VkRenderPass renderPass, const void* pAllocator);
VkResult vkCreateGraphicsPipelines(VkDevice device, UINT64 pipelineCache, UINT32 createInfoCount,
                                   const void* pCreateInfos, const void* pAllocator, VkPipeline* pPipelines);
VkResult vkCreateComputePipelines(VkDevice device, UINT64 pipelineCache, UINT32 createInfoCount,
                                  const void* pCreateInfos, const void* pAllocator, VkPipeline* pPipelines);
void vkDestroyPipeline(VkDevice device, VkPipeline pipeline, const void* pAllocator);
void vkCmdBindPipeline(VkCommandBuffer cb, DWORD pipelineBindPoint, VkPipeline pipeline);
void vkCmdDraw(VkCommandBuffer cb, UINT32 vertexCount, UINT32 instanceCount, UINT32 firstVertex, UINT32 firstInstance);
void vkCmdDispatch(VkCommandBuffer cb, UINT32 groupCountX, UINT32 groupCountY, UINT32 groupCountZ);
void vkCmdBindVertexBuffers(VkCommandBuffer cb, UINT32 firstBinding, UINT32 bindingCount, const VkBuffer* pBuffers,
                            const UINT64* pOffsets);
void vkCmdBindIndexBuffer(VkCommandBuffer cb, VkBuffer buffer, UINT64 offset, DWORD indexType);
void vkUpdateDescriptorSets(VkDevice device, UINT32 writeCount, const void* pWrites, UINT32 copyCount,
                            const void* pCopies);
VkResult vkCreateDescriptorSetLayout(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                                     VkDescriptorSetLayout* pSetLayout);
void vkDestroyDescriptorSetLayout(VkDevice device, VkDescriptorSetLayout layout, const void* pAllocator);
VkResult vkCreateDescriptorPool(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                                VkDescriptorPool* pDescriptorPool);
void vkDestroyDescriptorPool(VkDevice device, VkDescriptorPool pool, const void* pAllocator);
VkResult vkAllocateDescriptorSets(VkDevice device, const void* pAllocateInfo, VkDescriptorSet* pDescriptorSets);
void vkCmdBindDescriptorSets(VkCommandBuffer cb, DWORD pipelineBindPoint, VkPipelineLayout layout, UINT32 firstSet,
                             UINT32 descriptorSetCount, const VkDescriptorSet* pDescriptorSets,
                             UINT32 dynamicOffsetCount, const UINT32* pDynamicOffsets);

static DV_NO_BUILTIN inline int dv_streq(const char* a, const char* b)
{
    if (a == NULL || b == NULL)
        return 0;
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return (*a == '\0') && (*b == '\0');
}

static PFN_vkVoidFunction dv_lookup_vk_proc(const char* pName);

PFN_vkVoidFunction vkGetInstanceProcAddr(VkInstance instance, const char* pName)
{
    (void)instance;
    return dv_lookup_vk_proc(pName);
}

PFN_vkVoidFunction vkGetDeviceProcAddr(VkDevice device, const char* pName)
{
    (void)device;
    return dv_lookup_vk_proc(pName);
}

/* DuetOS-only diagnostic accessor: read one Vulkan stats counter
 * by id. Mirrors the kernel-side VkStatsCounter enum. Useful for
 * a userland smoke test to verify the syscall path is alive. */
UINT64 DuetOS_Vk_GetStatsCounter(UINT32 counter_id)
{
    return (UINT64)vk_syscall2(VkOp_GetStatsCounter, 0, (long long)counter_id);
}

/* DuetOS-only proof-of-concept thunk: clear the framebuffer to
 * a packed 0xAARRGGBB color via the Vulkan ICD's same path that
 * vkCmdClearColorImage takes for scanout-backed images. Lets
 * d3d11's ClearRenderTargetView route through Vulkan without
 * building the full Instance->Device->CmdBuf->Submit ladder.
 * Returns 1 on success, 0 if the caller lacks the scanout privilege,
 * the framebuffer is unavailable, or the desktop does not own the
 * screen (login gate, security prompt, secure screen, text console). */
INT DuetOS_Vk_ClearFramebufferRgba(DWORD argb)
{
    return (INT)vk_syscall2(VkOp_ClearFramebufferRgba, 0, (long long)argb);
}

/* DuetOS-only WSI v0 thunks. The full vkCreateSwapchainKHR /
 * vkAcquireNextImageKHR / vkQueuePresentKHR ladder needs
 * shared-memory marshalling that v0 SYS_VK_CALL doesn't cover;
 * for now the simpler "create a Duet-flavoured surface + flush
 * the framebuffer" pair lets a Vulkan PE drive the compositor
 * presentation path without building the full ladder. */

/* Create a DuetOS Vulkan surface — the single platform-agnostic
 * surface bound to the kernel framebuffer (see Vulkan-ICD wiki's
 * WSI section). Returns 1 on success and writes the VkSurfaceKHR
 * handle to *pSurfaceOut. */
INT DuetOS_Vk_CreateSurface(VkInstance instance, UINT64* pSurfaceOut)
{
    if (pSurfaceOut == NULL)
        return 0;
    return (INT)vk_syscall3(VkOp_CreateSurfaceDuet, 0, (long long)instance, (long long)(SIZE_T)pSurfaceOut);
}

void DuetOS_Vk_DestroySurface(VkInstance instance, UINT64 surface)
{
    (void)vk_syscall3(VkOp_DestroySurface, 0, (long long)instance, (long long)surface);
}

/* Flush whatever's currently in the framebuffer through the
 * compositor present hook. Equivalent to vkQueuePresentKHR on a
 * single-image swapchain. */
INT DuetOS_Vk_Present(void)
{
    return (INT)vk_syscall2(VkOp_Present, 0, 0);
}

/* ---------------------------------------------------------------- *
 * Resource create / destroy thunks                                 *
 * ---------------------------------------------------------------- */

/* vkCreateShaderModule — copy the SPIR-V word stream in via a
 * syscall argument; the kernel ICD takes its own copy and parses
 * for the v1 interpreter. Returns VK_SUCCESS / a Vulkan error. */
VkResult vkCreateShaderModule(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                              VkShaderModule* pShaderModule)
{
    (void)pAllocator;
    if (pCreateInfo == NULL || pShaderModule == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    /* VkShaderModuleCreateInfo layout: sType(4), pNext(8 — pointer
     * pad), flags(4), codeSize(8 — SIZE_T), pCode(8 — pointer).
     * We pull the codeSize + pCode by hand to avoid pulling in the
     * full Vulkan headers.
     *
     *   offset 0:  VkStructureType sType
     *   offset 4:  padding (alignment to pNext)
     *   offset 8:  const void* pNext
     *   offset 16: VkShaderModuleCreateFlags flags
     *   offset 24: size_t codeSize
     *   offset 32: const u32* pCode
     */
    const BYTE* ci = (const BYTE*)pCreateInfo;
    const SIZE_T code_size = *(const SIZE_T*)(ci + 24);
    const void* code = *(const void* const*)(ci + 32);
    const long long h =
        vk_syscall4(VkOp_CreateShaderModule, 0, (long long)device, (long long)(SIZE_T)code, (long long)code_size);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pShaderModule = (VkShaderModule)h;
    return VK_SUCCESS;
}

void vkDestroyShaderModule(VkDevice device, VkShaderModule module, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroyShaderModule, 0, (long long)device, (long long)module);
}

/* vkAllocateMemory — fixed memory type 1 (host-visible coherent
 * in the v0 ICD). pAllocateInfo's allocationSize is at offset 16
 * in VkMemoryAllocateInfo. */
VkResult vkAllocateMemory(VkDevice device, const void* pAllocateInfo, const void* pAllocator, VkDeviceMemory* pMemory)
{
    (void)pAllocator;
    if (pAllocateInfo == NULL || pMemory == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* ai = (const BYTE*)pAllocateInfo;
    const UINT64 size = *(const UINT64*)(ai + 16);
    const long long h = vk_syscall3(VkOp_AllocateMemory, 0, (long long)device, (long long)size);
    if (h == 0)
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    *pMemory = (VkDeviceMemory)h;
    return VK_SUCCESS;
}

void vkFreeMemory(VkDevice device, VkDeviceMemory memory, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_FreeMemory, 0, (long long)device, (long long)memory);
}

#define DV_TRACK_CAP 128
struct dv_buf_meta
{
    VkBuffer buf;
    UINT64 size;
    int in_use;
};
struct dv_img_meta
{
    VkImage img;
    UINT32 w;
    UINT32 h;
    UINT32 fmt;
    int in_use;
};
static struct dv_buf_meta s_buf_meta[DV_TRACK_CAP];
static struct dv_img_meta s_img_meta[DV_TRACK_CAP];

static void dv_track_buf(VkBuffer buf, UINT64 size)
{
    for (int i = 0; i < DV_TRACK_CAP; ++i)
    {
        if (!s_buf_meta[i].in_use)
        {
            s_buf_meta[i].buf = buf;
            s_buf_meta[i].size = size;
            s_buf_meta[i].in_use = 1;
            return;
        }
    }
}

static void dv_untrack_buf(VkBuffer buf)
{
    for (int i = 0; i < DV_TRACK_CAP; ++i)
    {
        if (s_buf_meta[i].in_use && s_buf_meta[i].buf == buf)
            s_buf_meta[i].in_use = 0;
    }
}

static void dv_track_img(VkImage img, UINT32 w, UINT32 h, UINT32 fmt)
{
    for (int i = 0; i < DV_TRACK_CAP; ++i)
    {
        if (!s_img_meta[i].in_use)
        {
            s_img_meta[i].img = img;
            s_img_meta[i].w = w;
            s_img_meta[i].h = h;
            s_img_meta[i].fmt = fmt;
            s_img_meta[i].in_use = 1;
            return;
        }
    }
}

static void dv_untrack_img(VkImage img)
{
    for (int i = 0; i < DV_TRACK_CAP; ++i)
    {
        if (s_img_meta[i].in_use && s_img_meta[i].img == img)
            s_img_meta[i].in_use = 0;
    }
}

/* vkCreateBuffer — pCreateInfo VkBufferCreateInfo: size at offset 24. */
VkResult vkCreateBuffer(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkBuffer* pBuffer)
{
    (void)pAllocator;
    if (pCreateInfo == NULL || pBuffer == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* ci = (const BYTE*)pCreateInfo;
    const UINT64 size = *(const UINT64*)(ci + 24);
    const long long h = vk_syscall3(VkOp_CreateBuffer, 0, (long long)device, (long long)size);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pBuffer = (VkBuffer)h;
    dv_track_buf(*pBuffer, size);
    return VK_SUCCESS;
}

void vkDestroyBuffer(VkDevice device, VkBuffer buffer, const void* pAllocator)
{
    (void)pAllocator;
    dv_untrack_buf(buffer);
    (void)vk_syscall3(VkOp_DestroyBuffer, 0, (long long)device, (long long)buffer);
}

VkResult vkBindBufferMemory(VkDevice device, VkBuffer buffer, VkDeviceMemory memory, VkDeviceSize memoryOffset)
{
    const long long ok = vk_syscall5(VkOp_BindBufferMemory, 0, (long long)device, (long long)buffer, (long long)memory,
                                     (long long)memoryOffset);
    return (ok == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

VkResult vkMapMemory(VkDevice device, VkDeviceMemory memory, VkDeviceSize offset, VkDeviceSize size, DWORD flags,
                     void** ppData)
{
    (void)size;
    (void)flags;
    if (ppData == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const long long p = vk_syscall3(VkOp_MapMemory, 0, (long long)device, (long long)memory);
    if (p == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *ppData = (void*)((BYTE*)(SIZE_T)p + offset);
    return VK_SUCCESS;
}

void vkUnmapMemory(VkDevice device, VkDeviceMemory memory)
{
    (void)vk_syscall3(VkOp_UnmapMemory, 0, (long long)device, (long long)memory);
}

/* vkCreateImage — VkImageCreateInfo (x64 MSVC/Vulkan ABI):
 * format at offset 24, extent (w, h, d) at offset 28,
 * mipLevels at 40, arrayLayers at 44, samples at 48, usage at 56. */
VkResult vkCreateImage(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkImage* pImage)
{
    (void)pAllocator;
    if (pCreateInfo == NULL || pImage == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* ci = (const BYTE*)pCreateInfo;
    const UINT32 fmt = *(const UINT32*)(ci + 24);
    UINT32 width = *(const UINT32*)(ci + 28);
    UINT32 height = *(const UINT32*)(ci + 32);
    if (width == 0)
        width = 1u;
    if (height == 0)
        height = 1u;
    const long long h = vk_syscall5(VkOp_CreateImage, 0, (long long)device, (long long)width, (long long)height, 0);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pImage = (VkImage)h;
    dv_track_img(*pImage, width, height, fmt);
    return VK_SUCCESS;
}

void vkDestroyImage(VkDevice device, VkImage image, const void* pAllocator)
{
    (void)pAllocator;
    dv_untrack_img(image);
    (void)vk_syscall3(VkOp_DestroyImage, 0, (long long)device, (long long)image);
}

VkResult vkBindImageMemory(VkDevice device, VkImage image, VkDeviceMemory memory, VkDeviceSize memoryOffset)
{
    const long long ok = vk_syscall5(VkOp_BindImageMemory, 0, (long long)device, (long long)image, (long long)memory,
                                     (long long)memoryOffset);
    return (ok == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

/* Command pool / buffer / submit ladder. */

VkResult vkCreateCommandPool(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkCommandPool* pPool)
{
    (void)pCreateInfo;
    (void)pAllocator;
    if (pPool == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const long long h = vk_syscall2(VkOp_CreateCommandPool, 0, (long long)device);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pPool = (VkCommandPool)h;
    return VK_SUCCESS;
}

void vkDestroyCommandPool(VkDevice device, VkCommandPool pool, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroyCommandPool, 0, (long long)device, (long long)pool);
}

/* vkAllocateCommandBuffers — pAllocateInfo VkCommandBufferAllocateInfo:
 * commandPool at offset 16, commandBufferCount at offset 28.
 * v0 honors only the first one (returns one VkCommandBuffer). */
VkResult vkAllocateCommandBuffers(VkDevice device, const void* pAllocateInfo, VkCommandBuffer* pCommandBuffers)
{
    if (pAllocateInfo == NULL || pCommandBuffers == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* ai = (const BYTE*)pAllocateInfo;
    const VkCommandPool pool = *(const VkCommandPool*)(ai + 16);
    const UINT32 count = *(const UINT32*)(ai + 28);
    const UINT32 n = (count == 0) ? 1u : count;
    for (UINT32 i = 0; i < n; ++i)
    {
        const long long h = vk_syscall3(VkOp_AllocateCommandBuffer, 0, (long long)device, (long long)pool);
        if (h == 0)
            return VK_ERROR_INITIALIZATION_FAILED;
        pCommandBuffers[i] = (VkCommandBuffer)h;
    }
    return VK_SUCCESS;
}

VkResult vkBeginCommandBuffer(VkCommandBuffer cb, const void* pBeginInfo)
{
    (void)pBeginInfo;
    const long long ok = vk_syscall2(VkOp_BeginCommandBuffer, 0, (long long)cb);
    return (ok == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

VkResult vkEndCommandBuffer(VkCommandBuffer cb)
{
    /* 2 = a vkCmd* call since Begin was refused for lack of memory (kernel
     * OpEndCommandBuffer). The buffer is not executable. */
    const long long rv = vk_syscall2(VkOp_EndCommandBuffer, 0, (long long)cb);
    if (rv == 2)
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    return (rv == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

static UINT32 dv_pack_clear_argb(const float* color)
{
    UINT32 argb = 0;
    for (int i = 0; i < 4; ++i)
    {
        float c = color[i];
        if (!(c > 0.f)) /* NaN too */
            c = 0.f;
        else if (c > 1.f)
            c = 1.f;
        const UINT32 q = (UINT32)(c * 255.f + 0.49f); /* as dxr_unorm8 in dx_raster.h */
        const int sh = (i == 0) ? 16 : (i == 1) ? 8 : (i == 2) ? 0 : 24;
        argb |= (q << sh);
    }
    return argb;
}

void vkCmdClearColorImage(VkCommandBuffer cb, VkImage image, DWORD /*VkImageLayout*/ imageLayout, const void* pColor,
                          UINT32 rangeCount, const void* pRanges)
{
    (void)imageLayout;
    (void)rangeCount;
    (void)pRanges;
    if (pColor == NULL)
        return;
    const UINT32 argb = dv_pack_clear_argb((const float*)pColor);
    (void)vk_syscall4(VkOp_CmdClearColorImage, 0, (long long)cb, (long long)image, (long long)argb);
}

VkResult vkQueueSubmit(VkQueue queue, UINT32 submitCount, const void* pSubmits, UINT64 fence)
{
    if (submitCount > 0u && pSubmits == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (submitCount == 0u)
    {
        const long long ok = vk_syscall5(VkOp_QueueSubmitWithFence, 0, (long long)queue, 0, 0, (long long)fence);
        return (ok == 1) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
    }
    /* VkSubmitInfo (72 bytes on x64): commandBufferCount at +40, pCommandBuffers at +48. */
    const BYTE* subs = (const BYTE*)pSubmits;
    for (UINT32 i = 0; i < submitCount; ++i)
    {
        const BYTE* s = subs + i * 72u;
        const UINT32 cb_count = *(const UINT32*)(s + 40);
        const VkCommandBuffer* cbs = *(const VkCommandBuffer* const*)(s + 48);
        if (cb_count > 0u && cbs == NULL)
            return VK_ERROR_INITIALIZATION_FAILED;
        const UINT64 f = (i + 1u == submitCount) ? fence : 0u;
        const long long ok = vk_syscall5(VkOp_QueueSubmitWithFence, 0, (long long)queue, (long long)cb_count,
                                         (long long)(SIZE_T)cbs, (long long)f);
        if (ok == 2) /* the commands were cut short: work budget of one submit */
            return VK_ERROR_DEVICE_LOST;
        if (ok != 1)
            return VK_ERROR_INITIALIZATION_FAILED;
    }
    return VK_SUCCESS;
}

/* Pipeline / render pass / draw. A graphics pipeline carries its
 * fixed state to the kernel (dv_translate_pipeline_state); layouts
 * and render passes are still handles only (descriptor set layouts,
 * render pass attachments). The pipeline-layout
 * + render-pass + pipeline handles still flow through so a real
 * Vulkan PE's create chain compiles cleanly. */

VkResult vkCreatePipelineLayout(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                                VkPipelineLayout* pPipelineLayout)
{
    (void)pCreateInfo;
    (void)pAllocator;
    if (pPipelineLayout == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const long long h = vk_syscall2(VkOp_CreatePipelineLayout, 0, (long long)device);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pPipelineLayout = (VkPipelineLayout)h;
    return VK_SUCCESS;
}

void vkDestroyPipelineLayout(VkDevice device, VkPipelineLayout layout, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroyPipelineLayout, 0, (long long)device, (long long)layout);
}

VkResult vkCreateRenderPass(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkRenderPass* pRenderPass)
{
    (void)pCreateInfo;
    (void)pAllocator;
    if (pRenderPass == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const long long h = vk_syscall2(VkOp_CreateRenderPass, 0, (long long)device);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pRenderPass = (VkRenderPass)h;
    return VK_SUCCESS;
}

void vkDestroyRenderPass(VkDevice device, VkRenderPass renderPass, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroyRenderPass, 0, (long long)device, (long long)renderPass);
}

/* Argument block of VkOp_SetPipelineState: VkPipelineStateDuet in
 * kernel/subsystems/graphics/graphics.h. All members are 32 bits wide; floats
 * travel as their bits. */
struct dv_pipeline_state
{
    UINT32 size;
    UINT32 flags; /* DV_PIPE_* */
    UINT32 topology;
    UINT32 cull_mode;
    UINT32 front_face;
    UINT32 depth_compare;
    UINT32 stencil_front[7]; /* VkStencilOpState */
    UINT32 stencil_back[7];
    UINT32 blend[6]; /* src colour, dst colour, colour op, src alpha, dst alpha, alpha op */
    UINT32 color_write_mask;
    UINT32 viewport[6]; /* VkViewport */
    UINT32 scissor[4];  /* VkRect2D */
    UINT32 binding_count;
    UINT32 attribute_count;
    UINT32 bindings[4][3];   /* VkVertexInputBindingDescription */
    UINT32 attributes[8][4]; /* VkVertexInputAttributeDescription */
};
_Static_assert(sizeof(struct dv_pipeline_state) == 332, "VkPipelineStateDuet");

#define DV_PIPE_RASTER_DISCARD 0x01u
#define DV_PIPE_PRIMITIVE_RESTART 0x02u
#define DV_PIPE_DEPTH_TEST 0x04u
#define DV_PIPE_DEPTH_WRITE 0x08u
#define DV_PIPE_STENCIL_TEST 0x10u
#define DV_PIPE_BLEND 0x20u
#define DV_PIPE_DYNAMIC_VIEWPORT 0x40u
#define DV_PIPE_DYNAMIC_SCISSOR 0x80u

static inline UINT32 dv_rd32(const BYTE* base, UINT32 offset)
{
    return *(const UINT32*)(base + offset);
}

static inline const BYTE* dv_rdptr(const BYTE* base, UINT32 offset)
{
    return *(const BYTE* const*)(base + offset);
}

static DV_NO_BUILTIN void dv_copy_u32(UINT32* dst, const BYTE* src, UINT32 count)
{
    for (UINT32 i = 0; i < count; ++i)
        dst[i] = dv_rd32(src, i * 4u);
}

/* VkPipelineDynamicStateCreateInfo: dynamicStateCount@20, pDynamicStates@24.
 * Sets *stencil when a stencil mask or reference is dynamic. 0 for a state that
 * has no command here. */
static int dv_read_dynamic_state(const BYTE* dyn, struct dv_pipeline_state* s, int* stencil)
{
    const UINT32 count = dv_rd32(dyn, 20);
    const BYTE* states = dv_rdptr(dyn, 24);
    if (count > 0u && states == NULL)
        return 0;
    for (UINT32 i = 0; i < count; ++i)
    {
        switch (dv_rd32(states, i * 4u))
        {
        case 0: /* VIEWPORT */
            s->flags |= DV_PIPE_DYNAMIC_VIEWPORT;
            break;
        case 1: /* SCISSOR */
            s->flags |= DV_PIPE_DYNAMIC_SCISSOR;
            break;
        case 2: /* LINE_WIDTH: triangles only */
        case 3: /* DEPTH_BIAS, BLEND_CONSTANTS, DEPTH_BOUNDS: a pipeline */
        case 4: /* that uses one of them is refused anyway */
        case 5:
            break;
        case 6: /* STENCIL_COMPARE_MASK, _WRITE_MASK, _REFERENCE */
        case 7:
        case 8:
            *stencil = 1;
            break;
        default:
            return 0;
        }
    }
    return 1;
}

/* VkPipelineVertexInputStateCreateInfo: bindingCount@20, pBindings@24 (12 bytes
 * each), attributeCount@32, pAttributes@40 (16 bytes each). */
static int dv_read_vertex_input(const BYTE* vi, struct dv_pipeline_state* s)
{
    const UINT32 binding_count = dv_rd32(vi, 20);
    const BYTE* bindings = dv_rdptr(vi, 24);
    const UINT32 attribute_count = dv_rd32(vi, 32);
    const BYTE* attributes = dv_rdptr(vi, 40);
    if (binding_count > 4u || attribute_count > 8u || (binding_count > 0u && bindings == NULL) ||
        (attribute_count > 0u && attributes == NULL))
        return 0;
    s->binding_count = binding_count;
    s->attribute_count = attribute_count;
    for (UINT32 i = 0; i < binding_count; ++i)
        dv_copy_u32(s->bindings[i], bindings + i * 12u, 3u);
    for (UINT32 i = 0; i < attribute_count; ++i)
        dv_copy_u32(s->attributes[i], attributes + i * 16u, 4u);
    return 1;
}

/* The state a pipeline draws pixels with; not read when the rasterizer discards.
 * ci is the VkGraphicsPipelineCreateInfo: pViewportState@56, pMultisampleState@72,
 * pDepthStencilState@80, pColorBlendState@88. */
static int dv_read_raster_state(const BYTE* ci, struct dv_pipeline_state* s, int dynamic_stencil)
{
    /* VkPipelineViewportStateCreateInfo: viewportCount@20, pViewports@24,
     * scissorCount@32, pScissors@40. Draws use viewport 0 and scissor 0. */
    const BYTE* vp = dv_rdptr(ci, 56);
    if (vp != NULL && (dv_rd32(vp, 20) > 1u || dv_rd32(vp, 32) > 1u))
        return 0;
    if ((s->flags & DV_PIPE_DYNAMIC_VIEWPORT) == 0u)
    {
        if (vp == NULL || dv_rd32(vp, 20) != 1u || dv_rdptr(vp, 24) == NULL)
            return 0;
        dv_copy_u32(s->viewport, dv_rdptr(vp, 24), 6u);
    }
    if ((s->flags & DV_PIPE_DYNAMIC_SCISSOR) == 0u)
    {
        if (vp == NULL || dv_rd32(vp, 32) != 1u || dv_rdptr(vp, 40) == NULL)
            return 0;
        dv_copy_u32(s->scissor, dv_rdptr(vp, 40), 4u);
    }
    /* VkPipelineMultisampleStateCreateInfo: rasterizationSamples@20,
     * pSampleMask@32, alphaToCoverageEnable@40, alphaToOneEnable@44. */
    const BYTE* ms = dv_rdptr(ci, 72);
    if (ms != NULL)
    {
        const BYTE* mask = dv_rdptr(ms, 32);
        if (dv_rd32(ms, 20) != 1u || dv_rd32(ms, 40) != 0u || dv_rd32(ms, 44) != 0u ||
            (mask != NULL && (dv_rd32(mask, 0) & 1u) == 0u))
            return 0;
    }
    /* VkPipelineDepthStencilStateCreateInfo: depthTestEnable@20, depthWriteEnable@24,
     * depthCompareOp@28, depthBoundsTestEnable@32, stencilTestEnable@36, front@40,
     * back@68. Without it there is no depth or stencil attachment. */
    const BYTE* ds = dv_rdptr(ci, 80);
    if (ds != NULL)
    {
        if (dv_rd32(ds, 32) != 0u)
            return 0;
        if (dv_rd32(ds, 20) != 0u)
            s->flags |= DV_PIPE_DEPTH_TEST;
        if (dv_rd32(ds, 24) != 0u)
            s->flags |= DV_PIPE_DEPTH_WRITE;
        s->depth_compare = dv_rd32(ds, 28);
        if (dv_rd32(ds, 36) != 0u)
        {
            /* vkCmdSetStencil* do not exist here, so the numbers must be fixed. */
            if (dynamic_stencil)
                return 0;
            s->flags |= DV_PIPE_STENCIL_TEST;
        }
        dv_copy_u32(s->stencil_front, ds + 40, 7u);
        dv_copy_u32(s->stencil_back, ds + 68, 7u);
    }
    /* VkPipelineColorBlendStateCreateInfo: logicOpEnable@20, attachmentCount@28,
     * pAttachments@32 (32 bytes each: blendEnable, six factors and ops,
     * colorWriteMask). One colour attachment. */
    s->color_write_mask = 0xFu;
    const BYTE* cb = dv_rdptr(ci, 88);
    if (cb != NULL)
    {
        const BYTE* att = dv_rdptr(cb, 32);
        if (dv_rd32(cb, 20) != 0u || dv_rd32(cb, 28) > 1u)
            return 0;
        if (dv_rd32(cb, 28) == 1u)
        {
            if (att == NULL)
                return 0;
            if (dv_rd32(att, 0) != 0u)
                s->flags |= DV_PIPE_BLEND;
            dv_copy_u32(s->blend, att + 4, 6u);
            s->color_write_mask = dv_rd32(att, 28) & 0xFu;
        }
    }
    return 1;
}

/* Translate a VkGraphicsPipelineCreateInfo (144 bytes): pVertexInputState@32,
 * pInputAssemblyState@40, pRasterizationState@64, pDynamicState@96, and the
 * states dv_read_raster_state takes. 0 for state that cannot be drawn: the
 * kernel checks the numbers it is given, and what it has no number for (wire
 * frame, depth bias, several samples, ...) is refused here, so that a program
 * hears it at creation instead of seeing a wrong picture. */
static int dv_translate_pipeline_state(const BYTE* ci, struct dv_pipeline_state* s)
{
    dv_zero(s, sizeof(*s));
    s->size = (UINT32)sizeof(*s);
    const BYTE* vi = dv_rdptr(ci, 32);
    const BYTE* ia = dv_rdptr(ci, 40);
    const BYTE* rs = dv_rdptr(ci, 64);
    const BYTE* dyn = dv_rdptr(ci, 96);
    if (ia == NULL || rs == NULL)
        return 0;
    /* VkPipelineInputAssemblyStateCreateInfo: topology@20, primitiveRestartEnable@24. */
    s->topology = dv_rd32(ia, 20);
    if (dv_rd32(ia, 24) != 0u)
        s->flags |= DV_PIPE_PRIMITIVE_RESTART;
    /* VkPipelineRasterizationStateCreateInfo: depthClampEnable@20,
     * rasterizerDiscardEnable@24, polygonMode@28, cullMode@32, frontFace@36,
     * depthBiasEnable@40. */
    if (dv_rd32(rs, 20) != 0u || dv_rd32(rs, 28) != 0u || dv_rd32(rs, 40) != 0u)
        return 0;
    if (dv_rd32(rs, 24) != 0u)
        s->flags |= DV_PIPE_RASTER_DISCARD;
    s->cull_mode = dv_rd32(rs, 32);
    s->front_face = dv_rd32(rs, 36);
    int dynamic_stencil = 0;
    if (dyn != NULL && !dv_read_dynamic_state(dyn, s, &dynamic_stencil))
        return 0;
    if (vi != NULL && !dv_read_vertex_input(vi, s))
        return 0;
    if ((s->flags & DV_PIPE_RASTER_DISCARD) != 0u)
        return 1;
    return dv_read_raster_state(ci, s, dynamic_stencil);
}

/* vkCreateGraphicsPipelines — VkGraphicsPipelineCreateInfo (144 bytes):
 * stageCount@20, pStages@24 (contiguous VkPipelineShaderStageCreateInfo[], stride 48:
 * stage@20, module@24), layout@104; the rest in dv_translate_pipeline_state. */
VkResult vkCreateGraphicsPipelines(VkDevice device, UINT64 pipelineCache, UINT32 createInfoCount,
                                   const void* pCreateInfos, const void* pAllocator, VkPipeline* pPipelines)
{
    (void)pipelineCache;
    (void)pAllocator;
    if (pCreateInfos == NULL || pPipelines == NULL || createInfoCount == 0u)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* infos = (const BYTE*)pCreateInfos;
    for (UINT32 p = 0; p < createInfoCount; ++p)
    {
        const BYTE* ci = infos + (SIZE_T)p * 144u;
        const UINT32 stage_count = dv_rd32(ci, 20);
        const BYTE* p_stages = dv_rdptr(ci, 24);
        const VkPipelineLayout layout = *(const VkPipelineLayout*)(ci + 104);
        VkShaderModule vs = 0, fs = 0;
        if (p_stages != NULL)
        {
            for (UINT32 i = 0; i < stage_count; ++i)
            {
                const BYTE* st = p_stages + (SIZE_T)i * 48u;
                const UINT32 stage_bits = dv_rd32(st, 20);
                const VkShaderModule m = *(const VkShaderModule*)(st + 24);
                if (stage_bits == 0x01u)
                    vs = m;
                else if (stage_bits == 0x10u)
                    fs = m;
            }
        }
        struct dv_pipeline_state state;
        VkResult result = VK_ERROR_FEATURE_NOT_PRESENT;
        long long h = 0;
        if (dv_translate_pipeline_state(ci, &state))
        {
            result = VK_ERROR_INITIALIZATION_FAILED;
            h = vk_syscall5(VkOp_CreateGraphicsPipeline, 0, (long long)device, (long long)layout, (long long)vs,
                            (long long)fs);
            if (h != 0 && vk_syscall3(VkOp_SetPipelineState, 0, h, (long long)(SIZE_T)&state) != 1)
            {
                (void)vk_syscall3(VkOp_DestroyPipeline, 0, (long long)device, h);
                h = 0;
                result = VK_ERROR_FEATURE_NOT_PRESENT;
            }
        }
        if (h == 0)
        {
            for (UINT32 k = p; k < createInfoCount; ++k)
                pPipelines[k] = 0;
            return result;
        }
        pPipelines[p] = (VkPipeline)h;
    }
    return VK_SUCCESS;
}

/* VkComputePipelineCreateInfo (96 bytes): stage.module@48, layout@72. */
VkResult vkCreateComputePipelines(VkDevice device, UINT64 pipelineCache, UINT32 createInfoCount,
                                  const void* pCreateInfos, const void* pAllocator, VkPipeline* pPipelines)
{
    (void)pipelineCache;
    (void)pAllocator;
    if (pCreateInfos == NULL || pPipelines == NULL || createInfoCount == 0u)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* infos = (const BYTE*)pCreateInfos;
    for (UINT32 p = 0; p < createInfoCount; ++p)
    {
        const BYTE* ci = infos + p * 96u;
        const VkShaderModule cs = *(const VkShaderModule*)(ci + 48);
        const VkPipelineLayout layout = *(const VkPipelineLayout*)(ci + 72);
        const long long h =
            vk_syscall4(VkOp_CreateComputePipeline, 0, (long long)device, (long long)layout, (long long)cs);
        if (h == 0)
        {
            for (UINT32 k = p; k < createInfoCount; ++k)
                pPipelines[k] = 0;
            return VK_ERROR_INITIALIZATION_FAILED;
        }
        pPipelines[p] = (VkPipeline)h;
    }
    return VK_SUCCESS;
}

void vkDestroyPipeline(VkDevice device, VkPipeline pipeline, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroyPipeline, 0, (long long)device, (long long)pipeline);
}

void vkCmdBindPipeline(VkCommandBuffer cb, DWORD pipelineBindPoint, VkPipeline pipeline)
{
    (void)pipelineBindPoint;
    (void)vk_syscall3(VkOp_CmdBindPipeline, 0, (long long)cb, (long long)pipeline);
}

void vkCmdDraw(VkCommandBuffer cb, UINT32 vertexCount, UINT32 instanceCount, UINT32 firstVertex, UINT32 firstInstance)
{
    if (instanceCount == 0u)
        return;
    (void)vk_syscall4(VkOp_CmdDrawInstanced, 0, (long long)cb, dv_pack32(vertexCount, firstVertex),
                      dv_pack32(instanceCount, firstInstance));
}

void vkCmdDispatch(VkCommandBuffer cb, UINT32 groupCountX, UINT32 groupCountY, UINT32 groupCountZ)
{
    (void)vk_syscall5(VkOp_CmdDispatch, 0, (long long)cb, (long long)groupCountX, (long long)groupCountY,
                      (long long)groupCountZ);
}

/* vkCmdBindVertexBuffers — one call per binding; the kernel refuses a binding
 * number it has no slot for. */
void vkCmdBindVertexBuffers(VkCommandBuffer cb, UINT32 firstBinding, UINT32 bindingCount, const VkBuffer* pBuffers,
                            const UINT64* pOffsets)
{
    if (pBuffers == NULL)
        return;
    /* No device has more than 32 bindings; the count is the program's number. */
    for (UINT32 i = 0; i < bindingCount && i < 32u; ++i)
    {
        const UINT64 offset = (pOffsets != NULL) ? pOffsets[i] : 0u;
        (void)vk_syscall5(VkOp_CmdBindVertexBuffer, 0, (long long)cb, (long long)(firstBinding + i),
                          (long long)pBuffers[i], (long long)offset);
    }
}

void vkCmdBindIndexBuffer(VkCommandBuffer cb, VkBuffer buffer, UINT64 offset, DWORD indexType)
{
    (void)vk_syscall5(VkOp_CmdBindIndexBuffer, 0, (long long)cb, (long long)buffer, (long long)offset,
                      (long long)indexType);
}

/* vkUpdateDescriptorSets — multi-write API; v0 walks the array
 * and forwards one Update per entry. VkWriteDescriptorSet:
 *   dstSet at offset 16, dstBinding at 24, descriptorType at 36,
 *   pImageInfo at 40 (8-byte ptr), pBufferInfo at 48.
 * v0 supports image-info (CombinedImageSampler) — extract the
 * image-view from pImageInfo->imageView (at offset 8 of
 * VkDescriptorImageInfo). */
void vkUpdateDescriptorSets(VkDevice device, UINT32 writeCount, const void* pWrites, UINT32 copyCount,
                            const void* pCopies)
{
    (void)device;
    /* GAP: VkCopyDescriptorSet entries are dropped here. The kernel
     * VkUpdateDescriptorSets applies copies, but no kVkOp carries them
     * across the syscall boundary yet: follow-up that adds a copy-carrying kVkOp
     * (abi/native_syscalls.json and the kernel handler are owned by other
     * lanes). */
    (void)copyCount;
    (void)pCopies;
    if (pWrites == NULL)
        return;
    const BYTE* w = (const BYTE*)pWrites;
    for (UINT32 i = 0; i < writeCount; ++i)
    {
        const BYTE* this_w = w + i * 64u;
        const VkDescriptorSet set = *(const VkDescriptorSet*)(this_w + 16);
        const UINT32 binding = *(const UINT32*)(this_w + 24);
        const UINT32 cnt = *(const UINT32*)(this_w + 32);
        const UINT32 type = *(const UINT32*)(this_w + 36);
        const BYTE* p_image = *(const BYTE* const*)(this_w + 40);
        const BYTE* p_buffer = *(const BYTE* const*)(this_w + 48);
        const UINT32 n = (cnt > 0u) ? cnt : 1u;
        const int is_buf = (type == 6u || type == 7u || type == 8u || type == 9u);
        for (UINT32 j = 0; j < n; ++j)
        {
            if ((is_buf || p_image == NULL) && p_buffer != NULL)
            {
                const UINT64 handle = *(const UINT64*)(p_buffer + j * 24u + 0u);
                (void)vk_syscall5(VkOp_UpdateDescriptorSet, 0, (long long)set, (long long)(binding + j),
                                  (long long)type, (long long)handle);
            }
            else if (p_image != NULL)
            {
                const UINT64 sampler = *(const UINT64*)(p_image + j * 24u + 0u);
                const UINT64 view = *(const UINT64*)(p_image + j * 24u + 8u);
                if (view != 0)
                {
                    (void)vk_syscall5(VkOp_UpdateDescriptorSetSampled, 0, (long long)set, dv_pack32(type, binding + j),
                                      (long long)view, (long long)sampler);
                }
                else
                {
                    (void)vk_syscall5(VkOp_UpdateDescriptorSet, 0, (long long)set, (long long)(binding + j),
                                      (long long)type, (long long)sampler);
                }
            }
        }
    }
}

VkResult vkCreateDescriptorSetLayout(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                                     VkDescriptorSetLayout* pSetLayout)
{
    (void)pCreateInfo;
    (void)pAllocator;
    if (pSetLayout == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const long long h = vk_syscall2(VkOp_CreateDescriptorSetLayout, 0, (long long)device);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pSetLayout = (VkDescriptorSetLayout)h;
    return VK_SUCCESS;
}

void vkDestroyDescriptorSetLayout(VkDevice device, VkDescriptorSetLayout layout, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroyDescriptorSetLayout, 0, (long long)device, (long long)layout);
}

/* vkCreateDescriptorPool — maxSets at offset 20 in VkDescriptorPoolCreateInfo. */
VkResult vkCreateDescriptorPool(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                                VkDescriptorPool* pDescriptorPool)
{
    (void)pAllocator;
    if (pCreateInfo == NULL || pDescriptorPool == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* ci = (const BYTE*)pCreateInfo;
    const UINT32 max_sets = *(const UINT32*)(ci + 20);
    const long long h = vk_syscall3(VkOp_CreateDescriptorPool, 0, (long long)device, (long long)max_sets);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pDescriptorPool = (VkDescriptorPool)h;
    return VK_SUCCESS;
}

void vkDestroyDescriptorPool(VkDevice device, VkDescriptorPool pool, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroyDescriptorPool, 0, (long long)device, (long long)pool);
}

VkResult vkAllocateDescriptorSets(VkDevice device, const void* pAllocateInfo, VkDescriptorSet* pDescriptorSets)
{
    if (pAllocateInfo == NULL || pDescriptorSets == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* ai = (const BYTE*)pAllocateInfo;
    const VkDescriptorPool pool = *(const VkDescriptorPool*)(ai + 16);
    const UINT32 count = *(const UINT32*)(ai + 24);
    const VkDescriptorSetLayout* layouts = *(const VkDescriptorSetLayout* const*)(ai + 32);
    if (layouts == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const UINT32 n = (count > 0u) ? count : 1u;
    for (UINT32 i = 0; i < n; ++i)
    {
        const long long h =
            vk_syscall4(VkOp_AllocateDescriptorSet, 0, (long long)device, (long long)pool, (long long)layouts[i]);
        if (h == 0)
            return VK_ERROR_INITIALIZATION_FAILED;
        pDescriptorSets[i] = (VkDescriptorSet)h;
    }
    return VK_SUCCESS;
}

void vkCmdBindDescriptorSets(VkCommandBuffer cb, DWORD pipelineBindPoint, VkPipelineLayout layout, UINT32 firstSet,
                             UINT32 descriptorSetCount, const VkDescriptorSet* pDescriptorSets,
                             UINT32 dynamicOffsetCount, const UINT32* pDynamicOffsets)
{
    (void)pipelineBindPoint;
    (void)dynamicOffsetCount;
    (void)pDynamicOffsets;
    if (descriptorSetCount == 0u || pDescriptorSets == NULL)
        return;
    for (UINT32 i = 0; i < descriptorSetCount; ++i)
    {
        (void)vk_syscall5(VkOp_CmdBindDescriptorSet, 0, (long long)cb, (long long)layout, (long long)(firstSet + i),
                          (long long)pDescriptorSets[i]);
    }
}

/* ---------------------------------------------------------------- *
 * Extended Vulkan 1.0..1.3 + Win32 WSI (surface / swapchain)       *
 * ---------------------------------------------------------------- */

struct dv_k_limits
{
    UINT32 maxImageDimension2D;
    UINT32 maxFramebufferWidth;
    UINT32 maxFramebufferHeight;
    UINT32 maxBoundDescriptorSets;
    UINT32 maxPushConstantsSize;
    UINT32 maxComputeWorkGroupCount[3];
};

struct dv_k_phys_props
{
    UINT32 apiVersion;
    UINT32 driverVersion;
    UINT32 vendorID;
    UINT32 deviceID;
    UINT32 deviceType;
    char deviceName[64];
    struct dv_k_limits limits;
};

struct dv_k_mem_heap
{
    UINT64 size;
    UINT32 flags;
};

struct dv_k_mem_type
{
    UINT32 propertyFlags;
    UINT32 heapIndex;
};

struct dv_k_mem_props
{
    UINT32 memoryHeapCount;
    struct dv_k_mem_heap memoryHeaps[4];
    UINT32 memoryTypeCount;
    struct dv_k_mem_type memoryTypes[8];
};

VkResult vkEnumeratePhysicalDeviceGroups(VkInstance instance, UINT32* pPhysicalDeviceGroupCount,
                                         void* pPhysicalDeviceGroupProperties)
{
    if (pPhysicalDeviceGroupCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    VkPhysicalDevice devs[8];
    UINT32 count = 8u;
    VkResult r = vkEnumeratePhysicalDevices(instance, &count, devs);
    if (r != VK_SUCCESS && r != VK_INCOMPLETE)
        return r;
    if (count == 0u)
    {
        *pPhysicalDeviceGroupCount = 0u;
        return VK_SUCCESS;
    }
    if (pPhysicalDeviceGroupProperties == NULL)
    {
        *pPhysicalDeviceGroupCount = 1u;
        return VK_SUCCESS;
    }
    if (*pPhysicalDeviceGroupCount == 0u)
        return VK_INCOMPLETE;
    BYTE* out = (BYTE*)pPhysicalDeviceGroupProperties;
    dv_zero(out + 16, 288u - 16u);
    *(UINT32*)(out + 16) = (count <= 32u) ? count : 32u;
    for (UINT32 i = 0; i < count && i < 32u; ++i)
        *(VkPhysicalDevice*)(out + 24 + i * 8u) = devs[i];
    *pPhysicalDeviceGroupCount = 1u;
    return VK_SUCCESS;
}

void vkGetDeviceQueue2(VkDevice device, const void* pQueueInfo, VkQueue* pQueue)
{
    if (pQueueInfo == NULL || pQueue == NULL)
        return;
    const BYTE* qi = (const BYTE*)pQueueInfo;
    vkGetDeviceQueue(device, *(const UINT32*)(qi + 20), *(const UINT32*)(qi + 24), pQueue);
}

VkResult vkEnumerateDeviceExtensionProperties(VkPhysicalDevice physicalDevice, const char* pLayerName,
                                              UINT32* pPropertyCount, void* pProperties)
{
    (void)physicalDevice;
    if (pPropertyCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (pLayerName != NULL && pLayerName[0] != '\0')
    {
        *pPropertyCount = 0u;
        return VK_SUCCESS;
    }
    if (pProperties == NULL)
    {
        *pPropertyCount = 1u;
        return VK_SUCCESS;
    }
    if (*pPropertyCount == 0u)
        return VK_INCOMPLETE;
    dv_write_ext_prop((BYTE*)pProperties, "VK_KHR_swapchain", 70u);
    *pPropertyCount = 1u;
    return VK_SUCCESS;
}

VkResult vkEnumerateDeviceLayerProperties(VkPhysicalDevice physicalDevice, UINT32* pPropertyCount, void* pProperties)
{
    (void)physicalDevice;
    (void)pProperties;
    if (pPropertyCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pPropertyCount = 0u;
    return VK_SUCCESS;
}

void vkGetPhysicalDeviceProperties(VkPhysicalDevice physicalDevice, void* pProperties)
{
    if (pProperties == NULL)
        return;
    struct dv_k_phys_props kp;
    dv_zero(&kp, sizeof(kp));
    if (vk_syscall3(VkOp_GetPhysicalDeviceProperties, 0, (long long)physicalDevice, (long long)(SIZE_T)&kp) != 1)
    {
        kp.apiVersion = (1u << 22) | (3u << 12);
        kp.driverVersion = 1u;
        kp.deviceType = 3u;
        kp.limits.maxImageDimension2D = 4096u;
        kp.limits.maxFramebufferWidth = 4096u;
        kp.limits.maxFramebufferHeight = 4096u;
        kp.limits.maxBoundDescriptorSets = 4u;
        kp.limits.maxPushConstantsSize = 128u;
        kp.limits.maxComputeWorkGroupCount[0] = 65535u;
        kp.limits.maxComputeWorkGroupCount[1] = 65535u;
        kp.limits.maxComputeWorkGroupCount[2] = 65535u;
    }
    BYTE* out = (BYTE*)pProperties;
    dv_zero(out, 824u);
    *(UINT32*)(out + 0) = kp.apiVersion;
    *(UINT32*)(out + 4) = kp.driverVersion;
    *(UINT32*)(out + 8) = kp.vendorID;
    *(UINT32*)(out + 12) = kp.deviceID;
    *(UINT32*)(out + 16) = kp.deviceType;
    if (kp.deviceName[0] != '\0')
    {
        for (int i = 0; i < 64 && kp.deviceName[i] != '\0'; ++i)
            out[20 + i] = (BYTE)kp.deviceName[i];
    }
    else
    {
        static const char kDefName[] = "DuetOS Vulkan Software ICD";
        for (int i = 0; kDefName[i] != '\0'; ++i)
            out[20 + i] = (BYTE)kDefName[i];
    }
    static const BYTE kUuid[16] = {'D', 'U', 'E', 'T', 'O', 'S', 'V', 'K', 'I', 'C', 'D', '0', '0', '0', '0', '1'};
    dv_memcpy(out + 276, kUuid, 16u);

    BYTE* lim = out + 296;
    const UINT32 max2d = kp.limits.maxImageDimension2D ? kp.limits.maxImageDimension2D : 4096u;
    const UINT32 maxfbw = kp.limits.maxFramebufferWidth ? kp.limits.maxFramebufferWidth : 4096u;
    const UINT32 maxfbh = kp.limits.maxFramebufferHeight ? kp.limits.maxFramebufferHeight : 4096u;
    *(UINT32*)(lim + 0) = max2d;
    *(UINT32*)(lim + 4) = max2d;
    *(UINT32*)(lim + 8) = 256u;
    *(UINT32*)(lim + 12) = max2d;
    *(UINT32*)(lim + 16) = 1u;
    *(UINT32*)(lim + 20) = 65536u;
    *(UINT32*)(lim + 24) = 65536u;
    *(UINT32*)(lim + 28) = 134217728u;
    *(UINT32*)(lim + 32) = kp.limits.maxPushConstantsSize ? kp.limits.maxPushConstantsSize : 128u;
    *(UINT32*)(lim + 36) = 4096u;
    *(UINT32*)(lim + 40) = 4096u;
    *(UINT64*)(lim + 48) = 4096u;
    *(UINT32*)(lim + 64) = kp.limits.maxBoundDescriptorSets ? kp.limits.maxBoundDescriptorSets : 4u;
    *(UINT32*)(lim + 220) = kp.limits.maxComputeWorkGroupCount[0] ? kp.limits.maxComputeWorkGroupCount[0] : 65535u;
    *(UINT32*)(lim + 224) = kp.limits.maxComputeWorkGroupCount[1] ? kp.limits.maxComputeWorkGroupCount[1] : 65535u;
    *(UINT32*)(lim + 228) = kp.limits.maxComputeWorkGroupCount[2] ? kp.limits.maxComputeWorkGroupCount[2] : 65535u;
    *(float*)(lim + 272) = 1.0f;
    *(UINT32*)(lim + 276) = 1u;
    *(UINT32*)(lim + 280) = maxfbw;
    *(UINT32*)(lim + 284) = maxfbh;
    *(float*)(lim + 288) = -4096.0f;
    *(float*)(lim + 292) = 4096.0f;
    *(UINT64*)(lim + 304) = 64u;
    *(UINT64*)(lim + 312) = 256u;
    *(UINT64*)(lim + 320) = 256u;
    *(UINT64*)(lim + 328) = 256u;
    *(UINT32*)(lim + 364) = maxfbw;
    *(UINT32*)(lim + 368) = maxfbh;
    *(UINT32*)(lim + 372) = 1u;
    *(UINT32*)(lim + 376) = 1u;
    *(UINT32*)(lim + 380) = 1u;
    *(UINT32*)(lim + 392) = 8u;
    *(UINT32*)(lim + 396) = 1u;
    *(UINT32*)(lim + 400) = 1u;
    *(UINT32*)(lim + 404) = 1u;
    *(UINT32*)(lim + 408) = 1u;
    *(UINT32*)(lim + 428) = 8u;
    *(float*)(lim + 452) = 1.0f;
    *(float*)(lim + 456) = 1.0f;
    *(UINT64*)(lim + 496) = 64u;
}

void vkGetPhysicalDeviceProperties2(VkPhysicalDevice physicalDevice, void* pProperties)
{
    if (pProperties == NULL)
        return;
    vkGetPhysicalDeviceProperties(physicalDevice, (BYTE*)pProperties + 16);
}

void vkGetPhysicalDeviceProperties2KHR(VkPhysicalDevice physicalDevice, void* pProperties)
{
    vkGetPhysicalDeviceProperties2(physicalDevice, pProperties);
}

void vkGetPhysicalDeviceFeatures(VkPhysicalDevice physicalDevice, void* pFeatures)
{
    (void)physicalDevice;
    if (pFeatures == NULL)
        return;
    dv_zero(pFeatures, 220u);
    *(UINT32*)((BYTE*)pFeatures + 4) = 1u; /* fullDrawIndexUint32 */
}

void vkGetPhysicalDeviceFeatures2(VkPhysicalDevice physicalDevice, void* pFeatures)
{
    if (pFeatures == NULL)
        return;
    vkGetPhysicalDeviceFeatures(physicalDevice, (BYTE*)pFeatures + 16);
}

void vkGetPhysicalDeviceFeatures2KHR(VkPhysicalDevice physicalDevice, void* pFeatures)
{
    vkGetPhysicalDeviceFeatures2(physicalDevice, pFeatures);
}

void vkGetPhysicalDeviceMemoryProperties(VkPhysicalDevice physicalDevice, void* pMemoryProperties)
{
    if (pMemoryProperties == NULL)
        return;
    struct dv_k_mem_props kmp;
    dv_zero(&kmp, sizeof(kmp));
    if (vk_syscall3(VkOp_GetPhysicalDeviceMemoryProperties, 0, (long long)physicalDevice, (long long)(SIZE_T)&kmp) !=
            1 ||
        kmp.memoryTypeCount == 0u || kmp.memoryHeapCount == 0u)
    {
        kmp.memoryHeapCount = 1u;
        kmp.memoryHeaps[0].size = 256ULL * 1024ULL * 1024ULL;
        kmp.memoryHeaps[0].flags = 1u;
        kmp.memoryTypeCount = 2u;
        kmp.memoryTypes[0].propertyFlags = 1u;
        kmp.memoryTypes[0].heapIndex = 0u;
        kmp.memoryTypes[1].propertyFlags = 6u;
        kmp.memoryTypes[1].heapIndex = 0u;
    }
    BYTE* out = (BYTE*)pMemoryProperties;
    dv_zero(out, 520u);
    const UINT32 tcnt = (kmp.memoryTypeCount <= 8u) ? kmp.memoryTypeCount : 8u;
    const UINT32 hcnt = (kmp.memoryHeapCount <= 4u) ? kmp.memoryHeapCount : 4u;
    *(UINT32*)(out + 0) = tcnt;
    for (UINT32 i = 0; i < tcnt; ++i)
    {
        /* Ensure type 1 exposes HOST_VISIBLE | HOST_COHERENT (0x6) even if kernel uses 0x7. */
        UINT32 pf = kmp.memoryTypes[i].propertyFlags;
        if (i == 1u && (pf & 0x6u) == 0u)
            pf |= 0x6u;
        *(UINT32*)(out + 4 + i * 8u + 0u) = pf;
        *(UINT32*)(out + 4 + i * 8u + 4u) = kmp.memoryTypes[i].heapIndex;
    }
    *(UINT32*)(out + 260) = hcnt;
    for (UINT32 i = 0; i < hcnt; ++i)
    {
        *(UINT64*)(out + 264 + i * 16u + 0u) = kmp.memoryHeaps[i].size;
        *(UINT32*)(out + 264 + i * 16u + 8u) = kmp.memoryHeaps[i].flags;
    }
}

void vkGetPhysicalDeviceMemoryProperties2(VkPhysicalDevice physicalDevice, void* pMemoryProperties)
{
    if (pMemoryProperties == NULL)
        return;
    vkGetPhysicalDeviceMemoryProperties(physicalDevice, (BYTE*)pMemoryProperties + 16);
}

void vkGetPhysicalDeviceMemoryProperties2KHR(VkPhysicalDevice physicalDevice, void* pMemoryProperties)
{
    vkGetPhysicalDeviceMemoryProperties2(physicalDevice, pMemoryProperties);
}

void vkGetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice physicalDevice, UINT32* pQueueFamilyPropertyCount,
                                              void* pQueueFamilyProperties)
{
    if (pQueueFamilyPropertyCount == NULL)
        return;
    (void)vk_syscall4(VkOp_GetPhysicalDeviceQueueFamilyProperties, 0, (long long)physicalDevice,
                      (long long)(SIZE_T)pQueueFamilyPropertyCount, (long long)(SIZE_T)pQueueFamilyProperties);
}

void vkGetPhysicalDeviceQueueFamilyProperties2(VkPhysicalDevice physicalDevice, UINT32* pQueueFamilyPropertyCount,
                                               void* pQueueFamilyProperties)
{
    if (pQueueFamilyPropertyCount == NULL)
        return;
    if (pQueueFamilyProperties == NULL)
    {
        vkGetPhysicalDeviceQueueFamilyProperties(physicalDevice, pQueueFamilyPropertyCount, NULL);
        return;
    }
    BYTE raw[4 * 24];
    UINT32 req = *pQueueFamilyPropertyCount;
    if (req > 4u)
        req = 4u;
    vkGetPhysicalDeviceQueueFamilyProperties(physicalDevice, &req, raw);
    BYTE* out = (BYTE*)pQueueFamilyProperties;
    for (UINT32 i = 0; i < req; ++i)
        dv_memcpy(out + i * 40u + 16u, raw + i * 24u, 24u);
    *pQueueFamilyPropertyCount = req;
}

void vkGetPhysicalDeviceQueueFamilyProperties2KHR(VkPhysicalDevice physicalDevice, UINT32* pQueueFamilyPropertyCount,
                                                  void* pQueueFamilyProperties)
{
    vkGetPhysicalDeviceQueueFamilyProperties2(physicalDevice, pQueueFamilyPropertyCount, pQueueFamilyProperties);
}

void vkGetPhysicalDeviceFormatProperties(VkPhysicalDevice physicalDevice, UINT32 format, void* pFormatProperties)
{
    (void)physicalDevice;
    if (pFormatProperties == NULL)
        return;
    UINT32* fp = (UINT32*)pFormatProperties;
    UINT32 tex = 0x0000D083u; /* SAMPLED_IMAGE | COLOR_ATTACHMENT | BLIT_SRC | BLIT_DST | TRANSFER_SRC/DST */
    if (format == 124u || format == 126u || format == 129u || format == 130u)
        tex = 0x0000C201u; /* DEPTH_STENCIL_ATTACHMENT | TRANSFER_SRC/DST | SAMPLED_IMAGE */
    fp[0] = tex;
    fp[1] = tex;
    fp[2] = 0x00000040u; /* VERTEX_BUFFER */
}

void vkGetPhysicalDeviceFormatProperties2(VkPhysicalDevice physicalDevice, UINT32 format, void* pFormatProperties)
{
    if (pFormatProperties == NULL)
        return;
    vkGetPhysicalDeviceFormatProperties(physicalDevice, format, (BYTE*)pFormatProperties + 16);
}

void vkGetPhysicalDeviceFormatProperties2KHR(VkPhysicalDevice physicalDevice, UINT32 format, void* pFormatProperties)
{
    vkGetPhysicalDeviceFormatProperties2(physicalDevice, format, pFormatProperties);
}

VkResult vkGetPhysicalDeviceImageFormatProperties(VkPhysicalDevice physicalDevice, UINT32 format, UINT32 type,
                                                  UINT32 tiling, UINT32 usage, UINT32 flags,
                                                  void* pImageFormatProperties)
{
    (void)physicalDevice;
    (void)format;
    (void)type;
    (void)tiling;
    (void)usage;
    (void)flags;
    if (pImageFormatProperties == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    BYTE* out = (BYTE*)pImageFormatProperties;
    dv_zero(out, 32u);
    *(UINT32*)(out + 0) = 4096u;
    *(UINT32*)(out + 4) = 4096u;
    *(UINT32*)(out + 8) = 256u;
    *(UINT32*)(out + 12) = 1u;
    *(UINT32*)(out + 16) = 1u;
    *(UINT32*)(out + 20) = 1u;
    *(UINT64*)(out + 24) = 256ULL * 1024ULL * 1024ULL;
    return VK_SUCCESS;
}

VkResult vkGetPhysicalDeviceImageFormatProperties2(VkPhysicalDevice physicalDevice, const void* pImageFormatInfo,
                                                   void* pImageFormatProperties)
{
    if (pImageFormatInfo == NULL || pImageFormatProperties == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* info = (const BYTE*)pImageFormatInfo;
    return vkGetPhysicalDeviceImageFormatProperties(
        physicalDevice, *(const UINT32*)(info + 16), *(const UINT32*)(info + 20), *(const UINT32*)(info + 24),
        *(const UINT32*)(info + 28), *(const UINT32*)(info + 32), (BYTE*)pImageFormatProperties + 16);
}

VkResult vkGetPhysicalDeviceImageFormatProperties2KHR(VkPhysicalDevice physicalDevice, const void* pImageFormatInfo,
                                                      void* pImageFormatProperties)
{
    return vkGetPhysicalDeviceImageFormatProperties2(physicalDevice, pImageFormatInfo, pImageFormatProperties);
}

/* --- Win32 Surface + Swapchain KHR (backed by VkImage + SYS_VK_CALL PresentClient) --- */

#define DV_SURFACE_BASE 0x1F0000ULL
#define DV_SURFACE_CAP 16
#define DV_SWAPCHAIN_BASE 0x2F0000ULL
#define DV_SWAPCHAIN_CAP 8
#define DV_SWAPCHAIN_MAX_IMGS 4

struct dv_surface_rec
{
    int in_use;
    VkInstance instance;
    UINT64 hwnd;
};

struct dv_swapchain_rec
{
    int in_use;
    VkDevice device;
    UINT64 hwnd;
    UINT32 width;
    UINT32 height;
    UINT32 format;
    UINT32 image_count;
    UINT32 next_index;
    VkImage images[DV_SWAPCHAIN_MAX_IMGS];
    VkDeviceMemory memories[DV_SWAPCHAIN_MAX_IMGS];
    void* mapped[DV_SWAPCHAIN_MAX_IMGS];
};

static struct dv_surface_rec s_surfaces[DV_SURFACE_CAP];
static struct dv_swapchain_rec s_swapchains[DV_SWAPCHAIN_CAP];

static struct dv_surface_rec* dv_resolve_surface(VkSurfaceKHR s)
{
    if (s < DV_SURFACE_BASE || s >= DV_SURFACE_BASE + DV_SURFACE_CAP)
        return NULL;
    struct dv_surface_rec* rec = &s_surfaces[(UINT32)(s - DV_SURFACE_BASE)];
    return rec->in_use ? rec : NULL;
}

static struct dv_swapchain_rec* dv_resolve_swapchain(VkSwapchainKHR sc)
{
    if (sc < DV_SWAPCHAIN_BASE || sc >= DV_SWAPCHAIN_BASE + DV_SWAPCHAIN_CAP)
        return NULL;
    struct dv_swapchain_rec* rec = &s_swapchains[(UINT32)(sc - DV_SWAPCHAIN_BASE)];
    return rec->in_use ? rec : NULL;
}

static void dv_surface_client_extent(UINT64 hwnd, UINT32* out_w, UINT32* out_h)
{
    INT rect[4] = {0, 0, 0, 0};
    long long rv = 0;
    if (hwnd != 0)
    {
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"(70LL /* SYS_WIN_GET_RECT */), "D"((long long)hwnd), "S"(1LL /* client */),
                           "d"((long long)(SIZE_T)rect)
                         : "memory");
    }
    INT w = (rv != 0) ? (rect[2] - rect[0]) : 640;
    INT h = (rv != 0) ? (rect[3] - rect[1]) : 480;
    if (w < 64)
        w = 64;
    if (h < 64)
        h = 64;
    *out_w = (UINT32)w;
    *out_h = (UINT32)h;
}

VkResult vkCreateWin32SurfaceKHR(VkInstance instance, const void* pCreateInfo, const void* pAllocator,
                                 VkSurfaceKHR* pSurface)
{
    (void)pAllocator;
    if (pCreateInfo == NULL || pSurface == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* ci = (const BYTE*)pCreateInfo;
    const UINT64 hwnd = *(const UINT64*)(ci + 32);
    for (UINT32 i = 0; i < DV_SURFACE_CAP; ++i)
    {
        if (!s_surfaces[i].in_use)
        {
            s_surfaces[i].in_use = 1;
            s_surfaces[i].instance = instance;
            s_surfaces[i].hwnd = hwnd;
            *pSurface = DV_SURFACE_BASE + i;
            return VK_SUCCESS;
        }
    }
    return VK_ERROR_OUT_OF_HOST_MEMORY;
}

void vkDestroySurfaceKHR(VkInstance instance, VkSurfaceKHR surface, const void* pAllocator)
{
    (void)instance;
    (void)pAllocator;
    struct dv_surface_rec* rec = dv_resolve_surface(surface);
    if (rec != NULL)
        dv_zero(rec, sizeof(*rec));
}

VkResult vkGetPhysicalDeviceSurfaceSupportKHR(VkPhysicalDevice physicalDevice, UINT32 queueFamilyIndex,
                                              VkSurfaceKHR surface, UINT32* pSupported)
{
    (void)physicalDevice;
    (void)queueFamilyIndex;
    (void)surface;
    if (pSupported == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pSupported = 1u;
    return VK_SUCCESS;
}

UINT32 vkGetPhysicalDeviceWin32PresentationSupportKHR(VkPhysicalDevice physicalDevice, UINT32 queueFamilyIndex)
{
    (void)physicalDevice;
    (void)queueFamilyIndex;
    return 1u;
}

VkResult vkGetPhysicalDeviceSurfaceCapabilitiesKHR(VkPhysicalDevice physicalDevice, VkSurfaceKHR surface,
                                                   void* pSurfaceCapabilities)
{
    (void)physicalDevice;
    if (pSurfaceCapabilities == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    struct dv_surface_rec* s = dv_resolve_surface(surface);
    UINT32 w = 640u, h = 480u;
    if (s != NULL)
        dv_surface_client_extent(s->hwnd, &w, &h);
    BYTE* out = (BYTE*)pSurfaceCapabilities;
    *(UINT32*)(out + 0) = 2u;     /* minImageCount */
    *(UINT32*)(out + 4) = 4u;     /* maxImageCount */
    *(UINT32*)(out + 8) = w;      /* currentExtent.width */
    *(UINT32*)(out + 12) = h;     /* currentExtent.height */
    *(UINT32*)(out + 16) = 1u;    /* minImageExtent.width */
    *(UINT32*)(out + 20) = 1u;    /* minImageExtent.height */
    *(UINT32*)(out + 24) = 4096u; /* maxImageExtent.width */
    *(UINT32*)(out + 28) = 4096u; /* maxImageExtent.height */
    *(UINT32*)(out + 32) = 1u;    /* maxImageArrayLayers */
    *(UINT32*)(out + 36) = 1u;    /* supportedTransforms: IDENTITY_BIT */
    *(UINT32*)(out + 40) = 1u;    /* currentTransform */
    *(UINT32*)(out + 44) = 1u;    /* supportedCompositeAlpha: OPAQUE_BIT */
    *(UINT32*)(out + 48) = 0x1Fu; /* supportedUsageFlags: COLOR_ATTACHMENT | TRANSFER | SAMPLED */
    return VK_SUCCESS;
}

VkResult vkGetPhysicalDeviceSurfaceCapabilities2KHR(VkPhysicalDevice physicalDevice, const void* pSurfaceInfo,
                                                    void* pSurfaceCapabilities)
{
    if (pSurfaceInfo == NULL || pSurfaceCapabilities == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const VkSurfaceKHR surf = *(const VkSurfaceKHR*)((const BYTE*)pSurfaceInfo + 16);
    return vkGetPhysicalDeviceSurfaceCapabilitiesKHR(physicalDevice, surf, (BYTE*)pSurfaceCapabilities + 16);
}

VkResult vkGetPhysicalDeviceSurfaceFormatsKHR(VkPhysicalDevice physicalDevice, VkSurfaceKHR surface,
                                              UINT32* pSurfaceFormatCount, void* pSurfaceFormats)
{
    (void)physicalDevice;
    (void)surface;
    if (pSurfaceFormatCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    static const UINT32 kFmts[2] = {44u /* B8G8R8A8_UNORM */, 37u /* R8G8B8A8_UNORM */};
    if (pSurfaceFormats == NULL)
    {
        *pSurfaceFormatCount = 2u;
        return VK_SUCCESS;
    }
    const UINT32 give = (*pSurfaceFormatCount < 2u) ? *pSurfaceFormatCount : 2u;
    BYTE* out = (BYTE*)pSurfaceFormats;
    for (UINT32 i = 0; i < give; ++i)
    {
        *(UINT32*)(out + i * 8u + 0u) = kFmts[i];
        *(UINT32*)(out + i * 8u + 4u) = 0u; /* SRGB_NONLINEAR_KHR */
    }
    *pSurfaceFormatCount = give;
    return (give < 2u) ? VK_INCOMPLETE : VK_SUCCESS;
}

VkResult vkGetPhysicalDeviceSurfaceFormats2KHR(VkPhysicalDevice physicalDevice, const void* pSurfaceInfo,
                                               UINT32* pSurfaceFormatCount, void* pSurfaceFormats)
{
    if (pSurfaceInfo == NULL || pSurfaceFormatCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const VkSurfaceKHR surf = *(const VkSurfaceKHR*)((const BYTE*)pSurfaceInfo + 16);
    if (pSurfaceFormats == NULL)
        return vkGetPhysicalDeviceSurfaceFormatsKHR(physicalDevice, surf, pSurfaceFormatCount, NULL);
    UINT32 raw[4];
    UINT32 cap = (*pSurfaceFormatCount <= 2u) ? *pSurfaceFormatCount : 2u;
    VkResult r = vkGetPhysicalDeviceSurfaceFormatsKHR(physicalDevice, surf, &cap, raw);
    BYTE* out = (BYTE*)pSurfaceFormats;
    for (UINT32 i = 0; i < cap; ++i)
    {
        *(UINT32*)(out + i * 24u + 16u) = raw[i * 2u + 0u];
        *(UINT32*)(out + i * 24u + 20u) = raw[i * 2u + 1u];
    }
    *pSurfaceFormatCount = cap;
    return r;
}

VkResult vkGetPhysicalDeviceSurfacePresentModesKHR(VkPhysicalDevice physicalDevice, VkSurfaceKHR surface,
                                                   UINT32* pPresentModeCount, UINT32* pPresentModes)
{
    (void)physicalDevice;
    (void)surface;
    if (pPresentModeCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (pPresentModes == NULL)
    {
        *pPresentModeCount = 1u;
        return VK_SUCCESS;
    }
    if (*pPresentModeCount == 0u)
        return VK_INCOMPLETE;
    pPresentModes[0] = 2u; /* VK_PRESENT_MODE_FIFO_KHR */
    *pPresentModeCount = 1u;
    return VK_SUCCESS;
}

VkResult vkCreateSwapchainKHR(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                              VkSwapchainKHR* pSwapchain)
{
    (void)pAllocator;
    if (pCreateInfo == NULL || pSwapchain == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* ci = (const BYTE*)pCreateInfo;
    const VkSurfaceKHR surface = *(const VkSurfaceKHR*)(ci + 24);
    UINT32 count = *(const UINT32*)(ci + 32);
    const UINT32 fmt = *(const UINT32*)(ci + 36);
    UINT32 w = *(const UINT32*)(ci + 44);
    UINT32 h = *(const UINT32*)(ci + 48);
    struct dv_surface_rec* s = dv_resolve_surface(surface);
    if (w == 0u || h == 0u)
        dv_surface_client_extent(s ? s->hwnd : 0u, &w, &h);
    if (count < 2u)
        count = 2u;
    if (count > DV_SWAPCHAIN_MAX_IMGS)
        count = DV_SWAPCHAIN_MAX_IMGS;

    for (UINT32 slot = 0; slot < DV_SWAPCHAIN_CAP; ++slot)
    {
        if (s_swapchains[slot].in_use)
            continue;
        struct dv_swapchain_rec* sc = &s_swapchains[slot];
        dv_zero(sc, sizeof(*sc));
        sc->in_use = 1;
        sc->device = device;
        sc->hwnd = s ? s->hwnd : 0u;
        sc->width = w;
        sc->height = h;
        sc->format = fmt;
        sc->image_count = count;
        const UINT64 byte_sz = (UINT64)w * (UINT64)h * 4ULL;
        BYTE img_ci[72];
        dv_zero(img_ci, sizeof(img_ci));
        *(UINT32*)(img_ci + 24) = fmt;
        *(UINT32*)(img_ci + 28) = w;
        *(UINT32*)(img_ci + 32) = h;
        BYTE mem_ai[32];
        dv_zero(mem_ai, sizeof(mem_ai));
        *(UINT64*)(mem_ai + 16) = byte_sz;
        *(UINT32*)(mem_ai + 24) = 1u;

        for (UINT32 i = 0; i < count; ++i)
        {
            if (vkCreateImage(device, img_ci, NULL, &sc->images[i]) != VK_SUCCESS ||
                vkAllocateMemory(device, mem_ai, NULL, &sc->memories[i]) != VK_SUCCESS ||
                vkBindImageMemory(device, sc->images[i], sc->memories[i], 0) != VK_SUCCESS ||
                vkMapMemory(device, sc->memories[i], 0, byte_sz, 0, &sc->mapped[i]) != VK_SUCCESS)
            {
                for (UINT32 j = 0; j <= i; ++j)
                {
                    if (sc->mapped[j])
                        vkUnmapMemory(device, sc->memories[j]);
                    if (sc->memories[j])
                        vkFreeMemory(device, sc->memories[j], NULL);
                    if (sc->images[j])
                        vkDestroyImage(device, sc->images[j], NULL);
                }
                dv_zero(sc, sizeof(*sc));
                return VK_ERROR_OUT_OF_DEVICE_MEMORY;
            }
        }
        *pSwapchain = DV_SWAPCHAIN_BASE + slot;
        return VK_SUCCESS;
    }
    return VK_ERROR_OUT_OF_HOST_MEMORY;
}

void vkDestroySwapchainKHR(VkDevice device, VkSwapchainKHR swapchain, const void* pAllocator)
{
    (void)pAllocator;
    struct dv_swapchain_rec* sc = dv_resolve_swapchain(swapchain);
    if (sc == NULL)
        return;
    for (UINT32 i = 0; i < sc->image_count; ++i)
    {
        if (sc->mapped[i] != NULL)
            vkUnmapMemory(device, sc->memories[i]);
        if (sc->memories[i] != 0)
            vkFreeMemory(device, sc->memories[i], NULL);
        if (sc->images[i] != 0)
            vkDestroyImage(device, sc->images[i], NULL);
    }
    dv_zero(sc, sizeof(*sc));
}

VkResult vkGetSwapchainImagesKHR(VkDevice device, VkSwapchainKHR swapchain, UINT32* pSwapchainImageCount,
                                 VkImage* pSwapchainImages)
{
    (void)device;
    struct dv_swapchain_rec* sc = dv_resolve_swapchain(swapchain);
    if (sc == NULL || pSwapchainImageCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (pSwapchainImages == NULL)
    {
        *pSwapchainImageCount = sc->image_count;
        return VK_SUCCESS;
    }
    const UINT32 give = (*pSwapchainImageCount < sc->image_count) ? *pSwapchainImageCount : sc->image_count;
    for (UINT32 i = 0; i < give; ++i)
        pSwapchainImages[i] = sc->images[i];
    *pSwapchainImageCount = give;
    return (give < sc->image_count) ? VK_INCOMPLETE : VK_SUCCESS;
}

VkResult vkAcquireNextImageKHR(VkDevice device, VkSwapchainKHR swapchain, UINT64 timeout, VkSemaphore semaphore,
                               VkFence fence, UINT32* pImageIndex)
{
    /* GAP: no acquired-image tracking here. next_index is handed out
     * round-robin even when the app still holds that image, timeout is
     * ignored, and NotReady/Timeout are never returned; vkQueuePresentKHR
     * accepts any in-range index. The kernel VkAcquireNextImageKHR keeps an
     * acquired bitmask, but its swapchains are kernel-only. Follow-up: an
     * acquired mask in dv_swapchain_rec (Roadmap, LG-vulkan-d2d section). */
    (void)timeout;
    (void)semaphore;
    struct dv_swapchain_rec* sc = dv_resolve_swapchain(swapchain);
    if (sc == NULL || sc->device != device || pImageIndex == NULL || sc->image_count == 0u)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (fence != 0)
    {
        /* Require an unsignalled fence belonging to `device` (VK_NOT_READY),
         * then signal it through a zero-cb submit on the device's canonical
         * queue so a subsequent vkWaitForFences(..., UINT64_MAX) observes it
         * signalled instead of hanging indefinitely. Fail closed on bad,
         * cross-device, or already-signalled fences. */
        const long long st = vk_syscall3(VkOp_GetFenceStatus, 0, (long long)device, (long long)fence);
        if (st != VK_NOT_READY)
            return VK_ERROR_INITIALIZATION_FAILED;
        VkQueue q = 0;
        if (vk_syscall3(VkOp_GetDeviceQueue, 0, (long long)device, (long long)(SIZE_T)&q) != 1 || q == 0)
            return VK_ERROR_INITIALIZATION_FAILED;
        if (vk_syscall5(VkOp_QueueSubmitWithFence, 0, (long long)q, 0, 0, (long long)fence) != 1)
            return VK_ERROR_INITIALIZATION_FAILED;
    }
    *pImageIndex = sc->next_index;
    sc->next_index = (sc->next_index + 1u) % sc->image_count;
    return VK_SUCCESS;
}

VkResult vkQueuePresentKHR(VkQueue queue, const void* pPresentInfo)
{
    (void)queue;
    if (pPresentInfo == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* pi = (const BYTE*)pPresentInfo;
    const UINT32 sc_count = *(const UINT32*)(pi + 32);
    const VkSwapchainKHR* scs = *(const VkSwapchainKHR* const*)(pi + 40);
    const UINT32* idxs = *(const UINT32* const*)(pi + 48);
    VkResult* results = *(VkResult* const*)(pi + 56);
    if (sc_count == 0u || scs == NULL || idxs == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    for (UINT32 i = 0; i < sc_count; ++i)
    {
        struct dv_swapchain_rec* sc = dv_resolve_swapchain(scs[i]);
        VkResult r = VK_ERROR_OUT_OF_DATE_KHR;
        if (sc != NULL && idxs[i] < sc->image_count && sc->mapped[idxs[i]] != NULL)
        {
            if (sc->hwnd != 0)
            {
                (void)vk_syscall5(VkOp_PresentClient, 0, (long long)sc->hwnd, (long long)sc->width,
                                  (long long)sc->height, (long long)(SIZE_T)sc->mapped[idxs[i]]);
            }
            else
            {
                (void)vk_syscall2(VkOp_Present, 0, 0);
            }
            r = VK_SUCCESS;
        }
        if (results != NULL)
            results[i] = r;
        if (r != VK_SUCCESS)
            return r;
    }
    return VK_SUCCESS;
}

/* --- ImageView / Framebuffer / Sync / Sampler / Cache / Cmds --- */

VkResult vkCreateImageView(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkImageView* pView)
{
    (void)pAllocator;
    if (pCreateInfo == NULL || pView == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const VkImage img = *(const VkImage*)((const BYTE*)pCreateInfo + 24);
    const long long h = vk_syscall3(VkOp_CreateImageView, 0, (long long)device, (long long)img);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pView = (VkImageView)h;
    return VK_SUCCESS;
}

void vkDestroyImageView(VkDevice device, VkImageView imageView, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroyImageView, 0, (long long)device, (long long)imageView);
}

VkResult vkCreateFramebuffer(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                             VkFramebuffer* pFramebuffer)
{
    (void)pAllocator;
    if (pCreateInfo == NULL || pFramebuffer == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const BYTE* ci = (const BYTE*)pCreateInfo;
    const VkRenderPass rp = *(const VkRenderPass*)(ci + 24);
    const UINT32 att_cnt = *(const UINT32*)(ci + 32);
    const VkImageView* atts = *(const VkImageView* const*)(ci + 40);
    const UINT32 w = *(const UINT32*)(ci + 48);
    const UINT32 ht = *(const UINT32*)(ci + 52);
    if (att_cnt == 0u || atts == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const long long packed_ext = dv_pack32(w, ht);
    const long long h =
        vk_syscall5(VkOp_CreateFramebuffer, 0, (long long)device, (long long)rp, (long long)atts[0], packed_ext);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pFramebuffer = (VkFramebuffer)h;
    return VK_SUCCESS;
}

void vkDestroyFramebuffer(VkDevice device, VkFramebuffer framebuffer, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroyFramebuffer, 0, (long long)device, (long long)framebuffer);
}

VkResult vkCreateFence(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkFence* pFence)
{
    (void)pAllocator;
    if (pFence == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const UINT32 flags = (pCreateInfo != NULL) ? *(const UINT32*)((const BYTE*)pCreateInfo + 16) : 0u;
    const long long h = vk_syscall3(VkOp_CreateFence, 0, (long long)device, (long long)(flags & 1u));
    if (h <= 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pFence = (VkFence)h;
    return VK_SUCCESS;
}

void vkDestroyFence(VkDevice device, VkFence fence, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroyFence, 0, (long long)device, (long long)fence);
}

VkResult vkWaitForFences(VkDevice device, UINT32 fenceCount, const VkFence* pFences, UINT32 waitAll, UINT64 timeout)
{
    if (fenceCount == 0u || pFences == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const UINT64 count_arg = (UINT64)fenceCount | (waitAll ? 0ULL : DUET_VK_WAIT_ANY_FLAG);
    UINT64 remaining = timeout;
    for (;;)
    {
        const long long r = vk_syscall5(VkOp_WaitForFences, 0, (long long)device, (long long)count_arg,
                                        (long long)(SIZE_T)pFences, (long long)remaining);
        if (r == DUET_VK_WAIT_RET_SUCCESS)
            return VK_SUCCESS;
        if (r == DUET_VK_WAIT_RET_TIMEOUT)
            return VK_TIMEOUT;
        if (r < 0 || (((UINT64)r) & DUET_VK_WAIT_RET_CODE_MASK) != DUET_VK_WAIT_RET_SLICE)
            return VK_ERROR_INITIALIZATION_FAILED;
        /* The kernel returned SliceExpired with actual elapsed ns packed in
         * r >> DUET_VK_WAIT_RET_ELAPSED_SHIFT (0 for a zero-charge infinite
         * wait retry across clock stalls). */
        if (remaining != ~0ULL)
        {
            const UINT64 spent = ((UINT64)r) >> DUET_VK_WAIT_RET_ELAPSED_SHIFT;
            if (spent == 0ULL || spent >= remaining)
                return VK_TIMEOUT;
            remaining -= spent;
        }
    }
}

VkResult vkResetFences(VkDevice device, UINT32 fenceCount, const VkFence* pFences)
{
    if (fenceCount == 0u || pFences == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    for (UINT32 i = 0; i < fenceCount; ++i)
    {
        if (vk_syscall3(VkOp_ResetFences, 0, (long long)device, (long long)pFences[i]) != 1)
            return VK_ERROR_INITIALIZATION_FAILED;
    }
    return VK_SUCCESS;
}

VkResult vkGetFenceStatus(VkDevice device, VkFence fence)
{
    return (VkResult)vk_syscall3(VkOp_GetFenceStatus, 0, (long long)device, (long long)fence);
}

VkResult vkCreateSemaphore(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkSemaphore* pSemaphore)
{
    (void)pCreateInfo;
    (void)pAllocator;
    if (pSemaphore == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    const long long h = vk_syscall2(VkOp_CreateSemaphore, 0, (long long)device);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pSemaphore = (VkSemaphore)h;
    return VK_SUCCESS;
}

void vkDestroySemaphore(VkDevice device, VkSemaphore semaphore, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroySemaphore, 0, (long long)device, (long long)semaphore);
}

VkResult vkCreateSampler(VkDevice device, const void* pCreateInfo, const void* pAllocator, VkSampler* pSampler)
{
    (void)pAllocator;
    if (pSampler == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    UINT32 packed = 0u;
    if (pCreateInfo != NULL)
    {
        const BYTE* ci = (const BYTE*)pCreateInfo;
        const UINT32 mag = *(const UINT32*)(ci + 20) & 0xFFu;
        const UINT32 au = *(const UINT32*)(ci + 32) & 0xFFu;
        const UINT32 av = *(const UINT32*)(ci + 36) & 0xFFu;
        packed = au | (av << 8) | (mag << 16);
    }
    const long long h = vk_syscall3(VkOp_CreateSampler, 0, (long long)device, (long long)packed);
    if (h == 0)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pSampler = (VkSampler)h;
    return VK_SUCCESS;
}

void vkDestroySampler(VkDevice device, VkSampler sampler, const void* pAllocator)
{
    (void)pAllocator;
    (void)vk_syscall3(VkOp_DestroySampler, 0, (long long)device, (long long)sampler);
}

VkResult vkCreatePipelineCache(VkDevice device, const void* pCreateInfo, const void* pAllocator,
                               VkPipelineCache* pPipelineCache)
{
    (void)device;
    (void)pCreateInfo;
    (void)pAllocator;
    if (pPipelineCache == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pPipelineCache = 0xCAD00001ULL;
    return VK_SUCCESS;
}

void vkDestroyPipelineCache(VkDevice device, VkPipelineCache pipelineCache, const void* pAllocator)
{
    (void)device;
    (void)pipelineCache;
    (void)pAllocator;
}

VkResult vkGetPipelineCacheData(VkDevice device, VkPipelineCache pipelineCache, SIZE_T* pDataSize, void* pData)
{
    (void)device;
    (void)pipelineCache;
    (void)pData;
    if (pDataSize == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pDataSize = 0;
    return VK_SUCCESS;
}

VkResult vkMergePipelineCaches(VkDevice device, VkPipelineCache dstCache, UINT32 srcCacheCount,
                               const VkPipelineCache* pSrcCaches)
{
    (void)device;
    (void)dstCache;
    (void)srcCacheCount;
    (void)pSrcCaches;
    return VK_SUCCESS;
}

VkResult vkFlushMappedMemoryRanges(VkDevice device, UINT32 memoryRangeCount, const void* pMemoryRanges)
{
    (void)device;
    (void)memoryRangeCount;
    (void)pMemoryRanges;
    return VK_SUCCESS;
}

VkResult vkInvalidateMappedMemoryRanges(VkDevice device, UINT32 memoryRangeCount, const void* pMemoryRanges)
{
    (void)device;
    (void)memoryRangeCount;
    (void)pMemoryRanges;
    return VK_SUCCESS;
}

void vkGetBufferMemoryRequirements(VkDevice device, VkBuffer buffer, void* pMemoryRequirements)
{
    (void)device;
    if (pMemoryRequirements == NULL)
        return;
    UINT64 sz = 65536ULL;
    for (int i = 0; i < DV_TRACK_CAP; ++i)
    {
        if (s_buf_meta[i].in_use && s_buf_meta[i].buf == buffer)
        {
            sz = s_buf_meta[i].size;
            break;
        }
    }
    if (sz == 0u)
        sz = 256u;
    BYTE* out = (BYTE*)pMemoryRequirements;
    *(UINT64*)(out + 0) = sz;
    *(UINT64*)(out + 8) = 256u;
    *(UINT32*)(out + 16) = 0x3u;
}

void vkGetBufferMemoryRequirements2(VkDevice device, const void* pInfo, void* pMemoryRequirements)
{
    if (pInfo == NULL || pMemoryRequirements == NULL)
        return;
    const VkBuffer buf = *(const VkBuffer*)((const BYTE*)pInfo + 16);
    vkGetBufferMemoryRequirements(device, buf, (BYTE*)pMemoryRequirements + 16);
}

void vkGetBufferMemoryRequirements2KHR(VkDevice device, const void* pInfo, void* pMemoryRequirements)
{
    vkGetBufferMemoryRequirements2(device, pInfo, pMemoryRequirements);
}

void vkGetImageMemoryRequirements(VkDevice device, VkImage image, void* pMemoryRequirements)
{
    (void)device;
    if (pMemoryRequirements == NULL)
        return;
    UINT64 sz = 65536ULL;
    for (int i = 0; i < DV_TRACK_CAP; ++i)
    {
        if (s_img_meta[i].in_use && s_img_meta[i].img == image)
        {
            sz = (UINT64)s_img_meta[i].w * (UINT64)s_img_meta[i].h * 4ULL;
            break;
        }
    }
    if (sz == 0u)
        sz = 4096u;
    BYTE* out = (BYTE*)pMemoryRequirements;
    *(UINT64*)(out + 0) = sz;
    *(UINT64*)(out + 8) = 4096u;
    *(UINT32*)(out + 16) = 0x3u;
}

void vkGetImageMemoryRequirements2(VkDevice device, const void* pInfo, void* pMemoryRequirements)
{
    if (pInfo == NULL || pMemoryRequirements == NULL)
        return;
    const VkImage img = *(const VkImage*)((const BYTE*)pInfo + 16);
    vkGetImageMemoryRequirements(device, img, (BYTE*)pMemoryRequirements + 16);
}

void vkGetImageMemoryRequirements2KHR(VkDevice device, const void* pInfo, void* pMemoryRequirements)
{
    vkGetImageMemoryRequirements2(device, pInfo, pMemoryRequirements);
}

void vkGetImageSubresourceLayout(VkDevice device, VkImage image, const void* pSubresource, void* pLayout)
{
    (void)device;
    (void)pSubresource;
    if (pLayout == NULL)
        return;
    UINT32 w = 64u, h = 64u;
    for (int i = 0; i < DV_TRACK_CAP; ++i)
    {
        if (s_img_meta[i].in_use && s_img_meta[i].img == image)
        {
            w = s_img_meta[i].w;
            h = s_img_meta[i].h;
            break;
        }
    }
    const UINT64 pitch = (UINT64)w * 4ULL;
    const UINT64 sz = pitch * (UINT64)h;
    UINT64* out = (UINT64*)pLayout;
    out[0] = 0u;    /* offset */
    out[1] = sz;    /* size */
    out[2] = pitch; /* rowPitch */
    out[3] = sz;    /* arrayPitch */
    out[4] = sz;    /* depthPitch */
}

void vkFreeCommandBuffers(VkDevice device, VkCommandPool commandPool, UINT32 commandBufferCount,
                          const VkCommandBuffer* pCommandBuffers)
{
    if (pCommandBuffers == NULL)
        return;
    for (UINT32 i = 0; i < commandBufferCount; ++i)
        (void)vk_syscall4(VkOp_FreeCommandBuffer, 0, (long long)device, (long long)commandPool,
                          (long long)pCommandBuffers[i]);
}

VkResult vkResetCommandBuffer(VkCommandBuffer commandBuffer, UINT32 flags)
{
    (void)flags;
    return (vk_syscall2(VkOp_ResetCommandBuffer, 0, (long long)commandBuffer) == 1) ? VK_SUCCESS
                                                                                    : VK_ERROR_INITIALIZATION_FAILED;
}

VkResult vkResetCommandPool(VkDevice device, VkCommandPool commandPool, UINT32 flags)
{
    return (vk_syscall4(VkOp_ResetCommandPool, 0, (long long)device, (long long)commandPool, (long long)flags) == 1)
               ? VK_SUCCESS
               : VK_ERROR_INITIALIZATION_FAILED;
}

void vkCmdBeginRenderPass(VkCommandBuffer cb, const void* pRenderPassBegin, UINT32 contents)
{
    (void)contents;
    if (pRenderPassBegin == NULL)
        return;
    const BYTE* bi = (const BYTE*)pRenderPassBegin;
    struct
    {
        UINT64 rp;
        UINT64 fb;
        INT32 x;
        INT32 y;
        UINT32 w;
        UINT32 h;
        UINT32 argb;
        UINT32 pad;
    } args;
    args.rp = *(const UINT64*)(bi + 16);
    args.fb = *(const UINT64*)(bi + 24);
    args.x = *(const INT32*)(bi + 32);
    args.y = *(const INT32*)(bi + 36);
    args.w = *(const UINT32*)(bi + 40);
    args.h = *(const UINT32*)(bi + 44);
    const UINT32 cc = *(const UINT32*)(bi + 48);
    const float* clears = *(const float* const*)(bi + 56);
    args.argb = (cc > 0u && clears != NULL) ? dv_pack_clear_argb(clears) : 0xFF000000u;
    args.pad = 0u;
    (void)vk_syscall3(VkOp_CmdBeginRenderPass, 0, (long long)cb, (long long)(SIZE_T)&args);
}

void vkCmdEndRenderPass(VkCommandBuffer cb)
{
    (void)vk_syscall2(VkOp_CmdEndRenderPass, 0, (long long)cb);
}

void vkCmdNextSubpass(VkCommandBuffer cb, UINT32 contents)
{
    (void)vk_syscall3(VkOp_CmdNextSubpass, 0, (long long)cb, (long long)contents);
}

void vkCmdDrawIndexed(VkCommandBuffer cb, UINT32 indexCount, UINT32 instanceCount, UINT32 firstIndex,
                      INT32 vertexOffset, UINT32 firstInstance)
{
    const long long r10 = dv_pack32(indexCount, firstIndex);
    const long long r8 = dv_pack32((UINT32)vertexOffset, instanceCount);
    (void)vk_syscall5(VkOp_CmdDrawIndexed, 0, (long long)cb, r10, r8, (long long)firstInstance);
}

void vkCmdSetViewport(VkCommandBuffer cb, UINT32 firstViewport, UINT32 viewportCount, const void* pViewports)
{
    /* Draws use viewport 0. The six floats go to the kernel as they are. */
    if (firstViewport != 0u || viewportCount == 0u || pViewports == NULL)
        return;
    (void)vk_syscall5(VkOp_CmdSetViewportScissor, 0, (long long)cb, 0LL, (long long)(SIZE_T)pViewports, 0LL);
}

void vkCmdSetScissor(VkCommandBuffer cb, UINT32 firstScissor, UINT32 scissorCount, const void* pScissors)
{
    if (firstScissor != 0u || scissorCount == 0u || pScissors == NULL)
        return;
    const UINT32* sc = (const UINT32*)pScissors;
    const long long r8 = dv_pack32(sc[0], sc[1]);
    const long long r9 = dv_pack32(sc[2], sc[3]);
    (void)vk_syscall5(VkOp_CmdSetViewportScissor, 0, (long long)cb, 1LL, r8, r9);
}

void vkCmdCopyBuffer(VkCommandBuffer cb, VkBuffer srcBuffer, VkBuffer dstBuffer, UINT32 regionCount,
                     const void* pRegions)
{
    if (pRegions == NULL)
        return;
    const BYTE* regs = (const BYTE*)pRegions;
    for (UINT32 i = 0; i < regionCount; ++i)
    {
        const BYTE* r = regs + i * 24u;
        struct
        {
            UINT64 src;
            UINT64 dst;
            UINT64 src_offset;
            UINT64 dst_offset;
            UINT64 size;
        } args;
        args.src = srcBuffer;
        args.dst = dstBuffer;
        args.src_offset = *(const UINT64*)(r + 0);
        args.dst_offset = *(const UINT64*)(r + 8);
        args.size = *(const UINT64*)(r + 16);
        (void)vk_syscall3(VkOp_CmdCopyBuffer, 0, (long long)cb, (long long)(SIZE_T)&args);
    }
}

void vkCmdCopyBufferToImage(VkCommandBuffer cb, VkBuffer srcBuffer, VkImage dstImage, DWORD dstImageLayout,
                            UINT32 regionCount, const void* pRegions)
{
    (void)dstImageLayout;
    if (pRegions == NULL)
        return;
    const BYTE* regs = (const BYTE*)pRegions;
    for (UINT32 i = 0; i < regionCount; ++i)
    {
        /* VkBufferImageCopy (56 bytes): bufferOffset@0, bufferRowLength@8,
         * mipLevel@20, baseArrayLayer@24, layerCount@28, imageOffset@32 (x, y, z),
         * imageExtent@44 (width, height, depth). */
        const BYTE* r = regs + (SIZE_T)i * 56u;
        /* An image has one level and one layer, and is flat. */
        if (dv_rd32(r, 20) != 0u || dv_rd32(r, 24) != 0u || dv_rd32(r, 28) != 1u || dv_rd32(r, 40) != 0u ||
            dv_rd32(r, 52) != 1u)
            continue;
        struct
        {
            UINT64 src_buffer;
            UINT64 dst_image;
            UINT64 src_offset;
            UINT32 width;
            UINT32 height;
            UINT32 buffer_row_length;
            INT32 x;
            INT32 y;
            UINT32 pad;
        } args;
        args.src_buffer = srcBuffer;
        args.dst_image = dstImage;
        args.src_offset = *(const UINT64*)(r + 0);
        args.width = dv_rd32(r, 44);
        args.height = dv_rd32(r, 48);
        args.buffer_row_length = dv_rd32(r, 8);
        args.x = (INT32)dv_rd32(r, 32);
        args.y = (INT32)dv_rd32(r, 36);
        args.pad = 0u;
        (void)vk_syscall3(VkOp_CmdCopyBufferToImage, 0, (long long)cb, (long long)(SIZE_T)&args);
    }
}

void vkCmdPipelineBarrier(VkCommandBuffer cb, DWORD srcStageMask, DWORD dstStageMask, DWORD dependencyFlags,
                          UINT32 memoryBarrierCount, const void* pMemoryBarriers, UINT32 bufferMemoryBarrierCount,
                          const void* pBufferMemoryBarriers, UINT32 imageMemoryBarrierCount,
                          const void* pImageMemoryBarriers)
{
    (void)memoryBarrierCount;
    (void)pMemoryBarriers;
    (void)bufferMemoryBarrierCount;
    (void)pBufferMemoryBarriers;
    (void)imageMemoryBarrierCount;
    (void)pImageMemoryBarriers;
    (void)vk_syscall5(VkOp_CmdPipelineBarrier, 0, (long long)cb, (long long)srcStageMask, (long long)dstStageMask,
                      (long long)dependencyFlags);
}

void vkCmdPushConstants(VkCommandBuffer cb, VkPipelineLayout layout, DWORD stageFlags, UINT32 offset, UINT32 size,
                        const void* pValues)
{
    (void)stageFlags;
    const long long r8 = dv_pack32(offset, size);
    (void)vk_syscall5(VkOp_CmdPushConstants, 0, (long long)cb, (long long)layout, r8, (long long)(SIZE_T)pValues);
}

struct dv_vk_proc_entry
{
    const char* name;
    PFN_vkVoidFunction fn;
};

VkResult vkEnumeratePhysicalDeviceGroupsKHR(VkInstance instance, UINT32* pPhysicalDeviceGroupCount,
                                            void* pPhysicalDeviceGroupProperties)
{
    return vkEnumeratePhysicalDeviceGroups(instance, pPhysicalDeviceGroupCount, pPhysicalDeviceGroupProperties);
}

VkResult vkGetPhysicalDeviceToolProperties(VkPhysicalDevice physicalDevice, UINT32* pToolCount, void* pToolProperties)
{
    (void)physicalDevice;
    (void)pToolProperties;
    if (pToolCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    *pToolCount = 0;
    return VK_SUCCESS;
}

VkResult vkGetPhysicalDeviceToolPropertiesEXT(VkPhysicalDevice physicalDevice, UINT32* pToolCount,
                                              void* pToolProperties)
{
    return vkGetPhysicalDeviceToolProperties(physicalDevice, pToolCount, pToolProperties);
}

void vkGetPhysicalDeviceExternalBufferProperties(VkPhysicalDevice physicalDevice, const void* pExternalBufferInfo,
                                                 void* pExternalBufferProperties)
{
    (void)physicalDevice;
    (void)pExternalBufferInfo;
    if (pExternalBufferProperties != NULL)
        dv_zero((BYTE*)pExternalBufferProperties + 16, 12);
}

void vkGetPhysicalDeviceExternalBufferPropertiesKHR(VkPhysicalDevice physicalDevice, const void* pExternalBufferInfo,
                                                    void* pExternalBufferProperties)
{
    vkGetPhysicalDeviceExternalBufferProperties(physicalDevice, pExternalBufferInfo, pExternalBufferProperties);
}

void vkGetPhysicalDeviceExternalFenceProperties(VkPhysicalDevice physicalDevice, const void* pExternalFenceInfo,
                                                void* pExternalFenceProperties)
{
    (void)physicalDevice;
    (void)pExternalFenceInfo;
    if (pExternalFenceProperties != NULL)
        dv_zero((BYTE*)pExternalFenceProperties + 16, 12);
}

void vkGetPhysicalDeviceExternalFencePropertiesKHR(VkPhysicalDevice physicalDevice, const void* pExternalFenceInfo,
                                                   void* pExternalFenceProperties)
{
    vkGetPhysicalDeviceExternalFenceProperties(physicalDevice, pExternalFenceInfo, pExternalFenceProperties);
}

void vkGetPhysicalDeviceExternalSemaphoreProperties(VkPhysicalDevice physicalDevice, const void* pExternalSemaphoreInfo,
                                                    void* pExternalSemaphoreProperties)
{
    (void)physicalDevice;
    (void)pExternalSemaphoreInfo;
    if (pExternalSemaphoreProperties != NULL)
        dv_zero((BYTE*)pExternalSemaphoreProperties + 16, 12);
}

void vkGetPhysicalDeviceExternalSemaphorePropertiesKHR(VkPhysicalDevice physicalDevice,
                                                       const void* pExternalSemaphoreInfo,
                                                       void* pExternalSemaphoreProperties)
{
    vkGetPhysicalDeviceExternalSemaphoreProperties(physicalDevice, pExternalSemaphoreInfo,
                                                   pExternalSemaphoreProperties);
}

void vkGetPhysicalDeviceSparseImageFormatProperties(VkPhysicalDevice physicalDevice, DWORD format, DWORD type,
                                                    DWORD samples, DWORD usage, DWORD tiling, UINT32* pPropertyCount,
                                                    void* pProperties)
{
    (void)physicalDevice;
    (void)format;
    (void)type;
    (void)samples;
    (void)usage;
    (void)tiling;
    (void)pProperties;
    if (pPropertyCount != NULL)
        *pPropertyCount = 0;
}

void vkGetPhysicalDeviceSparseImageFormatProperties2(VkPhysicalDevice physicalDevice, const void* pFormatInfo,
                                                     UINT32* pPropertyCount, void* pProperties)
{
    (void)physicalDevice;
    (void)pFormatInfo;
    (void)pProperties;
    if (pPropertyCount != NULL)
        *pPropertyCount = 0;
}

void vkGetPhysicalDeviceSparseImageFormatProperties2KHR(VkPhysicalDevice physicalDevice, const void* pFormatInfo,
                                                        UINT32* pPropertyCount, void* pProperties)
{
    vkGetPhysicalDeviceSparseImageFormatProperties2(physicalDevice, pFormatInfo, pPropertyCount, pProperties);
}

VkResult vkGetPhysicalDevicePresentRectanglesKHR(VkPhysicalDevice physicalDevice, VkSurfaceKHR surface,
                                                 UINT32* pRectCount, void* pRects)
{
    (void)physicalDevice;
    (void)surface;
    if (pRectCount == NULL)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (pRects == NULL)
    {
        *pRectCount = 1u;
        return VK_SUCCESS;
    }
    if (*pRectCount == 0u)
        return VK_INCOMPLETE;
    UINT32* r = (UINT32*)pRects;
    r[0] = 0u;
    r[1] = 0u;
    r[2] = 640u;
    r[3] = 480u;
    *pRectCount = 1u;
    return VK_SUCCESS;
}

static PFN_vkVoidFunction dv_lookup_vk_proc(const char* pName)
{
    if (pName == NULL)
        return NULL;
    static const struct dv_vk_proc_entry kProcs[] = {
        {"vkCreateInstance", (PFN_vkVoidFunction)vkCreateInstance},
        {"vkDestroyInstance", (PFN_vkVoidFunction)vkDestroyInstance},
        {"vkEnumeratePhysicalDevices", (PFN_vkVoidFunction)vkEnumeratePhysicalDevices},
        {"vkEnumeratePhysicalDeviceGroups", (PFN_vkVoidFunction)vkEnumeratePhysicalDeviceGroups},
        {"vkEnumeratePhysicalDeviceGroupsKHR", (PFN_vkVoidFunction)vkEnumeratePhysicalDeviceGroupsKHR},
        {"vkGetPhysicalDeviceToolProperties", (PFN_vkVoidFunction)vkGetPhysicalDeviceToolProperties},
        {"vkGetPhysicalDeviceToolPropertiesEXT", (PFN_vkVoidFunction)vkGetPhysicalDeviceToolPropertiesEXT},
        {"vkGetPhysicalDeviceExternalBufferProperties",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceExternalBufferProperties},
        {"vkGetPhysicalDeviceExternalBufferPropertiesKHR",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceExternalBufferPropertiesKHR},
        {"vkGetPhysicalDeviceExternalFenceProperties", (PFN_vkVoidFunction)vkGetPhysicalDeviceExternalFenceProperties},
        {"vkGetPhysicalDeviceExternalFencePropertiesKHR",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceExternalFencePropertiesKHR},
        {"vkGetPhysicalDeviceExternalSemaphoreProperties",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceExternalSemaphoreProperties},
        {"vkGetPhysicalDeviceExternalSemaphorePropertiesKHR",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceExternalSemaphorePropertiesKHR},
        {"vkGetPhysicalDeviceSparseImageFormatProperties",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceSparseImageFormatProperties},
        {"vkGetPhysicalDeviceSparseImageFormatProperties2",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceSparseImageFormatProperties2},
        {"vkGetPhysicalDeviceSparseImageFormatProperties2KHR",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceSparseImageFormatProperties2KHR},
        {"vkGetPhysicalDevicePresentRectanglesKHR", (PFN_vkVoidFunction)vkGetPhysicalDevicePresentRectanglesKHR},
        {"vkCreateDevice", (PFN_vkVoidFunction)vkCreateDevice},
        {"vkDestroyDevice", (PFN_vkVoidFunction)vkDestroyDevice},
        {"vkGetDeviceQueue", (PFN_vkVoidFunction)vkGetDeviceQueue},
        {"vkGetDeviceQueue2", (PFN_vkVoidFunction)vkGetDeviceQueue2},
        {"vkDeviceWaitIdle", (PFN_vkVoidFunction)vkDeviceWaitIdle},
        {"vkQueueWaitIdle", (PFN_vkVoidFunction)vkQueueWaitIdle},
        {"vkEnumerateInstanceVersion", (PFN_vkVoidFunction)vkEnumerateInstanceVersion},
        {"vkEnumerateInstanceExtensionProperties", (PFN_vkVoidFunction)vkEnumerateInstanceExtensionProperties},
        {"vkEnumerateInstanceLayerProperties", (PFN_vkVoidFunction)vkEnumerateInstanceLayerProperties},
        {"vkEnumerateDeviceExtensionProperties", (PFN_vkVoidFunction)vkEnumerateDeviceExtensionProperties},
        {"vkEnumerateDeviceLayerProperties", (PFN_vkVoidFunction)vkEnumerateDeviceLayerProperties},
        {"vkGetInstanceProcAddr", (PFN_vkVoidFunction)vkGetInstanceProcAddr},
        {"vkGetDeviceProcAddr", (PFN_vkVoidFunction)vkGetDeviceProcAddr},
        {"vkGetPhysicalDeviceProperties", (PFN_vkVoidFunction)vkGetPhysicalDeviceProperties},
        {"vkGetPhysicalDeviceProperties2", (PFN_vkVoidFunction)vkGetPhysicalDeviceProperties2},
        {"vkGetPhysicalDeviceProperties2KHR", (PFN_vkVoidFunction)vkGetPhysicalDeviceProperties2KHR},
        {"vkGetPhysicalDeviceFeatures", (PFN_vkVoidFunction)vkGetPhysicalDeviceFeatures},
        {"vkGetPhysicalDeviceFeatures2", (PFN_vkVoidFunction)vkGetPhysicalDeviceFeatures2},
        {"vkGetPhysicalDeviceFeatures2KHR", (PFN_vkVoidFunction)vkGetPhysicalDeviceFeatures2KHR},
        {"vkGetPhysicalDeviceMemoryProperties", (PFN_vkVoidFunction)vkGetPhysicalDeviceMemoryProperties},
        {"vkGetPhysicalDeviceMemoryProperties2", (PFN_vkVoidFunction)vkGetPhysicalDeviceMemoryProperties2},
        {"vkGetPhysicalDeviceMemoryProperties2KHR", (PFN_vkVoidFunction)vkGetPhysicalDeviceMemoryProperties2KHR},
        {"vkGetPhysicalDeviceQueueFamilyProperties", (PFN_vkVoidFunction)vkGetPhysicalDeviceQueueFamilyProperties},
        {"vkGetPhysicalDeviceQueueFamilyProperties2", (PFN_vkVoidFunction)vkGetPhysicalDeviceQueueFamilyProperties2},
        {"vkGetPhysicalDeviceQueueFamilyProperties2KHR",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceQueueFamilyProperties2KHR},
        {"vkGetPhysicalDeviceFormatProperties", (PFN_vkVoidFunction)vkGetPhysicalDeviceFormatProperties},
        {"vkGetPhysicalDeviceFormatProperties2", (PFN_vkVoidFunction)vkGetPhysicalDeviceFormatProperties2},
        {"vkGetPhysicalDeviceFormatProperties2KHR", (PFN_vkVoidFunction)vkGetPhysicalDeviceFormatProperties2KHR},
        {"vkGetPhysicalDeviceImageFormatProperties", (PFN_vkVoidFunction)vkGetPhysicalDeviceImageFormatProperties},
        {"vkGetPhysicalDeviceImageFormatProperties2", (PFN_vkVoidFunction)vkGetPhysicalDeviceImageFormatProperties2},
        {"vkGetPhysicalDeviceImageFormatProperties2KHR",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceImageFormatProperties2KHR},
        {"vkCreateWin32SurfaceKHR", (PFN_vkVoidFunction)vkCreateWin32SurfaceKHR},
        {"vkDestroySurfaceKHR", (PFN_vkVoidFunction)vkDestroySurfaceKHR},
        {"vkGetPhysicalDeviceSurfaceSupportKHR", (PFN_vkVoidFunction)vkGetPhysicalDeviceSurfaceSupportKHR},
        {"vkGetPhysicalDeviceWin32PresentationSupportKHR",
         (PFN_vkVoidFunction)vkGetPhysicalDeviceWin32PresentationSupportKHR},
        {"vkGetPhysicalDeviceSurfaceCapabilitiesKHR", (PFN_vkVoidFunction)vkGetPhysicalDeviceSurfaceCapabilitiesKHR},
        {"vkGetPhysicalDeviceSurfaceCapabilities2KHR", (PFN_vkVoidFunction)vkGetPhysicalDeviceSurfaceCapabilities2KHR},
        {"vkGetPhysicalDeviceSurfaceFormatsKHR", (PFN_vkVoidFunction)vkGetPhysicalDeviceSurfaceFormatsKHR},
        {"vkGetPhysicalDeviceSurfaceFormats2KHR", (PFN_vkVoidFunction)vkGetPhysicalDeviceSurfaceFormats2KHR},
        {"vkGetPhysicalDeviceSurfacePresentModesKHR", (PFN_vkVoidFunction)vkGetPhysicalDeviceSurfacePresentModesKHR},
        {"vkCreateSwapchainKHR", (PFN_vkVoidFunction)vkCreateSwapchainKHR},
        {"vkDestroySwapchainKHR", (PFN_vkVoidFunction)vkDestroySwapchainKHR},
        {"vkGetSwapchainImagesKHR", (PFN_vkVoidFunction)vkGetSwapchainImagesKHR},
        {"vkAcquireNextImageKHR", (PFN_vkVoidFunction)vkAcquireNextImageKHR},
        {"vkQueuePresentKHR", (PFN_vkVoidFunction)vkQueuePresentKHR},
        {"vkCreateShaderModule", (PFN_vkVoidFunction)vkCreateShaderModule},
        {"vkDestroyShaderModule", (PFN_vkVoidFunction)vkDestroyShaderModule},
        {"vkAllocateMemory", (PFN_vkVoidFunction)vkAllocateMemory},
        {"vkFreeMemory", (PFN_vkVoidFunction)vkFreeMemory},
        {"vkCreateBuffer", (PFN_vkVoidFunction)vkCreateBuffer},
        {"vkDestroyBuffer", (PFN_vkVoidFunction)vkDestroyBuffer},
        {"vkBindBufferMemory", (PFN_vkVoidFunction)vkBindBufferMemory},
        {"vkMapMemory", (PFN_vkVoidFunction)vkMapMemory},
        {"vkUnmapMemory", (PFN_vkVoidFunction)vkUnmapMemory},
        {"vkFlushMappedMemoryRanges", (PFN_vkVoidFunction)vkFlushMappedMemoryRanges},
        {"vkInvalidateMappedMemoryRanges", (PFN_vkVoidFunction)vkInvalidateMappedMemoryRanges},
        {"vkGetBufferMemoryRequirements", (PFN_vkVoidFunction)vkGetBufferMemoryRequirements},
        {"vkGetBufferMemoryRequirements2", (PFN_vkVoidFunction)vkGetBufferMemoryRequirements2},
        {"vkGetBufferMemoryRequirements2KHR", (PFN_vkVoidFunction)vkGetBufferMemoryRequirements2KHR},
        {"vkCreateImage", (PFN_vkVoidFunction)vkCreateImage},
        {"vkDestroyImage", (PFN_vkVoidFunction)vkDestroyImage},
        {"vkBindImageMemory", (PFN_vkVoidFunction)vkBindImageMemory},
        {"vkGetImageMemoryRequirements", (PFN_vkVoidFunction)vkGetImageMemoryRequirements},
        {"vkGetImageMemoryRequirements2", (PFN_vkVoidFunction)vkGetImageMemoryRequirements2},
        {"vkGetImageMemoryRequirements2KHR", (PFN_vkVoidFunction)vkGetImageMemoryRequirements2KHR},
        {"vkGetImageSubresourceLayout", (PFN_vkVoidFunction)vkGetImageSubresourceLayout},
        {"vkCreateImageView", (PFN_vkVoidFunction)vkCreateImageView},
        {"vkDestroyImageView", (PFN_vkVoidFunction)vkDestroyImageView},
        {"vkCreateFramebuffer", (PFN_vkVoidFunction)vkCreateFramebuffer},
        {"vkDestroyFramebuffer", (PFN_vkVoidFunction)vkDestroyFramebuffer},
        {"vkCreateFence", (PFN_vkVoidFunction)vkCreateFence},
        {"vkDestroyFence", (PFN_vkVoidFunction)vkDestroyFence},
        {"vkWaitForFences", (PFN_vkVoidFunction)vkWaitForFences},
        {"vkResetFences", (PFN_vkVoidFunction)vkResetFences},
        {"vkGetFenceStatus", (PFN_vkVoidFunction)vkGetFenceStatus},
        {"vkCreateSemaphore", (PFN_vkVoidFunction)vkCreateSemaphore},
        {"vkDestroySemaphore", (PFN_vkVoidFunction)vkDestroySemaphore},
        {"vkCreateSampler", (PFN_vkVoidFunction)vkCreateSampler},
        {"vkDestroySampler", (PFN_vkVoidFunction)vkDestroySampler},
        {"vkCreatePipelineCache", (PFN_vkVoidFunction)vkCreatePipelineCache},
        {"vkDestroyPipelineCache", (PFN_vkVoidFunction)vkDestroyPipelineCache},
        {"vkGetPipelineCacheData", (PFN_vkVoidFunction)vkGetPipelineCacheData},
        {"vkMergePipelineCaches", (PFN_vkVoidFunction)vkMergePipelineCaches},
        {"vkCreateCommandPool", (PFN_vkVoidFunction)vkCreateCommandPool},
        {"vkDestroyCommandPool", (PFN_vkVoidFunction)vkDestroyCommandPool},
        {"vkResetCommandPool", (PFN_vkVoidFunction)vkResetCommandPool},
        {"vkAllocateCommandBuffers", (PFN_vkVoidFunction)vkAllocateCommandBuffers},
        {"vkFreeCommandBuffers", (PFN_vkVoidFunction)vkFreeCommandBuffers},
        {"vkResetCommandBuffer", (PFN_vkVoidFunction)vkResetCommandBuffer},
        {"vkBeginCommandBuffer", (PFN_vkVoidFunction)vkBeginCommandBuffer},
        {"vkEndCommandBuffer", (PFN_vkVoidFunction)vkEndCommandBuffer},
        {"vkCmdClearColorImage", (PFN_vkVoidFunction)vkCmdClearColorImage},
        {"vkCmdBeginRenderPass", (PFN_vkVoidFunction)vkCmdBeginRenderPass},
        {"vkCmdEndRenderPass", (PFN_vkVoidFunction)vkCmdEndRenderPass},
        {"vkCmdNextSubpass", (PFN_vkVoidFunction)vkCmdNextSubpass},
        {"vkQueueSubmit", (PFN_vkVoidFunction)vkQueueSubmit},
        {"vkCreatePipelineLayout", (PFN_vkVoidFunction)vkCreatePipelineLayout},
        {"vkDestroyPipelineLayout", (PFN_vkVoidFunction)vkDestroyPipelineLayout},
        {"vkCreateRenderPass", (PFN_vkVoidFunction)vkCreateRenderPass},
        {"vkDestroyRenderPass", (PFN_vkVoidFunction)vkDestroyRenderPass},
        {"vkCreateGraphicsPipelines", (PFN_vkVoidFunction)vkCreateGraphicsPipelines},
        {"vkCreateComputePipelines", (PFN_vkVoidFunction)vkCreateComputePipelines},
        {"vkDestroyPipeline", (PFN_vkVoidFunction)vkDestroyPipeline},
        {"vkCmdBindPipeline", (PFN_vkVoidFunction)vkCmdBindPipeline},
        {"vkCmdSetViewport", (PFN_vkVoidFunction)vkCmdSetViewport},
        {"vkCmdSetScissor", (PFN_vkVoidFunction)vkCmdSetScissor},
        {"vkCmdDraw", (PFN_vkVoidFunction)vkCmdDraw},
        {"vkCmdDrawIndexed", (PFN_vkVoidFunction)vkCmdDrawIndexed},
        {"vkCmdDispatch", (PFN_vkVoidFunction)vkCmdDispatch},
        {"vkCmdBindVertexBuffers", (PFN_vkVoidFunction)vkCmdBindVertexBuffers},
        {"vkCmdBindIndexBuffer", (PFN_vkVoidFunction)vkCmdBindIndexBuffer},
        {"vkCmdCopyBuffer", (PFN_vkVoidFunction)vkCmdCopyBuffer},
        {"vkCmdCopyBufferToImage", (PFN_vkVoidFunction)vkCmdCopyBufferToImage},
        {"vkCmdPipelineBarrier", (PFN_vkVoidFunction)vkCmdPipelineBarrier},
        {"vkCmdPushConstants", (PFN_vkVoidFunction)vkCmdPushConstants},
        {"vkUpdateDescriptorSets", (PFN_vkVoidFunction)vkUpdateDescriptorSets},
        {"vkCreateDescriptorSetLayout", (PFN_vkVoidFunction)vkCreateDescriptorSetLayout},
        {"vkDestroyDescriptorSetLayout", (PFN_vkVoidFunction)vkDestroyDescriptorSetLayout},
        {"vkCreateDescriptorPool", (PFN_vkVoidFunction)vkCreateDescriptorPool},
        {"vkDestroyDescriptorPool", (PFN_vkVoidFunction)vkDestroyDescriptorPool},
        {"vkAllocateDescriptorSets", (PFN_vkVoidFunction)vkAllocateDescriptorSets},
        {"vkCmdBindDescriptorSets", (PFN_vkVoidFunction)vkCmdBindDescriptorSets},
    };
    const SIZE_T n = sizeof(kProcs) / sizeof(kProcs[0]);
    for (SIZE_T i = 0; i < n; ++i)
    {
        if (dv_streq(pName, kProcs[i].name))
            return kProcs[i].fn;
    }
    return NULL;
}
