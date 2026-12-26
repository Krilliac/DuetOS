# Vulkan ICD (In-Kernel)

> **Audience:** Graphics subsystem authors, DirectX-translation contributors
>
> **Execution context:** Kernel — currently CPU-side only; no real GPU
> submission in v1
>
> **Maturity:** v1 — instance / device / queue / command-buffer lifecycle
> + clear-to-scanout + CPU triangle rasterizer + SPIR-V interpreter
> (parser + executor for the canonical Vulkan subset; wired into
> `vkCmdDraw` via the shader-rasterizer hook when a pipeline binds
> parseable VS + FS modules)

## Overview

DuetOS hosts its Vulkan ICD **inside the kernel**. The reason is
pragmatic: the kernel already owns the GPU command rings (NVMe-style
PCIe submission queues, virtio-gpu virtqueues, the Intel iGPU
execlist), and the [Subsystem Isolation](../kernel/Subsystem-Isolation.md)
rule says every effect a guest binary can have on the system goes
through a kernel-mediated cap-gated path. Putting the ICD in the
kernel means Vulkan calls funnel into the same place as every other
GPU-touching code path.

The v0 ICD is **CPU-side only**. Command buffers record opcodes into a
per-buffer tape. `vkQueueSubmit` replays the tape on the CPU: clears,
copies, `Draw` and `DrawIndexed` (SPIR-V shader rasterizer; a
pipeline without fixed state falls back to the fixed-function
rasterizer) and `Dispatch` (SPIR-V compute) all produce real results. Nothing is
submitted to GPU hardware.

What that buys us today:

- The Vulkan handle-lifecycle is exercised end-to-end — every PE that
  pulls in `vulkan-1.dll` (and there are several already) loads
  cleanly.
- The DirectX 11 / 12 translators ([DirectX](DirectX.md)) bind to a
  real device + queue + command list shape.
- The WSI surface acquires + presents real framebuffer pixels.

What it does **not** buy us yet: any submission to real silicon. That
is the gating slice for the per-vendor GPU drivers
([Graphics Drivers](../drivers/Graphics-Drivers.md)) to actually paint
their commands.

## File Layout

| File | Purpose |
|------|---------|
| [`graphics.h`](../../kernel/subsystems/graphics/graphics.h) / `.cpp` | Subsystem entry, public stats |
| [`graphics_vk.cpp`](../../kernel/subsystems/graphics/graphics_vk.cpp) | Instance / device / queue lifecycle |
| [`graphics_vk_commands.cpp`](../../kernel/subsystems/graphics/graphics_vk_commands.cpp) | Command buffer tape (record + replay) |
| [`graphics_vk_descriptors.cpp`](../../kernel/subsystems/graphics/graphics_vk_descriptors.cpp) | Descriptor sets, pools, layouts |
| [`graphics_vk_misc.cpp`](../../kernel/subsystems/graphics/graphics_vk_misc.cpp) | Format conversions, image creation, memory mapping |
| [`graphics_vk_wsi.cpp`](../../kernel/subsystems/graphics/graphics_vk_wsi.cpp) | WSI — surface, swapchain, present |
| [`graphics_vk_raster.cpp`](../../kernel/subsystems/graphics/graphics_vk_raster.cpp) | Fixed-function CPU triangle rasterizer (v0/v1 vertex format) |
| [`graphics_vk_depth.cpp`](../../kernel/subsystems/graphics/graphics_vk_depth.cpp) | Software 16-bit depth surface |
| [`graphics_vk_spirv.h`](../../kernel/subsystems/graphics/graphics_vk_spirv.h) | SPIR-V interpreter public interface |
| [`graphics_vk_spirv_parse.cpp`](../../kernel/subsystems/graphics/graphics_vk_spirv_parse.cpp) | Module parser (types, constants, decorations, basic blocks) |
| [`graphics_vk_spirv_exec.cpp`](../../kernel/subsystems/graphics/graphics_vk_spirv_exec.cpp) | Interpreter execution engine |
| [`graphics_vk_spirv_selftest.cpp`](../../kernel/subsystems/graphics/graphics_vk_spirv_selftest.cpp) | Boot self-test (7 canonical SPIR-V modules) |
| [`graphics_vk_shaderraster.cpp`](../../kernel/subsystems/graphics/graphics_vk_shaderraster.cpp) | Shader-based rasterizer hook (`vkCmdDraw` -> SPIR-V interpreter) |
| [`graphics_vk_selftest.cpp`](../../kernel/subsystems/graphics/graphics_vk_selftest.cpp) | Boot self-test (lifecycle) |
| [`graphics_vk_internal.h`](../../kernel/subsystems/graphics/graphics_vk_internal.h) | Shared per-handle structures |

## Handle Model

Every Vulkan handle (`VkInstance`, `VkDevice`, `VkQueue`,
`VkCommandBuffer`, `VkImage`, `VkBuffer`, `VkPipeline`, …) is a
slot-indexed 64-bit ID. Per-kind pools live in the subsystem with
fixed slot counts (256 per kind). The ID is composed
`base + slot` where the base differs per kind (e.g. instance handles
start at `0x10000`, physical devices at `0x20000`, devices at
`0x30000`, …). That makes a stray
"wrong kind of handle" obvious in a debugger without paying the cost
of a real opaque dispatch table.

Dispatch is direct C++ function calls — no vendor ICD trampolines,
no `vk_layer_dispatch_table`. Userland calls into `vulkan-1.dll`,
which thunks to the subsystem entry points via the standard Win32
syscall path.

## Command Buffer Tape

`vkBeginCommandBuffer` rewinds the buffer's tape; every `vkCmd*` call
appends an opcode + parameters. The tape is kernel heap: it starts at 32
commands on the first `vkCmd*`, grows to at most 1024, and stays with the
buffer until that is freed. `vkEndCommandBuffer` flips the buffer state from
"recording" to "executable."

Tape bytes are charged to the owning process before they are allocated (16 MiB
per process, 48 MiB for all) and refunded when the tape is replaced or the
buffer is freed or reaped. `vkCmd*` returns nothing to the program, so a command
that is refused (tape full, charge or heap exhausted) is remembered in the buffer
and `vkEndCommandBuffer` returns `VK_ERROR_OUT_OF_HOST_MEMORY`. That buffer does
not become executable; `vkBeginCommandBuffer` and the resets clear the error.

`vkQueueSubmit` walks the tape. Today's opcodes:

| Opcode | What it does in v0 |
|--------|--------------------|
| `vkCmdClearColorImage` | Writes the clear colour to the image's backing memory. If the image is scanout-backed, the framebuffer's damage rect is widened. |
| `vkCmdBindPipeline`, `vkCmdBindDescriptorSets`, `vkCmdBindIndexBuffer` | Update tape-local "current state" only. |
| `vkCmdBindVertexBuffers` | Recorded per binding (0 to 3). The shader rasterizer reads each attribute from its binding; the fixed-function rasterizer reads binding 0. |
| `vkCmdDraw`, `vkCmdDrawIndexed` | Try the SPIR-V shader rasterizer first (triangle list, strip or fan; pipeline with a parsed VS and FS; instances; for indexed draws UINT16 or UINT32 indices, vertex offset, primitive restart). A pipeline with fixed state (see "Pipeline fixed state") never falls back. Otherwise the fixed-function rasterizer draws the DuetOS v0/v1 vertex format (see below); only that path bumps `vk_triangles_drawn`. |
| `vkCmdDispatch` | Runs the compute shader in the SPIR-V interpreter. |
| `vkCmdCopyBuffer`, `vkCmdCopyImage` | Real `memcpy` between mapped backing buffers. |
| `vkCmdCopyBufferToImage` | Copies rows (`bufferRowLength`) into the rectangle `imageOffset` + `imageExtent`. A region that leaves the image or the buffer copies nothing. One mip level, one layer. |
| `vkCmdPipelineBarrier` | No-op (state recorded, not enforced). |
| `vkCmdSetViewport` | Viewport 0 applies to draws of a pipeline with fixed state; other pipelines draw to the whole target. |
| `vkCmdSetScissor` | Enforced by the rasterizer. |

### Freeing mapped device memory

`vkFreeMemory` on memory that is mapped into the program unmaps first and
releases afterwards. The kernel refuses the unmap while a write lease covers
the range (a GUI send whose packet lies in the mapping holds one). The record
then stays `retiring`: the handle is dead, but the slot, the quota charge and
the frames are kept, because the program can still reach them. The owner's next
`vkAllocateMemory` or submit tries again, and so does `VkReapByOwner` at process
exit. Nothing is refunded or freed before the mapping is gone
(`BeginMemoryTeardownLocked` / `FinishMemoryTeardown`).

### Long submits and killed programs

A submit replays on the calling thread, inside the syscall, and cancellation is
cooperative. The replay looks at `SchedCurrentTaskKillPending()` once per tape
op, blit row and compute workgroup (`ReplayCancelled`), and after every 65536
units of the [work budget](#work-budget) in between, which is a few shader runs
at most. A replay that is killed or out of budget unwinds normally, so shader
locks, pins and deferred frees are released, and `vkQueueSubmit` returns
`VK_ERROR_DEVICE_LOST`.

Fixed-function draws walk only the vertices or indices that the bound buffer
holds past the start index, whatever count the program passes; `g_triangles_drawn`
counts the clamped number. Only a primary command buffer may record
`vkCmdExecuteCommands`, so the replay nests one level deep at most.

## Software triangle rasterizer (v1)

`graphics_vk_raster.cpp` is a CPU edge-function rasterizer that
turns `vkCmdDraw` and `vkCmdDrawIndexed` into visible pixels when
the caller fills its vertex buffer with one of the DuetOS fixed
vertex formats and points the draw at a scanout-backed render
target. This fixed-function path runs no SPIR-V and no vertex transform
— positions are already in pixel space — but the rasterizer interpolates colour
(Gouraud), honours per-pixel alpha (src-over) and runs a
hardware-style depth test on the v1 vertex format.

**Vertex formats:**

| Format | Stride | Layout |
|--------|--------|--------|
| v0 (default) | 8 bytes | `{i16 x_px; i16 y_px; u32 argb;}` |
| v1 (with depth) | 12 bytes | `{i16 x_px; i16 y_px; i16 z; u16 reserved; u32 argb;}` |

The format is per-command-buffer state. Defaults to v0;
callers select v1 via the DuetOS extension
`vkCmdSetVertexFormatDuet(cb, 1)`. `argb` is 0xAARRGGBB; the
high byte drives `FramebufferBlendPixel` (src-over blend)
when < 0xFF and `FramebufferPutPixel` (opaque) when == 0xFF.

**Topologies (Vulkan spec values):**

| Topology | Value | Primitives produced |
|----------|-------|---------------------|
| PointList | 0 | `vertex_count` 1×1 pixel stamps |
| LineList | 1 | `vertex_count / 2` Bresenham segments |
| LineStrip | 2 | `vertex_count - 1` Bresenham segments |
| TriangleList | 3 | `vertex_count / 3` triangles |
| TriangleStrip | 4 | `vertex_count - 2` triangles (odd triangles flip winding) |
| TriangleFan | 5 | `vertex_count - 2` triangles (every triangle shares vertex 0) |

Point and line topologies are flat-shaded with the first vertex's
colour and bypass the triangle bbox walk. `*_with_adjacency`
topologies record but produce no pixels. Selected via
`vkCmdSetPrimitiveTopology(cb, n)`; defaults to TriangleList.

**Indexed draws:** `vkCmdDrawIndexed` walks the buffer bound by
`vkCmdBindIndexBuffer`. UINT16 and UINT32 index formats are
both supported; each index is offset by the draw's
`vertex_offset` parameter before lookup in the vertex buffer.
Strip and fan topologies are honoured the same way as the
non-indexed path.

**Scissor:** the rasterizer's bounding-box walk is intersected
with the most-recent `vkCmdSetScissor` rect when it's
non-empty. A zero-extent scissor disables enforcement.

**Depth test:** when the vertex format is v1 AND
`vkCmdSetDepthTestEnable(cb, 1)` has run AND the target's depth
surface allocates successfully:

- Z is interpolated barycentrically per pixel using the same
  weights as colour.
- There is one 16-bit (`u16`) depth surface per render target (scanout
  or `VkImage`), sized to the target extent, up to 64
  (`kMaxDepthSurfaces`). Lazy-allocated through `kheap` on the first
  Z-test draw; cleared to `0xFFFF` (far) at alloc and by
  `vkCmdClearDepthStencilImage` (any depth value is clamped to
  [0, 1] and scaled to 16 bits; NaN clears to far).
- `vkCmdSetDepthCompareOp(cb, op)` honours every Vulkan
  compare op (Never / Less / Equal / LessOrEqual / Greater /
  NotEqual / GreaterOrEqual / Always). Default Less.
- `vkCmdSetDepthWriteEnable(cb, 1)` gates the write-back of
  the new Z value to the depth surface; the compare still
  runs when write is disabled.

When the depth surface can't allocate (low memory, headless
boot) the rasterizer silently falls back to the no-Z path and
logs one WARN line — no per-frame chatter.

**Algorithm:** integer edge-function (barycentric) test. For
each pixel `(px, py)` in the clipped bounding box, compute the
three edge functions; a pixel is inside when all three share a
sign consistent with the triangle's signed area. Barycentric
weights are the absolute edge magnitudes; channels and Z are
interpolated as
`(w0*a + w1*b + w2*c + |area|/2) / |area|`. Degenerate
(zero-area) triangles are skipped. The flat-shade fast path
(all three vertex colours identical) skips the per-pixel
divide.

**Replay state machine** — these per-cb commands feed the
rasterizer at submit time:

| Command | Effect on RasterState |
|---------|-----------------------|
| `vkCmdBeginRenderPass` / `BeginRendering` / `ClearColorImage` | sets `rt_image` |
| `vkCmdBindVertexBuffers(binding=0)` | sets `vertex_buffer` + `vertex_offset` |
| `vkCmdBindIndexBuffer` | sets `index_buffer` + `index_offset` + `index_type` |
| `vkCmdSetScissor` | sets `scissor` + `has_scissor` (cleared by zero-extent rect; a pipeline with fixed state then draws nothing) |
| `vkCmdSetPrimitiveTopology` | sets `topology` |
| `vkCmdSetVertexFormatDuet` *(extension)* | sets `vertex_format` (0 = v0, 1 = v1) |
| `vkCmdSetDepthTestEnable` / `SetDepthWriteEnable` / `SetDepthCompareOp` | gates depth |
| `vkCmdClearDepthStencilImage` | lazy-allocates + clears the target's depth surface |

State is per-command-buffer; a secondary cb invoked via
`vkCmdExecuteCommands` starts with fresh state in its own pass of the
replay walker. Only a primary can record `vkCmdExecuteCommands`,
and the replay skips one found in a secondary, so replay is one level deep.

**Counters** — `vk_triangles_drawn` ticks per dispatched
triangle (TriangleList: `vertex_count / 3`; strip/fan:
`vertex_count - 2`; same for indexed-draw counts; the count is first
cut to what the bound buffer holds) regardless of
whether the rasterizer actually paints (counter bumps before
the scanout / host-visible / format gates), so the dispatch
chain is observable to tests that don't own the live
framebuffer.

**Front-face culling:** `vkCmdSetCullMode(cb, mode)` and
`vkCmdSetFrontFace(cb, face)` enforce backface / frontface
culling at raster time. Cull modes: 0=None, 1=Front, 2=Back,
3=FrontAndBack. Front-face values: 0=CounterClockwise (default),
1=Clockwise. The sign of the integer signed-area test
(`EdgeFn(v0, v1, v2)`) decides screen-space orientation;
triangles whose orientation matches the cull selection are
dropped before the bbox walk. Default is "no culling".

**Perspective-correct interpolation:** the shader-path rasterizer
enables it automatically when every triangle vertex reports a
positive `gl_Position.w` from the VS — each vertex's `1/w` is
computed once, varyings are pre-divided by `w`, both `value/w` and
`1/w` are interpolated linearly across the triangle, and a per-pixel
divide recovers the correct attribute. Orthographic projections
(`w == 0` or NaN) fall back to the affine path without producing
artefacts. The fixed-function v0/v1 vertex format rasterizer remains
affine — its inputs are pixel-space pre-projected, so perspective
correction would be a no-op there anyway.

Out of scope — deferred:

- Texture sampling in the fixed-function rasterizer. It has no
  per-pixel sampler fetch path. The SPIR-V shader path does sample
  (see below).
- Multi-binding vertex buffers — the fixed-function (DuetOS v0/v1
  vertex format) rasterizer reads only binding 0. The SPIR-V
  shader rasterizer honours per-attribute binding indices via
  `VkVertexInputAttributeDescription` when an explicit input
  description is attached (`VkSetPipelineStateDuet`, or in the kernel
  `VkSetVertexInputDuet`), looking each attribute up against the
  matching `RasterState::vb_per_binding` slot.
- Multi-rect scissor — only the first scissor rect is recorded.

## WSI Path

The window-system integration is where the ICD meets the compositor:

1. `vkCreateXcbSurfaceKHR` / equivalent — the loader maps the
   Win32 `HWND` (or native window handle) to a `VkSurfaceKHR`.
2. `vkCreateSwapchainKHR` — allocates `N` scanout-backed images. Each
   image's backing memory aliases a slice of the framebuffer that the
   compositor will present.
3. `vkAcquireNextImageKHR` — returns the next image index.
4. The app records draws into a command buffer targeting that image;
   submits via `vkQueueSubmit`. `vkCmdClearColorImage` and
   `vkCmdDraw` / `vkCmdDrawIndexed` (CPU edge-function rasterizer
   with Gouraud interpolation, scissor, software 16-bit depth)
   both produce real pixels into the scanout image.
5. `vkQueuePresentKHR` — flushes the damage rect through the
   compositor.

Image tracking differs between the two swapchain implementations:

- Kernel `VkAcquireNextImageKHR` (`graphics_vk_wsi.cpp`): these
  scanout swapchains are kernel-only. `VkCreateSwapchainKHR` returns
  `ErrorInitializationFailed` for any caller with a non-zero owner PID,
  and the only caller today is the boot self-test
  (`graphics_vk_selftest.cpp`). The kernel tracks the images it has
  handed out in an acquired bitmask (`acquired_mask`), so several can
  be held at once. It hands out the first unheld image scanning from
  `next_image`, and presenting an image clears its bit. Optional sync
  handles (`signal_fence`, `signal_semaphore`) are validated under
  `g_vk_lock` before committing `acquired_mask`. With every image
  held it returns `NotReady` (timeout 0) or `Timeout` (any other
  timeout). GAP: there is no blocking wait for a present to free an
  image, no semaphore wait, and B56 covers acquisition/present index
  bookkeeping only — all swapchain images still share one scanout
  framebuffer (`FramebufferPresent()` takes no image index, no per-image
  backbuffers yet). The
  bitmask is a `u32`, so `kMaxSwapchainImages` (4) is `static_assert`ed
  to be at most 32.
- Ring-3 `vkAcquireNextImageKHR` (`userland/libs/vulkan_1/vulkan_1.c`,
  the path apps use): the `dv_swapchain_rec` emulation does no image
  tracking. It ignores `timeout`, hands out `next_index` round-robin
  even when that image is still held, and never returns `NotReady` or
  `Timeout`; `vkQueuePresentKHR` accepts any in-range index whether or
  not it was acquired. GAP, marked in `vulkan_1.c` and tracked in the
  Roadmap.

## Stats Counters

The subsystem keeps a `GraphicsStats` struct with per-handle "live"
counts plus a few interesting totals:

- `vk_instance_live`, `vk_device_live`, `vk_command_buffer_live`, …
- `vk_command_recorded` — total opcodes appended across all buffers
- `vk_command_replayed` — total opcodes consumed by `vkQueueSubmit`
- `vk_clear_pixels_painted` — sum of pixels written via `Clear`
- `vk_spirv_entry_points_seen` — count of SPIR-V entry points the
  shader-module parser found (parser runs at `vkCreateShaderModule`)

The `gfxdemo` kernel app reads these counters live to render its
"current GPU activity" panel.

## Boot Self-Test

`graphics_vk_selftest.cpp` runs at boot (under
`DUETOS_BOOT_SELFTESTS`):

- Drives the canonical lifecycle: instance → device → queue →
  pipeline → descriptor → memory/buffer/image → command tape →
  submit → teardown, asserting every live handle pool returns to
  zero.
- Deliberately does NOT clear a scanout-backed image — the boot
  console owns the framebuffer at this point.
- Image-backed paint leg: a non-scanout BGRA8 `VkImage` bound to
  host-visible memory takes a tape-recorded clear + one v0-format
  triangle draw; the test asserts the clear color at the corners,
  the triangle color at an interior pixel, and the
  `kVkStatsImageClearPixels` counter delta, then emits the
  grep-able `[vk-selftest] PASS (image-backed clear+draw)` line
  the boot smoke checks. This is the kernel half of the
  D3D11→Vulkan back-buffer path, proven on every QEMU boot.

A failure leaves a `[selftest:graphics]` WARN sentinel and fails
the boot self-test gate — graphics is foundational enough that
booting through a broken ICD will produce nonsense for every
consumer downstream.

## DirectX Translation Hand-off

D3D11 ([`userland/libs/d3d11/`](../../userland/libs/d3d11/)) routes its
swap chain through this ICD (v0, since the D3D11→Vulkan thunk slice):

1. `D3D11CreateDeviceAndSwapChain` under driver type UNKNOWN /
   HARDWARE / REFERENCE builds the `SYS_VK_CALL` ladder
   (`userland/libs/dx_vk.h`): instance → physical device → device →
   queue → host-visible memory → non-scanout BGRA8 `VkImage`
   (bound + mapped) → command pool/buffer → a 64 KiB mapped vertex
   staging buffer.
2. `ClearRenderTargetView` records `CmdClearColorImage` and
   triangle `Draw*` calls record `CmdBindVertexBuffer` + `CmdDraw`
   over DuetOS v0 vertex records into the kernel command tape; the
   userland software rasterizer does not run on this path.
3. `Present` (or a CPU readback `Map`) ends + submits the tape;
   `vkQueueSubmit` replays it and the KERNEL rasterizer paints the
   image backing, which the DLL syncs into the user-heap back
   buffer for the existing `SYS_GDI_BITBLT` present.

WARP / SOFTWARE / NULL driver types — and any vk-setup failure —
stay on the userland software rasterizer (`dx_raster.h`). D3D12
([`userland/libs/d3d12/`](../../userland/libs/d3d12/)) has not been
moved onto this path yet; it still paints in userland.

## Threading and Locking

- One global spinlock (`g_vk_lock`) protects the handle pools and the
  command tapes.
- Every `vkCmd*` append takes that lock briefly; tape growth is
  allocated outside it.
- `vkQueueSubmit` holds it only to validate handles and pin memory and
  shaders, then replays with it released. Submits to the same queue are
  not serialised: as Vulkan requires, the caller must synchronise access
  to a `VkQueue`.
- Boot self-test runs single-threaded.

## Work Budget

Replay runs on the submitting thread, so its length is bounded per submit
(`ReplayWork` in `graphics_vk_internal.h`, `kReplayWorkPerSubmit` = 2^32
units; one unit is about a pixel, a copied word or a shader step).

- One budget covers all command buffers of a `vkQueueSubmit`, secondaries
  included. Every op, primitive, pixel row, shader run and compute workgroup
  charges it.
- The replay looks at the task's kill flag every 65536 units, and at each tape
  op, blit row and compute workgroup.
- When the budget is used up or the task is being killed, the rest of the
  submit is dropped, the fence is signalled and `vkQueueSubmit` returns
  `VK_ERROR_DEVICE_LOST`. The next submit starts with a full budget.
- The fixed-function rasterizer cuts draw counts to the vertices and indices
  the bound buffers hold. A shader draw runs its full count, because a vertex
  shader need not read a buffer; only the budget limits it.
- A shaded triangle costs `kReplayTriangleWork` (64) for its set-up, on top of
  8 per vertex, so a strip of cached vertices is not nearly free.
- A shader run costs `kReplayShaderRunWork` (32), its steps, and the bytes of
  executor scratch it made clean again (one unit per 256 bytes).

### What a shaded draw takes once, not per pixel (w-gl-vk, 2026-12)

- **Executor scratch.** The SPIR-V executor needs a block per invocation
  (per-id tables and a 16 KiB value heap; four of them for a fragment shader
  with derivatives). A draw takes it once per shader
  (`spirv::BeginRuns` / `EndRuns`, held with the shader's execution lock) and
  between runs clears only the per-id tables and the part of the heap the last
  run handed out (`RecycleExecContext`). Before, every vertex and every pixel
  took the block from the kernel heap, cleared all of it and gave it back,
  which the heap then poisoned again. A draw allocates its command tape, its
  own scratch (`DrawScratch`) and one block per shader, whatever its size.
  `DrawScratch` is not cleared as a whole: position and varyings of a vertex are
  zeroed before the shader's outputs are read into them, because a shader may
  declare less than is used later, and its colours reach memory the program maps.
- **Images and samplers.** Inside a submit a draw looks each image and each
  sampler up once under `g_vk_lock` and keeps the records in `DrawLookups`
  (8 of each; more are looked up per use as before). This is safe because a
  submit pins every memory object of its owner: a texture another thread
  destroys meanwhile keeps its backing until the submit ends, and the draw
  goes on sampling what it found. The next draw looks again.
- Measured by `tests/host/test_vk_draw_arena.cpp` (ASan build): before, 57605
  allocations for a 320x180 textured draw and 4136 lock acquisitions for
  64x64 textured pixels; after, at most 6 allocations per draw and the same
  few lock acquisitions at any size. It prints the time of the 320x180 draw
  scaled to 1280x720.
- GAP: compute dispatch (`ExecuteComputeWorkgroup`) still takes its block per
  workgroup -- when a compute-heavy program shows up in a profile.

## Capability Gates

`DoVkCall` (`kernel/syscall/syscall_vk.cpp`) refuses every op unless
the process holds `kCapSerialConsole` or `kCapDebug`.
`DuetOS_Vk_Present` and `ClearFramebufferRgba`, which touch the
scanout, also need `kCapDebug` or `kCapServiceControl` and return 0
otherwise. `ClearFramebufferRgba` also returns 0 while the desktop does not own
the screen (login gate, security prompt, secure screen, text console). Clears, copies, blits and draws reach the scanout only when the
kernel itself owns the command buffer (pid 0); a program's draw needs an
image of its own as target. See [Capabilities](../security/Capabilities.md).

## SPIR-V interpreter (v1)

`graphics_vk_spirv_*.{h,cpp}` is a freestanding SPIR-V parser +
executor inside the kernel. At `vkCreateShaderModule` time the
module is parsed into a `Program` structure (types, constants,
variables, basic blocks, instructions) and stored alongside the
existing `ShaderModuleInfo`. The interpreter runs the program on
demand — once per vertex (vertex shader) or once per pixel
(fragment shader) — when the shader-rasterizer hook drives a
`vkCmdDraw` against a pipeline that has parseable VS + FS
modules bound.

**Untrusted-input hardening (2026-06-17):** the parser stores SPIR-V
result ids and operand ids raw (no `< kMaxIds` clamp), so every executor
function that indexes the fixed `[kMaxIds]` `ExecContext` / `Program`
tables bounds the id at its choke point — `SetScalar`, `AllocComposite`,
`IsComposite`, `DoLoad`, `DoStore`, `DoAccessChain` all reject
`id == 0 || id >= kMaxIds` before touching the table. Without this a
module with `result_id >= 2048` was a guest-driven OOB write into kernel
`.bss`. See [Design-Decisions](../reference/Design-Decisions.md)
(2026-06-17).

Literal operands that index the executor's 16-word operand buffers are
bounded the same way: `OpCompositeExtract` / `OpCompositeInsert` /
`OpVector{Extract,Insert}Dynamic` compare against the loaded component
count, and `OpVectorShuffle` reads a component literal past the two
sources' combined width (or the `0xFFFFFFFF` undef literal) as 0. The
unbounded shuffle read was a fuzz-all crash (stack overread of the
second source buffer); `test_spirv_type_bounds` F1 and the
`shuffle_oob_frag` fuzz seed pin it.

Float math goes through [`util/soft_float.{h,cpp}`](../../kernel/util/soft_float.h) —
an IEEE 754 binary32 implementation in pure integer code, because
the kernel is compiled `-mno-sse -mno-sse2` and cannot link any
compiler-rt soft-float helpers. Sf32 covers Add / Sub / Mul / Div
/ Sqrt / Neg / Abs / Min / Max / Clamp / Mix / Step + comparison
+ int<->float conversion, all with NaN-unordered IEEE
semantics. 63-vector boot self-test validates the implementation.

**Opcodes the executor dispatches today:**

| Family | Opcodes |
|--------|---------|
| Memory | `OpLoad`, `OpStore`, `OpAccessChain` |
| Composite | `OpVectorShuffle`, `OpCompositeConstruct`, `OpCompositeExtract` |
| Arithmetic (int) | `OpSNegate`, `OpIAdd`, `OpISub`, `OpIMul`, `OpSDiv`, `OpUDiv` |
| Arithmetic (float) | `OpFNegate`, `OpFAdd`, `OpFSub`, `OpFMul`, `OpFDiv` |
| Vector ops | `OpVectorTimesScalar`, `OpMatrixTimesVector`, `OpDot` |
| Conversion | `OpConvertSToF`, `OpConvertUToF`, `OpConvertFToS`, `OpBitcast` |
| Comparison | `OpIEqual`, `OpINotEqual`, `OpSLessThan`, `OpFOrdLessThan` |
| Control flow | `OpBranch`, `OpBranchConditional`, `OpPhi`, `OpReturn`, `OpReturnValue`, `OpLoopMerge`, `OpSelectionMerge` |
| Function call | `OpFunctionCall` — real call: positional arg→`OpFunctionParameter` binding, callee block execution, `OpReturnValue`→result copy |
| Extended | `OpExtInst` against `GLSL.std.450`: `Sqrt`, `Sin`, `Cos`, `Pow`, `FMin`, `FMax`, `FClamp`, `FMix`, `Step`, `Length`, `Normalize`, `Cross` |

Per-shader step budget (`kStepBudget = 32768`) caps runaway loops. An
instruction costs one step plus one for every 16 words of its length.

**Function calls** are real, not inlined-away by assumption: a
front-end (DXC especially) that leaves helper functions as
`OpFunctionCall` now executes correctly. Each argument is bound to the
matching `OpFunctionParameter` (value params alias the argument's SSA
value; pointer/`inout` params bind the storage-class-packed pointer),
the callee's basic blocks run on the shared `ExecContext` (SPIR-V ids
are module-unique, so no per-frame SSA save/restore is needed beyond
the caller's control-flow cursor), and the callee's `OpReturnValue` is
copied into the call result. Vulkan forbids shader recursion, but the
module is **untrusted** — a crafted self-/mutually-recursive function
would otherwise recurse `ExecuteCallee→ExecuteBlock→ExecuteCallee` until
the kernel stack overflows (the per-instruction `kStepBudget` bounds
work, not native depth). `ExecContext::call_depth` caps recursion at
`kMaxCallDepth = 16`; over-depth is an immediate void return. **GAP:** an
`OpAccessChain` whose base is itself a pointer parameter (chained
access through an `inout` struct param) still needs a Variable base —
rare outside hand-written GLSL. Boot self-test module 6
(`add(a,b)` helper called from `main`) pins the path.

**Transcendental support:** `Sf32Sin` / `Sf32Cos` use a 7th-order
minimax polynomial after [-pi/2, pi/2] range reduction (~3e-5 max
error on the reduced range). `Sf32Exp` / `Sf32Log` use degree-5
polynomial expansions with 2^n / log2 mantissa decomposition; `Sf32Pow`
composes `exp(y * log(x))` for positive bases. The soft-float
self-test asserts each with ULP-tolerance bounds — `Sf32SelfTest`
emits `[util/soft_float] self-test PASS (63 vectors)` on clean
boot.

**Shader-rasterizer hook** (`graphics_vk_shaderraster.cpp`):

- When `vkCmdDraw` or `vkCmdDrawIndexed` replays and a graphics
  pipeline with VS + FS is bound, `ShaderRasterizeDraw` /
  `ShaderRasterizeDrawIndexed` run the SPIR-V VS to compute
  `gl_Position`, then for each pixel inside the resulting triangle
  run the FS to compute the colour. Shaded vertices are kept in a
  32-entry cache per instance, so an indexed mesh runs the VS about
  once per vertex. `gl_VertexIndex` and `gl_InstanceIndex` are set.
- Vertex input layout: caller-supplied `VkVertexInputAttributeDescription`
  — each VS Input is fetched at the declared (binding, offset) tuple
  with the binding's stride and input rate (per vertex or per
  instance). Formats: the twelve `R32*` formats (copied as they are)
  and `R8G8B8A8_UNORM` / `B8G8R8A8_UNORM`. An element that is not
  wholly inside its buffer leaves the Input at its default. Without
  a description (in-kernel callers) a canonical 16-byte-per-Location
  layout applies.
- Fragment output: Location 0 vec4 RGBA, clamped to [0,1] and
  packed BGRA8 for the framebuffer.
- Topology: triangle list, strip and fan. Points and lines fall back
  to the fixed-function rasterizer (and are refused at pipeline
  creation for a pipeline with fixed state).
- Painted-pixel cap (2,097,152 per draw) so a runaway fullscreen
  shader cannot brick the boot.

**Compute shader dispatch** (`ShaderDispatchCompute`):

- `vkCmdDispatch` replay now routes through the SPIR-V interpreter
  for compute pipelines. The parser captures
  `OpExecutionMode LocalSize x y z`; the dispatcher runs the entry
  point `group_count_xyz * local_size_xyz` times.
- Per-invocation builtins set before each execution:
  `gl_NumWorkgroups`, `gl_WorkgroupId`, `gl_LocalInvocationId`,
  `gl_GlobalInvocationId`, `gl_LocalInvocationIndex`.
- 65k-invocation cap per dispatch protects against pathological
  `dispatch(1024,1024,1024)` runs.
- Compute modules whose `LocalSize` has any dimension of 0 or above
  `kMaxWorkgroupInvocations` (64) fail `Parse()`. `vkCreateShaderModule`
  still returns Success with a handle in that case: it only marks the
  module `build_failed` and bumps `g_spirv_program_build_failures`, so
  the failure surfaces at dispatch, where there is no Program. `Parse()`
  checks each dimension on its own, so a module such as 8x8x2 (product
  128) parses; `ShaderDispatchCompute` rejects it via
  `ResolveWorkgroupSize`. The group-count product is
  saturated before it can wrap u64, so a huge `gx*gy*gz` still runs
  at most the 65k-invocation cap (test: `TestComputeDispatchGroupCountSaturates`).

**Per-pixel varying interpolation** (v2):

- After the VS runs per vertex, `RunVertexShader` snapshots every
  Location-decorated Output variable into a `VaryingSnapshot[8]`
  array (up to 8 varyings, each up to 16 Sf32 components).
- `PaintTriangle` precomputes `1 / |area2|` as an Sf32 once per
  triangle; per pixel it derives barycentric weights as
  `|edge_i| * inv_area` (three Sf32 multiplies, no divides).
- For each varying, the per-pixel value = `a*w0 + b*w1 + c*w2`
  via `BaryLerp` (three multiplies + two adds per component).
- The interpolated values are written to the matching FS Input
  Location via `spirv::WriteInputLocation` before invoking the
  FS. Result: a fragment shader that reads `in vec3 color` from
  a Location varying sees a smoothly interpolated value, not
  zero.

**Perspective-correct interpolation** (v3):

- When `gl_Position.w > 0` for every triangle vertex,
  `ShaderRasterizeDraw` computes `1/w` per vertex and passes the
  triple into `PaintTriangle`.
- Per vertex, each varying value is pre-divided by `w`. Per
  pixel, both `value/w` and `1/w` are barycentric-interpolated
  linearly, then divided to recover the perspective-correct
  varying.
- Degenerate / orthographic projections (`w <= 0` or NaN) fall
  back to the affine path — no artefacts on the cases where
  perspective correction is meaningless.

**Texture sampling primitives** (v3):

- The parser recognises `OpTypeImage` / `OpTypeSampler` /
  `OpTypeSampledImage` and decorates variables with
  `DescriptorSet` / `Binding` indices.
- `OpSampledImage` (combined image+sampler), `OpImageSampleImplicitLod`,
  and `OpImageSampleExplicitLod` execute. They fetch real texels from
  the bound sampled-image descriptor (`SampleImageSf32`).

**Multi-format image support:**

- `VkGetPhysicalDeviceFormatProperties` / `ImageFormatProperties`
  now recognise six DuetOS-internal format ids:
  `0 = B8G8R8A8_UNORM`, `1 = R8G8B8A8_UNORM`, `2 = R8_UNORM`,
  `3 = R8G8_UNORM`, `4 = R16_UNORM`, `5 = R32G32B32A32_SFLOAT`.
  All report the baseline feature set (sampled / color
  attachment / transfer).

**Boot self-tests:**

- `[util/soft_float] self-test PASS (63 vectors)` — soft-float
  primitives.
- `[subsys/graphics/spirv] self-test PASS (7 modules executed)` —
  seven hand-crafted SPIR-V modules (among them a constant vec4
  fragment, Sf32 add via OpFAdd and vec3*scalar via
  OpVectorTimesScalar) parse and execute end-to-end with the expected
  outputs.

The shader hook is OPT-IN — it returns false (no paint) when:

- No pipeline is bound, or
- The pipeline doesn't carry interpretable VS + FS Programs, or
- The topology is a point or line topology.

In all "false" cases the existing fixed-function v0/v1 rasterizer
runs, so the existing demos / DirectX clears / boot self-test see
no behavioural change. A pipeline with fixed state is the exception:
its vertices are never read as v0/v1 pixel records, so a draw that
the shader path cannot do draws nothing.

### Pipeline fixed state (w-gl-vk, 2026-12)

`vkCreateGraphicsPipelines` in `vulkan-1.dll` translates the whole
`VkGraphicsPipelineCreateInfo` into one block, `VkPipelineStateDuet`
(`graphics.h`), and hands it to the kernel with `kVkOpSetPipelineState`
(`VkSetPipelineStateDuet`). The block starts with its own byte size and
only grows at the end; all members are 32 bits wide and floats travel
as their bits, so the kernel does no float arithmetic on them.

- **What it carries:** topology and primitive restart, cull mode and
  front face, depth test / write / compare, stencil test and both
  faces, blending of the one colour attachment and its write mask,
  viewport and scissor (unless dynamic), rasterizer discard, and the
  vertex input (up to 4 bindings and 8 attributes).
- **Binding the pipeline sets all of it.** `ReplayBindPipeline` copies
  the block under the ICD lock and replaces the replay's raster state;
  the pipeline bound last decides.
- **Vulkan conventions for its draws** (`RasterState::vulkan_rules`):
  the viewport transform including a negative height, positions in
  steps of 1/256 pixel, coverage at pixel centres with the top-left
  rule (a pixel on a shared edge is drawn once), depth
  `z * (maxDepth - minDepth) + minDepth` with clip space ending at
  z = 0 and z = w, front face as `VkFrontFace` says, and a scissor
  with no pixels draws nothing. In-kernel pipelines without the block
  keep the older conventions (whole target, integer corners, edges
  inclusive, z in [-1, 1]).
- **Checked once:** `PipelineStateSupported` checks every number the
  replay later uses. A viewport must be finite, at most 16384 wide and
  high, within +-32768, with depths in [0, 1]; the same check runs
  again for a dynamic viewport at each draw, which then draws nothing.
- **Refused at creation** (`VK_ERROR_FEATURE_NOT_PRESENT`, the pipeline
  handle is `VK_NULL_HANDLE`): point, line, adjacency and patch
  topologies; restart in a triangle list; wire frame; depth clamp,
  depth bias and depth bounds; more than one sample, alpha to coverage
  and alpha to one; logic ops; constant blend factors; more than one
  colour attachment; vertex formats other than those above; more than
  4 bindings or 8 attributes; a dynamic stencil mask or reference with
  the stencil test on; dynamic states above `STENCIL_REFERENCE`. The
  DLL refuses what the block has no member for, the kernel what is out
  of range.
- GAP: a triangle with a vertex behind the eye (w <= 0) is dropped
  whole instead of being cut at the near plane.

`kVkOpSetPipelineState` took over op number 81 from the one-binding
vertex-input op it replaces: the kernel and the two callers of
`SYS_VK_CALL` (`vulkan-1.dll`, `dx_vk.h`) ship in one image, and the
old block fails the size check. In the same way `kVkOpCmdCopyBufferToImage`
(74) grew row length and offset at the end of its block, and the
viewport half of `kVkOpCmdSetViewportScissor` (76) now takes a pointer
to the six floats. No op number moved.

## Userland bridge (`vulkan-1.dll` + `SYS_VK_CALL`)

The in-kernel ICD is reachable from Win32 PE binaries via
`vulkan-1.dll`, a freestanding userland PE library at
[`userland/libs/vulkan_1/vulkan_1.c`](../../userland/libs/vulkan_1/vulkan_1.c).
The DLL exports the canonical Vulkan entry-point set as thin
thunks over `SYS_VK_CALL` (syscall 211), an op-code-dispatched
syscall whose `rdi` argument selects which `VkOp` to invoke.

| Userland entry | Kernel side (SYS_VK_CALL op) |
|---|---|
| `vkCreateInstance` | `kVkOpCreateInstance` |
| `vkDestroyInstance` | `kVkOpDestroyInstance` |
| `vkEnumeratePhysicalDevices` | `kVkOpEnumeratePhysicalDevices` |
| `vkCreateDevice` | `kVkOpCreateDevice` |
| `vkDestroyDevice` | `kVkOpDestroyDevice` |
| `vkGetDeviceQueue` | `kVkOpGetDeviceQueue` |
| `vkDeviceWaitIdle` | `kVkOpDeviceWaitIdle` |
| `vkQueueWaitIdle` | `kVkOpQueueWaitIdle` |
| `vkEnumerateInstanceVersion` | `kVkOpGetInstanceVersion` |
| `vkGetInstanceProcAddr` | string -> function-pointer table |
| `vkGetDeviceProcAddr` | same table |
| `DuetOS_Vk_GetStatsCounter` | `kVkOpGetStatsCounter` (diagnostic) |
| `DuetOS_Vk_ClearFramebufferRgba` | `kVkOpClearFramebufferRgba` (end-to-end clear-the-screen — same path `vkCmdClearColorImage` takes for a scanout image) |
| `DuetOS_Vk_CreateSurface` | `kVkOpCreateSurfaceDuet` (the kernel's single platform-agnostic VkSurfaceKHR bound to the framebuffer) |
| `DuetOS_Vk_DestroySurface` | `kVkOpDestroySurface` |
| `DuetOS_Vk_Present` | `kVkOpPresent` (flushes framebuffer through the compositor present hook — equivalent to `vkQueuePresentKHR` on a single-image swapchain) |
| `vkCreateShaderModule` / `vkDestroyShaderModule` | `kVkOpCreateShaderModule` / `kVkOpDestroyShaderModule` (kernel copies the SPIR-V word stream + invokes the v1 parser; module survives until destroyed) |
| `vkAllocateMemory` / `vkFreeMemory` | `kVkOpAllocateMemory` / `kVkOpFreeMemory` (host-visible coherent memory type) |
| `vkCreateBuffer` / `vkDestroyBuffer` | `kVkOpCreateBuffer` / `kVkOpDestroyBuffer` |
| `vkBindBufferMemory` | `kVkOpBindBufferMemory` |
| `vkMapMemory` / `vkUnmapMemory` | `kVkOpMapMemory` / `kVkOpUnmapMemory` (maps the memory object's frames into the caller's address space and returns that user address; no kernel pointer is exposed) |
| `vkCreateImage` / `vkDestroyImage` / `vkBindImageMemory` | `kVkOpCreateImage` / `kVkOpDestroyImage` / `kVkOpBindImageMemory` (BGRA8 default format) |
| `vkCreateCommandPool` / `vkDestroyCommandPool` | `kVkOpCreateCommandPool` / `kVkOpDestroyCommandPool` |
| `vkAllocateCommandBuffers` | `kVkOpAllocateCommandBuffer` (v0 single buffer per call) |
| `vkBeginCommandBuffer` / `vkEndCommandBuffer` | `kVkOpBeginCommandBuffer` / `kVkOpEndCommandBuffer` |
| `vkCmdClearColorImage` | `kVkOpCmdClearColorImage` (packs the float-4 color into the canonical 0xAARRGGBB word; userland-side `_fltused` handles the float compare) |
| `vkQueueSubmit` | `kVkOpQueueSubmitWithFence` (up to 16 command buffers per `VkSubmitInfo`; `VK_ERROR_DEVICE_LOST` when the work budget cut the commands short). `kVkOpQueueSubmit`, one command buffer, is what `dx_vk.h` sends |
| `vkCreatePipelineLayout` / `vkDestroyPipelineLayout` | `kVkOpCreatePipelineLayout` / `kVkOpDestroyPipelineLayout` |
| `vkCreateRenderPass` / `vkDestroyRenderPass` | `kVkOpCreateRenderPass` / `kVkOpDestroyRenderPass` |
| `vkCreateGraphicsPipelines` | `kVkOpCreateGraphicsPipeline` (VS / FS shader modules from `pStages`), then `kVkOpSetPipelineState` with the rest of the create info (see "Pipeline fixed state"); state that cannot be drawn fails the creation |
| `vkCreateComputePipelines` | `kVkOpCreateComputePipeline` |
| `vkDestroyPipeline` | `kVkOpDestroyPipeline` |
| `vkCmdBindPipeline` / `vkCmdDraw` / `vkCmdDispatch` | `kVkOpCmdBindPipeline` / `kVkOpCmdDrawInstanced` / `kVkOpCmdDispatch` (`kVkOpCmdDraw`, one instance, is what `dx_vk.h` sends) |
| `vkCmdBindVertexBuffers` / `vkCmdBindIndexBuffer` | `kVkOpCmdBindVertexBuffer` (one call per binding) / `kVkOpCmdBindIndexBuffer` (UINT16 or UINT32) |
| `vkUpdateDescriptorSets` | `kVkOpUpdateDescriptorSet` (walks `pDescriptorWrites`, issuing one syscall per write entry with `descriptorCount > 0` for its first element and extracting image/buffer/sampler handles). GAP: the ring-3 stub drops `pDescriptorCopies` because no `kVkOp` carries copies; the kernel `VkUpdateDescriptorSets` applies layout-checked `VkCopyDescriptorSet` entries (declared bindings + matching `VkDescriptorType`, range-checked, all-or-nothing per copy) for kernel callers and host tests only |
| `vkCreateDescriptorSetLayout` / `vkDestroyDescriptorSetLayout` | `kVkOpCreateDescriptorSetLayout` / `kVkOpDestroyDescriptorSetLayout` (single binding-0 CombinedImageSampler in v0) |
| `vkCreateDescriptorPool` / `vkDestroyDescriptorPool` | `kVkOpCreateDescriptorPool` / `kVkOpDestroyDescriptorPool` |
| `vkAllocateDescriptorSets` | `kVkOpAllocateDescriptorSet` (v0 single set per call) |
| `vkCmdBindDescriptorSets` | `kVkOpCmdBindDescriptorSet` (v0 single set per bind) |

`SYS_VK_CALL` plus `VkOp` / `VkStatsCounter` enums are in
[`kernel/syscall/syscall.h`](../../kernel/syscall/syscall.h);
the dispatch lives in
[`kernel/syscall/syscall_vk.cpp`](../../kernel/syscall/syscall_vk.cpp).
One syscall + an op-code-dispatch keeps the syscall number space
sane while preserving a stable per-op ABI value — once published,
neither the syscall number nor the op-code may move.

What a Vulkan-using Win32 PE can do today: load the DLL, resolve
exports, walk the full lifecycle, create + bind + map host-visible
memory / buffers / images, create shader modules (the kernel
copies the SPIR-V stream in), record + submit command buffers, and
read the diagnostic stats counters. The D3D11 DLL exercises this
surface end-to-end as its Vulkan back end (see "DirectX
Translation Hand-off" above) — it issues the ops directly from
`userland/libs/dx_vk.h` rather than importing vulkan-1.dll,
because the DX DLLs are freestanding single-TU builds.

### Guest-pointer & bounds validation (security boundary)

`SYS_VK_CALL` is reachable from any PE that holds `kCapSerialConsole`
or `kCapDebug`, so every op treats its
trap-frame arguments as hostile. Two disciplines are enforced uniformly:

- **No raw guest-pointer dereference in the ICD.** Scalar out-params go
  through `mm::CopyToUser` / `CopyFromUser` (`UserStore` / `UserLoad`), and
  `OpCreateShaderModule` bounces the SPIR-V into a capped (1 MiB) kernel
  buffer via `CopyFromUser` before the parser ever reads it — the ICD keeps
  its own owning copy, so the bounce is freed immediately. A bad / unmapped /
  read-only guest pointer or an oversized length yields a clean failure, not
  a kernel `#PF` or a multi-GB `KMalloc`.
- **Every `Bind*Memory` validates the region fits the memory object.** Both
  `VkBindBufferMemory` and `VkBindImageMemory` require
  `offset <= mem.size && required <= mem.size - offset`, where `required`
  uses the format-correct `BytesPerTexelForFormat` stride (also reported by
  `VkGetImageMemoryRequirements`). `VkAllocateMemory` caps the guest size.
  Without the image-side check a guest could bind a large image into a small
  allocation and OOB-write the kernel heap through a SPIR-V `OpImageWrite`.

The signal test ("could a malicious PE do something a native process
couldn't?") must stay **NO** for this surface — new ops added to the table
above inherit the same obligation.

Two ops worth calling out: `kVkOpCreateImage` masks the
scanout-backed flag from the userland path (a PE must not be able
to mint an image whose clears paint the live framebuffer), and
`kVkOpFreeCommandBuffer` (52) releases the cb slot
`kVkOpAllocateCommandBuffer` took while its pool lives on.

**Command pools own their buffers.** Each command buffer records the pool
it was allocated from. `vkResetCommandPool` puts the buffers of that pool
back into the initial state and no others; `vkDestroyCommandPool` frees
them and their tapes (the tapes outside the ICD lock, 16 per pass), so a
program that makes a pool per frame does not use up the 256 slots all
programs share. `vkQueueSubmit` fails when one of its buffers is not
executable (never ended, reset, or refused at `vkEndCommandBuffer`):
nothing of that submit runs and its fence is not signalled.

## Known Limits / GAPs

- **No real GPU submission.** Every device-side command is replayed
  on the CPU; the visible effects are `Clear`, resource copies,
  the CPU triangle rasterizer for `vkCmdDraw` / `vkCmdDrawIndexed`
  (TriangleList / TriangleStrip / TriangleFan; Gouraud-shaded with
  per-pixel src-over alpha; software Z-test when v1 vertex format
  is selected), AND the SPIR-V shader rasterizer when a pipeline
  binds parseable VS + FS modules (triangle list, strip and fan).
- **SPIR-V texture sampling.** `OpImageSampleImplicitLod` /
  `OpImageSampleExplicitLod` fetch through the bound (set 0,
  binding 0) sampled-image descriptor via `SampleImageSf32`. The
  per-axis addressing mode is driven by the VkSampler the caller
  pinned at descriptor-update time — `VkCreateSampler` records
  `addressModeU` / `_V` / `_W` into a per-handle `SamplerRecord`,
  `VkUpdateDescriptorSetSampled` propagates the VkSampler handle
  alongside the VkImageView, and the executor reads both
  `SamplerAddressModeFor(handle)` (U) and `SamplerAddressModeVFor`
  (V) on every sample so an asymmetric sampler like
  `(REPEAT_U, CLAMP_TO_EDGE_V)` produces tileable-X clamped-Y
  output. The `magFilter` propagates too — `SamplerMagFilterFor`
  picks 0=Nearest / 1=Linear; the Nearest path short-circuits the
  bilerp to a single-texel fetch (the previous always-bilinear
  behaviour silently degraded VK_FILTER_NEAREST samples into
  blurred ones). ClampToBorder is per-axis too — a UV component outside
  [0, 1] on a border-mode axis returns the border colour, while
  the other axis follows its own fold. v0's CLAMP_TO_BORDER
  border colour is always transparent black (0,0,0,0); per-sampler
  border tints land when `VkSamplerCreateInfo` grows a
  `borderColor` field. Unbound or invalid descriptors return opaque
  black `(0, 0, 0, 1)`. Explicit LOD (no mipmap chain) is still
  unimplemented; the W axis is recorded but only meaningful for
  3D / cube images that v0 doesn't yet ship.
- **SPIR-V storage-image access.** `OpImageRead` / `OpImageFetch`
  (integer-coord unfiltered read) and `OpImageWrite` (integer-coord
  unfiltered store) execute against the bound (set 0, binding 0)
  image, dispatched by the image's recorded format. All six
  DuetOS-internal formats round-trip correctly: BGRA8_UNORM,
  R8G8B8A8_UNORM (1 byte/channel × 4); R8_UNORM (1 B/texel);
  R8G8_UNORM (2 B/texel); R16_UNORM (2 B/texel, 16-bit precision);
  and R32G32B32A32_SFLOAT (16 B/texel, raw f32 — HDR-precision
  preserved across the round-trip). `VkCreateImageWithFormat`
  takes a DuetOS format id (0–5) and records it in `ImageRecord`;
  legacy `VkCreateImage` defers with format=0 so existing callers
  see no change. Out-of-bounds reads return `(0, 0, 0, 1)` and
  out-of-bounds writes are silently dropped per spec. Coordinate
  input is signed integer scalar or vector; the first two
  components are consumed (2D). Used by compute shaders that walk
  a storage image — boot self-test pins both the BGRA8 and the
  R8_UNORM + R32G32B32A32_SFLOAT round-trips along with the
  OOB-no-clobber invariant. Explicit LOD (no mipmap chain) and
  multisample images remain unimplemented.
- **SPIR-V derivative / barrier / atomic opcodes.** `OpDPdx`,
  `OpDPdy`, `OpFwidth` (plus `Fine` / `Coarse` variants) are finite
  differences across a 2×2 pixel quad: a fragment shader that uses
  them runs its four lanes in step (`ExecuteFragmentQuad`).
  `OpControlBarrier` pauses each compute invocation until the whole
  workgroup has reached it (`ExecuteComputeWorkgroup`);
  `OpMemoryBarrier` is a memory fence. `OpAtomicLoad`,
  `OpAtomicStore`, and the RMW family (`Exchange` / `IIncrement` /
  `IDecrement` / `IAdd` / `ISub` / `SMin` / `UMin` / `SMax` /
  `UMax` / `And` / `Or` / `Xor`) collapse to non-atomic
  equivalents — correct on serial execution, will need real
  atomicity once compute dispatch runs invocations in parallel.
  `OpFRem` / `OpFMod` dispatch through the soft-float scalar path
  (FRem = trunc-quotient remainder, FMod = floor-quotient with
  sign of divisor).
- **Render targets.** `vkCmdDraw` / `vkCmdDrawIndexed` and clear
  replay paint scanout-backed images (the framebuffer) and
  image-backed targets (non-scanout images bound to host-visible
  memory). Image-backed targets accept every recognised format. There
  is one 16-bit depth surface per render target (scanout or `VkImage`),
  up to 64.
- **Register ABI contract (`vulkan_vk_abi` hosted test).** Every
  `SYS_VK_CALL` (211) site in `vulkan_1.c`, `dx_vk.h`, and `d3d11_smoke.c`
  pads the unused `rsi` trampoline slot with `0` and places arguments in
  `rdx`/`r10`/`r8`/`r9` matching `DoVkCall` in `kernel/syscall/syscall_vk.cpp`;
  [`tools/test/vulkan-vk-abi.py`](../../tools/test/vulkan-vk-abi.py) pins all
  85 `VkOp` dispatch slots against the userland call sites in CI.
- **Handle pools are global** with a fixed capacity. Each handle records
  its owner pid; process exit frees them (`VkReapByOwner`).
- **Single queue family.** No async compute, no transfer queue
  separation.
- **No swapchain resize.** Recreating the swapchain is supported;
  resizing the underlying framebuffer is not.
- **No multi-monitor.** Single scanout.
- **D3D9 / D3D12 / DirectDraw** don't route through the Vulkan path
  yet — they paint their back buffers with the userland software
  rasterizer and BitBlt. D3D11 is the first DX front end on the
  Vulkan back end (see "DirectX Translation Hand-off").

## Related Pages

- [DirectX](DirectX.md) — D3D translation that builds on this ICD
- [Graphics Drivers](../drivers/Graphics-Drivers.md) — per-vendor GPU
  drivers that will eventually consume real Vulkan submits
- [Compositor and Window Manager](Compositor.md) — what consumes
  `vkQueuePresentKHR`
- [Subsystem Isolation](../kernel/Subsystem-Isolation.md) — why the ICD
  is in the kernel
- [Win32 DLLs](Win32-DLLs.md) — `vulkan-1.dll`, `dxgi.dll`
- [Win32 Surface Status](../reference/Win32-Surface-Status.md) — per-export
  REAL / STUB / MISSING inventory
- [GPU Implementation Notes](../reference/GPU-Implementation-Notes.md) —
  cross-vendor prior-art for the per-vendor submission path,
  SPIR-V sampler / texel-fetch math, and the DXBC→SPIR-V plan
