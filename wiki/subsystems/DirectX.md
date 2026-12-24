# DirectX v0.2 Path

> **Audience:** PE/Win32 devs, graphics hackers
>
> **Execution context:** Userland (D3D DLLs) -> kernel Vulkan ICD (D3D11) or shared software rasterizer (D3D9/12) -> SYS_GDI_BITBLT -> compositor
>
> **Maturity:** v0.2 — `D3D{9,11,12}CreateDevice` -> `Clear` + `Draw*` -> `Present` works on the canonical Win SDK ABI. D3D11 swap chains record Clear/Draw as real VkOps replayed by the kernel ICD; D3D9/D3D12 stay on the userland software rasterizer. D3D11 and D3D12 run app vertex/pixel shaders on a userland DXBC VM with texture sampling and a Z-buffer; D3D9 has neither shader execution nor a Z-buffer. No real GPU.

## Overview

`d3d9`, `d3d11`, `d3d12`, `dxgi`, `d2d1` userland DLLs in
`userland/libs/` hand out real COM objects whose vtables match the
canonical Win SDK slot layout (an off-by-N drift in earlier d3d9 /
d3d12 revisions was fixed in v0.1).

`D3D11CreateDeviceAndSwapChain`, `IDXGIFactory*::CreateSwapChain*`,
`D3D12CreateDevice`, `Direct3DCreate9`, `D2D1CreateFactory` all work
end-to-end. Beyond `Clear` + `Present`, v0.1 added a shared software
rasterizer (`userland/libs/dx_raster.h`) that lets `Draw*` /
`DrawIndexed*` / `DrawPrimitive*` actually rasterize triangles into
the BGRA8 back buffer.

v0.2 puts the D3D11 swap chain on a **Vulkan back end**: under
driver types UNKNOWN / HARDWARE / REFERENCE the DLL builds a
`SYS_VK_CALL` ladder (`userland/libs/dx_vk.h`) whose back buffer is
a kernel `VkImage` with host-visible backing. `ClearRenderTargetView`
and triangle `Draw*` record real VkOps into the kernel command tape;
`Present` submits it and the **kernel** rasterizer
(`kernel/subsystems/graphics/graphics_vk_raster.cpp`) paints the
pixels, which are then synced into the user-heap back buffer for the
existing BitBlt present. A draw with an app vertex or pixel shader
bound does not go on the tape: the DLL flushes the tape and runs the
shader on the userland DXBC VM (see
[Shader execution](#shader-execution)). Driver types NULL / SOFTWARE / WARP — and
any vk-setup failure (one `[d3d11] vk backend unavailable; software
fallback` debug line) — keep the software path. The
`DuetOS_D3D11_PeekBackendKind(swapchain)` export reports which back
end is live (0 = software, 1 = vulkan).

## What Works

```cpp
// Compiles and runs end-to-end on DuetOS:
ID3D11Device* device;
ID3D11DeviceContext* ctx;
IDXGISwapChain* swap;
DXGI_SWAP_CHAIN_DESC desc = { /* ... */ };
D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0,
    NULL, 0, D3D11_SDK_VERSION, &desc, &swap, &device, NULL, &ctx);

ID3D11RenderTargetView* rtv;
ID3D11Texture2D* backbuf;
swap->GetBuffer(0, IID_PPV_ARGS(&backbuf));
device->CreateRenderTargetView(backbuf, NULL, &rtv);

float color[4] = {0.1f, 0.2f, 0.3f, 1.0f};
ctx->ClearRenderTargetView(rtv, color);

// v0.1 — real geometry:
D3D11_BUFFER_DESC bd = { sizeof(verts), D3D11_USAGE_DEFAULT, D3D11_BIND_VERTEX_BUFFER, ... };
D3D11_SUBRESOURCE_DATA srd = { verts };
ID3D11Buffer* vb;
device->CreateBuffer(&bd, &srd, &vb);

D3D11_INPUT_ELEMENT_DESC ied[] = {
    { "POSITION", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 0, ... },
    { "COLOR",    0, DXGI_FORMAT_R8G8B8A8_UNORM,  0, 12, ... },
};
ID3D11InputLayout* il;
device->CreateInputLayout(ied, 2, NULL, 0, &il);

UINT stride = 16, offset = 0;
ctx->IASetInputLayout(il);
ctx->IASetVertexBuffers(0, 1, &vb, &stride, &offset);
ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
ctx->OMSetRenderTargets(1, &rtv, NULL);
D3D11_VIEWPORT vp = { 0, 0, 640, 480, 0, 1 };
ctx->RSSetViewports(1, &vp);
ctx->Draw(3, 0);

swap->Present(0, 0);
```

This rasterizes a coloured triangle into the back buffer and
BitBlts it to the owning HWND via `SYS_GDI_BITBLT`.

## HLSL compilation — `d3dcompiler.dll`

The userland `d3dcompiler.dll` (source:
`userland/libs/d3dcompiler/d3dcompiler.c`) implements
`D3DCompile` / `D3DCompile2` / `D3DCreateBlob` /
`D3DReflect` / `D3DDisassemble`. The compiler is real but the
HLSL subset is small:

- Lexer recognises the type keywords (`float`/`floatN`,
  `float4x4`/`matrix`, `int`/`uint`/`half`/`bool`, `Texture2D`,
  `SamplerState`), identifiers, decimal numbers (with optional `f` /
  `h` suffix), comments, and the punctuation of the grammar below.
  There is no preprocessor: `#` lines are skipped, and the `defines`
  and include handler arguments are ignored.
- Parser is recursive-descent over struct declarations, `cbuffer`
  blocks, texture and sampler globals and functions. Statements are
  blocks, local declarations with an optional initialiser,
  expression statements, `if`/`else`, `discard` and `return`. There
  are no loops.
- Expressions are `+ - * /`, the comparisons `< > <= >= == !=`,
  assignment (with a write mask), unary `-`, parentheses, field access
  and swizzles, type constructors, `tex.Sample`, and the intrinsics
  `mul`, `dot`, `lerp`, `saturate`, `abs`, `clip`, `min`, `max`,
  `clamp`, `sin`, `cos`, `normalize`, `length`, `sqrt`, `rsqrt`,
  `frac`, `floor`, `ceil`, `trunc`, `round`, `log2` and `exp2`. No
  logical operators, `?:` or `%`.
- GAP: source outside this subset that still looks like a shader
  compiles with `S_OK` to a placeholder blob with no shader
  instructions.
- Bytecode emitter produces a deterministic DXBC-shaped blob:
  `DXBC` magic + 16-byte FNV-1a-derived hash + reserved + total
  size + chunk directory pointing at SHEX (executable opcode
  stream), ISGN (input signature), OSGN (output signature),
  and STAT (node + token totals).

The blob is wrapped in an `ID3DBlob` with the canonical COM
shape (IUnknown + GetBufferPointer + GetBufferSize). D3D11 and
D3D12 run the bytecode in the software VM
(`userland/libs/dx_dxbc_vm.h`), and:

- A second compile of identical source produces a byte-exact
  blob (deterministic hash).
- STUB: `D3DReflect` ignores the requested interface ID and returns
  an `ID3DBlob` copy of the input with `S_OK`, so a caller that asked
  for `ID3D11ShaderReflection` calls through the wrong vtable.
- `DuetOS_D3DCompiler_PeekBlobMagic(blob)` returns the `DXBC`
  magic for smoke tests.

## Shader execution

SM4/SM5 vertex and pixel shaders run on the userland DXBC VM
(`userland/libs/dx_dxbc_vm.h`, driven by `dx_raster.h`).

- **D3D11:** `CreateVertexShader` / `CreatePixelShader` decode the
  bytecode. A draw with a decoded shader bound runs it, with constant
  buffers, pixel-shader resource views and samplers (the first four of
  each), blend state and a Z-buffer. Vertex shaders get no resource
  views or samplers. Bytecode that does not decode leaves that stage
  without a program.
- **D3D12:** the graphics pipeline state carries the VS / PS programs
  to the same rasterizer, with root CBVs, pixel-shader SRVs, blend and
  depth state. Samplers are fixed (bilinear, wrap).
- **D3D9:** no programmable shaders, texture sampling or Z-buffer.

## What Is Not Implemented

D3D11 and D3D12 execute a DXBC SM4/SM5 subset for vertex and pixel
shaders in a software VM, with depth testing, blending and texture
sampling (D3D11 also stencil), within the `DXBC_MAX_*` caps in
`dx_dxbc_vm.h`. Without:

- Geometry, hull, domain or compute shaders. On D3D11 their create
  calls still return `S_OK`, with an object that is never run.
- D3D9 app shaders and texture sampling.
- D3D12 on a DXGI swap chain. With D3D11 it works: `GetBuffer` hands out
  a bridge object that D3D11 accepts as a render target and as a texture.
- Shader instructions the VM has no case for (`ld`, `gather4`,
  `switch`, comparison samples, doubles, UAV access): skipped, with
  one debug line when the shader is created.
- Texture sampling below the top mip level.
- D3D9 multi-stream input (streams 1..15 are accepted and ignored).
- Fence-driven GPU sync beyond software-immediate completion.
- D3D9 depth test (triangles paint in submission order).
- D3D9 fixed-function lighting / texture stages.

Each of those is its own multi-slice implementation track. The
DLL surface is the scaffolding that makes them possible.

## Architecture

D3D11 (Vulkan back end, driver type UNKNOWN / HARDWARE / REFERENCE):

```
[ PE: D3D11CreateDeviceAndSwapChain ]
        |
[ d3d11.dll: COM device + swap-chain; dx_vk.h ladder via SYS_VK_CALL ]
        |        (instance→device→queue→VkImage(+map)→cmd buf→vertex staging)
[ Per-frame: ClearRenderTargetView -> CmdClearColorImage on the kernel tape ]
        |
[ Per-frame: Draw / DrawIndexed -> v0 vertex records into mapped staging
        |    + CmdBindVertexBuffer + CmdDraw on the tape (dx_raster.h OFF) ]
[ Present / CPU Map -> EndCommandBuffer + QueueSubmit ]
        |
[ Kernel ICD replay: graphics_vk_raster.cpp paints the image backing ]
        |
[ d3d11.dll syncs backing -> user-heap back buffer -> SYS_GDI_BITBLT ]
        |
[ Kernel compositor BitBlt path ]                  kernel/drivers/video/
        |
[ Framebuffer / virtio-gpu scanout ]
```

D3D9 / D3D12 / dxgi-created swap chains (and D3D11 under NULL /
SOFTWARE / WARP or vk-setup failure) keep the v0.1 software shape:

```
[ Clear / Draw -> dx_raster.h fills the user-memory back buffer ]
        |
[ Present -> SYS_GDI_BITBLT -> compositor -> scanout ]
```

The DLLs share infrastructure via:

- `userland/libs/dx_shared.h` — COM vtable shapes, syscall thunks,
  `DxBackBuffer` (BGRA8 row-major back buffer).
- `userland/libs/dx_raster.h` — header-only software rasterizer
  (Pineda triangle fill with top-left rule, Bresenham line, 4x4
  matrix math, NDC -> viewport mapping).
- `userland/libs/dx_vk.h` — the D3D11 Vulkan back end: SYS_VK_CALL
  thunks (kernel register convention: op in rdi, args in
  rdx/r10/r8/r9), the VkOp subset, the `DxVkBackend` ladder, and
  per-frame record/flush helpers. The DX DLLs are freestanding
  single-.c builds and cannot import vulkan-1.dll, hence direct
  syscalls.

DirectX gap-fill landed in v0 also covers DirectInput
keyboard/mouse via `SYS_WIN_GET_KEYSTATE` / `SYS_WIN_CURSOR`,
D2D1 `FillEllipse` / `DrawEllipse` / `DrawRectangle` / `DrawLine`
(now joined by `FillTriangles` and `Set/GetTransform`), and DWrite
`GetMetrics` (from the kernel's text layout).

The ring-3 D2D bridge (`SYS_D2D_CALL = 237`,
`kernel/subsystems/graphics/d2d_syscall.{h,cpp}`) draws into render
targets of up to 3840x2160. A target's pages come from the frame
allocator when it is created and go back when it is destroyed. They are
charged first, to the slot table and to the process's frame budget
(`AddressSpaceChargeKernelPages`), so they compete with the memory the
program maps; `AddressSpaceFrameBudgetFree`, which `mremap` asks before it
moves anything, counts both (host test `gwd_page_budget`). Limits: 16 slots and
`kD2dSyscallPoolPixels` (two targets of the largest size) for everybody,
half of each per process (`kMaxD2dTargetsPerOwner = 8`,
`kMaxD2dPixelsPerOwner`). `CreateTarget` past a limit, or when less than
an eighth of the memory would stay free, returns
`kD2dSyscallErrNoSpace`, and `d2d1.dll` draws that window in software. `D2dReapByOwner` gives everything back at
process exit. User-mode callers together stop short of the last 2 slots
and 256x256 pixels (`kD2dSystemReserveTargets`,
`kD2dSystemReservePixels`), which only kernel-mode callers may use; today
that is `D2dSyscallSelfTest`. Known limit: the 14-slot user share is still
global, so several processes together can fill it. Another one: the pages
of a target are contiguous, so on a machine that has run for long a large
one may find no run of free frames; that window is then drawn in software.

`DrawRoundedRect` (wire command 7) draws the outline of a rounded rectangle
or an ellipse in one pass over its edge, so a translucent brush is blended
once per pixel. `FillRoundedRect` is its filled twin; both run through one
rasteriser (`RasterRoundedBox`). A shape partly outside
the target is sent as it is; only one that does not fit 16.16 is shortened,
at edges whose corners are out of view.

A shape costs what it draws, not the box around it. For every row the
rasteriser works out which columns can lie within half the stroke and half
a pixel of the edge and computes the distance only there; the hole of an
outline is skipped and the inside of a fill is written without a distance.
A wide line does the same with the piece of the segment that passes near
the row. `D2dRenderTarget::pixels_visited` counts the pixels looked at
(the outline of a 1920x1080 ellipse: its edge, where it was 453288 pixels of
its box; a line across the window: its length, where it was all 2073600).
Host test `gwd_d2d_cost` holds every shape to three times the pixels it
blends plus sixteen per row, and compares circles, ellipses, lines and
clipped shapes with their true distance pixel by pixel.

Text comes from the outlines of the system font
(`d2d_glyph.{h,cpp}`): exact area coverage at any size and fraction of a
pixel, the baseline on a whole pixel. Measuring (`dwrite.dll`) and drawing
use the same advances. The glyph code shares nothing with the desktop's
text rasteriser and takes no lock. The 5x7 table remains for a boot
without fonts.

`ReadPixels` with `kD2dReadFlagChangedOnly` writes only the rectangle that
was drawn on since the last such read, so a frame that changes a caret
does not copy the window. Pixels are converted in bands of at most
128 KiB. Drawing and reading hold a lock of that one target; the locks all
programs share cover a table lookup or one band, so a program with a long
batch delays nobody else, and one without a target waits for nothing when
it exits. A target destroyed while a thread draws on it is freed when that
thread is done. Drawing stops when the thread is killed: `Visit` asks once
per 64K pixels looked at (`kPixelsPerStopCheck`), inside a fill, shape,
line, path or letter, and the executor asks before every command and
letter. A letter or line whose layout position has reached the largest
16.16 coordinate is not drawn: the layout can no longer tell such letters
apart, and with an origin at the smallest coordinate they would all land on
the target again (256 letters of a huge em size, each covering all of it).
`d2d1.dll` splits a frame into as many batches as it needs (62 commands,
1024 characters each), reopening the clips in every batch, and cuts text
of more than 256 characters or 32 lines where the kernel breaks its lines. Host
tests: `gwd_d2d1` (DLL against the kernel handler),
`d2d_dwrite_syscall_wave22`, `gwd_d2d_cost`.

## Canonical ABI alignment

D3D9 and D3D12 vtable slot numbers in v0.1 follow the canonical
Win SDK `d3d9.h` / `d3d12.h` declaration order. Earlier revisions
of these DLLs had off-by-N slot drift (e.g. D3D12's
`ClearRenderTargetView` was at slot 23 instead of 48); a real
Win32 PE compiled against the canonical headers would have called
the wrong methods. The smoke tests in
`userland/apps/d3d{9,12}_smoke/` were updated together with the
DLLs to use canonical slot numbers, so they continue to pass and
also validate the canonical ABI.

D3D11's vtable was canonical from v0; nothing changed there beyond
the new method additions.

Structures follow the same rule. `userland/libs/dx_sdk_layout.h` declares
the x64 layouts the d3d9, d3d12 and ddraw DLLs exchange with programs, and
the DLLs read and write only through those types. `d3d12_smoke`, `d3d9_smoke`
and `ddraw_smoke` include the mingw-w64 `d3d12.h`, `d3d9.h` and `ddraw.h` and
assert that every field used sits where the SDK puts it, so a wrong offset
fails the build. (Until 2026-12-21 the D3D12 pipeline description was read
at offset 348 instead of 552, and the demos used the same wrong offset.)

Object identity: a D3D9 device owns one swap-chain and one back-buffer
object, each with its own function table; a reference on either also holds
the device. Every D3D12 child object holds a reference on its device and
`GetDevice` returns it. Reference counts are atomic and each method table is
filled once, because programs create and release objects from several threads.

## Threading & Locking Model

The D3D DLLs run in the calling PE's user-mode context. COM device
and context objects are **not** internally synchronised — D3D11's
`ID3D11DeviceContext` is single-threaded by contract, matching the
real API. D3D12 is the exception, as in the real API: creating objects
and counting references is safe from any thread. The software rasterizer in `dx_raster.h` is header-only
and stateless per call; it writes only the caller-owned
`DxBackBuffer` in user memory. The only kernel crossing per frame is
`Present` → `SYS_GDI_BITBLT`, which serialises through the one
kernel compositor BitBlt path shared with native and GDI clients.
No D3D-private kernel lock exists.

## Capability / Privilege Surface

These DLLs hold no privilege of their own. Every effect on the
system crosses a cap-gated syscall: back-buffer presentation goes
through `SYS_GDI_BITBLT`, DirectInput through `SYS_WIN_GET_KEYSTATE`
/ `SYS_WIN_CURSOR`. A PE can only present to an HWND it legitimately
owns, gated by the kernel's window-manager mediation — the D3D ABI
adds no privilege beyond the PE's locked effective Process capability
snapshot. See [`security/Capabilities.md`](../security/Capabilities.md)
and [Subsystem Isolation](../kernel/Subsystem-Isolation.md).

## Known Limits / GAPs / STUBs

The limits below and the per-feature list in
[What Is Not Implemented](#what-is-not-implemented) are the summary. The
DLL sources mark single limits where they are, with `STUB:` and `GAP:`
comments: `git grep -nE "(STUB|GAP):" userland/libs/d3d* userland/libs/dx*`.

SM4/SM5 vertex and pixel shaders run in a CPU register machine
(`userland/libs/dx_dxbc_vm.h`) that d3d11, d3d12 and the tests of
`d3dcompiler.dll` share. A D3D11 draw with a valid shader bound uses the
software rasteriser even when the Vulkan back end is live. The VM reads
the published opcode numbers, pinned by static asserts, because shaders
from a real compiler must run: `d3dcompiler.dll` uses the same macros, so
a wrong number would still round-trip. It executes float, integer,
bitwise, conversion and structured control-flow instructions and 2D
samples. GAP: derivatives are 0, and an immediate constant buffer reads
as 0.

D3D11 depth and stencil tests run on the software rasteriser against
the bound depth-stencil view. Without a view, or with one whose size
differs from the render target (one debug line), both tests are off, as
on Windows. GAP: d3d12.dll still falls back to a private depth buffer.

D3D11 texture storage: a texture has the width, height (up to 16384),
format and level count of its descriptor, or `CreateTexture*` fails;
nothing is clamped. The rasteriser paints and samples a BGRA8 surface.
`R8G8B8A8` and `B8G8R8A8`/`X8` textures live in it; an `R8G8B8A8` one
changes between its own byte order and the rasteriser's when drawing
follows an upload or `Map` follows drawing. Every other colour format has
a second store with the program's bytes at its own pitch. The copies carry
the rendered picture and the bytes, so a copy of a rendered HDR target
samples like the original, and reading a texture with `Map` does not
change what the next draw shows (host test `test_d3d11_rendered_copy`). `Map`
converts a rendered picture to the float, UNORM, `R10G10B10A2` and
`R11G11B10` formats; values are 8 bits deep and end at 1.0. GAP: `Map` of
a rendered texture in a typeless, integer, SNORM or packed 16-bit format
returns `E_NOTIMPL`. GAP: an upload in a format with a second store
(`R32_FLOAT`, `R10G10B10A2`, `R8`, BC and so on) samples as black, also
where it replaces part or all of a rendered picture. Bytes written through a
`Map` without `WRITE_DISCARD` leave the old picture for samplers. Any draw
into a texture with uploaded bytes, even one that hits no pixel, makes a
later `Map` return the picture alone, black where nothing was drawn.
GAP: depth and stencil values stay with the depth view: copies, `Map` and
samplers do not see them. GAP: mip levels, array slices and volume slices
above the first have no storage: `Map` returns a failure and uploads to
them are dropped.

D3D9 limits:

- **No depth test** — there is no Z-buffer; `Clear` ignores its `z`
  and stencil arguments.
- **No app shaders** — the vertex and pixel shader slots are stubs.
- **No texture sampling** — `SetTexture` is a no-op.
- **Render states are stored, not applied** — so no blending.
- **One vertex stream** — `SetStreamSource` accepts streams 1..15
  and ignores them; draws read stream 0.

D3D11 Vulkan back-end limits (v0):

- **One backend per process** — the first vk-eligible swap chain
  takes it; later swap chains in the same process stay software
  until it's destroyed.
- **Draw-before-Clear** — a frame whose first recorded op would be
  a Draw has no open command buffer; that frame falls back to the
  software rasterizer (one debug line, documented limit).
- **Triangle topologies only on the tape** — strips are expanded to
  triangle lists in userland (winding-corrected) and `DrawIndexed`
  expands indices into the linear vertex stream; points/lines from
  other entry points never reach the D3D11 draw path. Instancing
  replays the draw per instance, as the software path does.
- **Bounded per-frame capacity** — a 64 KiB vertex staging buffer
  (~2730 triangles) and the kernel's 1024-command tape (a draw takes
  two). d3d11 counts both and, before one overflows, submits what is
  recorded and finishes the frame in software (kept ordering-correct
  by the flush-then-sync step). It must not find out by being refused:
  the kernel rejects a whole command buffer that lost a command.
- **No shaders, textures, blending or depth on the tape** — a draw with app
  shaders, a VS constant buffer, a depth view, depth/stencil test,
  blending or an SRV in PS slot 0 submits what is recorded and runs on
  the software rasterizer.
- **No rasterizer state on the Vulkan back end** — a draw that
  records on the tape is not culled or scissored, whatever
  `RSSetState` / `RSSetScissorRects` set. A rasterizer state alone
  does not send a draw to the software rasterizer.
- **Pixel sync copy** — the kernel-painted image backing is copied
  into the user-heap back buffer at flush, because
  `SYS_GDI_BITBLT` (correctly) rejects kernel-half pointers. One
  w*h*4 copy per present.
- **Window smaller than the back buffer** — the picture is cropped,
  not scaled. `SYS_GDI_BITBLT` has no stride argument, so the DLL
  always sends full-width rows and the compositor clips them.
- **D3D12 pipeline state** — render target 0's blend state, cull mode,
  front-face winding, depth state and the input layout are read; stencil,
  sample mask, render targets 1..7 and `D3D12_APPEND_ALIGNED_ELEMENT` are not
  (an element with that offset draws nothing).
- **DirectDraw** — `GetAttachedSurface` is not implemented, so flip chains
  have no back buffer yet; `Lock` ignores its rectangle.
- **D3D12 next** — d3d12.dll still paints in userland; the DXGI
  factory's own swap chains are also unchanged.

## Related Pages

- [Win32 DLLs](Win32-DLLs.md)
- [Compositor and Window Manager](Compositor.md)
- [Graphics Drivers](../drivers/Graphics-Drivers.md)
- [Roadmap — DirectX real device backends](../reference/Roadmap.md#directx-real-device-backends)
