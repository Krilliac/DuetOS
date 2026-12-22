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
`GetMetrics` (monospace approximation against the kernel font).

The ring-3 D2D bridge (`SYS_D2D_CALL = 237`,
`kernel/subsystems/graphics/d2d_syscall.{h,cpp}`) keeps every render
target in one static kernel pool: 16 target slots and a pixel slab of
four 256x256 targets. Each process may hold at most half of each
(`kMaxD2dTargetsPerOwner = 8`, `kMaxD2dPixelsPerOwner` = two 256x256
targets); `CreateTarget` past either returns `kD2dSyscallErrNoSpace`,
and `D2dReapByOwner` refunds the share at process exit. System reserve:
user-mode callers together stop short of the last 2 slots and are placed
strictly inside the first three-quarters of the pixel slab
(`[0, kD2dSyscallPixelSlabPixels - kD2dSystemReservePixels)`), leaving a
dedicated contiguous 256x256 reserve region (`kD2dSystemReserveTargets`,
`kD2dSystemReservePixels`) that user allocations can never fragment; only
kernel-mode callers may allocate from the reserve (preferring the reserve
tail first). Known limit: the 14-slot user share is still
global, so several processes together can fill it. Today the only
kernel-mode (`user_mode=false`) caller is `D2dSyscallSelfTest`; no
production kernel client draws on the reserve yet.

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

## Threading & Locking Model

The D3D DLLs run in the calling PE's user-mode context. COM device
and context objects are **not** internally synchronised — D3D11's
`ID3D11DeviceContext` is single-threaded by contract, matching the
real API. The software rasterizer in `dx_raster.h` is header-only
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

The D3D and DXGI DLL sources carry only a few `// STUB:` /
`// GAP:` markers — this page is the fuller limit inventory. See
[What Is Not Implemented](#what-is-not-implemented) above for the
per-feature list (no geometry/hull/domain/compute shaders, no D3D9
shaders, texture sampling or Z-buffer, no D3D12 on a DXGI swap chain, no fixed-function D3D9
lighting). `d3dcompiler.dll` compiles a small HLSL subset to DXBC,
which the D3D11/D3D12 software VM runs; the Vulkan path itself is
fixed-function pass-through.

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
  (~2730 triangles) and the kernel's command tape, which starts at
  32 ops and grows to 1024. A full vertex buffer submits what's
  recorded and finishes the draw in software (kept ordering-correct
  by the flush-then-sync step). A draw the tape cannot take is
  dropped with one debug line.
- **No texture sampling on the Vulkan back end** — a draw with app
  shaders, a VS constant buffer, a depth view, depth/stencil test,
  blending or an SRV in PS slot 0 goes to the software rasterizer,
  which does sample.
- **No rasterizer state on the Vulkan back end** — a draw that
  records on the tape is not culled or scissored, whatever
  `RSSetState` / `RSSetScissorRects` set. A rasterizer state alone
  does not send a draw to the software rasterizer.
- **Pixel sync copy** — the kernel-painted image backing is copied
  into the user-heap back buffer at flush, because
  `SYS_GDI_BITBLT` (correctly) rejects kernel-half pointers. One
  w*h*4 copy per present.
- **D3D12 next** — d3d12.dll still paints in userland; the DXGI
  factory's own swap chains are also unchanged.

## Related Pages

- [Win32 DLLs](Win32-DLLs.md)
- [Compositor and Window Manager](Compositor.md)
- [Graphics Drivers](../drivers/Graphics-Drivers.md)
- [Roadmap — DirectX real device backends](../reference/Roadmap.md#directx-real-device-backends)
