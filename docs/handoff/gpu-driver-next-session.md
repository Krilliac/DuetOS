# GPU Driver - Open Gates

> Rewritten 2026-12-19. The original 2026-05-14 handoff prompt was stale
> (it described a not-started driver and a branch that has since merged).
> Current design and status live in
> [`wiki/drivers/Graphics-Drivers.md`](../../wiki/drivers/Graphics-Drivers.md)
> and
> [`wiki/reference/GPU-Implementation-Notes.md`](../../wiki/reference/GPU-Implementation-Notes.md).
> Backlog: `drivers-gpu-graphics:handoff-doc-stale`.

Evidence is against main f2cd14315. Shipped items are not listed here.

## Partial

- **Intel RCS ring**: `Bringup` programs the ring, submits MI_NOOPs and
  polls HEAD; `IntelRcsRingSelfTest` (MI_STORE_DWORD_IMM probe) is wired at
  `kernel/core/boot_bringup.cpp:2569`; BLT colour fill is routed from
  `kernel/drivers/video/framebuffer.cpp:297-302`. Not validated on real
  silicon. Selftest PASS line: `selftest PASS (ring online,
  MI_STORE_DWORD_IMM verified`.
- **AMD CP ring**: CP_RB0 bring-up with PM4 WRITE_DATA selftest
  (`amd_gpu.cpp:1081-1105`); GFX9/GFX10 PFP/CE/ME and RLC-GPM microcode push
  shipped (`amd_cp_ucode.cpp`). GFX11/12 are gated as PSP-mediated. Not
  validated on real silicon.
- **NVIDIA**: `Bringup` stages and validates GSP firmware and has a bounded
  RPC ring model (`nvidia_gsp_rpc.cpp`); it never writes SEC2/GSP/PFIFO and
  still returns Unsupported.
- **GTT/GART**: Intel GGTT PTE programming is live in `Bringup`
  (`intel_ggtt.cpp`); AMD GPUVM only encodes PTEs (selftest only); NVIDIA
  has none.
- **Modeset**: virtio-gpu is the only live backend (`modeset.cpp`);
  `intel_display.cpp` is probe/plan only, with no DDI/pipe programming. Of
  the EDID/CEA/CVT/DPMS code, only DPMS is consumed by a driver;
  `DisplayHandleHotplugEvent` has no callers.
- **Present path**: `VirtioGpuFlushScanout` is still the registered present
  hook (`gpu.cpp:221-227`); Intel BLT compose fills are an unvalidated
  addition.
- **Vulkan**: the ICD is CPU-only; `VkQueueSubmit` (`graphics_vk.cpp:3710`)
  has no GPU routing. A CPU SPIR-V interpreter exists
  (`graphics_vk_spirv_exec.cpp`, `graphics_vk_shaderraster.cpp`); there is
  no GPU-side shader translation. (backlog: drivers-gpu-graphics:wsi-notes-drift,
  drivers-gpu-graphics:wait-fences-nonblocking)
- **TLS 1.2 ECDHE** (companion scope): suites 0xC02B/0xC02F are offered and
  ECDSA verify exists, but ECDHE runs over X25519 only; no constant-time
  P-256 ECDH. See `wiki/networking/TLS-Roadmap.md:354-358`. (backlog:
  net-core:tls12-supported-groups-x25519-only)

## Open

- NVIDIA PFIFO/HOST command submission and real GSP boot.
- AMD MEC firmware push; Intel GuC/HuC firmware push
  (`IntelRingGucDoorbell` returns Unsupported, `intel_gpu.cpp:441-450`).
- MSI/MSI-X routing for GPU devices (no MSI references in
  `kernel/drivers/gpu/*.cpp`).
- Real Intel/AMD/NVIDIA modeset (DDI/display-pipe programming).
- `intel_gsc_fw` is diagnostic only; HECI in `kernel/drivers/mei/mei.h` is
  not implemented.
- GPU submit capability gate (`kCapGpuSubmit`) for userland submission: no
  `kCapGpu*` exists in the kernel.
- virtio-gpu restart race. (backlog: drivers-gpu-graphics:virtio-restart-race)

## Unverified (2026-12-19: needs a run/hardware)

- Unity executable vendoring policy and the Unity companion context (not
  decidable from the repo) (not decidable from the repo, 2026-12-19).
- Any real-silicon behaviour of the Intel BLT, Intel RCS and AMD CP paths.
