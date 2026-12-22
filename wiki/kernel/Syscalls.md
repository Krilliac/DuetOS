# Syscalls

> **Audience:** Kernel hackers, ABI consumers, PE/Linux thunk authors
>
> **Execution context:** Userland -> kernel via `int 0x80`
>
> **Maturity:** ABI commitment — once published, syscall numbers are forever

## Overview

DuetOS uses `int 0x80` as the single native syscall gate. See
[`Syscall-ABI`](../specifications/Syscall-ABI.md) for the numbered table.
Both native binaries and the Win32 translator DLL surface marshal into
this same gate.

## Calling Convention

| Register | Meaning |
|----------|---------|
| `rax` | syscall number on entry; return value on exit |
| `rdi` | arg1 |
| `rsi` | arg2 |
| `rdx` | arg3 |
| `r10` | arg4 (NOT `rcx` — `rcx` is clobbered by `syscall`/`int`) |
| `r8`  | arg5 |
| `r9`  | arg6 |

```
user call site
  -> marshal args to (rdi, rsi, rdx, r10, r8, r9)
  -> rax = SYS_*
  -> int 0x80
  -> kernel dispatch table
  -> subsystem handler
  -> retval in rax
```

## Source of Truth

- `abi/native_syscalls.json` — the source: numbers, names, capability
  requirements
- `tools/build/gen-native-syscall-abi.py` — generates the two `.def` files
  below from it (do not edit them by hand)
- `kernel/syscall/syscall.cpp` — `int 0x80` entry, dispatcher
- `kernel/syscall/syscall_names.def` — generated syscall list (X-macros)
- `kernel/syscall/syscall_names.cpp` — name lookup
- `kernel/syscall/cap_table.def` — generated capability gate rows
- `kernel/syscall/cap_gate.cpp` — capability gate

`docs/sync-wiki.sh` reads the generated files to populate the
[Syscall ABI specification](../specifications/Syscall-ABI.md).

## Capability Gating

Central gates check `ProcessCapsSnapshot()` (durable caps plus live
leases, masked by the grant ceiling) and log
`SyscallDispatch: capability gate denied num=.. pid=..`; the call returns
`-EACCES`. Handlers that check for themselves (for example `DoFileOpen`)
print `[sys] denied syscall=.. pid=.. cap=..` and return their own failure
value. Unprivileged syscalls (`SYS_GETPID`, `SYS_YIELD`, `SYS_EXIT`) run
unchecked.

See [Capabilities](../security/Capabilities.md) for the cap inventory
and gating model.

## ABI Stability

Syscall numbers are **ABI commitments once published**. Rules:

1. Add a syscall in `abi/native_syscalls.json` with a new number at the
   end, then run `tools/build/gen-native-syscall-abi.py`. Never reuse a retired
   number — leave it as a deprecated stub if you must remove it.
2. Argument order in the registers above is part of the ABI too.
3. Return-value convention (negative errno on failure, zero or positive
   value on success) is part of the ABI. Kernel-internal `ErrorCode`
   values are translated through `kernel/syscall/error.{h,cpp}` instead
   of being collapsed to a generic `-1`.
4. The capability bit a syscall checks is part of the ABI for any
   process image that ships a "requested caps" manifest.

Treat any change to these as you would a change to a published shared
library's symbol set.

## Win32 Translator Path

A Win32 PE imports `ws2_32!send`. The DLL's `send` adapts the Win32
calling convention (`rcx, rdx, r8, r9`) to the DuetOS one
(`rdi, rsi, rdx, r10`), sets `rax = SYS_SOCKET_OP` (op `kSockOpSendto`), and issues
`int 0x80`. The kernel-side handler is identical to the one a native
DuetOS process would hit. See
[Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md).

## Time Syscalls

`kernel/syscall/time_syscall.cpp` houses the time-related syscalls
(`SYS_GET_TICKS`, `SYS_GET_FILETIME` analogues, etc.) and is split out
from the main dispatcher for clarity. Two further handler bands are
split into their own TUs: `kernel/syscall/syscall_vk.cpp` (the Vulkan
syscall band) and `kernel/syscall/audio_syscall.cpp` (the audio
syscalls). All three are dispatched from the same `int 0x80` table in
`syscall.cpp`.

## Related Pages

- [Syscall ABI specification](../specifications/Syscall-ABI.md) — full
  numbered list (auto-synced)
- [Capabilities](../security/Capabilities.md)
- [Subsystem Isolation](Subsystem-Isolation.md)
- [Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md)
