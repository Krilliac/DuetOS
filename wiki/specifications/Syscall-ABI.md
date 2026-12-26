# Syscall ABI Coverage Matrix

> **Audience:** ABI consumers, PE/Linux thunk authors, kernel hackers
>
> **Execution context:** N/A (specification)
>
> **Maturity:** ABI commitment — once a syscall number is published it is forever

## Overview

This page covers every syscall surface DuetOS exposes (native
`int 0x80`, Win32 NT, Linux). The cross-ABI coverage matrix is a
generated artefact under `docs/` (see [Coverage Matrix](#coverage-matrix)).

For the live native handler list (numbered against
`kernel/syscall/syscall_names.def`), see the auto-block further down
this page; it is refreshed by `docs/sync-wiki.sh sync`.

For the calling-convention rules and the relationship between syscalls
and capabilities, see [Syscalls](../kernel/Syscalls.md) and
[Capabilities](../security/Capabilities.md).

## Coverage Matrix

The cross-ABI matrix (ABI, number, name, status, owner file/function,
fallback behaviour) is generated, not kept on this page:

- [`docs/syscall-abi-matrix.md`](../../docs/syscall-abi-matrix.md): readable table
- [`docs/syscall-abi-matrix.csv`](../../docs/syscall-abi-matrix.csv) and
  [`docs/syscall-abi-matrix.json`](../../docs/syscall-abi-matrix.json): the same rows, machine-readable

`tools/build/regenerate-syscall-artifacts.sh` rewrites all three (plus the
generated Linux and NT tables) with `tools/build/gen-syscall-matrix.py`. CI
runs `tools/test/test-syscall-matrix-fresh.py`, which fails when the committed
artefacts differ from a fresh run, so a syscall change has to regenerate them.

Status values: `implemented` (reaches a handler that can return something
other than a fixed errno), `refused` (every path returns a fixed errno and none
is -ENOSYS, e.g. -EPERM for privileged surfaces), `unimplemented` (every path
returns a fixed errno and at least one is -ENOSYS, so a cap gate in front of a
-ENOSYS facade such as `ptrace` counts; or `STATUS_NOT_IMPLEMENTED`),
`translated` (routed to another
ABI's handler). For Linux rows the generator reads the `DispatchSyscall` arm in
`kernel/subsystems/linux/syscall.cpp` and the handler body it reaches in any
`kernel/subsystems/linux/*.cpp`, so the owner column names the TU that really
holds the handler. The check is textual: a handler that returns another
function's result counts as implemented. Native rows are listed from the
syscall table and are not checked against their handlers.

## Syscall Handler Inventory

<!-- AUTO:syscall_list -->
| # | Symbol |
|---|--------|
| 0 | `SYS_EXIT` |
| 1 | `SYS_GETPID` |
| 2 | `SYS_WRITE` |
| 3 | `SYS_YIELD` |
| 4 | `SYS_STAT` |
| 5 | `SYS_READ` |
| 6 | `SYS_DROPCAPS` |
| 7 | `SYS_SPAWN` |
| 8 | `SYS_GETPROCID` |
| 9 | `SYS_GETLASTERROR` |
| 10 | `SYS_SETLASTERROR` |
| 11 | `SYS_HEAP_ALLOC` |
| 12 | `SYS_HEAP_FREE` |
| 13 | `SYS_PERF_COUNTER` |
| 14 | `SYS_HEAP_SIZE` |
| 15 | `SYS_HEAP_REALLOC` |
| 16 | `SYS_WIN32_MISS_LOG` |
| 17 | `SYS_GETTIME_FT` |
| 18 | `SYS_NOW_NS` |
| 19 | `SYS_SLEEP_MS` |
| 20 | `SYS_FILE_OPEN` |
| 21 | `SYS_FILE_READ` |
| 22 | `SYS_FILE_CLOSE` |
| 23 | `SYS_FILE_SEEK` |
| 24 | `SYS_FILE_FSTAT` |
| 25 | `SYS_MUTEX_CREATE` |
| 26 | `SYS_MUTEX_WAIT` |
| 27 | `SYS_MUTEX_RELEASE` |
| 28 | `SYS_VMAP` |
| 29 | `SYS_VUNMAP` |
| 30 | `SYS_EVENT_CREATE` |
| 31 | `SYS_EVENT_SET` |
| 32 | `SYS_EVENT_RESET` |
| 33 | `SYS_EVENT_WAIT` |
| 34 | `SYS_TLS_ALLOC` |
| 35 | `SYS_TLS_FREE` |
| 36 | `SYS_TLS_GET` |
| 37 | `SYS_TLS_SET` |
| 38 | `SYS_BP_INSTALL` |
| 39 | `SYS_BP_REMOVE` |
| 40 | `SYS_GETTIME_ST` |
| 41 | `SYS_ST_TO_FT` |
| 42 | `SYS_FT_TO_ST` |
| 43 | `SYS_FILE_WRITE` |
| 44 | `SYS_FILE_CREATE` |
| 45 | `SYS_THREAD_CREATE` |
| 46 | `SYS_DEBUG_PRINT` |
| 47 | `SYS_MEM_STATUS` |
| 48 | `SYS_WAIT_MULTI` |
| 49 | `SYS_SYSTEM_INFO` |
| 50 | `SYS_DEBUG_PRINTW` |
| 51 | `SYS_SEM_CREATE` |
| 52 | `SYS_SEM_RELEASE` |
| 53 | `SYS_SEM_WAIT` |
| 54 | `SYS_THREAD_WAIT` |
| 55 | `SYS_THREAD_EXIT_CODE` |
| 56 | `SYS_NT_INVOKE` |
| 57 | `SYS_DLL_PROC_ADDRESS` |
| 58 | `SYS_WIN_CREATE` |
| 59 | `SYS_WIN_DESTROY` |
| 60 | `SYS_WIN_SHOW` |
| 61 | `SYS_WIN_MSGBOX` |
| 62 | `SYS_WIN_PEEK_MSG` |
| 63 | `SYS_WIN_GET_MSG` |
| 64 | `SYS_WIN_POST_MSG` |
| 65 | `SYS_GDI_FILL_RECT` |
| 66 | `SYS_GDI_TEXT_OUT` |
| 67 | `SYS_GDI_RECTANGLE` |
| 68 | `SYS_GDI_CLEAR` |
| 69 | `SYS_WIN_MOVE` |
| 70 | `SYS_WIN_GET_RECT` |
| 71 | `SYS_WIN_SET_TEXT` |
| 72 | `SYS_WIN_TIMER_SET` |
| 73 | `SYS_WIN_TIMER_KILL` |
| 74 | `SYS_GDI_LINE` |
| 75 | `SYS_GDI_ELLIPSE` |
| 76 | `SYS_GDI_SET_PIXEL` |
| 77 | `SYS_WIN_GET_KEYSTATE` |
| 78 | `SYS_WIN_GET_CURSOR` |
| 79 | `SYS_WIN_SET_CURSOR` |
| 80 | `SYS_WIN_SET_CAPTURE` |
| 81 | `SYS_WIN_RELEASE_CAPTURE` |
| 82 | `SYS_WIN_GET_CAPTURE` |
| 83 | `SYS_WIN_CLIP_SET_TEXT` |
| 84 | `SYS_WIN_CLIP_GET_TEXT` |
| 85 | `SYS_WIN_GET_LONG` |
| 86 | `SYS_WIN_SET_LONG` |
| 87 | `SYS_WIN_INVALIDATE` |
| 88 | `SYS_WIN_VALIDATE` |
| 89 | `SYS_WIN_GET_ACTIVE` |
| 90 | `SYS_WIN_SET_ACTIVE` |
| 91 | `SYS_WIN_GET_METRIC` |
| 92 | `SYS_WIN_ENUM` |
| 93 | `SYS_WIN_FIND` |
| 94 | `SYS_WIN_SET_PARENT` |
| 95 | `SYS_WIN_GET_PARENT` |
| 96 | `SYS_WIN_GET_RELATED` |
| 97 | `SYS_WIN_SET_FOCUS` |
| 98 | `SYS_WIN_GET_FOCUS` |
| 99 | `SYS_WIN_CARET` |
| 100 | `SYS_WIN_BEEP` |
| 101 | `SYS_GFX_D3D_STUB` |
| 102 | `SYS_GDI_BITBLT` |
| 103 | `SYS_WIN_BEGIN_PAINT` |
| 104 | `SYS_WIN_END_PAINT` |
| 105 | `SYS_GDI_FILL_RECT_USER` |
| 106 | `SYS_GDI_CREATE_COMPAT_DC` |
| 107 | `SYS_GDI_CREATE_COMPAT_BITMAP` |
| 108 | `SYS_GDI_CREATE_SOLID_BRUSH` |
| 109 | `SYS_GDI_GET_STOCK_OBJECT` |
| 110 | `SYS_GDI_SELECT_OBJECT` |
| 111 | `SYS_GDI_DELETE_DC` |
| 112 | `SYS_GDI_DELETE_OBJECT` |
| 113 | `SYS_GDI_BITBLT_DC` |
| 114 | `SYS_GDI_SET_TEXT_COLOR` |
| 115 | `SYS_GDI_SET_BK_COLOR` |
| 116 | `SYS_GDI_SET_BK_MODE` |
| 117 | `SYS_GDI_STRETCH_BLT_DC` |
| 118 | `SYS_GDI_CREATE_PEN` |
| 119 | `SYS_GDI_MOVE_TO_EX` |
| 120 | `SYS_GDI_LINE_TO` |
| 121 | `SYS_GDI_DRAW_TEXT_USER` |
| 122 | `SYS_GDI_RECTANGLE_FILLED` |
| 123 | `SYS_GDI_ELLIPSE_FILLED` |
| 124 | `SYS_GDI_PAT_BLT` |
| 125 | `SYS_GDI_TEXT_OUT_W` |
| 126 | `SYS_GDI_DRAW_TEXT_W` |
| 127 | `SYS_GDI_GET_SYS_COLOR` |
| 128 | `SYS_GDI_GET_SYS_COLOR_BRUSH` |
| 129 | `SYS_WIN32_CUSTOM` |
| 130 | `SYS_REGISTRY` |
| 131 | `SYS_PROCESS_OPEN` |
| 132 | `SYS_PROCESS_VM_READ` |
| 133 | `SYS_PROCESS_VM_WRITE` |
| 134 | `SYS_PROCESS_VM_QUERY` |
| 135 | `SYS_THREAD_SUSPEND` |
| 136 | `SYS_THREAD_RESUME` |
| 137 | `SYS_THREAD_GET_CONTEXT` |
| 138 | `SYS_THREAD_SET_CONTEXT` |
| 139 | `SYS_THREAD_OPEN` |
| 140 | `SYS_SECTION_CREATE` |
| 141 | `SYS_SECTION_MAP` |
| 142 | `SYS_SECTION_UNMAP` |
| 143 | `SYS_FILE_UNLINK` |
| 144 | `SYS_FILE_RENAME` |
| 145 | `SYS_PROCESS_TERMINATE` |
| 146 | `SYS_THREAD_TERMINATE` |
| 147 | `SYS_PROCESS_QUERY_INFO` |
| 148 | `SYS_VM_ALLOCATE` |
| 149 | `SYS_VM_FREE` |
| 150 | `SYS_VM_PROTECT` |
| 151 | `SYS_FILE_QUERY_ATTRIBUTES` |
| 152 | `SYS_EXECVE` |
| 153 | `SYS_SOCKET_OP` |
| 154 | `SYS_DIR_OPEN` |
| 155 | `SYS_DIR_NEXT` |
| 156 | `SYS_DIR_REWIND` |
| 157 | `SYS_DIR_NOTIFY` |
| 158 | `SYS_PROCESS_SPAWN` |
| 159 | `SYS_IOCP_CREATE` |
| 160 | `SYS_IOCP_SET` |
| 161 | `SYS_IOCP_REMOVE` |
| 162 | `SYS_IOCP_CLOSE` |
| 163 | `SYS_JOB_CREATE` |
| 164 | `SYS_JOB_ASSIGN` |
| 165 | `SYS_JOB_IS_IN` |
| 166 | `SYS_JOB_TERMINATE` |
| 167 | `SYS_JOB_QUERY` |
| 168 | `SYS_JOB_CLOSE` |
| 169 | `SYS_TOKEN_ADJUST` |
| 170 | `SYS_WIN_GET_MOUSE_DELTA` |
| 171 | `SYS_STDIN_READ` |
| 172 | `SYS_DLL_BASE_BY_NAME` |
| 173 | `SYS_WIN_TRACK_POPUP` |
| 174 | `SYS_GDI_SET_CURSOR` |
| 175 | `SYS_GDI_CREATE_CURSOR` |
| 180 | `SYS_FILE_MKDIR` |
| 181 | `SYS_FILE_SYMLINK` |
| 182 | `SYS_FILE_LINK` |
| 183 | `SYS_FILE_READLINK` |
| 184 | `SYS_SYSTEM_PERFORMANCE_INFO` |
| 185 | `SYS_NAMED_KOBJ_OPEN_OR_CREATE` |
| 186 | `SYS_WIN32_CREATE_PIPE` |
| 187 | `SYS_QUEUE_USER_APC` |
| 188 | `SYS_DRAIN_USER_APC` |
| 189 | `SYS_PRIORITY_CLASS` |
| 190 | `SYS_PROCESS_SPAWN_EX` |
| 191 | `SYS_GET_INHERITED_STD` |
| 192 | `SYS_HEAPEX_CREATE` |
| 193 | `SYS_HEAPEX_DESTROY` |
| 194 | `SYS_HEAPEX_ALLOC` |
| 195 | `SYS_HEAPEX_FREE` |
| 196 | `SYS_HEAPEX_SIZE` |
| 197 | `SYS_HEAPEX_REALLOC` |
| 198 | `SYS_AUDIO_DEVICE_INFO` |
| 199 | `SYS_VIRTUAL_ALLOC` |
| 200 | `SYS_VIRTUAL_FREE` |
| 201 | `SYS_VIRTUAL_PROTECT` |
| 202 | `SYS_NAMED_PIPE_CREATE` |
| 203 | `SYS_NAMED_PIPE_OPEN` |
| 204 | `SYS_DIAG_FAULT_INJECT` |
| 205 | `SYS_DLL_LOAD_FROM_PATH` |
| 206 | `SYS_COMPAT_QUERY` |
| 207 | `SYS_MODULE_BASE_BY_VA` |
| 208 | `SYS_WAIT_ON_ADDRESS` |
| 209 | `SYS_WAKE_BY_ADDRESS` |
| 210 | `SYS_AUDIO_WRITE` |
| 211 | `SYS_VK_CALL` |
| 212 | `SYS_RANDOM_BYTES` |
| 213 | `SYS_IOCP_POST` |
| 214 | `SYS_GDI_SET_DIBITS` |
| 215 | `SYS_GDI_GET_DIBITS` |
| 216 | `SYS_FIBER_CONVERT` |
| 217 | `SYS_FIBER_CREATE` |
| 218 | `SYS_FIBER_SWITCH` |
| 219 | `SYS_FIBER_DELETE` |
| 220 | `SYS_FLS_ALLOC` |
| 221 | `SYS_FLS_FREE` |
| 222 | `SYS_FLS_GET` |
| 223 | `SYS_FLS_SET` |
| 224 | `SYS_GDI_CREATE_CURSOR_RGBA` |
| 225 | `SYS_GDI_CREATE_FONT` |
| 226 | `SYS_GDI_GET_TEXT_METRICS` |
| 227 | `SYS_SERVICE_ENDPOINT_OP` |
| 228 | `SYS_SERVICE_CONTROL` |
| 229 | `SYS_GDI_SET_ROP2` |
| 230 | `SYS_GAMEPAD_STATE` |
| 231 | `SYS_STDIN_PEEK` |
| 232 | `SYS_FILE_TRUNCATE` |
| 233 | `SYS_DLL_LIFECYCLE` |
| 234 | `SYS_GAMEPAD_RUMBLE` |
| 235 | `SYS_AUDIO_READ` |
| 236 | `SYS_WIN_CONTROLS_DISPATCH` |
| 237 | `SYS_D2D_CALL` |
| 238 | `SYS_CHECKPOINT_OP` |
| 239 | `SYS_LIVEPATCH_OP` |
| 240 | `SYS_WIN32_EXT_OP` |
| 241 | `SYS_GDI_EXT` |
| 242 | `SYS_FILE_READ_AT` |
| 243 | `SYS_FILE_WRITE_AT` |
| 244 | `SYS_PTY_IOCTL` |
| 245 | `SYS_FILE_SET_MODE` |
| 246 | `SYS_WIN32_DPI_AWARENESS` |
| 247 | `SYS_WIN_SEND_MSG` |
<!-- /AUTO:syscall_list -->

## Native Syscall Argument / Return Reference

> Built from `kernel/syscall/syscall.h` doc-comments by
> `tools/build/gen-syscall-doc.py`. Cells are extracted from the
> syscall.h comments, and a cell already on this page is kept over a newer
> comment. For the contract, read syscall.h. A `—` cell means the comment
> did not surface enough information for the extractor. Number collisions
> are caught by the `static_assert`s in `kernel/syscall/syscall_names.h` and
> by `tools/test/test-native-syscall-dispatch-bijection.py`.
>
> Regenerate via `bash docs/sync-wiki.sh sync`, or:
>
> ```bash
> python3 tools/build/gen-syscall-doc.py \
>     --existing wiki/specifications/Syscall-ABI.md \
>     --out /tmp/syscall-args.md
> ```
>
> and paste the output between the AUTO markers below.
>
> Syscalls listed in `kernel/syscall/cap_table.def` return -13 (-EACCES) when
> the capability is missing, whatever the Return cell says. Calls that check
> inside the handler, such as `SYS_FILE_OPEN`, return their own failure
> value.

<!-- AUTO:syscall_args -->
| # | Symbol | Args | Returns |
|---|--------|------|---------|
| 0 | `SYS_EXIT` | — | — |
| 1 | `SYS_GETPID` | — | — |
| 2 | `SYS_WRITE` | — | — |
| 3 | `SYS_YIELD` | — | — |
| 4 | `SYS_STAT` | `rdi` = user pointer to NUL-terminated path; `rsi` = user pointer to a u64 output slot that receives the file ... | 0 on success, -1 on any failure (path not found, path out of jail, bad user p... |
| 5 | `SYS_READ` | `rdi` = user pointer to NUL-terminated path; `rsi` = user pointer to destination buffer; `rdx` = buffer capacity in bytes | number of bytes actually written on success (≤ both the file size and the buf... |
| 6 | `SYS_DROPCAPS` | `rdi` = bitmask of caps to remove from the calling process's CapSet | 0 always |
| 7 | `SYS_SPAWN` | `rdi` = user pointer to NUL-terminated ELF path; `rsi` = path length (caller-supplied to bound the CopyFromUser) | the new child pid on success, or (u64)-1 on any failure (cap missing, path ou... |
| 8 | `SYS_GETPROCID` | — | CurrentProcess()->pid — distinct from SYS_GETPID, which returns the scheduler... |
| 9 | `SYS_GETLASTERROR` | none | the calling task's last error code |
| 10 | `SYS_SETLASTERROR` | `rdi` = new error code (low 32 bits) | the previous value |
| 11 | `SYS_HEAP_ALLOC` | `rdi` = size in bytes | the user VA of the allocation (0 on OOM) |
| 12 | `SYS_HEAP_FREE` | — | — |
| 13 | `SYS_PERF_COUNTER` | — | the kernel tick counter from arch::TimerTicks() — a monotonically increasing ... |
| 14 | `SYS_HEAP_SIZE` | `rdi` = user pointer previously returned by SYS_HEAP_ALLOC | the block's payload capacity in bytes (the rounded-up allocation size recorde... |
| 15 | `SYS_HEAP_REALLOC` | `rdi` = existing user pointer (may be 0 to request a fresh alloca...; `rsi` = new requested size in bytes | the new user VA (possibly equal to rdi if the existing block already fit) or ... |
| 16 | `SYS_WIN32_MISS_LOG` | `rdi` = the miss-logger trampoline's own RETURN ADDRESS (the byte... | no meaningful value (the trampoline zeroes rax) |
| 17 | `SYS_GETTIME_FT` | — | the current wall-clock time as a Windows FILETIME — a u64 count of 100-nanose... |
| 18 | `SYS_NOW_NS` | — | nanoseconds since boot in rax |
| 19 | `SYS_SLEEP_MS` | `rdi` = milliseconds to block | 0 on wake |
| 20 | `SYS_FILE_OPEN` | `rdi` = user path (NUL-terminated ASCII); `rsi` = path-length cap, bit 31 set = `rdx` is valid, bit 30 set = `r10` is valid; `rdx` = Win32 dwDesiredAccess; `r10` = Win32 dwShareMode | an opaque positive Win32 file handle: low tag bits 0 through 11 are 0x100 thr... |
| 21 | `SYS_FILE_READ` | `rdi` = handle (Win32-shaped); `rsi` = user dst buffer; `rdx` = byte count cap | bytes actually copied (≤ both `rdx` and remaining bytes in the file from the ... |
| 22 | `SYS_FILE_CLOSE` | `rdi` = handle | 0 on success or no-op (closing an already-closed / never-opened handle is a d... |
| 23 | `SYS_FILE_SEEK` | `rdi` = handle; `rsi` = signed offset; `rdx` = whence (0 = SET | the new cursor position (relative to file start) on success, or u64(-1) on fa... |
| 24 | `SYS_FILE_FSTAT` | `rdi` = handle; `rsi` = user pointer to a u64 output slot that receives the file ... | 0 on success, u64(-1) on bad handle / bad user pointer |
| 25 | `SYS_MUTEX_CREATE` | `rdi` = bInitialOwner (0 or 1) | a positive generation-tagged opaque handle (low tag 0x201..0x23F, generation in bits 12..30), u64(-1) on failure |
| 26 | `SYS_MUTEX_WAIT` | `rdi` = mutex handle; `rsi` = timeout in ms (0xFFFFFFFF = INFINITE) | 0 (WAIT_OBJECT_0), 0x102 (WAIT_TIMEOUT), u64(-1) (WAIT_FAILED) |
| 27 | `SYS_MUTEX_RELEASE` | `rdi` = mutex handle | 0 on success, u64(-1) on bad handle or non-owner release (ERROR_NOT_OWNER) |
| 28 | `SYS_VMAP` | `rdi` = byte size (rounded up to next page) | the base VA of the allocation on success, or 0 on failure (arena exhausted / ... |
| 29 | `SYS_VUNMAP` | `rdi` = VA; `rsi` = size | 0 on success, u64(-1) on failure |
| 30 | `SYS_EVENT_CREATE` | `rdi` = bManualReset (0 or 1); `rsi` = bInitialState (0 or 1) | event handle: generation in bits 12 and up, `Process::kWin32EventBase` (0x300) + 2 * slot below, so bit 0 is clear |
| 31 | `SYS_EVENT_SET` | `rdi` = event handle | 0 on success, u64(-1) on bad handle |
| 32 | `SYS_EVENT_RESET` | `rdi` = event handle | 0 on success, u64(-1) on bad handle |
| 33 | `SYS_EVENT_WAIT` | `rdi` = event handle; `rsi` = timeout_ms | WAIT_OBJECT_0 (0) on success, WAIT_TIMEOUT (0x102) on timeout, or u64(-1) on ... |
| 34 | `SYS_TLS_ALLOC` | — | the lowest unused TLS slot index (0 |
| 35 | `SYS_TLS_FREE` | `rdi` = slot index | 0 on success, u64(-1) on bad index / unallocated slot |
| 36 | `SYS_TLS_GET` | `rdi` = slot index | the calling task's stored u64 value, or 0 for an unset/stale/invalid index |
| 37 | `SYS_TLS_SET` | `rdi` = slot index; `rsi` = value | 0 on success |
| 38 | `SYS_BP_INSTALL` | `rdi` = va; `rsi` = BpKind (1=exec; `rdx` = length (1/2/4/8) | a non-zero breakpoint id on success, or u64(-1) on error |
| 39 | `SYS_BP_REMOVE` | `rdi` = id | 0 on success, u64(-1) on unknown id |
| 40 | `SYS_GETTIME_ST` | `rdi` = user pointer to a 16-byte SYSTEMTIME struct | 0 on success, u64(-1) on EFAULT |
| 41 | `SYS_ST_TO_FT` | `rdi` = user pointer to an input SYSTEMTIME; `rsi` = user pointer to an output FILETIME | 0 on success |
| 42 | `SYS_FT_TO_ST` | `rdi` = user pointer to an input FILETIME; `rsi` = user pointer to an output SYSTEMTIME | — |
| 43 | `SYS_FILE_WRITE` | `rdi` = opaque positive Win32 file handle with low tag 0x100 thro...; `rsi` = user pointer to source bytes; `rdx` = byte count | bytes written (0 |
| 44 | `SYS_FILE_CREATE` | `rdi` = user pointer to NUL-terminated ASCII path; `rsi` = path-buffer cap (bytes); `rdx` = user pointer to initial bytes (may be 0/null for empty file); `r10` = initial byte count | an opaque positive Win32 file handle with low tag 0x100 through 0x10F and non... |
| 45 | `SYS_THREAD_CREATE` | `rdi` = user-mode start VA (thread proc); `rsi` = user-mode parameter; `rdx` = requested stack reserve in bytes (0 = default) | a thread handle (0x400..0x417, a slot with no generation), u64(-1) on failure (bad start VA, thread table full, stack arena exhausted, task creation failed) |
| 46 | `SYS_DEBUG_PRINT` | `rdi` = user pointer to NUL-terminated ASCII string | — |
| 47 | `SYS_MEM_STATUS` | `rdi` = user pointer to a 64-byte Win32 MEMORYSTATUSEX struct | — |
| 48 | `SYS_WAIT_MULTI` | `rdi` = count; `rsi` = user pointer to handle array; `rdx` = 0 any, 1 all, bit 30 = alertable (count 0 then sleeps); `r10` = timeout_ms | WAIT_OBJECT_0+i / WAIT_ABANDONED_0+i / WAIT_IO_COMPLETION / STATUS_ALERTED / WAIT_TIMEOUT / WAIT_FAILED |
| 49 | `SYS_SYSTEM_INFO` | `rdi` = user pointer to Win32 SYSTEM_INFO (48 bytes) | — |
| 50 | `SYS_DEBUG_PRINTW` | `rdi` = user pointer to NUL-terminated UTF-16LE string | — |
| 51 | `SYS_SEM_CREATE` | `rdi` = initial count; `rsi` = max count | a positive generation-tagged opaque handle (low tag 0x501..0x53F, generation in bits 12..30), u64(-1) on failure |
| 52 | `SYS_SEM_RELEASE` | `rdi` = handle; `rsi` = release count | PREVIOUS count on success |
| 53 | `SYS_SEM_WAIT` | `rdi` = handle; `rsi` = timeout_ms | 0 (WAIT_OBJECT_0) |
| 54 | `SYS_THREAD_WAIT` | `rdi` = thread handle (0x400; `rsi` = timeout_ms | — |
| 55 | `SYS_THREAD_EXIT_CODE` | `rdi` = thread handle (0x400 | the recorded exit code (u32) as u64, or 0x103 (STILL_ACTIVE) if the thread is... |
| 56 | `SYS_NT_INVOKE` | `rdi` = NT syscall number (e | the translated NTSTATUS in rax, or STATUS_NOT_IMPLEMENTED (0xC0000002) for an... |
| 57 | `SYS_DLL_PROC_ADDRESS` | `rdi` = HMODULE (the DLL's load base VA; `rsi` = user pointer to a NUL-terminated ASCII function name | the absolute VA of the exported function on hit, or 0 on miss (module not in ... |
| 58 | `SYS_WIN_CREATE` | `rdi` = x (u32; `rsi` = y (u32) rdx = width (u32; `r10` = height (u32; `r8` = user pointer to NUL-terminated ASCII title (bounded copy | non-zero HWND on success, 0 on failure |
| 59 | `SYS_WIN_DESTROY` | `rdi` = HWND returned by SYS_WIN_CREATE (biased | — |
| 60 | `SYS_WIN_SHOW` | `rdi` = HWND (biased) rsi = cmd rax = 0 (Win32 ShowWindow's "BOOL... | — |
| 61 | `SYS_WIN_MSGBOX` | `rdi` = user pointer to NUL-terminated ASCII text (bounded to kWi... | — |
| 62 | `SYS_WIN_PEEK_MSG` | `rdi` = user pointer to a 4×u64 output slot: [hwnd_biased; `rsi` = HWND filter (biased) — 0 = any window owned by the caller...; `rdx` = bRemove (0 = peek only | — |
| 63 | `SYS_WIN_GET_MSG` | `rdi` = user pointer to a 4×u64 output slot (same layout as PEEK_...; `rsi` = HWND filter (biased) — 0 = any | — |
| 64 | `SYS_WIN_POST_MSG` | `rdi` = HWND (biased) rsi = message code (UINT — WM_* id) rdx = w... | — |
| 65 | `SYS_GDI_FILL_RECT` | `rdi` = HWND (biased) rsi = x (i32 client-local) rdx = y (i32 cli... | — |
| 66 | `SYS_GDI_TEXT_OUT` | `rdi` = HWND (biased) rsi = x (i32 client-local) rdx = y (i32 cli...; `r8` = text length (bytes; `r9` = COLORREF (0x00BBGGRR | — |
| 67 | `SYS_GDI_RECTANGLE` | — | — |
| 68 | `SYS_GDI_CLEAR` | `rdi` = HWND (biased) rax = 1 on success | — |
| 69 | `SYS_WIN_MOVE` | `rdi` = HWND (biased) rsi = x (u32; `rdx` = y (u32)                     — ignored if r9 bit 0 r10 = w...; `r8` = h (u32; `r9` = flags: bit 0 = nomove (SWP_NOMOVE) | — |
| 70 | `SYS_WIN_GET_RECT` | `rdi` = HWND (biased) rsi = rect selector: 0 = window rect (outer...; `rdx` = user pointer to a 16-byte RECT (left | — |
| 71 | `SYS_WIN_SET_TEXT` | `rdi` = HWND (biased) rsi = user pointer to ASCII text (NUL-termi... | — |
| 72 | `SYS_WIN_TIMER_SET` | `rdi` = HWND (biased) rsi = timer_id (u32; `rdx` = interval in ms (rounds up to scheduler ticks) rax = timer... | — |
| 73 | `SYS_WIN_TIMER_KILL` | `rdi` = HWND (biased) rsi = timer_id rax = 1 on success | — |
| 74 | `SYS_GDI_LINE` | `rdi` = HWND (biased) rsi = x0; `rdx` = y0; `r10` = x1; `r8` = y1 (i32 client-local) r9  = COLORREF | — |
| 75 | `SYS_GDI_ELLIPSE` | — | — |
| 76 | `SYS_GDI_SET_PIXEL` | `rdi` = HWND; `rsi` = x; `rdx` = y; `r10` = COLORREF | — |
| 77 | `SYS_WIN_GET_KEYSTATE` | `rdi` = virtual-key / character code (low 8 bits used) | bit 15 = down; 0 when refused |
| 78 | `SYS_WIN_GET_CURSOR` | `rdi` = user pointer to a 2×i32 POINT (x | — |
| 79 | `SYS_WIN_SET_CURSOR` | `rdi` = x; `rsi` = y (framebuffer coords | — |
| 80 | `SYS_WIN_SET_CAPTURE` | `rdi` = HWND | — |
| 81 | `SYS_WIN_RELEASE_CAPTURE` | — | — |
| 82 | `SYS_WIN_GET_CAPTURE` | — | — |
| 83 | `SYS_WIN_CLIP_SET_TEXT` | `rdi` = user pointer to NUL-terminated UTF-8, at most 32 KiB with the NUL (null clears) | 1 stored; 0 refused, too long or unreadable |
| 84 | `SYS_WIN_CLIP_GET_TEXT` | `rdi` = user buffer pointer (0: return the length only); `rsi` = buffer capacity | bytes copied without the NUL; 0 empty or refused |
| 85 | `SYS_WIN_GET_LONG` | `rdi` = HWND (biased) rsi = slot index (0=WNDPROC | — |
| 86 | `SYS_WIN_SET_LONG` | `rdi` = HWND; `rsi` = index; `rdx` = value | — |
| 87 | `SYS_WIN_INVALIDATE` | `rdi` = HWND; `rsi` = bErase (ignored in v1 | — |
| 88 | `SYS_WIN_VALIDATE` | `rdi` = HWND | — |
| 89 | `SYS_WIN_GET_ACTIVE` | — | — |
| 90 | `SYS_WIN_SET_ACTIVE` | `rdi` = HWND | — |
| 91 | `SYS_WIN_GET_METRIC` | `rdi` = SM_* index (see user32 stub); 0xD0E0 / 0xD0E1 = work area as `left \| top << 16` / `right \| bottom << 16` | — |
| 92 | `SYS_WIN_ENUM` | `rdi` = user pointer to u64[cap] rsi = cap (#entries) rax = actua... | — |
| 93 | `SYS_WIN_FIND` | `rdi` = user pointer to ASCII title (NUL-terminated) rax = biased... | — |
| 94 | `SYS_WIN_SET_PARENT` | `rdi` = HWND (child; `rsi` = HWND (parent | — |
| 95 | `SYS_WIN_GET_PARENT` | `rdi` = HWND | — |
| 96 | `SYS_WIN_GET_RELATED` | `rdi` = HWND; `rsi` = rel kind (0=Next | — |
| 97 | `SYS_WIN_SET_FOCUS` | `rdi` = HWND (0 = clear focus) | — |
| 98 | `SYS_WIN_GET_FOCUS` | — | — |
| 99 | `SYS_WIN_CARET` | `rdi` = op (0=Create; `rsi` = arg1 (Create: width; `rdx` = arg2 (Create: height; `r10` = arg3 (Create: HWND owner | — |
| 100 | `SYS_WIN_BEEP` | `rdi` = frequency in Hz (0 = use Win32 MB_OK default 800) rsi = d... | — |
| 101 | `SYS_GFX_D3D_STUB` | `rdi` = kind: 1 = D3D11CreateDevice / D3D11CreateDeviceAndSwapCha... | E_FAIL from a D3D/DXGI IAT stub |
| 102 | `SYS_GDI_BITBLT` | `rdi` = HWND (biased Win32 handle; `rsi` = dst_x (client-relative; `rdx` = dst_y r10 = src_w (pixels; `r8` = src_h r9  = user VA of `src_w * src_h` BGRA8888 pixels (r... | — |
| 103 | `SYS_WIN_BEGIN_PAINT` | `rdi` = HWND (biased) rsi = user VA of PAINTSTRUCT (72 B) to fill | — |
| 104 | `SYS_WIN_END_PAINT` | `rdi` = HWND (biased); `rsi` = PAINTSTRUCT* (ignored) | — |
| 105 | `SYS_GDI_FILL_RECT_USER` | `rdi` = HWND (biased) rsi = user VA of RECT { i32 left; `rdx` = colour (treated as RGB u32 | — |
| 106 | `SYS_GDI_CREATE_COMPAT_DC` | `rdi` = hdc_src (ignored in v0) | — |
| 107 | `SYS_GDI_CREATE_COMPAT_BITMAP` | `rdi` = hdc (ignored); `rsi` = width; `rdx` = height | — |
| 108 | `SYS_GDI_CREATE_SOLID_BRUSH` | `rdi` = COLORREF (0x00BBGGRR Win32 layout) | HBRUSH, 0 on failure |
| 109 | `SYS_GDI_GET_STOCK_OBJECT` | `rdi` = stock index (0-5 brushes, 6-8 pens, SYSTEM_FONT, SYSTEM_FIXED_FONT) | stable GDI handle, 0 otherwise |
| 110 | `SYS_GDI_SELECT_OBJECT` | `rdi` = HDC; `rsi` = HGDIOBJ | previously-selected object in rax |
| 111 | `SYS_GDI_DELETE_DC` | `rdi` = HDC | 1 (no-op on window DCs or invalid handles), 0 on failure |
| 112 | `SYS_GDI_DELETE_OBJECT` | `rdi` = HGDIOBJ | — |
| 114 | `SYS_GDI_SET_TEXT_COLOR` | `rdi` = HDC; `rsi` = COLORREF (0x00BBGGRR) | `rsi` unchanged so SetTextColor / GetTextColor pairs keep their Win32 semanti... |
| 115 | `SYS_GDI_SET_BK_COLOR` | — | — |
| 116 | `SYS_GDI_SET_BK_MODE` | `rdi` = HDC; `rsi` = mode (1 = TRANSPARENT | — |
| 117 | `SYS_GDI_STRETCH_BLT_DC` | — | — |
| 118 | `SYS_GDI_CREATE_PEN` | `rdi` = style (ignored in v0); `rsi` = width; `rdx` = COLORREF | — |
| 119 | `SYS_GDI_MOVE_TO_EX` | `rdi` = HDC; `rsi` = x; `rdx` = y; `r10` = user LPPOINT (may be 0) | — |
| 120 | `SYS_GDI_LINE_TO` | `rdi` = HDC; `rsi` = x1 (end); `rdx` = y1 | — |
| 121 | `SYS_GDI_DRAW_TEXT_USER` | `rdi` = HDC rsi = user text pointer rdx = text length (-1 for NUL... | — |
| 122 | `SYS_GDI_RECTANGLE_FILLED` | `rdi` = HDC; `rsi` = x; `rdx` = y; `r10` = w; `r8` = h | — |
| 123 | `SYS_GDI_ELLIPSE_FILLED` | — | — |
| 124 | `SYS_GDI_PAT_BLT` | `rdi` = HDC; `rsi` = x; `rdx` = y; `r10` = w; `r8` = h | — |
| 125 | `SYS_GDI_TEXT_OUT_W` | — | — |
| 126 | `SYS_GDI_DRAW_TEXT_W` | — | — |
| 127 | `SYS_GDI_GET_SYS_COLOR` | `rdi` = nIndex (COLOR_WINDOW=5 | — |
| 128 | `SYS_GDI_GET_SYS_COLOR_BRUSH` | `rdi` = nIndex | — |
| 113 | `SYS_GDI_BITBLT_DC` | — | — |
| 129 | `SYS_WIN32_CUSTOM` | — | — |
| 130 | `SYS_REGISTRY` | — | NTSTATUS in rax (kNtStatusSuccess = 0, STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000... |
| 131 | `SYS_PROCESS_OPEN` | `rdi` = target PID (u64) | — |
| 132 | `SYS_PROCESS_VM_READ` | `rdi` = target process handle (kWin32ProcessBase + idx); `rsi` = target VA (in the target's user AS); `rdx` = caller's destination buffer (in the caller's AS); `r10` = byte count at most kSyscallProcessVmMax; `r8` = optional u64 copied-count output VA (0 disables writeback) | STATUS_SUCCESS for a full bounded request, STATUS_PARTIAL_COPY for a nonzero ... |
| 133 | `SYS_PROCESS_VM_WRITE` | `rdi` = target process handle; `rsi` = target VA (in the target's user AS); `rdx` = caller's source buffer (in the caller's AS); `r10` = byte count at most kSyscallProcessVmMax; `r8` = optional u64 written-count output VA (0 disables writeback) | the same full, partial, fault, and oversized-request NTSTATUS contract as SYS... |
| 134 | `SYS_PROCESS_VM_QUERY` | `rdi` = target process handle rsi = target VA to probe rdx = call... | NTSTATUS; the region information is written to the output buffer |
| 135 | `SYS_THREAD_SUSPEND` | `rdi` = local CreateThread handle or a foreign handle returned by... | — |
| 136 | `SYS_THREAD_RESUME` | — | shape as SYS_THREAD_SUSPEND |
| 137 | `SYS_THREAD_GET_CONTEXT` | `rdi` = thread handle (caller's win32_threads[] entry); `rsi` = user pointer to a Win32Context buffer (defined in this he...; `rdx` = ContextFlags filter (CONTEXT_INTEGER / CONTEXT_CONTROL / ... | — |
| 138 | `SYS_THREAD_SET_CONTEXT` | — | — |
| 139 | `SYS_THREAD_OPEN` | `rdi` = target TID (the unique Task::id | — |
| 140 | `SYS_SECTION_CREATE` | `rdi` = size (1 to 4 MiB); `rsi` = PAGE_* protection | handle, 0 on failure |
| 141 | `SYS_SECTION_MAP` | `rdi` = section handle; `rsi` = process handle or -1; `rdx` = inout u64* base; `r10` = inout u64* view size; `r8` = PAGE_* view protection | NTSTATUS |
| 142 | `SYS_SECTION_UNMAP` | `rdi` = process handle or -1; `rsi` = view base | NTSTATUS |
| 143 | `SYS_FILE_UNLINK` | `rdi` = path; `rsi` = path length | NTSTATUS |
| 144 | `SYS_FILE_RENAME` | `rdi`, `rsi` = source path and length; `rdx`, `r10` = destination path and length | NTSTATUS |
| 145 | `SYS_PROCESS_TERMINATE` | `rdi` = process handle (-1 = self, `0xFFFFFFFF` from PE32 code); `rsi` = exit status | NTSTATUS (no return for self; a foreign process needs kCapDebug) |
| 146 | `SYS_THREAD_TERMINATE` | — | — |
| 147 | `SYS_PROCESS_QUERY_INFO` | `rdi` = Process handle (`-1` = self); `rsi` = information class; `rdx` = user output buffer; `r10` = buffer capacity; `r8` = optional user `u32*` ReturnLength | NTSTATUS. Class 0 writes the 48-byte x64 `PROCESS_BASIC_INFORMATION`; its first field is `STILL_ACTIVE` (`0x103`) until lifecycle `Exited`, then the exact durable Win32 exit code. |
| 148 | `SYS_VM_ALLOCATE` | `rdi` = ProcessHandle (-1 = self); `rsi` = base_addr (0 = pick any aligned); `rdx` = size in bytes (rounded up to a page); `r10` = AllocationType (MEM_COMMIT or MEM_RESERVE, or both); `r8` = protect flags (PAGE_*; `r9` = user u64* base out (set on success) | — |
| 149 | `SYS_VM_FREE` | — | — |
| 150 | `SYS_VM_PROTECT` | — | — |
| 151 | `SYS_FILE_QUERY_ATTRIBUTES` | `rdi` = const char* user_path (NUL-terminated); `rsi` = path_len (excluding NUL); `rdx` = u8* user out buffer (FILE_NETWORK_OPEN_INFORMATION layout...; `r10` = buffer cap | — |
| 152 | `SYS_EXECVE` | `rdi` = const char* user_path (NUL-terminated; `rsi` = path_len | does not return on success; -1 on failure, -13 without kCapFsRead and kCapSpawnThread |
| 153 | `SYS_SOCKET_OP` | `rdi` = kSockOp* (1-14, 19-21); the other registers depend on the op (see syscall.h) | socket index for create/accept, byte count for sendto/recvfrom, 0 for most others, negative errno on failure; -13 without kCapNet |
| 154 | `SYS_DIR_OPEN` | `rdi` = const char* user_path | kWin32DirBase + idx (= 0xA00 |
| 155 | `SYS_DIR_NEXT` | — | — |
| 156 | `SYS_DIR_REWIND` | `rdi` = HANDLE | 0 on success, -1 on bad handle |
| 157 | `SYS_DIR_NOTIFY` | `rdi` = HANDLE  (must be a kWin32DirBase-range dir handle) rsi = ...; `r10` = u64 user_buffer  (FILE_NOTIFY_INFORMATION sequence) r8  =... | bytes written or -1 on bad handle / overrun |
| 158 | `SYS_PROCESS_SPAWN` | — | the new pid or -1 |
| 159 | `SYS_IOCP_CREATE` | — | — |
| 160 | `SYS_IOCP_SET` | — | — |
| 161 | `SYS_IOCP_REMOVE` | — | — |
| 162 | `SYS_IOCP_CLOSE` | — | — |
| 163 | `SYS_JOB_CREATE` | no arguments; caller must hold `kCapSpawnThread` | Opaque positive Job handle (low tag `0xC00` through `0xC07`, non-zero generation above bit 11), or `-1` on failure. |
| 164 | `SYS_JOB_ASSIGN` | `rdi` = Job handle; `rsi` = Process handle (`-1` = self) | `0` for assignment/already-member; `-1` for a stale/foreign Job, invalid or non-live Process, membership conflict, capacity, or terminated Job. |
| 165 | `SYS_JOB_IS_IN` | `rdi` = Job handle (`0` = any containing Job); `rsi` = Process handle (`0`/`-1` = self); `rdx` = user `u32*` result | `0` after writing `0` or `1`; `-1` for an invalid handle/output pointer. |
| 166 | `SYS_JOB_TERMINATE` | `rdi` = Job handle; `rsi` = Win32 `DWORD` exit code | `0` after publishing cooperative process-wide Job kill requests; `-1` for a stale/foreign Job or invalid termination transaction. |
| 167 | `SYS_JOB_QUERY` | `rdi` = Job handle (`0` = Job containing caller); `rsi` = class (`1`, `3`, or `8`); `rdx` = user buffer; `r10` = buffer capacity | Bytes written on success, `-1` on failure. Class 3 accepts an 8-byte header-only/partial buffer and reports the full assigned count plus the number of complete PIDs returned. |
| 168 | `SYS_JOB_CLOSE` | `rdi` = generation-valid Job handle | `0` after dropping the owner's handle reference; `-1` for stale/foreign/invalid handles. Membership persists until exact Process exit even after the last reference closes. |
| 169 | `SYS_TOKEN_ADJUST` | `rdi` = u32 disable_all       (0 / 1) rsi = const u8* user_new   ...; `rdx` = u32 user_new_byte_len (0 if disable_all == 1) r10 = u8* u...; `r8` = u32 user_prev_byte_cap  Returns: 0  on full success (ever... | — |
| 170 | `SYS_WIN_GET_MOUSE_DELTA` | `rdi` = user pointer to a 16-byte DIMOUSESTATE-shaped buffer { i3... | — |
| 171 | `SYS_STDIN_READ` | `rdi` = user pointer to a destination byte buffer; `rsi` = capacity in bytes (must be > 0 | "as much as is ready," not "fill the buffer") |
| 172 | `SYS_DLL_BASE_BY_NAME` | `rdi` = user pointer to NUL-terminated ASCII name; `rsi` = name length in bytes (excluding the NUL) | its base VA |
| 173 | `SYS_WIN_TRACK_POPUP` | `rdi` = user pointer to a TrackPopupReq struct (see below): u32 c...; `rsi` = u32 max_count          // sanity cap | — |
| 174 | `SYS_GDI_SET_CURSOR` | `rdi` = u32 shape    // GdiCursorShape enum (below) rax = previou... | — |
| 175 | `SYS_GDI_CREATE_CURSOR` | `rdi` = const u8* mask_ptr   // 240 bytes (12*20); `rsi` = u32 size             // sanity-check; `rdx` = hotspot inside the sprite: y_hot << 8, or-ed with x_hot | a u32 HCURSOR sentinel (≥ 256) the PE then hands to SetCursor via the existin... |
| 180 | `SYS_FILE_MKDIR` | `rdi` = path; `rsi` = path length | NTSTATUS |
| 181 | `SYS_FILE_SYMLINK` | `rdi`, `rsi` = link path and length; `rdx`, `r10` = target and length | NTSTATUS |
| 182 | `SYS_FILE_LINK` | `rdi`, `rsi` = existing path and length; `rdx`, `r10` = new path and length | NTSTATUS |
| 183 | `SYS_FILE_READLINK` | `rdi`, `rsi` = path and length; `rdx` = destination buffer; `r10` = capacity | bytes copied, u64(-1) on failure |
| 184 | `SYS_SYSTEM_PERFORMANCE_INFO` | `rdi` = user SystemPerformanceInfo* rsi = byte capacity | 0 on success, -1 on bad pointer / short buffer |
| 185 | `SYS_NAMED_KOBJ_OPEN_OR_CREATE` | `rdi` = type (0 mutex, 1 event, 2 semaphore, 3 split-count semaphore); `rsi` = name; `rdx` = name length cap; `r10` = initial state or owner (per type); `r8` = open-only; `r9` = maximum count (type 3) | handle on success, u64(-1) on failure |
| 186 | `SYS_WIN32_CREATE_PIPE` | `rdi` = user u64* read_handle_out  — caller-allocated rsi = user ... | 0 on success, (u64)-1 on table-full / pipe-pool-full |
| 187 | `SYS_QUEUE_USER_APC` | `rdi` = target thread (TID or thread handle; 0, -1 or -2 = self); `rsi` = PAPCFUNC VA; `rdx` = data (NormalContext); `r10` = SystemArgument1; `r8` = SystemArgument2 | 0 on success, u64(-1) on failure (queue full, unknown thread, bad function VA, no kCapSpawnThread, or another process without kCapDebug) |
| 188 | `SYS_DRAIN_USER_APC` | `rdi` = u64* user out_pfn        // VA written on success rsi = u... | 1 if an APC was drained, 0 if the queue was empty for the caller, (u64)-1 on ... |
| 189 | `SYS_PRIORITY_CLASS` | `rdi` = 1 to set, else get; `rsi` = new class (set only) | the class after the call (a raise above NORMAL without kCapSchedPriority is ignored) |
| 190 | `SYS_PROCESS_SPAWN_EX` | `rdi` = path; `rsi` = flags bits 0-6 (command line, suspended, cwd, out-thread, out-process, least-privilege, Linux ABI); `rdx` = stdio bundle or 0; `r10` = command line; `r8` = current directory; `r9` = out handle pointer | new pid or -1; -13 without kCapFsRead and kCapSpawnThread |
| 191 | `SYS_GET_INHERITED_STD` | `rdi` = u64 idx                  // 0=stdin | the inherited opaque positive Win32 file handle with low tag 0x100 through 0x... |
| 192 | `SYS_HEAPEX_CREATE` | `rdi` = u64 pages   (clamped to kWin32ExtraHeapPagesMax) Returns ... | the heap handle (also the base VA) on success, 0 on table-full / OOM |
| 193 | `SYS_HEAPEX_DESTROY` | `rdi` = u64 heap_handle | 1 on success, 0 on bad handle |
| 194 | `SYS_HEAPEX_ALLOC` | `rdi` = u64 heap_handle (0 = default) rsi = u64 size Returns user... | user VA or 0 on OOM |
| 195 | `SYS_HEAPEX_FREE` | `rdi` = u64 heap_handle rsi = u64 ptr Returns 0 | 0 |
| 196 | `SYS_HEAPEX_SIZE` | `rdi` = u64 heap_handle rsi = u64 ptr | bytes or 0 on bad handle / pointer |
| 197 | `SYS_HEAPEX_REALLOC` | `rdi` = heap handle; `rsi` = block pointer (0 = allocate); `rdx` = new size (0 = free) | the new VA or 0 on failure |
| 198 | `SYS_AUDIO_DEVICE_INFO` | `rdi` = u64 op 0 = number of HDA-class output devices (typically ... | the queried value, 0 for a bad op or no device; ops 4-7 and 9 also return 0 without kCapAudioCapture |
| 210 | `SYS_AUDIO_WRITE` | `rdi` = user pointer to interleaved S16LE stereo PCM; `rsi` = byte length (capped at the backend ring size) | the number of frames accepted, or 0 if no audio backend is active / bad argum... |
| 199 | `SYS_VIRTUAL_ALLOC` | `rdi` = size in bytes; `rsi` = MEM_RESERVE / MEM_COMMIT; `rdx` = PAGE_* protection; `r10` = hint VA (0 = kernel picks) | region base VA (a commit into a prior reservation returns the same base), 0 on failure |
| 200 | `SYS_VIRTUAL_FREE` | `rdi` = u64 base_va rsi = u64 size_bytes        // 0 with MEM_REL... | 1 on success, 0 on bad VA / size / type mix |
| 201 | `SYS_VIRTUAL_PROTECT` | `rdi` = u64 base_va rsi = u64 size_bytes rdx = u64 new_protection... | 1 on success, 0 on miss / W^X violation |
| 202 | `SYS_NAMED_PIPE_CREATE` | `rdi` = const char* user name      // bare pipe name (no //  "\; `rsi` = u64 name_len_cap           // bounds the name copy rdx = ... | an opaque positive Win32 file handle with low tag 0x100 through 0x10F and non... |
| 203 | `SYS_NAMED_PIPE_OPEN` | `rdi` = const char* user name      // bare pipe name rsi = u64 na... | an opaque positive Win32 file handle with low tag 0x100 through 0x10F and non... |
| 204 | `SYS_DIAG_FAULT_INJECT` | `rdi` = FaultClass enum value (1 = NullDeref | -EACCES and the call is recorded as a sandbox denial |
| 205 | `SYS_DLL_LOAD_FROM_PATH` | `rdi` = user pointer to NUL-terminated ASCII basename (e; `rsi` = name length in bytes (excluding NUL) | the base VA |
| 206 | `SYS_COMPAT_QUERY` | — | the per-process app-compat policy flags as a packed bitmask |
| 207 | `SYS_MODULE_BASE_BY_VA` | `rdi` = VA | the module base VA, or 0 if the VA lies in no known module |
| 208 | `SYS_WAIT_ON_ADDRESS` | `rdi` = user VA of the watched word; `rsi` = the expected value (by value; `rdx` = size in bytes (1/2/4/8); `r10` = timeout in ms (0xFFFFFFFF = infinite) | immediately, otherwise it blocks the caller on an address-hashed wait queue u... |
| 209 | `SYS_WAKE_BY_ADDRESS` | `rdi` = user VA; `rsi` = 0 for WakeByAddressSingle (best effort) | — |
| 211 | `SYS_VK_CALL` | — | is the per-op return value |
| 212 | `SYS_RANDOM_BYTES` | `rdi` = user buffer VA; `rsi` = length | the number of bytes written (== length on success, a short count if the copy ... |
| 213 | `SYS_IOCP_POST` | `rdi` = IOCP handle (low tag 0xB01..0xB3F, generation in bits 12..30); `rsi` = bytes transferred; `rdx` = completion key; `r10` = lpOverlapped (returned on dequeue, never dereferenced) | 0 on success, u64(-1) on a bad handle, a missing Write right, or a full or closed port |
| 214 | `SYS_GDI_SET_DIBITS` | `rdi` = HBITMAP (owner-checked); `rsi` = user DIB pixels; `rdx` = width; `r10` = height (negative = top-down); `r8` = bits per pixel (16, 24, 32) in the low 16 bits; `r9` = buffer size in bytes | rows transferred, 0 on refusal |
| 215 | `SYS_GDI_GET_DIBITS` | — | — |
| 216 | `SYS_FIBER_CONVERT` | `rdi` = fiber_data (arbitrary user pointer stored at TEB+0x20) | — |
| 217 | `SYS_FIBER_CREATE` | `rdi` = fiber entry VA; `rsi` = fiber data; `rdx` = stack size (0 = 64 KiB; rounded up to pages, capped at 256 KiB) | non-zero fiber address, 0 on failure (caller is not a fiber, bad entry VA, fiber table full, no stack memory) |
| 218 | `SYS_FIBER_SWITCH` | `rdi` = target fiber address (as returned by CONVERT or CREATE) | no return value; on success execution resumes in the target fiber, on a bad or refused target it continues in the caller |
| 219 | `SYS_FIBER_DELETE` | `rdi` = fiber address | 0 on success, u64(-1) on bad address |
| 220 | `SYS_FLS_ALLOC` | `rdi` = cleanup callback VA (0 = no callback) | the slot index (0 |
| 221 | `SYS_FLS_FREE` | `rdi` = slot index | 0 on success, u64(-1) on bad index / unallocated |
| 222 | `SYS_FLS_GET` | `rdi` = slot index | the stored u64 value, or 0 for an unset / stale / invalid index |
| 223 | `SYS_FLS_SET` | `rdi` = slot index; `rsi` = value | 0 on success, u64(-1) on bad index |
| 224 | `SYS_GDI_CREATE_CURSOR_RGBA` | create: `rdi` = BGRA pixels; `rsi` = width + (height << 16); `rdx` = x_hot + (y_hot << 8). destroy: `rdi` = 0, `rsi` = 0, `rdx` = slot id | create: cursor slot id (>= 256); destroy: 1; 0 on failure |
| 225 | `SYS_GDI_CREATE_FONT` | `rdi` = pointer to user-land struct: { u64 height | — |
| 226 | `SYS_GDI_GET_TEXT_METRICS` | `rdi` = HDC rsi = pointer to user-land TEXTMETRICA (57 bytes) rax... | — |
| 227 | `SYS_SERVICE_ENDPOINT_OP` | `rdi` = pointer to duet_service_endpoint_request_v1 followed by a... | — |
| 228 | `SYS_SERVICE_CONTROL` | `rdi` = pointer to fixed duet_service_control_request_v1 rsi = ex... | — |
| 229 | `SYS_GDI_SET_ROP2` | `rdi` = HDC; `rsi` = `R2_*` mode (1..16) | the PREVIOUS mode (Win32 `SetROP2` semantics), 0 for an out-of-range mode; ec... |
| 230 | `SYS_GAMEPAD_STATE` | `rdi` = slot index (0..3); `rsi` = user pointer to a `GamepadStateWire`; `rdx` = wire size, which must equal 44 exactly | 0 on success, u64(-1) on bad slot / wrong size / copy fault. A disconnected s... |
| 231 | `SYS_STDIN_PEEK` | `rdi` = user destination buffer, or 0 for the count-only form; `rsi` = capacity in bytes (0 = count-only) | total bytes currently buffered (0 when empty), u64(-1) on a bad user pointer;... |
| 232 | `SYS_FILE_TRUNCATE` | `rdi` = Win32 file handle; `rsi` = target size in bytes, or u64(-1) for the current cursor | 0 on success, u64(-1) on failure |
| 233 | `SYS_DLL_LIFECYCLE` | `rdi` = DllLifecycleOp rsi; `r10` = operation-specific scalars / user pointers rax = non-zero... | — |
| 234 | `SYS_GAMEPAD_RUMBLE` | `rdi` = slot index (0; `rsi` = left (strong / low-frequency) motor speed; `rdx` = right (weak / high-frequency) motor speed | 0 on success, u64(-1) on bad/disconnected slot, bad speed, or error |
| 235 | `SYS_AUDIO_READ` | `rdi` = i16* user destination buffer rsi = u64 byte capacity of d... | frames copied; 0 if capture is inactive or empty, on a fault, or without kCapAudioCapture |
| 236 | `SYS_WIN_CONTROLS_DISPATCH` | `rdi` = u64 op (WinControlsOp opcode 1; `rsi` = WinControlsRequest* user request pointer rdx = u64 reques... | 0 on success, or a negative errno on failure |
| 237 | `SYS_D2D_CALL` | `rdi` = u64 op (D2dSyscallOp 1; `rsi` = void* user request pointer rdx = u64 request byte size (m... | 0 on success, or a negative kD2dSyscallErr* code on failure |
| 238 | `SYS_CHECKPOINT_OP` | `rdi` = u64 op (CheckpointOp) rsi = CheckpointOpRequest* user req... | 0 on success, or a negative errno on failure |
| 239 | `SYS_LIVEPATCH_OP` | `rdi` = u64 op (LivepatchOp) rsi = LivepatchOpRequest* user reque... | 0 on success, or a negative errno on failure |
| 240 | `SYS_WIN32_EXT_OP` | `rdi` = u64 op (kWin32Ext*: 1 FileSeek64; `r10` = op-specific (see the header) Returns an op-specific value | an op-specific value |
| 241 | `SYS_GDI_EXT` | `rdi` = u64 op (kGdiExtOp*: 1 SetClip; `rsi` = HWND (memory-DC handles are rejected) rdx = user pointer ... | 1 on success and 0 on failure |
| 242 | `SYS_FILE_READ_AT` | `rdi` = opaque Win32 file handle (as SYS_FILE_READ) rsi = user de...; `r8` = file offset bits 32 | the bytes copied (0 at or past EOF) or u64(-1) |
| 243 | `SYS_FILE_WRITE_AT` | `rsi` = source) Returns the bytes written or u64(-1) | the bytes written or u64(-1) |
| 244 | `SYS_PTY_IOCTL` | `rdi` = pseudo-terminal file handle (from `SYS_FILE_OPEN` of `/dev/ptmx` or `/dev/pts/<N>`, or inherited stdio); `rsi` = request (TIOCGPTN, TIOCSPTLCK, TIOCGWINSZ, TIOCSWINSZ, TCGETS, TCSETS/W/F, FIONREAD, readiness query 0x80044450); `rdx` = user pointer to the argument; `r10` = exact argument size (4, 8 or 20) | 0, or a negative errno: -EBADF, -ENOTTY, -EINVAL, -EFAULT |
| 245 | `SYS_FILE_SET_MODE` | `rdi` = user path (NUL-terminated; `rsi` = path length excluding the NUL (1; `rdx` = clear_bits; `r10` = set_bits: the stored mode becomes (mode & ~clear_bits) | ... | an NT status: STATUS_SUCCESS (0), STATUS_INVALID_PARAMETER (0xC000000D), STAT... |
| 246 | `SYS_WIN32_DPI_AWARENESS` | `rdi` = op (low 32 bits): 0 GET; `rsi` = value for SET (low 32 bits): 0 unaware | the state byte (value | 0x80 once locked by the manifest or the first SET), o... |
| 247 | `SYS_WIN_SEND_MSG` | `rdi` = op (1=BEGIN; `rsi` = user pointer to 64-byte DuetGuiSendPacket rdx = byte length | non-negative DUET_GUI_SEND_STATUS_* (mirrored in packet |
<!-- /AUTO:syscall_args -->
