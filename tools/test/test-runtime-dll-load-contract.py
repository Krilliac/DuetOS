#!/usr/bin/env python3
"""Pin runtime LoadLibrary serialization and DLL-owned IAT binding."""

from __future__ import annotations

from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[2]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def main() -> int:
    syscall = (ROOT / "kernel/syscall/syscall.cpp").read_text(encoding="utf-8")
    start = syscall.index("case SYS_DLL_LOAD_FROM_PATH:")
    end = syscall.index("case SYS_COMPAT_QUERY:", start)
    body = syscall[start:end]

    runtime_pos = body.index("ScopedProcessRuntimeAccess runtime_access(proc)")
    lookup_pos = body.index("ProcessFindDllBaseByName(proc, kname)")
    load_pos = body.index("DllLoadAtFreeBase(bytes, len, proc->as")
    bind_pos = body.index("PeResolveImportsForLoadedImage(dl.image.file")
    publish_pos = body.index("ProcessRegisterDllImage(proc, dl.image)")
    require(runtime_pos < lookup_pos, "runtime admission must precede DLL-table lookup")
    require(lookup_pos < load_pos < bind_pos < publish_pos, "runtime DLL must map, bind, then publish")
    bitness_pos = body.find("PeIsPe32(bytes, len) != proc->user_is_pe32")
    require(
        lookup_pos < bitness_pos < load_pos,
        "a /lib DLL of the wrong bitness must be refused before it is mapped",
    )
    require("if (!runtime_access)" in body, "runtime admission failure must return cleanly")
    require("[dll-load] import bind FAIL" in body, "runtime import-bind failure must be observable")
    require("[dll-load] runtime-map PASS" in body, "runtime map/publish path lost its VM oracle")
    require(
        "proc->as, dl.image.base_va" in body[bind_pos : bind_pos + 240],
        "runtime bind must receive the actual mapped base before publication",
    )
    sxs_load_pos = body.index("SxsLoadNamed(src, kname")
    sxs_recurse_pos = body.index("SxsResolveImports(src, root_image->file")
    sxs_rebind_pos = body.index("PeResolveImportsForLoadedImage(image.file", sxs_recurse_pos)
    require(sxs_load_pos < sxs_recurse_pos < sxs_rebind_pos, "side-by-side dependencies must load then cross-bind")
    require("proc->dll_image_count = first_new_image" in body, "failed side-by-side bind must hide tentative rows")

    require(
        re.search(r"staged == nullptr\)\s*\{[^}]*SetCurrentTaskWin32LastError", body) is not None,
        "a failed side-by-side staging allocation must set a last error",
    )
    require("SxsLoadError(failure)" in body, "a found but unloadable side-by-side DLL must report why")

    base_start = syscall.index("case SYS_DLL_BASE_BY_NAME:")
    base_end = syscall.index("case SYS_MODULE_BASE_BY_VA:", base_start)
    module_end = syscall.index("case SYS_WAIT_ON_ADDRESS:", base_end)
    proc_start = syscall.index("case SYS_DLL_PROC_ADDRESS:")
    proc_end = syscall.index("case SYS_DIAG_FAULT_INJECT:", proc_start)
    require(
        "ScopedProcessRuntimeAccess runtime_access(proc)" in syscall[base_start:base_end],
        "named-module lookup must share runtime admission",
    )
    require(
        "ScopedProcessRuntimeAccess runtime_access(proc)" in syscall[base_end:module_end],
        "module-by-VA lookup must share runtime admission",
    )
    require(
        "ScopedProcessRuntimeAccess runtime_access(proc)" in syscall[proc_start:proc_end],
        "GetProcAddress lookup must share runtime admission",
    )
    miss_start = syscall.index("case SYS_WIN32_MISS_LOG:")
    miss_end = syscall.index("case SYS_WRITE:", miss_start)
    require(
        "ScopedProcessRuntimeAccess runtime_access(proc)" in syscall[miss_start:miss_end],
        "Win32 miss attribution must not observe tentative DLL rows",
    )

    loader = (ROOT / "kernel/loader/pe_loader.cpp").read_text(encoding="utf-8")
    resolver_start = loader.index("bool PeResolveImportsForLoadedImage(")
    resolver_end = loader.index("PeLoadResult PeLoad(", resolver_start)
    resolver = loader[resolver_start:resolver_end]
    require("u64 loaded_base" in resolver, "loaded-image resolver must accept the actual mapped base")
    require("h.image_base = loaded_base;" in resolver, "loaded-image resolver must patch at the actual mapped base")
    require(
        "preloaded_dlls[i].file == file" not in resolver,
        "loaded-image resolver must not require premature publication to discover its base",
    )

    fixture = (ROOT / "userland/libs/customdll2/customdll2.c").read_text(encoding="utf-8")
    builder = (ROOT / "tools/build/build-customdll2.sh").read_text(encoding="utf-8")
    smoke = (ROOT / "userland/apps/module_smoke/module_smoke.c").read_text(encoding="utf-8")
    profile = (ROOT / "tools/test/profile-boot-smoke.sh").read_text(encoding="utf-8")
    require("__declspec(dllimport) DWORD GetTickCount(void);" in fixture, "fixture lost kernel32 import")
    require("CustomImportedTick" in fixture, "fixture lost imported-call export")
    require('KERNEL32_LIB=' in builder and '"${KERNEL32_LIB}"' in builder, "fixture no longer links kernel32.lib")
    require("/dynamicbase" in builder, "fixture must remain relocatable so ASLR binding is exercised")
    require("/export:CustomImportedTick" in builder, "fixture export missing from linker command")
    require("GetProcAddress(m, \"CustomImportedTick\")" in smoke, "module smoke no longer calls imported export")
    require("[module_smoke] runtime-dll-iat PASS" in smoke, "runtime-IAT verdict marker missing")
    require("[dll-load] runtime-map PASS" in profile, "strict VM profile no longer proves the runtime map path")

    # Runtime DLL lifecycle contract checks (SYS_DLL_LIFECYCLE = 233).
    require("DllUnload(proc->as, dl.image)" in body, "ramfs load failure path must unmap via DllUnload")
    require("DllUnload(proc->as, bad)" in body, "SxS load failure path must unmap via DllUnload")
    lifecycle_start = syscall.index("case SYS_DLL_LIFECYCLE:")
    lifecycle_end = syscall.index("default:", lifecycle_start)
    lifecycle = syscall[lifecycle_start:lifecycle_end]
    require("ScopedProcessRuntimeAccess runtime_access(proc)" in lifecycle, "SYS_DLL_LIFECYCLE missing runtime admission")
    qpb_start = lifecycle.index("case DllLifecycleOp::QueryPendingBatch:")
    qpb_end = lifecycle.index("case DllLifecycleOp::QueryTlsCallbacks:", qpb_start)
    require("dll_load_lock" not in lifecycle[qpb_start:qpb_end], "QueryPendingBatch must not acquire dll_load_lock")
    rb_start = lifecycle.index("case DllLifecycleOp::RollbackBatch:")
    rb_end = lifecycle.index("case DllLifecycleOp::AddRefOrPin:", rb_start)
    require("MutexLock(&proc->dll_load_lock)" in lifecycle[rb_start:rb_end], "RollbackBatch must serialize on dll_load_lock")
    cu_start = lifecycle.index("case DllLifecycleOp::CompleteUnload:")
    require("MutexLock(&proc->dll_load_lock)" in lifecycle[cu_start:], "CompleteUnload must serialize on dll_load_lock")

    k32_il = (ROOT / "userland/libs/kernel32/kernel32_interlocked.c").read_text(encoding="utf-8")
    require("g_loader_cs" in k32_il and "EnterCriticalSection(g_loader_cs)" in k32_il, "kernel32 missing recursive loader CS")
    require("RollbackBatch" in k32_il and "CompleteUnload" in k32_il, "kernel32 missing lifecycle rollback/unload calls")
    require("DllMain" in fixture and "DUETOS_CDLL2_FAIL" in fixture and "CustomAttachCount" in fixture, "customdll2 fixture missing DllMain lifecycle harness")
    require("/entry:DllMain" in builder, "build-customdll2.sh must link with /entry:DllMain")
    require("GET_MODULE_HANDLE_EX_FLAG_PIN" in smoke and "DUETOS_CDLL2_FAIL" in smoke, "module_smoke missing lifecycle/pin/rollback coverage")

    # A-S13: runtime LoadLibrary is bound by the host's Exploit Guard rule,
    # keyed on the identity SpawnPeCommon recorded from the SAME host name it
    # handed to PeLoad - never on proc->name (the spawner's display label,
    # which differs from the image file for menu / Files-app launches).
    require(
        "exe_src.host_image = proc->exploit_guard_host;" in body,
        "side-by-side runtime load must carry the spawn-recorded Exploit Guard identity",
    )
    lib_guard = re.search(
        r"GuardAdmitDllImage\(\s*\{proc->exploit_guard_host,[^}]*\},\s*kpath,\s*bytes,\s*len\)", body
    )
    require(lib_guard is not None, "/lib runtime load must ask the host's Exploit Guard rule")
    require(
        lib_guard is not None and lib_guard.start() < load_pos,
        "/lib Exploit Guard check must precede the map",
    )
    for label_keyed in ("host_image = proc->name", "GuardAdmitDllImage(proc->name"):
        require(label_keyed not in body, f"runtime Exploit Guard check keyed on the display label: {label_keyed}")
    spawn = (ROOT / "kernel/proc/spawn.cpp").read_text(encoding="utf-8")
    require(
        "const char* const eg_host = ::duetos::security::ExploitGuardHostName(origin_path, name);" in spawn,
        "SpawnPeCommon must derive one Exploit Guard host name from origin_path / label",
    )
    pe_calls = re.findall(r"\b(PeLoad(?:Stream)?)\((?:[^()]|\([^()]*\))*\)", spawn)
    # eg_host, then at most the load's own list of unresolved imports.
    eg_calls = re.findall(
        r"\bPeLoad(?:Stream)?\((?:[^()]|\([^()]*\))*\beg_host(?:,\s*iat_misses\.table)?\)", spawn
    )
    require(
        sorted(pe_calls) == ["PeLoad", "PeLoadStream"] and len(eg_calls) == 2,
        "PeLoad and PeLoadStream must both receive the spawn's Exploit Guard host name",
    )
    require(
        "RecordExploitGuardHostIdentity(eg_host, proc->exploit_guard_host)" in spawn,
        "SpawnPeCommon must record the identity of the host name PeLoad checked",
    )
    require(
        "ExploitGuardHostName(guard_host_name, program_name)" in loader,
        "PeLoad must key the image set on the spawner-supplied Exploit Guard host name",
    )

    # One base picker: a loader that calls DllLoad with a delta of its own is a
    # second copy of the placement loop.
    for source in ("kernel/syscall/syscall.cpp", "kernel/proc/spawn.cpp", "kernel/loader/sxs_dll.cpp"):
        text = (ROOT / source).read_text(encoding="utf-8")
        require(re.search(r"\bDllLoad\(", text) is None, f"{source} must place DLLs through DllLoadAtFreeBase")
        require("DllLoadAtFreeBase(" in text, f"{source} lost its DllLoadAtFreeBase call")

    print("[runtime-dll-load-contract] PASS (ASLR-aware serialized map -> bind -> publish + lifecycle contract)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, OSError, ValueError) as exc:
        print(f"[runtime-dll-load-contract] FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
