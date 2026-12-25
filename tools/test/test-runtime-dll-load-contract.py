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
    # A built-in root, a side-by-side root and every built-in DLL either needs
    # go through one staged set: map all, bind all, publish all.
    load_pos = body.index("StageBuiltinDll(proc, *builtin, set)")
    sxs_load_pos = body.index("SxsLoadNamed(src, kname")
    sxs_recurse_pos = body.index("SxsResolveImports(src, root_image->file")
    closure_pos = body.index("MapNeededBuiltinDlls(")
    bind_pos = body.index("PeResolveImportsForLoadedImage(image.file")
    publish_pos = body.index("proc->dll_images[i] = staged[i]")
    require(runtime_pos < lookup_pos, "runtime admission must precede DLL-table lookup")
    require(lookup_pos < load_pos < closure_pos < bind_pos < publish_pos, "runtime DLL must map, bind, then publish")
    require(sxs_load_pos < sxs_recurse_pos < closure_pos, "side-by-side dependencies must load before the built-in ones")
    require("ProcessRegisterDllImage(" not in body, "a runtime DLL must not be published outside the bound set")
    table_pos = body.find("proc->user_is_pe32 ? kPreloadTablePe32 : kPreloadTable")
    require(
        0 <= table_pos < load_pos,
        "a built-in DLL must come from the table of the process's own bitness",
    )
    require("if (!runtime_access)" in body, "runtime admission failure must return cleanly")
    require("[dll-load] import bind FAIL" in body, "runtime import-bind failure must be observable")
    require("[dll-load] runtime-map PASS" in body, "runtime map/publish path lost its VM oracle")
    require(
        "proc->as, image.base_va" in body[bind_pos : bind_pos + 240],
        "runtime bind must receive the actual mapped base before publication",
    )
    # The table for the process's bitness, never /lib in the process's own
    # namespace: a user-launched program's sandbox root has no /lib.
    require("proc->user_is_pe32 ? kPreloadTablePe32 : kPreloadTable" in body, "built-in lookup must follow the bitness")
    require("VfsLookup(" not in body, "built-in lookup must not depend on the process's root")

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
    # What gives a file back is tested in test_runtime_dll_lifecycle.cpp (unload,
    # rollback, process end, failed launch) and test_sxs_dll.cpp (discarded load).
    # Here: that the callers use it.
    spawn_src = (ROOT / "kernel/proc/spawn.cpp").read_text(encoding="utf-8")
    for name, source in (("launch", spawn_src), ("LoadLibrary", body)):
        require(
            re.search(r"DllSet \w+\{[^;]*BuiltinDllComesFirst,\s*&builtin_names\};", source) is not None,
            f"{name}: a file in the program's folder must not replace a built-in DLL",
        )
    process_src = (ROOT / "kernel/proc/process.cpp").read_text(encoding="utf-8")
    teardown = process_src.index("void TeardownProcessRuntimeResources(")
    require(
        "ProcessReleaseDllImages(p);" in process_src[teardown : process_src.index("\n}\n", teardown)],
        "a process that ends must give the files of its DLLs back",
    )
    # The export-table name lives in those bytes: no pointer to it may outlive the lock.
    require("const char* module_name" not in syscall, "GetProcAddress must copy the module name under the lock")
    require(
        body.count("DiscardStagedDlls(proc, staged, first_new_image, staged_count);") == 2,
        "bind and publish failures must both discard the staged images",
    )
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
    bu_start = lifecycle.index("case DllLifecycleOp::BeginUnload:")
    bu_body = lifecycle[bu_start:cu_start]
    require("MutexLock(&proc->dll_load_lock)" in bu_body, "BeginUnload must serialize on dll_load_lock")
    require(
        bu_body.index("MutexUnlock(&proc->dll_load_lock)") < bu_body.index("CopyToUser"),
        "BeginUnload must not touch user memory under dll_load_lock",
    )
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
    stage_start = syscall.index("u64 StageBuiltinDll(")
    stage = syscall[stage_start : syscall.index("void SyscallDispatch(", stage_start)]
    built_in_guard = re.search(
        r"GuardAdmitDllImage\(\s*\{proc->exploit_guard_host,[^}]*\},\s*path,\s*entry\.data,\s*entry\.size\)", stage
    )
    require(built_in_guard is not None, "built-in runtime load must ask the host's Exploit Guard rule")
    require(
        built_in_guard is not None and built_in_guard.start() < stage.index("DllLoadAtFreeBase(entry.data"),
        "built-in Exploit Guard check must precede the map",
    )
    for label_keyed in ("host_image = proc->name", "GuardAdmitDllImage(proc->name"):
        require(label_keyed not in body + stage, f"runtime Exploit Guard check keyed on the display label: {label_keyed}")
    spawn = (ROOT / "kernel/proc/spawn.cpp").read_text(encoding="utf-8")
    require(
        "const char* const eg_host = ::duetos::security::ExploitGuardHostName(origin_path, name);" in spawn,
        "SpawnPeCommon must derive one Exploit Guard host name from origin_path / label",
    )
    # The 32-bit LoadLibrary only finds mapped DLLs, so a trimmed PE32 row could
    # never be loaded. Steamworks keeps its own opt-in policy.
    k32_32 = (ROOT / "userland/libs/kernel32_32/kernel32_32.c").read_text(encoding="utf-8")
    if "return GetModuleHandleA(lpLibFileName);" in k32_32:
        table_start = spawn.index("const PreloadEntry kPreloadTablePe32[] = {")
        table = spawn[table_start : spawn.index("kPreloadTablePe32Count = ", table_start)]
        rows = re.findall(r'\{"([^"]+)",.*?/\*essential=\*/(\w+)\}', table, re.S)
        trimmed = [name for name, essential in rows if essential != "true" and name != "steam_api.dll"]
        require(len(rows) > 20 and not trimmed, f"PE32 rows no 32-bit program can load at run time: {trimmed}")
    pe_calls = re.findall(r"\b(PeLoad(?:Stream)?)\((?:[^()]|\([^()]*\))*\)", spawn)
    # eg_host, then the load's own list of unresolved imports and the launch clock.
    eg_calls = re.findall(
        r"\bPeLoad(?:Stream)?\((?:[^()]|\([^()]*\))*\beg_host,\s*iat_misses\.table,\s*&timing\)", spawn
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
