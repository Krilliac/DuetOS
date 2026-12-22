# ---------------------------------------------------------------------------
# duetos-vmm — bespoke Windows Hypervisor Platform VMM for DuetOS.
#
# WHAT
#   A from-scratch Type-2 VMM tailored to DuetOS. It boots the *unmodified*
#   freestanding kernel ELF as a hardware-virtualised guest via the Windows
#   Hypervisor Platform (WHP), emulating only the firmware/devices DuetOS
#   actually probes, and exposing host-side introspection + a GDB-remote
#   that Visual Studio attaches to.
#
# WHY A SEPARATE PROJECT
#   The kernel build is freestanding (clang, x86_64-unknown-none-elf,
#   -nostdlib, -mcmodel=kernel). The VMM is the polar opposite: a hosted
#   MSVC Windows .exe linking WinHvPlatform.lib. They cannot share a
#   toolchain or a CMake cache, so this directory is its OWN project root
#   — it is deliberately NOT add_subdirectory()'d from the top-level
#   DuetOS CMakeLists. Configure it standalone:
#
#     cmake -S tools/vmm -B tools/vmm/build -G "Visual Studio 17 2022" -A x64
#     cmake --build tools/vmm/build --config Debug
#
#   Or just open tools/vmm/ as a CMake folder in Visual Studio 2022.
#
# ISOLATION
#   This project includes ZERO kernel headers. It treats the kernel as an
#   opaque ELF + a serial/ACPI/Multiboot2 contract. It is host tooling
#   under tools/, outside the kernel entirely — kernel subsystem-isolation
#   rules do not apply, and nothing here can be linked into a kernel TU.
# ---------------------------------------------------------------------------
cmake_minimum_required(VERSION 3.25)

project(duetos-vmm
    VERSION     0.0.1
    LANGUAGES   CXX
    DESCRIPTION "Bespoke WHP virtual machine monitor for DuetOS")

if(NOT WIN32)
    # The VMM can only be *built* and *run* on Windows: it links
    # WinHvPlatform.lib and calls the WHP API. Fail loudly on other
    # hosts instead of producing a broken half-configured tree — the
    # DuetOS dev host is Linux, so this is the expected outcome there.
    message(FATAL_ERROR
        "duetos-vmm is Windows-only (Windows Hypervisor Platform).\n"
        "Configure and build this project on a Windows host with the\n"
        "\"Windows Hypervisor Platform\" optional feature enabled.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(duetos-vmm
    src/main.cpp
    src/vmm.cpp
    src/whp.cpp
    src/processor_contract.cpp
    src/guest_memory.cpp
    src/guest_memory_fb.cpp
    src/elf64.cpp
    src/elf64_parse.cpp
    src/multiboot2.cpp
    src/acpi.cpp
    src/mmio_emulator.cpp
    src/mmio_decode.cpp
    src/devices/serial16550.cpp
    src/devices/pit8254.cpp
    src/devices/ioapic.cpp
    src/devices/ps2_i8042.cpp
    src/input/ps2_encode.cpp
    src/debug/elf_symbols.cpp
    src/debug/exit_trace.cpp
    src/debug/gdb_packet.cpp
    src/debug/gdb_server.cpp
    src/debug/guest_view.cpp
    src/debug/host_stop.cpp
    src/debug/introspect.cpp
    src/debug/record.cpp
    src/debug/vmm_dbg.cpp
    src/display/window.cpp
)

target_include_directories(duetos-vmm PRIVATE src)

# Visual Studio Natvis visualisers for the bridge-debugger types
# (GuestKernelView, GuestStopState, ElfSymbols::Sym). Listed in
# target_sources so the .vcxproj picks them up automatically — VS
# then loads them whenever a developer attaches to duetos-vmm.exe.
# Listed AFTER the main source list so MSBuild marks them as a
# Natvis item type (CMake VS_TOOL_OVERRIDE), not as a compile input.
target_sources(duetos-vmm PRIVATE vmm.natvis)
set_source_files_properties(vmm.natvis PROPERTIES VS_TOOL_OVERRIDE "Natvis")

# WinHvPlatform.lib ships with the Windows SDK; the loader resolves
# WinHvPlatform.dll from System32 at runtime. Onecore covers the
# umbrella import lib on recent SDKs; WinHvPlatform is the explicit one.
target_link_libraries(duetos-vmm PRIVATE WinHvPlatform ws2_32 user32 gdi32)

if(MSVC)
    target_compile_options(duetos-vmm PRIVATE /W4 /permissive- /EHsc)
    target_compile_definitions(duetos-vmm PRIVATE
        NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
endif()

# ---------------------------------------------------------------------------
# Visual Studio integration — F5 boots the VMM, not ALL_BUILD.
#
# Opening the generated .sln and pressing F5 otherwise picks the
# alphabetically-first project — ALL_BUILD, a CMake utility project with
# no .exe — and VS errors:
#     Unable to start program '...\ALL_BUILD'. Access is denied.
# (CreateProcess on a directory returns ERROR_ACCESS_DENIED.)
#
# VS_STARTUP_PROJECT (directory property) selects the .sln startup
# project. VS_DEBUGGER_* (target properties) populate <LocalDebugger*> in
# the generated duetos-vmm.vcxproj.user so F5 boots the staged kernel ELF
# directly. The ELF is produced by the WSL clang build (this project
# cannot build it — see vs-start-vmm.ps1 for the WSL stage step).
# ---------------------------------------------------------------------------
if(CMAKE_GENERATOR MATCHES "Visual Studio")
    set_property(DIRECTORY PROPERTY VS_STARTUP_PROJECT duetos-vmm)

    # CMAKE_SOURCE_DIR here is tools/vmm/ (standalone project root, not
    # add_subdirectory'd from the repo). Repo root = two levels up,
    # normalised to absolute so VS shows the canonical path in its
    # Project Properties UI (no literal "../.." segments).
    get_filename_component(_duetos_repo_root
        "${CMAKE_SOURCE_DIR}/../.." ABSOLUTE)
    set(_duetos_kernel_elf
        "${_duetos_repo_root}/build/x86_64-debug/kernel/duetos-kernel.elf")

    # --mem 2048: 512 MiB is too small for the full boot-time
    # self-test battery — the kernel's kheap runs out around the
    # 9-minute mark on a Linux ring-3 smoke `AddressSpaceCreate`.
    # 2 GiB matches the user's typical VBox config and leaves
    # plenty of headroom for the PE-compat / windowed_hello /
    # ring3-smoke batteries the kernel runs at boot.
    # Two-window-debug default: F5 launches the VMM under the native
    # debugger with BOTH the host-attach bridge surface AND the GDB
    # stub enabled. The user gets full coverage by opening a second
    # VS instance and F5'ing the "DuetOS: Attach (in-house VMM,
    # tcp:1234)" launch.vs.json config — that one drives kernel-side
    # source-level debugging via the GDB stub.
    #
    # The two channels are MUTUALLY EXCLUSIVE, not simultaneous:
    #   * GDB stub (default, g_hostAttachOwns==false): guest #BP/#DB are
    #     served to the second VS instance over tcp:1234 → you see GUEST
    #     kernel source. This is the kernel-debugging path.
    #   * vmm_dbg:: bridge (after vmm_dbg::Claim() in instance 1's
    #     Immediate window): guest #BP/#DB fire a host __debugbreak →
    #     instance 1 halts in VMM host code with guest state in
    #     g_stop_state. This is host-side struct-walking, NOT source
    #     debugging — calling Claim() STARVES the GDB stub, and the
    #     guest then starts without waiting for a gdb client.
    # For source-level kernel debugging, continue past --break and DO
    # NOT call Claim().
    #   --break  : __debugbreak fired from Vmm::Run (after construction)
    #              so the native window's Immediate is live before the
    #              vCPU runs AND both channels are ready — the stub is
    #              listening and Vmm::Active() is set (see wiki).
    #   --gdb 1234 : open the host-side GDB remote on tcp:1234 for the
    #              second VS instance to attach.
    # IsDebuggerPresent() gates the --break trap, so an accidental
    # plain `duetos-vmm.exe` invocation is a no-op on that flag.
    set_target_properties(duetos-vmm PROPERTIES
        VS_DEBUGGER_COMMAND_ARGUMENTS
            "--kernel \"${_duetos_kernel_elf}\" --mem 2048 --gdb 1234 --break"
        VS_DEBUGGER_WORKING_DIRECTORY
            "${_duetos_repo_root}")
endif()

enable_testing()
add_subdirectory(tests)
