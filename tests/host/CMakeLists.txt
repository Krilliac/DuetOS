# tests/host/CMakeLists.txt
#
# Hosted unit tests for arch-agnostic kernel TUs. Builds with the
# host system compiler (clang/g++ from PATH), links against host
# glibc + libstdc++, and runs as ordinary Linux processes under
# CTest. Compared with the qemu-smoke matrix, these tests:
#
#   - run in milliseconds, not seconds
#   - can be parallelised across cores
#   - work under sanitizers (ASan, UBSan, TSan)
#   - assert directly on return values rather than grepping log
#     lines
#
# Scope today: trivially-pure kernel TUs whose behavior is fully
# determined by their inputs (no MMIO, no MSRs, no kernel state).
# As the kernel matures and more TUs grow `#ifdef DUETOS_HOST_TEST`
# shims around hardware accessors, the coverage here grows.
#
# Standalone project — NOT included from the root CMakeLists.txt.
# Build via (from the repo root):
#
#   cmake -S tests/host -B build/host-tests
#   cmake --build build/host-tests
#   ctest --test-dir build/host-tests --output-on-failure

cmake_minimum_required(VERSION 3.25)

# MSVC /Zi emits a shared PDB during compiler probes and ordinary Debug
# builds. sccache cannot cache that external artifact reliably; /Z7 keeps the
# debug information in each object and makes clean/repeated host-test builds
# deterministic on Windows.
if(POLICY CMP0141)
    cmake_policy(SET CMP0141 NEW)
endif()
set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT Embedded)

project(duetos-host-tests C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Common warnings + treat-as-errors. Mirrors the kernel build's
# discipline so a host test that compiles cleanly at home compiles
# cleanly in CI.
if(MSVC)
    # The EXPECT_*/ASSERT_* helpers use the conventional `do { ... } while (0)`
    # single-statement wrapper. MSVC reports that intentional constant
    # condition as C4127 at /W4; suppress only that diagnostic and keep every
    # other warning fatal under /WX.
    add_compile_options(/W4 /WX /wd4127)
else()
    add_compile_options(
        -Wall -Wextra -Wpedantic -Werror
        -Wshadow -Wconversion -Wsign-conversion
    )
endif()

# Sanitizer toggles. CI runs one ASan+UBSan lane and one TSan lane. They are
# mutually exclusive because the runtimes cannot be composed reliably.
# Local developers can opt out of both for a faster compile.
option(DUETOS_HOST_TESTS_SANITIZERS "Enable ASan + UBSan for host unit tests" ON)
option(DUETOS_HOST_TESTS_TSAN "Enable ThreadSanitizer for host unit tests" OFF)
if(DUETOS_HOST_TESTS_SANITIZERS AND DUETOS_HOST_TESTS_TSAN)
    message(FATAL_ERROR "ASan+UBSan and TSan host-test modes are mutually exclusive")
endif()
if(MSVC AND DUETOS_HOST_TESTS_TSAN)
    message(FATAL_ERROR "DUETOS_HOST_TESTS_TSAN requires a compiler with -fsanitize=thread")
endif()
if(NOT MSVC)
    if(DUETOS_HOST_TESTS_SANITIZERS)
        # UBSan recovers by default: it prints the report and the test still
        # exits 0. Make every report fatal (test_ubsan_reports_are_fatal).
        add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address,undefined)
    elseif(DUETOS_HOST_TESTS_TSAN)
        add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
        add_link_options(-fsanitize=thread)
    endif()
endif()

# assert() must stay live in every configuration. Several suites
# (test_config_proposal, test_inferred_gap, test_net_protocol_state_smp,
# test_net_stack_restart, the helper in test_tcp_ecn_acceptability) use
# <cassert> as their only check and return 0 unconditionally, so a
# Release / RelWithDebInfo / MinSizeRel configure (which appends -DNDEBUG
# via CMAKE_<LANG>_FLAGS_<CONFIG>) would turn them into vacuous passes.
# Directory COMPILE_OPTIONS land after both the per-config flags and the
# target DEFINES on the compiler command line, so this -U wins.
# test_host_asserts_live pins it. Must precede every target below.
if(MSVC)
    add_compile_options(/UNDEBUG)
else()
    add_compile_options(-UNDEBUG)
endif()

# Make the kernel headers reachable from host-test sources via the
# same include prefix the kernel uses (e.g. `#include "util/types.h"`).
# Only headers that are arch-neutral and dependency-light should
# actually be #included from a host test; pulling in something that
# transitively requires kernel-only globals would fail to link.
include_directories("${CMAKE_SOURCE_DIR}/../../kernel")

enable_testing()
find_package(Python3 3.11 REQUIRED COMPONENTS Interpreter)
find_package(Threads REQUIRED)
add_test(
    NAME rust_ffi_build_truth_self_test
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/check-rust-ffi.py"
            --self-test
)

add_test(
    NAME rust_ffi_signature_fixtures
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-rust-ffi-signatures.py"
)

add_test(
    NAME rust_ffi_boundary
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/check-rust-ffi.py"
            --repo-root "${CMAKE_SOURCE_DIR}/../.."
)
set_tests_properties(
    rust_ffi_build_truth_self_test
    rust_ffi_signature_fixtures
    rust_ffi_boundary
    PROPERTIES TIMEOUT 90
)

# tools/test/duetos-ciwatch.sh: token discovery never scans shared paths,
# no token => exit 2, TLS verified by default, token off curl's argv.
if(NOT WIN32)
    add_test(
        NAME ciwatch_token_discovery
        COMMAND Python3::Interpreter -B
                "${CMAKE_SOURCE_DIR}/../../tools/test/test-ciwatch-token.py"
    )
endif()

add_test(
    NAME cxxeh_context_contract
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/cxxeh-context-contract.py"
)

add_test(
    NAME verify_pe_exports
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/build/test_verify_pe_exports.py"
)

add_test(
    NAME gen_fix_patches_retirement
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/build/test_gen_fix_patches.py"
)

add_test(
    NAME gap_scan_selftest
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/build/test_gap_scan.py"
)

# FAT32 8.3 alias / LFN wire format and on-disk directory layout produced by
# tools/qemu/make-gpt-image.py (the image every disk-backed smoke boots).
add_test(
    NAME gpt_image_lfn
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-gpt-image-lfn.py"
)

# Every tools/build/test_*.py, tools/test/*-vectors.py and
# tools/test/*-smoke.sh must be named by a runner (CMake, CI, or a non-test
# tools/ script). A test nothing runs cannot catch a regression.
add_test(
    NAME tool_test_wiring
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-tool-test-wiring.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)
add_test(
    NAME tool_test_wiring_self_test
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-tool-test-wiring.py"
            --self-test
)

# The default time limit of tools/qemu/run-stress.sh must fit every mode.
add_test(
    NAME run_stress_timeout
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-run-stress-timeout.py"
)

add_test(
    NAME capability_access_static
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/capability-access-static.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

# A tracked TU that includes an untracked header compiles for the
# session that wrote both and for nobody else. Targeted-path staging
# (CLAUDE_PARALLEL.md forbids `git add -A`) is exactly how a new
# header gets left behind, so gate it here rather than in CI-only.
add_test(
    NAME include_tracked
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/include-tracked-audit.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

# EXPECT_* only counts failures; the exit code comes from finish_main().
# A test that ends in `return 0;` can never fail (six did, incl. the ECDSA
# KAT). Fail any helper-using test TU that never returns finish_main.
add_test(
    NAME host_test_exit_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-host-test-exit-contract.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

add_test(
    NAME fuzz_campaign_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-fuzz-campaign-contract.py"
)

add_test(
    NAME serial_sentinel_line_atomicity_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-serial-sentinel-line-atomicity-contract.py"
)

add_test(
    NAME iphlpapi_socket_abi
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/iphlpapi-socket-abi.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

add_test(
    NAME ntdll_user32_abi_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-ntdll-user32-abi-contract.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

add_test(
    NAME win32_window_ownership_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-win32-window-ownership-contract.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

add_test(
    NAME linux_mq_keyring_isolation_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-linux-mq-keyring-isolation-contract.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

add_test(
    NAME vulkan_vk_abi
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/vulkan-vk-abi.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

add_test(
    NAME runtime_dll_load_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-runtime-dll-load-contract.py"
)

add_test(
    NAME subsystem_isolation_pipe_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-subsystem-isolation-pipe-contract.py"
)

add_test(
    NAME linux_pipe_wait_cancellation_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-linux-pipe-wait-cancellation-contract.py"
)

add_test(
    NAME win32_syscall_numbers
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/check-syscall-numbers.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

add_test(
    NAME win32_syscall_arg_contracts
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/check-syscall-arg-contracts.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
            --ratchet
)

add_test(
    NAME win32_syscall_arg_contracts_self_test
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-check-syscall-arg-contracts.py"
)

add_test(
    NAME win32_handle_bands
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/check-handle-bands.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

add_test(
    NAME dll_def_exports
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/check-dll-def-exports.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

add_test(
    NAME drsh_desktop_client
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-drsh-desktop.py"
)

add_test(
    NAME drsh_agent_client
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-drsh-agent.py"
)

add_test(
    NAME drsh_wire_kat
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-drsh-wire-kat.py"
)

# The VMM's own vmm-tests target only builds on a WHP-capable
# Windows host; this models the same GDB packet length rules in
# Python so the untrusted-socket contract is checked everywhere.
add_test(
    NAME vmm_gdb_packet_vectors
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/vmm-gdb-packet-vectors.py"
)

# Pre-/post-hardening range predicates against the malformed ELF64 /
# symbol-table / record-log / multiboot2 vectors the vmm-tests C++ suite
# builds (that suite only runs on a WHP-capable Windows host).
add_test(
    NAME vmm_parser_vectors
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/vmm-parser-vectors.py"
)
set_tests_properties(vmm_parser_vectors gap_scan_selftest gpt_image_lfn PROPERTIES TIMEOUT 180)

# PE32 kernel32 carries the C-runtime startup set, and its difference from the
# PE32+ export list is pinned so it can only shrink.
add_test(NAME pe32_kernel32_export_contract
         COMMAND Python3::Interpreter "${CMAKE_SOURCE_DIR}/../../tools/test/test-pe32-kernel32-exports.py")

# The kernel32 DLLs' bare SYS_WIN32_EXT_OP literals match the kernel's constants.
add_test(NAME kernel32_ext_op_numbers_contract
         COMMAND Python3::Interpreter "${CMAKE_SOURCE_DIR}/../../tools/test/test-kernel32-ext-op-numbers.py")

add_test(
    NAME kernel32_32_exports_complete
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/check-dll-def-exports.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
            --lib kernel32_32
            --warn-unexported
            --strict
)

# ---------------------------------------------------------------
# Test helper. Header-only single-file ASSERT framework — far
# lighter than gtest/Catch2, which would be the wrong dep for a
# fledgling host-test path. A failed ASSERT prints file:line +
# message and returns non-zero from main; CTest treats that as a
# test failure.
# ---------------------------------------------------------------

add_library(host_trace_scope_stub STATIC host_trace_scope_stub.cpp)
# No-op arch::SerialLineGuard for kernel TUs compiled whole into a host test
# (auth.cpp, gpu.cpp, block.cpp guard their CI-grepped serial lines). Archive
# semantics: a test that defines the guard itself never pulls this object in.
add_library(host_serial_line_guard_stub STATIC host_serial_line_guard_stub.cpp)

add_library(host_test_helper INTERFACE)
target_include_directories(host_test_helper INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(host_test_helper INTERFACE host_trace_scope_stub host_serial_line_guard_stub)

# ---------------------------------------------------------------
# Individual test executables. Each test_*.cpp links against
# host_test_helper + (where applicable) the kernel TU under test.
#
# Adding a new test:
#   1. Drop test_<thing>.cpp into this directory.
#   2. Append `add_host_test(<thing>)` below.
#   3. Cite the kernel TU it covers in the .cpp's top-of-file
#      comment so the cross-reference is greppable.
#   4. End main() with `return ::duetos_host_test::finish_main("<thing>");`
#      when it uses EXPECT_* (host_test_exit_contract enforces it).
# ---------------------------------------------------------------

function(add_host_test name)
    add_executable(test_${name} test_${name}.cpp)
    target_link_libraries(test_${name} PRIVATE host_test_helper)
    add_test(NAME ${name} COMMAND test_${name})
endfunction()

# PE32 resource-dialog parser: the test includes the freestanding DLL TU so
# it can exercise the bounds validator against exact wire-format fixtures.
# It uses GNU i386 syscall inline assembly and is therefore a MinGW-only
# fixture; Linux GCC is not an ABI-compatible substitute.
if(MINGW)
    add_executable(test_user32_32_dialog_template test_user32_32_dialog_template.c)
    add_test(NAME user32_32_dialog_template COMMAND test_user32_32_dialog_template)
    target_compile_options(
        test_user32_32_dialog_template
        PRIVATE -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast -Wno-pedantic
    )
    target_compile_options(test_user32_32_dialog_template PRIVATE -ffunction-sections -fdata-sections)
    target_link_options(test_user32_32_dialog_template PRIVATE "-Wl,--gc-sections")
endif()

add_host_test(result)

# Pins host_test_helper.h's exit contract: one failing EXPECT must exit
# non-zero through finish_main(). WILL_FAIL inverts the verdict.
add_host_test(host_test_helper_selftest)
set_tests_properties(host_test_helper_selftest PROPERTIES WILL_FAIL TRUE)

# Guard for the -UNDEBUG floor above. The target is built WITH NDEBUG
# defined (the DEFINES half of what a Release configure injects) and fails
# if the macro survives into the TU. The CMAKE_<LANG>_FLAGS_<CONFIG> half
# relies on FLAGS preceding COMPILE_OPTIONS on the command line. On MSVC this
# emits D9025 (overriding /DNDEBUG with /UNDEBUG) by design; do not remove
# the define. D9025 is a command-line warning that /WX does not promote: cl
# 19.44 and clang-cl 22 both compile `/W4 /WX /DNDEBUG /UNDEBUG` with NDEBUG
# undefined.
# Guard for -fno-sanitize-recover=undefined above: the program commits signed
# overflow and returns 0, so it "passes" WILL_FAIL only if UBSan stopped it.
if(NOT MSVC AND DUETOS_HOST_TESTS_SANITIZERS)
    add_executable(test_ubsan_reports_are_fatal test_ubsan_reports_are_fatal.cpp)
    add_test(NAME ubsan_reports_are_fatal COMMAND test_ubsan_reports_are_fatal)
    set_tests_properties(ubsan_reports_are_fatal PROPERTIES WILL_FAIL TRUE)
endif()

add_host_test(host_asserts_live)
target_compile_definitions(test_host_asserts_live PRIVATE NDEBUG)
add_host_test(drsh_desktop_wire)
add_host_test(syscall_error)
target_sources(test_syscall_error PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/syscall/error.cpp")
add_host_test(message_abi)
target_sources(test_message_abi PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_abi.cpp")
add_host_test(versioned_payload)
target_sources(test_versioned_payload PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/versioned_payload.cpp")
add_host_test(message_ring)
target_compile_definitions(test_message_ring PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_message_ring
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_abi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/versioned_payload.cpp"
)
target_link_libraries(test_message_ring PRIVATE Threads::Threads)
add_host_test(load_plan)
target_sources(test_load_plan PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/loader/load_plan.cpp")
add_host_test(load_image)
target_sources(
    test_load_image
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/load_image.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/load_plan.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
add_host_test(elf_load_image)
target_sources(
    test_elf_load_image
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/elf_load_image.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/load_image.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/load_plan.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
add_host_test(exec_admission)
target_compile_definitions(test_exec_admission PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_exec_admission
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/exec_admission.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/load_plan.cpp"
)
target_link_libraries(test_exec_admission PRIVATE Threads::Threads)
add_host_test(execd_protocol)
target_sources(
    test_execd_protocol
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/execd_protocol.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_abi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/versioned_payload.cpp"
)
add_host_test(resource_domain)
target_link_libraries(test_resource_domain PRIVATE Threads::Threads)
add_host_test(resource_domain_channel)
target_link_libraries(test_resource_domain_channel PRIVATE Threads::Threads)
add_host_test(authorization_context)
target_link_libraries(test_authorization_context PRIVATE Threads::Threads)
add_host_test(credentials)
target_link_libraries(test_credentials PRIVATE Threads::Threads)
add_host_test(thread_group)
target_link_libraries(test_thread_group PRIVATE Threads::Threads)
add_host_test(gui_message_queue)
target_link_libraries(test_gui_message_queue PRIVATE Threads::Threads)
add_host_test(gui_message_policy)
target_sources(
    test_gui_message_policy
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_message_policy.cpp"
)
target_link_libraries(test_gui_message_policy PRIVATE Threads::Threads)
add_host_test(gui_send_transaction)
target_link_libraries(test_gui_send_transaction PRIVATE Threads::Threads)
add_host_test(gui_send_service)
target_link_libraries(test_gui_send_service PRIVATE Threads::Threads)
add_host_test(kmessage_port)
target_compile_definitions(test_kmessage_port PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_kmessage_port
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kmessage_port.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_abi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/versioned_payload.cpp"
)
target_link_libraries(test_kmessage_port PRIVATE Threads::Threads)
add_host_test(object_transfer)
target_compile_definitions(test_object_transfer PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_object_transfer PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/object_transfer.cpp")
target_link_libraries(test_object_transfer PRIVATE Threads::Threads)
add_host_test(endpoint_request_ledger)
target_sources(
    test_endpoint_request_ledger
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
)
target_link_libraries(test_endpoint_request_ledger PRIVATE Threads::Threads)
add_host_test(channel_core)
target_compile_definitions(test_channel_core PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_channel_core
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/channel_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
)
target_link_libraries(test_channel_core PRIVATE Threads::Threads)
add_host_test(service_endpoint)
target_compile_definitions(test_service_endpoint PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_endpoint
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_endpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/channel_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/credentials.cpp"
)
target_link_libraries(test_service_endpoint PRIVATE Threads::Threads)
add_host_test(service_directory)
target_compile_definitions(test_service_directory PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_directory
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_directory.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_endpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/channel_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/handle_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/credentials.cpp"
)
target_link_libraries(test_service_directory PRIVATE Threads::Threads)
add_host_test(service_process_endpoint_teardown)
target_compile_definitions(test_service_process_endpoint_teardown PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_process_endpoint_teardown
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_directory.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_endpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/channel_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/handle_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/credentials.cpp"
)
target_link_libraries(test_service_process_endpoint_teardown PRIVATE Threads::Threads)
add_host_test(service_protocol_policy)
target_compile_definitions(test_service_protocol_policy PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_protocol_policy
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/core/service_protocol_policy.cpp"
)
target_link_libraries(test_service_protocol_policy PRIVATE Threads::Threads)
add_host_test(service_endpoint_ingress)
target_compile_definitions(test_service_endpoint_ingress PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_endpoint_ingress
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/syscall/service_endpoint_ingress.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_protocol_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_endpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/channel_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kmessage_port.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_abi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/versioned_payload.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/object_transfer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/handle_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/credentials.cpp"
)
target_link_libraries(test_service_endpoint_ingress PRIVATE Threads::Threads)
add_host_test(service_transition)
target_sources(test_service_transition PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/core/service_transition.cpp")
target_link_libraries(test_service_transition PRIVATE Threads::Threads)
add_host_test(service_manifest)
target_sources(
    test_service_manifest
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_manifest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(MSVC)
    # This hostile fixture intentionally keeps several maximum-size manifest
    # documents and plans alive in one test function. Match the 8 MiB stack
    # available on the Linux host-test lane instead of tripping Windows' 1 MiB
    # default before main can exercise the parser.
    target_link_options(test_service_manifest PRIVATE "/STACK:8388608")
endif()
add_host_test(service_object_package)
target_compile_definitions(test_service_object_package PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_object_package
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_object_package.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_manifest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_lifecycle_broker.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_transition.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
target_link_libraries(test_service_object_package PRIVATE Threads::Threads)
if(MSVC)
    target_link_options(test_service_object_package PRIVATE "/STACK:8388608")
endif()
add_host_test(service_bootstrap_stage)
target_compile_definitions(test_service_bootstrap_stage PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_bootstrap_stage
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_bootstrap_stage.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_object_package.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_manifest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/elf_load_image.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/load_image.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/load_plan.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/exec_admission.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(MSVC)
    target_link_options(test_service_bootstrap_stage PRIVATE "/STACK:8388608")
endif()
add_host_test(service_bootstrap_activation)
target_compile_definitions(test_service_bootstrap_activation PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_bootstrap_activation
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_bootstrap_activation.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_bootstrap_stage.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_object_package.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_manifest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_lifecycle_broker.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_exit_observer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_exit_reap_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_runtime.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_directory.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_endpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_transition.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/channel_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/handle_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/credentials.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/resource_domain.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/elf_load_image.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/load_image.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/load_plan.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/exec_admission.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(MSVC)
    target_link_options(test_service_bootstrap_activation PRIVATE "/STACK:8388608")
endif()
add_host_test(service_control_platform)
target_compile_definitions(test_service_control_platform PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_control_platform
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_control_platform.cpp"
)
target_link_libraries(test_service_control_platform PRIVATE Threads::Threads)
add_host_test(service_control_ingress)
target_compile_definitions(test_service_control_ingress PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_control_ingress
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/syscall/service_control_ingress.cpp"
)
target_link_libraries(test_service_control_ingress PRIVATE Threads::Threads)
add_host_test(service_lifecycle_broker)
target_compile_definitions(test_service_lifecycle_broker PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_lifecycle_broker
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_lifecycle_broker.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_manifest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_transition.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
target_link_libraries(test_service_lifecycle_broker PRIVATE Threads::Threads)
add_host_test(service_publication_directory)
target_compile_definitions(test_service_publication_directory PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_publication_directory
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_directory.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_lifecycle_broker.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_endpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_protocol_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_manifest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_transition.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/channel_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_abi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/versioned_payload.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/handle_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/resource_domain.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/credentials.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
target_link_libraries(test_service_publication_directory PRIVATE Threads::Threads)
if(MSVC)
    target_link_options(test_service_publication_directory PRIVATE "/STACK:8388608")
endif()
add_host_test(service_exit_observer)
target_compile_definitions(test_service_exit_observer PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_exit_observer
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_exit_observer.cpp"
)
target_link_libraries(test_service_exit_observer PRIVATE Threads::Threads)
add_host_test(service_exit_reap_ledger)
target_compile_definitions(test_service_exit_reap_ledger PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_service_exit_reap_ledger
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_exit_reap_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_exit_observer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_lifecycle_broker.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_directory.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_endpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_manifest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_transition.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/channel_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/handle_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/credentials.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/resource_domain.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
target_link_libraries(test_service_exit_reap_ledger PRIVATE Threads::Threads)
if(MSVC)
    target_link_options(test_service_exit_reap_ledger PRIVATE "/STACK:8388608")
endif()
add_host_test(serviced_protocol)
target_sources(
    test_serviced_protocol
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/serviced_protocol.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_abi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/versioned_payload.cpp"
)

# User-mode serviced policy core: fixed-capacity manifest ownership, exact
# instance reconciliation, ordered lifecycle ACKs, restart budgets, dependency
# gating, and bounded command deduplication. Keep the implementation in the C
# language so this target is also an integration gate for the freestanding API.
set(SERVICED_SUPERVISOR_SOURCES
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/serviced/supervisor.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/serviced/supervisor_policy.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/serviced/supervisor_reconcile.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/serviced/supervisor_event.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/serviced/supervisor_command.c"
)
add_host_test(serviced_supervisor)
target_sources(test_serviced_supervisor PRIVATE ${SERVICED_SUPERVISOR_SOURCES})
target_include_directories(
    test_serviced_supervisor PRIVATE "${CMAKE_SOURCE_DIR}/../../userland/native-apps/serviced"
)

# Native service policy engines. These fixed-capacity C cores are kept
# independent of their still-dormant process entrypoints so hostile hosted
# tests can pin identity, cancellation, reply publication, and drain behavior.
set(REGISTRYD_STORE_SOURCES
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/registryd/registry_store.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/registryd/registry_persistence.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/registryd/registry_validate.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/registryd/registry_recovery.c"
)
add_host_test(registryd_store)
target_sources(test_registryd_store PRIVATE ${REGISTRYD_STORE_SOURCES})
target_include_directories(
    test_registryd_store PRIVATE "${CMAKE_SOURCE_DIR}/../../userland/native-apps/registryd"
)
target_link_libraries(test_registryd_store PRIVATE Threads::Threads)

set(EXECD_WORKER_SOURCES
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/execd/worker.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/execd/worker_request.c"
)
add_host_test(execd_worker)
target_sources(test_execd_worker PRIVATE ${EXECD_WORKER_SOURCES})
target_include_directories(
    test_execd_worker PRIVATE "${CMAKE_SOURCE_DIR}/../../userland/native-apps/execd"
)

set(DISPLAYD_ENGINE_SOURCES
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/displayd/display_engine.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/displayd/display_engine_request.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/displayd/display_engine_validate.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/displayd/display_engine_event.c"
)
add_host_test(displayd_engine)
target_sources(test_displayd_engine PRIVATE ${DISPLAYD_ENGINE_SOURCES})
target_include_directories(
    test_displayd_engine PRIVATE "${CMAKE_SOURCE_DIR}/../../userland/native-apps/displayd"
)

set(NETD_SOCKET_ENGINE_SOURCES
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/netd/socket_engine.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/netd/socket_engine_request.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/netd/socket_engine_validate.c"
    "${CMAKE_SOURCE_DIR}/../../userland/native-apps/netd/socket_engine_lifecycle.c"
)
add_host_test(netd_socket_engine)
target_sources(test_netd_socket_engine PRIVATE ${NETD_SOCKET_ENGINE_SOURCES})
target_include_directories(
    test_netd_socket_engine PRIVATE "${CMAKE_SOURCE_DIR}/../../userland/native-apps/netd"
)

# Pure driver classification and exact-generation worker-lifetime contracts.
# They deliberately perform no host MMIO; the threaded lease fixture models
# hostile first-schedule-after-retire and concurrent publication races.
add_host_test(nic_ids)
add_host_test(rtl8125_contract)
add_host_test(wireless_watch)
target_link_libraries(test_wireless_watch PRIVATE Threads::Threads)
add_host_test(pcnet_restart)
target_link_libraries(test_pcnet_restart PRIVATE Threads::Threads)
add_host_test(virtio_net_restart)
target_link_libraries(test_virtio_net_restart PRIVATE Threads::Threads)
add_host_test(virtio_irq_contract)
add_host_test(audio_cursors)

# Exact, effect-free MT7921 preflight validation for the first real-hardware
# target, plus hostile arithmetic coverage for PCI BAR probe responses.
add_host_test(mt7921_contract)
target_sources(
    test_mt7921_contract
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/mt7921_contract.cpp"
)
add_host_test(pci_bar_probe)
add_host_test(pci_endpoint_identity)

# The restart fixture exercises the real stack and TCP TUs, including their
# safe-Rust packet-parser ingress.  Build the no_std parser as an rlib and wrap
# it in the same panic=abort staticlib used by the network fuzzer; a C++ parser
# stand-in here would let the hosted test drift from the production FFI wall.
# These production networking TUs also use GCC/Clang freestanding builtins and
# GNU inline assembly through shared kernel headers, so this whole-source test
# is intentionally registered only on the Unix/Clang host lane.  The portable
# contract-only driver tests above continue to run under MSVC.
if(NOT MSVC)
find_program(DUETOS_HOST_RUSTC_EXECUTABLE rustc REQUIRED)
set(DUETOS_HOST_RUST_DIR "${CMAKE_CURRENT_BINARY_DIR}/host-rust")
set(DUETOS_NET_PARSERS_RLIB
    "${DUETOS_HOST_RUST_DIR}/libduetos_net_parsers.rlib"
)
set(DUETOS_NET_PARSERS_HOST_STATICLIB
    "${DUETOS_HOST_RUST_DIR}/duetos_net_parsers_host${CMAKE_STATIC_LIBRARY_SUFFIX}"
)
set(DUETOS_NET_PARSERS_SOURCE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/src/lib.rs"
)
set(DUETOS_NET_PARSERS_HOST_SHIM
    "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_parsers_fuzz_shim.rs"
)

add_custom_command(
    OUTPUT "${DUETOS_NET_PARSERS_RLIB}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${DUETOS_HOST_RUST_DIR}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=rlib
            --crate-name duetos_net_parsers
            -O
            "${DUETOS_NET_PARSERS_SOURCE}"
            -o "${DUETOS_NET_PARSERS_RLIB}"
    DEPENDS "${DUETOS_NET_PARSERS_SOURCE}"
    COMMENT "Building hosted duetos_net_parsers rlib"
    VERBATIM
)
add_custom_command(
    OUTPUT "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=staticlib
            --extern "duetos_net_parsers=${DUETOS_NET_PARSERS_RLIB}"
            "${DUETOS_NET_PARSERS_HOST_SHIM}"
            -o "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
    DEPENDS
        "${DUETOS_NET_PARSERS_HOST_SHIM}"
        "${DUETOS_NET_PARSERS_RLIB}"
    COMMENT "Building hosted duetos_net_parsers static library"
    VERBATIM
)
add_custom_target(
    duetos_net_parsers_host_rust
    DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)

add_host_test(net_stack_restart)
target_compile_definitions(test_net_stack_restart PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(
    test_net_stack_restart
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    test_net_stack_restart
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_net_stack_restart
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
)
target_sources(
    test_net_stack_restart
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_net_stack_restart duetos_net_parsers_host_rust)
target_link_libraries(
    test_net_stack_restart
    PRIVATE
        Threads::Threads
        "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
set_property(
    TARGET test_net_stack_restart
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)

add_host_test(net_protocol_state_smp)
target_compile_definitions(test_net_protocol_state_smp PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(
    test_net_protocol_state_smp
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    test_net_protocol_state_smp
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_net_protocol_state_smp
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
)
target_sources(
    test_net_protocol_state_smp
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_net_protocol_state_smp duetos_net_parsers_host_rust)
target_link_libraries(
    test_net_protocol_state_smp
    PRIVATE
        Threads::Threads
        "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
set_property(
    TARGET test_net_protocol_state_smp
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)

# fuzz_net_flow has to start every input from the same state (see the test).
# The harness and the stack are built as tests/fuzz/Makefile builds them, with edge
# counters where the compiler has them; the driver itself is not counted.
set(_net_flow_fuzz_dir "${CMAKE_SOURCE_DIR}/../fuzz")
add_library(fuzz_net_flow_objects OBJECT
    "${_net_flow_fuzz_dir}/fuzz_net_flow.cpp"
    "${_net_flow_fuzz_dir}/host_shim/netflow/stack_forget.cpp" # includes kernel/net/stack.cpp
    "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6_wire.cpp"
    "${_net_flow_fuzz_dir}/host_shim/net_stubs.cpp"
    "${_net_flow_fuzz_dir}/host_shim/fs_stubs.cpp"
)
target_include_directories(fuzz_net_flow_objects BEFORE PRIVATE
    "${_net_flow_fuzz_dir}/host_shim/netflow" "${_net_flow_fuzz_dir}/host_shim")
target_include_directories(fuzz_net_flow_objects PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include")
target_compile_definitions(fuzz_net_flow_objects PRIVATE
    DUETOS_HOST_TEST=1 DUETOS_NET_STUBS_EXTERNAL_SCHED DUETOS_ENABLE_IPV6_WIRE_HOOK)
target_compile_options(fuzz_net_flow_objects PRIVATE
    -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-variable -Wno-unused-parameter
    -Wno-unused-but-set-variable)
add_executable(test_fuzz_net_flow_order test_fuzz_net_flow_order.cpp)
target_link_libraries(test_fuzz_net_flow_order PRIVATE host_test_helper)
target_include_directories(test_fuzz_net_flow_order BEFORE PRIVATE "${_net_flow_fuzz_dir}/host_shim")
set(_net_flow_seed_dir "${CMAKE_CURRENT_BINARY_DIR}/net_flow_seeds")
add_test(NAME fuzz_net_flow_order COMMAND test_fuzz_net_flow_order "${_net_flow_seed_dir}")
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(fuzz_net_flow_objects PRIVATE -fsanitize-coverage=inline-8bit-counters,pc-table)
    target_compile_definitions(test_fuzz_net_flow_order PRIVATE DUETOS_ORDER_COUNTS_EDGES)
endif()
add_dependencies(test_fuzz_net_flow_order duetos_net_parsers_host_rust)
target_link_libraries(test_fuzz_net_flow_order PRIVATE
    fuzz_net_flow_objects "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
add_custom_command(
    TARGET test_fuzz_net_flow_order POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E rm -rf "${_net_flow_seed_dir}"
    COMMAND Python3::Interpreter -B "${_net_flow_fuzz_dir}/seeds/gen_net_flow_seeds.py" "${_net_flow_seed_dir}"
    VERBATIM
)
set_property(TARGET test_fuzz_net_flow_order APPEND PROPERTY LINK_DEPENDS
    "${DUETOS_NET_PARSERS_HOST_STATICLIB}" "${_net_flow_fuzz_dir}/seeds/gen_net_flow_seeds.py"
    "${_net_flow_fuzz_dir}/seeds/_seeds.py")
set_property(TEST fuzz_net_flow_order PROPERTY TIMEOUT 300)

# Hosted NTFS + ext4 read-path hardening test: builds the real no_std
# duetos_ntfs and duetos_ext4 Rust crates into a combined panic=abort
# staticlib and links them with kernel/fs/{ntfs,ext4}.cpp under ASan+UBSan.
set(DUETOS_NTFS_RLIB
    "${DUETOS_HOST_RUST_DIR}/libduetos_ntfs.rlib"
)
set(DUETOS_EXT4_RLIB
    "${DUETOS_HOST_RUST_DIR}/libduetos_ext4.rlib"
)
set(DUETOS_FS_NTFS_EXT4_HOST_STATICLIB
    "${DUETOS_HOST_RUST_DIR}/duetos_fs_ntfs_ext4_host${CMAKE_STATIC_LIBRARY_SUFFIX}"
)
set(DUETOS_NTFS_SOURCE
    "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs_rust/src/lib.rs"
)
set(DUETOS_EXT4_SOURCE
    "${CMAKE_SOURCE_DIR}/../../kernel/fs/ext4_rust/src/lib.rs"
)
set(DUETOS_FS_NTFS_EXT4_HOST_SHIM
    "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_ntfs_ext4_host_shim.rs"
)

add_custom_command(
    OUTPUT "${DUETOS_NTFS_RLIB}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${DUETOS_HOST_RUST_DIR}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=rlib
            --crate-name duetos_ntfs
            -O
            "${DUETOS_NTFS_SOURCE}"
            -o "${DUETOS_NTFS_RLIB}"
    DEPENDS "${DUETOS_NTFS_SOURCE}"
    COMMENT "Building hosted duetos_ntfs rlib"
    VERBATIM
)
add_custom_command(
    OUTPUT "${DUETOS_EXT4_RLIB}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${DUETOS_HOST_RUST_DIR}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=rlib
            --crate-name duetos_ext4
            -O
            "${DUETOS_EXT4_SOURCE}"
            -o "${DUETOS_EXT4_RLIB}"
    DEPENDS "${DUETOS_EXT4_SOURCE}"
    COMMENT "Building hosted duetos_ext4 rlib"
    VERBATIM
)
add_custom_command(
    OUTPUT "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=staticlib
            --extern "duetos_ntfs=${DUETOS_NTFS_RLIB}"
            --extern "duetos_ext4=${DUETOS_EXT4_RLIB}"
            "${DUETOS_FS_NTFS_EXT4_HOST_SHIM}"
            -o "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
    DEPENDS
        "${DUETOS_FS_NTFS_EXT4_HOST_SHIM}"
        "${DUETOS_NTFS_RLIB}"
        "${DUETOS_EXT4_RLIB}"
    COMMENT "Building hosted duetos_ntfs + duetos_ext4 static library"
    VERBATIM
)
add_custom_target(
    duetos_fs_ntfs_ext4_host_rust
    DEPENDS "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
)

add_host_test(ntfs_ext4_hardening)
target_compile_definitions(test_ntfs_ext4_hardening PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(
    test_ntfs_ext4_hardening
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    test_ntfs_ext4_hardening
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_ntfs_ext4_hardening
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs_rust/include"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/ext4_rust/include"
)
target_sources(
    test_ntfs_ext4_hardening
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/ext4.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_ntfs_ext4_hardening duetos_fs_ntfs_ext4_host_rust)
target_link_libraries(
    test_ntfs_ext4_hardening
    PRIVATE
        "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
)
set_property(
    TARGET test_ntfs_ext4_hardening
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
)

# Hosted exFAT multi-sector dirent set + multi-cluster root directory test:
# builds the real no_std duetos_exfat Rust crate into a panic=abort staticlib
# and links it with kernel/fs/exfat.cpp under ASan+UBSan.
set(DUETOS_EXFAT_RLIB
    "${DUETOS_HOST_RUST_DIR}/libduetos_exfat.rlib"
)
set(DUETOS_EXFAT_HOST_STATICLIB
    "${DUETOS_HOST_RUST_DIR}/duetos_exfat_host${CMAKE_STATIC_LIBRARY_SUFFIX}"
)
set(DUETOS_EXFAT_SOURCE
    "${CMAKE_SOURCE_DIR}/../../kernel/fs/exfat_rust/src/lib.rs"
)
set(DUETOS_EXFAT_HOST_SHIM
    "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/exfat_fuzz_shim.rs"
)

add_custom_command(
    OUTPUT "${DUETOS_EXFAT_RLIB}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${DUETOS_HOST_RUST_DIR}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=rlib
            --crate-name duetos_exfat
            -O
            "${DUETOS_EXFAT_SOURCE}"
            -o "${DUETOS_EXFAT_RLIB}"
    DEPENDS "${DUETOS_EXFAT_SOURCE}"
    COMMENT "Building hosted duetos_exfat rlib"
    VERBATIM
)
add_custom_command(
    OUTPUT "${DUETOS_EXFAT_HOST_STATICLIB}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=staticlib
            --extern "duetos_exfat=${DUETOS_EXFAT_RLIB}"
            "${DUETOS_EXFAT_HOST_SHIM}"
            -o "${DUETOS_EXFAT_HOST_STATICLIB}"
    DEPENDS
        "${DUETOS_EXFAT_HOST_SHIM}"
        "${DUETOS_EXFAT_RLIB}"
    COMMENT "Building hosted duetos_exfat static library"
    VERBATIM
)
add_custom_target(
    duetos_exfat_host_rust
    DEPENDS "${DUETOS_EXFAT_HOST_STATICLIB}"
)

add_host_test(exfat_multisector)
target_compile_definitions(test_exfat_multisector PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_exfat_multisector
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/exfat.cpp"
)
add_dependencies(test_exfat_multisector duetos_exfat_host_rust)
target_link_libraries(
    test_exfat_multisector
    PRIVATE
        "${DUETOS_EXFAT_HOST_STATICLIB}"
)
set_property(
    TARGET test_exfat_multisector
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_EXFAT_HOST_STATICLIB}"
)

# Hosted exFAT subdirectory recursion, path-based mkdir/create/append/truncate,
# and multi-cluster / NoFatChain subdirectory growth test under ASan+UBSan.
add_host_test(exfat_subdirs)
target_compile_definitions(test_exfat_subdirs PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_exfat_subdirs
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/exfat.cpp"
)
add_dependencies(test_exfat_subdirs duetos_exfat_host_rust)
target_link_libraries(
    test_exfat_subdirs
    PRIVATE
        "${DUETOS_EXFAT_HOST_STATICLIB}"
)
set_property(
    TARGET test_exfat_subdirs
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_EXFAT_HOST_STATICLIB}"
)

# Hosted RFC 6265bis cookie security (PSL eTLD+1, __Secure-/__Host-, SameSite),
# RFC 9110 HTTP/1.1 chunked trailers, and drsh_desktop ResizeAck tests.
add_host_test(net_cookies_http_wave9)
target_compile_definitions(test_net_cookies_http_wave9 PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(
    test_net_cookies_http_wave9
    PRIVATE
        -Wno-unused-parameter
)
target_include_directories(
    test_net_cookies_http_wave9
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_sources(
    test_net_cookies_http_wave9
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/cookies.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_desktop.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
)

add_host_test(tcp_ecn_acceptability)
target_compile_definitions(test_tcp_ecn_acceptability PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(
    test_tcp_ecn_acceptability
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    test_tcp_ecn_acceptability
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_tcp_ecn_acceptability
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
)
target_sources(
    test_tcp_ecn_acceptability
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_tcp_ecn_acceptability duetos_net_parsers_host_rust)
target_link_libraries(
    test_tcp_ecn_acceptability
    PRIVATE
        Threads::Threads
        "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
set_property(
    TARGET test_tcp_ecn_acceptability
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)

# Hosted network / TLS / firewall / HTTP / cookies / wireless security
# regression suite: combines duetos_net_parsers + duetos_tls +
# duetos_wifi80211 into a single panic=abort staticlib (one panic handler)
# and links the real kernel network/TLS/wireless/crypto TUs under ASan+UBSan.
set(DUETOS_TLS_RLIB
    "${DUETOS_HOST_RUST_DIR}/libduetos_tls.rlib"
)
set(DUETOS_WIFI80211_RLIB
    "${DUETOS_HOST_RUST_DIR}/libduetos_wifi80211.rlib"
)
set(DUETOS_NET_SECURITY_HOST_SHIM
    "${DUETOS_HOST_RUST_DIR}/net_security_host_shim.rs"
)
set(DUETOS_NET_SECURITY_HOST_STATICLIB
    "${DUETOS_HOST_RUST_DIR}/duetos_net_security_host${CMAKE_STATIC_LIBRARY_SUFFIX}"
)
set(DUETOS_TLS_SOURCE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_rust/src/lib.rs"
)
set(DUETOS_WIFI80211_SOURCE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/wifi80211_rust/src/lib.rs"
)

file(MAKE_DIRECTORY "${DUETOS_HOST_RUST_DIR}")
file(WRITE "${DUETOS_NET_SECURITY_HOST_SHIM}"
"#![no_std]\n#![crate_type = \"staticlib\"]\nuse core::panic::PanicInfo;\nextern \"C\" { fn abort() -> !; }\n#[panic_handler]\nfn host_panic(_info: &PanicInfo) -> ! { unsafe { abort() } }\npub use duetos_net_parsers::*;\npub use duetos_tls::*;\npub use duetos_wifi80211::*;\n"
)

add_custom_command(
    OUTPUT "${DUETOS_TLS_RLIB}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${DUETOS_HOST_RUST_DIR}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=rlib
            --crate-name duetos_tls
            -O
            "${DUETOS_TLS_SOURCE}"
            -o "${DUETOS_TLS_RLIB}"
    DEPENDS "${DUETOS_TLS_SOURCE}"
    COMMENT "Building hosted duetos_tls rlib"
    VERBATIM
)
add_custom_command(
    OUTPUT "${DUETOS_WIFI80211_RLIB}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${DUETOS_HOST_RUST_DIR}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=rlib
            --crate-name duetos_wifi80211
            -O
            "${DUETOS_WIFI80211_SOURCE}"
            -o "${DUETOS_WIFI80211_RLIB}"
    DEPENDS "${DUETOS_WIFI80211_SOURCE}"
    COMMENT "Building hosted duetos_wifi80211 rlib"
    VERBATIM
)
add_custom_command(
    OUTPUT "${DUETOS_NET_SECURITY_HOST_STATICLIB}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=staticlib
            --extern "duetos_net_parsers=${DUETOS_NET_PARSERS_RLIB}"
            --extern "duetos_tls=${DUETOS_TLS_RLIB}"
            --extern "duetos_wifi80211=${DUETOS_WIFI80211_RLIB}"
            "${DUETOS_NET_SECURITY_HOST_SHIM}"
            -o "${DUETOS_NET_SECURITY_HOST_STATICLIB}"
    DEPENDS
        "${DUETOS_NET_SECURITY_HOST_SHIM}"
        "${DUETOS_NET_PARSERS_RLIB}"
        "${DUETOS_TLS_RLIB}"
        "${DUETOS_WIFI80211_RLIB}"
    COMMENT "Building hosted net+tls+wifi80211 security static library"
    VERBATIM
)
add_custom_target(
    duetos_net_security_host_rust
    DEPENDS "${DUETOS_NET_SECURITY_HOST_STATICLIB}"
)

add_host_test(net_security_hardening)
target_compile_definitions(test_net_security_hardening PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(
    test_net_security_hardening
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    test_net_security_hardening
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_net_security_hardening
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_rust/include"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wifi80211_rust/include"
)
target_sources(
    test_net_security_hardening
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/cookies.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls13.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/beacon.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/ccmp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/eapol.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/fourway.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/gcmp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/mlme.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wdev.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wpa3_sae.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wnetif.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/test/fake_ap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_ccm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_keywrap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/prf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_net_security_hardening duetos_net_security_host_rust)
target_link_libraries(
    test_net_security_hardening
    PRIVATE
        Threads::Threads
        "${DUETOS_NET_SECURITY_HOST_STATICLIB}"
)
set_property(
    TARGET test_net_security_hardening
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_SECURITY_HOST_STATICLIB}"
)

# ---------------------------------------------------------------------------
# Wave 5: TLS 1.3 (RFC 8446) client + TlsSocket negotiation / TLS 1.2 fallback.
# Real kernel TLS + crypto + EC TUs under ASan+UBSan, linked against the
# `duetos_tls` Rust staticlib (the hosted shim supplies the panic handler).
# RFC 8448 known answers, a byte-exact replay of the RFC's server flight, a
# synthetic TLS 1.3 server loopback (RSA-PSS + ECDSA-P256), TLS 1.2 fallback,
# RFC 8446 section 4.1.3 downgrade sentinel and hostile-input negatives.
# Must stay inside the `if(NOT MSVC)` block (Unix/Clang lane) next to the
# other whole-source network tests; reuses DUETOS_TLS_RLIB from above.
# ---------------------------------------------------------------------------
set(DUETOS_TLS13_HOST_SHIM "${DUETOS_HOST_RUST_DIR}/tls13_host_shim.rs")
set(DUETOS_TLS13_HOST_STATICLIB
    "${DUETOS_HOST_RUST_DIR}/duetos_tls13_host${CMAKE_STATIC_LIBRARY_SUFFIX}"
)
file(WRITE "${DUETOS_TLS13_HOST_SHIM}"
"#![no_std]\n#![crate_type = \"staticlib\"]\nuse core::panic::PanicInfo;\nextern \"C\" { fn abort() -> !; }\n#[panic_handler]\nfn host_panic(_info: &PanicInfo) -> ! { unsafe { abort() } }\npub use duetos_tls::*;\n"
)
add_custom_command(
    OUTPUT "${DUETOS_TLS13_HOST_STATICLIB}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}"
            --edition=2021
            -C panic=abort
            --crate-type=staticlib
            --extern "duetos_tls=${DUETOS_TLS_RLIB}"
            "${DUETOS_TLS13_HOST_SHIM}"
            -o "${DUETOS_TLS13_HOST_STATICLIB}"
    DEPENDS "${DUETOS_TLS13_HOST_SHIM}" "${DUETOS_TLS_RLIB}"
    COMMENT "Building hosted duetos_tls (TLS 1.3) static library"
    VERBATIM
)
add_custom_target(duetos_tls13_host_rust DEPENDS "${DUETOS_TLS13_HOST_STATICLIB}")

# The two legacy AES TUs predate -Wconversion/-Wsign-conversion; relax just them.
set_source_files_properties(
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
    PROPERTIES COMPILE_OPTIONS "-Wno-conversion;-Wno-sign-conversion"
)

add_host_test(tls13)
target_compile_definitions(test_tls13 PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(
    test_tls13
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_tls13
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_rust/include"
)
target_sources(
    test_tls13
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls13.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
)
add_dependencies(test_tls13 duetos_tls13_host_rust)
target_link_libraries(
    test_tls13
    PRIVATE
        "${DUETOS_TLS13_HOST_STATICLIB}"
)
set_property(
    TARGET test_tls13
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_TLS13_HOST_STATICLIB}"
)

# ---------------------------------------------------------------------------
# L13b-quic-caller: RFC 9250 DNS-over-QUIC (QUIC v1 Handshake + 1-RTT packet
# protection, TLS 1.3 QUIC CRYPTO-frame handshake, real X.509 verification,
# loopback + adversarial security negatives, and resolver policy precedence).
# ---------------------------------------------------------------------------
add_host_test(net_doq)
target_compile_definitions(test_net_doq PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(test_net_doq PRIVATE -Wno-comment)
target_include_directories(
    test_net_doq
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_rust/include"
)
target_sources(
    test_net_doq
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/doq.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/quic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/doh.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/mdns.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/name_resolver.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/x509_verify.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls13.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/datetime.cpp"
)
add_dependencies(test_net_doq duetos_tls13_host_rust)
target_link_libraries(
    test_net_doq
    PRIVATE
        "${DUETOS_TLS13_HOST_STATICLIB}"
)
set_property(
    TARGET test_net_doq
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_TLS13_HOST_STATICLIB}"
)
# L13b DoQ + TLS 1.3 crypto suite runs ~90s under ASan+UBSan and can exceed
# 120s under TSan contention on CI runners (schedule early, match tls_revocation).
set_tests_properties(net_doq PROPERTIES TIMEOUT 300 COST 100)

# ---------------------------------------------------------------------------
# Wave 6: Compressed EC point decompression (0x02/0x03 P-256 & P-384) +
# TLS 1.2 ECDHE (0xC02B ECDHE-ECDSA & 0xC02F ECDHE-RSA over X25519) +
# Rust ServerKeyExchange parser & loopback/security rejection tests.
# ---------------------------------------------------------------------------
add_host_test(tls12_ecdhe)
target_compile_definitions(test_tls12_ecdhe PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(
    test_tls12_ecdhe
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_tls12_ecdhe
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_rust/include"
)
target_sources(
    test_tls12_ecdhe
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls13.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
)
add_dependencies(test_tls12_ecdhe duetos_tls13_host_rust)
target_link_libraries(
    test_tls12_ecdhe
    PRIVATE
        "${DUETOS_TLS13_HOST_STATICLIB}"
)
set_property(
    TARGET test_tls12_ecdhe
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_TLS13_HOST_STATICLIB}"
)

# Wave 12: P-521 ECDSA, X.509 directoryName/EKU/NameConstraints, CRL & OCSP
# revocation, TLS 1.3 mTLS + stapled OCSP + PSK/0-RTT key schedule, and CT hygiene.
add_host_test(crypto_tls_wave12)
target_compile_definitions(test_crypto_tls_wave12 PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(
    test_crypto_tls_wave12
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_rust/include"
)
target_sources(
    test_crypto_tls_wave12
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/x509_verify.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls13.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_keywrap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/datetime.cpp"
)
add_dependencies(test_crypto_tls_wave12 duetos_tls13_host_rust)
target_link_libraries(
    test_crypto_tls_wave12
    PRIVATE
        "${DUETOS_TLS13_HOST_STATICLIB}"
)
set_property(
    TARGET test_crypto_tls_wave12
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_TLS13_HOST_STATICLIB}"
)

# Phase 3 Track 2: DNS compression-loop/spoofing, DHCP/NTP/ICMP(v6)/HTTP
# smuggling, NIC DMA ring contracts (RTL8125/iwlwifi), BT HID reassembly,
# and EAPOL parser hardening under ASan+UBSan.
add_host_test(net_dns_nic_hardening)
target_compile_definitions(
    test_net_dns_nic_hardening
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_FIX_JOURNAL_OFF=1
)
target_compile_options(
    test_net_dns_nic_hardening
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    test_net_dns_nic_hardening
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_net_dns_nic_hardening
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
)
target_sources(
    test_net_dns_nic_hardening
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid_report_desc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/eapol.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/iwlwifi_rings.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_net_dns_nic_hardening duetos_net_parsers_host_rust)
target_link_libraries(
    test_net_dns_nic_hardening
    PRIVATE
        Threads::Threads
        "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
set_property(
    TARGET test_net_dns_nic_hardening
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)

# Host exploit-regression + broker/boundary fuzzing suite: compiles the shared
# kernel/security/exploit_regression.cpp with real GUI broker/policy/queue/send,
# IPC endpoint/handle/KObject, ME/PSP guard, and Rust-backed net/firewall/cookies/HTTP
# TUs under ASan+UBSan. Network TUs sit in a static helper library using host_shim.
add_library(
    duetos_host_exploit_net STATIC
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/cookies.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
)
target_compile_definitions(duetos_host_exploit_net PRIVATE DUETOS_HOST_TEST=1 DUETOS_KLOG_COMPILE_FLOOR=1)
target_compile_options(
    duetos_host_exploit_net
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    duetos_host_exploit_net
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
)
add_dependencies(duetos_host_exploit_net duetos_net_parsers_host_rust)
target_link_libraries(
    duetos_host_exploit_net
    PUBLIC
        Threads::Threads
        "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)

add_host_test(exploit_regression_suite)
target_compile_definitions(test_exploit_regression_suite PRIVATE DUETOS_HOST_TEST=1 DUETOS_KLOG_COMPILE_FLOOR=1)
target_include_directories(
    test_exploit_regression_suite
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
)
target_sources(
    test_exploit_regression_suite
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/exploit_regression.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/me_psp_guard.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_broker_protocol.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_message_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_message_queue.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_send_transaction.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_send_service.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/syscall/service_endpoint_ingress.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_protocol_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_endpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/channel_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kmessage_port.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_abi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/versioned_payload.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/object_transfer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/handle_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/named_pipes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/pipe_pool.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/credentials.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/resource_domain.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
)
target_link_libraries(
    test_exploit_regression_suite
    PRIVATE
        duetos_host_exploit_net
        "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
        Threads::Threads
)
set_property(
    TARGET test_exploit_regression_suite
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
# ---------------------------------------------------------------------------
# TLS certificate revocation: OCSP stapling (TLS 1.2 CertificateStatus + 1.3
# status_request), online OCSP GET/POST with nonce, CRL fallback, must-staple
# hard fail, the bounded response cache and the generated NSS root store.
# kernel/util/datetime.cpp needs the real util/result.h (the fuzz shim's Result
# lacks Err's source location), so it builds in its own object library without
# the host_shim include path; tls_revocation_kernel_stubs.cpp supplies Panic.
# ---------------------------------------------------------------------------
add_library(tls_revocation_kernel_objs OBJECT
    "${CMAKE_SOURCE_DIR}/../../kernel/util/datetime.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/tls_revocation_kernel_stubs.cpp"
)
target_include_directories(tls_revocation_kernel_objs PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")
target_compile_definitions(tls_revocation_kernel_objs PRIVATE DUETOS_HOST_TEST=1)
add_host_test(tls_revocation)
target_compile_definitions(test_tls_revocation PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(test_tls_revocation BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
target_include_directories(test_tls_revocation PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_rust/include")
target_sources(
    test_tls_revocation
    PRIVATE
        $<TARGET_OBJECTS:tls_revocation_kernel_objs>
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_revocation.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/x509_verify.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls13.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
)
add_dependencies(test_tls_revocation duetos_tls13_host_rust)
target_link_libraries(test_tls_revocation PRIVATE "${DUETOS_TLS13_HOST_STATICLIB}")
set_property(TARGET test_tls_revocation APPEND PROPERTY LINK_DEPENDS "${DUETOS_TLS13_HOST_STATICLIB}")
# The OCSP/CRL mutation sweeps run thousands of full ECDSA P-256 verifies
# (software bigint, ~85 ms each under ASan even at -O2) on the response side;
# unoptimised ASan takes far longer, so optimise this target's TUs (sanitizers
# stay on). The fixed leaf-vs-issuer check is memoised inside the sweep shards
# only (SetHostTestLeafSignatureMemo), once real per shard.
target_compile_options(test_tls_revocation PRIVATE -Wno-comment -O2)
# add_host_test(tls_revocation) above runs the core (non-sweep) cases. The
# mutation sweeps are separate ctest entries (one process each) so they run in
# parallel and no single entry nears the CI job budget. COST starts them first.
# No PASS_REGULAR_EXPRESSION: it would make ctest ignore the exit code.
set(_tlsrev_shards
    sweep_good_trunc sweep_good_flip_signed sweep_good_flip_certs sweep_good_random
    sweep_revoked_trunc sweep_revoked_flip_signed sweep_revoked_flip_certs sweep_revoked_random
    crl_trunc crl_flip)
set(_tlsrev_tests)
foreach(_s IN LISTS _tlsrev_shards)
    add_test(NAME tls_revocation_${_s} COMMAND test_tls_revocation ${_s})
    list(APPEND _tlsrev_tests tls_revocation_${_s})
endforeach()
set_tests_properties(tls_revocation ${_tlsrev_tests} PROPERTIES TIMEOUT 300 COST 100)

# The kernel's fetcher for revocation data: how it looks a host name up, and that Stop ends it.
add_host_test(tls_revocation_fetch)
target_compile_definitions(test_tls_revocation_fetch PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(test_tls_revocation_fetch BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
target_sources(
    test_tls_revocation_fetch
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_revocation_net.cpp"
)

# Guard: the shard list above must equal k_shards in test_tls_revocation.cpp
# (binary's `list` argument), so a shard added on one side only fails here
# instead of being silently unrun or an unknown-case error.
add_test(NAME tls_revocation_shard_list
         COMMAND ${CMAKE_COMMAND} -DEXE=$<TARGET_FILE:test_tls_revocation> "-DEXPECTED=${_tlsrev_shards}"
                 -P "${CMAKE_CURRENT_SOURCE_DIR}/check_tls_revocation_shards.cmake")
endif()

add_host_test(gui_broker_protocol)
target_sources(
    test_gui_broker_protocol
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_broker_protocol.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_message_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_abi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/versioned_payload.cpp"
)
target_link_libraries(test_gui_broker_protocol PRIVATE Threads::Threads)
# Phase A dynamic fix-discovery: decision logic is a freestanding header
# (syscall/inferred_gap_decide.h), so the test needs no kernel TU.
add_host_test(inferred_gap)
# HPET tick->ns scaling is a freestanding header (time/hpet_scale.h),
# so this needs no kernel TU. Pins the u64-overflow-at-5.12h fix.
add_host_test(hpet_scale)
add_host_test(realtime_floor)
add_host_test(thunk_retirement_policy)
add_host_test(pe_unwind_bounds)
# Demand-grown ring-3 stacks: the reservation planner and the #PF
# classifier are both freestanding (proc/user_stack.h), so the decision
# that gates committing memory for an untrusted PE is pinned here
# rather than only observed in a boot log.
add_host_test(user_stack)
# Phase B dynamic fix-discovery: config-proposal decision is freestanding
# (env/config_proposal_decide.h), no kernel TU.
add_host_test(config_proposal)
add_host_test(string)
add_host_test(cvt)
add_host_test(text_hash)
add_host_test(d3dcompiler)
# GDI region geometry: freestanding header (userland/libs/gdi32/gdi32_region.h),
# included by relative path — no extra target_sources needed.
add_host_test(gdi32_region)
# Exact region combine ops (intersect/subtract/union/xor) from the same
# freestanding header.
add_host_test(gdi32_region_combine)
# ROP2 raster-op math (kernel/subsystems/win32/gdi_surface_math.h Rop2Apply).
add_host_test(gdi32_rop2)
# RT_BITMAP packed-DIB decode (userland/libs/common/pe_resources.h).
add_host_test(pe_bitmap_decode)
if(NOT MSVC)
    target_compile_options(test_pe_bitmap_decode PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
# kernel32 console screen-buffer mirror VT tracker: freestanding header
# (userland/libs/kernel32/kernel32_console_vt.h), no kernel TU.
add_host_test(kernel32_console_vt)
# kernel32 cooked-byte -> KEY_EVENT stroke translation core: freestanding
# header (userland/libs/kernel32/kernel32_console_input.h), no kernel TU.
add_host_test(kernel32_console_input)
# Counting / chunk-sizing helpers behind the SYS_STDIN_PEEK wiring, from
# the same freestanding header.
add_host_test(kernel32_console_peek)
# SYS_GAMEPAD_STATE wire ABI: pins the kernel struct
# (kernel/subsystems/win32/input_syscall.h) field-for-field against its
# userland twin (userland/libs/xinput1_4/xinput_wire.h), which nothing
# else can do - they are built by different compilers.
add_host_test(xinput_wire)
target_include_directories(test_xinput_wire PRIVATE "${CMAKE_SOURCE_DIR}/../../userland/libs/xinput1_4")
# HID gamepad driver: links the real kernel TU through the hosted seam.
add_host_test(hid_gamepad)
target_compile_definitions(test_hid_gamepad PRIVATE DUETOS_HOSTED_TEST=1)
target_sources(test_hid_gamepad PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_gamepad.cpp")
# Wave 5: Gamepad rumble (SYS_GAMEPAD_RUMBLE 234): hid_gamepad.cpp encoder/sink
# table via the hosted seam + duet_xinput.h set_state/enable_ex +
# dinput8_gamepad.h FFB engine.
add_host_test(hid_rumble_ffb)
target_compile_definitions(test_hid_rumble_ffb PRIVATE DUETOS_HOSTED_TEST=1)
target_sources(test_hid_rumble_ffb PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_gamepad.cpp")
# Composite-HID descriptor parse: a device whose non-boot interface precedes
# its boot keyboard must bind both. Links the real parser TU.
add_host_test(xhci_hid_composite)
target_compile_definitions(test_xhci_hid_composite PRIVATE DUETOS_HOSTED_TEST=1)
target_sources(test_xhci_hid_composite PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_descparse.cpp")
# GDI path scanline interior fill: freestanding header
# (userland/libs/gdi32/gdi32_fill.h). Pins ALTERNATE (even-odd) against
# WINDING (nonzero) on a self-intersecting star, where they genuinely differ.
add_host_test(gdi32_fill)
# Off-screen GDI surface arithmetic: freestanding header
# (kernel/subsystems/win32/gdi_surface_math.h). Pins the guest-controlled
# allocation math (32-bit pixel-count wrap, DIB DWORD row padding,
# INT32_MIN biHeight) and the two-surface blit clip.
add_host_test(gdi_surface)
# i386 kernel32 companion path / seek-resolution core: freestanding
# header (userland/libs/kernel32_32/kernel32_32_paths.h), no kernel TU.
add_host_test(kernel32_32_paths)
# i386 kernel32 companion QueryPerformanceCounter epoch extension:
# freestanding header (kernel32_32_qpc.h). The 32-bit syscall return
# path truncates SYS_NOW_NS, so the wrap fixup is load-bearing.
add_host_test(kernel32_32_time)
# i386 kernel32 companion code-page / collation core: freestanding
# header (kernel32_32_nls.h), no kernel TU.
add_host_test(kernel32_32_nls)
# i386 PE32 surface ABI contracts (gdi32_32_dib.h, duet32_gdi_abi.h,
# msvcrt_32_stdio.h): struct sizes, handle tags, DIB math, stdio seek/path.
add_host_test(pe32_surface_abi)
# i386 PE32 gdi32_32 parity helpers (userland/libs/common/duet_gdi32_32_helpers.h):
# Win32 x86 struct layouts, Arc discretization, GetPixel BGRA->COLORREF,
# SetTextAlign/SetMapMode, GetObjectA/W metadata table, and RectRgn pool.
add_host_test(gdi32_32_parity)
# SMBIOS Type 17 (Memory Device) field decode: freestanding header
# (kernel/arch/x86_64/smbios_decode.h), no kernel TU. Covers the Size
# encoding's KB-vs-MB unit bit and Extended-Size escape, which a boot on
# any single machine only exercises one branch of.
add_host_test(smbios_type17)
# Telemetry percentage math: freestanding header
# (kernel/diag/telemetry_math.h), no kernel TU. Pins the summed-delta
# aggregate against the mean-of-percentages formula they get confused
# with, plus the torn-read clamps.
add_host_test(telemetry_cpu)
# CPU sensor decode: freestanding header
# (kernel/arch/x86_64/cpu_sensor_math.h), no kernel TU. The reads
# themselves are unverifiable off the target (QEMU models neither the
# AMD SMN aperture nor the Zen P-state MSRs), so the decode half is
# pinned here against synthetic register values instead.
add_host_test(cpu_sensor_math)
# Security-exception identity + boot-token parsing: freestanding header
# (kernel/security/exception_id.h), no kernel TU. This decides WHICH
# image an operator vouched for, so the lenient-direction failures
# (short digest accepted, key prefix mis-matched) are the ones worth
# pinning here rather than by booting.
add_host_test(exception_id)
# Image Guard boot-time pre-authorisation allowlist & parser: freestanding
# header (kernel/security/guard_preauth.h), exercising the exact parser
# used by kernel/security/guard.cpp.
add_host_test(image_guard_preauth)
# Firewall exception spec grammar: freestanding header
# (kernel/net/fw_exception.h), no kernel TU. Fail-closed parser — the
# rejection cases are the load-bearing half.
add_host_test(fw_exception)
add_host_test(damage_rect)
# Banded damage / forced-invalidation fold: freestanding constexpr state
# on DamageBandSet in kernel/drivers/video/framebuffer.h — no kernel TU.
add_host_test(damage_bands)
# Intel 2D BLT surface/rectangle gate and packet encoding are pure; the
# actual MMIO submitter remains gated to real Intel silicon.
add_host_test(intel_blt)
add_host_test(render_stats)
target_sources(test_render_stats PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/render_stats.cpp"
)

# ECDSA P-256/P-384 verify — compiles the real kernel crypto TUs and
# runs their EcSelfTest natively (replaces the ~200 s under-TCG boot
# copy; that stays gated behind `selftests=full`).
add_host_test(ec)
target_sources(test_ec PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
)

# X.509 chain verify (HTTPS trust path) — the heaviest boot crypto
# self-test (RSA-4096 + ECDSA + 8 real roots). Hosted native, gating
# every PR; the in-kernel copy stays behind `selftests=full`.
add_host_test(x509_verify)
target_sources(test_x509_verify PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/x509_verify.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/datetime.cpp"
)
# x509_verify.cpp documents the OpenSSL fixture-generation commands in
# `//` comments with trailing `\` shell continuations, which trips the
# host build's stricter -Wcomment (the kernel build doesn't enable it).
# These are intentional command documentation, not a code defect, so
# suppress -Wcomment for this target rather than reflow security-critical
# crypto source.
if(NOT MSVC)
    target_compile_options(test_x509_verify PRIVATE -Wno-comment)
endif()

# FIPS 180-4 SHA-512 + X.509 sha512WithRSAEncryption / ecdsa-with-SHA512 /
# RSASSA-PSS SHA-384 & SHA-512 verification (OpenSSL-verified fixtures +
# inner/outer sigAlg equality and weak-key negatives).
add_host_test(sha512_x509)
target_sources(test_sha512_x509 PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/x509_verify.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/datetime.cpp"
)
if(NOT MSVC)
    target_compile_options(test_sha512_x509 PRIVATE -Wno-comment)
endif()

# RFC 8032 PureEd25519 verification + X.509 id-Ed25519 (1.3.101.112) chain
# verification (RFC 8410 absent-param enforcement + malleability rejections).
add_host_test(ed25519_x509)
target_sources(test_ed25519_x509 PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/x509_verify.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/datetime.cpp"
)
if(NOT MSVC)
    target_compile_options(test_ed25519_x509 PRIVATE -Wno-comment)
endif()

# X25519 (Curve25519 ECDH) — the TLS 1.3 key-exchange primitive. RFC 7748
# §5.2 + §6.1 vectors. Pure field arithmetic, no kernel deps.
add_host_test(x25519)
target_sources(test_x25519 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp")
if(NOT MSVC)
    target_compile_options(test_x25519 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# RSASSA-PSS / SHA-256 verify — the TLS 1.3 RSA CertificateVerify scheme.
# OpenSSL-generated vector (positive + tamper negatives).
add_host_test(rsa_pss)
target_sources(test_rsa_pss PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
)
if(NOT MSVC)
    target_compile_options(test_rsa_pss PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

add_host_test(wild_address)
add_host_test(disk_path)
add_host_test(createprocess_cmdline)
target_sources(test_createprocess_cmdline PRIVATE "../../kernel/subsystems/win32/proc_env.cpp")

add_host_test(crt_strftime)
target_include_directories(test_crt_strftime PRIVATE "../..")

add_host_test(crt_strtod)
target_include_directories(test_crt_strtod PRIVATE "../..")

# These kernel TUs mix pure decisions with hardware, the scheduler, and VM.
# Compile the named production functions in hosted fixtures with controlled
# dependencies. A top-level closing brace is flush left in the kernel style.
function(host_kernel_function target source signature output)
    set(path "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${source}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${path}")
    file(READ "${path}" contents)
    string(FIND "${contents}" "\n${signature}(" start)
    if(start LESS 0)
        message(FATAL_ERROR "Cannot find ${signature} in ${path}")
    endif()
    string(SUBSTRING "${contents}" ${start} -1 tail)
    string(FIND "${tail}" "\n}" end)
    if(end LESS 0)
        message(FATAL_ERROR "Missing closing brace for ${signature} in ${path}")
    endif()
    math(EXPR length "${end} + 2")
    string(SUBSTRING "${tail}" 0 ${length} body)
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${output}.inc" CONTENT "${body}\n")
    target_include_directories(test_${target} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
endfunction()

add_host_test(fpu_task_area)
host_kernel_function(fpu_task_area arch/x86_64/fpu.cpp "void FpuInitTaskArea" fpu_init_task_area)
host_kernel_function(fpu_task_area sched/sched.cpp "bool AllocFpuState" alloc_fpu_state)

add_host_test(sxs_reloc)
host_kernel_function(sxs_reloc loader/sxs_dll.cpp "u64 MapAndAppend" sxs_map_and_append)
target_sources(test_sxs_reloc PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/loader/dll_place.cpp")
# Side-by-side DLLs whose names differ only after the 63rd character are two DLLs.
add_host_test(sxs_long_names)
# The side-by-side DLL cache gives up unused files before it refuses a DLL for want of memory.
add_host_test(fat32_write_bounds)
add_host_test(fat32_geometry)
add_host_test(owned_write_registry)
add_host_test(nospec)
add_host_test(saturating)
add_host_test(vfs_resolve)
add_host_test(registry_path)
add_host_test(forwarder)
add_host_test(thunk_hash)
add_host_test(blend)
add_host_test(shadow_atlas)
add_host_test(motion_math)
add_host_test(chrome_text_measure)
add_host_test(app_label_alignment)
target_sources(test_app_label_alignment PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/app_widgets/app_label.cpp"
)
add_host_test(ttf_raster_alignment)
target_sources(test_ttf_raster_alignment PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf_raster.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/glyph_cache.cpp"
)
target_compile_definitions(test_ttf_raster_alignment PRIVATE
    DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)
add_host_test(app_widget_math)
add_host_test(app_palette)
add_host_test(app_widgets_bounds)
add_host_test(app_widgets_paint)
add_host_test(app_widgets_events)
add_host_test(widget_group)
add_host_test(titlebar_buttons)
add_host_test(taskbar_start)

# kernel32.dll NLS number-format core (GetNumberFormat / GetCurrencyFormat).
# The header under test is header-only; its authoritative warning gate is
# the freestanding DLL build (-Wall -Wextra -Wpedantic -Werror, no
# -Wconversion), so relax the host harness's extra -Wconversion/
# -Wsign-conversion here — they only fire on legitimate char-index math.
add_host_test(kernel32_nls)
if(NOT MSVC)
    target_compile_options(test_kernel32_nls PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# PE `.rsrc` resource-directory walker (userland/libs/common/pe_resources.h):
# the three-level tree, string-table bundling, and the malformed-input
# cases that must fail closed. Same header-only warning-gate reasoning as
# kernel32_nls above — the synthetic-image builder is dense index math.
add_host_test(pe_resources)
if(NOT MSVC)
    target_compile_options(test_pe_resources PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
# Named (UTF-16 string) .rsrc lookup for the Load* family, plus the hostile
# cases: an unterminated name, a Length overrunning the section extent, and an
# offset outside the mapping. Written clean under the full warning set, so
# unlike its siblings above it takes no -Wno-conversion exemption.
add_host_test(pe_named_resources)

# Icon / cursor decoder (duet_res_pick_icon, duet_res_decode_icon).
# Synthetic PE with hand-crafted RT_GROUP_ICON + RT_ICON resources.
add_host_test(pe_icon_decode)
if(NOT MSVC)
    target_compile_options(test_pe_icon_decode PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Delay-load import descriptor walk (kernel/loader/pe_delay_import.h):
# the directory-head bound, per-descriptor truncation, the all-zero
# terminator, and every form the binder must refuse rather than trust.
add_host_test(pe_delay_import)
host_kernel_function(pe_delay_import loader/pe_loader.cpp "const char* BoundedCString" pe_bounded_cstring)
host_kernel_function(pe_delay_import loader/pe_loader.cpp "u32 PeEnumImportDlls" pe_enum_import_dlls)
host_kernel_function(pe_delay_import loader/pe_loader.cpp "bool PeImportsDll" pe_imports_dll)

# Hosted PE32 / PE32+ parser contract (Roadmap T10-04): DOS/NT/OptionalHeader
# validation, section-bounds and wrap rejection, data-directory bounds, EAT
# binary/name/ordinal/forwarder lookup, base-relocation decoding, and .rsrc
# three-level tree bounds.
add_host_test(pe_parser_contract)

# Win32 SxS assembly-manifest parser (kernel/loader/manifest.h +
# manifest.cpp): execution level, DPI awareness, long-path awareness,
# SxS dependency extraction, and end-to-end PE resource extraction.
add_host_test(manifest)
target_sources(test_manifest PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/loader/manifest.cpp")
if(NOT MSVC)
    target_compile_options(test_manifest PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Browser omnibox URL-vs-search classifier (kernel/apps/browser/omnibox_classify.h).
add_host_test(omnibox_classify)

# KMalloc small-allocation slab-routing decision logic (kernel/mm/kmalloc_route.h):
# size-class boundaries, route-header encode/decode, KFree discrimination verdicts.
add_host_test(kmalloc_route)
# CPU-utilisation sample ring: freestanding header
# (kernel/sched/sched_sample_ring.h), no kernel TU. Pins the ring's
# Push/Read/Count semantics and wrap-around ordering.
add_host_test(sched_sample_ring)

# Autonomic-policy safety shield (kernel/env/policy_shield.h): ShieldConfig
# defaults, the one-call master toggle, ShieldApply rule-floor passthrough,
# and the autonomic=/shields= cmdline parse (incl. prefix-collision guard).
add_host_test(policy_shield)

# Fixed-point neural autonomic policy (kernel/env/neural_policy.cpp): the
# integer forward pass (matmul + >>12 requantize + ReLU), feature
# extraction, and imitation-by-construction (net == rule level-predicates).
add_host_test(neural_policy)
target_sources(test_neural_policy PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/env/neural_policy.cpp")

# TPM 2.0 wire marshalling (kernel/drivers/tpm/tpm_wire.h): big-endian
# framing, the commandSize back-patch, byte-exact command encodings, and
# hostile-reply rejection. Also pins the sealing-only allow-list: the
# identity-half opcodes (Quote, Certify, ActivateCredential, GetTime, ...)
# must stay refused, so this test fails if anyone adds attestation.
add_host_test(tpm_wire)

# TPM 2.0 seal/unseal wire marshalling + PCR policy digest derivation
# (kernel/drivers/tpm/tpm_wire.h + kernel/drivers/tpm/tpm_seal.h).
add_host_test(tpm_seal_marshal)
target_sources(
    test_tpm_seal_marshal
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)

# Kernel command-line token parser (kernel/util/cmdline.h): key=value
# lookup incl. prefix collisions, and the strict hex decoder that the TPM
# measured-boot baseline (tpm.baseline=) depends on.
add_host_test(cmdline)

# Font registry (kernel/subsystems/graphics/font.cpp + font8x8.cpp):
# lookup logic, built-in registration, case-insensitive name match,
# height-based fallback, and LookupGlyph dispatch.
add_host_test(font_registry)
target_sources(test_font_registry PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/font.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/font8x8.cpp"
)

# Lock-free, allocation-free handoff from arbitrary klog producers to the
# single process-context FAT32 persistence consumer. The TSan lane is the
# authoritative publication/reuse race gate.
add_host_test(klog_pending_ring)

# Queue policy on top of the ring (coalescing, loss accounting, high-water
# drain doorbell) driven with the boot volumes measured in the CI smoke logs.
add_host_test(klog_persist_flood)

# S3 ResumePlatform MMIO non-reallocation contract: compiles the real
# LAPIC / IOAPIC / HPET / suspend TUs against a MapMmio call-counter shim
# and proves repeated S3 resume cycles allocate zero MMIO arena pages.
add_host_test(s3_resume_mmio)
target_compile_definitions(test_s3_resume_mmio PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_s3_resume_mmio
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/arch/x86_64/lapic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/arch/x86_64/ioapic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/arch/x86_64/hpet.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/power/suspend.cpp"
)

# Linux exit-to-user-mode work: tick-side itimer accounting, IRQ-return
# decision, interruptible-wait clamp (subsystems/linux/linux_exit_work.h, K6).
add_host_test(linux_exit_work_wave26)

# IOAPIC interrupt-remap hook conversion keeps mask / trigger / polarity
# (arch/x86_64/ioapic.cpp IoApicSetRteRemapHook, IoApicMergeRemappedRte).
add_host_test(ioapic_remap_hook_wave26)
target_compile_definitions(test_ioapic_remap_hook_wave26 PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_ioapic_remap_hook_wave26 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/arch/x86_64/ioapic.cpp")

# xHCI + wired NIC surprise-removal predicates and fail-fast offline latch.
add_host_test(surprise_removal)
target_compile_definitions(test_surprise_removal PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_surprise_removal
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_event.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_xfer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ep_recover.cpp"
)

# DirectInput8 gamepad enumeration, capabilities, and DIJOYSTATE/2 ABI mapping.
add_host_test(dinput8_gamepad)

# Intel HWP EPP clamping and IA32_HWP_REQUEST bitfield composition
# (kernel/arch/x86_64/cpu_sensor_math.h).
add_host_test(cpufreq_epp)

# Thermal and battery policy evaluator with hysteresis and AC gating
# (kernel/drivers/power/thermal_battery_policy.h).
add_host_test(thermal_battery_policy)

# Kernel-owned shared IPC pipe pool (Subsystem Isolation Rule 5): exercises
# ring wrap-around, 4 KiB capacity bounds, EOF/EPIPE, refcount symmetry,
# 16-slot cap & reuse, splice/tee, cancellation, and pin-deferred teardown.
add_host_test(pipe_pool)
target_compile_definitions(test_pipe_pool PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_pipe_pool PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/pipe_pool.cpp")
target_link_libraries(test_pipe_pool PRIVATE Threads::Threads)

# Secondary Win32 thread stack arena reclamation, inter-slot unmapped guard
# gaps, post-guard_taken fault isolation, and dwStackSize clamping.
add_host_test(user_stack_guard)

# PE32 (32-bit compat) vs 64-bit canonical user address-range bounds
# enforced by CopyFromUser/CopyToUser, section/VM syscalls, and context edits.
add_host_test(uaccess_pe32_bounds)

# `[boot-report]` summary + pass/fail verdict accounting (ensures
# `kBootSelftestFail` probe fires always flip `[boot-report]` red).
add_host_test(boot_report_verdict)

add_test(
    NAME iommu_vtd_init_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-iommu-vtd-init-contract.py"
)
# Kernel-owned directory snapshot core logic shared between Linux getdents/open
# and Win32 FindFirstFile/FindNextFile (kernel/fs/dir_snapshot_core.h).
add_host_test(dir_snapshot)

# Scoped named KObject policy, Global\/Local\ prefix canonicalization,
# initial-owner/global capability gates, and per-domain quota isolation
# (kernel/ipc/named_kobject_policy.h).
add_host_test(named_kobj_isolation)

# MSVC x64 FH4 (__CxxFrameHandler4) compressed EH metadata decoder
# (userland/libs/vcruntime140/fh4_decode.h).
add_host_test(vcruntime_fh4)

# Win32 VerifyVersionInfoW / VerSetConditionMask evaluator
# (userland/libs/kernel32/kernel32_fs.c).
add_host_test(win32_verify_version)

# Web Engine (JS builtins, CSS selectors/cascade/shorthands/units/colors, and
# JS<->DOM bindings).
add_host_test(web_engine)
target_sources(test_web_engine PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css_selftest.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js_dom.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js_dom_cssom.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js_dom_props.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js_dom_selftest.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_engine PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# JS RegExp 'y' (sticky) and 'u' (unicode) flags + bounded UTF-8 code-point matching.
add_host_test(js_regexp_uy)
target_sources(test_js_regexp_uy PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
if(NOT MSVC)
    target_compile_options(test_js_regexp_uy PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Wave 12: JS runtime fidelity (catchable TypeError/RangeError, ToNumber, ASI
# before postfix ++/--, Symbol.toPrimitive, arena-backed deep recursion VM,
# RegExp lookaround/backreferences/Unicode properties).
add_host_test(web_js_wave12)
target_sources(test_web_js_wave12 PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_js_wave12 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Web Engine CSS Flexbox (cascade/shorthands/units + layout_flex + boot selftests).
add_host_test(web_flexbox)
target_sources(test_web_flexbox PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/css_selftest.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_selftest.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_flexbox PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Kernel shell path, numeric parse, and state (env / alias / history / exit) helpers.
add_host_test(shell_helpers)
target_sources(test_shell_helpers PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_pathutil.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_state.cpp"
)
target_compile_definitions(test_shell_helpers PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_shell_helpers PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

if(Python3_Interpreter_FOUND)
    add_test(
        NAME shell_dispatch_commandset_contract
        COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_SOURCE_DIR}/../../tools/test/test-shell-dispatch-commandset-contract.py"
    )
endif()

# Aurora Quick-Search / Command Palette catalog index, fuzzy scoring,
# keyboard/mouse state machine, and taskbar tab state / tooltip formatting
# (kernel/drivers/video/quick_launcher_index.h + taskbar.h).
add_host_test(quick_launcher)

# Password hashing V1 PBKDF2 + V2 Argon2id dispatch, lazy migration, and
# parameter-bounds hardening (security/argon2id.cpp + password_hash.cpp).
add_host_test(auth_argon2_v2)
target_sources(test_auth_argon2_v2 PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)

# Pentest Audit #7 driver bounds, DMA teardown/quiesce, HPET math, and HID scaling.
add_host_test(driver_dma_bounds)
target_compile_definitions(test_driver_dma_bounds PRIVATE DUETOS_HOSTED_TEST=1)
target_sources(test_driver_dma_bounds PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_gamepad.cpp"
)

# Phase 2 security audit #3 hardening: DRSH concurrent-safe framing/handshake &
# transport deadlines, Persistence KDF bounds, RBAC decode NUL-clamp, and long
# authentication passwords.
add_host_test(security_pentest_hardening)
target_sources(test_security_pentest_hardening PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_auth.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_crypto.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_transport.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/spake2plus.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac_persist.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/auth.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
target_compile_definitions(test_security_pentest_hardening PRIVATE
    DUETOS_HOST_TEST=1
    DUETOS_FIX_JOURNAL_OFF=1
)
if(NOT MSVC)
    target_compile_options(test_security_pentest_hardening PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Pentest Audit #5 regression coverage: RamVol overflow/truncation & kernel-private
# path deny, /proc diag-cap gate, VFS `..` traversal rejection, exFAT bounds/probe
# checks, and PE header bounds.
add_host_test(fs_loader_security)

# Phase 3 Track 2 filesystem & session-restore hardening: ext4/NTFS geometry &
# chunking bounds, FAT32 write bounds, dir_snapshot overflow & reservation race,
# and session_restore strict deserialization.
add_host_test(fs_ext4_ntfs_session_hardening)

# Linux subsystem, scheduler, and sync security hardening (C1-C4, H1-H6, M1/M4/L2/L3).
add_host_test(linux_security_hardening)
target_compile_definitions(test_linux_security_hardening PRIVATE DUETOS_HOST_TEST=1)

add_test(
    NAME linux_sched_sync_security_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-linux-sched-sync-security-contract.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

# Audit #6 MM, x86_64 trap/SMAP/UMIP, KASLR, ME/PSP wraparound, and VM hardening.
add_host_test(mm_arch_security_hardening)
target_sources(test_mm_arch_security_hardening PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/security/me_psp_guard.cpp"
)
target_compile_definitions(test_mm_arch_security_hardening PRIVATE
    DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)

# Audit #2 hardening regressions: owner-bound KFile export block (C2),
# named-pipe domain isolation + pipe-pool quotas/reserve (H5), GDI/popup
# boundary invariants (C3), and cursor RGBA hotspot clamp (#184 L1).
add_host_test(gdi_ipc_hwnd_hardening)
target_compile_definitions(test_gdi_ipc_hwnd_hardening PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_gdi_ipc_hwnd_hardening
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/syscall/service_endpoint_ingress.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_protocol_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_endpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/channel_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/endpoint_request_ledger.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kmessage_port.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/message_abi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/versioned_payload.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/object_transfer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/handle_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/named_pipes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/pipe_pool.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/credentials.cpp"
)
target_link_libraries(test_gdi_ipc_hwnd_hardening PRIVATE Threads::Threads)

# Syscall capability gating, Vulkan memory/pool isolation, path traversal,
# iovec overflow, registry fault-staging, and bounded disk path hardening.
add_host_test(syscall_vk_win32_hardening)

# Integer frosted-glass backdrop blur, rounded-corner underlay preservation,
# and Aurora titlebar button hover visuals (drivers/video/backdrop_blur.h).
add_host_test(backdrop_blur)

# Phase 3 Aurora frosted shell overlays: Dark/Light Rec. 601 palettes, toast
# layout, calendar month nav, volume slider/wheel math, tray origin clamp,
# dialog hit-testing, and modal gesture HUD geometry.
add_host_test(overlay_frosted_layout)

# Aurora Alt+Tab window switcher HUD state machine and geometry
# (drivers/video/alt_tab_hud_core.h).
add_host_test(alt_tab_hud)

# Aurora snap-zone edge/corner hit-testing, inset preview bounds,
# drag-off half-snapped restore, and Ctrl+Alt+C center geometry
# (drivers/video/snap_zone_core.h + alt_tab_hud_core.h).
add_host_test(snap_zone_geometry)
target_compile_definitions(test_snap_zone_geometry PRIVATE DUETOS_HOST_TEST=1)

# Desktop daily-driver app search/filter, Notes inline find, status bar,
# and smooth mouse-wheel scroll math (kernel/apps/files_filter.h).
add_host_test(files_search_filter)

# Files rename filename validation, policy gating, scoped path builder,
# and clickable breadcrumb segment parsing/hit-testing (kernel/apps/files_filter.h).
add_host_test(files_rename_validation)

# Browser TabStrip model, active-index preservation, cycling, and horizontal
# overflow scroll layout/hit-testing (apps/browser/tab_strip.{h,cpp}).
add_host_test(browser_tab_strip)
target_sources(test_browser_tab_strip PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/tab_strip.cpp"
)

# Browser Aurora Light/Dark theme cohesion, DockSurface header controls &
# dock/float toggle, interactive Library dock layout/hit-testing, and
# DownloadLog formatting (apps/browser/{tokens.h,dock_surface,start_page,tab_strip}).
add_host_test(browser_library_theme)
target_sources(test_browser_library_theme PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/assistant_heuristic.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/dock_surface.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/start_page.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/tab_strip.cpp"
)

# Red-team / purple-team / GUI-fuzz / auth-pentest harness contracts
# (diag/runtime_checker.h, security/{attack_sim,purple_team,gui_fuzz,auth_pentest}.h).
add_host_test(redteam_purple_contract)

# Settings theme swatch cards, universal Aurora Dark/Light AppThemeSurface
# resolution, smooth Settings wheel scrolling, Calculator expression tape
# formatting, and Firewall read-only section tab geometry.
add_host_test(settings_theme_swatches)

# Phase 3 sticky ever-writable W^X, early CSPRNG canary mixer, boot_pd[0] .text
# guard / CPUID leaf-7 guard, and CET planner hardening tests.
add_host_test(wx_sticky_canary)
target_compile_definitions(test_wx_sticky_canary PRIVATE
    DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)

# Live x86_64-debug `--run-purple` hardening regressions: 2B/6B Jcc NOP patcher
# and underflow/wrap-safe CR2 flanking hex dump bounds.
add_host_test(purple_debug_hardening)

if(Python3_Interpreter_FOUND)
    add_test(
        NAME live_os_ux_security_contract
        COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_SOURCE_DIR}/../../tools/test/test-live-os-ux-security-contract.py"
    )
    add_test(
        NAME purple_debug_hardening_contract
        COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_SOURCE_DIR}/../../tools/test/test-purple-debug-hardening-contract.py"
    )
endif()

# Phase 3 crypto, TPM wire, canary normalization, and CSPRNG DRBG hardening.
add_host_test(crypto_tpm_vboot_hardening)
target_sources(test_crypto_tpm_vboot_hardening PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_keywrap.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/prf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/canary.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/random.cpp"
)
target_compile_definitions(test_crypto_tpm_vboot_hardening PRIVATE
    DUETOS_HOST_TEST=1
    DUETOS_FIX_JOURNAL_OFF=1
)
if(NOT MSVC)
    target_compile_options(test_crypto_tpm_vboot_hardening PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_crypto_tpm_vboot_hardening PRIVATE Threads::Threads)

# Phase 3 storage (block/NVMe/AHCI), ACPI/AML/EC, and USB/xHCI security
# hardening regressions (ASan + UBSan + threaded race checks).
add_host_test(storage_acpi_usb_hardening)
target_compile_definitions(
    test_storage_acpi_usb_hardening
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_FIX_JOURNAL_OFF=1
)
target_sources(
    test_storage_acpi_usb_hardening
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/block.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/aml_eval.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_event.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_xfer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ep_recover.cpp"
)
target_link_libraries(test_storage_acpi_usb_hardening PRIVATE Threads::Threads)

# ACPI 64-bit X_FIRMWARE_CTRL / X_DSDT FADT resolution + aml_eval on-demand
# >1 GiB SystemMemory MMIO page cache and bounds checks.
add_host_test(acpi_wave7)
target_compile_definitions(test_acpi_wave7 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_acpi_wave7
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/aml_eval.cpp"
)

# Work, sleep and recursion bounds of one AML evaluation (found by
# fuzz_aml_eval): nested loops, call fan-out, self-referring names.
add_host_test(aml_eval_bounds)
# The sanitizers' frames are several times the kernel's: half of the 8 MiB host
# stack here stands for the share of the boot stack an evaluation may use.
target_compile_definitions(test_aml_eval_bounds PRIVATE DUETOS_HOST_TEST=1
    "DUETOS_AML_UNKNOWN_STACK_BUDGET=(4096u*1024u)")
target_sources(test_aml_eval_bounds PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/acpi/aml_eval.cpp")
# One run per case as well: a hang or a stack overflow ends the process.
foreach(case RANGE 1 11)
    add_test(NAME aml_eval_bounds_case${case} COMMAND test_aml_eval_bounds ${case})
endforeach()

# Phase 3 desktop/app/GUI hardening: dbg_core SafeReadKernel + WatchRefresh
# unlocked reads + INT64_MIN, desktop_icons admin RBAC + Aurora Light contrast,
# DnD Z-order/deferred drain, start_menu_apps manifest/sanitization,
# gui_message_queue per-process quota, and gui_send_service saturated expiry.
add_host_test(dbg_dnd_guiqueue_hardening)
target_compile_definitions(test_dbg_dnd_guiqueue_hardening PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_dbg_dnd_guiqueue_hardening
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/dbg.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/dbg_core.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/dbg_render.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/desktop_icons.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/dnd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_message_queue.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_send_service.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/gui_send_transaction.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/start_menu_apps.cpp"
)
target_link_libraries(test_dbg_dnd_guiqueue_hardening PRIVATE Threads::Threads)

# Win32 true reader/writer SRWLOCK + CONDITION_VARIABLE (userland/libs/common/duet_srwlock.h)
# and XInput 1.4 XInputEnable mute latch + XInputGetKeystroke VK_PAD_* queue
# (userland/libs/common/duet_xinput.h).
add_host_test(win32_srw_and_xinput)
target_include_directories(
    test_win32_srw_and_xinput
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../userland/libs/common"
        "${CMAKE_SOURCE_DIR}/../../userland/libs/xinput1_4"
)
target_link_libraries(test_win32_srw_and_xinput PRIVATE Threads::Threads)

# Tier 7 differentiator: native Linux ELF64 <-> Windows PE64 bidirectional
# communication over a single kernel IPC pipe (pipe_pool) with clean EOF
# propagation, broken-pipe handling, and strict subsystem isolation.
add_host_test(pe_elf_interop_contract)
target_compile_definitions(
    test_pe_elf_interop_contract
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)
target_sources(test_pe_elf_interop_contract PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/pipe_pool.cpp")
target_link_libraries(test_pe_elf_interop_contract PRIVATE Threads::Threads)

# Phase 4 ACPI display backlight policy, snapping/stepping, and mock backend roundtrips.
add_host_test(backlight_control)
# Source contract: shell ACPI video AML only under BacklightIoGuard.
target_compile_definitions(test_backlight_control PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")

# Complex apps Vulkan SPIR-V & shader pipeline-pin regressions:
# ArrayStride + Uniform UBO descriptor_data reads, ReadOutputBuiltin with
# Location 0 preceding gl_PerVertex, OpAccessChain on Param/chained pointers,
# OpDPdx/OpDPdy/OpFwidth derivatives, and VkDestroyShaderModule pipeline_pins
# retention + zero-leak teardown (ASan+UBSan and TSan).
add_host_test(complex_apps_regression)
target_compile_definitions(test_complex_apps_regression PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_complex_apps_regression
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_commands.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_shaderraster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
if(NOT MSVC)
    set_source_files_properties(
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_shaderraster.cpp"
        PROPERTIES COMPILE_OPTIONS "-Wno-conversion;-Wno-sign-conversion"
    )
endif()
target_link_libraries(test_complex_apps_regression PRIVATE Threads::Threads)

# Deep-pass L1 (security B-G1): SPIR-V vector/matrix counts and u64 composite
# sizing (S1), recursive/forward/oversized type graphs + duplicate ids (S2),
# per-owner shader-module kheap quota (S3), per-call OpKill flag (S25).
add_host_test(spirv_type_bounds)
target_compile_definitions(test_spirv_type_bounds PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_spirv_type_bounds
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_commands.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_shaderraster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
target_link_libraries(test_spirv_type_bounds PRIVATE Threads::Threads)

# Broad Linux ABI loader, PIE / PT_INTERP / AT_PHDR inspection, SysV AMD64
# initial stack layout, ForkUserFrame ABI offsets, and uname compatibility.
add_host_test(linux_broad_abi)
target_compile_definitions(
    test_linux_broad_abi
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)
target_link_libraries(test_linux_broad_abi PRIVATE Threads::Threads)

# Broad Win32 & WoW64 Core Parity (PR #3): IEEE-754 transcendental math,
# SYS_FILE_TRUNCATE ABI, and non-overlapping PE64/PE32 DLL VA ranges.
add_host_test(broad_win32_wow64)

# Capability-gated temporal-W^X JIT (`jit=1`), Steamworks clean-room shim
# (`steam_shim=1`) load policy & `steam_appid.txt` / Cloud path parsers, and
# PE32 `.mui` satellite candidate path builder (PR #4).
add_host_test(jit_wx_steam_mui)
target_compile_definitions(
    test_jit_wx_steam_mui
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)
target_include_directories(
    test_jit_wx_steam_mui
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../userland/libs/user32_32"
        "${CMAKE_SOURCE_DIR}/../../userland/libs/steam_api"
)
target_link_libraries(test_jit_wx_steam_mui PRIVATE Threads::Threads)

# Wave 5 game engines & native launchers: Godot `pck` section bounds,
# streaming FAT32 PE threshold policy, canonical DLL alias table, `/APPS`
# `.MNF` `args=` parsing & `StartMenuAppsResolveLaunchEx`, and SEC-008
# launcher invariants.
add_host_test(engine_loader_launchers)
target_compile_definitions(
    test_engine_loader_launchers
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)
target_sources(
    test_engine_loader_launchers
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/start_menu_apps.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
)
target_link_libraries(test_engine_loader_launchers PRIVATE Threads::Threads)
host_kernel_function(
    engine_loader_launchers
    loader/pe_loader.cpp
    "PeStatus PeStatusFromExecMeta"
    ell_pe_status_from_exec_meta
)

# Wave 6 FAT32 LFN mkdir/create, raw-SFN collision avoidance (1..999 tails),
# >64-char basenames / >128-char nested paths, 0xE5 interior slot reuse,
# directory cluster-chain growth, and concurrent seqlock lookup vs writer TSan.
add_host_test(fat32_lfn_mkdir)
target_compile_definitions(
    test_fat32_lfn_mkdir
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_KDBG_OFF=1
)
target_sources(
    test_fat32_lfn_mkdir
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
)
if(NOT MSVC)
    set_source_files_properties(
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        PROPERTIES COMPILE_OPTIONS "-Wno-conversion;-Wno-sign-conversion"
    )
endif()
target_link_libraries(test_fat32_lfn_mkdir PRIVATE Threads::Threads)

# Win32 per-process heap allocator (kernel/subsystems/win32/heap.{h,cpp}):
# 80 MiB default-heap cap, strictly ascending free-list insertion, prev/next/
# 3-way unquarantined coalescing, fail-closed double-free/overlap/cycle checks,
# trailing free-block merge + rollback on growth, and zero-copy in-place realloc.
add_host_test(win32_heap_coalesce)
target_sources(
    test_win32_heap_coalesce
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/heap.cpp"
)

# Runtime LoadLibrary/FreeLibrary DLL lifecycle (Wave 2): DllLoad + DllUnload
# VM unmap, PeRollbackRuntimeDllTls, PendingAttach TID isolation, FALSE rollback,
# dependency cascade unload order, static-TLS/PIN pinning, and 120-cycle stress.
add_host_test(runtime_dll_lifecycle)
target_sources(
    test_runtime_dll_lifecycle
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/dll_loader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/pe_exports.cpp"
)
if(MSVC)
    set_source_files_properties(
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/dll_loader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/pe_exports.cpp"
        PROPERTIES COMPILE_OPTIONS "/wd4244"
    )
else()
    set_source_files_properties(
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/dll_loader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/pe_exports.cpp"
        PROPERTIES COMPILE_OPTIONS "-Wno-conversion;-Wno-sign-conversion"
    )
endif()
host_kernel_function(
    runtime_dll_lifecycle
    loader/pe_loader.cpp
    "void PeRollbackRuntimeDllTls"
    dlc_pe_rollback_runtime_dll_tls
)
set(_dlc_proc_funcs
    "inline char AsciiToLower:dlc_ascii_to_lower"
    "bool DllNameEq:dlc_dll_name_eq"
    "bool TidMatchesOwner:dlc_tid_matches_owner"
    "bool IsDllVisibleToTid:dlc_is_dll_visible_to_tid"
    "u32 AssignNextModuleIdLocked:dlc_assign_next_module_id"
    "u64 AssignNextBatchIdLocked:dlc_assign_next_batch_id"
    "u64 FindImageIndexByBaseLocked:dlc_find_idx_by_base"
    "u64 FindImageIndexByIdLocked:dlc_find_idx_by_id"
    "void AddDependencyLocked:dlc_add_dependency"
    "void RemoveEdgesForModuleLocked:dlc_remove_edges"
    "void RemoveImageByIndexLocked:dlc_remove_img_by_idx"
    "DllLifecycleEntry BuildLifecycleEntryLocked:dlc_build_entry"
    "u64 FindMatchingDllIndexByNameLocked:dlc_find_matching_idx"
    "bool RetireActiveBatchLocked:dlc_retire_batch"
    "u64 ProcessFindDllBaseByNameForTid:dlc_find_by_name_tid"
    "u64 ProcessFindDllBaseByName:dlc_find_by_name"
    "u64 ProcessFindBuiltinDllBaseByName:dlc_find_builtin_by_name"
    "u64 ProcessFindModuleBaseByVa:dlc_find_by_va"
    "bool ProcessRegisterDllImage:dlc_register"
    "u64 ProcessResolveDllExport:dlc_resolve_export"
    "u64 ProcessResolveDllExportByBase:dlc_resolve_export_base"
    "u64 ProcessCurrentLoadBatchId:dlc_cur_batch"
    "u64 ProcessBeginDllLoadBatch:dlc_begin_batch"
    "void RecordForwarderTargets:dlc_record_forwarders"
    "bool ProcessRecordDllDependencies:dlc_record_deps"
    "void ProcessFinalizeBatchDependencyRefcounts:dlc_finalize_refs"
    "u64 ProcessQueryPendingDllBatch:dlc_query_pending"
    "u64 ProcessQueryDllTlsCallbacks:dlc_query_tls_cbs"
    "bool ProcessCommitDllBatch:dlc_commit_batch"
    "bool ProcessRollbackDllBatch:dlc_rollback_batch"
    "u64 ProcessAddRefOrPinDll:dlc_addref_or_pin"
    "bool ProcessDisableDllThreadCalls:dlc_disable_thread_calls"
    "bool ProcessBeginDllUnload:dlc_begin_unload"
    "bool ProcessCompleteDllUnload:dlc_complete_unload"
)
foreach(_dlc_spec IN LISTS _dlc_proc_funcs)
    string(REPLACE ":" ";" _dlc_parts "${_dlc_spec}")
    list(GET _dlc_parts 0 _dlc_sig)
    list(GET _dlc_parts 1 _dlc_out)
    host_kernel_function(runtime_dll_lifecycle proc/process.cpp "${_dlc_sig}" "${_dlc_out}")
endforeach()

# Wave 3: Kernel FS-watch Rule-5 isolation contract + pub/sub unit test.
add_test(
    NAME fs_watch_isolation
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-fs-watch-isolation.py"
)
add_host_test(fs_watch)
target_compile_definitions(test_fs_watch PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_fs_watch
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fs_watch.cpp"
)
target_link_libraries(test_fs_watch PRIVATE Threads::Threads)

# Wave 3: WoW64 PE32 parity — kernel32_32 env table + ole32_32 COM class registry
# pure-logic headers (userland/libs/kernel32_32/kernel32_32_envtable.h,
# userland/libs/ole32_32/ole32_32_clsreg.h), no kernel TU.
add_host_test(wow64_parity)

# Wave 3: MSVC x64 C++ EH active-catch model — rethrow / throw-from-catch
# (userland/libs/vcruntime140/cxx_rethrow.h).
add_host_test(cxxeh_rethrow)

# Wave 4: TCP Accurate ECN (RFC 9768) pure state machine + wire codecs
# (kernel/net/tcp_accecn.h).
add_host_test(tcp_accecn)

# Wave 4: GDI curve path recording, de Casteljau FlattenPath, and stroke-ribbon
# WidenPath pure geometry (userland/libs/gdi32/gdi32_path_geom.h).
add_host_test(gdi32_path_geom)

# Wave 4: msvcrt std::exception ABI + recursive CRT _lock/_unlock table
# (userland/libs/msvcrt/msvcrt_exc.h).
add_host_test(crt_cursor)

# Wave 5: Linux prctl security controls — bounding set, securebits lock
# immutability, no_new_privs, ambient capabilities, and DuetOS cap mapping
# (kernel/subsystems/linux/linux_caps.h).
add_host_test(linux_prctl_caps)

# Wave 9: x87 #MF / SSE #XM FSW/MXCSR NTSTATUS decoder, fault-safe wait4/waitid
# claim/abort + WNOWAIT, same-OFD copy_file_range overlap, and per-MQD mq_notify.
add_host_test(linux_fp_wave9)
target_link_libraries(test_linux_fp_wave9 PRIVATE Threads::Threads)

# Wave 6: T8-01-followon MLFQ behavioral aging, CPU-bound decay, interactive
# wake boost, and starvation promotion (kernel/sched/mlfq_policy.h).
add_host_test(mlfq_aging)

# Wave 6: Win32 registry watch matcher, caret blink time validation/clamping,
# and GDI DIB 16bpp BI_RGB (5-5-5) + BI_BITFIELDS (5-6-5) codecs.
add_host_test(win32_wave6)

# Wave 7: i386 / PE32 SEH3 + SEH4 dispatcher & kernel ExceptionRecord32 / Context32
# ABI parity (`kernel/subsystems/win32/seh_dispatch.h`, `userland/libs/common/duet_seh32.h`).
add_host_test(pe32_seh)

# Wave 7: Bounded Priority Inheritance on `sched::Mutex` (`kernel/sched/pi_policy.h`) —
# effective dispatch band, multi-mutex boost tracking, transitive chain bounds & cycle guard,
# and MLFQ decay suppression while holding a PI boost.
add_host_test(sched_pi)

# Wave 7: T7-04 ownership-gated scoped NTFS write engine (`kernel/fs/ntfs.cpp`,
# `kernel/fs/ntfs_write.cpp`, `kernel/fs/ntfs_rust`) — create, resident/non-resident
# promotion, gap zero-fill, truncate/demote, delete, rename, `$I30` spill, `$LogFile`,
# and foreign volume read-only enforcement under ASan+UBSan.
if(NOT MSVC)
    add_host_test(ntfs_write)
    target_compile_definitions(test_ntfs_write PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
    target_include_directories(
        test_ntfs_write
        PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs_rust/include"
    )
    target_sources(
        test_ntfs_write
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs_write.cpp"
    )
    add_dependencies(test_ntfs_write duetos_fs_ntfs_ext4_host_rust)
    target_link_libraries(
        test_ntfs_write
        PRIVATE
            "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
    )
    set_property(
        TARGET test_ntfs_write
        APPEND PROPERTY LINK_DEPENDS "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
    )

    # What the NTFS driver accepts as "this file": sequence, in-use bit, link count and
    # directory entry are checked in the lock hold that uses them; damaged volumes are
    # refused before anything is written.
    add_host_test(ntfs_reference_checks)
    target_compile_definitions(test_ntfs_reference_checks PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
    target_include_directories(
        test_ntfs_reference_checks
        PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs_rust/include"
    )
    target_sources(
        test_ntfs_reference_checks
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs_write.cpp"
    )
    add_dependencies(test_ntfs_reference_checks duetos_fs_ntfs_ext4_host_rust)
    target_link_libraries(
        test_ntfs_reference_checks
        PRIVATE
            "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
            Threads::Threads
    )
    set_property(
        TARGET test_ntfs_reference_checks
        APPEND PROPERTY LINK_DEPENDS "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
    )

    # Wave 10: ext4 HTree (DX_ROOT/dx_node) completion + ownership-gated scoped ext4 write
    # (`kernel/fs/ext4.{h,cpp}`, `kernel/fs/ext4_bounds.h`, `kernel/fs/ext4_rust`).
    add_host_test(ext4_write_htree)
    target_compile_definitions(test_ext4_write_htree PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
    target_include_directories(
        test_ext4_write_htree
        PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/ext4_rust/include"
    )
    target_sources(
        test_ext4_write_htree
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/ext4.cpp"
    )
    add_dependencies(test_ext4_write_htree duetos_fs_ntfs_ext4_host_rust)
    target_link_libraries(
        test_ext4_write_htree
        PRIVATE
            "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
    )
    set_property(
        TARGET test_ext4_write_htree
        APPEND PROPERTY LINK_DEPENDS "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
    )
endif()

# Wave 10: T5-03 direct UEFI loader (Phase B.2-B.3) + 2 MiB-aligned 64 MiB-window KASLR.
add_host_test(uefi_kaslr)

# Wave 10: Win32 IOCP duplicated-handle ref-counting, FLS cleanup callbacks,
# user-APC alertable waits (NtTestAlert), and kernel32_32 PE32 parity.
add_host_test(win32_iocp_fls_apc)
target_compile_definitions(test_win32_iocp_fls_apc PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_win32_iocp_fls_apc PRIVATE Threads::Threads)

# Wave 10: IPv6 dual-stack sockets + extension headers, RBAC sealed persistence
# across boots, and Wave 9 polish (exFAT GrowChain/ASCII, HTTP EOF, mq_notify).
add_host_test(ipv6_rbac_wave10)

# Wave 11: Kernel vmap free-list reclamation, abandoned KMutex task-death
# handoff, synchronized per-OFD linux_fds offsets, cross-CPU slab drain & kheap coalescing.
add_host_test(vmap_mutex_ofd_wave11)
target_link_libraries(test_vmap_mutex_ofd_wave11 PRIVATE Threads::Threads)

# Wave 11: exFAT foreign-RO + on-disk upcase table, DuetFS fast block-0 probe,
# VFS 255-char components, writable /scratch ramfs unlink, and stage-first installer replace.
add_host_test(fs_wave11)

# Wave 11: PE/DLL VC6 delay-load + rvaHmod + SxS/manifest version/tilde, PE32
# VirtualQuery/FormatMessage/%f/cbWndExtra, and Window-DC PatBlt/Ellipse ROP2.
add_host_test(pe_loader_pe32_gdi_wave11)

# Wave 11: Disassembler SSE integer-SIMD/SSE3/VEX AVX, NtSetInformationThread
# validation, and 128-bit IPv6 CIDR prefix firewall matching.
add_host_test(disasm_ntthread_fwv6_wave11)
target_compile_definitions(test_disasm_ntthread_fwv6_wave11 PRIVATE DUETOS_HOST_TEST=1)

# Wave 12: Web Engine CSS/HTML layout depth (Flexbox depth, positioning/z-index/
# overflow/floats, CSS Grid, HTML tables, block-in-inline & per-edge borders,
# <template> inertness, and table foster-parenting).
add_host_test(web_layout_wave12)

# Wave 12: ImageView JPEG wiring, per-tab JsDomContext lifecycle, live 16x16
# favicon decode/bounds, DockSurface snap preview + hysteresis + reflow,
# PrivExecArgv validation, SPKI pin fail-closed config, and RemoteLlm client.
add_host_test(apps_browser_wave12)

# Review W2 (cycle 2): browser image worker token / cancel generation, RenderPage
# published under CompositorLock, Reload stop-X (source contract over browser.cpp).
add_host_test(browser_image_fetch_token)
target_compile_definitions(test_browser_image_fetch_token PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")

# Brokered fetch (window.duetos.net.fetch): no network I/O under CompositorLock;
# the page is parked on fetch_in_flight and re-validated after re-locking.
add_host_test(browser_priv_fetch_unlocked)
target_compile_definitions(test_browser_priv_fetch_unlocked PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")

# Wave 13: AddressSpace remaining lifetime contracts (O(1) region copy,
# atomic UnmapUserPageIfFrame, Win32 section pin/W^X ledgers, MT fork quiescence).
add_host_test(as_lifetime_wave13)
target_compile_definitions(test_as_lifetime_wave13 PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
target_link_libraries(test_as_lifetime_wave13 PRIVATE Threads::Threads)

# Wave 13: HDA DMA posbuf + capture ring, multi-producer PID mixer/LRU eviction,
# and userland duet_audio_mix.h format conversion/resampling/gain/matrix.
add_host_test(audio_wave13)

# Wave 13: VirtIO multiport/scsi/vsock + surprise-removal, S3 quiesce/rollback,
# ACPI ECDT/_CRS + selective GPE masks + computed AML OperationRegion evaluation.
add_host_test(virtio_acpi_wave13)
target_compile_definitions(test_virtio_acpi_wave13 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_virtio_acpi_wave13
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/aml_eval.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/power/suspend.cpp"
)

# Wave 13: per-target off-screen depth, multi-format 0..7 raster/clear/copy/blit,
# SPIR-V compute workgroup barriers & real atomics, and 2x2-quad derivatives.
add_host_test(vulkan_spirv_wave13)
target_compile_definitions(test_vulkan_spirv_wave13 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_vulkan_spirv_wave13
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_commands.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_depth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_descriptors.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_misc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_raster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_shaderraster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_wsi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
target_link_libraries(test_vulkan_spirv_wave13 PRIVATE Threads::Threads)

# Wave 14: DuetFS self-test stack/wedge fix + root-boot pivot helpers.
add_host_test(duetfs_root_wave14)

# Wave 14: Stage 6 per-process non-ramfs VfsNode subtree roots + global root pivot.
add_host_test(vfs_stage6_wave14)

# Wave 14: FAT32 per-volume mutex + scratch/cache isolation concurrency stress.
add_host_test(fat32_concurrency_wave14)
target_compile_definitions(test_fat32_concurrency_wave14 PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_concurrency_wave14
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
)
target_link_libraries(test_fat32_concurrency_wave14 PRIVATE Threads::Threads)
set_tests_properties(fat32_concurrency_wave14 PROPERTIES TIMEOUT 120)

# Wave 14: Signed A/B System Updater (`DUPK` v1) + boot-slot epoch/GRUB staging.
add_host_test(updater_wave14)
target_sources(
    test_updater_wave14
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/updater.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/boot_slot.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/release_keys.cpp"
)
# L19 C7: Ed25519 package-index trust path against the test release key table.
add_host_test(pkg_ed25519_l19)
target_sources(
    test_pkg_ed25519_l19
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_index.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_index_sig.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/release_keys.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
)
target_include_directories(test_pkg_ed25519_l19 PRIVATE "${CMAKE_SOURCE_DIR}/l19_release_keys")

# L19 C6: durable update anti-rollback floor record logic (fake TPM counter + file).
add_host_test(update_floor_l19)
target_sources(
    test_update_floor_l19
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/update_floor.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
# L19: release_keys.cpp compiles against the test-only key table (DEV key + an RFC 8032 row).
target_include_directories(test_updater_wave14 PRIVATE "${CMAKE_SOURCE_DIR}/l19_release_keys")

# Wave 15: Wire-TCP SocketPollEvents, Win32 socket->IOCP & event-driven
# WSAWaitForMultipleEvents, and cross-process physical-frame WaitOnAddress.
add_host_test(win32_iocp_futex_wave15)
target_compile_definitions(test_win32_iocp_futex_wave15 PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
target_link_libraries(test_win32_iocp_futex_wave15 PRIVATE Threads::Threads)

# Wave 15: Win32 ASCII case-folding string comparator thunks, PSAPI
# cross-process image path query, NLS DST transition rules, console VkToScanCode
# + dwCtrlWakeupMask, and user32 LoadImage/HKL helpers.
add_host_test(win32_thunks_nls_wave15)

# Wave 15: ACPI SLIT + NUMA distance-weighted balancer, SMP S3 park/resume
# & rollback, VT-d FECTL fault-IRQ wiring, scoped GuardSelfTest, F-040 resilience.
add_host_test(smp_s3_numa_iommu_wave15)
target_compile_definitions(test_smp_s3_numa_iommu_wave15 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_smp_s3_numa_iommu_wave15
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/slit.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/power/suspend.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
)

# Wave 15: Device Manager full VirtIO class table + capability-gated Eject,
# tactility-soak theme=duet alignment, and Wiki reconciliation invariants.
add_host_test(apps_ux_wave15)

# Wave 16: Linux io_uring (425/426/427) + B2-followup Step 3a per-CPU lockdep/soft_lockup/ctxsw-stack.
add_host_test(iouring_b2_wave16)

# Wave 16: DXBC SM4/SM5 shader VM, HLSL compiler + programmable Z/texture/blend rasterizer,
# D3D11/D3D12 shader wiring, and 32-bit opengl32_32 3D software rasterizer.
add_host_test(dxbc_d3d_opengl_wave16)

# Wave 16: Win32 advapi32/advapi32_32 SID/ACL/SDDL/AccessCheck/Token/ETW,
# rpcrt4 NDR/binding/UUID, ole32 MS-CFB v3/monikers/IMalloc, and iphlpapi MIB/LPM routes.
add_host_test(win32_advapi_rpc_ole_wave16)

# Wave 16: ChaCha20-Poly1305/XChaCha20 + BLAKE2s, WireGuard Noise_IKpsk2,
# TCP BBR v1 integer congestion control, and stateful NAT/conntrack + RFC 1624 checksums.
add_host_test(net_wireguard_bbr_nat_wave16)
target_sources(
    test_net_wireguard_bbr_nat_wave16
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/blake2s.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireguard.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/nat.cpp"
)

add_host_test(aero_glass_theme_wave17)
add_host_test(chrome_snap_bsp_wave17)
target_compile_definitions(test_chrome_snap_bsp_wave17 PRIVATE DUETOS_HOST_TEST=1)
add_host_test(taskbar_orb_topstrip_wave17)
add_host_test(palette_cc_quake_ql_wave17)

# Wave 18: B2-followup Steps 3b/4 SMP scheduler lock-splitting, per-CPU event_trace, & SMP sync stress.
add_host_test(sched_b2_steps3b4_wave18)
set_tests_properties(sched_b2_steps3b4_wave18 PROPERTIES TIMEOUT 60) # 4d phase waits are unbounded; fail fast on a deadlock
target_link_libraries(test_sched_b2_steps3b4_wave18 PRIVATE Threads::Threads)

# Wave 18: Hardware Security Phase 2 (AMD-Vi IOMMU, Intel CET token priming/#CP, & Per-Image Exploit Guard Matrix).
add_host_test(security_amdvi_cet_wave18)
target_compile_definitions(test_security_amdvi_cet_wave18 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_security_amdvi_cet_wave18
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
)

# Wave 18: Advanced Network Protocols Phase 2 (RFC 9000/9001/9114/9204 QUIC+HTTP/3, RFC 6762 mDNS, RFC 8484 DoH).
add_host_test(net_quic_doh_mdns_wave18)
target_compile_definitions(test_net_quic_doh_mdns_wave18 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_net_quic_doh_mdns_wave18
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/quic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/mdns.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/doh.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/net_adv_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)

# Wave 18: Storage Phase 2 (NVMe Multi-Namespace CNS=0x02 & Software RAID-0/1/Linear).
add_host_test(storage_nvme_raid_wave18)

# Wave 19: SMB2/SMB3 Client Protocol, RFC 1320 MD4 + HMAC-MD5 + NTLMv2 Auth, & VFS /smb Routing.
add_host_test(smb2_client_wave19)
target_compile_definitions(test_smb2_client_wave19 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_smb2_client_wave19
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/smb2_auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/smb2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
)

# Wave 19: Bluetooth L2CAP Channel Mux, RFCOMM, ATT/GATT+HOGP, & A2DP/AVDTP+SBC.
add_host_test(bt_l2cap_gatt_a2dp_wave19)
target_compile_definitions(test_bt_l2cap_gatt_a2dp_wave19 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_l2cap_gatt_a2dp_wave19
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/l2cap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/rfcomm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/gatt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/a2dp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid_report_desc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/bt_stack_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp"
)

# Wave 19: Live Hot-Unplug Detach + Re-Attach (AHCI/NVMe/xHCI), USB Audio Class 1.0/2.0, & Gamepad Battery Plumbing.
add_host_test(hotplug_usb_audio_wave19)
target_compile_definitions(test_hotplug_usb_audio_wave19 PRIVATE DUETOS_HOSTED_TEST=1)
target_include_directories(
    test_hotplug_usb_audio_wave19
    PRIVATE "${CMAKE_SOURCE_DIR}/../../userland/libs/xinput1_4"
)
target_sources(
    test_hotplug_usb_audio_wave19
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_audio.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_class_desc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_gamepad.cpp"
)

# Wave 19: Per-Session Console/Shell Multiplex Sink, Accessibility OSK, & ImageView PNG Unification.
add_host_test(terminal_osk_imageview_wave19)
target_compile_definitions(test_terminal_osk_imageview_wave19 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_terminal_osk_imageview_wave19
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/png.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/jpeg.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/deflate.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/osk.cpp"
)

# Wave 20 Track 1: ONC-RPC v2 / XDR + NFSv3 + MOUNT v3 Client & Bounded Mount Registry.
add_host_test(nfs_client_wave20)
target_compile_definitions(test_nfs_client_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_nfs_client_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/nfs.cpp"
)

# Wave 20 Track 2: Per-Volume / Per-UID Disk Quota Accounting & Enforcement.
add_host_test(disk_quotas_wave20)
target_compile_definitions(test_disk_quotas_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_disk_quotas_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota.cpp"
)

# Wave 20 Track 3: TPM 2.0 CRB Transport, ACPI TPM2 Parser, PCR Bank + Quote, & Sealed Envelope.
add_host_test(tpm_crb_wave20)
target_compile_definitions(test_tpm_crb_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_tpm_crb_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_crb.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)

# Wave 20 Track 4: KCFI Indirect-Call Policy, KASAN 8:1 Shadow, & Atomic Kernel Live-Patch Ledger.
add_host_test(kcfi_livepatch_wave20)
target_compile_definitions(test_kcfi_livepatch_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_kcfi_livepatch_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/kcfi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/livepatch.cpp"
)

# Wave 20 Track 5: Freestanding Real-Time Scheduler Policy & Hierarchical cgroup v2 Controller.
add_host_test(rt_cgroup_wave20)
target_compile_definitions(test_rt_cgroup_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_rt_cgroup_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/sched/rt_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/cgroup.cpp"
)

# L11 C4 (U10): pid-keyed cgroup cpu.max tick accounting, resume time, Linux range, arming latch.
add_host_test(cgroup_cpu_tick_l11)
target_compile_definitions(test_cgroup_cpu_tick_l11 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_cgroup_cpu_tick_l11
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/sched/rt_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/cgroup.cpp"
)
target_link_libraries(test_cgroup_cpu_tick_l11 PRIVATE Threads::Threads)

# Wave 20 Track 6: Process Checkpoint/Restore Binary Codec & Multi-Frame Callstack Sampling Profiler.
add_host_test(checkpoint_profiler_wave20)
target_compile_definitions(test_checkpoint_profiler_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_checkpoint_profiler_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/checkpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/profiler.cpp"
)

# Wave 20 Track 7: Win32 UI Controls (MenuBar/Accelerators, Modal Dialog, Scrollbar Math) & Thread Queue Router.
add_host_test(win32_controls_wave20)
target_compile_definitions(test_win32_controls_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_win32_controls_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/win32_controls.cpp"
)

# Wave 20 Track 8: Freestanding Direct2D Fixed-Point 2D Software Rasterizer & DirectWrite Text Layout/Hit-Testing.
add_host_test(d2d_dwrite_wave20)
target_compile_definitions(test_d2d_dwrite_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_d2d_dwrite_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_dwrite.cpp"
)

# Wave 20 Track 9: Precision Touchpad (HID Usage Page 0x0D / PTP) Tracker, Palm Rejection, & Gestures.
add_host_test(touchpad_gestures_wave20)
target_compile_definitions(test_touchpad_gestures_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_touchpad_gestures_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/touchpad.cpp"
)

# Wave 20 Track 10: UVC 1.1/1.5 VC+VS/Probe-Commit/Payload, USB Printer Class (0x07), & RFC 8010/8011 IPP.
add_host_test(uvc_printer_ipp_wave20)
target_compile_definitions(test_uvc_printer_ipp_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_uvc_printer_ipp_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/uvc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_printer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipp.cpp"
)

# Wave 20 Track 11: SD/MMC SDHCI v3/v4 State Machine & ADMA2 + USB4 Connection Manager.
add_host_test(sdhci_usb4_wave20)
target_compile_definitions(test_sdhci_usb4_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_sdhci_usb4_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb4.cpp"
)

# Wave 20 Track 12: Freestanding Intel VT-x VMCS, AMD-V VMCB, & 4-Level EPT/NPT Hypervisor Core.
add_host_test(hypervisor_vmx_svm_wave20)
target_compile_definitions(test_hypervisor_vmx_svm_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_hypervisor_vmx_svm_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/vmx_svm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/ept_npt.cpp"
)

# Wave 20 Track 13: AArch64 Core (GICv3, VMSAv8-64 4-Level 4 KiB MMU, & ARMv8 Generic Timer).
add_host_test(aarch64_core_wave20)
target_compile_definitions(test_aarch64_core_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_aarch64_core_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/arch/aarch64/gicv3.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/arch/aarch64/mmu_arm64.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/arch/aarch64/timer_arm64.cpp"
)

# Wave 20 Track 14: Freestanding POSIX PTY Master/Slave Pair Subsystem & ConsoleMux Bridge.
add_host_test(pty_terminal_wave20)
target_compile_definitions(test_pty_terminal_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_pty_terminal_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/pty.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
)

# Wave 20 Track 15: I18N Locale Catalog, Dead-Key/Romaji->Kana IME, & Accessibility Screen Reader.
add_host_test(i18n_ime_a11y_wave20)
target_compile_definitions(test_i18n_ime_a11y_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_i18n_ime_a11y_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/locale_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ime.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/screen_reader.cpp"
)

# Wave 20 Track 16: Multi-User Fast Session Switching, duet-pkg Signed Index & SemVer Solver, & RDP Tile/Input Codec.
add_host_test(multiuser_pkg_rdp_wave20)
target_compile_definitions(test_multiuser_pkg_rdp_wave20 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_multiuser_pkg_rdp_wave20
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/session_switch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_index.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/rdp_proto.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
)

# Wave 21 Track 1: Live UDP/TCP NFSv3 Socket Transport, Portmapper v2 & TCP Record Marking Framer.
add_host_test(nfs_transport_wave21)
target_compile_definitions(test_nfs_transport_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_nfs_transport_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/nfs.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/nfs_transport.cpp"
)

# Wave 21 Track 2: VFS/DuetFS/FAT32/exFAT Disk Quota Chokepoint Bridge & CLI Reporter.
add_host_test(quota_bridge_wave21)
target_compile_definitions(test_quota_bridge_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_quota_bridge_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_bridge.cpp"
)

# Wave 21 Track 3: ACPI TPM2 CRB/ACPI-Start Auto-Probe & PCR-Bound FDE Key-Unseal Policy Engine.
add_host_test(tpm_crb_fde_wave21)
target_compile_definitions(test_tpm_crb_fde_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_tpm_crb_fde_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_crb_fde.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_crb.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)

# Wave 21 Track 4: Signed ELF64 `.kpatch` Bundle Parser, Ed25519+SHA256 Verifier, KCFI Pre-Flight, & Atomic Driver.
add_host_test(livepatch_elf_wave21)
target_compile_definitions(test_livepatch_elf_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_livepatch_elf_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/livepatch_elf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/livepatch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/kcfi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
)

# Wave 21 Track 5: /sys/fs/cgroup Pseudo-FS Control-File Engine & Linux RT Scheduler Adapter.
add_host_test(cgroup_fs_wave21)
target_compile_definitions(test_cgroup_fs_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_cgroup_fs_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/sched/rt_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/cgroup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/cgroup_fs.cpp"
)

# Wave 21 Track 6: Folded Flamegraph / Top-K / Heartbeat Perf Reporter & VFS-Streamed Checkpoint I/O Controller.
add_host_test(checkpoint_perf_wave21)
target_compile_definitions(test_checkpoint_perf_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_checkpoint_perf_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/checkpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/checkpoint_io.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/profiler.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/perf_report.cpp"
)

# Wave 21 Track 7: Win32 user32 Controls Kernel Dispatch Layer (menus, dialogs, scrollbars, thread queue, PID isolation).
add_host_test(controls_dispatch_wave21)
target_compile_definitions(test_controls_dispatch_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_controls_dispatch_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/win32_controls.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/controls_dispatch.cpp"
)

# Wave 21 Track 8: Per-RT Vulkan Depth Pool, Multi-Format Image Conversion, & D2D/DWrite Command-List Bridge.
add_host_test(d2d_vk_depth_wave21)
target_compile_definitions(test_d2d_vk_depth_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_d2d_vk_depth_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/vk_depth_rt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_glyph.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_dwrite.cpp"
)

# Wave 21 Track 9: HID Precision Touchpad Descriptor/Report Decoder, Compositor Gesture Translator, & Multi-Device Manager.
add_host_test(touchpad_hid_wave21)
target_compile_definitions(test_touchpad_hid_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_touchpad_hid_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/touchpad.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/touchpad_hid.cpp"
)

# Wave 21 Track 10: Multi-Job IPP/USB Print Spooler & UVC Frame-Buffer Ring Bridge.
add_host_test(print_spooler_wave21)
target_compile_definitions(test_print_spooler_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_print_spooler_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/uvc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_printer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/print_spooler.cpp"
)

# Wave 21 Track 11: SDHCI Block-Device Adapter & PCIe USB4 NHI Enumeration / Telemetry Bridge.
add_host_test(sdhci_usb4_bus_wave21)
target_compile_definitions(test_sdhci_usb4_bus_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_sdhci_usb4_bus_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci_blk.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb4.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb4_pci.cpp"
)

# Wave 21 Track 12: /dev/kvm-Style VMM VM/vCPU Lifecycle & Flat Guest Boot Harness.
add_host_test(vmm_device_wave21)
target_compile_definitions(test_vmm_device_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_vmm_device_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/vmm_device.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/vmx_svm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/ept_npt.cpp"
)

# Wave 21 Track 13: AArch64 Platform (PL011 UART, PSCI v1.0 / SMCCC Virt SMP, & Exception/IRQ Dispatch).
add_host_test(aarch64_platform_wave21)
target_compile_definitions(test_aarch64_platform_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_aarch64_platform_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/arch/aarch64/gicv3.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/arch/aarch64/pl011_uart.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/arch/aarch64/psci_virt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/arch/aarch64/exc_dispatch.cpp"
)

# Wave 21 Track 14: /dev/ptmx + /dev/pts/<N> VFS/FD/Ioctl Bridge & ConsoleMux Terminal Connector.
add_host_test(devpts_wave21)
target_compile_definitions(test_devpts_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_devpts_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/devpts.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/pty.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
)

# Wave 21 Track 15: A11y Compositor Bridge, Per-Session IME Overlay Router, & Settings Locale Switcher.
add_host_test(i18n_a11y_bridge_wave21)
target_compile_definitions(test_i18n_a11y_bridge_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_i18n_a11y_bridge_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/locale_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ime.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/screen_reader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/a11y_compositor.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/ime_input_bridge.cpp"
)

# Wave 21 Track 16: Authenticated RDP Tile-Delta & Input-Replay Server & Transactional duet-pkg Package Manager.
add_host_test(multiuser_pkg_rdp_srv_wave21)
target_compile_definitions(test_multiuser_pkg_rdp_srv_wave21 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_multiuser_pkg_rdp_srv_wave21
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/rdp_proto.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/rdp_server.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_index.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_manager.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/session_switch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
)

# =====================================================================
# Wave 22 Host Tests (16 Tracks)
# =====================================================================

# Wave 22 Track 1: sched/reaper `0xDEDEDEDE` race fix + SMP Reaper stress + policy invariants.
add_host_test(sched_reaper_race_wave22)
target_compile_definitions(test_sched_reaper_race_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_sched_reaper_race_wave22 PRIVATE Threads::Threads)

# Wave 22 Track 2: Sealed account-table persistence (/system/secrets/auth.duet).
add_host_test(auth_persist_wave22)
target_compile_definitions(
    test_auth_persist_wave22
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_FIX_JOURNAL_OFF=1
)
target_sources(
    test_auth_persist_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac_persist.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_auth_persist_wave22 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_auth_persist_wave22 PRIVATE Threads::Threads)

# Wave 22 Track 3: Live keyboard-to-IME overlay, compositor focus/window A11y & narration cue hooks.
add_host_test(ime_a11y_live_hooks_wave22)
target_compile_definitions(test_ime_a11y_live_hooks_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_ime_a11y_live_hooks_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/live_ui_hooks.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/locale_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/ime_input_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ime.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/screen_reader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/a11y_compositor.cpp"
)

# Wave 22 Track 4: Linux /dev/ptmx & /dev/pts/<N> VFS/FD/Ioctl/getdents64 bridge.
add_host_test(linux_devpts_wave22)
target_compile_definitions(test_linux_devpts_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_linux_devpts_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/devpts_linux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/devpts.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/pty.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
)

# Wave 22 Track 5: In-OS duet-pkg VFS store & shell pkg/rdp service commands.
add_host_test(pkg_rdp_ops_wave22)
# DUETOS_LAB_BUILD=1: the demo-seed cases exercise the lab-only path (release answers LabOnly).
target_compile_definitions(test_pkg_rdp_ops_wave22 PRIVATE DUETOS_HOST_TEST=1 DUETOS_LAB_BUILD=1)
target_sources(
    test_pkg_rdp_ops_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_vfs_store.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_index.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_index_sig.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/release_keys.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_manager.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_pkg_rdp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/rdp_listener.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/rdp_proto.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/rdp_server.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/session_switch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
)
target_include_directories(test_pkg_rdp_ops_wave22 PRIVATE "${CMAKE_SOURCE_DIR}/l19_release_keys")
host_kernel_function(pkg_rdp_ops_wave22 shell/shell_pathutil.cpp "const char* TmpLeaf" wave22_tmp_leaf)
host_kernel_function(pkg_rdp_ops_wave22 shell/shell_pathutil.cpp "const char* FatLeaf" wave22_fat_leaf)
host_kernel_function(pkg_rdp_ops_wave22 shell/shell_pathutil.cpp "const char* DiskAliasPath" wave22_disk_alias_path)

# Wave 22 Track 6: VFS path_limits.h (255-byte components) & Files/NTFS regression suite.
add_host_test(vfs_files_ntfs_wave22)
target_compile_definitions(test_vfs_files_ntfs_wave22 PRIVATE DUETOS_HOST_TEST=1)

# Wave 22 Track 7: Driver/hypervisor fuzzer contract tests (kpatch, VMM, SDHCI, USB4).
add_host_test(driver_fuzz_contracts_wave22)
target_compile_definitions(test_driver_fuzz_contracts_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_driver_fuzz_contracts_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/livepatch_elf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/livepatch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/kcfi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/vmm_device.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/vmx_svm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/ept_npt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci_blk.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb4.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb4_pci.cpp"
)

# Wave 22 Track 8: Web Engine JS runtime fidelity (TypeError/RangeError, ToNumber, ASI, Symbol.toPrimitive) & CSS Layout depth.
add_host_test(web_js_layout_wave22)
target_compile_definitions(test_web_js_layout_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_web_js_layout_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_selftest.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_js_layout_wave22 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Wave 22 Track 9: PE32 (*_32) VirtualQuery, FormatMessageA/W, msvcrt_32 float & _initterm, SEH3/DebugBreak, user32_32 wndextra.
add_host_test(pe32_residuals_wave22)
target_compile_definitions(test_pe32_residuals_wave22 PRIVATE DUETOS_HOST_TEST=1)

# Wave 22 Track 10: HTTP chunked trailer hardening & freestanding IPv6 NDP wire engine.
add_host_test(net_ipv6_http_wave22)
target_compile_definitions(test_net_ipv6_http_wave22 PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_net_ipv6_http_wave22 PRIVATE -Wno-unused-parameter)
endif()
target_include_directories(
    test_net_ipv6_http_wave22
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_sources(
    test_net_ipv6_http_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/cookies.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6_wire.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
)

# Wave 22 Track 11: Linux /sys/fs/cgroup v2 VFS bridge & live RT scheduler syscall wiring.
add_host_test(linux_cgroup_rt_wave22)
target_compile_definitions(test_linux_cgroup_rt_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_linux_cgroup_rt_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/cgroup_linux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/syscall_sched.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/cgroup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/cgroup_fs.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/sched/rt_policy.cpp"
)

# Wave 22 Track 12: Windowed Terminal /dev/pts PTY binding + DeviceMgr/Notes localization.
add_host_test(apps_i18n_terminal_wave22)
target_compile_definitions(test_apps_i18n_terminal_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_apps_i18n_terminal_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/terminal.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ime.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/devpts.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/pty.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/locale_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/screen_reader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/a11y_compositor.cpp"
)

# Wave 22 Track 13: Win32 IOCP dup/FIFO drain, FLS callback teardown, and alertable User APC contracts.
add_host_test(win32_iocp_apc_wave22)
target_compile_definitions(test_win32_iocp_apc_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_win32_iocp_apc_wave22 PRIVATE Threads::Threads)

# Wave 22 Track 14: SYS_WIN_CONTROLS_DISPATCH (236) syscall boundary & TPM_* filtering.
add_host_test(win32_controls_syscall_wave22)
target_compile_definitions(test_win32_controls_syscall_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_win32_controls_syscall_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/controls_syscall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/controls_dispatch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/win32_controls.cpp"
)

# Wave 22 Track 15: SYS_D2D_CALL (237) ring-3 D2D/DirectWrite syscall bridge.
add_host_test(d2d_dwrite_syscall_wave22)
target_compile_definitions(test_d2d_dwrite_syscall_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_d2d_dwrite_syscall_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_syscall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_glyph.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_dwrite.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/vk_depth_rt.cpp"
)

# Wave 22 Track 16: SYS_CHECKPOINT_OP (238) & SYS_LIVEPATCH_OP (239) kernel admin syscalls.
add_host_test(checkpoint_livepatch_syscall_wave22)
target_compile_definitions(test_checkpoint_livepatch_syscall_wave22 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_checkpoint_livepatch_syscall_wave22
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/sys_checkpoint_livepatch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/livepatch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/livepatch_elf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/checkpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/checkpoint_io.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/profiler.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/perf_report.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/kcfi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
)

# Wave 23 Track 1: GPU SafeMode / >4 GiB BAR0 bounds, AMD GFX11/GFX12 fail-closed gate, IP Discovery, & 2016-2026 GPU IDs.
add_host_test(gpu_safety_wave23)
target_compile_definitions(test_gpu_safety_wave23 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_gpu_safety_wave23
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_gpu_cmds.cpp"
)

# Wave 23 Track 3: UEFI >4 GiB GOP aperture, mode selection, cmdline LoadOptions, & BGRX/RGBX/24bpp/WC framebuffer.
add_host_test(gop_cmdline_wave23)
target_compile_definitions(test_gop_cmdline_wave23 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_gop_cmdline_wave23
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/boot_cmdline.cpp"
)

# Wave 23 Track 4: 2016-2026 x86_64 CPUID telemetry, HPET/PM-timer calibration, hybrid/X3D topology, MCFG, PCIe Gen1-5/ReBAR.
add_host_test(cpu_pci_hw_wave23)
target_compile_definitions(test_cpu_pci_hw_wave23 PRIVATE DUETOS_HOST_TEST=1)

# Wave 23 Track 5: 2016-2026 Realtek/Intel/Aquantia/Broadcom wired NIC IDs & RTL8125/igb/igc contracts.
add_host_test(nic_hw_wave23)
target_compile_definitions(test_nic_hw_wave23 PRIVATE DUETOS_HOST_TEST=1)

# Wave 23 Track 6: Storage hardware breadth & FL-04 NVMe completion visibility/timeout recovery + no-disk-write.
add_host_test(storage_hw_wave23)
target_compile_definitions(test_storage_hw_wave23 PRIVATE DUETOS_HOST_TEST=1)

# Wave 23 Track 7: xHCI USBLEGSUP BIOS handoff, Intel/AMD/ASMedia/Renesas quirks, PORTSC.PP/WPR, Hub cascade, composite HID.
add_host_test(xhci_hw_wave23)
target_compile_definitions(test_xhci_hw_wave23 PRIVATE DUETOS_HOSTED_TEST=1)
target_sources(
    test_xhci_hw_wave23
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_descparse.cpp"
)

# Wave 23 Track 8: IOMMU Strict/Passthrough/Off policy, GOP/xHCI >512 GiB unity mapping, VT-d/AMD-Vi isolation & IRTE.
add_host_test(iommu_hw_wave23)
target_compile_definitions(test_iommu_hw_wave23 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_iommu_hw_wave23
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/iommu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd_paging.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/dmar.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/ivrs.cpp"
)

# Wave 23 Track 9: HDA analog-over-GPU prioritization, Realtek/ALC4080 UAC2 quirks, Zen4/5 + Intel thermal, _BIX/S0ix.
add_host_test(hda_thermal_wave23)
target_compile_definitions(test_hda_thermal_wave23 PRIVATE DUETOS_HOSTED_TEST=1)
target_sources(
    test_hda_thermal_wave23
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_audio.cpp"
)

# Wave 23 Track 10: NVIDIA Blackwell, AMD PSP $TOC/GFX12, Intel GSC $CPD/$MN2 FW manifest & multi-vendor GPU telemetry.
add_host_test(gpu_fw_telemetry_wave23)
target_compile_definitions(test_gpu_fw_telemetry_wave23 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_gpu_fw_telemetry_wave23
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/nvidia_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/nvidia_gsp_rpc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/nvidia_gsp_fw.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_gfx_fw.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_cp_ucode.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_gsc_fw.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/gpu_telemetry.cpp"
)

# Wave 23 Track 11: SMBus/DesignWare I2C read-only probe, TPM2 CRB/GetCapability, NPU breadth, I2C-HID PTP bridge.
add_host_test(chipset_tpm_npu_wave23)
target_compile_definitions(test_chipset_tpm_npu_wave23 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_chipset_tpm_npu_wave23
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/pci/smbus_i2c.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_crb.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/npu/npu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/touchpad.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/touchpad_hid.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/touchpad_ptp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
)

# Wave 23 Track 12: IPv6 SLAAC RS/RA/RDNSS + native IPv6 TCP + HTTP/1.1 Keep-Alive Pool & RFC 7234/9111 Cache.
add_host_test(net_ipv6_http_wave23)
target_include_directories(
    test_net_ipv6_http_wave23
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
if(NOT MSVC)
    target_compile_definitions(
        test_net_ipv6_http_wave23
        PRIVATE
            DUETOS_HOST_TEST=1
            DUETOS_ENABLE_IPV6_WIRE_HOOK=1
    )
    target_compile_options(
        test_net_ipv6_http_wave23
        PRIVATE
            -Wno-conversion
            -Wno-sign-conversion
            -Wno-unused-variable
            -Wno-unused-parameter
    )
    target_include_directories(
        test_net_ipv6_http_wave23
        PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
    )
    target_sources(
        test_net_ipv6_http_wave23
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6_wire.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/http_pool.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/cookies.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
            "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
            "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
    )
    add_dependencies(test_net_ipv6_http_wave23 duetos_net_parsers_host_rust)
    target_link_libraries(
        test_net_ipv6_http_wave23
        PRIVATE
            Threads::Threads
            "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
    )
    set_property(
        TARGET test_net_ipv6_http_wave23
        APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
    )
else()
    target_compile_definitions(test_net_ipv6_http_wave23 PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_net_ipv6_http_wave23
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6_wire.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/http_pool.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/cookies.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
    )
endif()

# Wave 23 Track 13: FL-05 cgroup write check, FL-03 virtio-blk timeout recovery, & usershell PTY slave wiring.
add_host_test(shell_pty_fl03_fl05_wave23)
target_compile_definitions(test_shell_pty_fl03_fl05_wave23 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_shell_pty_fl03_fl05_wave23
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/terminal.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ime.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/devpts.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/pty.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/locale_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/screen_reader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/a11y_compositor.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/cgroup_linux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/cgroup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/cgroup_fs.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/sched/rt_policy.cpp"
)

# Wave 23 Track 14: NtRemoveIoCompletionEx & GetQueuedCompletionStatusEx / GetOverlappedResultEx (64-bit & 32-bit).
add_host_test(win32_gqcsex_wave23)
target_compile_definitions(test_win32_gqcsex_wave23 PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_win32_gqcsex_wave23 PRIVATE Threads::Threads)

# Wave 23 Track 15: USB UAS/MSC recovery, SDHCI/rtsx_pci ADMA2 V3/V4, btusb/btuart H:4/H:5, UVC iso & USB Printer.
add_host_test(usb_storage_bt_wave23)
target_compile_definitions(test_usb_storage_bt_wave23 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_usb_storage_bt_wave23
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/msc_scsi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci_blk.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/btusb.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/btuart.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/uvc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_printer.cpp"
)

# Wave 23 Track 16: Intel iGPU ForceWake/GGTT/DP-AUX/XY_FAST_COLOR_BLT, ACPI FACS wakeup, S0ix & PCH/DCN backlight.
add_host_test(intel_igpu_power_wave23)
target_compile_definitions(test_intel_igpu_power_wave23 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_intel_igpu_power_wave23
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/power/suspend.cpp"
)

# Wave 24 Track 4: Web Engine / JS MSVC portability & remaining CSS/Layout/JS depth.
add_host_test(web_depth_wave24)
target_compile_definitions(test_web_depth_wave24 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_web_depth_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_selftest.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_depth_wave24 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Wave 24 Track 6: AMD GPU Dynamic IP Discovery offset resolution, PM4 & SDMA v5/v6 encoders/rings, & GFX11/GFX12 fail-closed gate.
add_host_test(amd_ip_pm4_sdma_wave24)
target_compile_definitions(test_amd_ip_pm4_sdma_wave24 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_amd_ip_pm4_sdma_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_gpu_cmds.cpp"
)

# Wave 24 Track 7: NVIDIA GSP RPC multi-page wrap cmdq/msgq, WPR2/Radix-3, LibOS boot args & typed RPC codecs.
add_host_test(nvidia_gsp_rpc_wave24)
target_compile_definitions(test_nvidia_gsp_rpc_wave24 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_nvidia_gsp_rpc_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/nvidia_gsp_rpc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/nvidia_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/nvidia_gsp_fw.cpp"
)

# Wave 24 Track 8: Intel Gen12+/Xe2 BLT/MI cmds, GuC CTB/ADS/LRC, DPCD CR+EQ, Pipe/HDMI timing & multi-monitor HPD.
add_host_test(intel_guc_modeset_wave24)
target_compile_definitions(test_intel_guc_modeset_wave24 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_intel_guc_modeset_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_guc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/display_connector.cpp"
)

# Wave 24 Track 9: IOMMU intremap tables/MSI/IOAPIC encoding & per-device DMA isolation domains (VT-d + AMD-Vi).
add_host_test(iommu_intremap_domains_wave24)
target_compile_definitions(test_iommu_intremap_domains_wave24 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_iommu_intremap_domains_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/iommu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd_paging.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/dmar.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/ivrs.cpp"
)

# Wave 24 Track 10: UEFI S3 FACS waking-vector planner, S0ix Modern Standby state machine & ACPI EC _Qxx power routing.
add_host_test(power_s0ix_uefi_s3_wave24)
target_compile_definitions(test_power_s0ix_uefi_s3_wave24 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_power_s0ix_uefi_s3_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/power/s0ix_state.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/power/suspend.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/acpi_power.cpp"
)

# Wave 24 Track 11: Wi-Fi DMA Multi-TB TFD / Legacy32+Modern64 RBD / RX Drain / FW DMA Staging + WPA3-SAE (P-256 / H2E) & EAPOL.
add_host_test(wifi_dma_wpa3_sae_wave24)
target_compile_definitions(
    test_wifi_dma_wpa3_sae_wave24
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_FIX_JOURNAL_OFF=1
)
target_include_directories(
    test_wifi_dma_wpa3_sae_wave24
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_sources(
    test_wifi_dma_wpa3_sae_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/iwlwifi_rings.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/iwlwifi_upload.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/eapol.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/fourway.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wpa3_sae.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_keywrap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/prf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_wifi_dma_wpa3_sae_wave24 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Wave 24 Track 12: Bluetooth 4.2-5.4 Depth (L2CAP LE Credit/ERTM, Classic HID Dual-Channel/NKRO/Mouse/Gamepad, A2DP AVDTP v1.3/AAC/Pacer).
add_host_test(bt_l2cap_hid_a2dp_wave24)
target_compile_definitions(test_bt_l2cap_hid_a2dp_wave24 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_l2cap_hid_a2dp_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/l2cap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid_report_desc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/a2dp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp"
)

# Wave 24 Track 13: Vulkan SPIR-V perspective-correct varyings, descriptor-set UBOs,
# 2D texture sampling (Nearest/Bilinear, wrap modes), RGBA8_SRGB/RGB565 formats,
# and OOB UBO/sampler fail-safe handling.
add_host_test(vulkan_varying_tex_wave24)
target_compile_definitions(test_vulkan_varying_tex_wave24 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_vulkan_varying_tex_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_commands.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_depth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_descriptors.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_misc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_raster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_shaderraster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_wsi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
target_link_libraries(test_vulkan_varying_tex_wave24 PRIVATE Threads::Threads)

# Wave 24 Track 14: D3D11 & OpenGL32 software shader/rasterizer depth.
add_host_test(d3d11_opengl32_wave24)
target_compile_definitions(test_d3d11_opengl32_wave24 PRIVATE DUETOS_HOST_TEST=1)

# Wave 24 Track 15: HDA HDMI/DP (ELD v2, DIG1/2/3, Audio InfoFrame, channel slots, PCM resampler/downmixer) & UAC 2.0 clock/volume/isoch pacer.
add_host_test(hda_hdmi_uac2_wave24)
target_compile_definitions(test_hda_hdmi_uac2_wave24 PRIVATE DUETOS_HOSTED_TEST=1)
target_sources(
    test_hda_hdmi_uac2_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_hdmi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_audio.cpp"
)

# Wave 24 Track 16: Win32/PE32 GAP closures, Linux cgroup v2 events/io.max & splice policy,
# x86_64 ICH9 RCBA SPIBAR & AMD Zen Tctl->Tdie, and hybrid/X3D scheduler placement + validator.
add_host_test(win32_linux_sched_hw_wave24)
target_compile_definitions(test_win32_linux_sched_hw_wave24 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_win32_linux_sched_hw_wave24
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/cgroup_linux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/cgroup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/cgroup_fs.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/sched/rt_policy.cpp"
)

# ===========================================================================
# Wave 25: FL-10 & Reviewer Follow-Ons, Live Wiring, and SW/HW-Prep Depth
# ===========================================================================

# Wave 25 Track 01: FL-10 concurrent domain teardown + live VT-d/AMD-Vi intremap activation.
add_host_test(iommu_intremap_live_wave25)
target_compile_definitions(test_iommu_intremap_live_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_iommu_intremap_live_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/iommu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd_paging.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/dmar.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/ivrs.cpp"
)
target_link_libraries(test_iommu_intremap_live_wave25 PRIVATE Threads::Threads)

# Wave 25 Track 02: iwlwifi_upload FH DMA channel staging plan, register sequence order, timeout UAF rollback & HW gate.
add_host_test(iwlwifi_upload_staging_wave25)
target_compile_definitions(
    test_iwlwifi_upload_staging_wave25
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_FIX_JOURNAL_OFF=1
)
target_include_directories(
    test_iwlwifi_upload_staging_wave25
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_sources(
    test_iwlwifi_upload_staging_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/iwlwifi_rings.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/iwlwifi_upload.cpp"
)
if(NOT MSVC)
    target_compile_options(test_iwlwifi_upload_staging_wave25 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Wave 25 Track 03: AMD GPU live PM4/SDMA command-ring wiring, fence submission,
# IP-Discovery ring-plan diagnostics, and strict GFX11/GFX12 fail-closed safety gate.
add_host_test(amd_pm4_sdma_live_wave25)
target_compile_definitions(test_amd_pm4_sdma_live_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_amd_pm4_sdma_live_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_gpu_cmds.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_cp_ucode.cpp"
)

# Wave 25 Track 04: Intel GuC live runtime status/submission-plan wiring,
# fail-closed safe-mode/Gen9 gating, and multi-connector HPD/EDID/DPCD/HDMI signal-plan modeset coordination.
add_host_test(intel_guc_modeset_live_wave25)
target_compile_definitions(test_intel_guc_modeset_live_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_intel_guc_modeset_live_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_guc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/display_connector.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/modeset.cpp"
)

# Wave 25 Track 05: Live Audio Wiring (HDA HDMI/DP ELD + verb sequence, PCM 5.1/44.1k->48k stereo conversion, UAC 2.0 live volume/mute/rate/isoch-pacer).
add_host_test(audio_hdmi_uac2_live_wave25)
target_compile_definitions(test_audio_hdmi_uac2_live_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_audio_hdmi_uac2_live_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_hdmi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_pcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_audio.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/audio/audio_backend.cpp"
)

# Wave 25 Track 06: Live WPA3-SAE 802.11 MLME/wdev/fourway/mock_isp plumbing + eapol.cpp CMAC u32 fix.
add_host_test(wpa3_sae_mlme_live_wave25)
target_compile_definitions(
    test_wpa3_sae_mlme_live_wave25
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_FIX_JOURNAL_OFF=1
)
target_include_directories(
    test_wpa3_sae_mlme_live_wave25
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_sources(
    test_wpa3_sae_mlme_live_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/eapol.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/fourway.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wpa3_sae.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/mlme.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wdev.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/mock_isp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/test/fake_ap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_keywrap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/prf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_wpa3_sae_mlme_live_wave25 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Wave 25 Track 07: MediaTek MT7921/MT7922/MT7925 WFDMA v2/v3 ring, Connac2/3 TXD/RXD,
# MCU scatter-download staging, and fail-closed preflight profiles.
add_host_test(mt792x_wifi_dma_wave25)
target_compile_definitions(test_mt792x_wifi_dma_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_mt792x_wifi_dma_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/mt76.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/mt76_fw.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/mt7921_contract.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/mt7925_dma.cpp"
)

# Wave 25 Track 08: Realtek rtw89 & Qualcomm ath11k/ath12k Wi-Fi 6/6E/7 DMA & firmware staging prep.
add_host_test(rtw89_ath1xk_wifi_dma_wave25)
target_compile_definitions(test_rtw89_ath1xk_wifi_dma_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_rtw89_ath1xk_wifi_dma_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/rtw89_dma.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/ath1xk_dma.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/firmware_policy.cpp"
)

# Wave 25 Track 09: UEFI-S3 waking-vector planning/rollback, live PowerEnterS0ix prepare/veto/resume,
# EC _Qxx wake-cause routing with storm protection, and S3-vs-S0ix mode dispatch.
add_host_test(uefi_s3_s0ix_resume_wave25)
target_compile_definitions(test_uefi_s3_s0ix_resume_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_uefi_s3_s0ix_resume_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/power/s0ix_state.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/power/suspend.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/acpi_power.cpp"
)

# Wave 25 Track 10: Vulkan depth/stencil ops, configurable color blending,
# R16G16B16A16_SFLOAT multi-format RT, and SPIR-V compute barriers/workgroup/atomics.
add_host_test(vulkan_depth_compute_wave25)
target_compile_definitions(test_vulkan_depth_compute_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_vulkan_depth_compute_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_commands.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_depth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_descriptors.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_misc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_raster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_shaderraster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_wsi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/vk_depth_rt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
target_link_libraries(test_vulkan_depth_compute_wave25 PRIVATE Threads::Threads)

# Wave 25 Track 11: D3D11On12 interop, dx_raster/dx_dxbc_vm/OpenGL32 depth, & D2D/DWrite pure-16.16 depth.
add_host_test(d3d11_d2d_gl_wave25)
target_compile_definitions(test_d3d11_d2d_gl_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_d3d11_d2d_gl_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/vk_depth_rt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_glyph.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_dwrite.cpp"
)

# Wave 25 Track 12: Win32 GDI32 / User32_32 / Advapi32_32 / Kernel32 GAP & STUB closures.
add_host_test(win32_gap_closures_wave25)
target_compile_definitions(test_win32_gap_closures_wave25 PRIVATE DUETOS_HOST_TEST=1)

# Wave 25 Track 13: Linux IPC (msqid64_ds/shmid64_ds/semid64_ds), POSIX MQ O_NONBLOCK,
# siginfo_t/ucontext_t + sigaltstack SA_ONSTACK, and mseal range enforcement.
add_host_test(linux_ipc_signal_depth_wave25)
target_compile_definitions(test_linux_ipc_signal_depth_wave25 PRIVATE DUETOS_HOST_TEST=1)

# Wave 25 Track 14: Web Engine Depth (CSS Grid, Inline Images, Flexbox Order/Align-Content, JS RegExp & Symbol.toPrimitive).
add_host_test(web_grid_regexp_wave25)
target_compile_definitions(test_web_grid_regexp_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_web_grid_regexp_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_selftest.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_grid_regexp_wave25 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Wave 25 Track 15: Storage & USB Depth (NVMe CNS=0x02 + DSM/TRIM + APST/HMB quirks,
# AHCI NCQ + hotplug/COMRESET, RAID-1/5 degraded-read & parity verify, USB UAS queue + BBB fallback).
add_host_test(storage_nvme_ahci_uas_wave25)
target_compile_definitions(test_storage_nvme_ahci_uas_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_storage_nvme_ahci_uas_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/msc_scsi.cpp"
)

# Wave 25 Track 16: TPM 2.0 event-log replay & sealed baseline isolation, FDE PCR-policy
# unseal gate, Per-Image Exploit Guard depth, KCFI trampoline validation, & CSME/PSP decoders.
add_host_test(security_tpm_guard_kcfi_wave25)
target_compile_definitions(test_security_tpm_guard_kcfi_wave25 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_security_tpm_guard_kcfi_wave25
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_measure.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_crb_fde.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_crb.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/kcfi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/me_psp_guard.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)

# Linux vDSO image for host tests. test_mm_cow_pagecache_vdso parses the real
# stripped linux-vdso.so.1 the kernel embeds, so generate it with the same
# tools/build/build-linux-vdso.sh the kernel build runs (clang + ld.lld +
# objcopy/readelf + python3). On Unix hosts the generator is required by
# default: without it the vDSO ELF section of the test silently compiles out.
if(WIN32)
    set(_duetos_vdso_default OFF)
else()
    set(_duetos_vdso_default ON)
endif()
option(DUETOS_HOST_TESTS_REQUIRE_VDSO
       "Fail configure when the Linux vDSO generator toolchain is missing" ${_duetos_vdso_default})
find_program(DUETOS_HOST_BASH_EXECUTABLE bash)
find_program(DUETOS_HOST_VDSO_CLANG NAMES clang clang-18)
find_program(DUETOS_HOST_VDSO_LD NAMES ld.lld ld.lld-18)
find_program(DUETOS_HOST_VDSO_OBJCOPY NAMES llvm-objcopy llvm-objcopy-18 objcopy)
set(DUETOS_HOST_LINUX_VDSO_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated/generated_linux_vdso.h")
if(DUETOS_HOST_BASH_EXECUTABLE AND DUETOS_HOST_VDSO_CLANG AND DUETOS_HOST_VDSO_LD AND DUETOS_HOST_VDSO_OBJCOPY
   AND NOT WIN32)
    add_custom_command(
        OUTPUT "${DUETOS_HOST_LINUX_VDSO_HEADER}"
        COMMAND "${CMAKE_COMMAND}" -E env
                "CLANG=${DUETOS_HOST_VDSO_CLANG}"
                "LD=${DUETOS_HOST_VDSO_LD}"
                "OBJCOPY=${DUETOS_HOST_VDSO_OBJCOPY}"
                "${DUETOS_HOST_BASH_EXECUTABLE}"
                "${CMAKE_SOURCE_DIR}/../../tools/build/build-linux-vdso.sh"
                "${CMAKE_SOURCE_DIR}/../.."
                "${DUETOS_HOST_LINUX_VDSO_HEADER}"
        DEPENDS "${CMAKE_SOURCE_DIR}/../../tools/build/build-linux-vdso.sh"
                "${CMAKE_SOURCE_DIR}/../../tools/build/embed-blob.py"
                "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/vdso/vdso.S"
                "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/vdso/vdso.lds"
        COMMENT "Generating linux-vdso.so.1 image for host tests"
        VERBATIM
    )
    add_custom_target(duetos_host_linux_vdso DEPENDS "${DUETOS_HOST_LINUX_VDSO_HEADER}")
    set(DUETOS_HOST_HAVE_LINUX_VDSO ON)
elseif(DUETOS_HOST_TESTS_REQUIRE_VDSO)
    message(FATAL_ERROR
        "Linux vDSO generator toolchain not found (need bash, clang, ld.lld, objcopy). "
        "Install lld or pass -DDUETOS_HOST_TESTS_REQUIRE_VDSO=OFF to build without the vDSO ELF checks.")
else()
    message(STATUS "Linux vDSO generator unavailable: test_mm_cow_pagecache_vdso skips its vDSO ELF section")
    set(DUETOS_HOST_HAVE_LINUX_VDSO OFF)
endif()
function(duetos_host_wire_linux_vdso target)
    if(DUETOS_HOST_HAVE_LINUX_VDSO)
        add_dependencies(${target} duetos_host_linux_vdso)
        target_compile_definitions(${target} PRIVATE DUETOS_LINUX_VDSO_HEADER="${DUETOS_HOST_LINUX_VDSO_HEADER}")
    endif()
endfunction()

# ---------------------------------------------------------------------------
# Waves 3-25 finish / integration checkpoint registrations.
# ---------------------------------------------------------------------------
set(DUETOS_HOST_WEB_JS_SOURCES
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
set(DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js_dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js_dom_cssom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js_dom_props.cpp"
)
# Per-CPU LAPIC timer calibration/arming math (kernel/arch/x86_64/timer.h).
add_host_test(timer_percpu_lapic)
target_compile_definitions(test_timer_percpu_lapic PRIVATE DUETOS_HOST_TEST=1)

# Neural policy Q11 thresholds are exact (kernel/env/neural_policy.cpp).
add_host_test(neural_policy_threshold_exact)
target_sources(
    test_neural_policy_threshold_exact
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/env/neural_policy.cpp"
)

if(NOT MSVC)
# RAID-5 runtime block mapper (kernel/drivers/storage/raid.cpp; pulls sched.h, Unix lane only).
add_host_test(storage_raid5_runtime)
target_compile_definitions(test_storage_raid5_runtime PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_storage_raid5_runtime
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/raid.cpp"
)
endif()

# UAS WRITE(16) honours the boot no-disk-write policy (kernel/drivers/usb/msc_scsi.cpp).
add_host_test(storage_uas_boot_no_disk_write)
target_compile_definitions(test_storage_uas_boot_no_disk_write PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_storage_uas_boot_no_disk_write
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/msc_scsi.cpp"
)

# user32 child-window scroll thumb + dialog core (win32_controls.cpp ComputeScrollThumb).
add_host_test(user32_child_scroll_dlg)
target_compile_definitions(test_user32_child_scroll_dlg PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_user32_child_scroll_dlg
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/win32_controls.cpp"
)

# user32_32 image/message/NLS GAP closures.
add_host_test(user32_32_gap_closures)

# gdi32_32.c GAP closures (DLL body compiled out by DUETOS_WAVE25_HOST_TEST).
add_host_test(gdi32_32_gap_closures)

# gdi32_32.c regions, mapping modes and pattern brushes.
add_host_test(gdi32_32_regions_xform)

# kernel32_32 tick-hinted QueryPerformanceCounter extender.
add_host_test(kernel32_32_qpc_hint)

# kernel32_32 growable user heaps (kernel32_32_uheap.h).
add_host_test(kernel32_32_uheap)

# kernel32_32 per-handle transfer lock (kernel32_32_fileio.h): overlapped
# seek + read pairs on one handle never interleave (review G4).
add_host_test(kernel32_32_fileio)

# ole32_32 class registry REGCLS semantics.
add_host_test(ole32_32_clsreg_regcls)

# ole32_32 InprocServer32 resolution cache.
add_host_test(ole32_32_inproc_cache)

# rpcrt4_32 / ole32_32 DCOM wire codecs + client state machine.
add_host_test(rpcrt4_32_dcom_wire)

# gdi32 EqualRgn set semantics.
add_host_test(gdi32_region_equal_set)

# gdi32 scanline fill with dense edge crossings.
add_host_test(gdi32_fill_dense)

# gdi32.c pure clip/region helpers.
add_host_test(gdi32_clip_engine)

# SYS_GDI_EXT kernel/userland struct layout parity.
add_host_test(gdi_ext_abi)

# Kernel GdiTarget rasteriser (drivers/video/win_gdi_raster.h).
add_host_test(win_gdi_raster)

# vcruntime140 C++ EH thrown-object ownership (cxx_rethrow.h).
add_host_test(cxxeh_ownership)

# vcruntime140 catch-object construction (cxx_catch_object.h): MSVC
# __BuildCatchObjectHelper base adjustment of pointer catches (review G5).
add_host_test(cxxeh_catch_object)

# user32 Unicode case mapping tables.
add_host_test(user32_casemap)

# user32 dialog focus model + DS_SETFONT core.
add_host_test(user32_dlg_focus)

# user32 SystemParametersInfo core.
add_host_test(user32_spi)

# user32 keyboard-layout query for MapVirtualKey.
add_host_test(user32_kbd_layout)

# cpufreq Energy Performance Bias MSR knob encoding.
add_host_test(cpufreq_epb)

# Backlight drivers: ACPI video, Intel PWM, eDP AUX, Apple gmux.
add_host_test(backlight_drivers)

# Win32 IOCP file-handle association table (subsystems/win32/file_iocp.h).
add_host_test(win32_file_iocp)

# IOCP extended-ring memory budget (ipc/iocp.h IocpRingLedger, S6).
add_host_test(ipc_iocp_ring_budget_wave26)
target_compile_definitions(test_ipc_iocp_ring_budget_wave26 PRIVATE DUETOS_HOST_TEST=1)

# Win32 file granted-access mask (fs/win32_file_access.h, S5).
add_host_test(win32_file_access_wave26)
target_compile_definitions(test_win32_file_access_wave26 PRIVATE DUETOS_HOST_TEST=1)

# HDA codec-graph output path + PCM sink helpers (drivers/audio/hda_codec_graph.h, hda_pcm.h).
add_host_test(hda_audible_path)
target_compile_definitions(test_hda_audible_path PRIVATE DUETOS_HOST_TEST=1)

# ACPI Notify queue + consumer (aml_eval.cpp Notify op).
add_host_test(acpi_notify_queue)
target_compile_definitions(test_acpi_notify_queue PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_acpi_notify_queue
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/aml_eval.cpp"
)

# JS statement lowering (labels, for-of, destructuring).
add_host_test(web_js_stmt_lowering)
target_sources(
    test_web_js_stmt_lowering
    PRIVATE
        ${DUETOS_HOST_WEB_JS_SOURCES}
)
if(NOT MSVC)
    target_compile_options(test_web_js_stmt_lowering PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# JS ES6: JSON, iterators, classes, destructuring, spread, UTF-16 strings, named groups.
add_host_test(web_js_es6)
target_sources(
    test_web_js_es6
    PRIVATE
        ${DUETOS_HOST_WEB_JS_SOURCES}
)
if(NOT MSVC)
    target_compile_options(test_web_js_es6 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Integer-only binary64 (util/soft_double.h) against the host's double.
add_host_test(soft_double)
target_sources(
    test_soft_double
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
)
if(NOT MSVC)
    target_compile_options(test_soft_double PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# JS numbers: binary64 arithmetic, shortest round-trip text, toFixed, Math, Date sums.
add_host_test(web_js_numbers)
target_sources(test_web_js_numbers PRIVATE ${DUETOS_HOST_WEB_JS_SOURCES})
if(NOT MSVC)
    target_compile_options(test_web_js_numbers PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# JS Date: copy and invalid dates, the text forms, Date.parse of those forms.
add_host_test(web_js_date)
target_sources(test_web_js_date PRIVATE ${DUETOS_HOST_WEB_JS_SOURCES})
if(NOT MSVC)
    target_compile_options(test_web_js_date PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# JS generators and async functions (web/js/coroutine.h). Released arena memory
# is overwritten, so a suspended body that kept a pointer into it is seen.
add_host_test(web_js_coroutines)
target_sources(test_web_js_coroutines PRIVATE ${DUETOS_HOST_WEB_JS_SOURCES})
target_compile_definitions(test_web_js_coroutines PRIVATE DUETOS_JS_ARENA_POISON_RELEASE=1)
if(NOT MSVC)
    target_compile_options(test_web_js_coroutines PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# WHATWG named character references + html/js_dom entity handling.
add_host_test(web_dom_entities)
target_sources(
    test_web_dom_entities
    PRIVATE
        ${DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES}
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/js_dom_selftest.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_dom_entities PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# layout_inline.cpp bounded scratch.
add_host_test(web_inline_bounds)
target_sources(
    test_web_inline_bounds
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_selftest.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_inline_bounds PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# HTML adoption agency / active formatting elements.
add_host_test(web_html_adoption)
target_sources(
    test_web_html_adoption
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_html_adoption PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# CSS-wide keywords, :is()/:where(), !important ordering, box-sizing.
add_host_test(web_css_cascade_wide)
target_sources(
    test_web_css_cascade_wide
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_css_cascade_wide PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Block margin collapsing + border-box layout.
add_host_test(web_layout_pass2)
target_sources(
    test_web_layout_pass2
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_layout_pass2 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Layout depth guard: nested-past-the-guard subtree flattened to plain text.
add_host_test(web_layout_deep)
target_sources(
    test_web_layout_deep
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
)
target_link_libraries(test_web_layout_deep PRIVATE Threads::Threads)
if(NOT MSVC)
    target_compile_options(test_web_layout_deep PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Progressive JPEG (SOF2) + APNG decode.
add_host_test(web_image_pass2)
target_sources(
    test_web_image_pass2
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/jpeg.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/jpeg_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/png.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/png_selftest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/deflate.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_image_pass2 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# js_dom.cpp setTimeout/setInterval/clearTimeout.
add_host_test(web_js_timers)
target_sources(
    test_web_js_timers
    PRIVATE
        ${DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES}
)
# Released script memory is overwritten, so a value kept without a barrier is loud.
target_compile_definitions(test_web_js_timers PRIVATE DUETOS_JS_ARENA_POISON_RELEASE=1)
if(NOT MSVC)
    target_compile_options(test_web_js_timers PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Listener / timer table caps and arena growth (js_dom.cpp).
add_host_test(web_js_dom_caps)
target_sources(
    test_web_js_dom_caps
    PRIVATE
        ${DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES}
)
if(NOT MSVC)
    target_compile_options(test_web_js_dom_caps PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# element.style / element.dataset facades and their layout effect.
add_host_test(web_js_cssom)
target_sources(
    test_web_js_cssom
    PRIVATE
        ${DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES}
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_js_cssom PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# JsDomContextSetLayout geometry seam: getBoundingClientRect / offset* / client* / getComputedStyle.
add_host_test(web_js_geometry)
target_sources(
    test_web_js_geometry
    PRIVATE
        ${DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES}
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_inline.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/layout_flex.cpp"
)
if(NOT MSVC)
    target_compile_options(test_web_js_geometry PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Promise + microtask queue (kernel/web/js/promise.cpp): checkpoints, ordering, combinators, Timeout bound.
add_host_test(web_js_promise)
target_sources(
    test_web_js_promise
    PRIVATE
        ${DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES}
)
if(NOT MSVC)
    target_compile_options(test_web_js_promise PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# What the browser delivers to a page's listeners (kernel/web/js_dom.cpp): key events.
add_host_test(web_js_page_events)
target_sources(test_web_js_page_events PRIVATE ${DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES})
# Released script memory is overwritten, so a value kept without a barrier is loud.
target_compile_definitions(test_web_js_page_events PRIVATE DUETOS_JS_ARENA_POISON_RELEASE=1)
if(NOT MSVC)
    target_compile_options(test_web_js_page_events PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Mirrored properties, event handlers, node facts and insertion methods of page elements.
add_host_test(web_js_dom_props)
target_sources(test_web_js_dom_props PRIVATE ${DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES})
target_compile_definitions(test_web_js_dom_props PRIVATE DUETOS_JS_ARENA_POISON_RELEASE=1)
if(NOT MSVC)
    target_compile_options(test_web_js_dom_props PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# js_dom.cpp host-object kind tags (D-S1: cross-kind `this` / arguments via
# .call/.apply throw TypeError), uncapped collections and text (D-S20), and
# wrapper identity past 256 nodes (D-S21).
add_host_test(web_js_host_kind)
target_sources(
    test_web_js_host_kind
    PRIVATE
        ${DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES}
)
if(NOT MSVC)
    target_compile_options(test_web_js_host_kind PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# COW fork ledger, page-cache core, vDSO vvar + generated vDSO ELF.
add_host_test(mm_cow_pagecache_vdso)
target_compile_definitions(test_mm_cow_pagecache_vdso PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_mm_cow_pagecache_vdso PRIVATE Threads::Threads)
duetos_host_wire_linux_vdso(test_mm_cow_pagecache_vdso)

# Wave 26 review fixes: file-VMA mprotect may-write gate + two-phase protect,
# user fault entry (IF=0 refusal, IRQ-enabled resolve, no file fill while a
# kernel mutex is owned). Production functions from mm/address_space.cpp.
add_host_test(mm_fault_mprotect_wave26)
target_compile_definitions(test_mm_fault_mprotect_wave26 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(mm_fault_mprotect_wave26 mm/address_space.cpp "bool UserPageRangeValid" mfm_user_page_range_valid)
host_kernel_function(mm_fault_mprotect_wave26 mm/address_space.cpp "u16 FindFileVmaMutationLocked" mfm_find_file_vma)
host_kernel_function(mm_fault_mprotect_wave26 mm/address_space.cpp "bool FileVmaReserveMutationLocked" mfm_file_vma_reserve)
host_kernel_function(mm_fault_mprotect_wave26 mm/address_space.cpp "bool SplitFileVmasAtMutationLocked" mfm_split_file_vmas)
host_kernel_function(mm_fault_mprotect_wave26 mm/address_space.cpp "bool AddressSpaceProtectFileRange" mfm_protect_file_range)
host_kernel_function(mm_fault_mprotect_wave26 mm/address_space.cpp "UserFaultResult UserPageFaultTryResolve" mfm_user_fault_try_resolve)

# Wave 26 review fixes: page cache passes the live file size to its backend,
# write(2) vs writeback dirtiness, truncate coherence, bounded eviction scan.
add_host_test(mm_page_cache_coherence_wave26)
target_compile_definitions(test_mm_page_cache_coherence_wave26 PRIVATE DUETOS_HOST_TEST=1)

# Wave 26 review fix K2: linux_file_mmap.cpp backend callbacks use the live
# file size / live FAT32 directory entry. A helper absent from the source
# extracts as an empty fragment so the fixture still builds against older
# trees (the test then fails at runtime instead of at configure).
function(host_kernel_function_optional target source signature output)
    set(path "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${source}")
    file(READ "${path}" contents)
    string(FIND "${contents}" "
${signature}(" start)
    if(start LESS 0)
        file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${output}.inc" CONTENT "
")
        target_include_directories(test_${target} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${path}")
    else()
        host_kernel_function(${target} ${source} "${signature}" ${output})
    endif()
endfunction()
add_host_test(linux_file_mmap_live_size_wave26)
target_compile_definitions(test_linux_file_mmap_live_size_wave26 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(linux_file_mmap_live_size_wave26 subsystems/linux/linux_file_mmap.cpp "bool LiveFat32Entry" lfm_live_fat32_entry)
host_kernel_function(linux_file_mmap_live_size_wave26 subsystems/linux/linux_file_mmap.cpp "i64 FileCtxRead" lfm_file_ctx_read)
host_kernel_function(linux_file_mmap_live_size_wave26 subsystems/linux/linux_file_mmap.cpp "i64 FileCtxWrite" lfm_file_ctx_write)
host_kernel_function(linux_file_mmap_live_size_wave26 subsystems/linux/linux_file_mmap.cpp "void FileCtxDestroy" lfm_file_ctx_destroy)

# Wave 26 review fixes K3/K4: standard-signal coalescing is atomic with the
# pending-bit publication; rollback never drops another signal's siginfo.
add_host_test(linux_signal_send_race_wave26)
target_compile_definitions(test_linux_signal_send_race_wave26 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_signal_send_race_wave26 proc/process.cpp "u64 ProcessLinuxRlimitSigpendingEffective" lss_rlimit_effective)
host_kernel_function(linux_signal_send_race_wave26 proc/process.cpp "i64 ProcessLinuxSignalSend" lss_signal_send)
host_kernel_function(linux_signal_send_race_wave26 proc/process.cpp "void ProcessLinuxSignalUnclaim" lss_signal_unclaim)

# Wave 26 review fix K11: AcpiNotifyRemoveHandler waits out an in-flight drain.
add_host_test(acpi_notify_remove_wave26)
host_kernel_function(acpi_notify_remove_wave26 acpi/acpi_notify.cpp "void DispatchOne" anr_dispatch_one)
host_kernel_function(acpi_notify_remove_wave26 acpi/acpi_notify.cpp "bool AcpiNotifyAddHandler" anr_add_handler)
host_kernel_function(acpi_notify_remove_wave26 acpi/acpi_notify.cpp "void AcpiNotifyRemoveHandler" anr_remove_handler)
host_kernel_function(acpi_notify_remove_wave26 acpi/acpi_notify.cpp "u32 AcpiNotifyDrain" anr_drain)

# Wave 26: TPM sealed-baseline persistence + DTEL event-log source.
add_host_test(tpm_sealed_baseline_wave26)
target_compile_definitions(test_tpm_sealed_baseline_wave26 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_tpm_sealed_baseline_wave26
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_event_log.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_baseline_store.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_measure.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_crb_fde.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_crb.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/kcfi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/me_psp_guard.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_nv.cpp"
)
# The kernel's epoch-counter read path compiled verbatim (TestEpochRealReadPath).
host_kernel_function(tpm_sealed_baseline_wave26 drivers/tpm/tpm_baseline_boot.cpp "template <typename Fn> auto RetryNvBusy" tsb_retry_nv_busy)
host_kernel_function(tpm_sealed_baseline_wave26 drivers/tpm/tpm_baseline_boot.cpp "TpmNvError ReadEpoch" tsb_read_epoch)

# Wave 26: 802.11w SA Query + SAE retransmit timers (same TU set as wpa3_sae_mlme_live_wave25).
add_host_test(wifi_saquery_sae_retrans_wave26)
target_compile_definitions(
    test_wifi_saquery_sae_retrans_wave26
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_FIX_JOURNAL_OFF=1
)
target_include_directories(
    test_wifi_saquery_sae_retrans_wave26
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_sources(
    test_wifi_saquery_sae_retrans_wave26
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/eapol.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/fourway.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wpa3_sae.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/mlme.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wdev.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/mock_isp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/test/fake_ap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_keywrap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/prf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_wifi_saquery_sae_retrans_wave26 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Bluetooth: generic HID 1.11 report-descriptor parser.
add_host_test(bt_hid_report_desc)
target_compile_definitions(test_bt_hid_report_desc PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_hid_report_desc
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid_report_desc.cpp"
)

# Bluetooth: SMP toolbox (AES-CMAC, f4/f5/f6/g2/ah/c1/s1) + constant-time P-256.
add_host_test(bt_smp_crypto)
target_compile_definitions(test_bt_smp_crypto PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_smp_crypto
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/smp_crypto.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
)

# Bluetooth: SMP initiator (LE Secure Connections, legacy, hostile responder).
add_host_test(bt_smp)
target_compile_definitions(test_bt_smp PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_smp
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/smp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/smp_crypto.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
)

# Bluetooth: LE connection manager.
add_host_test(bt_le_conn)
target_compile_definitions(test_bt_le_conn PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_le_conn
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/le_conn.cpp"
)

# Bluetooth: SDP client.
add_host_test(bt_sdp)
target_compile_definitions(test_bt_sdp PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_sdp
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/sdp.cpp"
)

# Bluetooth: BR/EDR Secure Simple Pairing.
add_host_test(bt_ssp)
target_compile_definitions(test_bt_ssp PRIVATE DUETOS_HOST_TEST=1 DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
target_sources(
    test_bt_ssp
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/ssp.cpp"
)

# Bluetooth: SCO/eSCO links.
add_host_test(bt_sco)
target_compile_definitions(test_bt_sco PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_sco
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/sco.cpp"
)

# Bluetooth: HCI command credits/watchdog + LE ACL flow control.
add_host_test(bt_hci_flow)
target_compile_definitions(test_bt_hci_flow PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_hci_flow
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hci_flow.cpp"
)

# Bluetooth: HID-over-GATT end to end.
add_host_test(bt_hogp)
target_compile_definitions(test_bt_hogp PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_hogp
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/l2cap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/gatt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid_report_desc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp"
)

# Bluetooth: input-device trust (no auto-connect / unauthenticated HID injection).
add_host_test(bt_input_trust)
target_compile_definitions(test_bt_input_trust PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_input_trust
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/bt_host_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/le_conn.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/smp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/smp_crypto.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid_report_desc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp"
)

# Wave 26b FL-17: IommuCreateDeviceDomain returns Busy while a same-bdf slot is
# still `destroying` (backend-ID ABA).
add_host_test(iommu_assign_destroying_wave26b)
target_compile_definitions(test_iommu_assign_destroying_wave26b PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_iommu_assign_destroying_wave26b
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd_paging.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/dmar.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/ivrs.cpp"
)
# iommu.cpp is #included by the test (registry slot state is file-local).
target_link_libraries(test_iommu_assign_destroying_wave26b PRIVATE Threads::Threads)

# Wave 26b FL-19: mseal ranges are inherited across fork; DoFork fails ENOMEM
# when the seal copy fails.
add_host_test(linux_mseal_fork_wave26b)
target_compile_definitions(test_linux_mseal_fork_wave26b PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_mseal_fork_wave26b subsystems/linux/extra_syscalls.cpp "bool LinuxMsealInheritForFork" lmf_mseal_inherit)
host_kernel_function(linux_mseal_fork_wave26b subsystems/linux/syscall_clone.cpp "i64 DoFork" lmf_do_fork)
host_kernel_function(linux_mseal_fork_wave26b proc/process.cpp "void TeardownProcessRuntimeResources" lmf_teardown_runtime_resources)

# Wave 26b FL-21: shmdt on an mseal'd range is refused (-EPERM) and leaves the
# attach ledger, segment refcount and page tables untouched. sysv_ipc.cpp is
# #included by the test (the SHM pool and attach ledger helpers are file-local).
add_host_test(linux_shmdt_sealed_wave26b)
target_compile_definitions(test_linux_shmdt_sealed_wave26b PRIVATE DUETOS_HOST_TEST=1)

# Wave 26b FL-23: AHCI RecoverPortSlot holds the port lock across detach,
# COMRESET and re-enumeration (production function compiled verbatim, callees
# are lock-observing fakes).
add_host_test(ahci_recover_lock_wave26b)
target_compile_definitions(test_ahci_recover_lock_wave26b PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(ahci_recover_lock_wave26b drivers/storage/ahci.cpp "bool RecoverPortSlot" ar_recover_port_slot)

# Per-process IOCP ring budget admission is atomic with the charge
# (subsystems/win32/iocp_syscall.cpp IocpCreateForProcess, Fix A3).
add_host_test(win32_iocp_ring_admission_race_wave26)
target_compile_definitions(test_win32_iocp_ring_admission_race_wave26 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(
    win32_iocp_ring_admission_race_wave26
    subsystems/win32/iocp_syscall.cpp
    "i64 IocpCreateForProcessLocked"
    w32_iocp_create_locked
)
host_kernel_function(
    win32_iocp_ring_admission_race_wave26
    subsystems/win32/iocp_syscall.cpp
    "i64 IocpCreateForProcess"
    w32_iocp_create_for_process
)

# FAT32 page-cache identity: directory slot + slot generation, never the
# first cluster (Fix A3). Real FAT32 TUs over a RAM disk + mm/page_cache.cpp.
add_host_test(fs_fat32_page_cache_identity_wave26)
target_compile_definitions(
    test_fs_fat32_page_cache_identity_wave26
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_KDBG_OFF=1
)
target_sources(
    test_fs_fat32_page_cache_identity_wave26
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        # Win32 handles as FAT32 holders + FILE_SHARE_DELETE (fix lane G).
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/win32_fat32_holds.cpp"
)
if(NOT MSVC)
    set_source_files_properties(
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        PROPERTIES COMPILE_OPTIONS "-Wno-conversion;-Wno-sign-conversion"
    )
endif()

# DuetFS node generations move only when the last hard link goes (Fix A3):
# the tracked unlink / rename wrappers of kernel/fs/duetfs.cpp against a
# fake crate with hard links.
add_host_test(fs_duetfs_link_generation_wave26)
target_compile_definitions(test_fs_duetfs_link_generation_wave26 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(fs_duetfs_link_generation_wave26 fs/duetfs.cpp "u64 NodeGenerationKey" dfs_node_generation_key)
host_kernel_function(fs_duetfs_link_generation_wave26 fs/duetfs.cpp "bool RetireNode" dfs_retire_node)
host_kernel_function(fs_duetfs_link_generation_wave26 fs/duetfs.cpp "bool LookupNodeNoFollow" dfs_lookup_node_no_follow)
host_kernel_function_optional(fs_duetfs_link_generation_wave26 fs/duetfs.cpp "u32 RetireIfLastLink" dfs_retire_if_last_link)
host_kernel_function_optional(fs_duetfs_link_generation_wave26 fs/duetfs.cpp "bool ReserveNodeGeneration" dfs_reserve_node_generation)
host_kernel_function_optional(fs_duetfs_link_generation_wave26 fs/duetfs.cpp "u32 PrepareRetireIfLastLink" dfs_prepare_retire_if_last_link)
host_kernel_function(fs_duetfs_link_generation_wave26 fs/duetfs.cpp "u64 DuetFsNodeGeneration" dfs_node_generation)
host_kernel_function(fs_duetfs_link_generation_wave26 fs/duetfs.cpp "u32 DuetFsUnlinkPathTracked" dfs_unlink_path_tracked)
host_kernel_function(fs_duetfs_link_generation_wave26 fs/duetfs.cpp "u32 DuetFsRenameTracked" dfs_rename_tracked)
# fu-modes review: fchmod by node id checks the generation and stores in one hold of the retirement lock.
host_kernel_function(fs_duetfs_link_generation_wave26 fs/duetfs.cpp "u32 DuetFsSetModeTracked" dfs_set_mode_tracked)

# Deep pass C-S2/C-S8 (NVMe): SubmitAndWait matches completions by CID/SQID,
# discards stale CQEs, reclaims a timed-out command (Abort, else CC.EN=0
# reset) before failing; DSM keeps its range page while the controller may
# own it; the panic writer never persists bytes past the payload. Review r1:
# S3 resume takes no queue mutex; a ring-3 crash dump only try-locks the
# staging/queue locks and skips the persist when one is held. Production
# functions compiled verbatim against a fake controller.
add_host_test(storage_nvme_cid_timeout_deep)
target_compile_definitions(test_storage_nvme_cid_timeout_deep PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool CompleteCqSlot" nvc_complete_cq_slot)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "void ConsumeCqSlot" nvc_consume_cq_slot)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool CqeStatusOk" nvc_cqe_status_ok)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "CqeWait WaitForCqe" nvc_wait_for_cqe)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "u16 PostSqe" nvc_post_sqe)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool WaitControllerNotReady" nvc_wait_not_ready)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "void QuiesceController" nvc_quiesce_controller)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "void RecoverTimedOutCommand" nvc_recover_timed_out)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool NvmePanicBypassLocks" nvc_panic_bypass)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "NvmeLockTake NvmeTakeQueueLock" nvc_take_queue_lock)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool SubmitAndWait" nvc_submit_and_wait)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool SubmitDsmTrimInternal" nvc_dsm_trim)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "void BuildPrp" nvc_build_prp)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "i32 NvmeDoIoBounded" nvc_do_io_bounded)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "i32 NvmeDoIo" nvc_do_io)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "u64 PanicWriteChunked" nvc_panic_write_chunked)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "void ResumeController" nvc_resume_controller)
# b1s (deep-pass DP-10): the NVMe suspend-rollback detach race. The resume keeps
# `suspended` set to the end, detach refuses a suspended controller, and the
# resume lock bypass is per CPU and ends before `online` is published;
# test_storage_nvme_cid_timeout_deep compiles the production
# HandleDetachController and NvmeReadSmartLog verbatim.
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool HandleDetachController" nvc_handle_detach)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool NvmeReadSmartLog" nvc_read_smart_log)

# Deep pass C-S3/C-S8 (AHCI): IssueSlot0 runs AHCI 1.3.1 sec 6.2.2.1 recovery
# (ST=0, CR=0, clear errors, COMRESET when needed) before failing, and the
# panic writer DMAs only from a zero-padded bounce page. Production functions
# compiled verbatim against a fake HBA. Review r1: a ring-3 crash dump only
# try-locks the port lock and skips the persist when it is held.
add_host_test(storage_ahci_slot0_recovery_deep)
target_compile_definitions(test_storage_ahci_slot0_recovery_deep PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "bool AhciPollMmio" asr_poll_mmio)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "void ClearPortSerrRw1c" asr_clear_serr)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "bool AhciPortVanished" asr_port_vanished)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "void VolatileZero" asr_volatile_zero)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "bool PortStart" asr_port_start)
host_kernel_function_optional(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "Slot0Recovery Slot0RecoverLocked" asr_slot0_recover)
host_kernel_function_optional(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "void Slot0FailedLocked" asr_slot0_failed)
host_kernel_function_optional(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "bool AhciPanicBypassLocks" asr_panic_bypass)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "bool AhciPanicWriteOnThisCpu" asr_panic_write_on_cpu)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "void AhciPanicWriteBegin" asr_panic_write_begin)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "void AhciPanicWriteEnd" asr_panic_write_end)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "PanicPortLock AhciPanicTakePortLock" asr_panic_take_port_lock)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "bool IssueSlot0" asr_issue_slot0)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "void BuildCmd" asr_build_cmd)
host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "u64 PanicWriteChunked" asr_panic_write_chunked)

# Review r1: minidump.cpp builds every dump into one static buffer; a second
# ring-3 crash while a dump is being persisted is skipped instead of rebuilding
# the buffer under the writer (a real kernel panic still takes it over).
add_host_test(diag_minidump_emit_serialise)
target_compile_definitions(test_diag_minidump_emit_serialise PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(diag_minidump_emit_serialise diag/minidump.cpp "bool MinidumpEmitClaim" mde_emit_claim)
host_kernel_function_optional(diag_minidump_emit_serialise diag/minidump.cpp "void MinidumpEmitRelease" mde_emit_release)
host_kernel_function(diag_minidump_emit_serialise diag/minidump.cpp "void EmitMinidump" mde_emit_minidump)
host_kernel_function(diag_minidump_emit_serialise diag/minidump.cpp "void EmitMinidumpFromTrapFrame" mde_emit_from_trap_frame)

# Deep-pass L3 (D-S3, D-S13, D-S7, B-S5 socket half): native socket handles
# resolve only for their owning process, a process-exit sweep drops only the
# exiting process's own reference, socket refs are generation-tagged, and DNS
# answers are readable only through their query receipt (transaction + owner).
# Real kernel/net/{socket,stack}.cpp under the hosted net shim.
# Links the hosted Rust parser staticlib and compiles the production net TUs
# (GNU builtins / inline asm), so like net_stack_restart it is Unix/Clang only.
if(NOT MSVC)
add_host_test(net_socket_ownership_deep)
target_compile_definitions(test_net_socket_ownership_deep PRIVATE DUETOS_HOST_TEST=1 DUETOS_NET_STUBS_EXTERNAL_PIPES=1)
target_compile_options(
    test_net_socket_ownership_deep
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    test_net_socket_ownership_deep
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_net_socket_ownership_deep
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
)
target_sources(
    test_net_socket_ownership_deep
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_net_socket_ownership_deep duetos_net_parsers_host_rust)
target_link_libraries(
    test_net_socket_ownership_deep
    PRIVATE
        Threads::Threads
        "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
set_property(
    TARGET test_net_socket_ownership_deep
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
endif()

# Deep-pass L3 (B-S5): SCM_RIGHTS in-flight descriptors are keyed by target
# socket incarnation; enqueue after the target's close, or onto a recycled
# slot, is refused. Header-only production queue.
add_host_test(linux_scm_rights_generation_deep)

# Deep-pass L3 (B-S6, B-S27): ftruncate on a memfd holds its fd reference
# across the resize, and the memfd page count never wraps for sizes near
# 2^64. Production functions compiled verbatim against recording fakes.
add_host_test(linux_memfd_lifetime_deep)
target_compile_definitions(test_linux_memfd_lifetime_deep PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_memfd_lifetime_deep subsystems/linux/syscall_fs_mut.cpp "i64 TryFtruncateMemfd" lmd_try_ftruncate_memfd)
host_kernel_function(linux_memfd_lifetime_deep subsystems/linux/extra_syscalls.cpp "bool MemfdPagesForSize" lmd_memfd_pages_for_size)

# Deep-pass wave 2, lane w2b (E-S5, E-S5b, E-S3): Task Manager and
# live-update kill by process PID (not task TID); live-update reload-all
# respawns the recorded source and writable-store images never spawn with
# trusted caps. Production functions compiled verbatim against fakes.
add_host_test(w2b_kill_and_live_update)
host_kernel_function(w2b_kill_and_live_update apps/taskman.cpp "void OnKillConfirm" w2b_taskman_on_kill_confirm)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "void CopyName" w2b_lu_copy_name)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "bool NamesEqual" w2b_lu_names_equal)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "const char* Basename" w2b_lu_basename)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "LiveSlot* FindSlot" w2b_lu_find_slot)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "LiveSlot* GetOrAllocSlot" w2b_lu_get_or_alloc_slot)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "void RetirePriorPid" w2b_lu_retire_prior_pid)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "bool ResolveImage" w2b_lu_resolve_image)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "bool LooksLikeElf64" w2b_lu_looks_like_elf64)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "bool LooksLikePe" w2b_lu_looks_like_pe)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "void SubcmdReload" w2b_lu_subcmd_reload)
host_kernel_function(w2b_kill_and_live_update shell/shell_live_update.cpp "void SubcmdReloadAll" w2b_lu_subcmd_reload_all)

# w2d (C-S7): HID Report Count cap in the gamepad layout walk. Links the
# real hid_gamepad.cpp; a 0xFFFFFFFF count must stay bounded and a layout
# whose Input bits wrap u32 or exceed any deliverable report is rejected.
add_host_test(hid_report_count_cap)
target_compile_definitions(test_hid_report_count_cap PRIVATE DUETOS_HOSTED_TEST=1)
target_sources(test_hid_report_count_cap PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_gamepad.cpp")

# w2d (C-S1): Intel RCS ring consumers must not retain the caller-owned
# GpuInfo Bringup ran against (GpuInit's stack record). Links the real
# intel_gpu.cpp; the probe's record is freed before a ring submission.
add_host_test(intel_info_lifetime)
target_compile_definitions(test_intel_info_lifetime PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_intel_info_lifetime
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_guc.cpp"
)

# d-gpu: the Intel render ring, forcewake and GGTT together, against a fake GT.
if(NOT MSVC)
add_host_test(intel_ring_live)
target_compile_definitions(test_intel_ring_live PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_intel_ring_live
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_guc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_ggtt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_forcewake.cpp"
)
endif()

# w2d (C-S5): virtio-gpu mode reset must not free the scanout backing the CPU
# framebuffer still maps. Links the real virtio_gpu.cpp against a fake
# controlq (VirtioGpuInstallTestControlq seam) and a never-reusing fake frame
# allocator that frees host memory on release.
add_host_test(virtio_gpu_scanout_lifetime)
target_compile_definitions(test_virtio_gpu_scanout_lifetime PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_virtio_gpu_scanout_lifetime
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/virtio_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/display_power.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/dpms.cpp"
)
target_link_libraries(test_virtio_gpu_scanout_lifetime PRIVATE Threads::Threads)

# d-gpu: with two virtio-gpu functions a drivers/gpu restart must leave the
# live desktop alone. Real GpuInit / GpuShutdown over the real driver.
add_host_test(virtio_gpu_second_function)
target_compile_definitions(test_virtio_gpu_second_function PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_virtio_gpu_second_function
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/virtio_gpu.cpp"
)

# w2d (C-S4): virtio-balloon PFN batches the device never acknowledged keep
# their frames held (no FreeFrame, no reuse of desc 0 / the PFN page) until a
# device reset. Links the real virtio_balloon.cpp against fake transport.
add_host_test(virtio_balloon_inflight)
target_compile_definitions(test_virtio_balloon_inflight PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_virtio_balloon_inflight
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/virtio/virtio_balloon.cpp"
)
target_link_libraries(test_virtio_balloon_inflight PRIVATE Threads::Threads)

# w2a (E-S10, E-S11, E-S12, E-S9/S15/S16): freestanding Win32 DLL sources
# (advapi32/ntdll RNG, crypt32, bcrypt, winhttp, wininet, and the
# rpcrt4/rpcrt4_32/ole32/ole32_32 UUID/GUID generators) compiled verbatim
# into C host tests with their int-0x80 syscall wrappers swapped for
# recording mocks (DUETOS_<LIB>_HOST_TEST). GNU inline asm elsewhere in those
# TUs keeps them off MSVC; the production code is LLP64 Win32 C, so the
# strict host conversion/pedantic warnings are relaxed for these targets.
if(NOT MSVC)
    foreach(
        _w2a
        advapi32_rng
        ntdll_rng
        crypt32
        bcrypt
        bcrypt_symmetric
        winhttp
        wininet
        uuid_rpcrt4
        uuid_rpcrt4_32
        uuid_ole32
        uuid_ole32_32
        advapi32_crypthash
        msvcp140_random_device
        ole32_32_dcom_cid
        ws2_32_errno
        advapi32_32_crypthash
    )
        add_executable(test_w2a_${_w2a} test_w2a_${_w2a}.c)
        target_compile_options(
            test_w2a_${_w2a}
            PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                    -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                    -Wno-cast-function-type
        )
        target_link_libraries(test_w2a_${_w2a} PRIVATE Threads::Threads)
        add_test(NAME w2a_${_w2a} COMMAND test_w2a_${_w2a})
    endforeach()

    # shlwapi path helpers, 64-bit and 32-bit, against the shipping sources.
    add_executable(test_shlwapi_paths test_shlwapi_paths.c)
    target_compile_options(
        test_shlwapi_paths
        PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                -Wno-cast-function-type
    )
    add_test(NAME shlwapi_paths COMMAND test_shlwapi_paths)

    # kernel32.dll's duplicate exports of two of those helpers.
    add_executable(test_k32_paths test_k32_paths.c)
    target_compile_options(
        test_k32_paths
        PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                -Wno-cast-function-type -ffunction-sections -fdata-sections
    )
    target_link_options(test_k32_paths PRIVATE "-Wl,--gc-sections")
    add_test(NAME k32_paths COMMAND test_k32_paths)

    # CommandLineToArgvW in shell32.dll and the i386 shell32.dll.
    foreach(_cmdline shell32_cmdline shell32_32_cmdline)
        add_executable(test_${_cmdline} test_shell32_cmdline.c)
        target_compile_options(
            test_${_cmdline}
            PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                    -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                    -Wno-cast-function-type -ffunction-sections -fdata-sections
        )
        target_link_options(test_${_cmdline} PRIVATE "-Wl,--gc-sections")
        add_test(NAME ${_cmdline} COMMAND test_${_cmdline})
    endforeach()
    target_compile_definitions(test_shell32_32_cmdline PRIVATE SHELL32_TEST_32=1)
endif()

# Deep-pass wave 2 lane w2c: capability / credential / namespace gates.
# A-S7/B-S4: SYS_AUDIO_READ requires kCapInput before CaptureStart.
add_host_test(audio_capture_cap_deep)
target_compile_definitions(test_audio_capture_cap_deep PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_audio_capture_cap_deep PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/syscall/audio_syscall.cpp")
# B-S9: Linux credential setters refuse changes they cannot apply.
add_host_test(linux_cred_setters_deep)
target_compile_definitions(test_linux_cred_setters_deep PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_linux_cred_setters_deep PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/syscall_cred.cpp")
# B-S19: Linux tty fd 1/2, sendfile and /dev/tty writes to COM1 require kCapSerialConsole.
add_host_test(linux_tty_serial_cap_deep)
target_compile_definitions(test_linux_tty_serial_cap_deep PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_tty_serial_cap_deep subsystems/linux/syscall_io.cpp "bool LinuxTtySerialWriteAllowed" lts_tty_gate)
host_kernel_function(linux_tty_serial_cap_deep subsystems/linux/syscall_io.cpp "i64 LinuxTtyWriteToSerial" lts_tty_write)
host_kernel_function(linux_tty_serial_cap_deep subsystems/linux/syscall_io.cpp "bool SendfileOutIsReservedTty" lts_sendfile_is_tty)
host_kernel_function(linux_tty_serial_cap_deep subsystems/linux/syscall_io.cpp "i64 SendfileWriteChunk" lts_sendfile_chunk)
host_kernel_function(linux_tty_serial_cap_deep subsystems/linux/syscall_io.cpp "i64 DoWrite" lts_do_write)
host_kernel_function(linux_tty_serial_cap_deep subsystems/linux/syscall_io.cpp "i64 DoSendfile" lts_do_sendfile)
host_kernel_function(linux_tty_serial_cap_deep subsystems/linux/syscall_file.cpp "i64 LinuxWriteVirtualFile" lts_write_virtual_file)
# B-S15: inotify watches resolve through the caller's namespace and stay on their volume.
add_host_test(linux_inotify_namespace_deep)
target_compile_definitions(test_linux_inotify_namespace_deep PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_linux_inotify_namespace_deep PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/inotify.cpp"
                                                         "${CMAKE_SOURCE_DIR}/../../kernel/fs/fs_watch.cpp")

# w2e (D-S2): SMB2/SMB3 message signing. smb2.cpp now signs/verifies through
# smb2_sign.cpp (HMAC-SHA256, AES-128-CMAC, SP800-108 KDF), so the existing
# wave-19 SMB2 target needs those TUs too.
set(_w2e_smb2_sign_srcs
    "${CMAKE_SOURCE_DIR}/../../kernel/net/smb2_sign.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_cmac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
target_sources(test_smb2_client_wave19 PRIVATE ${_w2e_smb2_sign_srcs})
add_host_test(smb2_signing)
target_compile_definitions(test_smb2_signing PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_smb2_signing
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/smb2_auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/smb2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        ${_w2e_smb2_sign_srcs}
)

# w2f (D-S11): web JPEG decoder signed-overflow hardening (saturated DC
# predictor + dequantisation, i64 IDCT). halt_on_error makes any leftover UB
# fail the test in the sanitizer lane instead of only printing a report.
add_host_test(web_jpeg_overflow_w2f)
target_sources(
    test_web_jpeg_overflow_w2f
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/jpeg.cpp"
)
set_tests_properties(
    web_jpeg_overflow_w2f
    PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1"
)

# Deep-pass wave 2, lane w2g (A-S8, A-S9): image guard boot mode resolution,
# gate decision table and block_unsigned fail-closed. Header-only
# (security/guard_boot_policy.h, security/guard_mitigations.h).
add_host_test(w2g_guard_policy)
target_compile_definitions(test_w2g_guard_policy PRIVATE DUETOS_HOST_TEST=1)

# w2f (D-S14): privileged fs.write executor replaces via a verified staging
# copy under the volume lock instead of delete-then-create.
add_host_test(web_priv_fs_write_w2f)
target_compile_definitions(test_web_priv_fs_write_w2f PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_web_priv_fs_write_w2f
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/priv_fs_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/privilege/scope.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
)
target_link_libraries(test_web_priv_fs_write_w2f PRIVATE Threads::Threads)

# w2i (BS1-BS4): loopback-bound TCP listeners never reachable from the wire,
# close() queues the FIN behind unsent data, full-MSS segments with
# timestamps/SACK fit one Ethernet frame, and a peer-half-closed child stays
# accept()able (real stack + TCP TUs, frames injected via NetStackInjectRx).
# Needs the hosted Rust parser staticlib (defined only off MSVC): Unix/Clang only.
if(NOT MSVC)
add_host_test(tcp_w2i_close_mss_accept)
target_compile_definitions(test_tcp_w2i_close_mss_accept PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(
    test_tcp_w2i_close_mss_accept
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    test_tcp_w2i_close_mss_accept
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
# Controllable TickCount() so TCP timer deadlines can expire; prepended after
# host_shim so it shadows host_shim/time/tick.h for this target only.
target_include_directories(
    test_tcp_w2i_close_mss_accept
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/w2i_tick_shim"
)
target_include_directories(
    test_tcp_w2i_close_mss_accept
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
)
target_sources(
    test_tcp_w2i_close_mss_accept
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_tcp_w2i_close_mss_accept duetos_net_parsers_host_rust)
target_link_libraries(
    test_tcp_w2i_close_mss_accept
    PRIVATE
        Threads::Threads
        "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
set_property(
    TARGET test_tcp_w2i_close_mss_accept
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
endif()

# Tests that drive the real TCP / socket / stack TUs through tests/host/tcp_wire_harness.h with a controllable tick
# clock. Extra arguments are compile definitions.
if(NOT MSVC)
function(add_tcp_wire_test name)
    add_host_test(${name})
    target_compile_definitions(test_${name} PRIVATE DUETOS_HOST_TEST=1 ${ARGN})
    target_compile_options(
        test_${name}
        PRIVATE
            -Wno-conversion
            -Wno-sign-conversion
            -Wno-unused-variable
            -Wno-unused-parameter
    )
    target_include_directories(
        test_${name}
        BEFORE
        PRIVATE "${CMAKE_SOURCE_DIR}/w2i_tick_shim" "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
    )
    target_include_directories(test_${name} PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include")
    target_sources(
        test_${name}
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
            "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
            "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
    )
    add_dependencies(test_${name} duetos_net_parsers_host_rust)
    target_link_libraries(test_${name} PRIVATE Threads::Threads "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
    set_property(TARGET test_${name} APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
endfunction()

# Blocking connect / send / recv use the TCB's sequence-checked wait, never a tick-long sleep.
add_tcp_wire_test(tcp_stream_wait DUETOS_NET_STUBS_EXTERNAL_SCHED=1 DUETOS_NET_STUBS_EXTERNAL_WAIT=1)

# Receive window scaling, buffer growth, and reassembly over the whole window.
add_tcp_wire_test(tcp_rwin_scale)

# DNS answer cache and parallel lookups, over the same wire harness.
add_tcp_wire_test(net_dns_cache DUETOS_NET_STUBS_EXTERNAL_SCHED=1 DUETOS_NET_STUBS_EXTERNAL_WAIT=1 DUETOS_HOST_SPIN_HOOK=1)
target_sources(test_net_dns_cache PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_resolve.cpp")
set_tests_properties(net_dns_cache PROPERTIES TIMEOUT 60)

# Security re-audit of the network stack: firewall tracking, mapped addresses, SLAAC, one-copy ingress, slot reuse.
add_tcp_wire_test(net_cve_reaudit DUETOS_NET_STUBS_EXTERNAL_PIPES=1 DUETOS_ENABLE_IPV6_WIRE_HOOK=1)
target_sources(
    test_net_cve_reaudit
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6_wire.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/sock_iocp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
)
endif()

# w2h (U7): HPET disable paths zero the period with the MMIO window, and the
# bounded TSC calibration loop (time/tsc_calibrate.h) ends on a dead, frozen,
# backwards or jumping reference instead of hanging boot.
add_host_test(hpet_tsc_calibrate_w2h)
target_compile_definitions(test_hpet_tsc_calibrate_w2h PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_hpet_tsc_calibrate_w2h PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/arch/x86_64/hpet.cpp")

# w2h (B9): a failed final page-cache writeback retains the dirty data
# (reopen / later-release retry, bounded loud drop) instead of destroying it.
add_host_test(mm_page_cache_retain_w2h)
target_compile_definitions(test_mm_page_cache_retain_w2h PRIVATE DUETOS_HOST_TEST=1)

# w2h (B21): MADV_WIPEONFORK of a COW page gives the child a writable private
# zero page (mm/cow.h CowChildFlagsForFork).
add_host_test(mm_cow_wipeonfork_w2h)
target_compile_definitions(test_mm_cow_wipeonfork_w2h PRIVATE DUETOS_HOST_TEST=1)

# Wave-2 lane w2j: renameat2 flags (EXCHANGE / NOREPLACE never degrade to an
# overwriting rename), truncate / write lengths never narrowed to u32, and
# Linux FS-mutation fs_watch events scoped to their volume. Real RamVol
# (tmpfs.cpp, included by the test) + syscall_fs_mut.cpp functions verbatim.
add_host_test(w2j_rename_fswatch)
target_compile_definitions(test_w2j_rename_fswatch PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "static inline bool RequireFsWrite" w2j_require_fs_write)
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "u64 MutPathLen" w2j_mut_path_len)
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "u32 Fat32VolumeIndexOf" w2j_fat32_volume_index_of)
host_kernel_function_optional(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "void PublishRamVolEvent" w2j_publish_ramvol)
host_kernel_function_optional(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "void PublishDuetFsEvent" w2j_publish_duetfs)
host_kernel_function_optional(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "void PublishFat32Event" w2j_publish_fat32)
host_kernel_function_optional(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "i64 LinuxTruncateLengthError" w2j_truncate_length_error)
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "i64 UnlinkCanonical" w2j_unlink_canonical)
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "i64 MkdirCanonical" w2j_mkdir_canonical)
host_kernel_function_optional(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "bool CopyMutPath" w2j_copy_mut_path)
host_kernel_function_optional(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "i64 LinuxDuetFsReadOnlyCreateError" w2j_ro_create_error)
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "i64 RmdirCanonical" w2j_rmdir_canonical)
host_kernel_function_optional(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "bool Fat32NoReplaceAllow" w2j_fat32_noreplace_allow)
host_kernel_function_optional(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "i64 RenameFlagsError" w2j_rename_flags_error)
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "i64 RenameCanonical" w2j_rename_canonical)
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "i64 DoTruncate" w2j_do_truncate)
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_io.cpp "bool LinuxRegularWriteClamp" w2j_regular_write_clamp)

# d-rofs: a Linux path under a mount (SMB2, NFS, exFAT, ext4, NTFS, stale, read-only) never falls through to FAT32 volume 0.
add_host_test(linux_mount_gate_rofs)
target_compile_definitions(test_linux_mount_gate_rofs PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "static inline bool RequireFsWrite" lmg_require_fs_write)
host_kernel_function_optional(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "static inline bool LinuxFat32MountVisible" lmg_fat32_mount_visible)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "u64 MutPathLen" lmg_mut_path_len)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "bool CopyMutPath" lmg_copy_mut_path)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "bool ResolveRamVolForMutation" lmg_resolve_ramvol)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "bool ResolveDuetFsForMutation" lmg_resolve_duetfs)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "u32 Fat32VolumeIndexOf" lmg_fat32_volume_index_of)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "void PublishRamVolEvent" lmg_publish_ramvol)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "void PublishDuetFsEvent" lmg_publish_duetfs)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "void PublishFat32Event" lmg_publish_fat32)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "const fs::fat32::Volume* ResolveFat32ForMutation" lmg_resolve_fat32)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 LinuxTruncateLengthError" lmg_truncate_length_error)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 DuetFsTruncateErrno" lmg_duetfs_truncate_errno)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 UnlinkCanonical" lmg_unlink)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 MkdirCanonical" lmg_mkdir)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 RmdirCanonical" lmg_rmdir)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "bool Fat32NoReplaceAllow" lmg_noreplace_allow)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 RenameFlagsError" lmg_rename_flags_error)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 RenameCanonical" lmg_rename)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 LinuxDuetFsReadOnlyCreateError" lmg_ro_create_error)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 DoTruncate" lmg_do_truncate)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 DoSymlinkat" lmg_do_symlinkat)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/syscall_pathutil.cpp "const char* StripFatPrefix" lmg_strip_fat_prefix)
host_kernel_function(linux_mount_gate_rofs subsystems/linux/extra_syscalls.cpp "i64 DoNameToHandleAt" lmg_do_name_to_handle_at)
host_kernel_function_optional(linux_mount_gate_rofs subsystems/linux/syscall_fs_mut.cpp "i64 RefusalAfterLookup" lmg_refusal_after_lookup)

# w2n (E-B14/B15/B26/B27/B28): the DX/DirectSound userland DLLs compiled
# verbatim into C host tests that check caller-struct sizes and offsets
# (guard bytes + exact-size heap buffers under ASan). GNU inline asm in the
# DLL TUs keeps them off MSVC; production code is LLP64 Win32 C, so the strict
# host conversion/pedantic warnings are relaxed as for the w2a targets.
if(NOT MSVC)
    foreach(_w2n dxgi d3d11 d3d9 d3d12 dsound mmdevapi)
        add_executable(test_w2n_${_w2n} test_w2n_${_w2n}.c)
        target_compile_options(
            test_w2n_${_w2n}
            PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                    -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                    -Wno-unused-parameter
        )
        add_test(NAME w2n_${_w2n} COMMAND test_w2n_${_w2n})
    endforeach()
else()
    message(STATUS "w2n DX/DirectSound host tests skipped: MSVC builds cannot compile the GNU inline asm in the DLL TUs")
endif()

# --- wave-2 lane w2m (append-only block) ---------------------------------
# Kernel shell: alias expansion honours the caller's buffer capacity (E-B1),
# `!!` / `!N` never recall a history reference (E-B5).
add_host_test(shell_expand_w2m)
target_sources(test_shell_expand_w2m PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_pathutil.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_state.cpp"
)
target_compile_definitions(test_shell_expand_w2m PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_shell_expand_w2m PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# Files trash over the real FAT32 driver: streamed copy keeps the bytes and
# the source until verified (E-B6), cleanup never deletes a file it did not
# create (E-B7), full-path moves act on the subdirectory file (E-B9).
add_host_test(trash_w2m)
target_compile_definitions(test_trash_w2m PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_trash_w2m
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/trash.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
)
target_link_libraries(test_trash_w2m PRIVATE Threads::Threads)

# w2l (C-B7, C-U5): block-layer DMA bounce for non-direct-map buffers (GPT
# install stack sectors), gpt.cpp 512-byte-sector guard, and the IRQ vector
# pool (reserved fixed vectors excluded, freed vectors reusable).
add_host_test(block_dma_bounce_irq_pool)
target_compile_definitions(test_block_dma_bounce_irq_pool PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1)
target_sources(
    test_block_dma_bounce_irq_pool
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/block.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/gpt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)
host_kernel_function(block_dma_bounce_irq_pool arch/x86_64/traps.cpp "void IrqInstall" w2l_irq_install)
host_kernel_function(block_dma_bounce_irq_pool arch/x86_64/traps.cpp "u8 IrqAllocVector" w2l_irq_alloc_vector)
host_kernel_function(block_dma_bounce_irq_pool arch/x86_64/traps.cpp "bool IrqDrainVector" w2l_irq_drain_vector)
host_kernel_function(block_dma_bounce_irq_pool arch/x86_64/traps.cpp "void IrqFreeVector" w2l_irq_free_vector)
target_link_libraries(test_block_dma_bounce_irq_pool PRIVATE Threads::Threads)
# block.cpp now translates through mm::TryVirtToPhys; this older target links
# block.cpp without kernel/mm/page.cpp, so give it the always-fail stub.
target_sources(test_storage_acpi_usb_hardening PRIVATE host_stub_try_virt_to_phys.cpp)
if(NOT MSVC)
# w2l (cycle 3): RAID flush status aggregation (0 / kBlockFlushUnsupported /
# error) against a scripted per-member BlockDeviceFlush shim.
add_host_test(storage_raid_flush_status)
target_compile_definitions(test_storage_raid_flush_status PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_storage_raid_flush_status
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/raid.cpp"
)
endif()

# Lane w2g (deep-pass review of A-S3): boot self-test credential window
# lifecycle. Same sources as auth_persist_wave22, built with boot self-tests
# on so AuthInit opens the window like a debug kernel.
add_host_test(w2g_auth_window)
target_compile_definitions(
    test_w2g_auth_window
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_FIX_JOURNAL_OFF=1
        DUETOS_BOOT_SELFTESTS=1
        DUETOS_W2G_AUTH_WINDOW_TEST=1
)
target_sources(
    test_w2g_auth_window
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac_persist.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_w2g_auth_window PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_w2g_auth_window PRIVATE Threads::Threads)
# w2k (B-B15): REGISTRY.HIV is staged at REGISTRY.TMP and verified before the
# live hive is replaced; load recovers from the staging copy. Real
# registry_hive.cpp against an in-memory FAT32 root with create faults.
add_host_test(w2k_registry_hive_atomic)
target_compile_definitions(test_w2k_registry_hive_atomic PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_w2k_registry_hive_atomic
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/registry_hive.cpp"
)
# w2k (B-B13, B-B14): boot-path A/B accounting loads the persisted ESP record
# before confirming health (epoch / pending survive) and charges a boot
# attempt per pending-slot boot (tries reach 0, GRUB falls back, rollback).
add_host_test(w2k_boot_slot_accounting)
target_link_libraries(test_w2k_boot_slot_accounting PRIVATE Threads::Threads)
target_sources(
    test_w2k_boot_slot_accounting
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/updater.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/boot_slot.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/release_keys.cpp"
)
# L19: updater.cpp resolves the release trust anchors through release_keys.cpp (test-only key table).
target_include_directories(test_w2k_boot_slot_accounting PRIVATE "${CMAKE_SOURCE_DIR}/l19_release_keys")
# dp21 (DP-21 KPTI groundwork): Meltdown verdict (AMD/Hygon never affected,
# others unless ARCH_CAPABILITIES.RDCL_NO) that gates the KPTI decision.
add_host_test(dp21_meltdown_detect)
# dp23 (DP-23 dormant services): readiness state machine, boot-report line
# format, the real lifecycle broker parking serviced/execd Dormant (start order
# satisfied, Connect refused), and the compat-launch clamp to the manifest row.
add_host_test(dp23_service_readiness)
target_compile_definitions(test_dp23_service_readiness PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_dp23_service_readiness
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_lifecycle_broker.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_manifest.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/service_transition.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
target_link_libraries(test_dp23_service_readiness PRIVATE Threads::Threads)
# w2h (review B1 of 3c8c4006): a deleted / renamed-over RamVol file's
# path-keyed page-cache object is never revived for, or written back into,
# a new file under the same name. Real tmpfs.cpp + page_cache.cpp verbatim.
add_host_test(ramvol_page_cache_gone_w2h)
target_compile_definitions(test_ramvol_page_cache_gone_w2h PRIVATE DUETOS_HOST_TEST=1)
# w2j: the kernel half of the DuetFS metadata lock refuses (fail closed)
# inside a critical section instead of letting the FFI call run unlocked.
add_host_test(w2j_duetfs_meta_lock)
target_compile_definitions(test_w2j_duetfs_meta_lock PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(w2j_duetfs_meta_lock fs/duetfs_block_dev.cpp "extern \"C\" u32 duetos_duetfs_meta_lock" w2j_meta_lock)
host_kernel_function(w2j_duetfs_meta_lock fs/duetfs_block_dev.cpp "extern \"C\" void duetos_duetfs_meta_unlock" w2j_meta_unlock)
# w2j review follow-up: DuetFS truncate errnos and ftruncate in w2j_rename_fswatch.
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "i64 DuetFsTruncateErrno" w2j_duetfs_truncate_errno)
host_kernel_function(w2j_rename_fswatch subsystems/linux/syscall_fs_mut.cpp "i64 DoFtruncate" w2j_do_ftruncate)
# w2m: Dispatch recursion caps are per invocation chain, not shared statics
# (Dispatch runs on several tasks: ShellSubmit input paths and drsh).
add_host_test(shell_depth_w2m)
target_sources(test_shell_depth_w2m PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_depth.cpp")
target_compile_definitions(test_shell_depth_w2m PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_shell_depth_w2m PRIVATE Threads::Threads)
# w2m: Files builds volume paths only from exactly-known names (a 127-byte
# decoded LFN may be cut) and refuses overflow instead of cutting.
add_host_test(files_path_w2m)

# w2m: session restore accepts the saved volume path of a subdirectory image.
add_host_test(session_image_path_w2m)
# dp22 (DP-22): signed privileged-origin policy. Real policy parser + the real
# firmware-package envelope / FWSG RSA verifier and trust root + crypto, fed
# the dev-signed fixtures from tools/build/priv-origin-sign.py.
add_host_test(priv_origin_policy_dp22)
target_include_directories(test_priv_origin_policy_dp22 BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
target_sources(
    test_priv_origin_policy_dp22
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/priv_origin_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/privileged/origin_predicate.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/firmware_package.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/privilege/scope.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
)

# w2m: console capture is per task (a drsh capture never takes another
# task's output) and nests per task.
add_host_test(console_capture_w2m)
target_sources(test_console_capture_w2m PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_capture.cpp")
target_compile_definitions(test_console_capture_w2m PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_console_capture_w2m PRIVATE Threads::Threads)

# w2m: the Files trash worker slot runs one job at a time and refuses the rest.
add_host_test(files_job_w2m)
target_link_libraries(test_files_job_w2m PRIVATE Threads::Threads)

# L05: Notes document identity + lossy-load filter (kernel/apps/notes_doc.h);
# an opened file is never saved into the user's own notes.
add_host_test(notes_doc)
# L05: Files opens non-launchable files by content in every view; an empty
# stage is refused (kernel/apps/files.h PickMemOpenTarget).
add_host_test(files_mem_open)
# L05: trash original-path record codec (kernel/apps/trash_origin.h); decode
# fails closed so a bad record only degrades a restore to the volume root.
add_host_test(trash_origin)

# w2h2: RamVol page-cache identity is a never-reused node id; the race
# windows of the old deferred "gone" note are driven deterministically and a
# two-thread unlink/recreate/mmap stress runs on real locks (TSan).
target_link_libraries(test_ramvol_page_cache_gone_w2h PRIVATE Threads::Threads)
# w2h2: runtime HPET watchdog demotes a stalled HPET clocksource (real
# timekeeper.cpp + clocksource.cpp, fake HPET / tick / cyclic).
add_host_test(timekeeper_hpet_watchdog_w2h2)
target_compile_definitions(test_timekeeper_hpet_watchdog_w2h2 PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_timekeeper_hpet_watchdog_w2h2 PRIVATE Threads::Threads)

# dp22b (DP-22 review fix): one privileged-origin signing root per build.
# The dp22 test is the Debug flavour (dev root); the release test is built
# twice, without and with a stand-in production DUETOS_FW_TRUST_ROOT_HEADER,
# and proves the committed dev key never authorises a release policy.
target_compile_definitions(test_priv_origin_policy_dp22 PRIVATE DUETOS_BUILD_FLAVOR=1 DUETOS_FW_REQUIRE_SIGNATURE=0)
set(_dp22b_policy_sources
    "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/priv_origin_policy.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/privileged/origin_predicate.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/loader/firmware_package.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp")
foreach(_dp22b_variant priv_origin_policy_release_dp22b priv_origin_policy_release_prodroot_dp22b)
    add_executable(test_${_dp22b_variant} test_priv_origin_policy_release_dp22b.cpp ${_dp22b_policy_sources})
    target_link_libraries(test_${_dp22b_variant} PRIVATE host_test_helper)
    target_include_directories(test_${_dp22b_variant} BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
    target_compile_definitions(test_${_dp22b_variant} PRIVATE DUETOS_BUILD_FLAVOR=2 DUETOS_FW_REQUIRE_SIGNATURE=1)
    add_test(NAME ${_dp22b_variant} COMMAND test_${_dp22b_variant})
endforeach()
target_compile_definitions(
    test_priv_origin_policy_release_prodroot_dp22b
    PRIVATE "DUETOS_FW_TRUST_ROOT_HEADER=\"${CMAKE_CURRENT_SOURCE_DIR}/priv_origin_prod_root_dp22b.h\"")
# dp22b: browser ParseUrl rejects ports > 65535 without u32 wrap-around.
add_host_test(browser_parse_url_dp22b)
host_kernel_function(browser_parse_url_dp22b apps/browser.cpp "ParsedUrl ParseUrl" dp22b_parse_url)
# dp21 (DP-21 KPTI): user/kernel root pair construction + invariants
# (user root maps no kernel page outside the entry set; both roots agree on
# the user half), CR3 encoding, kpti= decision table.
add_host_test(dp21_kpti_roots)

# w2f2: the FAT32 mount-time shared-chain scan is exact past 1 Mi clusters
# (windowed bitmap + batched candidates): aliased first clusters are not
# shared, >64 torn-rename twins are all retired, and an incomplete scan
# inhibits frees for that mount only. 5 GiB sparse RAM-disk volume.
add_host_test(fat32_mount_scan_w2f2)
target_compile_definitions(test_fat32_mount_scan_w2f2 PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_mount_scan_w2f2
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
)
target_link_libraries(test_fat32_mount_scan_w2f2 PRIVATE Threads::Threads)
# w2h2: ...and on the Backwards path the replacement starts above every value
# MonotonicNs() returned (same fixture, one demotion per process).
add_host_test(timekeeper_hpet_backwards_w2h2)
target_compile_definitions(test_timekeeper_hpet_backwards_w2h2 PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_timekeeper_hpet_backwards_w2h2 PRIVATE Threads::Threads)
# w2h2: the gone test runs the real FileCtxDestroy from linux_file_mmap.cpp.
host_kernel_function(ramvol_page_cache_gone_w2h subsystems/linux/linux_file_mmap.cpp "void FileCtxDestroy" w2h_file_ctx_destroy)
host_kernel_function(ramvol_page_cache_gone_w2h subsystems/linux/linux_file_mmap.cpp "bool BackingIsPageCached" w2h_backing_is_cached)
host_kernel_function(ramvol_page_cache_gone_w2h subsystems/linux/linux_file_mmap.cpp "bool BackingIsWritable" w2h_backing_is_writable)
host_kernel_function(ramvol_page_cache_gone_w2h subsystems/linux/linux_file_mmap.cpp "mm::PageCacheFileIdentity IdentityOf" w2h_identity_of)
host_kernel_function(ramvol_page_cache_gone_w2h subsystems/linux/linux_file_mmap.cpp "u64 LiveSize" w2h_live_size)
host_kernel_function(ramvol_page_cache_gone_w2h subsystems/linux/linux_file_mmap.cpp "i64 LinuxMmapFilePageCached" w2h_linux_mmap_file)
# w2h2: ...and one forward glitch of the counter never freezes MonotonicNs().
add_host_test(timekeeper_hpet_glitch_w2h2)
target_compile_definitions(test_timekeeper_hpet_glitch_w2h2 PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_timekeeper_hpet_glitch_w2h2 PRIVATE Threads::Threads)
# dp22b: RSA-4096 (the widest legal trust root) verifies through the real
# 128-limb BigInt; flipped signature / message / modulus bits do not.
add_host_test(rsa4096_bigint_dp22b)
target_include_directories(test_rsa4096_bigint_dp22b BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
target_sources(
    test_rsa4096_bigint_dp22b
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp")
# w2o: sched::CurrentTask() migration safety (preempt + steal between the
# GSBASE read and the current_task load) and AdaptiveMutex publication
# coherence at every interrupt window of a Lock/Unlock pair.
add_host_test(sched_current_task_migration_w2o)
host_kernel_function(sched_current_task_migration_w2o sched/sched.cpp "Task* CurrentTask" w2o_current_task)
host_kernel_function(sched_current_task_migration_w2o sched/sched.cpp "u64 CurrentTaskId" w2o_current_task_id)
host_kernel_function(sched_current_task_migration_w2o sync/adaptive_mutex.cpp "void PublishOwner" w2o_publish_owner)
host_kernel_function(sched_current_task_migration_w2o sync/adaptive_mutex.cpp "void AdaptiveMutexLock" w2o_adaptive_lock)
host_kernel_function(sched_current_task_migration_w2o sync/adaptive_mutex.cpp "void AdaptiveMutexUnlock" w2o_adaptive_unlock)

# dp21 (DP-21 KPTI review fix): user-PCID flush marking at the CR3-reload
# flush sites, compiled from the kernel sources; models a PCID-tagged TLB so
# a fork COW write-protect followed by a NOFLUSH return must see the flush.
add_host_test(dp21_kpti_tlb)
host_kernel_function(dp21_kpti_tlb mm/address_space.cpp "void ReloadCr3" dp21_reload_cr3)
host_kernel_function(dp21_kpti_tlb arch/x86_64/smp.cpp "void FlushLocalCr3Callback" dp21_flush_local_cr3_callback)

# w2k: NT translator NtTerminateProcess(self) ends the whole process via
# SchedKillByProcess; NtTerminateThread still ends only the caller.
add_host_test(w2k_nt_terminate_process)
target_compile_definitions(test_w2k_nt_terminate_process PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(w2k_nt_terminate_process subsystems/translation/translate.cpp "i64 NtDoTerminateThread" w2k_nt_terminate_thread)
host_kernel_function(w2k_nt_terminate_process subsystems/translation/translate.cpp "i64 NtDoTerminateProcess" w2k_nt_terminate_process)
# w2k: the Linux group exit status is write-once (exit_group / fatal signal /
# final-reap fallback); a thread-only exit(2) never overwrites it.
add_host_test(w2k_linux_group_exit_status)
target_compile_definitions(test_w2k_linux_group_exit_status PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(w2k_linux_group_exit_status proc/process.cpp "bool ProcessLinuxPublishGroupExit" w2k_publish_group_exit)
host_kernel_function(w2k_linux_group_exit_status proc/process.cpp "void ProcessLinuxRecordThreadExit" w2k_record_thread_exit)
host_kernel_function(w2k_linux_group_exit_status proc/process.cpp "void LinuxFinalizeGroupExit" w2k_finalize_group_exit)
host_kernel_function(w2k_linux_group_exit_status subsystems/linux/syscall_proc.cpp "i64 DoExitGroup" w2k_do_exit_group)
host_kernel_function(w2k_linux_group_exit_status subsystems/linux/syscall_proc.cpp "i64 DoExit" w2k_do_exit)
# w2k (review): the hive frame carries a CRC-32 (kernel/util/crc32.cpp).
target_sources(test_w2k_registry_hive_atomic PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp")
# w2k: installer post-mkfs DuetFS check: only probe == 1 is DuetFS;
# kProbeRefused is retried once and never read as a verdict.
add_host_test(w2k_installer_duetfs_probe)
target_compile_definitions(test_w2k_installer_duetfs_probe PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(w2k_installer_duetfs_probe fs/installer.cpp "bool DuetFsProbeConfirms" w2k_duetfs_probe_confirms)
# w2k: FindBootSlotVolume follows fat32::Fat32EspVolume (w2r slice 2).
host_kernel_function(w2k_installer_duetfs_probe fs/installer.cpp "const fat32::Volume* FindBootSlotVolume" w2k_find_boot_slot_volume)
# w2k (review): heartbeat persist retries re-persist the charged record.
host_kernel_function(w2k_boot_slot_accounting diag/heartbeat.cpp "::duetos::fs::updater::UpdateStatus BootSlotTransition" w2k_boot_slot_transition)
host_kernel_function(w2k_boot_slot_accounting diag/heartbeat.cpp "bool BootSlotNoVolumeHandled" w2k_boot_slot_no_volume)
host_kernel_function(w2k_boot_slot_accounting fs/installer.cpp "bool BootSlotLayoutPresent" w2k_boot_slot_layout_present)
host_kernel_function(w2k_boot_slot_accounting fs/installer.cpp "bool BootSlotLayoutPresentBestEffort" w2k_boot_slot_layout_present_best_effort)

# w2r: sealing lane slice 1 - the system-reserved path gate inside the FAT32
# mutators (fs/system_reserved.{h,cpp}, fs/fat32_reserved.cpp). Real FAT32 on
# two RAM disks; guard.cpp SaveDiskExceptions and tpm_baseline_boot.cpp
# SaveStore compiled verbatim; a source scan proves no syscall / subsystem /
# file_route TU takes SystemFileWriteScope.
add_host_test(system_reserved_w2r)
target_compile_definitions(
    test_system_reserved_w2r
    PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1 W2R_KERNEL_DIR="${CMAKE_SOURCE_DIR}/../../kernel"
)
target_sources(
    test_system_reserved_w2r
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
)
target_link_libraries(test_system_reserved_w2r PRIVATE Threads::Threads)
host_kernel_function(system_reserved_w2r security/guard.cpp "const fs::fat32::Volume* FindDuetOsVolume" w2r_guard_find_volume)
host_kernel_function(system_reserved_w2r security/guard.cpp "void SaveDiskExceptions" w2r_guard_save_disk_exceptions)
host_kernel_function(system_reserved_w2r drivers/tpm/tpm_baseline_boot.cpp "const fs::fat32::Volume* FindDuetOsVolume" w2r_tpm_find_volume)
host_kernel_function(system_reserved_w2r drivers/tpm/tpm_baseline_boot.cpp "bool SaveStore" w2r_tpm_save_store)
target_sources(test_system_reserved_w2r PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/boot_slot.cpp")
host_kernel_function(system_reserved_w2r fs/installer.cpp "bool WriteFileReplacing" w2r_inst_write_file_replacing)
host_kernel_function(system_reserved_w2r fs/installer.cpp "bool EnsureEspDir" w2r_inst_ensure_esp_dir)
host_kernel_function(system_reserved_w2r fs/installer.cpp "bool WriteEspBootSkeleton" w2r_inst_write_esp_boot_skeleton)
host_kernel_function(system_reserved_w2r fs/installer.cpp "bool StageFileVerified" w2r_inst_stage_file_verified)
host_kernel_function(system_reserved_w2r fs/installer.cpp "bool StageFileWithProgress" w2r_inst_stage_file_with_progress)
host_kernel_function(system_reserved_w2r fs/installer.cpp "bool HasBootLayout" w2r_inst_has_boot_layout)
host_kernel_function(system_reserved_w2r fs/installer.cpp "u64 GenerateGrubCfg" w2r_inst_generate_grub_cfg)
host_kernel_function(system_reserved_w2r fs/installer.cpp "bool PersistSlotStateWithRoot" w2r_inst_persist_slot_state_with_root)
host_kernel_function(system_reserved_w2r fs/installer.cpp "bool StageBootArtifacts" w2r_inst_stage_boot_artifacts)
host_kernel_function(system_reserved_w2r fs/installer.cpp "bool RecoverBootSlotFiles" w2r_inst_recover_boot_slot_files)
# w2r slice 2: system-volume selection from the install record (SYSVOL.DAT,
# fs/system_volume.cpp) on five RAM disks (three GPT partitions, two
# whole-device), GPT registry and partition mapping stubbed; and the gate
# narrowed to marker volumes plus the selected system volume / ESP.
add_host_test(system_volume_w2r)
target_compile_definitions(test_system_volume_w2r PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_system_volume_w2r
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_volume.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)
target_link_libraries(test_system_volume_w2r PRIVATE Threads::Threads)
# The gate's state and checks live in kernel/fs/fat32_reserved.cpp, which
# every target compiling the FAT32 mutators must link. Deferred to the end of
# this directory so targets other lanes append after this block are covered.
function(w2r_link_fat32_reserved)
    get_property(_w2r_targets DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" PROPERTY BUILDSYSTEM_TARGETS)
    foreach(_w2r_t IN LISTS _w2r_targets)
        get_target_property(_w2r_srcs ${_w2r_t} SOURCES)
        if(NOT _w2r_srcs)
            continue()
        endif()
        string(FIND "${_w2r_srcs}" "kernel/fs/fat32_write.cpp" _w2r_write)
        string(FIND "${_w2r_srcs}" "kernel/fs/fat32_reserved.cpp" _w2r_have)
        if(_w2r_write GREATER -1 AND _w2r_have EQUAL -1)
            target_sources(${_w2r_t} PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_reserved.cpp")
        endif()
        # installer.cpp / updater.cpp take fs::SystemFileWriteScope; targets
        # that compile them over a stubbed FAT32 (no fat32.cpp) get a no-op.
        string(FIND "${_w2r_srcs}" "kernel/fs/updater.cpp" _w2r_upd)
        string(FIND "${_w2r_srcs}" "kernel/fs/installer.cpp" _w2r_ins)
        string(FIND "${_w2r_srcs}" "kernel/fs/system_reserved.cpp" _w2r_real)
        if((_w2r_upd GREATER -1 OR _w2r_ins GREATER -1) AND _w2r_real EQUAL -1)
            target_sources(${_w2r_t} PRIVATE "${CMAKE_SOURCE_DIR}/test_system_reserved_scope_stub_w2r.cpp")
        endif()
    endforeach()
endfunction()
cmake_language(DEFER CALL w2r_link_fat32_reserved)
# w2k (review): group exit status is one atomic word; decoder for the test.
host_kernel_function(w2k_linux_group_exit_status proc/process.cpp "LinuxGroupExitStatus ProcessLinuxGroupExitStatus" w2k_group_exit_status)

# w2s: kernel shell secrets and shared Dispatch state (deep-pass wave 2).
# The crash-trace record of a command holds the hash of a known command name
# and argc only, never an argument (TraceShellCommand compiled verbatim).
add_host_test(shell_trace_w2s)
host_kernel_function(shell_trace_w2s shell/shell_dispatch.cpp "void TraceShellCommand" w2s_trace_shell_command)
# Secret arguments stay masked (echo) and out of history after alias and
# $VAR expansion: real shell_state.cpp + shell_secret_line.h.
add_host_test(shell_secret_w2s)
target_sources(test_shell_secret_w2s PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_pathutil.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_state.cpp"
)
target_compile_definitions(test_shell_secret_w2s PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_shell_secret_w2s PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
# Concurrent builtin pipes on different Dispatch chains never share a
# capture buffer or a pipe file. Run under TSan as well as ASan.
add_host_test(shell_pipe_w2s)
target_sources(
    test_shell_pipe_w2s
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_pipe.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_depth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_capture.cpp"
)
target_compile_definitions(test_shell_pipe_w2s PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_shell_pipe_w2s PRIVATE Threads::Threads)
# The flat tmpfs API (per-chain pipe files, console + drsh + boot.log sink)
# is locked: concurrent create / write / read / unlink never cross files.
# Real tmpfs.cpp included by the test. Run under TSan as well as ASan.
add_host_test(shell_tmpfs_w2s)
target_compile_definitions(test_shell_tmpfs_w2s PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_shell_tmpfs_w2s PRIVATE Threads::Threads)
# dp21 cycle 3: the TLB test also scans smp.cpp / address_space.cpp so every
# CR3 reload and invlpg site carries its user-PCID flush mark.
target_compile_definitions(test_dp21_kpti_tlb PRIVATE DP21_KERNEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../kernel")

# dp21 cycle 3: user GS-base ceiling (sched override setter, context restore
# of IA32_KERNEL_GS_BASE, EnterUserMode* stubs).
add_host_test(dp21_user_gs_base)

# w2t: TPM 2.0 NV monotonic counters (kernel/drivers/tpm/tpm_nv.{h,cpp} +
# the NV half of tpm_wire.h's allow-list and Owner-range submission gate):
# golden command bytes, counter Name, hostile/truncated/oversized replies,
# response-code classification, and Ensure/Read/Increment against a fake TPM.
add_host_test(tpm_nv_w2t)
target_sources(
    test_tpm_nv_w2t
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tpm/tpm_nv.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
# w2s: Dispatch's Tokenize (reports a token past kMaxArgs) for the trace test.
host_kernel_function(shell_trace_w2s shell/shell_dispatch.cpp "u32 Tokenize" w2s_tokenize)
# w2p: per-CPU "resolve, then access" sequences pinned with
# cpu::CurrentCpuPinned (IRQs masked across resolve + access). The real
# sched.cpp / address_space.cpp functions run against a two-CPU model that
# preempts and migrates the task at every interrupt window they expose.
add_host_test(sched_percpu_pinned_w2p)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "inline Task* Current" w2p_current)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "void MaybeFinalizeCurrentCancellation" w2p_maybe_finalize)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "bool CancellationDeferEnterCurrent" w2p_defer_enter)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "void CancellationDeferLeaveCurrent" w2p_defer_leave)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "u32 SchedCurrentTaskTakeUserWork" w2p_take_user_work)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "u64 SchedCurrentKernelStackTop" w2p_kstack_top)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "u64 SchedPublishCurrentKernelStackTop" w2p_publish_kstack)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "ScopedSyscallServiceAccounting::ScopedSyscallServiceAccounting" w2p_syscall_acct_ctor)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "ScopedSyscallServiceAccounting::~ScopedSyscallServiceAccounting" w2p_syscall_acct_dtor)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "void SetNeedResched" w2p_set_need_resched)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "bool TakeNeedResched" w2p_take_need_resched)
host_kernel_function(sched_percpu_pinned_w2p sched/sched.cpp "DUETOS_NO_SANITIZE_WRAP inline void SchedCpuIncLive" w2p_inc_live)
host_kernel_function(sched_percpu_pinned_w2p mm/address_space.cpp "AddressSpace* AddressSpaceCurrent" w2p_as_current)
# w2p (dp21 follow-up): the real sched.cpp user GS-base setter, entry clamp
# and resume-side MSR restore (pinned; refusal reported after the pin).
add_host_test(user_gs_base_sched_w2p)
host_kernel_function(user_gs_base_sched_w2p sched/sched.cpp "void ReportRefusedUserGsBase" w2p_gs_report)
host_kernel_function(user_gs_base_sched_w2p sched/sched.cpp "bool SchedSetUserGsOverride" w2p_gs_set_override)
host_kernel_function(user_gs_base_sched_w2p sched/sched.cpp "u64 SchedSanitizeEntryGsBase" w2p_gs_sanitize_entry)
host_kernel_function(user_gs_base_sched_w2p sched/sched.cpp "void RestoreResumedUserSegmentBases" w2p_gs_restore)
# w2p: one ring-3 RFLAGS allow-list (arch/x86_64/user_rflags.h) for
# rt_sigreturn, SYS_THREAD_SET_CONTEXT and the debugger register write.
add_host_test(user_rflags_w2p)
target_compile_definitions(test_user_rflags_w2p PRIVATE W2P_KERNEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../kernel")
# w2p (review fix): AddressSpaceActivate keeps CR3, current_as and the
# active_cpu_mask bit on one CPU under a preempt + migrate at each window
# it opens (only the pin's closing sti once fixed).
add_host_test(as_activate_pinned_w2p)
host_kernel_function(as_activate_pinned_w2p mm/address_space.cpp "void AddressSpaceActivate" w2p_as_activate)

# w2u: install grant on the block write guard (real block.cpp through
# BlockDeviceWrite) and the FAT32 FAT-size formula (fatgen103 halving step).
add_host_test(install_grant_w2u)
target_compile_definitions(test_install_grant_w2u PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1)
target_sources(test_install_grant_w2u PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/block.cpp")
# w2u (review of a053f0d1): the production FindBitmapHome keeps the frame
# bitmap off the slid blob range FrameAllocatorInit derives (linked blob +
# kaslr_slide) when the UEFI loader leaves kernel_blob_phys_* empty.
add_host_test(frame_bitmap_home_w2u)
target_compile_definitions(test_frame_bitmap_home_w2u PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(frame_bitmap_home_w2u mm/frame_allocator.cpp "bool SlidBlobRange" w2u_slid_blob_range)
host_kernel_function(frame_bitmap_home_w2u mm/frame_allocator.cpp "u64 FindBitmapHome" w2u_find_bitmap_home)
add_host_test(fat32_fat_size_w2u)
target_compile_definitions(test_fat32_fat_size_w2u PRIVATE DUETOS_HOST_TEST=1 DUETOS_KERNEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../kernel")

# s4 (sealing slice 4): sealed install root key (SEALKEY.DAT: TPM PolicyPCR or
# Argon2id boot passphrase, HKDF subkeys, authenticated metadata + binding) and
# the durable auth store (AUTH.DUE: AEAD under K_auth, epoch == TPM NV counter,
# stage -> increment -> rename crash windows), over a fake volume + TPM; then
# auth.cpp's sealed-store bridge (migration, restore, replay block, locked
# store) driven through the real seal core.
add_host_test(seal_key_s4)
target_compile_definitions(test_seal_key_s4 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_seal_key_s4
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_key.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_store.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
add_host_test(chacha_aead_result)
target_compile_definitions(test_chacha_aead_result PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_chacha_aead_result
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
)
add_test(
    NAME aead_caller_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-aead-caller-contract.py"
            --repo-root "${CMAKE_SOURCE_DIR}/../.."
)
add_host_test(auth_sealed_s4)
target_compile_definitions(test_auth_sealed_s4 PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1)
target_sources(
    test_auth_sealed_s4
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac_persist.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_key.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_store.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_auth_sealed_s4 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_auth_sealed_s4 PRIVATE Threads::Threads)
# Tri-state root-file lookup the seal glue reads its files through (Mythos fix 1):
# a failed directory read is Error, never Absent.
add_host_test(seal_lookup_s4)
target_compile_definitions(test_seal_lookup_s4 PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_seal_lookup_s4
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_volume.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)
target_link_libraries(test_seal_lookup_s4 PRIVATE Threads::Threads)
# The boot-time sealing glue executed end to end (Mythos fix B): confirmed
# operator re-provision, the Local-keyboard-only gate, failures midway ending
# RAM-only, the Downgraded discard; fake TPM + fake system volume.
add_host_test(seal_boot_s4)
target_compile_definitions(test_seal_boot_s4 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_seal_boot_s4
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_boot.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_key.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_store.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)

# W4-2: RBAC sealed store (/RBAC.DUE under K_rbac, TPM NV rollback counter,
# per-boot random RAM key, and one-time legacy constant-key migration).
add_host_test(rbac_sealed_w4)
target_compile_definitions(test_rbac_sealed_w4 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_rbac_sealed_w4
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac_persist.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_key.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_store.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_rbac_sealed_w4 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_rbac_sealed_w4 PRIVATE Threads::Threads)
add_test(
    NAME rbac_seal_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-rbac-seal-contract.py"
)

# b2f: a FAT32 chain link that cannot be read (or is free / reserved / bad /
# out of range) is an I/O error, never the end of the chain. A fault device
# fails chosen FAT-sector reads (incl. fail-then-succeed); create, append,
# rmdir, truncate, write and read must abort without rewriting a link.
add_host_test(fat32_link_error_b2f)
target_compile_definitions(test_fat32_link_error_b2f PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_link_error_b2f
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
)
target_link_libraries(test_fat32_link_error_b2f PRIVATE Threads::Threads)

# b1s (deep-pass DP-19b/DP-19c): virtio-blk re-initialises after a quiesce and
# its polling mode yields then sleeps instead of spinning.
add_host_test(virtio_blk_dp19)
target_compile_definitions(test_virtio_blk_dp19 PRIVATE DUETOS_HOST_TEST=1 DUETOS_KERNEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../kernel")
host_kernel_function(virtio_blk_dp19 drivers/virtio/virtio_blk.cpp "i32 ClaimSlot" vbd_claim_slot)
host_kernel_function(virtio_blk_dp19 drivers/virtio/virtio_blk.cpp "void QuiesceDevice" vbd_quiesce_device)
host_kernel_function(virtio_blk_dp19 drivers/virtio/virtio_blk.cpp "bool VirtioBlkTryReinit" vbd_try_reinit)

# b1j / DP-13: per-call arena scopes in the JS engine (bounded arena usage over N
# calls, and escaping values stay valid). Compiled with DUETOS_JS_ARENA_POISON_RELEASE
# so released bytes are 0xDD and a dangling read fails loudly.
add_host_test(web_js_scoped_arena)
target_sources(test_web_js_scoped_arena PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
target_compile_definitions(test_web_js_scoped_arena PRIVATE DUETOS_JS_ARENA_POISON_RELEASE=1)
if(NOT MSVC)
    target_compile_options(test_web_js_scoped_arena PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# DP-13 follow-up: per-iteration loop scopes and arena-scoped CallFunction
# (poison-on-release build; same source list as web_js_scoped_arena).
add_host_test(web_js_arena_loop_scope)
target_sources(test_web_js_arena_loop_scope PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/selftest.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
target_compile_definitions(test_web_js_arena_loop_scope PRIVATE DUETOS_JS_ARENA_POISON_RELEASE=1)
if(NOT MSVC)
    target_compile_options(test_web_js_arena_loop_scope PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# b1m: msvcp140 narrow-istream numeric extractors and the skipws gate. Compiles the
# shipping userland/libs/msvcp140/msvcp140.c verbatim (GNU inline asm keeps it off
# MSVC); the preloaded streambuf get area means no syscall is reached.
if(NOT MSVC)
    # The DLL's own -Wall -Wextra build stays the authority on its warnings; these
    # cover only the host-strict extras (conversion / shadow / pedantic) and the
    # helpers a single test does not call.
    set(_b1m_msvcp140_host_flags
        -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic
        -Wno-unused-function -Wno-unused-variable -Wno-cast-function-type
    )
    add_executable(test_b1m_msvcp140_istream test_b1m_msvcp140_istream.c)
    target_compile_options(test_b1m_msvcp140_istream PRIVATE ${_b1m_msvcp140_host_flags})
    target_link_libraries(test_b1m_msvcp140_istream PRIVATE Threads::Threads)
    add_test(NAME b1m_msvcp140_istream COMMAND test_b1m_msvcp140_istream)

    # _Mtx_timedlock lost-wakeup regression: the same TU over a scripted strict
    # single-wake futex (DUETOS_MSVCP140_HOST_FUTEX), since the kernel's
    # SYS_WAKE_BY_ADDRESS wakes every waiter and so cannot expose the bug.
    add_executable(test_b1m_msvcp140_mtx_timedlock test_b1m_msvcp140_mtx_timedlock.c)
    target_compile_options(test_b1m_msvcp140_mtx_timedlock PRIVATE ${_b1m_msvcp140_host_flags})
    target_link_libraries(test_b1m_msvcp140_mtx_timedlock PRIVATE Threads::Threads)
    add_test(NAME b1m_msvcp140_mtx_timedlock COMMAND test_b1m_msvcp140_mtx_timedlock)

    # W4-4: msvcp140 std::system_error, error_category (generic/system/iostream),
    # _Syserror_map/_Winerror_map/_Winerror_message/__std_system_error_* ABI, and
    # _Throw_C_error/_Throw_Cpp_error EH metadata + thrown object layout.
    add_executable(test_msvcp140_system_error_w4 test_msvcp140_system_error_w4.c)
    target_compile_options(test_msvcp140_system_error_w4 PRIVATE ${_b1m_msvcp140_host_flags})
    add_test(NAME msvcp140_system_error_w4 COMMAND test_msvcp140_system_error_w4)
endif()

# sc: sealing console follow-up. kernel/security/seal_console.cpp compiled
# verbatim over faked port I/O (a generated arch/x86_64/cpu.h declares Inb out
# of line; the test defines it) and a faked PS/2 ring: an all-PS/2 line is
# Local, any COM1 byte makes it Serial, no UART (LSR reads 0xFF) still reads
# PS/2, a timeout wipes, over-long input stays in bounds. GNU inline asm
# (`pause`) keeps it off MSVC.
if(NOT MSVC)
    set(_sc_shim "${CMAKE_CURRENT_BINARY_DIR}/seal_console_sc_shim")
    file(
        CONFIGURE
        OUTPUT "${_sc_shim}/arch/x86_64/cpu.h"
        CONTENT "#pragma once\n#include \"util/types.h\"\nnamespace duetos::arch\n{\nu8 Inb(u16 port);\n}\n"
        @ONLY
    )
    add_host_test(seal_console_sc)
    target_compile_definitions(test_seal_console_sc PRIVATE DUETOS_HOST_TEST=1)
    target_include_directories(test_seal_console_sc BEFORE PRIVATE "${_sc_shim}")
    target_sources(test_seal_console_sc PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_console.cpp")
endif()
# as (auth snapshot): AuthCurrentSession + the session generation driven through the real auth.cpp, and the
# line-bound admin gates (shell_security.cpp RequireAdmin / ShellLineIsAdmin, installer.cpp
# CallerMaySpendInstallGrant) extracted from their TUs: a Local admin never makes a Serial / drsh line admin.
# Also the shell elevation lease owner stamp: a lease counts only on the line and session generation that took it,
# and `elevate` itself serves only the line that owns the session.
add_host_test(auth_snapshot_as)
target_compile_definitions(test_auth_snapshot_as PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1 DUETOS_W2G_AUTH_WINDOW_TEST=1 DUETOS_LAB_BUILD=1)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "duetos::core::AuthChannel ShellLineChannel" as_shell_line_channel)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "bool ShellLineIsAdmin" as_shell_line_is_admin)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "bool RequireAdmin" as_require_admin)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "bool RequirePowerRight" as_require_power_right)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "constexpr u64 PackShellElevationOwner" as_pack_elevation_owner)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "bool ShellElevationOwnedByLine" as_elevation_owned_by_line)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "void ClaimShellElevationForLine" as_claim_elevation)
host_kernel_function(auth_snapshot_as fs/installer.cpp "bool CallerMaySpendInstallGrant" as_caller_may_spend)
# The full `elevate` / RequireCap gate: the real CmdElevate and RequireCap bodies against a recording broker stub.
host_kernel_function(auth_snapshot_as proc/process.cpp "const char* CapName" as_cap_name)
host_kernel_function(auth_snapshot_as security/broker.cpp "const char* BrokerOutcomeName" as_broker_outcome_name)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "duetos::core::Cap ParseCapArg" as_parse_cap_arg)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "bool RequireCap" as_require_cap)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "void CmdElevate" as_cmd_elevate)
# `logout` follows `elevate`'s owner rule: the real CmdLogout, a non-owning line must not end the session.
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "void CmdLogout" as_cmd_logout)
host_kernel_function(auth_snapshot_as shell/shell_security.cpp "u64 ShellDesktopTurn" as_shell_desktop_turn)
# CmdElevate's helpers are optional so a RED build against the pre-fix TU (which has none) still configures; the
# fixed CmdElevate does not compile without them, so a missing helper still fails the build.
host_kernel_function_optional(auth_snapshot_as shell/shell_security.cpp "bool ParseElevateTarget" as_parse_elevate_target)
host_kernel_function_optional(auth_snapshot_as shell/shell_security.cpp "duetos::security::BrokerOutcome RequestShellLease" as_request_shell_lease)
host_kernel_function_optional(auth_snapshot_as shell/shell_security.cpp "bool ElevationSessionUnchanged" as_elevation_session_unchanged)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/shell/shell_security.cpp" _as_shell_security)
string(FIND "${_as_shell_security}" "\nstruct ElevateTarget\n{" _as_target_at)
set(_as_target_body "")
if(NOT _as_target_at LESS 0)
    string(SUBSTRING "${_as_shell_security}" ${_as_target_at} -1 _as_target_tail)
    string(FIND "${_as_target_tail}" "\n};" _as_target_end)
    math(EXPR _as_target_end "${_as_target_end} + 3")
    string(SUBSTRING "${_as_target_tail}" 0 ${_as_target_end} _as_target_body)
endif()
file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/as_elevate_target.inc" CONTENT "${_as_target_body}\n")
target_sources(
    test_auth_snapshot_as
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac_persist.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_auth_snapshot_as PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_auth_snapshot_as PRIVATE Threads::Threads)

# gp (guard prompt): kernel/security/guard.cpp FlushPromptInput + PromptUser and
# kernel/arch/x86_64/serial.cpp's COM1 receive path extracted from their TUs and
# compiled over faked port I/O (a generated arch/x86_64/cpu.h declares Inb out of line)
# and a faked PS/2 scan-code ring: with no UART (LSR reads 0xFF) a local admin answers
# from the keyboard and COM1's data register is never read; channel attribution, the
# flush (also past a release byte), quiet period and admin-session rules hold. The
# sealing console test (sc) gets the same extracted COM1 read. Configure fails if the
# test's copies of guard.cpp's prompt constants go stale. GNU inline asm (`pause`)
# keeps both off MSVC.
if(NOT MSVC)
    set(_gp_shim "${CMAKE_CURRENT_BINARY_DIR}/guard_prompt_gp_shim")
    file(
        CONFIGURE
        OUTPUT "${_gp_shim}/arch/x86_64/cpu.h"
        CONTENT "#pragma once\n#include \"util/types.h\"\nnamespace duetos::arch\n{\nu8 Inb(u16 port);\nu64 ReadRflags();\nvoid Cli();\nvoid Sti();\n}\n"
        @ONLY
    )
    add_host_test(guard_prompt_gp)
    target_compile_definitions(test_guard_prompt_gp PRIVATE DUETOS_HOST_TEST=1)
    target_include_directories(test_guard_prompt_gp BEFORE PRIVATE "${_gp_shim}")
    host_kernel_function(guard_prompt_gp security/guard.cpp "void WriteImageName" gp_write_image_name)
    host_kernel_function(guard_prompt_gp security/guard.cpp "void FlushPromptInput" gp_flush_prompt_input)
    host_kernel_function(guard_prompt_gp security/guard.cpp "void ShowPromptDecision" gp_show_prompt_decision)
    host_kernel_function(guard_prompt_gp security/guard.cpp "PromptChoice PromptUser" gp_prompt_user)
    host_kernel_function(guard_prompt_gp arch/x86_64/serial.cpp "void RxFill" gp_rx_fill)
    host_kernel_function(guard_prompt_gp arch/x86_64/serial.cpp "i32 RxNext" gp_rx_next)
    host_kernel_function(guard_prompt_gp arch/x86_64/serial.cpp "void RxPump" gp_rx_pump)
    host_kernel_function(guard_prompt_gp arch/x86_64/serial.cpp "i32 SerialRxTake" gp_serial_rx_take)
    host_kernel_function(guard_prompt_gp security/guard.cpp "bool GuardPromptActive" gp_prompt_active)
    host_kernel_function(guard_prompt_gp security/guard.cpp "void GuardPromptHoldOffRaise" gp_hold_off_raise)
    host_kernel_function(guard_prompt_gp security/guard.cpp "bool GuardPromptHoldOffBegin" gp_hold_off_begin)
    host_kernel_function(guard_prompt_gp security/guard.cpp "void GuardPromptHoldOffEnd" gp_hold_off_end)
    host_kernel_function(guard_prompt_gp security/broker.cpp "PromptResult RunPrompt" gp_broker_run_prompt)
    host_kernel_function(guard_prompt_gp arch/x86_64/serial.cpp "i32 SerialReadByteNonblocking" gp_serial_read_byte)
    host_kernel_function(guard_prompt_gp arch/x86_64/serial.cpp "void SerialRxCaptureBegin" gp_serial_capture_begin)
    host_kernel_function(guard_prompt_gp arch/x86_64/serial.cpp "void SerialRxCaptureEnd" gp_serial_capture_end)
    host_kernel_function(seal_console_sc arch/x86_64/serial.cpp "void RxFill" sc_rx_fill)
    host_kernel_function(seal_console_sc arch/x86_64/serial.cpp "i32 RxNext" sc_rx_next)
    host_kernel_function(seal_console_sc arch/x86_64/serial.cpp "i32 SerialReadByteNonblocking" sc_serial_read_byte)
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/security/guard.cpp" _gp_guard_src)
    foreach(_gp_mirror
            "constexpr u64 kPromptTimeoutSecs = 10;"
            "constexpr u64 kPromptIdleTicks = 100;"
            "constexpr u64 kPromptDecisionTicks = 40;"
            "constexpr u64 kProgramPromptQuietTicks = 30 * ::duetos::time::kTickHz;"
            "enum class PromptChoice : u8\n{\n    Deny,\n    AllowOnce,\n    AllowAlways,\n};")
        string(FIND "${_gp_guard_src}" "${_gp_mirror}" _gp_at)
        if(_gp_at LESS 0)
            message(FATAL_ERROR "guard.cpp no longer has `${_gp_mirror}`: update test_guard_prompt_gp.cpp")
        endif()
    endforeach()
endif()
# w3b-j: NT translator — NtTerminateThread honours its handle (B47), NtQuerySystemTime / absolute NtDelayExecution use the wall clock (B48), lock-free telemetry counters are atomic (B58). Verbatim translate.cpp bodies against fakes.
if(NOT MSVC)
    add_host_test(w3b_nt_translator)
    target_compile_definitions(test_w3b_nt_translator PRIVATE DUETOS_HOST_TEST=1)
    target_link_libraries(test_w3b_nt_translator PRIVATE Threads::Threads)
    host_kernel_function_optional(w3b_nt_translator subsystems/translation/translate.cpp "void SaturatingBump" w3b_nt_saturating_bump)
    host_kernel_function(w3b_nt_translator subsystems/translation/translate.cpp "void BumpOverhead" w3b_nt_bump_overhead)
    host_kernel_function(w3b_nt_translator subsystems/translation/translate.cpp "void BumpHits" w3b_nt_bump_hits)
    host_kernel_function(w3b_nt_translator subsystems/translation/translate.cpp "bool ShouldLogMiss" w3b_nt_should_log_miss)
    host_kernel_function(w3b_nt_translator subsystems/translation/translate.cpp "i64 NtDoDelayExecution" w3b_nt_delay_execution)
    host_kernel_function(w3b_nt_translator subsystems/translation/translate.cpp "i64 NtDoQuerySystemTime" w3b_nt_query_system_time)
    host_kernel_function(w3b_nt_translator subsystems/translation/translate.cpp "i64 NtDoTerminateThread" w3b_nt_terminate_thread)
endif()
# w3a-h3: pipe wake cascade (triage B6) and lock-held O_NONBLOCK decisions (B26).
add_host_test(pipe_wake_nonblock)
target_compile_definitions(test_pipe_wake_nonblock PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_pipe_wake_nonblock PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/pipe_pool.cpp")
target_link_libraries(test_pipe_wake_nonblock PRIVATE Threads::Threads)
# w3b-g: Win32 registry key lifecycle (B16 key records survive reload, B17 stale handle after delete, B42 delete refuses a key with subkeys, B51 override enumerated once, B52 FlushKey status). Real registry.cpp + registry_hive.cpp over an in-memory FAT32 root.
add_host_test(w3b_registry_key_lifecycle)
target_compile_definitions(test_w3b_registry_key_lifecycle PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_w3b_registry_key_lifecycle
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/registry.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/registry_hive.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)
# w3b-e: io_uring NODROP admission + deferred-CQE backlog, deferred IO_LINK/IO_DRAIN ordering, fixed-file identity, NO_MMAP publication order, GETEVENTS wait plan, io_uring_enter arg decoding.
add_host_test(iouring_nodrop_link_w3be)
# w3c-6: U30 DPMS backend hook vetoes a transition a live display backend refused (and rolls back the others). Real display_power.cpp + dpms.cpp against fake Bochs VBE / virtio-gpu.
add_host_test(display_power_veto)
target_compile_definitions(test_display_power_veto PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_display_power_veto
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/display_power.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/dpms.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/display_info.cpp"
)
# w3d-h8: web rendering/parsing - cascade keeps every matching rule + wide order key (BS40), raw-text close needs a delimiter (BS52), PNG 16-bit tRNS (BS54), APNG ancillary chunk after fcTL (BS55), fixed/sticky scroll anchors (US7), viewport height into layout (US8), iterative browser DOM walks (BS39 source contract).
add_host_test(web_render_h8)
target_compile_definitions(test_web_render_h8 PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
target_sources(test_web_render_h8 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/web/png.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/util/deflate.cpp")
if(NOT MSVC)
    target_compile_options(test_web_render_h8 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
# w3a-h7: MADT short entries + DSDT gate (B17/B18) and SCI GPE edge-preserving re-arm (B15) on extracted acpi.cpp bodies; EC lock (B16) and S0ix wake attribution (U19) run in power_s0ix_uefi_s3_wave24; wiring contract (U18/U20/U22/U6).
if(NOT MSVC)
    add_host_test(acpi_power_h7)
    target_compile_definitions(test_acpi_power_h7 PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(acpi_power_h7 acpi/acpi.cpp "constexpr u8 MadtEntryMinLength" h7_madt_min_length)
    host_kernel_function(acpi_power_h7 acpi/acpi.cpp "void ParseMadt" h7_parse_madt)
    host_kernel_function(acpi_power_h7 acpi/acpi.cpp "bool BytesEqual" h7_bytes_equal)
    host_kernel_function(acpi_power_h7 acpi/acpi.cpp "bool ChecksumOk" h7_checksum_ok)
    host_kernel_function(acpi_power_h7 acpi/acpi.cpp "bool DsdtTableValid" h7_dsdt_table_valid)
    target_compile_options(test_acpi_power_h7 PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_power_s0ix_uefi_s3_wave24 PRIVATE Threads::Threads)
add_test(
    NAME acpi_power_wiring_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-acpi-power-wiring-contract.py"
)
# w3a-h10: KEvent auto-reset ResetEvent (B28) against the shipping kevent.cpp; advapi32 + advapi32_32 ignore_etw (U26).
add_host_test(kevent_reset_auto)
target_compile_definitions(test_kevent_reset_auto PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_kevent_reset_auto PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kevent.cpp"
                                   "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kwait_list.cpp"
)
# a-waits: SYS_WAIT_MULTI's engine and the objects it waits on, against threads as tasks.
add_host_test(kwait_multi)
target_compile_definitions(test_kwait_multi PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_kwait_multi
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kwait_multi.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kwait_list.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kevent.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/ipc/ksemaphore.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kmutex.cpp"
)
target_link_libraries(test_kwait_multi PRIVATE Threads::Threads)
# a-win32-crt: SYS_WAIT_MULTI on a foreign-thread row that a suspended spawn has reserved but not filled.
add_host_test(wait_reserved_thread_row)
target_compile_definitions(test_wait_reserved_thread_row PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_wait_reserved_thread_row
               PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/wait_syscall.cpp")
if(NOT MSVC)
    add_executable(test_w2a_advapi32_ignore_etw test_w2a_advapi32_ignore_etw.c)
    target_compile_options(
        test_w2a_advapi32_ignore_etw
        PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                -Wno-cast-function-type
    )
    add_test(NAME w2a_advapi32_ignore_etw COMMAND test_w2a_advapi32_ignore_etw)
    add_executable(test_w3a_advapi32_32_ignore_etw test_w3a_advapi32_32_ignore_etw.c)
    target_compile_options(
        test_w3a_advapi32_32_ignore_etw
        PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                -Wno-cast-function-type
    )
    add_test(NAME w3a_advapi32_32_ignore_etw COMMAND test_w3a_advapi32_32_ignore_etw)
endif()
host_kernel_function(runtime_dll_lifecycle loader/pe_loader.cpp "bool PeSetupRuntimeDllTls" dlc_pe_setup_runtime_dll_tls)
host_kernel_function(
    runtime_dll_lifecycle
    loader/pe_loader.cpp
    "bool ReserveAndPopulateTlsBlock"
    dlc_reserve_and_populate_tls_block
)
host_kernel_function(
    runtime_dll_lifecycle
    loader/pe_loader.cpp
    "bool EnsureTlsArraySlotMapped"
    dlc_ensure_tls_array_slot_mapped
)
# w3c-4: xHCI event router (B12 Command Completions reach WaitCmdCompletion from any consumer), side cache evicts oldest (B33), short control-IN copies only received bytes (B32), Disable Slot checks its completion (U24), RNDIS RX walker rejects wrapping msg_len (B17), reused command/transfer TRB slots ignore stale cached completions. Real xhci_{ring,event,xfer,control}.cpp + rndis_rx.h.
add_host_test(xhci_event_router_w3c4)
target_compile_definitions(test_xhci_event_router_w3c4 PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_xhci_event_router_w3c4 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ring.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_event.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_xfer.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_control.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ep_recover.cpp")
# w3c-4 (cont.): USB-net drivers - free net-stack slot + bind back-out (B29), timed-out TX keeps its buffer (B30), RNDIS MaxTransferSize advertise/cap (B31), CDC Union comm iface (B47), half-allocated DMA pair freed (B48). Real cdc_ecm.cpp + rndis.cpp.
add_host_test(usbnet_w3c4)
target_compile_definitions(test_usbnet_w3c4 PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_usbnet_w3c4 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/cdc_ecm.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/rndis.cpp")
add_test(NAME usbnet_w3c4_rndis_small_max COMMAND test_usbnet_w3c4 rndis-small-max)
# w3a-h14: VMM C7 imm width under REX.W + REX-before-0x66 (B36), built-in slot reconfigure keeps RAM (B37), persistence mode atomics (B39, race proof under TSan), probe ArmedSuspend refused (U29).
add_host_test(vmm_h14_decode_reslot)
target_compile_definitions(test_vmm_h14_decode_reslot PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_vmm_h14_decode_reslot
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/vmm_device.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/vmx_svm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/virt/ept_npt.cpp"
)
add_host_test(canary_persistence_mode_h14)
target_compile_definitions(test_canary_persistence_mode_h14 PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_canary_persistence_mode_h14 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/security/canary.cpp")
target_link_libraries(test_canary_persistence_mode_h14 PRIVATE Threads::Threads)
# probes.cpp uses the GCC/Clang __atomic builtins unguarded, so its test is not built under MSVC.
if(NOT MSVC)
    add_host_test(probes_arm_h14)
    target_compile_definitions(test_probes_arm_h14 PRIVATE DUETOS_HOST_TEST=1)
    target_sources(test_probes_arm_h14 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/debug/probes.cpp")
endif()
# gl: desktop (GUI) logouts end only a session opened at the local console, only the one they checked, and raise the
# GUI gate. Real auth.cpp + the real login.cpp gate bodies (LoginDesktopLogout, ReopenGateIn, LoginReopenGate,
# GateModeForDisplay, LoginLock, LoginSwitchUser) and Settings DoLogOut (settings.cpp): a COM1 / drsh session survives
# a desktop logout; a login landing after the check survives; a desktop logout raises the GUI gate even when the stored
# mode is Tty; the lock follows the display. GL_HAVE_DESKTOP_LOGOUT / GL_DESKTOP_LOGOUT_TAKES_MODE follow login.cpp,
# so an earlier tree still builds and fails (RED) instead of failing to configure.
add_host_test(auth_gui_logout_gl)
target_compile_definitions(test_auth_gui_logout_gl PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1 DUETOS_W2G_AUTH_WINDOW_TEST=1)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/security/login.cpp" _gl_login_src)
string(FIND "${_gl_login_src}" "\nDesktopLogoutResult LoginDesktopLogout(" _gl_login_pos)
if(NOT _gl_login_pos EQUAL -1)
    target_compile_definitions(test_auth_gui_logout_gl PRIVATE GL_HAVE_DESKTOP_LOGOUT=1)
    host_kernel_function(auth_gui_logout_gl security/login.cpp "void ClearField" gl_login_clear_field)
    host_kernel_function(auth_gui_logout_gl security/login.cpp "void CopyName" gl_login_copy_name)
    host_kernel_function(auth_gui_logout_gl security/login.cpp "void LoginReopenGate" gl_login_reopen_gate)
    host_kernel_function(auth_gui_logout_gl security/login.cpp "void LoginSwitchUser" gl_login_switch_user)
    host_kernel_function(auth_gui_logout_gl security/login.cpp "void LoginLock" gl_login_lock)
    # The line a desktop event arrived on (LoginDesktopLogout refuses a Remote one); optional so a tree without it
    # still configures (the lifted LoginDesktopLogout then has no such call).
    host_kernel_function_optional(auth_gui_logout_gl security/login.cpp "AuthChannel DesktopInputChannel" gl_login_desktop_input_channel)
else()
    foreach(_gl_inc gl_login_clear_field gl_login_copy_name gl_login_reopen_gate gl_login_switch_user gl_login_lock gl_login_desktop_input_channel)
        file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${_gl_inc}.inc" CONTENT "\n")
    endforeach()
endif()
string(FIND "${_gl_login_src}" "\nDesktopLogoutResult LoginDesktopLogout(LoginMode " _gl_login_mode_pos)
if(NOT _gl_login_mode_pos EQUAL -1)
    target_compile_definitions(test_auth_gui_logout_gl PRIVATE GL_DESKTOP_LOGOUT_TAKES_MODE=1)
endif()
host_kernel_function_optional(auth_gui_logout_gl security/login.cpp "DesktopLogoutResult LoginDesktopLogout" gl_login_desktop_logout)
host_kernel_function_optional(auth_gui_logout_gl security/login.cpp "void ReopenGateIn" gl_login_reopen_gate_in)
host_kernel_function_optional(auth_gui_logout_gl security/login.cpp "LoginMode GateModeForDisplay" gl_login_gate_mode_for_display)
host_kernel_function(auth_gui_logout_gl apps/settings.cpp "void DoLogOut" gl_settings_do_log_out)
host_kernel_function(auth_gui_logout_gl security/login.cpp "void BindDesktopToSession" gl_login_bind_desktop)
host_kernel_function(auth_gui_logout_gl security/login.cpp "void HandDesktopTo" gl_login_hand_desktop)
host_kernel_function(auth_gui_logout_gl security/login.cpp "bool LoginDesktopFollowSession" gl_login_follow_session)
host_kernel_function(auth_gui_logout_gl apps/user_scope.cpp "bool DesktopSessionUser" gl_desktop_session_user)
host_kernel_function(auth_gui_logout_gl shell/shell_security.cpp "void CmdSu" gl_shell_cmd_su)
host_kernel_function(auth_gui_logout_gl shell/shell_exec.cpp "void ShellUserLaunchInit" gl_shell_launch_init)
host_kernel_function_optional(auth_gui_logout_gl shell/shell_security.cpp "u64 ShellDesktopTurn" gl_shell_desktop_turn)
target_sources(
    test_auth_gui_logout_gl
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac_persist.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_auth_gui_logout_gl PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_auth_gui_logout_gl PRIVATE Threads::Threads)
# owner-choices, OD-30: which session changes end the desktop's programs (auth_desktop_turn_cases.h).
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/core/desktop_logout.cpp")
    target_sources(test_auth_gui_logout_gl PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/core/desktop_logout.cpp")
endif()
# owner-choices, OD-30: how those programs are ended, and one that starts during the switch.
add_host_test(desktop_turn)
target_compile_definitions(test_desktop_turn PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_desktop_turn PRIVATE Threads::Threads)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/proc/desktop_turn.cpp")
    target_compile_definitions(test_desktop_turn PRIVATE DESKTOP_TURN_BUILT=1)
    target_sources(test_desktop_turn PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/proc/desktop_turn.cpp")
    host_kernel_function(desktop_turn proc/process.cpp "bool ProcessRunPublicationGateAtSchedulerPublication" dtn_publication_gate)
    host_kernel_function(desktop_turn drivers/video/widget.cpp "u32 WindowPostCloseByOwner" dtn_post_close)
endif()
add_test(NAME desktop_turn_launch_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-desktop-turn-launch-contract.py")

# dp20-core: DP-20 per-device IOMMU DMA domains. kernel/mm/dma.cpp per-device
# registry (attach/map/unmap/detach, unmap-before-free, quarantine, fault
# attribution, lock-free DmaRangeIsMapped under a concurrent writer) against a
# recording fake IOMMU; the block-layer per-device bounce lives in
# test_block_dma_bounce_irq_pool. block.cpp now calls the mm per-device DMA
# API, so the two older block.cpp targets get the never-isolated link stub.
if(NOT MSVC)
    add_host_test(dma_device_domains)
    target_compile_definitions(test_dma_device_domains PRIVATE DUETOS_HOST_TEST=1)
    target_sources(test_dma_device_domains PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/mm/dma.cpp")
    target_link_libraries(test_dma_device_domains PRIVATE Threads::Threads)
endif()
add_host_test(amdvi_dte_atomic)
target_compile_definitions(test_amdvi_dte_atomic PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_amdvi_dte_atomic PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp")
foreach(_dp20_iommu_test dmar_device_scope vtd_ioapic_remap iommu_domain_id_wrap)
    add_host_test(${_dp20_iommu_test})
    target_compile_definitions(test_${_dp20_iommu_test} PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_${_dp20_iommu_test}
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/iommu.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd_paging.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/dmar.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/ivrs.cpp"
    )
endforeach()
foreach(_dp20_block_target test_storage_acpi_usb_hardening test_install_grant_w2u)
    if(TARGET ${_dp20_block_target})
        target_sources(${_dp20_block_target} PRIVATE host_stub_dma_device.cpp)
    endif()
endforeach()
# dp20-audio-other: DP-20 per-device DMA domains for HDA, audio_backend and the virtio rng/balloon/console/input drivers (test_dma_strict_audio_other).
include("${CMAKE_CURRENT_SOURCE_DIR}/dma_strict_audio_other.cmake")
# dp20-network: DP-20 per-device DMA domains for e1000, Intel wired, RTL8125, PCnet and virtio-net/vsock (test_dma_strict_network).
include("${CMAKE_CURRENT_SOURCE_DIR}/dma_strict_network.cmake")
# dp20-storage: DP-20 per-device DMA domains for NVMe, AHCI, virtio-blk and virtio-scsi (test_dma_strict_storage).
include("${CMAKE_CURRENT_SOURCE_DIR}/dma_strict_storage.cmake")
# dp20-fix: DP-20 review fixes. test_iommu_hw_wave23 now runs a threaded IrEnableGuard contention test (acceptance A8).
target_link_libraries(test_iommu_hw_wave23 PRIVATE Threads::Threads)
# w3e-g4: Win32 graphics/audio/media DLL fixes (E-B16/B17/B29/B30/B31/B33/B52/B53/B54/B62/B63/B64/B65/B32, U26/U27/U29/U31).
# Each test compiles the shipping DLL source verbatim with its int-0x80 helpers replaced by host mocks; GNU inline asm keeps them off MSVC.
if(NOT MSVC)
    foreach(_w3eg4 d3d12_fence dxgi_lifetime d3d11_lifetime d3d9 dwrite_slots d2d1_slots xaudio2 winmm gdiplus imm32 gdi32_dibits)
        add_executable(test_w3eg4_${_w3eg4} test_w3eg4_${_w3eg4}.c)
        target_compile_options(
            test_w3eg4_${_w3eg4}
            PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                    -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                    -Wno-unused-parameter -Wno-missing-field-initializers
        )
        add_test(NAME w3eg4_${_w3eg4} COMMAND test_w3eg4_${_w3eg4})
    endforeach()
    target_link_libraries(test_w3eg4_winmm PRIVATE Threads::Threads)
    set_tests_properties(w3eg4_xaudio2 PROPERTIES TIMEOUT 15)
else()
    message(STATUS "w3e-g4 Win32 DLL host tests skipped: MSVC builds cannot compile the GNU inline asm in the DLL TUs")
endif()
# fu-reg: Win32 registry security follow-up ([w3b-g]): FlushKey kCapFsWrite gate, CreateKey rollback when the handle cannot be handed out, DeleteKey parent-generation re-check, canonical key paths (create, open and hive load), per-process dynamic key quota, and a threaded create/delete/set stress over the real registry locks.
add_host_test(fureg_registry_security)
target_compile_definitions(test_fureg_registry_security PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_fureg_registry_security
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/registry.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/registry_hive.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)
target_link_libraries(test_fureg_registry_security PRIVATE Threads::Threads)
# fu-net: B26 follow-up, the Linux O_NONBLOCK pipe arms (DoRead state 3, DoSplice, DoTee, DoVmsplice) and the loopback socket arms (SocketSend/RecvStreamNonblocking) use the PipeTry* calls and never park when a competitor drains or fills the ring after a readiness probe; compiled verbatim against a fake pipe pool.
add_host_test(linux_pipe_try_callsites)
target_compile_definitions(test_linux_pipe_try_callsites PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_pipe_try_callsites subsystems/linux/syscall_io.cpp "i64 DoRead" lptc_do_read)
host_kernel_function(linux_pipe_try_callsites subsystems/linux/pidfd_splice.cpp "i64 DoSplice" lptc_do_splice)
host_kernel_function(linux_pipe_try_callsites subsystems/linux/pidfd_splice.cpp "i64 DoTee" lptc_do_tee)
host_kernel_function(linux_pipe_try_callsites subsystems/linux/pidfd_splice.cpp "i64 DoVmsplice" lptc_do_vmsplice)
# net_loopback_pipe_try links the hosted Rust parser staticlib (defined only off MSVC): Unix/Clang only.
if(NOT MSVC)
add_host_test(net_loopback_pipe_try)
# A lost socket deadline must fail the test, not hang the suite.
set_tests_properties(net_loopback_pipe_try PROPERTIES TIMEOUT 60)
target_compile_definitions(test_net_loopback_pipe_try PRIVATE DUETOS_HOST_TEST=1 DUETOS_NET_STUBS_EXTERNAL_PIPES=1 DUETOS_NET_STUBS_EXTERNAL_SCHED=1 DUETOS_HOST_TICKS_EXTERNAL=1)
target_compile_options(test_net_loopback_pipe_try PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-variable -Wno-unused-parameter)
target_include_directories(test_net_loopback_pipe_try BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
target_include_directories(test_net_loopback_pipe_try PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include")
target_sources(test_net_loopback_pipe_try PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp" "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp" "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp")
add_dependencies(test_net_loopback_pipe_try duetos_net_parsers_host_rust)
target_link_libraries(test_net_loopback_pipe_try PRIVATE Threads::Threads "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
set_property(TARGET test_net_loopback_pipe_try APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
endif()
# fu-vm: SYS_VM_ALLOCATE/FREE/PROTECT case bodies + kNtVmMaxRangeBytes extracted verbatim from syscall.cpp (page-loop cap, refusals, foreign caller); Win32VmapProtectTracked foreign-JIT caller authority (vmap_syscall.cpp); runtime-DLL TLS never published before a failable step (pe_loader.cpp UnwindRuntimeTlsSlotBlocks).
function(fuvm_extract_span target source begin_marker end_marker output)
    set(path "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${source}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${path}")
    file(READ "${path}" contents)
    string(FIND "${contents}" "${begin_marker}" start)
    if(start LESS 0)
        message(FATAL_ERROR "Cannot find '${begin_marker}' in ${path}")
    endif()
    string(SUBSTRING "${contents}" ${start} -1 tail)
    string(FIND "${tail}" "${end_marker}" end)
    if(end LESS 0)
        message(FATAL_ERROR "Cannot find '${end_marker}' after '${begin_marker}' in ${path}")
    endif()
    string(LENGTH "${end_marker}" end_len)
    math(EXPR length "${end} + ${end_len}")
    string(SUBSTRING "${tail}" 0 ${length} body)
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${output}.inc" CONTENT "${body}\n")
    target_include_directories(test_${target} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
endfunction()
# v-cve-win32: one import lookup has a bound of its own, however many loaded images share a module name
# (the forwarder resolver of pe_loader.cpp, whole, over counted export tables).
add_host_test(pe_forwarder_budget)
host_kernel_function(pe_forwarder_budget loader/pe_loader.cpp "inline char AsciiToLower" pfb_ascii_to_lower)
host_kernel_function(pe_forwarder_budget loader/pe_loader.cpp "inline u64 DllNameBaseLen" pfb_name_base_len)
host_kernel_function(pe_forwarder_budget loader/pe_loader.cpp "bool DllNameEqCI" pfb_name_eq)
fuvm_extract_span(pe_forwarder_budget loader/pe_loader.cpp "constexpr u64 kMaxForwarderDllLen" "\n};" pfb_forwarder_types)
host_kernel_function(pe_forwarder_budget loader/pe_loader.cpp "bool ParseForwarder" pfb_parse_forwarder)
fuvm_extract_span(pe_forwarder_budget loader/pe_loader.cpp "constexpr u32 kMaxForwarderDepth"
    "// Resolve ONE import symbol to the VA" pfb_resolver)
# v-cve-win32: two programs loading at once each get the list of their own unresolved imports. The loader's list
# code is lifted; DUETOS_IAT_MISS_PER_LOAD says that the list belongs to one load (pe_loader.h has the type).
add_host_test(pe_iat_miss_owner)
target_link_libraries(test_pe_iat_miss_owner PRIVATE Threads::Threads)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/loader/pe_loader.h" _pim_header)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/loader/pe_loader.h")
if(_pim_header MATCHES "struct PeIatMissTable")
    target_compile_definitions(test_pe_iat_miss_owner PRIVATE DUETOS_IAT_MISS_PER_LOAD=1)
else()
    fuvm_extract_span(pe_iat_miss_owner loader/pe_loader.cpp "struct StagedMiss\n{" "    g_staged_miss_dropped = 0;\n}" pim_shared_list)
endif()
host_kernel_function(pe_iat_miss_owner loader/pe_loader.cpp "void StagedMissAppend" pim_append)
host_kernel_function(pe_iat_miss_owner loader/pe_loader.cpp "void PeLoadDrainIatMisses" pim_drain)
# v-cve-win32: a cached side-by-side DLL file is held only while a program has it loaded, and a file that changed
# on the disk is read again (kernel/loader/sxs_dll.cpp, whole).
add_host_test(sxs_cache_refs)
target_link_libraries(test_sxs_cache_refs PRIVATE Threads::Threads)
# v-cve-win32: the DLL file cache (sxs_dll.cpp, from its table to its reader) against a heap that runs out.
add_host_test(sxs_cache_memory)
fuvm_extract_span(sxs_cache_memory loader/sxs_dll.cpp "constexpr u32 kCacheSlots" "// ---- end of the file cache ----" sxs_cache_span)
host_kernel_function(sxs_cache_memory loader/sxs_dll.cpp "void SxsCacheRelease" sxs_cache_release)
host_kernel_function(sxs_cache_memory loader/sxs_dll.cpp "u64 SxsCacheUnusedBytes" sxs_cache_unused_bytes)
host_kernel_function(sxs_cache_memory loader/sxs_dll.cpp "u64 SxsCacheEvictUnused" sxs_cache_evict_unused)
target_sources(test_sxs_cache_memory PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/mm/reclaim.cpp")
target_compile_definitions(test_sxs_cache_memory PRIVATE DUETOS_HOST_TEST=1)
# v-cve-win32: the same cache over the real FAT32 driver: every way to change a file is seen by the next load.
add_host_test(sxs_cache_fat32)
target_compile_definitions(test_sxs_cache_fat32 PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_sxs_cache_fat32
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_volume.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)
target_link_libraries(test_sxs_cache_fat32 PRIVATE Threads::Threads)
# v-cve-win32: unreadable entries in an export name table neither hide the others nor make a lookup slow.
add_host_test(pe_export_damaged_names)
target_sources(test_pe_export_damaged_names PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/loader/pe_exports.cpp")
# v-cve-win32: the system-wide locale needs the registry's capability, the serial dumps of SYS_WIN32_CUSTOM the
# console's (translate.cpp setters and the DoCustom branches, lifted).
add_host_test(win32_cap_gates)
host_kernel_function_optional(win32_cap_gates subsystems/translation/translate.cpp "bool CallerMaySetSystemLocale" wcg_may_set_locale)
host_kernel_function(win32_cap_gates subsystems/translation/translate.cpp "i64 NtDoQueryDefaultLocale" wcg_query_locale)
host_kernel_function(win32_cap_gates subsystems/translation/translate.cpp "i64 NtDoSetDefaultLocale" wcg_set_locale)
host_kernel_function(win32_cap_gates subsystems/translation/translate.cpp "i64 NtDoQueryDefaultUILanguage" wcg_query_lang)
host_kernel_function(win32_cap_gates subsystems/translation/translate.cpp "i64 NtDoSetDefaultUILanguage" wcg_set_lang)
host_kernel_function(win32_cap_gates subsystems/win32/custom.cpp "const char* PolicyName" wcg_policy_name)
host_kernel_function(win32_cap_gates subsystems/win32/custom.cpp "void DumpExitDiagnostics" wcg_exit_dump)
fuvm_extract_span(win32_cap_gates subsystems/win32/custom.cpp "u32 FindWaitEdge(u64 waiter_tid)"
    "SerialWrite(\"    ... (truncated)\\n\");\n}" wcg_wait_graph)
host_kernel_function(win32_cap_gates subsystems/win32/custom.cpp "bool OnMutexWaitStart" wcg_wait_start)
host_kernel_function(win32_cap_gates subsystems/win32/custom.cpp "void OnMutexWaitEnd" wcg_wait_end)
fuvm_extract_span(win32_cap_gates subsystems/win32/custom.cpp "    case kOpSetPolicy:" "        frame->rax = 0;\n        return;\n    }" wcg_custom_ops)
# v-cve-win32: a thread that is killed while it waits for its popup menu leaves the wait, and the one popup
# slot of the system is free again (the tail of DoWinTrackPopup, lifted).
add_host_test(track_popup_cancel)
host_kernel_function(track_popup_cancel subsystems/win32/window_syscall.cpp "void TrackPopupMenuCancelled" tpc_menu_cancelled)
host_kernel_function(track_popup_cancel subsystems/win32/window_syscall.cpp "void TrackPopupCompleteFromKernel" tpc_complete)
fuvm_extract_span(track_popup_cancel subsystems/win32/window_syscall.cpp
    "    // Wait for the dispatcher (mouse-reader / kbd-reader) or owner-exit" "    frame->rax = action;\n" tpc_wait)
# v-cve-win32: SYS_TOKEN_ADJUST changes nothing when it fails (SysTokenAdjust and its helpers, lifted).
add_host_test(token_adjust)
fuvm_extract_span(token_adjust subsystems/win32/token_syscall.cpp "// LUID_AND_ATTRIBUTES is a 12-byte struct" "\n} // namespace" tka_helpers)
host_kernel_function(token_adjust subsystems/win32/token_syscall.cpp "i64 SysTokenAdjust" tka_adjust)
# A Win32 call on a pipe handle belongs to the session in which it was made, also while it waits for the handle's lock, and nothing that a DLL asks before the transfer waits for that lock.
add_host_test(win32_pipe_sessions)
target_compile_definitions(test_win32_pipe_sessions PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_win32_pipe_sessions PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/pipe_pool.cpp")
target_link_libraries(test_win32_pipe_sessions PRIVATE Threads::Threads)
set_tests_properties(win32_pipe_sessions PROPERTIES TIMEOUT 120)
host_kernel_function(win32_pipe_sessions proc/process.cpp "u64 EncodeWin32FileHandle" wps_encode_handle)
host_kernel_function(win32_pipe_sessions proc/process.cpp "bool DecodeWin32FileHandle" wps_decode_handle)
# subsystems-2: a handle duplicated into its own process (kWin32ExtFileDuplicate), on the real handle table.
host_kernel_function(win32_pipe_sessions proc/process.cpp "bool ProcessReserveWin32FileHandle" wps_reserve_handle)
host_kernel_function(win32_pipe_sessions proc/process.cpp "bool ProcessPublishWin32FileHandle" wps_publish_handle)
host_kernel_function(win32_pipe_sessions proc/process.cpp "void ProcessAbortWin32FileHandle" wps_abort_handle)
host_kernel_function(win32_pipe_sessions proc/process.cpp "bool ProcessDetachWin32FileHandle" wps_detach_handle)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "::duetos::drivers::tty::DevPtsHandle DevPtsHandleOf" wps_devpts_handle_of)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "u64 DuplicateForChild" wps_duplicate)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "bool IsLiveFileKind" wps_is_live_file_kind)
fuvm_extract_span(win32_pipe_sessions fs/file_route.cpp "class HandleSlotGuard final" "\n};" wps_slot_guard)
fuvm_extract_span(win32_pipe_sessions fs/file_route.cpp "class HandleOperation final" "\n};" wps_operation)
host_kernel_function_optional(win32_pipe_sessions fs/file_route.cpp "::duetos::core::Process::FsBackingKind LiveRowKind" wps_live_row_kind)
host_kernel_function_optional(win32_pipe_sessions fs/file_route.cpp "bool IsStreamHandle" wps_is_stream_handle)
fuvm_extract_span(win32_pipe_sessions fs/file_route.cpp "if (proc == nullptr || dst == nullptr)" "return static_cast<u64>(got);\n    }" wps_read)
fuvm_extract_span(win32_pipe_sessions fs/file_route.cpp "if (proc == nullptr || src == nullptr)" "return static_cast<u64>(wrote);\n    }" wps_write)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "bool FileWriteKindRequiresFsWriteCap" wps_write_cap_kind)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "u64 ReadToUserForProcess" wps_read_to_user)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "u64 ReadToUserAtForProcess" wps_read_to_user_at)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "u64 WriteForProcessSyscall" wps_write_syscall)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "u64 WriteAtForProcess" wps_write_at)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "bool StreamStateForProcess" wps_stream_state)
fuvm_extract_span(win32_pipe_sessions fs/file_route.cpp "constexpr u64 kMaxWin32FilePosition" "\n}" wps_seek_position)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "u64 SeekForProcess" wps_seek)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "u64 FstatForProcess" wps_fstat)
host_kernel_function_optional(win32_pipe_sessions fs/file_route.cpp "::duetos::ipc::PipeMark PipeCallStart" wps_call_start)
host_kernel_function(win32_pipe_sessions fs/file_route.cpp "i64 PipeFlushForProcess" wps_pipe_flush)
host_kernel_function(win32_pipe_sessions subsystems/win32/file_syscall.cpp "void DoFileWrite" wps_do_file_write)
function(fuvm_extract_case target case_label output)
    set(path "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/syscall/syscall.cpp")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${path}")
    file(READ "${path}" contents)
    set(open_marker "\n    case ${case_label}:\n    {\n")
    string(FIND "${contents}" "${open_marker}" start)
    if(start LESS 0)
        message(FATAL_ERROR "Cannot find braced case ${case_label} in ${path}")
    endif()
    string(LENGTH "${open_marker}" open_len)
    math(EXPR body_start "${start} + ${open_len}")
    string(SUBSTRING "${contents}" ${body_start} -1 tail)
    string(FIND "${tail}" "\n    }\n" end)
    if(end LESS 0)
        message(FATAL_ERROR "Missing closing brace for case ${case_label} in ${path}")
    endif()
    string(SUBSTRING "${tail}" 0 ${end} body)
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${output}.inc" CONTENT "${body}\n")
    target_include_directories(test_${target} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
endfunction()
add_host_test(fuvm_nt_vm_syscalls)
target_compile_definitions(test_fuvm_nt_vm_syscalls PRIVATE DUETOS_HOST_TEST=1)
fuvm_extract_span(fuvm_nt_vm_syscalls syscall/syscall.cpp "constexpr u64 kStatusSuccess = 0;" "constexpr u64 kNtVmMaxRangeBytes = 0x40000000ULL; // 1 GiB" fuvm_nt_vm_constants)
fuvm_extract_case(fuvm_nt_vm_syscalls SYS_VM_ALLOCATE fuvm_case_sys_vm_allocate)
fuvm_extract_case(fuvm_nt_vm_syscalls SYS_VM_FREE fuvm_case_sys_vm_free)
fuvm_extract_case(fuvm_nt_vm_syscalls SYS_VM_PROTECT fuvm_case_sys_vm_protect)
add_host_test(fuvm_vmap_foreign_jit)
target_compile_definitions(test_fuvm_vmap_foreign_jit PRIVATE DUETOS_HOST_TEST=1)
fuvm_extract_span(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "constexpr u64 kMemCommit = " "constexpr u64 kPageGuard = 0x100;" fuvm_vmap_constants)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool TryCeilPagesForVmap" fuvm_try_ceil_pages_for_vmap)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool Win32ProtToPageFlags" fuvm_win32_prot_to_page_flags)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool ApplyWin32LeafFlags" fuvm_apply_win32_leaf_flags)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool MapWin32CommitPage" fuvm_map_win32_commit_page)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool ProcessAllowsJitWx" fuvm_process_allows_jit_wx)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool IsWin32ExecProt" fuvm_is_win32_exec_prot)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool Win32JitProtToInitialState" fuvm_win32_jit_prot_to_initial_state)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool TryReserveJitPages" fuvm_try_reserve_jit_pages)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "void ReleaseJitPages" fuvm_release_jit_pages)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "u64 FindRegionContaining" fuvm_find_region_containing)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool CommitPages" fuvm_commit_pages)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool CommitLargeRange" fuvm_commit_large_range)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool DecommitLargeRange" fuvm_decommit_large_range)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "bool ProtectJitRegionPage" fuvm_protect_jit_region_page)
host_kernel_function(fuvm_vmap_foreign_jit subsystems/win32/vmap_syscall.cpp "Win32VmapTrackedResult Win32VmapProtectTracked" fuvm_win32_vmap_protect_tracked)
host_kernel_function(runtime_dll_lifecycle loader/pe_loader.cpp "void UnwindRuntimeTlsSlotBlocks" dlc_unwind_runtime_tls_slot_blocks)
# w3e-g3: kernel diagnostics - trap mailbox protocol (diag/trap_mailbox.h), fix-journal trap records drained every tick + per-CPU (U19), ereport ring per-slot sequence (B44), GDB stop snapshot published only after the claim (B22), software-breakpoint reinsert slots owned by the stepping context, with GDB step-over delivered after the re-patch and no stray int3 after z0 (B55), selfthink prior-boot tag NUL-terminated on load (B58), PMU samples bridged into the profiler default session (U20), crprobe borrows a free Wi-Fi iface (U21), FaultReact/Heal causal producers (B67), BSOD backtrace slot bound (B57), non-blocking heap stats (B56), and the stop-safe / lock fixes for `monitor duet reg` (B23), the sysmon tick (B42), runtime-checker scans (B47) and the fix-journal periodic flush (B48). Verbatim kernel bodies against fakes. Skipped under cl.exe (GCC/Clang __atomic builtins); clang-cl builds them.
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    add_host_test(diag_trap_mailbox_g3)
    add_host_test(diag_fix_journal_trap_g3)
    target_compile_definitions(test_diag_fix_journal_trap_g3 PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(diag_fix_journal_trap_g3 diag/fix_journal_persist.cpp "void FixJournalPersistPeriodicTick" w3eg3_fj_periodic_tick)
    host_kernel_function(diag_fix_journal_trap_g3 diag/fix_journal.cpp "void PostTrapPending" w3eg3_fj_post_trap_pending)
    host_kernel_function(diag_fix_journal_trap_g3 diag/fix_journal.cpp "void FixJournalRecordFromTrap2" w3eg3_fj_record_from_trap2)
    host_kernel_function(diag_fix_journal_trap_g3 diag/fix_journal.cpp "void PromoteTrapPending" w3eg3_fj_promote_trap_pending)
    host_kernel_function(diag_fix_journal_trap_g3 diag/fix_journal.cpp "void FixJournalDrainTrapPending" w3eg3_fj_drain_trap_pending)
    add_host_test(diag_ereport_seq_g3)
    target_compile_definitions(test_diag_ereport_seq_g3 PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(diag_ereport_seq_g3 diag/fma/ereport.cpp "void EreportPost" w3eg3_ereport_post)
    host_kernel_function(diag_ereport_seq_g3 diag/fma/ereport.cpp "void EreportWalk" w3eg3_ereport_walk)
    add_host_test(diag_gdb_stop_owner_g3)
    target_compile_definitions(test_diag_gdb_stop_owner_g3 PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(diag_gdb_stop_owner_g3 diag/gdb_server.cpp "void TrapFrameToSnapshot" w3eg3_gdb_trap_to_snapshot)
    host_kernel_function(diag_gdb_stop_owner_g3 diag/gdb_server.cpp "void SnapshotToTrapFrame" w3eg3_gdb_snapshot_to_trap)
    host_kernel_function(diag_gdb_stop_owner_g3 diag/gdb_server.cpp "bool RouteToStopLoop" w3eg3_gdb_route_to_stop_loop)
    add_host_test(diag_selfthink_tag_load_g3)
    target_compile_definitions(test_diag_selfthink_tag_load_g3 PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(diag_selfthink_tag_load_g3 diag/selfthink_persist.cpp "void LoadPriorFromDisk" w3eg3_selfthink_load_prior)
    add_host_test(diag_pmu_bridge_g3)
    target_compile_definitions(test_diag_pmu_bridge_g3 PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_diag_pmu_bridge_g3
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/proc/checkpoint.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/diag/profiler.cpp"
    )
    host_kernel_function(diag_pmu_bridge_g3 diag/perf_profile.cpp "void PublishSlotFields" w3eg3_perf_publish_slot)
    host_kernel_function(diag_pmu_bridge_g3 diag/perf_profile.cpp "void CopySlotFields" w3eg3_perf_copy_slot)
    host_kernel_function(diag_pmu_bridge_g3 diag/perf_profile.cpp "void PerfRecord" w3eg3_perf_record)
    host_kernel_function(diag_pmu_bridge_g3 diag/perf_profile.cpp "u64 PerfTotalSamples" w3eg3_perf_total)
    host_kernel_function(diag_pmu_bridge_g3 diag/perf_profile.cpp "u32 PerfSnapshotSince" w3eg3_perf_since)
    host_kernel_function(diag_pmu_bridge_g3 diag/heartbeat.cpp "u32 BridgePmuSamplesToProfiler" w3eg3_pmu_bridge)
    add_host_test(diag_bp_reinsert_g3)
    target_compile_definitions(test_diag_bp_reinsert_g3 PRIVATE DUETOS_HOST_TEST=1 W3EG3_KERNEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../kernel")
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "BpEntry* FindSwByAddr" w3eg3_bp_find_sw_by_addr)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "BpEntry* FindSwById" w3eg3_bp_find_sw_by_id)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "BpEntry* FindHwBySlot" w3eg3_bp_find_hw_by_slot)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "BpEntry* FindHwById" w3eg3_bp_find_hw_by_id)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "BpEntry* AllocSwSlot" w3eg3_bp_alloc_sw_slot)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "bool ReinsertOwnedBy" w3eg3_bp_reinsert_owned_by)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "ReinsertSlot* FindReinsertForCurrent" w3eg3_bp_find_reinsert_for_current)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "ReinsertSlot* ClaimReinsertSlot" w3eg3_bp_claim_reinsert_slot)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "void DropSwEntry" w3eg3_bp_drop_sw_entry)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "bool BpHandleBreakpoint" w3eg3_bp_handle_breakpoint)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "bool BpHandleDebug" w3eg3_bp_handle_debug)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "BpError BpRemove" w3eg3_bp_remove)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "BreakpointId BpInstallSoftware" w3eg3_bp_install_software)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "void BpNoteDebuggerResume" w3eg3_bp_note_debugger_resume)
    # L21b: the SMP retire hook and the production (fail-closed) PokeByte.
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "void BpRetireSoftwareForSmp" l21b_bp_retire_software_for_smp)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "bool BpSoftwareRetiredForSmp" l21b_bp_software_retired_for_smp)
    host_kernel_function(diag_bp_reinsert_g3 debug/breakpoints.cpp "void PokeByte" l21b_bp_poke_byte)
    host_kernel_function(diag_bp_reinsert_g3 diag/gdb_server.cpp "u64 ContinueRflags" w3eg3_gdb_continue_rflags)
    host_kernel_function(diag_bp_reinsert_g3 diag/gdb_server.cpp "bool HandleDebugException" w3eg3_gdb_handle_debug_exception)
    # OnGdbBpHit has a forward declaration, so match the definition line by hand.
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/diag/gdb_server.cpp" _w3eg3_gdb_src)
    string(FIND "${_w3eg3_gdb_src}" "\nstatic void OnGdbBpHit(debug::BreakpointId id, arch::TrapFrame* frame)\n{" _w3eg3_hit_pos)
    if(_w3eg3_hit_pos LESS 0)
        message(FATAL_ERROR "Cannot find the OnGdbBpHit definition in kernel/diag/gdb_server.cpp")
    endif()
    string(SUBSTRING "${_w3eg3_gdb_src}" ${_w3eg3_hit_pos} -1 _w3eg3_hit_tail)
    string(FIND "${_w3eg3_hit_tail}" "\n}" _w3eg3_hit_end)
    math(EXPR _w3eg3_hit_len "${_w3eg3_hit_end} + 2")
    string(SUBSTRING "${_w3eg3_hit_tail}" 0 ${_w3eg3_hit_len} _w3eg3_hit_body)
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/w3eg3_gdb_on_bp_hit.inc" CONTENT "${_w3eg3_hit_body}\n")
    add_host_test(diag_wifi_probe_backend_g3)
    host_kernel_function(diag_wifi_probe_backend_g3 net/wifi.cpp "bool RegisterBackendImpl" w3eg3_wifi_register_impl)
    host_kernel_function(diag_wifi_probe_backend_g3 net/wifi.cpp "void WifiInit" w3eg3_wifi_init)
    host_kernel_function(diag_wifi_probe_backend_g3 net/wifi.cpp "bool WifiRegisterBackend" w3eg3_wifi_register)
    host_kernel_function(diag_wifi_probe_backend_g3 net/wifi.cpp "bool WifiRegisterBackendIfFree" w3eg3_wifi_register_if_free)
    host_kernel_function(diag_wifi_probe_backend_g3 net/wifi.cpp "bool WifiUnregisterBackend" w3eg3_wifi_unregister)
    add_host_test(diag_causal_producers_g3)
    target_compile_definitions(test_diag_causal_producers_g3 PRIVATE DUETOS_HOST_TEST=1)
    target_link_libraries(test_diag_causal_producers_g3 PRIVATE Threads::Threads)
    host_kernel_function(diag_causal_producers_g3 diag/selfthink.cpp "void CopyTag" w3eg3_st_copy_tag)
    host_kernel_function(diag_causal_producers_g3 diag/selfthink.cpp "void CausalRecord" w3eg3_st_causal_record)
    host_kernel_function(diag_causal_producers_g3 diag/selfthink.cpp "u32 CausalRingWalk" w3eg3_st_causal_walk)
    host_kernel_function(diag_causal_producers_g3 diag/selfthink.cpp "u64 CausalRingTotal" w3eg3_st_causal_total)
    host_kernel_function(diag_causal_producers_g3 diag/fault_react.cpp "FaultReaction Stricter" w3eg3_fr_stricter)
    host_kernel_function(diag_causal_producers_g3 diag/fault_react.cpp "FaultReaction FaultReactDispatch" w3eg3_fr_dispatch)
    host_kernel_function(diag_causal_producers_g3 diag/runtime_checker.cpp "bool AttemptHeal" w3eg3_rc_attempt_heal)
    add_host_test(diag_bsod_backtrace_g3)
    target_compile_definitions(test_diag_bsod_backtrace_g3 PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(diag_bsod_backtrace_g3 diag/bsod.cpp "u32 DrawBacktrace" w3eg3_bsod_draw_backtrace)
    host_kernel_function(diag_bsod_backtrace_g3 mm/kheap.cpp "bool KernelHeapStatsTryRead" w3eg3_kheap_try_read)
    add_host_test(diag_stop_safe_locks_g3)
    target_compile_definitions(test_diag_stop_safe_locks_g3 PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(diag_stop_safe_locks_g3 diag/gdb_monitor.cpp "u32 Tokenize" w3eg3_mon_tokenize)
    host_kernel_function(diag_stop_safe_locks_g3 diag/gdb_monitor.cpp "const char* RestAfter" w3eg3_mon_rest_after)
    host_kernel_function(diag_stop_safe_locks_g3 diag/gdb_monitor.cpp "bool Eq" w3eg3_mon_eq)
    host_kernel_function(diag_stop_safe_locks_g3 diag/gdb_monitor.cpp "bool ParseU64" w3eg3_mon_parse_u64)
    host_kernel_function(diag_stop_safe_locks_g3 diag/gdb_monitor.cpp "void StopUnavailable" w3eg3_mon_stop_unavailable)
    host_kernel_function(diag_stop_safe_locks_g3 diag/gdb_monitor.cpp "bool GdbMonitorDispatch" w3eg3_mon_dispatch)
    host_kernel_function(diag_stop_safe_locks_g3 apps/sysmon.cpp "void SysmonTick" w3eg3_sysmon_tick)
    host_kernel_function(diag_stop_safe_locks_g3 diag/runtime_checker.cpp "u64 RuntimeCheckerScan" w3eg3_rc_scan)
    host_kernel_function(diag_stop_safe_locks_g3 diag/runtime_checker.cpp "void RuntimeCheckerTick" w3eg3_rc_tick)
    # ScanLockScope is a struct: take it from its opening line to the first flush-left "};".
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/diag/runtime_checker.cpp" _w3eg3_rc_src)
    string(FIND "${_w3eg3_rc_src}" "\nstruct ScanLockScope\n{" _w3eg3_scope_pos)
    if(_w3eg3_scope_pos LESS 0)
        message(FATAL_ERROR "Cannot find struct ScanLockScope in kernel/diag/runtime_checker.cpp")
    endif()
    string(SUBSTRING "${_w3eg3_rc_src}" ${_w3eg3_scope_pos} -1 _w3eg3_scope_tail)
    string(FIND "${_w3eg3_scope_tail}" "\n};" _w3eg3_scope_end)
    math(EXPR _w3eg3_scope_len "${_w3eg3_scope_end} + 3")
    string(SUBSTRING "${_w3eg3_scope_tail}" 0 ${_w3eg3_scope_len} _w3eg3_scope_body)
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/w3eg3_rc_scan_lock_scope.inc" CONTENT "${_w3eg3_scope_body}\n")
endif()
# cl-sec: security leftovers. SYS_PROCESS_VM_WRITE cannot fill a never-writable foreign RX page (CrossAsTransfer + the AddressSpace user-copy transaction verbatim against a fake page walk, real COW state machine); a Strict boot whose default domain is not unity-only fails closed under DUETOS_IOMMU_REQUIRE (real iommu.cpp). The SYS_VM_PROTECT size-0, DMA backend-NotFound unmap and registry rollback re-save / spawn-tree quota cases extend fuvm_nt_vm_syscalls, dma_device_domains and fureg_registry_security. clsec_vm_write_rx is skipped under cl.exe (GCC/Clang __atomic builtins in the extracted bodies).
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    add_host_test(clsec_vm_write_rx)
    target_compile_definitions(test_clsec_vm_write_rx PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(clsec_vm_write_rx mm/address_space.cpp "UserCopyAttempt TryCopyUserMemoryOnce" clsec_try_copy_user_memory_once)
    host_kernel_function(clsec_vm_write_rx mm/address_space.cpp "bool CopyUserMemoryTransaction" clsec_copy_user_memory_transaction)
    host_kernel_function(clsec_vm_write_rx mm/address_space.cpp "bool AddressSpaceReadUserMemory" clsec_as_read_user_memory)
    host_kernel_function(clsec_vm_write_rx mm/address_space.cpp "bool AddressSpaceWriteUserMemory" clsec_as_write_user_memory)
    host_kernel_function(clsec_vm_write_rx syscall/syscall.cpp "bool CrossAsTransfer" clsec_cross_as_transfer)
endif()
add_host_test(clsec_iommu_strict_require)
target_compile_definitions(test_clsec_iommu_strict_require PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_clsec_iommu_strict_require
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/iommu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd_paging.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/dmar.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/ivrs.cpp"
)
# w3s-a2: lockless user-copy prewalk (mm/user_pte_walk.h) vs page-table reclaim: IRQ-masked per-page walk, single entry loads, PS entries fail closed.
add_host_test(w3sa2_user_pte_walk)
# w3s-a3: S10 munmap mseal check + io_uring ring teardown share one VM transaction (DoMunmap compiled verbatim).
add_host_test(linux_munmap_uring_seal_w3s)
target_compile_definitions(test_linux_munmap_uring_seal_w3s PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_munmap_uring_seal_w3s subsystems/linux/syscall_mm.cpp "u64 PageUp" lmus_page_up)
host_kernel_function(linux_munmap_uring_seal_w3s subsystems/linux/syscall_mm.cpp "void ReleaseJitPages" lmus_release_jit_pages)
host_kernel_function(linux_munmap_uring_seal_w3s subsystems/linux/syscall_mm.cpp "u64 UnmapOwnedPages" lmus_unmap_owned_pages)
host_kernel_function(linux_munmap_uring_seal_w3s subsystems/linux/syscall_mm.cpp "i64 DoMunmap" lmus_do_munmap)
# w3s-b3: memfd_create rejects unknown MFD_* bits (no longer fed to the OFD as O_* flags), accepts Linux-length names (<= 249), and a fresh memfd is empty; real extra_syscalls.cpp functions.
add_host_test(linux_memfd_create_w3sb3)
target_compile_definitions(test_linux_memfd_create_w3sb3 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_memfd_create_w3sb3 subsystems/linux/extra_syscalls.cpp "i64 MemfdCreateFlagsError" lmc_memfd_create_flags_error)
host_kernel_function(linux_memfd_create_w3sb3 subsystems/linux/extra_syscalls.cpp "i64 MemfdCopyUserName" lmc_memfd_copy_user_name)
host_kernel_function(linux_memfd_create_w3sb3 subsystems/linux/extra_syscalls.cpp "i32 MemfdAlloc" lmc_memfd_alloc)
host_kernel_function(linux_memfd_create_w3sb3 subsystems/linux/extra_syscalls.cpp "i64 DoMemfdCreate" lmc_do_memfd_create)
# w3s-c2: xHCI device lifecycle - XhciPortDetach frees every device DMA page once Disable Slot completes and quarantines them otherwise, a failed Address Device parks the record for the caller's Disable Slot, a HID completion in flight (HidConsumerClaim) holds off the page frees, hub status-change ring paths (S12/S24); class drivers get the exact device token + dma_released before the record resets, btusb detach / token re-check / ACL TX / drain timeout on the real live driver (built without DUETOS_HOST_TEST) (S11). GCC/Clang __atomic builtins, so skipped under cl.exe. usbnet_w3c4 above carries the CDC-ECM / RNDIS side of S11 (its drain-timeout case needs Threads).
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    add_host_test(xhci_lifecycle_w3sc2)
    target_compile_definitions(test_xhci_lifecycle_w3sc2 PRIVATE DUETOS_HOST_TEST=1)
    target_sources(test_xhci_lifecycle_w3sc2 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_enum.cpp")
    target_link_libraries(test_xhci_lifecycle_w3sc2 PRIVATE Threads::Threads)
    add_host_test(btusb_lifecycle_w3sc2)
    target_sources(
        test_btusb_lifecycle_w3sc2
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/btusb.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/btusb_rtl.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/sco.cpp"
    )
    target_link_libraries(test_btusb_lifecycle_w3sc2 PRIVATE Threads::Threads)
endif()
target_link_libraries(test_usbnet_w3c4 PRIVATE Threads::Threads)
# w3s-c3: S10 xHCI boot decode bounds include CAPLENGTH and the mapped size, not the BAR size (drivers/usb/usb.h XhciOpRegsFit/XhciPortRegsFit + real usb.cpp Mmio32 accessor bound + real DecodeXhciCaps with a serial fake), plus the real usb.cpp HCIVERSION BCD rendering.
add_host_test(usb_xhci_decode_bounds_w3sc3)
host_kernel_function(usb_xhci_decode_bounds_w3sc3 drivers/usb/usb.cpp "u32 Mmio32" w3sc3_usb_mmio32)
host_kernel_function(usb_xhci_decode_bounds_w3sc3 drivers/usb/usb.cpp "void FormatXhciVersion" w3sc3_usb_format_version)
host_kernel_function(usb_xhci_decode_bounds_w3sc3 drivers/usb/usb.cpp "const char* XhciPortSpeedName" w3sc3_usb_port_speed_name)
host_kernel_function(usb_xhci_decode_bounds_w3sc3 drivers/usb/usb.cpp "void DecodeXhciCaps" w3sc3_usb_decode_xhci_caps)
# w3s-a9: G9 debug subsystem - A-S11 inspect PE/ELF locators use wrap-free subtraction-form bounds (spawn latch runs them pre-validation); A-S15 process teardown releases the exiting pid's HW breakpoints; A-S16 remainder: BP recursion exit and the stepping session run under g_lock.
add_host_test(inspect_bounds_w3s_a9)
target_compile_definitions(test_inspect_bounds_w3s_a9 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(inspect_bounds_w3s_a9 debug/inspect.cpp "u16 Rd16" w3sa9_rd16)
host_kernel_function(inspect_bounds_w3s_a9 debug/inspect.cpp "u32 Rd32" w3sa9_rd32)
host_kernel_function(inspect_bounds_w3s_a9 debug/inspect.cpp "u64 Rd64" w3sa9_rd64)
host_kernel_function_optional(inspect_bounds_w3s_a9 debug/inspect.cpp "bool RangeInFile" w3sa9_range_in_file)
host_kernel_function(inspect_bounds_w3s_a9 debug/inspect.cpp "bool InspectFindPeText" w3sa9_find_pe_text)
host_kernel_function(inspect_bounds_w3s_a9 debug/inspect.cpp "bool InspectFindElfText" w3sa9_find_elf_text)
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    host_kernel_function_optional(diag_bp_reinsert_g3 debug/breakpoints.cpp "void DropHwEntry" w3sa9_g3_drop_hw_entry)
    add_host_test(bp_owner_release_w3s_a9)
    target_compile_definitions(test_bp_owner_release_w3s_a9 PRIVATE DUETOS_HOST_TEST=1 W3SA9_KERNEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../kernel")
    host_kernel_function(bp_owner_release_w3s_a9 debug/breakpoints.cpp "BpEntry* FindHwBySlot" w3sa9_bp_find_hw_by_slot)
    host_kernel_function(bp_owner_release_w3s_a9 debug/breakpoints.cpp "int AllocHwSlot" w3sa9_bp_alloc_hw_slot)
    host_kernel_function(bp_owner_release_w3s_a9 debug/breakpoints.cpp "void DropHwEntry" w3sa9_bp_drop_hw_entry)
    host_kernel_function(bp_owner_release_w3s_a9 debug/breakpoints.cpp "u32 BpRemoveAllForOwner" w3sa9_bp_remove_all_for_owner)
endif()
# w3s-d3: D-S6 full Mozilla Public Suffix List (generated kernel/net/psl_data.inc) behind cookie Domain= and schemeful same-site; real kernel/net/cookies.cpp.
add_host_test(net_cookies_psl_w3sd3)
target_compile_definitions(test_net_cookies_psl_w3sd3 PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(test_net_cookies_psl_w3sd3 BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
target_sources(test_net_cookies_psl_w3sd3 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/cookies.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp")
# w3s-d8: G8 crypto/X.509 hardening - S5 constant-time AES S-box circuit, S17 strict DER RSA INTEGERs (no exponent truncation), S18/S19 wrap-safe block loops + GCM AAD cap, S23 IP-literal hosts match iPAddress SANs only (no dNSName/CN); real crypto TUs + x509_verify.cpp.
add_host_test(crypto_hardening_w3s_d8)
target_compile_definitions(test_crypto_hardening_w3s_d8 PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_crypto_hardening_w3s_d8 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/x509_verify.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/util/datetime.cpp")
if(NOT MSVC)
    target_compile_options(test_crypto_hardening_w3s_d8 PRIVATE -Wno-comment)
endif()
# w3s-a5: the ISO's default GRUB entry never carries autologin=1 (A-S6); run.sh/screenshot.sh select autologin boots explicitly.
add_test(NAME grub_default_entry_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-grub-default-entry-contract.py")
# L19 C1: autologin=1 is honoured only by lab kernels (DUETOS_LAB_BUILD); static pin of the gate, build knob, preset, run.sh preflight and removable-media defaults.
add_test(NAME autologin_lab_gate_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-autologin-lab-gate-contract.py")
add_test(NAME floor_reset_image_epoch_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-floor-reset-image-epoch-contract.py")
# L19 C2/C3: cmdline tpm.baseline=seal never re-seals a provisioned TPM; only the admin + local-console `tpm baseline reseal` may.
add_test(NAME tpm_reseal_refusal_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-tpm-reseal-refusal-contract.py")
# L19 C4/C5: release trust-anchor generator (per-domain keys, RFC 8032 refusal, DEV key lab-only) and the admin-gated `update apply` wiring.
add_test(NAME gen_release_keys_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-gen-release-keys.py")
add_test(NAME update_apply_wiring_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-update-apply-wiring-contract.py")
add_test(NAME pkg_release_no_demo_key_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-pkg-release-no-demo-key.py")
add_test(NAME grub_heap_headroom_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-grub-heap-headroom-contract.py")
# boot-05: the release boot serial byte budget checker. CI runs it on the gate boot's log in the build.yml
# step "Release boot serial byte budget"; the gate script itself only saves the log.
add_test(NAME boot_serial_budget_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-boot-serial-budget.py")
# boot-07: a boot with no smoke profile still emits one [boot-report].
add_test(NAME boot_report_normal_boot_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-boot-report-normal-boot-contract.py")
# boot-07: TSC-based totals and the slowest bring-up steps (real init.cpp + boot_observe.cpp).
if(NOT MSVC)
    add_host_test(boot_report_timing)
endif()
# boot-13: jitter entropy is collected before AuthInit draws the first-boot password.
add_test(NAME boot_entropy_before_auth_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-boot-entropy-before-auth-contract.py")
# boot-02/boot-12: the release-boot gates in TUs no hosted test compiles.
add_test(NAME boot_release_gating_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-boot-release-gating-contract.py")
# boot-12: states a VM makes expected log at Info; on real hardware they stay warnings.
if(NOT MSVC)
    add_host_test(boot_expected_state_levels)
    host_kernel_function(boot_expected_state_levels arch/x86_64/thermal.cpp "void ThermalProbe" boot_levels_thermal_probe)
    host_kernel_function(boot_expected_state_levels arch/x86_64/cpufreq.cpp "void CpuFreqProbe" boot_levels_cpufreq_probe)
    host_kernel_function(boot_expected_state_levels fs/gpt.cpp "bool ValidateProtectiveMbr" boot_levels_protective_mbr)
endif()
# boot-12: boot-log-analyze.sh --strict-warnings ([W]/[E]/[C] allow list).
if(NOT WIN32)
    add_test(NAME boot_log_warn_allowlist_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-boot-log-warn-allowlist.py")
endif()
# L11 C3 (Owner #9): cgroup memory.max/memory.high + io.max wiring and observed-page reconciliation.
add_test(NAME cgroup_mem_io_wiring_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-cgroup-mem-io-wiring-contract.py")
# L11 C4 (U10): cgroup cpu.max tick charge + return-to-ring-3 checkpoint wiring.
add_test(NAME cgroup_cpu_max_wiring_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-cgroup-cpu-max-wiring-contract.py")
# L11 C5 (U16): per-thread Linux blocked signal mask & sigsuspend state on Task.
if(NOT MSVC)
    add_host_test(linux_sigmask_per_thread_l11)
    target_compile_definitions(test_linux_sigmask_per_thread_l11 PRIVATE DUETOS_HOST_TEST=1)
    find_package(Threads REQUIRED)
    target_link_libraries(test_linux_sigmask_per_thread_l11 PRIVATE Threads::Threads)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/syscall_sig.cpp "bool LinuxSignalIsFatalDefault" l11_sig_fatal_default)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/syscall_sig.cpp "i64 LinuxSignalDeliverInfo" l11_sig_deliver_info)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/signal_deliver.cpp "void ForceSigsegv" l11_force_sigsegv)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/signal_deliver.cpp "u32 PickEligible" l11_pick_eligible)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/signal_deliver.cpp "void LinuxCloneInitThreadSignalState" l11_clone_init_sig)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/signal_deliver.cpp "void LinuxSignalRetargetOnThreadExit" l11_retarget_exit)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/signal_deliver.cpp "bool LinuxSignalUpdateMask" l11_update_mask)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/signal_deliver.cpp "u64 PendingForThread" l11_pending_for_thread)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/signal_deliver.cpp "bool LinuxWaitInterrupted" l11_wait_interrupted)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/signal_deliver.cpp "bool LinuxSigsuspendBegin" l11_sigsuspend_begin)
    host_kernel_function(linux_sigmask_per_thread_l11 subsystems/linux/signal_deliver.cpp "void LinuxSigsuspendRestoreIfPending" l11_sigsuspend_restore)
endif()
add_test(NAME linux_sigmask_per_thread_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-linux-sigmask-per-thread-contract.py")
# L11 C6 (U14): SCHED_FIFO/RR priority ordering, PI RT key, kernel-100, RT budget.
add_host_test(sched_rt_order_l11)
target_compile_definitions(test_sched_rt_order_l11 PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_sched_rt_order_l11 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/sched/rt_policy.cpp")
add_test(NAME sched_rt_order_wiring_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-sched-rt-order-wiring-contract.py")
# Balance cadence, wake placement and tick decisions (kernel/sched/sched_load_policy.h).
add_host_test(sched_load_policy)
# L11 C7 (B22): truncate -> SIGBUS past-EOF page revocation & truncate_seq TOCTOU.
if(NOT MSVC)
    add_host_test(page_cache_truncate_sigbus_l11)
    target_compile_definitions(test_page_cache_truncate_sigbus_l11 PRIVATE DUETOS_HOST_TEST=1)
    find_package(Threads REQUIRED)
    target_link_libraries(test_page_cache_truncate_sigbus_l11 PRIVATE Threads::Threads)
endif()
add_test(NAME truncate_sigbus_wiring_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-truncate-sigbus-wiring-contract.py")
# w3s-e2: G2 shell - E-S4 logout wipes every byte of the live and per-session history rings under g_history_lock; E-S24 checkpoint list/verify are admin-only (verify forges service-control auth).
add_host_test(w3s_e2_shell)
target_compile_definitions(test_w3s_e2_shell PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_w3s_e2_shell PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_state.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_interrupt.cpp")
if(NOT MSVC)
    target_compile_options(test_w3s_e2_shell PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_w3s_e2_shell PRIVATE Threads::Threads)
host_kernel_function(w3s_e2_shell shell/shell_live_update.cpp "bool ParseU32" w3s_e2_parse_u32)
host_kernel_function(w3s_e2_shell shell/shell_live_update.cpp "const char* CheckpointStateName" w3s_e2_checkpoint_state_name)
host_kernel_function(w3s_e2_shell shell/shell_live_update.cpp "void SubcmdCheckpointList" w3s_e2_checkpoint_list)
host_kernel_function(w3s_e2_shell shell/shell_live_update.cpp "void SubcmdCheckpointVerify" w3s_e2_checkpoint_verify)
host_kernel_function(w3s_e2_shell shell/shell.cpp "ShellSessionLiveView LiveSessionView" w3s_e2_live_session_view)
host_kernel_function(w3s_e2_shell shell/shell.cpp "void ShellHistorySecureWipe" w3s_e2_history_secure_wipe)
host_kernel_function(w3s_e2_shell shell/shell.cpp "void ShellHistoryPrev" w3s_e2_history_prev)
host_kernel_function(w3s_e2_shell shell/shell.cpp "void ShellHistoryNext" w3s_e2_history_next)
host_kernel_function(w3s_e2_shell shell/shell.cpp "void LoadFallbackOriginLocked" w3s_e2_load_fallback_origin)
host_kernel_function(w3s_e2_shell shell/shell.cpp "duetos::drivers::video::ConsoleSessionId ShellActiveSession" w3s_e2_active_session)
host_kernel_function(w3s_e2_shell shell/shell.cpp "bool ShellSwitchSession" w3s_e2_switch_session)
host_kernel_function(w3s_e2_shell shell/shell.cpp "void ShellSubmit" w3s_e2_submit)
host_kernel_function(w3s_e2_shell shell/shell.cpp "void ShellFeedChar" w3s_e2_feed_char)
host_kernel_function(w3s_e2_shell shell/shell.cpp "void ShellSerialEditBegin" w3s_e2_serial_edit_begin)
host_kernel_function(w3s_e2_shell shell/shell.cpp "void ShellSerialEditEnd" w3s_e2_serial_edit_end)
host_kernel_function(w3s_e2_shell shell/shell.cpp "void ShellInterruptLine" w3s_e2_interrupt_line)
# L07 fix cycle 5 (smallest addition to this test): the Remote line mark next to the serial mark.
host_kernel_function(w3s_e2_shell shell/shell.cpp "void ShellBackspace" w3s_e2_backspace)
host_kernel_function(w3s_e2_shell shell/shell.cpp "bool ShellRemoteEditBegin" w3s_e2_remote_edit_begin)
host_kernel_function(w3s_e2_shell shell/shell.cpp "void ShellRemoteEditEnd" w3s_e2_remote_edit_end)
# L07 fix cycle 6 (smallest addition to this test): the clipboard's origin mark and the Terminal PASTE path.
host_kernel_function(w3s_e2_shell security/login.cpp "AuthChannel DesktopInputChannel" w3s_e2_desktop_input_channel)
host_kernel_function(w3s_e2_shell security/login.cpp "DesktopInputLine::DesktopInputLine" w3s_e2_desktop_input_line_ctor)
host_kernel_function(w3s_e2_shell security/login.cpp "DesktopInputLine::~DesktopInputLine" w3s_e2_desktop_input_line_dtor)
host_kernel_function(w3s_e2_shell security/login.cpp "InputSource CurrentDesktopInputSource" w3s_e2_current_desktop_input_source)
host_kernel_function(w3s_e2_shell drivers/video/widget.cpp "bool ClipboardEqual" w3s_e2_clipboard_equal)
host_kernel_function(w3s_e2_shell drivers/video/widget.cpp "void ClipboardHistoryPushFront" w3s_e2_clipboard_history_push_front)
host_kernel_function(w3s_e2_shell drivers/video/widget.cpp "void ClipboardStore" w3s_e2_clipboard_store)
host_kernel_function(w3s_e2_shell drivers/video/widget.cpp "void WindowClipboardSetText" w3s_e2_clipboard_set_text)
host_kernel_function(w3s_e2_shell drivers/video/widget.cpp "void WindowClipboardSetTextUntrusted" w3s_e2_clipboard_set_text_untrusted)
host_kernel_function(w3s_e2_shell drivers/video/widget.cpp "bool WindowClipboardIsRemoteOrigin" w3s_e2_clipboard_is_remote_origin)
host_kernel_function(w3s_e2_shell drivers/video/widget.cpp "void WindowClipboardClear" w3s_e2_clipboard_clear)
host_kernel_function(w3s_e2_shell drivers/video/widget.cpp "u32 WindowClipboardGetText" w3s_e2_clipboard_get_text)
host_kernel_function(w3s_e2_shell drivers/video/widget.cpp "u32 WindowClipboardHistoryCount" w3s_e2_clipboard_history_count)
host_kernel_function(w3s_e2_shell drivers/video/widget.cpp "bool WindowClipboardHistoryRotate" w3s_e2_clipboard_history_rotate)
host_kernel_function(w3s_e2_shell core/menu_dispatch.cpp "void TerminalPasteClipboard" w3s_e2_terminal_paste_clipboard)
# w3s-e3: desktop authority + per-user teardown (E-S6 Settings power, E-S13 RTC/NTP, E-S8 Files FAT, E-S7 Notes per-user file + session-bound desktop state (gate + shell su), E-S18 per-task SPKI record).
add_host_test(w3s_e3_desktop_authz)
target_sources(test_w3s_e3_desktop_authz PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp")
target_include_directories(test_w3s_e3_desktop_authz PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")
host_kernel_function_optional(w3s_e3_desktop_authz apps/settings.cpp "bool PowerActionAllowed" w3s_e3_settings_power_allowed)
host_kernel_function(w3s_e3_desktop_authz apps/settings.cpp "void DoShutdownShim" w3s_e3_settings_shutdown_shim)
host_kernel_function(w3s_e3_desktop_authz apps/settings.cpp "void DoRebootShim" w3s_e3_settings_reboot_shim)
host_kernel_function(w3s_e3_desktop_authz apps/settings_datetime.cpp "bool ParseDateTime" w3s_e3_dt_parse)
host_kernel_function_optional(w3s_e3_desktop_authz apps/settings_datetime.cpp "bool RtcChangeAllowed" w3s_e3_dt_rtc_allowed)
host_kernel_function(w3s_e3_desktop_authz apps/settings_datetime.cpp "void OnRtcSetResult" w3s_e3_dt_on_rtc_set)
host_kernel_function(w3s_e3_desktop_authz apps/settings_datetime.cpp "bool Key" w3s_e3_dt_key)
host_kernel_function_optional(w3s_e3_desktop_authz apps/files.cpp "bool FatMutationAllowed" w3s_e3_files_fat_allowed)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool KickTrashJob" w3s_e3_files_kick_trash)
# L05 fix cycle 1: the Notes opened-file save-back gate (admin + protected path, at the ask and at the write) and the Files worker's re-list after a partial folder remove. "bool FatTargetProtected(" first matches a forward declaration, so that body is cut by span.
fuvm_extract_span(w3s_e3_desktop_authz apps/files.cpp "bool FatTargetProtected(const char* path)\n{" "\n}" w3s_e3_files_fat_protected)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool FilesFatMutationAllowed" w3s_e3_files_pub_fat_allowed)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool FilesFatTargetProtected" w3s_e3_files_pub_fat_protected)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool ForgetRemovedFat32Dir" w3s_e3_files_forget_dir)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool ForgetRemovedFat32Tree" w3s_e3_files_forget_tree)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool TreeScreenNewPath" w3s_e3_files_screen_new)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool TreeScreenBothPaths" w3s_e3_files_screen_both)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool SameParentPath" w3s_e3_files_same_parent)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "void TrashJobWorker" w3s_e3_files_trash_worker)
fuvm_extract_span(w3s_e3_desktop_authz apps/files.cpp "struct FilesClip\n{" "constinit FilesClip g_clip = {};" w3s_e3_files_clip)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool ClipFat32Raw" w3s_e3_files_clip_raw)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool PasteFat32" w3s_e3_files_paste)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool FilesCopySelection" w3s_e3_files_copy_selection)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool FilesPaste" w3s_e3_files_pub_paste)
# L05 fix cycle 3: the worker's screen predicates are called through the recording fakes; the logout scrub of the Files clip, Notes undo-past-an-open and the own-temp save refusal run on the real functions.
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "void FilesResetForLogout" w3s_e3_files_reset_logout)
# rv-4: an armed two-step delete is scrubbed with the clip. The real Pending enum and ClearPending.
fuvm_extract_span(w3s_e3_desktop_authz apps/files.cpp "enum class Pending : u8\n{" "\n};" w3s_e3_files_pending_enum)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "void ClearPending" w3s_e3_files_clear_pending)
host_kernel_function(w3s_e3_desktop_authz apps/notes.cpp "bool NotesUndo" w3s_e3_notes_undo)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool SameVolumePath" w3s_e3_notes_same_volume_path)
host_kernel_function(w3s_e3_desktop_authz apps/notes.cpp "void PushUndo" w3s_e3_notes_push_undo)
host_kernel_function(w3s_e3_desktop_authz apps/notes.cpp "void PushUndoSnapshot" w3s_e3_notes_push_undo_snapshot)
host_kernel_function(w3s_e3_desktop_authz apps/notes.cpp "bool NotesOnDrop" w3s_e3_notes_on_drop)
fuvm_extract_span(w3s_e3_desktop_authz apps/notes_persist.cpp "struct PendingLoad\n{" "constinit PendingLoad g_pending_load = {};" w3s_e3_notes_pending_load)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool LoadFromPath" w3s_e3_notes_load_from_path)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "void OnReplaceConfirm" w3s_e3_notes_on_replace_confirm)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool StageLoadFromPath" w3s_e3_notes_stage_load)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool ApplyStagedDocument" w3s_e3_notes_apply_staged)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "void DropPendingLoad" w3s_e3_notes_drop_pending_load)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "ReplaceResult ReplaceOrAsk" w3s_e3_notes_replace_or_ask)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "void AnnounceLoad" w3s_e3_notes_announce_load)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool NotesLoadFile" w3s_e3_notes_load_file)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool NotesLoadBytes" w3s_e3_notes_load_bytes)
fuvm_extract_span(w3s_e3_desktop_authz apps/notes_persist.cpp "struct PendingSave\n{" "constinit char g_save_prompt[224] = {};" w3s_e3_notes_pending_save)
fuvm_extract_span(w3s_e3_desktop_authz apps/notes_persist.cpp "struct OverwriteCtx\n{" "\n};" w3s_e3_notes_overwrite_ctx)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "void DropPendingSave" w3s_e3_notes_drop_pending_save)
host_kernel_function(w3s_e3_desktop_authz apps/notes.cpp "void RebindUndoFrames" w3s_e3_notes_rebind_undo)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool OpenedFileWriteAllowed" w3s_e3_notes_write_allowed)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "void AnnounceSave" w3s_e3_notes_announce_save)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "void OnSaveConfirm" w3s_e3_notes_on_save_confirm)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "void PromptAppend" w3s_e3_notes_prompt_append)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool AskThenSave" w3s_e3_notes_ask_then_save)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool AllowOverwrite" w3s_e3_notes_allow_overwrite)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "SaveOutcome SaveConfirmed" w3s_e3_notes_save_confirmed)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool NotesSaveAndAnnounce" w3s_e3_notes_save_and_announce)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "void EmptyTrashAll" w3s_e3_files_empty_trash)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "bool PermDeleteSelectedTrash" w3s_e3_files_perm_delete)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "void CreateFat32EntryFromDialog" w3s_e3_files_create_entry)
host_kernel_function(w3s_e3_desktop_authz apps/files.cpp "void OnFat32RenameDialogResult" w3s_e3_files_rename_result)
host_kernel_function_optional(w3s_e3_desktop_authz apps/notes_persist.cpp "bool UserNotesPath" w3s_e3_notes_user_path)
host_kernel_function_optional(w3s_e3_desktop_authz apps/notes_persist.cpp "bool DesktopSessionUser" w3s_e3_notes_desktop_user)
host_kernel_function_optional(w3s_e3_desktop_authz apps/notes_persist.cpp "bool SaveAtomic" w3s_e3_notes_save_atomic)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool NotesSave" w3s_e3_notes_save)
host_kernel_function(w3s_e3_desktop_authz apps/notes_persist.cpp "bool NotesLoad" w3s_e3_notes_load)
host_kernel_function(w3s_e3_desktop_authz apps/notes.cpp "void NotesResetForLogout" w3s_e3_notes_reset)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "void CopyName" w3s_e3_login_copy_name)
host_kernel_function(w3s_e3_desktop_authz apps/user_scope.cpp "bool DesktopSessionUser" w3s_e3_user_scope_session_user)
fuvm_extract_span(w3s_e3_desktop_authz security/login.cpp "struct DesktopScrubHook\n{" "\n};" w3s_e3_login_scrub_hook_struct)
fuvm_extract_span(w3s_e3_desktop_authz security/login.cpp "constexpr DesktopScrubHook kDesktopScrubHooks[] = {" "\n};" w3s_e3_login_scrub_hook_table)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "void ScrubDesktopAppState" w3s_e3_login_scrub_app_state)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "void ScrubDesktopState" w3s_e3_login_scrub)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "void BindDesktopToSession" w3s_e3_login_bind)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "void HandDesktopTo" w3s_e3_login_hand_desktop)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "SubmitOutcome SubmitAndHandOver" w3s_e3_login_submit_hand_over)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "bool LoginDesktopFollowSession" w3s_e3_login_follow)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "bool LoginFeedKeyFromSerial" w3s_e3_login_feed_serial)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "bool LoginFeedKey" w3s_e3_login_feed_key)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "void LoginFocusUsername" w3s_e3_login_focus_username)
host_kernel_function(w3s_e3_desktop_authz security/login.cpp "void LoginFocusPassword" w3s_e3_login_focus_password)
host_kernel_function(w3s_e3_desktop_authz apps/browser.cpp "bool StrEqI" w3s_e3_browser_str_eqi)
host_kernel_function(w3s_e3_desktop_authz apps/browser.cpp "void StrCopyCap" w3s_e3_browser_str_copy_cap)
host_kernel_function(w3s_e3_desktop_authz apps/browser.cpp "bool BrowserCertVerify" w3s_e3_browser_cert_verify)
host_kernel_function(w3s_e3_desktop_authz apps/browser.cpp "void ResetVerifiedSpki" w3s_e3_browser_reset_spki)
host_kernel_function(w3s_e3_desktop_authz apps/browser.cpp "bool TakeVerifiedSpki" w3s_e3_browser_take_spki)
host_kernel_function(w3s_e3_desktop_authz apps/browser.cpp "bool TakeShortKeyRefusal" w3s_e3_browser_take_short_key)
host_kernel_function(w3s_e3_desktop_authz apps/browser.cpp "void OnSetCookie" w3s_e3_browser_on_set_cookie)
host_kernel_function(w3s_e3_desktop_authz core/menu_dispatch.cpp "void MenuReboot" w3s_e3_menu_reboot)
host_kernel_function(w3s_e3_desktop_authz core/menu_dispatch.cpp "void MenuShutdown" w3s_e3_menu_shutdown)
# w3s-e6: netd serve policy (half-closed wire-TCP peer still gets its echo within a send budget that cannot block; idle timeout; 4-slot cap); header included verbatim.
add_host_test(netd_serve_policy_w3s_e6)
target_include_directories(test_netd_serve_policy_w3s_e6 PRIVATE "${CMAKE_SOURCE_DIR}/../../userland/native-apps/netd")
# w3s-a8: FwBlob::verified is provenance (trust-root signature), not just the SHA-256 digest; real PrepareFirmwareBlob over the real package parser / RSA verifier, built signatures-optional (Debug default) and signatures-required.
add_host_test(fw_blob_provenance_w3s8)
add_executable(test_fw_blob_provenance_required_w3s8 test_fw_blob_provenance_w3s8.cpp)
add_test(NAME fw_blob_provenance_required_w3s8 COMMAND test_fw_blob_provenance_required_w3s8)
host_kernel_function(fw_blob_provenance_w3s8 loader/firmware_loader.cpp "bool BlobSizeAccepted" w3s8_blob_size_accepted)
host_kernel_function(fw_blob_provenance_w3s8 loader/firmware_loader.cpp "::duetos::core::Result<FwBlob> PrepareFirmwareBlob" w3s8_prepare_firmware_blob)
# LG-crypto-kat-ct: the real "[fw-loader] hit" provenance suffix text (signature verified / UNSIGNED / raw).
host_kernel_function(fw_blob_provenance_w3s8 loader/firmware_loader.cpp "const char* HitProvenanceText" w3s8_hit_provenance_text)
foreach(_w3s8_t test_fw_blob_provenance_w3s8 test_fw_blob_provenance_required_w3s8)
    target_link_libraries(${_w3s8_t} PRIVATE host_test_helper)
    target_include_directories(${_w3s8_t} BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim" "${CMAKE_CURRENT_BINARY_DIR}")
    target_sources(${_w3s8_t} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/loader/firmware_package.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp")
endforeach()
target_compile_definitions(test_fw_blob_provenance_w3s8 PRIVATE DUETOS_BUILD_FLAVOR=1 DUETOS_FW_REQUIRE_SIGNATURE=0)
target_compile_definitions(test_fw_blob_provenance_required_w3s8 PRIVATE DUETOS_BUILD_FLAVOR=1 DUETOS_FW_REQUIRE_SIGNATURE=1)
# w3s-cg: S18 ath9k_htc download protocol per Linux hif_usb.c (shared base 0x501000, per-chip entry 0x903000/0x906000 from the VID/PID-matched target, never the overlapping size bands); real ath9k_htc_fw.cpp + ath9k_htc_upload.cpp incl. both boot self-tests.
add_host_test(ath9k_htc_target_w3scg)
target_compile_definitions(test_ath9k_htc_target_w3scg PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_ath9k_htc_target_w3scg PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/ath9k_htc_fw.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/ath9k_htc_upload.cpp")
# w3s-e4: diagnostics rings and minidump (triage E G4). S2: each minidump Cursor owns its write position (no shared g_used to outrun past g_buf) and the module stream copies the DLL ledger through the try-lock ProcessTrySnapshotDllImagesForPanic. S22: event-trace and perf rings read each slot under a per-slot ticket sequence lock (no stale-lap or torn records). Verbatim minidump span + perf bodies against fakes; real event_trace.h. Skipped under cl.exe (inline asm, __atomic builtins).
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    add_host_test(diag_rings_minidump_w3s_e4)
    target_compile_definitions(test_diag_rings_minidump_w3s_e4 PRIVATE DUETOS_HOST_TEST=1)
    target_compile_options(test_diag_rings_minidump_w3s_e4 PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-function)
    target_link_libraries(test_diag_rings_minidump_w3s_e4 PRIVATE Threads::Threads)
    fuvm_extract_span(diag_rings_minidump_w3s_e4 diag/minidump.cpp "// ---------- Format constants" "\n// Last successfully-built minidump's byte count." w3s_e4_minidump_span)
    host_kernel_function(diag_rings_minidump_w3s_e4 diag/perf_profile.cpp "void PublishSlotFields" w3s_e4_perf_publish_slot)
    host_kernel_function(diag_rings_minidump_w3s_e4 diag/perf_profile.cpp "void CopySlotFields" w3s_e4_perf_copy_slot)
    host_kernel_function(diag_rings_minidump_w3s_e4 diag/perf_profile.cpp "void PerfRecord" w3s_e4_perf_record)
    host_kernel_function(diag_rings_minidump_w3s_e4 diag/perf_profile.cpp "u64 PerfTotalSamples" w3s_e4_perf_total)
    host_kernel_function(diag_rings_minidump_w3s_e4 diag/perf_profile.cpp "u32 PerfLiveCount" w3s_e4_perf_live)
    host_kernel_function(diag_rings_minidump_w3s_e4 diag/perf_profile.cpp "u32 PerfSnapshot" w3s_e4_perf_snapshot)
    host_kernel_function(diag_rings_minidump_w3s_e4 diag/perf_profile.cpp "u32 PerfSnapshotSince" w3s_e4_perf_since)
    host_kernel_function(diag_rings_minidump_w3s_e4 diag/perf_profile.cpp "void PerfReset" w3s_e4_perf_reset)
endif()
# w3s-b2: per-process capture read cursors (B-S4 remainder) over the real audio backend.
add_host_test(audio_capture_readers_w3sb2)
target_compile_definitions(test_audio_capture_readers_w3sb2 PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_audio_capture_readers_w3sb2 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_hdmi.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_pcm.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_audio.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/audio/audio_backend.cpp")
# w3s-e1: ntdll NtAccessCheck / NtCheckTokenMembership / NtPrivilegeCheck evaluate the shared engine's token instead of granting everything (E-S17); token writes fail.
if(NOT MSVC)
    add_executable(test_w3s_e1_ntdll_access_check test_w3s_e1_ntdll_access_check.c)
    target_compile_options(test_w3s_e1_ntdll_access_check PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast -Wno-cast-function-type)
    add_test(NAME w3s_e1_ntdll_access_check COMMAND test_w3s_e1_ntdll_access_check)
endif()
# w3u-a5: deep-pass H5 time fixes. U15 S3 rebase (real timekeeper.cpp, fake HPET + TSC; HPET and invariant-TSC scenarios), B14 CMOS index/data lock (real rtc.cpp on a fake CMOS via a cpu.h shim), B29/B35 SYSTEMTIME->FILETIME date math (real RtcToFileTime + util/datetime.cpp).
add_host_test(timekeeper_s3_resume_w3u_a5)
target_compile_definitions(test_timekeeper_s3_resume_w3u_a5 PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_timekeeper_s3_resume_w3u_a5 PRIVATE Threads::Threads)
add_host_test(timekeeper_s3_resume_tsc_w3u_a5)
target_compile_definitions(test_timekeeper_s3_resume_tsc_w3u_a5 PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_timekeeper_s3_resume_tsc_w3u_a5 PRIVATE Threads::Threads)
add_host_test(rtc_cmos_lock_w3u_a5)
target_compile_definitions(test_rtc_cmos_lock_w3u_a5 PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(test_rtc_cmos_lock_w3u_a5 BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/w3u_a5_cmos_shim")
target_sources(test_rtc_cmos_lock_w3u_a5 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/arch/x86_64/rtc.cpp")
target_link_libraries(test_rtc_cmos_lock_w3u_a5 PRIVATE Threads::Threads)
add_host_test(time_systemtime_w3u_a5)
target_sources(test_time_systemtime_w3u_a5 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/util/datetime.cpp")
host_kernel_function(time_systemtime_w3u_a5 syscall/time_syscall.cpp "u64 RtcToFileTime" w3u_a5_rtc_to_filetime)
# w3u-a6: IpiCallEach admits only online peers and cancels an unclaimed call to a peer that went offline (B4/U8); ApicIdToDestination8 refuses x2APIC IDs above 0xFF (U6).
add_host_test(ipi_call_offline_w3u_a6)
target_compile_definitions(test_ipi_call_offline_w3u_a6 PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_ipi_call_offline_w3u_a6 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/cpu/ipi_call.cpp")
target_link_libraries(test_ipi_call_offline_w3u_a6 PRIVATE Threads::Threads)
# w3u-c3: PCI group 3 (C-B10 ECAM base is bus-0 relative, C-B27 MSI-X x2APIC destination, C-U5/B28 failed bind frees its vector, C-B16 rescans log cached BARs instead of re-sizing live ones); real functions extracted verbatim.
add_host_test(pci_msix_ecam_w3u_c3)
target_compile_definitions(test_pci_msix_ecam_w3u_c3 PRIVATE DUETOS_HOST_TEST=1 DUETOS_KERNEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../kernel")
host_kernel_function(pci_msix_ecam_w3u_c3 drivers/pci/pci.cpp "::duetos::core::Result<u8> PciMsixBindSimple" w3uc3_msix_bind_simple)
host_kernel_function(pci_msix_ecam_w3u_c3 drivers/pci/pci.cpp "const Bar* EnumerationBars" w3uc3_enumeration_bars)
# w3u-c1: C-U2 NVMe failed bring-up stops DMA before freeing; C-B18 AHCI splits >8-sector transfers; C-B41 RAID destroy unregisters, value cookies; C-U11 GPT re-probes a re-attached disk.
add_host_test(storage_nvme_bringup_abort_w3u_c1)
target_compile_definitions(test_storage_nvme_bringup_abort_w3u_c1 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(storage_nvme_bringup_abort_w3u_c1 drivers/storage/nvme.cpp "bool WaitControllerNotReady" w3uc1_wait_not_ready)
host_kernel_function(storage_nvme_bringup_abort_w3u_c1 drivers/storage/nvme.cpp "void FreeControllerDmaResources" w3uc1_free_dma)
host_kernel_function_optional(storage_nvme_bringup_abort_w3u_c1 drivers/storage/nvme.cpp "void StopControllerDma" w3uc1_stop_dma)
host_kernel_function_optional(storage_nvme_bringup_abort_w3u_c1 drivers/storage/nvme.cpp "void AbortBringUp" w3uc1_abort_bringup)
host_kernel_function(storage_nvme_bringup_abort_w3u_c1 drivers/storage/nvme.cpp "bool BringUpControllerBound" w3uc1_bringup_bound)
add_host_test(storage_ahci_chunked_xfer_w3u_c1)
target_compile_definitions(test_storage_ahci_chunked_xfer_w3u_c1 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(storage_ahci_chunked_xfer_w3u_c1 drivers/storage/ahci.cpp "i32 AhciTransferChunked" w3uc1_ahci_chunked)
host_kernel_function(storage_ahci_chunked_xfer_w3u_c1 drivers/storage/ahci.cpp "i32 AhciBlockRead" w3uc1_ahci_read)
host_kernel_function(storage_ahci_chunked_xfer_w3u_c1 drivers/storage/ahci.cpp "i32 AhciBlockWrite" w3uc1_ahci_write)
if(NOT MSVC)
add_host_test(storage_raid_destroy_w3u_c1)
target_compile_definitions(test_storage_raid_destroy_w3u_c1 PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_storage_raid_destroy_w3u_c1 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/raid.cpp")
# d-rofs: read-only partition views for a disk with an MBR partition table.
add_host_test(mbr_partition_views_rofs)
target_compile_definitions(test_mbr_partition_views_rofs PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1)
target_sources(test_mbr_partition_views_rofs PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/block.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/fs/gpt.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp")
add_host_test(gpt_reattach_reprobe_w3u_c1)
target_compile_definitions(test_gpt_reattach_reprobe_w3u_c1 PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1)
target_sources(test_gpt_reattach_reprobe_w3u_c1 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/block.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/fs/gpt.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp")
endif()
# w3u-a2: page-cache fill vs write/truncate notes (A-B7), stores past a truncated EOF (A-B22),
# a flush waits for another in-flight writeback of the file (A-B23); KMalloc serves size-class
# bins when the freelist is empty (A-B24; real KMalloc + bin helpers extracted from kheap.cpp).
add_host_test(mm_page_cache_w3ua2)
target_compile_definitions(test_mm_page_cache_w3ua2 PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_mm_page_cache_w3ua2 PRIVATE Threads::Threads)
add_host_test(mm_kheap_bins_w3ua2)
target_compile_definitions(test_mm_kheap_bins_w3ua2 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(mm_kheap_bins_w3ua2 mm/kheap.cpp "inline u32 BinIndexForChunkSize" w3ua2_kheap_bin_index)
host_kernel_function(mm_kheap_bins_w3ua2 mm/kheap.cpp "inline u64 RoundUp" w3ua2_kheap_round_up)
host_kernel_function(mm_kheap_bins_w3ua2 mm/kheap.cpp "inline bool ChunkAdjacent" w3ua2_kheap_chunk_adjacent)
host_kernel_function(mm_kheap_bins_w3ua2 mm/kheap.cpp "ChunkHeader* FreelistInsertAndCoalesce" w3ua2_kheap_freelist_insert)
host_kernel_function(mm_kheap_bins_w3ua2 mm/kheap.cpp "bool DrainBinsLocked" w3ua2_kheap_drain_bins)
host_kernel_function(mm_kheap_bins_w3ua2 mm/kheap.cpp "inline ChunkHeader* FirstChunk" w3ua2_kheap_first_chunk)
host_kernel_function(mm_kheap_bins_w3ua2 mm/kheap.cpp "void* AllocChunkLocked" w3ua2_kheap_alloc_chunk)
host_kernel_function(mm_kheap_bins_w3ua2 mm/kheap.cpp "void* KMalloc" w3ua2_kheap_kmalloc)
# w3u-bd: Linux fs-mutation + RamVol (triage-B group D: B22 exclusive create, B23 frame rollback, B45 chmod/chown/utimensat); real tmpfs.cpp + syscall_fs_mut.cpp handlers verbatim. New helpers optional so a RED build against the pre-fix TU still configures.
add_host_test(w3u_bd_fs_metadata)
target_compile_definitions(test_w3u_bd_fs_metadata PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_w3u_bd_fs_metadata PRIVATE Threads::Threads)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "static inline bool RequireFsWrite" w3ubd_require_fs_write)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "void PublishRamVolEvent" w3ubd_publish_ramvol)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "u32 StatModeOf" w3ubd_stat_mode_of)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 ChmodUnstoredError" w3ubd_chmod_unstored_error)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 ChownRequestError" w3ubd_chown_request_error)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 ReadUtimensRequest" w3ubd_utimens_timespec_error)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 ReadUtimesRequest" w3ubd_utimes_timeval_error)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 RamVolChmodErrno" w3ubd_ramvol_chmod_errno)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 ChmodCanonicalAt" w3ubd_chmod_canonical_at)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 ChownCanonicalAt" w3ubd_chown_canonical_at)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 TouchCanonicalAt" w3ubd_touch_canonical_at)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 TouchFd" l10_touch_fd)
target_sources(test_w3u_bd_fs_metadata PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/file_times.cpp")
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoFchmodat" w3ubd_do_fchmodat)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoFchmodat2" w3ubd_do_fchmodat2)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoChmod" w3ubd_do_chmod)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoUmask" l10_do_umask)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoFchmod" w3ubd_do_fchmod)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoFchownat" w3ubd_do_fchownat)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoChown" w3ubd_do_chown)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoFchown" w3ubd_do_fchown)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoLchown" w3ubd_do_lchown)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoUtimensat" w3ubd_do_utimensat)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoFutimesat" w3ubd_do_futimesat)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoUtimes" w3ubd_do_utimes)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoUtime" w3ubd_do_utime)
# fu-chmod: FAT32 / exFAT chmod + chown are a silent no-op (vfat quiet). The real backend decision for
# w3u_bd_fs_metadata: the stat-identity check, the path and fd resolvers, and the legacy /disk/0 helpers.
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_pathutil.cpp "const char* StripFatPrefix" fuchmod_strip_fat_prefix)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "u64 StatU64At" fuchmod_stat_u64_at)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "bool StatIsFat32Node" fuchmod_stat_is_fat32_node)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "bool ResolveModelessFatForMutation" fuchmod_resolve_modeless_fat)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "bool ModelessFatFd" fuchmod_modeless_fat_fd)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "bool StatIsReadOnlyTier" c6_stat_is_ro_tier)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "bool ReadOnlyTierFd" c6_ro_tier_fd)
# C3: the real ResolveRamVolForMutation (virtual paths never map into a pivoted RamVol root);
# it calls CopyMutPath, extracted once below as fumodes_copy_mut_path.
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "bool ResolveRamVolForMutation" w3ubd_resolve_ramvol_for_mutation)
# fu-modes (owner decision 2026-12-13): DuetFS stores permission bits. The DuetFS
# chmod / mknod decision and its helpers, extracted verbatim (optional, so the RED
# build against the pre-decision syscall_fs_mut.cpp still configures).
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "u64 MutPathLen" fumodes_mut_path_len)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "bool CopyMutPath" fumodes_copy_mut_path)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "bool ResolveDuetFsForMutation" fumodes_resolve_duetfs_for_mutation)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "void PublishDuetFsEvent" fumodes_publish_duetfs)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "bool ResolveDuetFsChmodTarget" fumodes_resolve_duetfs_chmod_target)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DuetFsChmodErrno" fumodes_duetfs_chmod_errno)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DuetFsChmodPath" fumodes_duetfs_chmod_path)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DuetFsChmodFd" fumodes_duetfs_chmod_fd)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 ChmodCanonical" fumodes_chmod_canonical)
host_kernel_function_optional(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 MknodCanonicalAt" fumodes_mknod_canonical_at)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoMknod" fumodes_do_mknod)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 DoMknodat" fumodes_do_mknodat)
# fu-modes review: create on a read-only DuetFS mapping / device fails in Linux's order (parent walk, EEXIST,
# then EROFS) for mknod and open(O_CREAT); the gate and the O_CREAT create arm are extracted verbatim.
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_fs_mut.cpp "i64 LinuxDuetFsReadOnlyCreateError" fumodes_ro_create_error)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_file.cpp "u64 StrLen" fumodes_str_len)
host_kernel_function(w3u_bd_fs_metadata subsystems/linux/syscall_file.cpp "i64 LinuxDuetFsOpenCreate" fumodes_duetfs_open_create)
# w3u-bc: Linux file I/O (triage group C): append section, DuetFS/FAT32 live end, writev units,
# RWF_* flags, fsync (files, directories, kCapFsWrite gate), sendfile position.
add_host_test(linux_file_io_w3ubc)
target_compile_definitions(test_linux_file_io_w3ubc PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 FinishRegularIo" lfio_finish_io)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 FinishRegularWrite" lfio_finish_write)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "bool LinuxRegularWriteClamp" lfio_write_clamp)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "bool LinuxDuetFsLiveSize" lfio_duetfs_live_size)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 WriteRegularAcquired" lfio_write_regular)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 WriteMemfdAcquired" lfio_write_memfd)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 DoLseek" lfio_do_lseek)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "bool WritevGathers" lfio_writev_gathers)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 WriteIovecRegular" lfio_write_iovec_regular)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 DoWritev" lfio_do_writev)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 LinuxFlushFat32Volume" lfio_flush_fat32_volume)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 LinuxFlushDuetFsVolume" lfio_flush_duetfs_volume)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 LinuxFsyncDirectory" lfio_fsync_directory)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 LinuxFsyncAcquired" lfio_fsync_acquired)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 LinuxFsyncFd" lfio_fsync_fd)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 DoFsync" lfio_do_fsync)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 DoFdatasync" lfio_do_fdatasync)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "bool ValidateIovecTotal" lfio_validate_iovec_total)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 PreadvLoop" lfio_preadv_loop)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 PwritevLoop" lfio_pwritev_loop)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 PwritevAppend" lfio_pwritev_append)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 DoPreadv2" lfio_do_preadv2)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 DoPwritev2" lfio_do_pwritev2)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 DoSendfile" lfio_do_sendfile)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/syscall_io.cpp "i64 DoSyncFileRange" lfio_do_sync_file_range)
host_kernel_function(linux_file_io_w3ubc subsystems/linux/extra_syscalls.cpp "i64 DoCopyFileRange" lfio_do_copy_file_range)
# w3u-d5: triage-D H5 HTTP/cookies - ParseUrl query/fragment split (http + browser), Host: with non-default port, interim 1xx skipped, per-hop Cookie provider across redirects, cookie Path=/dir/ prefix match + query-free path, malformed Max-Age ignored, staged COOKIES.TXT replace + COOKIES.TMP recovery/promotion, no wedge after a retained/recovery staging copy, empty-jar save wipes both names, browser hop cookies follow the auth session (E-S7), If-None-Match not forwarded across redirects, pool POST never replayed on stale EOF, cache skips Vary / honours Age / never stores redirected or bare-304 responses; real http.cpp, http_pool.cpp, cookies.cpp, browser.cpp ParseUrl / OnSetCookie / BuildHopCookies.
add_host_test(net_http_cookies_w3u_d5)
target_compile_definitions(test_net_http_cookies_w3u_d5 PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(test_net_http_cookies_w3u_d5 BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
target_sources(test_net_http_cookies_w3u_d5 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/http_pool.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/cookies.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp")
host_kernel_function(net_http_cookies_w3u_d5 apps/browser.cpp "ParsedUrl ParseUrl" w3u_d5_browser_parse_url)
host_kernel_function(net_http_cookies_w3u_d5 apps/browser.cpp "void OnSetCookie" w3u_d5_browser_on_set_cookie)
host_kernel_function(net_http_cookies_w3u_d5 apps/browser.cpp "u32 BuildHopCookies" w3u_d5_browser_build_hop_cookies)
# w3s-a4: A-S13 load-time Exploit Guard - per-image rules (guard-exploit=) checked at PE load: host image strict W^X + static flags, every pre-mapped DLL against the host rule incl. unsigned-DLL block (security/guard_exploit_load.h + real pe_loader.cpp ExploitGuardAdmitsLoadSet + real sxs_dll.cpp SxsExploitGuardAdmits); host identity is the leaf after the launcher tag.
add_host_test(w3sa4_exploit_guard_load)
target_compile_definitions(test_w3sa4_exploit_guard_load PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(w3sa4_exploit_guard_load loader/pe_loader.cpp "bool ExploitGuardAdmitsLoadSet" w3sa4_exploit_guard_admits_load_set)
host_kernel_function(w3sa4_exploit_guard_load loader/sxs_dll.cpp "bool SxsExploitGuardAdmits" w3sa4_sxs_exploit_guard_admits)
# w3u-bh: Linux time / signals / stubs (triage-B group H: B35 B53 B54 clock ids + TIMER_ABSTIME + 2^64 ns, B55 sigsetsize, rt_sigtimedwait, blocked fatal-default signals stay pending and terminate once unblocked (real PickEligible / LinuxWaitInterrupted), Linux default-action set, shared signal claim, per-thread CPU clocks limited to the thread group, U17 epoll_pwait sigmask, U23 U24 U25 acct/seccomp/syslog, U3 sync/syncfs under the volume lock, zero-timeout rt_sigtimedwait polls); kernel bodies compiled verbatim.
add_host_test(linux_time_sig_w3ubh)
target_compile_definitions(test_linux_time_sig_w3ubh PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "i64 LinuxCpuClockNowNs" bh_cpu_clock_now)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "u64 ClockAxisNowNs" bh_clock_axis_now)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "u64 BoottimeNowNs" bh_boottime_now)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "i64 SleepRelativeNs" bh_sleep_relative)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "i64 ReadSleepRequestNs" bh_read_sleep_request)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "bool CopyRemOut" bh_copy_rem_out)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "u64 CpuClockMaxRate" bh_cpu_clock_max_rate)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "i64 SleepCpuClock" bh_sleep_cpu_clock)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "i64 SleepRelativeWithRem" bh_sleep_relative_rem)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "i64 DoClockGetTime" bh_clock_gettime)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "i64 DoNanosleep" bh_nanosleep)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "i64 DoClockGetres" bh_clock_getres)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_time.cpp "i64 DoClockNanosleep" bh_clock_nanosleep)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/signal_deliver.cpp "bool LinuxClaimSignal" bh_claim_signal)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/signal_deliver.cpp "void LinuxUnclaimSignal" bh_unclaim_signal)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/signal_deliver.cpp "void LinuxResolveClaimedTimer" bh_resolve_claimed_timer)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/signal_deliver.cpp "void LinuxFillClaimedSiginfo" bh_fill_claimed_siginfo)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/signal_deliver.cpp "LinuxWaitResult LinuxInterruptibleWaitUntil" bh_wait_until)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/signal_deliver.cpp "u64 PendingForThread" bh_pending_for_thread)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/signal_deliver.cpp "u32 PickEligible" bh_pick_eligible)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/signal_deliver.cpp "bool LinuxWaitInterrupted" bh_wait_interrupted)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_sig.cpp "bool LinuxSignalIsFatalDefault" bh_fatal_default)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_sig.cpp "i64 LinuxSignalDeliverInfo" bh_deliver_info)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_sig.cpp "i64 DoRtSigaction" bh_rt_sigaction)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_sig.cpp "i64 DoRtSigprocmask" bh_rt_sigprocmask)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_sig.cpp "i64 DoRtSigpending" bh_rt_sigpending)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_sig.cpp "i64 DoRtSigtimedwait" bh_rt_sigtimedwait)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_async_io.cpp "i64 DoEpollPwait" bh_epoll_pwait)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_aux.cpp "i64 DoSeccomp" bh_seccomp)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_stub.cpp "i64 DoSyslog" bh_syslog)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_stub.cpp "i64 DoAcct" bh_acct)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_stub.cpp "i64 DoSync" bh_sync)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_stub.cpp "i64 DoSyncfs" bh_syncfs)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_misc.cpp "i64 DoPpoll" bh_ppoll)
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_misc.cpp "i64 DoPselect6" bh_pselect6)
# w3s-b4: G4 Linux syscall policy - B-S8 read/write on socket fds need kCapNet (DoWrite arm in linux_tty_serial_cap_deep, DoRead arm in linux_pipe_try_callsites), B-S20 openat2 validates struct open_how + RESOLVE_BENEATH/IN_ROOT/NO_SYMLINKS/NO_MAGICLINKS walk, B-S26 readlink of filesystem links needs kCapFsRead, B-S28 chdir resolves and requires a directory.
host_kernel_function(linux_tty_serial_cap_deep subsystems/linux/syscall_io.cpp "bool LinuxSocketFdIoAllowed" lts_socket_fd_gate)
host_kernel_function(linux_pipe_try_callsites subsystems/linux/syscall_io.cpp "bool LinuxSocketFdIoAllowed" lptc_socket_fd_gate)
host_kernel_function(linux_pipe_try_callsites subsystems/linux/syscall_io.cpp "i64 SendfileReadRegular" lptc_sendfile_read)
add_host_test(linux_path_policy_deep)
target_compile_definitions(test_linux_path_policy_deep PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "bool StrEq" lpp_str_eq)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "bool StrStartsWith" lpp_str_starts_with)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "u64 StrLen" lpp_str_len)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "void CopyCStringBounded" lpp_copy_cstring_bounded)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "bool ParseUnsignedDecimal" lpp_parse_unsigned_decimal)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "const char* MatchProcSelfTail" lpp_match_proc_self_tail)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "bool MatchProcFdIndex" lpp_match_proc_fd_index)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "static inline bool RequireFsRead" lpp_require_fs_read)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "i64 LinuxResolveReadlink" lpp_resolve_readlink)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "i64 Openat2BaseDir" lpp_openat2_base_dir)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "bool Openat2IsVirtualLink" lpp_openat2_is_virtual_link)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "bool Openat2IsMagicLink" lpp_openat2_is_magic_link)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "void Openat2PopComponent" lpp_openat2_pop_component)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "i64 Openat2Walk" lpp_openat2_walk)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "i64 DoOpenat2" lpp_do_openat2)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_path.cpp "i64 DoChdir" lpp_do_chdir)
# fu-readlink: readlink of a non-link is -EINVAL whatever the caps (DuetFS, RamVol and stat-probe arms); virtual /dev, /proc matchers
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "u8 MatchVirtualDev" lpp_match_virtual_dev)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "u8 MatchVirtualProcFile" lpp_match_virtual_proc_file)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_file.cpp "bool MatchVirtualDir" lpp_match_virtual_dir)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_misc.cpp "bool MatchProcSelfOrPidExe" lpp_match_proc_self_or_pid_exe)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_misc.cpp "i64 DoReadlink" lpp_do_readlink)
host_kernel_function(linux_path_policy_deep subsystems/linux/syscall_misc.cpp "i64 DoReadlinkat" lpp_do_readlinkat)

# w3u-d2: socket layer (triage-D H2: BS13 IPv6 wire TCP, BS14 bound source port, BS15 UDP dst, BS16 connected UDP peer filter, BS17 IPv6 UDP source/MAC, BS19 EMSGSIZE); real net stack + IPv6 wire hook, helper thread for blocking connects.
if(NOT MSVC)
    add_host_test(net_socket_w3u_d2)
    target_compile_definitions(test_net_socket_w3u_d2 PRIVATE DUETOS_HOST_TEST=1 DUETOS_ENABLE_IPV6_WIRE_HOOK=1)
    target_compile_options(test_net_socket_w3u_d2 PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-variable -Wno-unused-parameter)
    target_include_directories(test_net_socket_w3u_d2 BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
    target_include_directories(test_net_socket_w3u_d2 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include")
    target_sources(test_net_socket_w3u_d2 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6_wire.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp" "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp" "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp")
    add_dependencies(test_net_socket_w3u_d2 duetos_net_parsers_host_rust)
    target_link_libraries(test_net_socket_w3u_d2 PRIVATE Threads::Threads "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
    set_property(TARGET test_net_socket_w3u_d2 APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
endif()
# w3u-c2: virtio group 2 (C-B4 C-B5 C-B14 C-B20 C-B21 C-B22 C-U4 C-U25 C-U28 C-U29); real functions extracted verbatim.
add_host_test(virtio_w3u_c2)
target_compile_definitions(test_virtio_w3u_c2 PRIVATE DUETOS_HOST_TEST=1 DUETOS_KERNEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../kernel")
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_pci.cpp "bool ParkUnclaimedDevice" w3uc2_park_unclaimed)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_pci.cpp "bool ResetDevice" w3uc2_reset_device)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_blk.cpp "bool ParkKeepingDmaDomain" w3uc2_park_keeping)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_blk.cpp "void QuiesceDevice" w3uc2_quiesce_device)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_blk.cpp "bool UnwindFailedProbe" w3uc2_unwind_failed_probe)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_blk.cpp "bool VirtioBlkIsAttached" w3uc2_blk_is_attached)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_blk.cpp "VirtioDetachResult VirtioBlkDetach" w3uc2_blk_detach)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio.cpp "VirtioDetachResult VirtioPciDetachDevice" w3uc2_pci_detach_device)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio.cpp "::duetos::core::Result<void> VirtioShutdown" w3uc2_virtio_shutdown)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_balloon.cpp "void VirtioBalloonQuiesce" w3uc2_balloon_quiesce)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_vsock.cpp "void VirtioVsockQuiesce" w3uc2_vsock_quiesce)
host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_rng.cpp "void VirtioRngQuiesce" w3uc2_rng_quiesce)
# w3s-cf: PCI ECAM planner refuses non-zero segment groups (S21) so the 64 MiB ECAM budget goes to reachable buses.
add_host_test(pci_ecam_segment_w3scf)
target_compile_definitions(test_pci_ecam_segment_w3scf PRIVATE DUETOS_HOST_TEST=1)
# w3s-a7: entropy readiness (S12): persistence seal fails closed until RDRAND/RDSEED or 32 credited hardware-RNG bytes seed the pool.
add_host_test(entropy_seed_w3s_a7)
target_compile_definitions(test_entropy_seed_w3s_a7 PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1)
target_link_libraries(test_entropy_seed_w3s_a7 PRIVATE Threads::Threads)
target_sources(test_entropy_seed_w3s_a7 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/util/random.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp")
add_executable(test_entropy_seed_hw_w3s_a7 test_entropy_seed_w3s_a7.cpp "${CMAKE_SOURCE_DIR}/../../kernel/util/random.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp")
target_compile_definitions(test_entropy_seed_hw_w3s_a7 PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1 W3S_A7_HW_TIER=1)
target_link_libraries(test_entropy_seed_hw_w3s_a7 PRIVATE host_test_helper Threads::Threads)
add_test(NAME entropy_seed_hw_w3s_a7 COMMAND test_entropy_seed_hw_w3s_a7)
set_tests_properties(entropy_seed_hw_w3s_a7 PROPERTIES SKIP_RETURN_CODE 77)
add_executable(test_entropy_seed_stuck_cpu_w3s_a7 test_entropy_seed_w3s_a7.cpp "${CMAKE_SOURCE_DIR}/../../kernel/util/random.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp")
target_compile_definitions(test_entropy_seed_stuck_cpu_w3s_a7 PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1 DUETOS_RANDOM_HOST_CPU_STUB=1 W3S_A7_STUCK_CPU=1)
target_link_libraries(test_entropy_seed_stuck_cpu_w3s_a7 PRIVATE host_test_helper Threads::Threads)
add_test(NAME entropy_seed_stuck_cpu_w3s_a7 COMMAND test_entropy_seed_stuck_cpu_w3s_a7)
add_executable(test_entropy_seed_repeat_word_cpu_w3s_a7 test_entropy_seed_w3s_a7.cpp "${CMAKE_SOURCE_DIR}/../../kernel/util/random.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp")
target_compile_definitions(test_entropy_seed_repeat_word_cpu_w3s_a7 PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1 DUETOS_RANDOM_HOST_CPU_STUB=1 W3S_A7_REPEAT_WORD_CPU=1)
target_link_libraries(test_entropy_seed_repeat_word_cpu_w3s_a7 PRIVATE host_test_helper Threads::Threads)
add_test(NAME entropy_seed_repeat_word_cpu_w3s_a7 COMMAND test_entropy_seed_repeat_word_cpu_w3s_a7)
add_test(NAME entropy_deferred_seal_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-entropy-deferred-seal-contract.py")
# w3u-bd held wiring: Linux stat/fstat report stored RamVol mode; Linux O_CREAT|O_EXCL and Win32 SYS_FILE_CREATE use RamVolCreateExclusive.
add_host_test(w3u_bd_ramvol_wiring)
target_compile_definitions(test_w3u_bd_ramvol_wiring PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "void FillStatRaw" w3ubd_wire_fill_stat_raw)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "bool LinuxDirFdStat" w3ubd_wire_dir_fd_stat)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "static bool FillStatFromSnapshotUntimed" w3ubd_wire_fill_stat_snap_untimed)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "bool LinuxFillStatFromSnapshot" w3ubd_wire_fill_stat_snap)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "static i64 StatCanonicalPathUntimed" w3ubd_wire_stat_canon_untimed)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "i64 LinuxStatCanonicalPath" w3ubd_wire_stat_canon)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "constexpr u32 LinuxOpenStatusFlags" w3ubd_wire_status_flags)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "i64 OpenCanonicalPath" w3ubd_wire_open_canon)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "i64 StatFat32Path" w3ubd_wire_stat_fat32)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "i64 OpenOnFat32VolumeOnce" w3ubd_wire_open_fat32_once)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "i64 OpenOnFat32Volume" w3ubd_wire_open_fat32)
target_sources(test_w3u_bd_ramvol_wiring PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/dir_snapshot.cpp")
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "void DirfdReleaseOwnerAware" w3ubd_wire_dirfd_release)
host_kernel_function(w3u_bd_ramvol_wiring subsystems/linux/syscall_file.cpp "i64 OpenDirSnapshotFd" w3ubd_wire_open_dir_fd)
host_kernel_function(w3u_bd_ramvol_wiring fs/vfs.cpp "bool VfsMapPathFromNode" w3ubd_wire_map_path_from_node)
host_kernel_function(w3u_bd_ramvol_wiring fs/file_route.cpp "u64 CreateForProcess" w3ubd_wire_create_for_process)
# w3u-bh held patches: clone B36/B37 (CLONE_VM without CLONE_VFORK -> -EINVAL; no parent-side CLONE_CHILD_SETTID write).
add_host_test(linux_clone_w3ubh)
target_compile_definitions(test_linux_clone_w3ubh PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_clone_w3ubh subsystems/linux/syscall_clone.cpp "i64 DoClone" bh_do_clone)
host_kernel_function(linux_clone_w3ubh subsystems/linux/syscall_clone.cpp "i64 DoClone3" bh_do_clone3)
# w3u-d5 held patch (BS41): shell_wget ParseUrl stops host at '?'/'#' and drops fragments.
add_host_test(shell_wget_url_w3ud5)
target_compile_definitions(test_shell_wget_url_w3ud5 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(shell_wget_url_w3ud5 shell/shell_wget.cpp "bool StrCaseEqN" w3ud5_wget_str_case_eq)
host_kernel_function(shell_wget_url_w3ud5 shell/shell_wget.cpp "bool ParseUrl" w3ud5_wget_parse_url)
# w4-3 (US13): browser uses HTTP keep-alive pool and response cache (GET-only, no Set-Cookie/Authorization/no-store/private, session-generation key + purge, privileged-origin cache bypass + SPKI-pin pool match, TlsState freed in HttpClose, lock discipline).
add_host_test(http_pool_browser_w4)
target_compile_definitions(test_http_pool_browser_w4 PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(test_http_pool_browser_w4 BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
target_sources(test_http_pool_browser_w4 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/net/http_pool.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp")
host_kernel_function(http_pool_browser_w4 apps/browser.cpp "void BrowserHttpClose" w4_3_browser_http_close)
target_link_libraries(test_http_pool_browser_w4 PRIVATE Threads::Threads)
add_test(NAME browser_http_pool_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-browser-http-pool-contract.py")
# w4-5: growable, bounded, per-spawn-tree quota-checked Win32 registry sidecar store (512 slots across on-demand 32-slot KMalloc chunks outside g_sidecar_lock, 128-value per-domain quota, 16-key share preserved, STATUS_INSUFFICIENT_RESOURCES on exhaustion/OOM, >32-value hive round-trip).
add_host_test(registry_sidecar_growth_w4)
target_compile_definitions(test_registry_sidecar_growth_w4 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_registry_sidecar_growth_w4
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/registry.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/registry_hive.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp")
target_link_libraries(test_registry_sidecar_growth_w4 PRIVATE Threads::Threads)
# w4-6: software GAP sweep (extended SYSTEMTIME 1601-30827 DoStToFt/DoFtToSt round-trip + kGlibcLdFallbacks/kMuslLdFallbacks pinned from linux_interp_fallback.h).
add_host_test(w4_6_software_gaps)
target_compile_definitions(test_w4_6_software_gaps PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_w4_6_software_gaps PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/util/datetime.cpp")
host_kernel_function(w4_6_software_gaps syscall/time_syscall.cpp "u64 RtcToFileTime" w4_6_rtc_to_filetime)
host_kernel_function(w4_6_software_gaps syscall/time_syscall.cpp "void DoStToFt" w4_6_do_st_to_ft)
host_kernel_function(w4_6_software_gaps syscall/time_syscall.cpp "void DoFtToSt" w4_6_do_ft_to_st)
# w4-8 / w4-8b: real extracted FreeFramesInRange (frame_allocator.cpp),
# ZoneSelfTest (zone.cpp), and DmaSelfTest (dma.cpp).
add_host_test(mm_zone_w4)
target_compile_definitions(test_mm_zone_w4 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(mm_zone_w4 mm/frame_allocator.cpp "u64 FreeFramesInRange" w4_8_free_frames_in_range)
target_sources(
    test_mm_zone_w4
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/mm/zone.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/mm/dma.cpp"
)
target_link_libraries(test_mm_zone_w4 PRIVATE Threads::Threads)

# L02 item 4: Install() unregisters the partition devices / FAT32 volumes /
# mounts it created on every failure after the creates (RAII guard, compiled
# verbatim, plus a source-shape scan that installer.cpp arms and commits it).
add_host_test(installer_partition_rollback_l02)
target_compile_definitions(test_installer_partition_rollback_l02 PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")

# L12: Nagle / sender SWS avoidance / bounded keep-alive on real TCBs (controllable tick clock), plus the pure
# sender-policy decisions (tcp_send_policy.h).
if(NOT MSVC)
add_host_test(tcp_nagle_keepalive)
target_compile_definitions(test_tcp_nagle_keepalive PRIVATE DUETOS_HOST_TEST=1)
# Sequence arithmetic wraps by design: fail on any wrap in kernel/net/tcp* that
# is not marked DUETOS_NO_SANITIZE_WRAP, as the integer-sanitizer kernel flavour
# would report it. Recoverable, because the host shims wrap without marks.
if(DUETOS_HOST_TESTS_SANITIZERS AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_definitions(test_tcp_nagle_keepalive PRIVATE DUETOS_UBSAN=1)
    target_compile_options(
        test_tcp_nagle_keepalive
        PRIVATE -fsanitize=unsigned-integer-overflow
    )
    target_link_options(test_tcp_nagle_keepalive PRIVATE -fsanitize=unsigned-integer-overflow)
    set_tests_properties(
        tcp_nagle_keepalive
        PROPERTIES FAIL_REGULAR_EXPRESSION "kernel/net/tcp[a-z0-9_]*[.](cpp|h):[0-9]+:[0-9]+: runtime error"
    )
endif()
target_compile_options(
    test_tcp_nagle_keepalive
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    test_tcp_nagle_keepalive
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
# Controllable TickCount() so TCP timer deadlines can expire; prepended after
# host_shim so it shadows host_shim/time/tick.h for this target only.
target_include_directories(
    test_tcp_nagle_keepalive
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/w2i_tick_shim"
)
target_include_directories(
    test_tcp_nagle_keepalive
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
)
target_sources(
    test_tcp_nagle_keepalive
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_tcp_nagle_keepalive duetos_net_parsers_host_rust)
target_link_libraries(
    test_tcp_nagle_keepalive
    PRIVATE
        Threads::Threads
        "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
set_property(
    TARGET test_tcp_nagle_keepalive
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
endif()
add_host_test(tcp_send_policy)

# L12: NDP address resolution (NS on a cache miss, bounded retries) on the real NdpCache.
add_host_test(ipv6_ndp_resolve)
target_compile_definitions(test_ipv6_ndp_resolve PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(
    test_ipv6_ndp_resolve
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_sources(
    test_ipv6_ndp_resolve
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6_wire.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
)

# L12: constant-time NIST P-256 ECDH (RFC 5903 KATs, peer validation, scalar range).
add_host_test(p256_ecdh)
target_sources(test_p256_ecdh PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp")
# L05 fix cycle 4: trash_w2m runs the restore-target screen with the real canary / persistence matchers through the real Files predicates ("bool FatTargetProtected(" first matches a forward declaration, so that body is cut by span).
target_sources(test_trash_w2m PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/security/canary.cpp")
host_kernel_function(trash_w2m apps/files.cpp "bool TreeScreenNewPath" l05_fc4_files_screen_new)
fuvm_extract_span(trash_w2m apps/files.cpp "bool FatTargetProtected(const char* path)\n{" "\n}" l05_fc4_files_fat_protected)
# L25: PE-compat smoke verdict helper (userland/apps/smoke_common.h) against a
# recording kernel32 shim: verdict derives from counted checks, single write, exit code.
add_host_test(smoke_common)
target_include_directories(test_smoke_common BEFORE PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/fake_win" "${CMAKE_SOURCE_DIR}/../../userland/apps")
# L25: dx_demo's D3D12 call sequence replayed against the shipping d3d12.c (C TU, GNU inline asm).
if(NOT MSVC)
    add_executable(test_l25_d3d12_draw test_l25_d3d12_draw.c)
    target_compile_options(
        test_l25_d3d12_draw
        PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                -Wno-unused-parameter
    )
    # The harness calls the DLL through raw vtable slots (as dx_demo does), which
    # -fsanitize=function rejects by design; objects live until process exit.
    # -fsanitize=function is clang-only; GCC rejects it in -fno-sanitize=.
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        target_compile_options(test_l25_d3d12_draw PRIVATE -fno-sanitize=function)
    endif()
    add_test(NAME l25_d3d12_draw COMMAND test_l25_d3d12_draw)
    set_tests_properties(l25_d3d12_draw PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")
endif()
# LG-pty-terminal: PTY line discipline (triage-C B36 canonical flush back-pressure, B37 one record per slave read with in-order VEOF, B44 TCSETSF input flush, B45 signal burst short write); real pty.cpp, devpts.cpp, devpts_linux.cpp.
add_host_test(pty_line_discipline_lg)
target_compile_definitions(test_pty_line_discipline_lg PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_pty_line_discipline_lg
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/devpts_linux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/devpts.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/pty.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
)
# LG-pty-terminal: native-ABI bridge onto devpts (SYS_FILE_OPEN of /dev/ptmx and /dev/pts/<N>, non-blocking DevPts handle I/O, SYS_PTY_IOCTL argument table, inherited-row references); real devpts_native.cpp, devpts.cpp, pty.cpp.
add_host_test(devpts_native_lg)
target_compile_definitions(test_devpts_native_lg PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_devpts_native_lg
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/devpts_native.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/devpts.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/pty.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
)
# LG-pty-terminal: duet-term's VT100/xterm core (userland/native-apps/duet-term/vt.h, the shipped header): text/wrap/scrollback, cursor + erase + insert/delete, SGR, scroll regions, alternate screen, UTF-8, replies, key encoding, resize, seeded random input under the sanitizers.
add_host_test(duet_term_vt_lg)
# LG-pty-terminal: duet-term's generated glyph table (font8x8_data.h) equals the kernel's Font8x8Lookup for all 256 codes.
add_host_test(duet_term_font_lg)
target_sources(test_duet_term_font_lg PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/font8x8.cpp")
# L26 item 1/2: FAT32 directory walk bound (2 MiB, error not truncation) and the
# checked listing / by-cluster name finder.
add_host_test(fat32_dir_chain_bound)
target_compile_definitions(test_fat32_dir_chain_bound PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_dir_chain_bound
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
)
target_link_libraries(test_fat32_dir_chain_bound PRIVATE Threads::Threads)

# L26 item 5 / FL-61: Fat32WriteAtSlot extends against the LIVE size under one
# volume-lock hold (POSIX write past a truncated EOF), instead of -1/EIO.
add_host_test(fat32_write_at_slot)
target_compile_definitions(test_fat32_write_at_slot PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_write_at_slot
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
)
target_link_libraries(test_fat32_write_at_slot PRIVATE Threads::Threads)
# LG-boot-memmap-aarch64: UEFI mmap synthesis accounting + aarch64 mmap/nanosleep/sleeper/FDT-overflow helpers.
add_host_test(boot_memmap_aarch64_lg)
target_compile_definitions(test_boot_memmap_aarch64_lg PRIVATE DUETOS_HOST_TEST=1)
# LG-checkpoint: checkpoint session unlinks outside the registry lock never hit a reused path (Removing state + io pins),
# per-PID CreateSession quota in one lock hold, and SYS_CHECKPOINT_OP saves only the caller's record (no fabricated VMAs/fds).
add_host_test(checkpoint_io_unlink_race)
target_compile_definitions(test_checkpoint_io_unlink_race PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_checkpoint_io_unlink_race
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/core/sys_checkpoint_livepatch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/livepatch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/core/livepatch_elf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/checkpoint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/proc/checkpoint_io.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/profiler.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/perf_report.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/kcfi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
)
target_link_libraries(test_checkpoint_io_unlink_race PRIVATE Threads::Threads)
# LG-netfs: SMB2 VFS helpers report partial progress (BS7), use per-mount wire
# buffers and serialize same-mount calls (BS8), and page past 64 directory
# replies (BS27).
add_host_test(smb2_vfs_io_lg)
target_compile_definitions(test_smb2_vfs_io_lg PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_smb2_vfs_io_lg
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/smb2_auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/smb2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        ${_w2e_smb2_sign_srcs}
)
target_link_libraries(test_smb2_vfs_io_lg PRIVATE Threads::Threads)
# LG-netfs: NFSv3 VFS helpers report partial progress (BS7), wait on a busy
# mount (BS25), refuse UNSTABLE replies to FILE_SYNC writes (BS26), and page
# past 64 READDIRPLUS replies (BS27).
add_host_test(nfs_vfs_io_lg)
target_compile_definitions(test_nfs_vfs_io_lg PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_nfs_vfs_io_lg PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/nfs.cpp")
target_link_libraries(test_nfs_vfs_io_lg PRIVATE Threads::Threads)
# LG-netfs U7/U8: `mount -t` / `mount -u` argument parser (header-only).
add_host_test(mount_request_lg)
# LG-netfs U8 (SMB2): `mount -t smb2` parser and password masking (header-only).
add_host_test(smb2_mount_lg)
# LG-netfs U8 (SMB2): SMB2 over direct TCP (smb2_tcp.cpp) against a fake
# socket backend bridged to the in-memory SMB2 server.
add_host_test(smb2_tcp_lg)
target_compile_definitions(test_smb2_tcp_lg PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_smb2_tcp_lg
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/smb2_tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/smb2_auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/smb2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        ${_w2e_smb2_sign_srcs}
)
target_link_libraries(test_smb2_tcp_lg PRIVATE Threads::Threads)
# LG-virtio-hardening (S13): VirtioQueueTryPop is compiled verbatim and fed a
# hostile used ring (forged idx, forged id, runaway idx); it must fault the
# queue and hand back nothing.
add_host_test(virtio_queue_hardening)
target_compile_definitions(test_virtio_queue_hardening PRIVATE DUETOS_HOST_TEST=1 DUETOS_KERNEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../kernel")
host_kernel_function(virtio_queue_hardening drivers/virtio/virtio_queue.cpp "bool VirtioQueueTryPop" vqh_try_pop)

# Fleet 2026-12-19 lanes: contract tests that no runner named (tool_test_wiring).
add_test(
    NAME test_aarch64_boot_memmap_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-aarch64-boot-memmap-contract.py"
)
add_test(
    NAME test_duet_term_live_smoke_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-duet-term-live-smoke-contract.py"
)
add_test(
    NAME test_netfs_mount_wiring_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-netfs-mount-wiring-contract.py"
)
# opus-sec-authz:2: PE-compat battery row gating (disk-sourced rows need smoke=ring3 + emulator) + source contract.
add_host_test(pe_compat_gate)
add_test(
    NAME pe_compat_disk_row_contract
    COMMAND bash "${CMAKE_SOURCE_DIR}/../../tools/test/check-pe-compat-disk-row.sh" "${CMAKE_SOURCE_DIR}/../.."
)
# peexec= / elfexec= boot runners: Debug kernel + emulator + no smoke= profile only (core/boot_exec_gate.h); the
# least-privilege spawn is pinned by pe_compat_disk_row_contract above.
add_host_test(boot_exec_gate)
# opus-sec-authz:1: shell env/alias slots are owned by the console+session that wrote them (owner-filtered table ops).
add_host_test(shell_line_owner)
# opus-sec-authz:5: users/passwd/roles-me line-ownership source contract.
add_test(
    NAME shell_authz_lines_contract
    COMMAND bash "${CMAKE_SOURCE_DIR}/../../tools/test/check-shell-authz-lines.sh" "${CMAKE_SOURCE_DIR}/../.."
)
# opus-sec-authz:6: elevation-prompt origin formatter + per-pid prompt cooldown table.
add_host_test(broker_origin)

# ---- L01b: new host / threaded tests ----
# win32 loader: static API-set contract table (loader/apiset_static.cpp).
# The test #includes the production TU so the anonymous-namespace table is
# reachable; every row must be a level-tagged contract head that a real
# import reaches, checked against a linear oracle. ApiSetSelfTest also runs
# here, not only in a QEMU boot.
add_host_test(apiset_static)
target_compile_definitions(test_apiset_static PRIVATE DUETOS_HOST_TEST=1)
# win32 loader: PE app-compat sidecar parser (loader/compat_shim.cpp),
# #included with DUETOS_HOST_TEST (its Process / ramfs half is guarded out):
# bounds, key matching, comment / blank / CRLF counting, JoinSuffix's
# 96-byte sidecar-name bound, PackBits. Runs under ASan.
add_host_test(compat_shim)
target_compile_definitions(test_compat_shim PRIVATE DUETOS_HOST_TEST=1)
# Threaded coverage of the global named-kobject registry
# (kernel/ipc/named_kobjects.cpp, linked with DUETOS_HOST_TEST so its boot
# self-test is left out): Find's ref taken under the table lock, idempotent
# Register, eviction release outside the lock, fail-closed full table, and a
# creator race shaped like SYS_NAMED_KOBJ_OPEN_OR_CREATE. TSan + ASan.
add_host_test(named_kobjects_threads)
target_compile_definitions(test_named_kobjects_threads PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_named_kobjects_threads PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/ipc/named_kobjects.cpp")
target_link_libraries(test_named_kobjects_threads PRIVATE Threads::Threads)

# A named object lives as long as its open handles: the real registry and the
# real handle table together.
add_host_test(named_kobj_lifetime)
target_compile_definitions(test_named_kobj_lifetime PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_named_kobj_lifetime PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/ipc/named_kobjects.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/ipc/handle_table.cpp")
target_link_libraries(test_named_kobj_lifetime PRIVATE Threads::Threads)
# Allocation-failure sweep over the virtio probe unwind ladders: the real
# driver TUs over a ledger-fake transport (each queue setup / DMA page is a
# numbered allocation, every position is failed in turn, nothing may stay
# live afterwards; the unconfirmed-park leg must retain everything). Two
# targets so a console link or hang problem cannot block scsi/vsock. Not on
# MSVC: the driver TUs use GNU inline asm (pause) and __atomic builtins.
# Short TIMEOUT so a TX wait that never completes fails fast.
if(NOT MSVC)
    add_host_test(virtio_probe_unwind)
    target_compile_definitions(test_virtio_probe_unwind PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_virtio_probe_unwind
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/virtio/virtio_scsi.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/virtio/virtio_vsock.cpp"
    )
    set_tests_properties(virtio_probe_unwind PROPERTIES TIMEOUT 60)
    # DriverWorkerLease* is header-inline (drivers/net/wireless_watch.h): no
    # extra TU.
    add_host_test(virtio_console_probe_unwind)
    target_compile_definitions(test_virtio_console_probe_unwind PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_virtio_console_probe_unwind
        PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/virtio/virtio_console.cpp"
    )
    set_tests_properties(virtio_console_probe_unwind PROPERTIES TIMEOUT 60)
endif()

# L03 power: orderly shutdown preparation (power/shutdown.cpp): phase order,
# latch with a waiting concurrent caller, panic / IRQs-off skip, repeatable
# storage flush; NVMe CC.SHN / CSTS.SHST helpers (drivers/storage/nvme_shutdown.h).
add_host_test(power_shutdown)
target_compile_definitions(test_power_shutdown PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_power_shutdown PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/power/shutdown.cpp")
target_link_libraries(test_power_shutdown PRIVATE Threads::Threads)
# L03 power: S3-only vetoes for unmanaged controllers (ClassifyUnmanagedSuspendDevice,
# VetoScope), the named refuser, and the storage flush ahead of S3 / S0ix prepare.
add_host_test(power_suspend_gating)
target_compile_definitions(test_power_suspend_gating PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_power_suspend_gating
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/power/suspend.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/power/s0ix_state.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/power/shutdown.cpp"
)
add_test(
    NAME power_shutdown_wiring_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-power-shutdown-wiring-contract.py"
)

# L04 (fleet 2026-12-19): the shell's quote rules (header-only tokenizer the
# Dispatch / pipe / script splitters share) and its command table (the single
# source of `help`, the `man` fallback, `which` and tab completion).
add_host_test(shell_tokenize)
add_host_test(shell_command_table)

# L14: response field-names must be RFC 9110 tokens (RFC 9112 5.1). Whitespace
# before the colon and other non-token bytes fail the response closed.
add_host_test(http_field_name_l14)
target_compile_definitions(test_http_field_name_l14 PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(test_http_field_name_l14 PRIVATE -Wno-unused-parameter)
target_include_directories(
    test_http_field_name_l14
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_sources(
    test_http_field_name_l14
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
)

# L14: DoH answer-name walker refuses a compression chain one past
# kDohMaxCompressionJumps before it records past its 16-entry stack arrays.
add_host_test(net_doh_jump_cap_l14)
target_compile_definitions(test_net_doh_jump_cap_l14 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_net_doh_jump_cap_l14
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/doh.cpp"
)

# L14: HTTP chunk-size ceiling (kMaxChunkSize) refuses an oversize chunk
# before any data and never truncates a >4 GiB size to u32.
add_host_test(http_chunk_cap_l14)
target_compile_definitions(test_http_chunk_cap_l14 PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(test_http_chunk_cap_l14 PRIVATE -Wno-unused-parameter)
target_include_directories(
    test_http_chunk_cap_l14
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_sources(
    test_http_chunk_cap_l14
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
)

# LSEC-sec-crypto: the cheap KDF profile is keyed on a boot-self-test build
# under a VMM (never VMM presence alone) and weak Argon2id records re-hash.
add_host_test(password_kdf_profile)
target_sources(test_password_kdf_profile PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)

# LSEC-sec-crypto: the login decoy record has the same KDF algorithm and cost
# as a new account record. Same sources as auth_persist_wave22.
add_host_test(auth_decoy)
target_compile_definitions(
    test_auth_decoy
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_FIX_JOURNAL_OFF=1
        DUETOS_W2G_AUTH_WINDOW_TEST=1
)
target_sources(
    test_auth_decoy
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac_persist.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_auth_decoy PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_auth_decoy PRIVATE Threads::Threads)

# LSEC-sec-crypto: DRSH authenticated frames bind direction + sequence
# (replay, reflection and drop are detected). Real drsh_auth / drsh_crypto.
add_host_test(drsh_frame)
target_sources(test_drsh_frame PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_auth.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_crypto.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/spake2plus.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)

# L20: per-peer DRSH lockout state machine + peer-keyed server wiring contract.
add_host_test(drsh_lockout)
target_sources(test_drsh_lockout PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_lockout.cpp"
)
target_link_libraries(test_drsh_lockout PRIVATE Threads::Threads)
add_test(
    NAME drsh_lockout_wiring
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-drsh-lockout-wiring.py"
            "${CMAKE_SOURCE_DIR}/../.."
)

# L20: dedicated kCapAudioCapture capability + policy + contract.
add_host_test(audio_capture_cap)
add_test(
    NAME audio_capture_cap_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-audio-capture-cap-contract.py"
            --repo-root "${CMAKE_SOURCE_DIR}/../.."
)

# L20: SP 800-90B TSC-jitter entropy collector (4 modes + wiring contract).
foreach(_jmode 1 2 3 4 6)
    set(_jtgt "entropy_jitter_l20_m${_jmode}")
    add_executable("test_${_jtgt}"
        test_entropy_jitter_l20.cpp
        "${CMAKE_SOURCE_DIR}/../../kernel/util/random.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/random_jitter.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
    )
    target_compile_definitions("test_${_jtgt}" PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_RANDOM_HOST_JITTER_STUB=1
        L20_JITTER_MODE=${_jmode}
    )
    target_link_libraries("test_${_jtgt}" PRIVATE host_test_helper Threads::Threads)
    add_test(NAME "${_jtgt}" COMMAND "test_${_jtgt}")
endforeach()
add_test(
    NAME jitter_entropy_wiring
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-jitter-entropy-wiring.py"
            --repo-root "${CMAKE_SOURCE_DIR}/../.."
)

# L20 (OD #7): Argon2id 64 MiB default / 16 MiB floor code+doc contract.
add_test(
    NAME kdf_doc_params
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/check-kdf-doc-params.py"
            --repo-root "${CMAKE_SOURCE_DIR}/../.."
)

# LSEC-sec-crypto: the trust-clock call sites (BrowserCertVerify, RevocationNowUnix,
# NtpOnUdp, Settings NTP apply) still use the floored clock helpers.
add_test(
    NAME trust_clock_wiring_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-trust-clock-wiring-contract.py"
)

# LG-fs-watch: rename cookie (B50), dir-notify per-owner quota (S23), fanotify
# permission classes/masks refused (U13).
add_host_test(fs_watch_policy_lg)
target_compile_definitions(test_fs_watch_policy_lg PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_fs_watch_policy_lg PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/fs_watch.cpp")
add_test(
    NAME fs_watch_modify_publishers
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-fs-watch-modify-publishers.py"
)

# LG-net-dns-firewall (B35): e1000 RCTL must carry MPE so solicited-node NS arrives.
add_host_test(e1000_rctl_mpe)

# LG-sec-ipc-env-zip (S17): neural_policy decision-context publish order and
# cross-task weight access; decide/reward/reset/snapshot from four threads
# (race proof under TSan), plus the sequential ring contract.
add_host_test(neural_policy_concurrency)
target_sources(test_neural_policy_concurrency PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/env/neural_policy.cpp")
target_link_libraries(test_neural_policy_concurrency PRIVATE Threads::Threads)
# LG-sec-ipc-env-zip (S18): ZIP writer stores the real CRC-32 and the reader
# rejects a corrupt entry with CrcMismatch (includes kernel/util/zip.cpp).
add_host_test(zip_crc)
target_sources(
    test_zip_crc
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/util/deflate.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)
# L21b DP-25: runaway trap-recursion detector step (trap_recursion.h) counts
# only nested tight descents, per CPU; sequential traps that returned never
# build a run. traps.cpp wiring: tools/test/test-trap-recursion-percpu-contract.py.
add_host_test(trap_tight_descent_dp25)
# L21b PMU frames: the NMI sampler's bounded frame-pointer walk
# (diag::PerfWalkFramePointers, header-inline) never reads outside the proven
# stack range and stops at a non-text return address. The ring / bridge
# attribution is in diag_pmu_bridge_g3; NMI wiring in
# tools/test/test-pmu-nmi-sample-contract.py.
add_host_test(perf_frames_l21b)
# L23 (userland win32 libs): freestanding Win32 DLL sources compiled verbatim
# into C host tests with their int-0x80 wrappers mocked. dinput8: the
# IDirectInputDevice8 / IDirectInput8 vtables are pinned to dinput.h slot order.
# msvcp140: notify_all_at_thread_exit registry (DUETOS_MSVCP140_HOST_FUTEX shim).
# kernel32: waitable-timer completion APC state. advapi32 / advapi32_32: CryptoAPI keys, HMAC, AES-CBC.
if(NOT MSVC)
    foreach(_l23 l23_dinput8_vtbl l23_msvcp140_at_thread_exit l23_wtimer_apc l23_capi_keys l23_capi_keys32)
        add_executable(test_${_l23} test_${_l23}.c)
        target_compile_options(
            test_${_l23}
            PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                    -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                    -Wno-cast-function-type
        )
        target_link_libraries(test_${_l23} PRIVATE Threads::Threads)
        add_test(NAME ${_l23} COMMAND test_${_l23})
    endforeach()
endif()

# L23: Win32 READONLY <-> DuetFS mode bits (kernel/fs/win32_attrs.h + kernel32_fattr.h).
add_host_test(l23_win32_attr_mode)

# L21a: timekeeping (no-clocksource TSC adoption, RTC-measured CLOCK_BOOTTIME).
# Real timekeeper.cpp + clocksource.cpp + realtime.cpp against scripted TSC/RTC
# fakes (l21a_time_fakes.h); timekeeper.cpp uses GCC-style inline asm.
if(NOT MSVC)
    add_host_test(timekeeper_late_tsc_l21a)
    target_compile_definitions(test_timekeeper_late_tsc_l21a PRIVATE DUETOS_HOST_TEST=1)
    add_host_test(timekeeper_boottime_l21a)
    target_compile_definitions(test_timekeeper_boottime_l21a PRIVATE DUETOS_HOST_TEST=1)
    add_host_test(timekeeper_zero_sources_l21a)
    target_compile_definitions(test_timekeeper_zero_sources_l21a PRIVATE DUETOS_HOST_TEST=1)
endif()
# L21a: vDSO vvar page re-anchor after S3 (pure helper in mm/vdso_vvar.h).
add_host_test(vvar_resume_l21a)
target_compile_definitions(test_vvar_resume_l21a PRIVATE DUETOS_HOST_TEST=1)
# L21a: boottime / late-TSC / suspend-wiring contracts (each also self-checks mutants).
add_test(
    NAME linux_boottime_contract_l21a
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-linux-boottime-contract.py"
)
add_test(
    NAME timekeeper_late_tsc_contract_l21a
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-timekeeper-late-tsc-contract.py"
)
add_test(
    NAME s0ix_wake_capture_contract_l21a
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-s0ix-wake-capture-contract.py"
)
# L21a: CMOS RTC alarm driver + shared field/hour encoders (real rtc.cpp on a fake CMOS).
add_host_test(rtc_alarm_l21a)
target_compile_definitions(test_rtc_alarm_l21a PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(test_rtc_alarm_l21a BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/w3u_a5_cmos_shim")
target_sources(test_rtc_alarm_l21a PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/arch/x86_64/rtc.cpp")
# L21a: S0ix wake attribution (decode, armed mask, SCI fixed-event router, state machine).
add_host_test(s0ix_wake_attr_l21a)
target_compile_definitions(test_s0ix_wake_attr_l21a PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_s0ix_wake_attr_l21a PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/power/s0ix_state.cpp")
# L21a: timer_settime(TIMER_ABSTIME) on CLOCK_BOOTTIME subtracts the S3 sleep total
# (syscall_timer.cpp TimerAbsDeadlineToMono, compiled into linux_time_sig_w3ubh).
host_kernel_function(linux_time_sig_w3ubh subsystems/linux/syscall_timer.cpp "u64 TimerAbsDeadlineToMono" bh_timer_abs_deadline)
# L21a: KUSER_SHARED_DATA TickCountQuad / InterruptTime include the S3 sleep
# total (Windows tick count counts sleep; real proc_env.cpp).
add_host_test(win32_kusd_boottime_l21a)
target_sources(test_win32_kusd_boottime_l21a PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/proc_env.cpp")
# L21a: SYS_PERF_COUNTER (GetTickCount*, 32-bit QPC, NtQueryPerformanceCounter)
# includes the S3 sleep total, as Windows does (real DoPerfCounter body).
add_host_test(win32_perf_counter_boottime_l21a)
host_kernel_function(win32_perf_counter_boottime_l21a syscall/time_syscall.cpp "void DoPerfCounter" l21a_do_perf_counter)

# LG-win32-userland-libs: Win32 userland lib bug fixes (triage-E B13, B18, U24,
# U30). Same freestanding-TU-in-a-C-test technique as the w2a_* loop above; the
# source-contract tests read the shipping .c files (LGWIN_*_SRC).
if(NOT MSVC)
    foreach(_lgwin wininet_body winhttp_hdr dnsapi_wtype ucrt32_calloc k32_wpath)
        add_executable(test_lgwin_${_lgwin} test_lgwin_${_lgwin}.c)
        target_compile_options(
            test_lgwin_${_lgwin}
            PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                    -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                    -Wno-cast-function-type
        )
        target_link_libraries(test_lgwin_${_lgwin} PRIVATE Threads::Threads)
        add_test(NAME lgwin_${_lgwin} COMMAND test_lgwin_${_lgwin})
    endforeach()
    target_compile_definitions(
        test_lgwin_ucrt32_calloc
        PRIVATE LGWIN_UCRT32_SRC="${CMAKE_SOURCE_DIR}/../../userland/libs/ucrtbase_32/ucrtbase_32.c"
    )
    target_compile_definitions(
        test_lgwin_k32_wpath
        PRIVATE
            LGWIN_K32_FS_SRC="${CMAKE_SOURCE_DIR}/../../userland/libs/kernel32/kernel32_fs.c"
            LGWIN_K32_IO_SRC="${CMAKE_SOURCE_DIR}/../../userland/libs/kernel32/kernel32_io.c"
    )
endif()

# LG-win32-userland-libs (triage-E B34): PE32 _CxxThrowException raises through
# the SEH chain (duet_cxx_throw32.h) instead of exiting.
add_host_test(lgwin_cxx_throw32)
target_compile_definitions(
    test_lgwin_cxx_throw32
    PRIVATE
        DUETOS_HOST_TEST=1
        LGWIN_VCRT32_SRC="${CMAKE_SOURCE_DIR}/../../userland/libs/vcruntime140_32/vcruntime140_32.c"
)

# LG-win32-userland-libs cycle 2: PE32 copies of B11 (WriteFile EOF append) and
# B13 (wide path narrowing).
add_host_test(lgwin_pe32_residual)
target_compile_definitions(
    test_lgwin_pe32_residual
    PRIVATE LGWIN_K32_32_SRC="${CMAKE_SOURCE_DIR}/../../userland/libs/kernel32_32/kernel32_32.c"
)
# LSEC-sec-boundary: spawned children inherit min(parent frames) and the parent's remaining ticks (pure policy + source contract).
add_host_test(spawn_budget_inherit)
add_test(NAME spawn_budget_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-spawn-budget-contract.py")

# LSEC-sec-boundary: kCapDebug is not a total cap - the debug-access subset rule (pure policy + source contract).
add_host_test(debug_access_policy)
add_test(NAME debug_handle_authority_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-debug-handle-authority-contract.py")

# LSEC-sec-boundary: a ring-3 process needs a foreground right (own active window, kCapInput or a one-shot grant) to take the active window.
add_host_test(win32_foreground_policy)
add_test(NAME win32_foreground_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-win32-foreground-contract.py")

# LSEC-sec-boundary: Linux SysV/POSIX IPC namespaces are per-ResourceDomain (pure three-state access policy + source contract).
add_host_test(linux_ipc_scope)
add_test(NAME linux_ipc_scope_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-linux-ipc-scope-contract.py")
# L19 fix cycle 1 tests: floor store registered on every boot path (fail closed), physical presence not satisfiable over drsh, public DEV key refused in non-lab builds.
add_host_test(local_presence_l19)
add_test(NAME seal_floor_registration_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-seal-floor-registration-contract.py")
add_test(NAME presence_remote_input_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-presence-remote-input-contract.py")

# L06-a11y-i18n-shortcuts: a desktop hotkey chord that an earlier chord in the
# same first-match chain always claims is dead (Ctrl+Alt+T was bound twice).
# The script runs its fixture self-test before the real scan.
add_test(
    NAME hotkey_chord_shadow
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-hotkey-shadow-contract.py"
            "${CMAKE_SOURCE_DIR}/../../kernel/core/boot_tasks.cpp"
)

# L06: the one shortcut reference table (F1 Help + console quick reference).
add_host_test(shortcut_table_l06)

# L06: OSK keys reach the kernel keyboard queue as letter + modifier bits.
add_host_test(osk_reachability_l06)
target_compile_definitions(test_osk_reachability_l06 PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_osk_reachability_l06 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/osk.cpp")

# L06: Help surfaces share one table; screenshot chords are disjoint; the OSK
# has callers outside osk.cpp; locale / accessibility keys are persisted.
add_test(
    NAME a11y_shortcut_wiring_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-a11y-shortcut-wiring-contract.py"
)

# L06: UTF-8 in the 8x8 text path (decoder, shared string walk, catalog
# coverage, truncation boundaries, Settings locale cycle).
add_host_test(font8x8_utf8)
target_compile_definitions(test_font8x8_utf8 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_font8x8_utf8
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/font8x8.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/locale_table.cpp"
)

# L06: the line Files speaks for the selected row, and the speak-once rule
# (kernel/apps/files_a11y.h).
add_host_test(files_a11y_l06)

# L06: chrome fallback fonts (Noto subsets): coverage, face resolution,
# measure / draw agreement and the one-glyph-per-cell draw the 8x8 text path
# uses, against the real font files.
add_host_test(ttf_fallback_l06)
target_sources(test_ttf_fallback_l06 PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf_raster.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/glyph_cache.cpp"
)
target_compile_definitions(test_ttf_fallback_l06 PRIVATE
    DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)

# LG-crypto-kat-ct: HKDF info / PBKDF2 salt have no length cap (BS56), PRF + KDF-SHA256 known-answer vectors (BS57), AES-GCM / RSA / HKDF boot KAT failures fire the kBootSelftestFail verdict probe (US6), RSA PS 7-vs-8 boundary over a real digest (US16). Real hkdf/pbkdf2/prf/aes_gcm/rsa TUs.
add_host_test(crypto_kat_ct_lg)
target_compile_definitions(test_crypto_kat_ct_lg PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_crypto_kat_ct_lg PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/prf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
)

# GHASH: published AES-GCM vectors, 100k blocks against the former bit-by-bit code, and a 5x speed floor over it
# (the floor is not checked under the thread sanitizer).
# Optimised like the kernel, or the ratio would measure the compiler.
add_host_test(ghash_ct)
target_compile_definitions(test_ghash_ct PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(test_ghash_ct PRIVATE $<IF:$<CXX_COMPILER_ID:MSVC>,/O2,-O2>)
target_sources(test_ghash_ct PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
)

# LG-iommu-hardening: iommu=off last-token-wins, REQUIRE fail-closed on rejected DMAR/IVRS, VT-d base map honours SLLPS 1 GiB.
add_host_test(lg_iommu_failclosed)
target_compile_definitions(test_lg_iommu_failclosed PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_lg_iommu_failclosed
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/iommu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd_paging.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/dmar.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/ivrs.cpp"
)
add_test(
    NAME iommu_failclosed_wiring_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-iommu-failclosed-wiring-contract.py"
)
# LG-minidump-panic-write (DP-11, B21): a ring-3 dump write that times out
# with admin.lock busy leaves an orphan instead of quiescing the live disk,
# and only the panic writer's own CPU polls / bypasses the queue locks.
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool NvmePanicWriteOnThisCpu" nvc_panic_write_on_cpu)
host_kernel_function_optional(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool NvmeReclaimOrphan" nvc_reclaim_orphan)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "void NvmePanicWriteBegin" nvc_panic_write_begin)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "void NvmePanicWriteEnd" nvc_panic_write_end)
host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool NvmeIoOrDumpWriteInFlight" nvc_io_or_dump_in_flight)
# LG-minidump-panic-write (DP-12): the last-dump read-back copies under the
# emit claim, self-tests invalidate it, and a busy device is a skip.
add_host_test(minidump_panic_write_lg)
target_compile_definitions(test_minidump_panic_write_lg PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(minidump_panic_write_lg diag/minidump.cpp "bool MinidumpEmitClaim" mdl_emit_claim)
host_kernel_function(minidump_panic_write_lg diag/minidump.cpp "void MinidumpEmitRelease" mdl_emit_release)
host_kernel_function_optional(minidump_panic_write_lg diag/minidump.cpp "bool MinidumpReadClaim" mdl_read_claim)
host_kernel_function(minidump_panic_write_lg diag/minidump.cpp "void PersistToDisk" mdl_persist_to_disk)
host_kernel_function(minidump_panic_write_lg diag/minidump.cpp "void EmitMinidump" mdl_emit_minidump)
host_kernel_function(minidump_panic_write_lg diag/minidump.cpp "void EmitMinidumpFromTrapFrame" mdl_emit_from_trap_frame)
host_kernel_function(minidump_panic_write_lg diag/minidump.cpp "LastMinidumpRead ReadLastMinidump" mdl_read_last)
host_kernel_function(minidump_panic_write_lg diag/minidump.cpp "void MinidumpSelfTest" mdl_self_test)
host_kernel_function(minidump_panic_write_lg diag/minidump.cpp "void DiskPersistSelfTest" mdl_disk_self_test)
# LG-minidump-panic-write (w3s-e4 tail): event-trace and perf ring resets are
# safe against live writers (tickets never reused; reset moves a base).
# Skipped under cl.exe (__atomic builtins in the perf bodies).
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    add_host_test(diag_ring_reset_lg)
    target_compile_definitions(test_diag_ring_reset_lg PRIVATE DUETOS_HOST_TEST=1)
    target_link_libraries(test_diag_ring_reset_lg PRIVATE Threads::Threads)
    host_kernel_function(diag_ring_reset_lg diag/perf_profile.cpp "void PublishSlotFields" lgr_perf_publish_slot)
    host_kernel_function(diag_ring_reset_lg diag/perf_profile.cpp "void CopySlotFields" lgr_perf_copy_slot)
    host_kernel_function(diag_ring_reset_lg diag/perf_profile.cpp "void PerfRecord" lgr_perf_record)
    host_kernel_function(diag_ring_reset_lg diag/perf_profile.cpp "u64 PerfTotalSamples" lgr_perf_total)
    host_kernel_function(diag_ring_reset_lg diag/perf_profile.cpp "u32 PerfLiveCount" lgr_perf_live)
    host_kernel_function(diag_ring_reset_lg diag/perf_profile.cpp "u32 PerfSnapshot" lgr_perf_snapshot)
    host_kernel_function(diag_ring_reset_lg diag/perf_profile.cpp "u32 PerfSnapshotSince" lgr_perf_since)
    host_kernel_function(diag_ring_reset_lg diag/perf_profile.cpp "void PerfReset" lgr_perf_reset)
endif()

# LG-shell-commands: kernel shell command bugs, production functions compiled
# verbatim. cp refuses a source tmpfs would truncate (E-B60); mv onto itself
# keeps the file (E-B25); svc failure paths set $? (E-U22); dfix flush
# reports a failed / offline flush, the detector parser and stats cover every
# FixDetector, and show walks the same 256-record window as list (E-B66,
# E-U33, E-U34). lg_shell_kernel_line pulls one `constexpr ... NAME = ...;`
# line out of a kernel source the same way host_kernel_function pulls a body.
function(lg_shell_kernel_line target source name output)
    set(path "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${source}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${path}")
    file(READ "${path}" contents)
    string(REGEX MATCH "\nconstexpr [A-Za-z0-9_:]+ ${name} = [^;\n]+;" line "${contents}")
    if(line STREQUAL "")
        message(FATAL_ERROR "Cannot find constexpr ${name} in ${path}")
    endif()
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${output}.inc" CONTENT "${line}\n")
    target_include_directories(test_${target} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
endfunction()
add_host_test(lg_shell_commands)
target_compile_definitions(test_lg_shell_commands PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_lg_shell_commands PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
host_kernel_function(lg_shell_commands shell/shell_pathutil.cpp "const char* TmpLeaf" lg_sc_tmp_leaf)
host_kernel_function(lg_shell_commands shell/shell_filesystem.cpp "void CmdCp" lg_sc_cmd_cp)
host_kernel_function(lg_shell_commands shell/shell_filesystem.cpp "void CmdMv" lg_sc_cmd_mv)
host_kernel_function(lg_shell_commands shell/shell_service.cpp "void CmdSvc" lg_sc_cmd_svc)
host_kernel_function(lg_shell_commands diag/fix_journal.cpp "const char* FixDetectorName" lg_sc_fix_detector_name)
lg_shell_kernel_line(lg_shell_commands shell/shell_diag.cpp kSnapshotCap lg_sc_snapshot_cap)
host_kernel_function(lg_shell_commands shell/shell_diag.cpp "bool ParseU32Dec" lg_sc_parse_u32_dec)
host_kernel_function(lg_shell_commands shell/shell_diag.cpp "duetos::diag::FixDetector ParseDetectorName" lg_sc_parse_detector_name)
host_kernel_function(lg_shell_commands shell/shell_diag.cpp "void DoShow" lg_sc_do_show)
host_kernel_function(lg_shell_commands shell/shell_diag.cpp "void DoStats" lg_sc_do_stats)
host_kernel_function(lg_shell_commands shell/shell_diag.cpp "void DoFlush" lg_sc_do_flush)

# LG-shell-commands (E-B61): live-update reload claims a slot only after a
# successful spawn and retires the prior pid only after the new image
# validated. Production functions compiled verbatim against fakes.
add_host_test(lg_shell_live_update_rollback)
host_kernel_function(lg_shell_live_update_rollback shell/shell_live_update.cpp "void CopyName" lg_lu_copy_name)
host_kernel_function(lg_shell_live_update_rollback shell/shell_live_update.cpp "bool NamesEqual" lg_lu_names_equal)
host_kernel_function(lg_shell_live_update_rollback shell/shell_live_update.cpp "const char* Basename" lg_lu_basename)
host_kernel_function(lg_shell_live_update_rollback shell/shell_live_update.cpp "LiveSlot* FindSlot" lg_lu_find_slot)
host_kernel_function(lg_shell_live_update_rollback shell/shell_live_update.cpp "LiveSlot* GetOrAllocSlot" lg_lu_get_or_alloc_slot)
host_kernel_function(lg_shell_live_update_rollback shell/shell_live_update.cpp "void RetirePriorPid" lg_lu_retire_prior_pid)
host_kernel_function(lg_shell_live_update_rollback shell/shell_live_update.cpp "bool ResolveImage" lg_lu_resolve_image)
host_kernel_function(lg_shell_live_update_rollback shell/shell_live_update.cpp "bool LooksLikeElf64" lg_lu_looks_like_elf64)
host_kernel_function(lg_shell_live_update_rollback shell/shell_live_update.cpp "bool LooksLikePe" lg_lu_looks_like_pe)
host_kernel_function(lg_shell_live_update_rollback shell/shell_live_update.cpp "void SubcmdReload" lg_lu_subcmd_reload)

# LG-shell-commands (E-B4, E-U6): loadtest workers own a reference to their
# run, so the bounded cleanup wait never frees memory a worker still uses,
# and a second concurrent cpu/mix run is refused. Includes the real
# shell_loadtest.cpp; workers run on std::threads; cpu.h is shadowed.
add_host_test(lg_shell_loadtest_lifetime)
target_compile_definitions(test_lg_shell_loadtest_lifetime PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(
    test_lg_shell_loadtest_lifetime
    BEFORE
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/lg_shell_loadtest_shim"
)
target_link_libraries(test_lg_shell_loadtest_lifetime PRIVATE Threads::Threads)
if(NOT MSVC)
    target_compile_options(test_lg_shell_loadtest_lifetime PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
# LG-win32-kernel-syscalls (S22): SysJobAssign re-checks kCapDebug live when the
# target is another process (verbatim job_syscall.cpp body against fakes).
add_host_test(lg_job_assign_debug_recheck)
host_kernel_function(lg_job_assign_debug_recheck subsystems/win32/job_syscall.cpp "i64 SysJobAssign" lg_job_assign)
# LG-win32-kernel-syscalls (S31): a failed OutThread copy-out releases the claimed
# foreign-thread row (verbatim spawn_syscall.cpp helper against a real Process).
add_host_test(lg_spawn_thread_out)
host_kernel_function(lg_spawn_thread_out subsystems/win32/spawn_syscall.cpp "bool PublishSpawnThreadOut" lg_publish_spawn_thread_out)
host_kernel_function(lg_spawn_thread_out subsystems/win32/spawn_syscall.cpp "bool PrepareChildStdio" lg_prepare_child_stdio)
host_kernel_function_optional(lg_spawn_thread_out subsystems/win32/spawn_syscall.cpp "u64 ReserveSpawnThreadRow"
                              lg_reserve_spawn_thread_row)
host_kernel_function_optional(lg_spawn_thread_out subsystems/win32/spawn_syscall.cpp "void ReleaseSpawnThreadRow"
                              lg_release_spawn_thread_row)

# NT translator syscall numbers must agree with the generated NT table, and the
# ntdll NtSetInformationThread facade must reach NtDoSetInformationThread.
add_test(
    NAME nt_translate_table_agree
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-nt-translate-table-agree.py"
)

# L07-user-isolation: per-user FAT document path scheme shared by Notes, Calendar and Browser bookmarks
# (kernel/apps/user_scope.h); pins the Notes on-disk names across the refactor.
add_host_test(user_scope)
target_sources(test_user_scope PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp")

# L07-user-isolation: desktop Terminal logout scrub (TerminalResetForLogout wipes grid + scrollback bytes).
# terminal.cpp is #included by the test (it reads the session rings), so it is not listed in target_sources.
add_host_test(terminal_logout_scrub)
target_compile_definitions(test_terminal_logout_scrub PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_terminal_logout_scrub
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ime.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/devpts.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/pty.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/locale_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/screen_reader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/a11y_compositor.cpp"
)

# L07-user-isolation: input provenance. drsh desktop key events and mouse packets are Remote (HandleInputKey /
# HandleInputMouse build them through these helpers); value-initialised events from every other producer are Local.
add_host_test(drsh_input_source)

# L07: desktop input provenance wiring (reader DesktopInputLine sites, Ctrl+Alt+K guard).
add_test(NAME l07_desktop_input_wiring_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-l07-desktop-input-wiring-contract.py")

# L07 fix cycle 4: pointer button state per input line (kernel/drivers/input/pointer_line_guard.h). A Remote (drsh)
# press is never completed by a Local packet; also pins the coalescer's never-fold-across-lines rule.
add_host_test(pointer_line_guard)

# L07 fix cycle 5: an overlay action (Quick Launcher, Aero start menu, Duet start menu) runs on the Remote line when
# Remote input opened or fed the overlay, even when a Local Enter activates it. Lifts the real wrappers and the reader's
# line-binding step.
add_host_test(l07_overlay_line)
target_compile_definitions(test_l07_overlay_line PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(l07_overlay_line drivers/video/quick_launcher.cpp "void SyncLauncherOpenAtomic" l07_ql_sync_open_atomic)
host_kernel_function(l07_overlay_line drivers/video/quick_launcher.cpp "void QuickLauncherOpen" l07_ql_open)
host_kernel_function(l07_overlay_line drivers/video/quick_launcher.cpp "void QuickLauncherOpenPalette" l07_ql_open_palette)
host_kernel_function(l07_overlay_line drivers/video/quick_launcher.cpp "bool QuickLauncherFeedKey" l07_ql_feed_key)
host_kernel_function(l07_overlay_line drivers/video/quick_launcher.cpp "bool QuickLauncherFeedChar" l07_ql_feed_char)
host_kernel_function(l07_overlay_line drivers/video/quick_launcher.cpp "QuickLaunchAction QuickLauncherTakePendingAction" l07_ql_take_pending)
host_kernel_function(l07_overlay_line drivers/video/quick_launcher.cpp "bool QuickLauncherNeedsRemoteLine" l07_ql_needs_remote_line)
host_kernel_function(l07_overlay_line drivers/video/aero_start_menu.cpp "void AeroStartMenuOpen" l07_as_open)
host_kernel_function(l07_overlay_line drivers/video/aero_start_menu.cpp "bool AeroStartMenuIsOpen" l07_as_is_open)
host_kernel_function(l07_overlay_line drivers/video/aero_start_menu.cpp "bool AeroStartMenuFeedKey" l07_as_feed_key)
host_kernel_function(l07_overlay_line drivers/video/aero_start_menu.cpp "bool AeroStartMenuFeedChar" l07_as_feed_char)
host_kernel_function(l07_overlay_line drivers/video/aero_start_menu.cpp "AeroStartAction AeroStartMenuTakePendingAction" l07_as_take_pending)
host_kernel_function(l07_overlay_line drivers/video/aero_start_menu.cpp "bool AeroStartMenuNeedsRemoteLine" l07_as_needs_remote_line)
host_kernel_function(l07_overlay_line drivers/video/duet_start_menu.cpp "void DuetSyncOpen" l07_ds_sync_open)
host_kernel_function(l07_overlay_line drivers/video/duet_start_menu.cpp "void DuetAfterInput" l07_ds_after_input)
host_kernel_function(l07_overlay_line drivers/video/duet_start_menu.cpp "void DuetStartMenuOpen" l07_ds_open)
host_kernel_function(l07_overlay_line drivers/video/duet_start_menu.cpp "bool DuetStartMenuIsOpen" l07_ds_is_open)
host_kernel_function(l07_overlay_line drivers/video/duet_start_menu.cpp "bool DuetStartMenuHandleMouse" l07_ds_handle_mouse)
host_kernel_function(l07_overlay_line drivers/video/duet_start_menu.cpp "bool DuetStartMenuWheel" l07_ds_wheel)
host_kernel_function(l07_overlay_line drivers/video/duet_start_menu.cpp "bool DuetStartMenuFeedKey" l07_ds_feed_key)
host_kernel_function(l07_overlay_line drivers/video/duet_start_menu.cpp "bool DuetStartMenuFeedChar" l07_ds_feed_char)
host_kernel_function(l07_overlay_line drivers/video/duet_start_menu.cpp "QuickLaunchAction DuetStartMenuTakePendingAction" l07_ds_take_pending)
host_kernel_function(l07_overlay_line drivers/video/duet_start_menu.cpp "bool DuetStartMenuNeedsRemoteLine" l07_ds_needs_remote_line)
host_kernel_function(l07_overlay_line core/boot_tasks.cpp "void ExecuteQuickLaunchActionOnItsLine" l07_exec_quick_on_its_line)
host_kernel_function(l07_overlay_line core/boot_tasks.cpp "void ExecuteAeroStartActionOnItsLine" l07_exec_start_on_its_line)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "u32 PanelHeightFor" l07_menu_panel_height_for)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "bool ItemIsActivatable" l07_menu_item_is_activatable)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "i32 PanelAt" l07_menu_panel_at)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "i32 RowInPanel" l07_menu_row_in_panel)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "static u64 HoverSignature" l07_menu_hover_signature)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "void MenuOpen" l07_menu_open)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "void MenuOpenWindow" l07_menu_open_window)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "void MenuOpenSubmenu" l07_menu_open_submenu)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "bool MenuPopSubmenu" l07_menu_pop_submenu)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "u32 MenuStackDepth" l07_menu_stack_depth)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "u32 MenuContext" l07_menu_context)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "u32 MenuWindowIdentity" l07_menu_window_identity)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "void MenuClose" l07_menu_close)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "void MenuSetCancelNotify" l07_menu_set_cancel_notify)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "void MenuCloseAfterPick" l07_menu_close_after_pick)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "bool MenuNeedsRemoteLine" l07_menu_needs_remote_line)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "bool MenuIsOpen" l07_menu_is_open)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "u32 MenuItemAt" l07_menu_item_at)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "bool MenuTrackHoverAt" l07_menu_track_hover_at)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "void MenuSetHover" l07_menu_set_hover)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "void MenuMoveHover" l07_menu_move_hover)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "u32 MenuActivateHover" l07_menu_activate_hover)
host_kernel_function(l07_overlay_line drivers/video/menu.cpp "u32 MenuFeedKey" l07_menu_feed_key)
host_kernel_function(l07_overlay_line core/boot_tasks.cpp "void DispatchBootMenuActionOnItsLine" l07_dispatch_menu_on_its_line)

# L18 (drivers-misc:pci-rescan-unlocked): the PCI device-table seqcount never
# hands a reader a torn record, and the real PciDevice / PciDeviceSnapshot
# return an absent record for a stale index instead of asserting.
add_host_test(pci_rescan_gate)
target_compile_definitions(test_pci_rescan_gate PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_pci_rescan_gate PRIVATE Threads::Threads)
host_kernel_function(pci_rescan_gate drivers/pci/pci.cpp "const Device& PciDevice" pcirg_pci_device)
host_kernel_function_optional(pci_rescan_gate drivers/pci/pci.cpp "bool PciDeviceSnapshot" pcirg_snapshot)
host_kernel_function(pci_rescan_gate drivers/pci/pci.cpp "PciDmaAliasResult PciDmaAlias" pcirg_dma_alias)
# L18 (msix-table-remap-per-route): PciMsixRouteSimple, extracted verbatim,
# reuses one MSI-X table mapping across rebinds; the shared MMIO arena table
# behind mm::MapMmioShared matches only contained ranges.
add_host_test(pci_msix_table_reuse)
target_compile_definitions(test_pci_msix_table_reuse PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(pci_msix_table_reuse drivers/pci/pci.cpp "::duetos::core::Result<MsixTableMap> MapMsixTable" pmtr_map_msix_table)
host_kernel_function(pci_msix_table_reuse drivers/pci/pci.cpp "::duetos::core::Result<MsixRoute> PciMsixRouteSimple" pmtr_route_simple)
add_host_test(mmio_map_cache)
# L18 (drivers-misc:iommu-bridge-alias): the pure requester-id alias resolver,
# and DmaOpsAttach giving a bridge alias id a mirrored domain while refusing
# every shared-requester-id attach (real iommu.cpp, #included, over the host
# VT-d backend and the real SLPT walker).
add_host_test(pci_dma_alias)
add_host_test(iommu_bridge_alias)
target_compile_definitions(test_iommu_bridge_alias PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_iommu_bridge_alias
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd_paging.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/dmar.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/ivrs.cpp"
)
target_link_libraries(test_iommu_bridge_alias PRIVATE Threads::Threads)
# L18 (drivers-misc:amdvi-event-irq): the AMD-Vi event-log IRQ drain is
# serialised against the heartbeat poll (no lost or replayed records), defers
# non-fault events to process context, and disable clears EventIntEn.
add_host_test(amdvi_event_irq)
target_compile_definitions(test_amdvi_event_irq PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_amdvi_event_irq PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp")
# L18 (FL-l18-amd-event-irq-ratelimit, VT-d side): the fault IRQ masks a unit
# that keeps faulting after a burst and VtdFaultPoll unmasks it.
add_host_test(vtd_fault_irq_ratelimit)
target_compile_definitions(test_vtd_fault_irq_ratelimit PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_vtd_fault_irq_ratelimit
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/iommu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd_paging.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/dmar.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/ivrs.cpp"
)
target_link_libraries(test_vtd_fault_irq_ratelimit PRIVATE Threads::Threads)
# L18 (drivers-misc:virtio-scsi-serialisation): VirtioScsiExecute owns the one
# request slot for the whole command; a timed-out command quiesces the adapter
# instead of being republished over; Detach never frees under an in-flight
# command (it reports Busy without sleeping, FL-l18-virtio-scsi-eject-blocks).
# Links the real virtio_scsi.cpp (GNU inline asm and __atomic builtins, so not
# under cl.exe) against a fake transport and real host threads.
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    add_host_test(virtio_scsi_exec)
    target_compile_definitions(test_virtio_scsi_exec PRIVATE DUETOS_HOST_TEST=1)
    target_sources(test_virtio_scsi_exec PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/virtio/virtio_scsi.cpp")
    target_link_libraries(test_virtio_scsi_exec PRIVATE Threads::Threads)
endif()
# L18 (drivers-misc:virtio-console-klog): klog's real EmitTeeLine hands the
# SetLogMirror hook one assembled line per record, and source pins for the
# virtio-console install / drain / uninstall wiring.
add_host_test(klog_mirror)
target_compile_definitions(test_klog_mirror PRIVATE DUETOS_HOST_TEST=1 DUETOS_KERNEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../kernel")
host_kernel_function(klog_mirror log/klog.cpp "void EmitTeeLine" klm_emit_tee_line)
# A text value chosen by a program (a DLL or file name) can neither end its record nor its field, on any sink.
add_host_test(klog_value_text)
target_compile_definitions(test_klog_value_text PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(klog_value_text log/klog.cpp "void EmitTeeLine" kvt_emit_tee_line)
host_kernel_function(klog_value_text log/klog.cpp "template <u64 N> void EmitTeeLine" kvt_emit_tee_line_n)
host_kernel_function(klog_value_text log/klog.cpp "void LogWithString" kvt_log_with_string)
host_kernel_function(klog_value_text log/klog.cpp "void LogAWithString" kvt_log_a_with_string)
# L18 (drivers-misc:virtio-console-klog): the klog mirror FIFO (whole lines or
# counted drops, peek/commit drain, not-ready is not a failure, kill switch)
# under four producer threads and one consumer.
add_host_test(virtio_console_mirror)
target_link_libraries(test_virtio_console_mirror PRIVATE Threads::Threads)
# L18 (drivers-misc:pci-rescan-unlocked): every PCI device-table writer holds
# the cycle mutex, the UI rescan never sleeps, readers go through the seqcount.
add_test(
    NAME pci_cycle_lock_contract
    COMMAND Python3::Interpreter -B "${CMAKE_SOURCE_DIR}/../../tools/test/test-pci-cycle-lock-contract.py"
)
# L18 (ledger-deep-pass:raid-sdhci-unwired, SDHCI): the PCI SD-host glue's
# class / Slot Information / ADMA2 gates, its bounce-only virt_to_phys with the
# shadow ADMA2 table, and the bounce read/write loops over the real sdhci_blk
# transfer path against the synthetic controller and a fake ADMA2 engine.
# GNU __atomic builtins in sdhci_pci.cpp, so not under cl.exe.
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    add_host_test(sdhci_pci)
    target_compile_definitions(test_sdhci_pci PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_sdhci_pci
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci_blk.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci_pci.cpp"
    )
endif()
# Integration fix (L06 x L07): an on-screen keyboard key keeps the desktop
# input line of the pointer that pressed it (and of whoever armed its sticky
# modifiers), so a drsh client's click is queued Remote, never Local.
add_host_test(osk_input_line)
target_compile_definitions(test_osk_input_line PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_osk_input_line PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/osk.cpp")

# L08-exploit-guard (item 2): HID keyboard capture queue for the Security Guard
# consent prompt (drivers/input/hid_console.h) feeding GuardPromptKeys.
add_host_test(hid_console_ring)

# L08-exploit-guard (item 2): the guard consent prompt reads the HID capture queue.
add_test(
    NAME guard_prompt_hid_wiring_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-guard-prompt-hid-wiring.py"
)

# L08-exploit-guard (item 3): CfgTargetTable, GuardCF table extraction, CFG missing-metadata
# verdict and the syscall-entry stack-pivot precheck (security/guard_mitigations.h).
add_host_test(guard_cfg_table)

# L08-exploit-guard (item 3): CFG table publication, thread-start validation and the
# syscall-entry stack-pivot check have production callers.
add_test(
    NAME exploit_guard_cfg_pivot_wiring_contract
    COMMAND Python3::Interpreter
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-exploit-guard-cfg-pivot-wiring.py"
)

# L08-exploit-guard fix cycle 1: Image Guard's hash deny list and allowlist key on the
# whole-file digest (security/guard_image_digest.h): a streamed image's header prefix never
# stands in for the image; deny-list hit through the full digest.
add_host_test(guard_image_digest)

# L08-exploit-guard fix cycle 1: the syscall-path CFG / stack-pivot decisions
# (security/guard_syscall_checks.h): CreateThread real-start validation, user-entry CFG gate,
# pivot bounds (guard region, arena), system-image default policy.
add_host_test(guard_syscall_checks)

# LG-apps-screenshot-calc (E-B8, E-U37): Screenshot index scan over the whole root,
# no delete of a file the capture did not create, byte-exact read-back; real FAT32
# driver, capture helpers cut verbatim from kernel/apps/screenshot.cpp.
add_host_test(lg_apps_screenshot)
target_compile_definitions(test_lg_apps_screenshot PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_lg_apps_screenshot
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
)
target_link_libraries(test_lg_apps_screenshot PRIVATE Threads::Threads)
fuvm_extract_span(lg_apps_screenshot apps/screenshot.cpp "constexpr u64 kScratchBytes = " ";" lg_shot_scratch_bytes)
fuvm_extract_span(lg_apps_screenshot apps/screenshot.cpp "struct ShotFileId\n{" "constexpr u64 kShotLockTicks = 1000;" lg_shot_types)
host_kernel_function(lg_apps_screenshot apps/screenshot.cpp "void FormatShotName" lg_shot_format_name)
host_kernel_function(lg_apps_screenshot apps/screenshot.cpp "bool ParseShotName" lg_shot_parse_name)
host_kernel_function(lg_apps_screenshot apps/screenshot.cpp "ShotIndexStatus NextShotIndex" lg_shot_next_index)
host_kernel_function(lg_apps_screenshot apps/screenshot.cpp "bool ShotAllowIfSame" lg_shot_allow_if_same)
host_kernel_function(lg_apps_screenshot apps/screenshot.cpp "bool CreateShotFile" lg_shot_create_file)
host_kernel_function(lg_apps_screenshot apps/screenshot.cpp "bool StreamRows" lg_shot_stream_rows)
host_kernel_function(lg_apps_screenshot apps/screenshot.cpp "bool ShotFileMatches" lg_shot_file_matches)
# LG-apps-screenshot-calc (E-B40, E-B41): Calculator bitwise/shift re-scale and M+/M- overflow trip ERR;
# IntSqrt is exact up to 2^63-1. Functions cut verbatim from kernel/apps/calculator.cpp.
add_host_test(lg_apps_calc)
host_kernel_function(lg_apps_calc apps/calculator.cpp "bool MulDivTrunc" lg_calc_mul_div)
host_kernel_function(lg_apps_calc apps/calculator.cpp "bool FixedMul" lg_calc_fixed_mul)
host_kernel_function(lg_apps_calc apps/calculator.cpp "bool FixedDiv" lg_calc_fixed_div)
host_kernel_function(lg_apps_calc apps/calculator.cpp "void ApplyPending" lg_calc_apply_pending)
host_kernel_function(lg_apps_calc apps/calculator.cpp "void HandleMemAdd" lg_calc_mem_add)
host_kernel_function(lg_apps_calc apps/calculator.cpp "void HandleMemSub" lg_calc_mem_sub)
host_kernel_function(lg_apps_calc apps/calculator.cpp "i64 IntSqrt" lg_calc_int_sqrt)

# Calculator sums typed key by key: which keys must show which display. The core (parser, arithmetic, formatter,
# handlers) and the key dispatch are cut verbatim from kernel/apps/calculator.cpp.
add_host_test(calculator_keys)
fuvm_extract_span(
    calculator_keys
    apps/calculator.cpp
    "constexpr u32 kDisplayCap = 16;"
    "// Accessible id of the display line"
    calc_keys_core
)
host_kernel_function(calculator_keys apps/calculator.cpp "void DispatchKeyCore" calc_keys_dispatch)
# LG-apps-screenshot-calc (E-B43): Settings digit keys go to the active sub-panel first, Tab cycles panels.
# SettingsFeedChar cut verbatim from kernel/apps/settings.cpp, the Keyboard panel key handler from settings_keyboard.cpp.
add_host_test(lg_apps_settings_keys)
fuvm_extract_span(lg_apps_settings_keys apps/settings.cpp "struct PanelSlot\n{" "constinit Panel g_active_panel = Panel::General;" lg_settings_panel_slots)
host_kernel_function(lg_apps_settings_keys apps/settings.cpp "void SettingsRegisterPanel" lg_settings_register_panel)
host_kernel_function(lg_apps_settings_keys apps/settings.cpp "bool SettingsFeedChar" lg_settings_feed_char)
host_kernel_function(lg_apps_settings_keys apps/settings_keyboard.cpp "bool Key" lg_settings_kbd_key)

# LG-fat32-trust-boundary: S10 Fat32ReadFile re-resolves the slot identity, S14 out-of-band ownership registry,
# S18 GPT entries checked against the usable range and for overlap, US4 privileged fs.read/write size policy.
foreach(_lg_t lg_fat32_read_identity lg_fat32_owned_registry)
    add_host_test(${_lg_t})
    target_compile_definitions(test_${_lg_t} PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
    target_sources(
        test_${_lg_t}
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
    )
    target_link_libraries(test_${_lg_t} PRIVATE Threads::Threads)
endforeach()
if(NOT MSVC)
add_host_test(lg_gpt_entry_trust)
target_compile_definitions(test_lg_gpt_entry_trust PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1)
target_sources(test_lg_gpt_entry_trust PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/block.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/fs/gpt.cpp" "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp")
endif()
add_host_test(lg_priv_fs_limits)
target_sources(test_lg_priv_fs_limits PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/lexer.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/parser.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/value.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/convert.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/coroutine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/date_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/number.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/object.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_double_text.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/builtins.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/promise.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/collections.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/regexp_exec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/interp.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/web/js/engine.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
if(NOT MSVC)
    # Same as the other JS-engine host tests: the engine sources are not -Wconversion clean (GCC).
    target_compile_options(test_lg_priv_fs_limits PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# LG-fs-durability (w3u-bb): the Win32 NTFS sequential write decides its page-cache
# zero note from the size NtfsWriteFile read under the driver lock.
add_test(
    NAME ntfs_write_size_before_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-ntfs-write-size-before-contract.py"
)
# v-cve-fs: the FAT32 mount trace prints names from the disk as untrusted text.
add_test(
    NAME fat32_mount_log_untrusted_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-fat32-mount-log-untrusted-contract.py"
)

# mDNS legacy-unicast replies (RFC 6762 6.7): echo ID + question, cap TTL at 10 s (lane L13a).
add_host_test(net_mdns_legacy)
target_compile_definitions(test_net_mdns_legacy PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_net_mdns_legacy PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/mdns.cpp")

# WireGuard datagram seam (InputDatagram/SendInner/StartHandshake/ServiceTimers) and tunnel helpers (lane L13a).
add_host_test(net_wireguard_seam)
target_sources(
    test_net_wireguard_seam
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/blake2s.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireguard.cpp"
)

# WireGuard UDP worker RX ring (FIFO, wrap, full/oversize drop accounting) (lane L13a).
add_host_test(net_wg_udp_ring)

# Tunnel egress hooks through the real stack: firewall on claimed packets, outer-datagram bypass, fragments
# fail closed, injected packets never write the ARP cache, kernel/socket UDP port ownership (lane L13a).
# Whole-source network stack tests link `duetos_net_parsers_host_rust`, which is defined only in `if(NOT MSVC)`.
if(NOT MSVC)
add_host_test(net_stack_hooks)
target_compile_definitions(test_net_stack_hooks PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(
    test_net_stack_hooks
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
)
target_include_directories(
    test_net_stack_hooks
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_net_stack_hooks
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
)
target_sources(
    test_net_stack_hooks
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_net_stack_hooks duetos_net_parsers_host_rust)
target_link_libraries(
    test_net_stack_hooks
    PRIVATE
        Threads::Threads
        "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)
set_property(
    TARGET test_net_stack_hooks
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
)

# The real WireGuard UDP transport (wireguard_udp.cpp) and the `wg` shell command inside the real stack,
# against a scripted peer (wg_host_rig.h): bind ownership, start/stop, every egress claim site (UDP, ICMP
# request and reply, TCP), inject, generation release, fail-closed hold, admin gate and redaction (lane L13a).
function(duetos_add_wg_rig_test name)
    add_host_test(${name})
    target_compile_definitions(test_${name} PRIVATE DUETOS_HOST_TEST=1 DUETOS_NET_STUBS_EXTERNAL_SCHED=1)
    target_compile_options(
        test_${name}
        PRIVATE
            -Wno-conversion
            -Wno-sign-conversion
            -Wno-unused-variable
            -Wno-unused-parameter
    )
    target_include_directories(
        test_${name}
        BEFORE
        PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
    )
    target_include_directories(
        test_${name}
        PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
    )
    target_sources(
        test_${name}
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/wireguard.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/wireguard_udp.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/blake2s.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
            "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
            "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
    )
    add_dependencies(test_${name} duetos_net_parsers_host_rust)
    target_link_libraries(
        test_${name}
        PRIVATE
            Threads::Threads
            "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
    )
    set_property(
        TARGET test_${name}
        APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}"
    )
    set_tests_properties(${name} PROPERTIES TIMEOUT 120)
endfunction()
duetos_add_wg_rig_test(net_wg_udp_transport)
duetos_add_wg_rig_test(shell_wg)
target_sources(test_shell_wg PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_wireguard.cpp")

# System name resolver (lane L13a + L13b-quic-caller): stack route hook, mDNS one-shot querier,
# mDNS responder service, DoH policy over a scripted TLS layer, real RFC 9250 DoQ over real UDP/
# QUIC/TLS-1.3/X.509, and the `resolver` shell command, on the real stack. Links the combined
# DUETOS_NET_SECURITY_HOST_STATICLIB (duetos_net_parsers + duetos_tls with one panic handler).
add_host_test(net_resolver_stack)
target_compile_definitions(test_net_resolver_stack PRIVATE DUETOS_HOST_TEST=1 DUETOS_NET_STUBS_EXTERNAL_SCHED=1)
target_compile_options(
    test_net_resolver_stack
    PRIVATE
        -Wno-conversion
        -Wno-sign-conversion
        -Wno-unused-variable
        -Wno-unused-parameter
        -Wno-comment
)
target_include_directories(
    test_net_resolver_stack
    BEFORE
    PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
)
target_include_directories(
    test_net_resolver_stack
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_rust/include"
)
target_sources(
    test_net_resolver_stack
    PRIVATE
        $<TARGET_OBJECTS:tls_revocation_kernel_objs>
        "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireguard.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireguard_udp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/name_resolver.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/name_resolver_kernel.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/mdns.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/mdns_service.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/doh.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/doq.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/quic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/tls13.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/x509_verify.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_resolver.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/blake2s.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
        "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
)
add_dependencies(test_net_resolver_stack duetos_net_security_host_rust)
target_link_libraries(
    test_net_resolver_stack
    PRIVATE
        Threads::Threads
        "${DUETOS_NET_SECURITY_HOST_STATICLIB}"
)
set_property(
    TARGET test_net_resolver_stack
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_SECURITY_HOST_STATICLIB}"
)
set_tests_properties(net_resolver_stack PROPERTIES TIMEOUT 120)
endif()
# Source contract: every lookup reaches the resolver front end, and the mDNS listener stays opt-in.
add_test(
    NAME resolver_wiring_contract
    COMMAND bash "${CMAKE_SOURCE_DIR}/../../tools/test/check-resolver-wiring.sh" "${CMAKE_SOURCE_DIR}/../.."
)

# RDP TCP listener (lane L13a): pure connection layer + service over the real socket layer
# (loopback TCP), against a real RdpServerSession. The test supplies the loopback pipes.
if(NOT MSVC)
duetos_add_wg_rig_test(net_rdp_listener)
target_compile_definitions(test_net_rdp_listener PRIVATE DUETOS_NET_STUBS_EXTERNAL_PIPES=1)
target_sources(
    test_net_rdp_listener
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/rdp_listener.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/rdp_listener_service.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/rdp_proto.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/rdp_server.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/session_switch.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_index.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/pkg_manager.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
)
endif()

# LG-input-keyboard (triage-C B42): an ErrorRollOver boot report yields no key
# events and does not replace the last trusted report. Real hid_keyboard.cpp
# plus the verbatim xHCI keyboard report router.
add_host_test(lg_hid_rollover)
target_compile_definitions(test_lg_hid_rollover PRIVATE DUETOS_HOST_TEST=1 DUETOS_HOSTED_TEST=1)
target_sources(test_lg_hid_rollover PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp")
host_kernel_function(lg_hid_rollover drivers/usb/xhci_input.cpp "void HidKeyboardReportInject" lg_hid_report_inject)

# LG-input-keyboard (triage-C B43): the PS/2 decoders track each physical
# modifier key, so releasing one Shift / Ctrl / Alt / Meta while the other
# is held keeps the modifier. Verbatim ps2kbd.cpp decoders against a
# scripted scan-code source.
add_host_test(lg_ps2_modifiers)
if(NOT MSVC)
    target_compile_options(test_lg_ps2_modifiers PRIVATE -Wno-unused-const-variable -Wno-unused-variable -Wno-unused-function)
endif()
fuvm_extract_span(lg_ps2_modifiers drivers/input/ps2kbd.cpp "constexpr u8 kScanExtendedPrefix = 0xE0;" "constexpr u8 kScanCapsLock = 0x3A;" lg_ps2_scan_consts_a)
fuvm_extract_span(lg_ps2_modifiers drivers/input/ps2kbd.cpp "constexpr u8 kScanLCtrl = 0x1D;" "constexpr u8 kScanExtMetaRight = 0x5C;" lg_ps2_scan_consts_b)
fuvm_extract_span(lg_ps2_modifiers drivers/input/ps2kbd.cpp "constexpr u64 kRingSize = 64;" "constinit u64 g_ring_tail = 0; // read cursor (task)" lg_ps2_ring)
fuvm_extract_span(lg_ps2_modifiers drivers/input/ps2kbd.cpp "constinit sync::SpinLock g_ring_pop_lock{};" "    return !g_ring_captured && __atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE) != g_ring_tail;\n}" lg_ps2_ring_pop)
fuvm_extract_span(lg_ps2_modifiers drivers/input/ps2kbd.cpp "// g_held_keys under its lock." "    return g_held_keys.ReleaseAny();\n}" lg_ps2_held)
host_kernel_function(lg_ps2_modifiers drivers/input/ps2kbd.cpp "u8 CurrentModifiers" lg_ps2_current_modifiers)
host_kernel_function(lg_ps2_modifiers drivers/input/ps2kbd.cpp "u8 DeleteModifiers" lg_ps2_delete_modifiers)
host_kernel_function(lg_ps2_modifiers drivers/input/ps2kbd.cpp "u16 TranslateExtendedScan" lg_ps2_translate_ext)
host_kernel_function(lg_ps2_modifiers drivers/input/ps2kbd.cpp "u16 TranslateFKey" lg_ps2_translate_fkey)
host_kernel_function(lg_ps2_modifiers drivers/input/ps2kbd.cpp "char Ps2KeyboardReadChar" lg_ps2_read_char)
host_kernel_function(lg_ps2_modifiers drivers/input/ps2kbd.cpp "char DecodeAtPrompt" lg_ps2_decode_at_prompt)
host_kernel_function(lg_ps2_modifiers drivers/input/ps2kbd.cpp "char Ps2KeyboardTryReadChar" lg_ps2_try_read_char)
fuvm_extract_span(lg_ps2_modifiers drivers/input/ps2kbd.cpp "constexpr u32 kAheadSize = 128;" "constinit u32 g_ahead_count = 0;" lg_ps2_ahead)
host_kernel_function(lg_ps2_modifiers drivers/input/ps2kbd.cpp "KeyEvent ReadKeyRings" lg_ps2_read_key_rings)
host_kernel_function(lg_ps2_modifiers drivers/input/ps2kbd.cpp "KeyEvent Ps2KeyboardReadEvent" lg_ps2_read_event)

# LG-input-keyboard (triage-E B3): feeder edits of the shell's live line are
# serialised by g_input_lock, so a backspace racing a backspace or a line drop
# cannot take g_len below zero. Verbatim shell.cpp feeders on real threads.
add_host_test(lg_shell_input_lock)
target_compile_definitions(test_lg_shell_input_lock PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_lg_shell_input_lock PRIVATE Threads::Threads)
if(NOT MSVC)
    target_compile_options(test_lg_shell_input_lock PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
host_kernel_function(lg_shell_input_lock shell/shell.cpp "void ShellFeedChar" lg_sil_feed_char)
host_kernel_function(lg_shell_input_lock shell/shell.cpp "void ShellBackspace" lg_sil_backspace)
host_kernel_function(lg_shell_input_lock shell/shell.cpp "void ShellInterruptLine" lg_sil_interrupt_line)

# LG-input-keyboard (RBAC v1 Secure Attention Key): the key filter and the
# secure screen's key policy (pure headers).
add_host_test(lg_secure_attention)

# LG-input-keyboard (RBAC v1 Secure Attention Key): Ctrl+Alt+Del during an
# elevation prompt moves it onto the kernel's full-screen secure screen and
# restarts the entry. Verbatim broker.cpp prompt code against test doubles.
add_host_test(lg_broker_sak_prompt)
target_compile_definitions(test_lg_broker_sak_prompt PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_lg_broker_sak_prompt PRIVATE -Wno-unused-function -Wno-unused-const-variable)
endif()
lg_shell_kernel_line(lg_broker_sak_prompt security/broker.cpp kPwBufSize lg_bsp_pw_buf_size)
fuvm_extract_span(lg_broker_sak_prompt security/broker.cpp "struct GuiPromptView" "bool secure = false;\n};" lg_bsp_gui_prompt_view)
host_kernel_function(lg_broker_sak_prompt security/broker.cpp "void PaintGuiPrompt" lg_bsp_paint_gui_prompt)
host_kernel_function(lg_broker_sak_prompt security/broker.cpp "void PaintGuiPromptThunk" lg_bsp_paint_gui_prompt_thunk)
fuvm_extract_span(lg_broker_sak_prompt security/broker.cpp "enum class PromptRequest : u8" "return PromptRequest::Ended;\n}" lg_bsp_prompt_request)
host_kernel_function(lg_broker_sak_prompt security/broker.cpp "bool PromptYieldsToGate" lg_bsp_prompt_yields_to_gate)
host_kernel_function(lg_broker_sak_prompt security/broker.cpp "bool DefaultPromptGui" lg_bsp_default_prompt_gui)
host_kernel_function(lg_broker_sak_prompt security/broker.cpp "bool DefaultPromptCli" lg_bsp_default_prompt_cli)
fuvm_extract_span(lg_broker_sak_prompt security/broker.cpp "enum class PromptResult : u8" "};" lg_bsp_prompt_result)
host_kernel_function(lg_broker_sak_prompt security/broker.cpp "PromptResult RunPrompt" lg_bsp_run_prompt)
host_kernel_function_optional(lg_broker_sak_prompt security/secure_attention.cpp "void TextConsolePaint" lg_bsp_text_paint)
# sv4-2: no prompt under the sign-in gate, and a gate that comes up ends one.
fuvm_extract_span(lg_broker_sak_prompt security/broker.cpp "constexpr u32 kDeferredReasonMax" "DeferredSlot g_deferred{};" lg_bsp_deferred)
host_kernel_function(lg_broker_sak_prompt security/broker.cpp "void StrCopyBounded" lg_bsp_str_copy)
host_kernel_function(lg_broker_sak_prompt security/broker.cpp "bool BrokerKbdReaderPumpDeferred" lg_bsp_pump)
fuvm_extract_span(lg_broker_sak_prompt core/boot_tasks.cpp
    "        if (duetos::security::BrokerKbdReaderPumpDeferred())" "            continue;\n        }" lg_bsp_reader_pump)

# LG-input-keyboard (RBAC v1 Secure Attention Key, review fix): the on-screen
# keyboard is pointer-driven (the mouse queue has no provenance), so its
# Ctrl+Alt+Del must not become the Secure Attention Key. Real OSK state
# machine into the verbatim kernel sink, then through the real SakFilter.
add_host_test(lg_osk_sak)
target_compile_definitions(test_lg_osk_sak PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_lg_osk_sak PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/osk.cpp")
host_kernel_function(lg_osk_sak drivers/video/osk.cpp "void DefaultKernelOskSink" lg_osk_default_sink)
add_test(NAME sak_osk_provenance_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-sak-osk-provenance-contract.py")

# LG-input-keyboard (RBAC v1 Secure Attention Key, review fix): a USB or
# Bluetooth keyboard raises the Secure Attention Key. HID usages 0x4C (Delete
# Forward) and 0x63 (Keypad Del) through the real hid_keyboard.cpp and the
# verbatim xHCI HidKeyboardReportInject (boot and NKRO reports), then the
# real SakFilter: exactly one kKeySecureAttention, release swallowed.
add_host_test(lg_hid_sak)
target_compile_definitions(test_lg_hid_sak PRIVATE DUETOS_HOST_TEST=1 DUETOS_HOSTED_TEST=1)
target_sources(test_lg_hid_sak PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp")
host_kernel_function(lg_hid_sak drivers/usb/xhci_input.cpp "void HidKeyboardReportInject" lg_hid_sak_report_inject)

# LG-input-keyboard (RBAC v1 Secure Attention Key, review fix): a flood of
# injected key events cannot hold off the PS/2 keyboard's Ctrl+Alt+Del.
# Verbatim ps2kbd.cpp rings, KeyboardInjectEvent, Ps2KeyboardRead and
# Ps2KeyboardReadEvent: a full, constantly refilled inject ring plus a pending
# PS/2 chord, and the key is read within one injected event per PS/2 byte.
add_host_test(lg_ps2_inject_fairness)
if(NOT MSVC)
    target_compile_options(test_lg_ps2_inject_fairness PRIVATE -Wno-unused-const-variable -Wno-unused-variable -Wno-unused-function)
endif()
fuvm_extract_span(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "constexpr u8 kScanExtendedPrefix = 0xE0;" "constexpr u8 kScanCapsLock = 0x3A;" lg_fair_scan_consts_a)
fuvm_extract_span(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "constexpr u8 kScanLCtrl = 0x1D;" "constexpr u8 kScanExtMetaRight = 0x5C;" lg_fair_scan_consts_b)
fuvm_extract_span(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "constexpr u64 kRingSize = 64;" "constinit u64 g_ring_tail = 0; // read cursor (task)" lg_fair_scan_ring)
fuvm_extract_span(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "constinit sync::SpinLock g_ring_pop_lock{};" "    return !g_ring_captured && __atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE) != g_ring_tail;\n}" lg_fair_ring_pop)
fuvm_extract_span(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "// g_held_keys under its lock." "    return g_held_keys.ReleaseAny();\n}" lg_fair_held)
fuvm_extract_span(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "constexpr u64 kInjectRingSize = 32;" "    ++g_inject_tail;\n    return true;\n}" lg_fair_inject_ring)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "u8 Ps2KeyboardRead" lg_fair_ps2_read)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "void WakeReader" lg_fair_wake_reader)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "u8 CurrentModifiers" lg_fair_current_modifiers)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "u8 DeleteModifiers" lg_fair_delete_modifiers)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "u16 TranslateExtendedScan" lg_fair_translate_ext)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "u16 TranslateFKey" lg_fair_translate_fkey)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "u8 TryReadScanCode" lg_fair_try_read_scan)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "KeyEvent ReadKeyRings" lg_fair_read_key_rings)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "KeyEvent Ps2KeyboardReadEvent" lg_fair_read_event)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "void KeyboardInjectEvent" lg_fair_inject_event)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "void KeyboardWakeReaderAfter" lg_fair_wake_after)
host_kernel_function(lg_ps2_inject_fairness drivers/input/ps2kbd.cpp "void KeyboardUnreadEvent" lg_fair_unread_event)

# The keyboard reader against producers on other CPUs: an event that comes
# between its look at the rings and its sleep, and the rings' cursors.
add_host_test(ps2_reader_wakeup)
add_test(NAME ps2_reader_wakeup_threads COMMAND test_ps2_reader_wakeup threads)
set_tests_properties(ps2_reader_wakeup_threads PROPERTIES TIMEOUT 120)
target_link_libraries(test_ps2_reader_wakeup PRIVATE Threads::Threads)
if(NOT MSVC)
    target_compile_options(test_ps2_reader_wakeup PRIVATE -Wno-unused-const-variable -Wno-unused-variable -Wno-unused-function)
endif()
fuvm_extract_span(ps2_reader_wakeup drivers/input/ps2kbd.cpp "constexpr u8 kScanExtendedPrefix = 0xE0;" "constexpr u8 kScanCapsLock = 0x3A;" ps2_wake_scan_consts)
fuvm_extract_span(ps2_reader_wakeup drivers/input/ps2kbd.cpp "constexpr u16 kDataPort = 0x60;" "constexpr u16 kStatusPort = 0x64;" ps2_wake_ports)
fuvm_extract_span(ps2_reader_wakeup drivers/input/ps2kbd.cpp "constexpr u8 kStatusOutputFull = 1U << 0;" "constexpr u8 kStatusMouseData = 1U << 5;" ps2_wake_status)
fuvm_extract_span(ps2_reader_wakeup drivers/input/ps2kbd.cpp "constexpr u64 kRingSize = 64;" "constinit u64 g_ring_tail = 0; // read cursor (task)" ps2_wake_ring)
fuvm_extract_span(ps2_reader_wakeup drivers/input/ps2kbd.cpp "constinit sync::SpinLock g_ring_pop_lock{};" "    return !g_ring_captured && __atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE) != g_ring_tail;\n}" ps2_wake_ring_pop)
host_kernel_function(ps2_reader_wakeup drivers/input/ps2kbd.cpp "void WakeReader" ps2_wake_wake_reader)
fuvm_extract_span(ps2_reader_wakeup drivers/input/ps2kbd.cpp "constinit util::SatU64 g_irqs_seen = 0;" "constinit util::SatU64 g_bytes_dropped = 0;" ps2_wake_stats)
fuvm_extract_span(ps2_reader_wakeup drivers/input/ps2kbd.cpp "constinit bool g_command_waiting = false;" "constexpr u8 kKbdResend = 0xFE;" ps2_wake_command_state)
fuvm_extract_span(ps2_reader_wakeup drivers/input/ps2kbd.cpp "constexpr u64 kInjectRingSize = 32;" "    ++g_inject_tail;\n    return true;\n}" ps2_wake_inject)
host_kernel_function(ps2_reader_wakeup drivers/input/ps2kbd.cpp "void IrqHandler" ps2_wake_irq_handler)
host_kernel_function(ps2_reader_wakeup drivers/input/ps2kbd.cpp "void KeyboardInjectEvent" ps2_wake_inject_event)
host_kernel_function(ps2_reader_wakeup drivers/input/ps2kbd.cpp "u8 Ps2KeyboardRead" ps2_wake_read)
host_kernel_function(ps2_reader_wakeup drivers/input/ps2kbd.cpp "::duetos::core::Result<void> Ps2KeyboardShutdown" ps2_wake_shutdown)

# rdbs: the runtime checker's boot-sector baseline/scan skip RAM-backed block
# devices (the exFAT self-test disk "ramexfat" keeps its FAT at LBA 1); a real
# whole disk is still baselined, guarded and reported. CaptureMissingDiskBaselines
# and CheckBootSectors are compiled verbatim from diag/runtime_checker.cpp
# against the real block.cpp.
add_host_test(runtime_checker_ram_bootsector)
target_compile_definitions(test_runtime_checker_ram_bootsector PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1)
target_sources(test_runtime_checker_ram_bootsector PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/block.cpp"
    host_stub_dma_device.cpp
)
host_kernel_function(runtime_checker_ram_bootsector diag/runtime_checker.cpp "u64 HashSector" rdbs_hash_sector)
host_kernel_function(runtime_checker_ram_bootsector diag/runtime_checker.cpp "void CaptureMissingDiskBaselines" rdbs_capture_missing_disk_baselines)
host_kernel_function(runtime_checker_ram_bootsector diag/runtime_checker.cpp "void RebaselineInstallGrantSectorsLocked" rdbs_rebaseline_install_grant_sectors_locked)
host_kernel_function(runtime_checker_ram_bootsector diag/runtime_checker.cpp "bool CheckBootSectors" rdbs_check_boot_sectors)

# FL-bootsector-slot-reuse-followup: deterministic pre/post-metadata generation
# re-check in CaptureMissingDiskBaselines + 4096B g_attack_scratch / 512B target
# selection in attack_sim.cpp (verbatim extracted functions).
add_host_test(diag_bootsector_followup)
target_compile_definitions(test_diag_bootsector_followup PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(diag_bootsector_followup diag/runtime_checker.cpp "u64 HashSector" dbf_hash_sector)
host_kernel_function(diag_bootsector_followup diag/runtime_checker.cpp "void CaptureMissingDiskBaselines" dbf_capture_missing_disk_baselines)
fuvm_extract_span(
    diag_bootsector_followup
    security/attack_sim.cpp
    "alignas(16) constinit u8 g_attack_scratch["
    "] = {};"
    dbf_attack_scratch
)
fuvm_extract_span(
    diag_bootsector_followup
    security/attack_sim.cpp
    "constinit u32 g_boot_dev = 0xFFFFFFFFu;"
    "    if (saved_mode == drivers::storage::WriteGuardMode::Deny)\n        drivers::storage::BlockWriteGuardSetMode(drivers::storage::WriteGuardMode::Deny);\n}"
    dbf_attack_bootsector_block
)

# FL-aarch64-virtio-followups: verbatim OnVirtioIrq pre-ack used->idx snapshot,
# non-coherent UsedElem post-barrier invalidation order, and BlkBatch post-timeout
# ring poisoning (uses GCC/Clang __atomic_* builtins, so keep under NOT MSVC).
if(NOT MSVC)
add_host_test(aarch64_virtio_followup)
target_compile_definitions(test_aarch64_virtio_followup PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(aarch64_virtio_followup arch/aarch64/hw/virtio.cpp "void OnVirtioIrq" a64v_on_virtio_irq)
host_kernel_function(aarch64_virtio_followup arch/aarch64/hw/virtio.cpp "u16 UsedIdx" a64v_used_idx)
host_kernel_function(aarch64_virtio_followup arch/aarch64/hw/virtio.cpp "VirtqUsedElem UsedElem" a64v_used_elem)
host_kernel_function(aarch64_virtio_followup arch/aarch64/hw/virtio.cpp "bool WaitUsed" a64v_wait_used)
host_kernel_function(aarch64_virtio_followup arch/aarch64/hw/virtio.cpp "bool BlkBatchIrqObserved" a64v_blk_batch_irq_observed)
host_kernel_function(aarch64_virtio_followup arch/aarch64/hw/virtio.cpp "BlkBatchStats BlkBatch" a64v_blk_batch)
host_kernel_function(aarch64_virtio_followup arch/aarch64/hw/virtio.cpp "u8 BlkRequest" a64v_blk_request)
endif()

# PR #503 workpool UBSan regression: TryPushToLane/TryPopFromLane hold lane.lock across
# p->inner count_total updates so a woken worker cannot underflow count_total (0 -> UINT64_MAX).
# Production workpool.cpp uses GCC/Clang __atomic_fetch_add, so keep this target under NOT MSVC.
if(NOT MSVC)
add_host_test(workpool_ubsan)
target_compile_definitions(test_workpool_ubsan PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_workpool_ubsan
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/sched/workpool.cpp"
)
target_link_libraries(test_workpool_ubsan PRIVATE Threads::Threads)
if(DUETOS_HOST_TESTS_SANITIZERS AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(
        test_workpool_ubsan
        PRIVATE
            -fsanitize=unsigned-integer-overflow
            -fno-sanitize-recover=unsigned-integer-overflow
    )
    target_link_options(
        test_workpool_ubsan
        PRIVATE
            -fsanitize=unsigned-integer-overflow
    )
endif()
set_tests_properties(workpool_ubsan PROPERTIES TIMEOUT 60)
endif()

# LG-clr-diagnostic: a managed (.NET) PE (non-empty COM descriptor, directory 14) is refused by name
# (PeStatus::ManagedClrImage) via the real ClassifyPeDataDirs from loader/pe_loader.cpp.
add_host_test(pe_clr_diagnostic)
host_kernel_function(pe_clr_diagnostic loader/pe_loader.cpp "PeStatus ClassifyPeDataDirs" classify_pe_data_dirs)
# The call sites that make it user-visible: PeValidate / PeStreamValidate opt in, PeStatusName names it,
# and the spawn reject block prints the CLR line; every other ParseHeaders caller stays native.
add_test(
    NAME pe_clr_diagnostic_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-pe-clr-diagnostic-contract.py"
)
add_test(
    NAME pe_status_enum_bijection_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-pe-status-enum-bijection-contract.py"
)

# LG-x86-entry-cet: SYSCALL is a Linux-ABI-only gate (syscall_msr.cpp, U17),
# only vector 0x80 may carry a DPL=3 IDT gate (0x2E stays DPL0, U21), and the
# ring-0 entries open with ENDBR64 (CET landing pads).
add_host_test(x86_entry_gates)
target_compile_definitions(test_x86_entry_gates PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
# LG-x86-entry-cet (U17): Win32 DLLs and native userland never issue
# syscall/sysenter (SYSCALL is the Linux-ABI gate; they use int 0x80).
add_test(
    NAME win32_dll_no_syscall_instr_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-win32-dll-no-syscall-instr-contract.py"
)

# LG-web-dom-css: event dispatch (BS38/BS49/BS50), timers/listeners with
# bound or builtin callbacks (US9/US10), <template>.content (US11), UTF-16
# string compare (BS53) and the page-wide CSS match budget (S12).
add_host_test(web_lg_dom_css)
target_sources(
    test_web_lg_dom_css
    PRIVATE
        ${DUETOS_HOST_WEB_ENGINE_NOSELFTEST_SOURCES}
)
if(NOT MSVC)
    target_compile_options(test_web_lg_dom_css PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# L17-gpu-display: Vulkan ICD fence-wait core (kernel/subsystems/graphics/
# vk_fence_wait.h): poll/yield loop with timeout and wait-any, per-syscall
# slice budget, SYS_VK_CALL WaitForFences r10 decode and return codes, plus
# direct execution of the verbatim ring-3 vkWaitForFences thunk extracted from
# userland/libs/vulkan_1/vulkan_1.c against a recording vk_syscall5 stub.
set(VK_WAIT_THUNK_INC "${CMAKE_BINARY_DIR}/gen_vk_wait_thunk.inc")
execute_process(
    COMMAND "${Python3_EXECUTABLE}" -c
            "import re, pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding='utf-8')
defs = re.findall(r'^#define\\s+DUET_VK_WAIT_\\w+\\s+.+$', src, re.M)
ops = []
for name in ('VkOp_GetDeviceQueue', 'VkOp_WaitForFences', 'VkOp_GetFenceStatus', 'VkOp_QueueSubmitWithFence'):
    m_op = re.search(rf'^\\s*({name}\\s*=\\s*[^,]+),', src, re.M)
    assert m_op, f'missing {name} in vulkan_1.c'
    ops.append(m_op.group(1))
def extract_fn(sig_re):
    m = re.search(sig_re, src)
    assert m, f'missing {sig_re} in vulkan_1.c'
    start = m.start()
    brace = src.index('{', m.end())
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == '{': depth += 1
        elif src[i] == '}':
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise AssertionError('unterminated function')
assert defs, 'failed to extract DUET_VK_WAIT_* from vulkan_1.c'
out = (
    '\\n'.join(defs)
    + '\\nenum { ' + ', '.join(ops) + ' };\\n'
    + extract_fn(r'\\bVkResult\\s+vkWaitForFences\\s*\\(') + '\\n'
    + extract_fn(r'\\bVkResult\\s+vkAcquireNextImageKHR\\s*\\(') + '\\n'
)
pathlib.Path(sys.argv[2]).write_text(out, encoding='utf-8')"
            "${CMAKE_SOURCE_DIR}/../../userland/libs/vulkan_1/vulkan_1.c"
            "${VK_WAIT_THUNK_INC}"
    RESULT_VARIABLE VK_WAIT_THUNK_RC
)
if(NOT VK_WAIT_THUNK_RC EQUAL 0)
    message(FATAL_ERROR "Failed to extract vkWaitForFences from vulkan_1.c")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/../../userland/libs/vulkan_1/vulkan_1.c")
add_host_test(vk_fence_wait)
target_include_directories(test_vk_fence_wait PRIVATE "${CMAKE_BINARY_DIR}")
# L17-gpu-display: the kernel and vulkan-1.dll copies of the WaitForFences ABI
# agree, and the thunk maps a timeout to VK_TIMEOUT and re-issues slices.
add_test(
    NAME vk_wait_fences_abi_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-vk-wait-fences-abi.py"
            --root "${CMAKE_SOURCE_DIR}/../.."
)

# L17-gpu-display: drivers/gpu domain ownership word
# (kernel/drivers/gpu/gpu_domain_lock.h): recursion, the non-recursive panic
# acquire, the bounded wait, and a restart thread vs flush threads on the
# real core (also under TSan).
add_host_test(gpu_domain_lock)
target_link_libraries(test_gpu_domain_lock PRIVATE Threads::Threads)
# L17-gpu-display: the tests below link TUs that now take the drivers/gpu
# domain lock (virtio_gpu.cpp, gpu.cpp, modeset.cpp); gpu_domain.cpp is its
# one instance (host branch: thread tokens, steady clock).
foreach(_l17_domain_user IN ITEMS
        virtio_gpu_scanout_lifetime
        virtio_gpu_second_function
        display_power_veto
        gpu_safety_wave23
        amd_ip_pm4_sdma_wave24
        amd_pm4_sdma_live_wave25
        intel_guc_modeset_live_wave25)
    target_sources(
        test_${_l17_domain_user}
        PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/gpu_domain.cpp"
    )
    target_link_libraries(test_${_l17_domain_user} PRIVATE Threads::Threads)
endforeach()

# L17-gpu-display: virtio-gpu multi-head -> display-connector topology
# bridge. Real virtio_gpu_heads.cpp + display_connector.cpp + modeset.cpp
# against a fake virtio-gpu device (num_scanouts, enabled bits, display
# event, GET_EDID, mirror SET_SCANOUT).
add_host_test(virtio_gpu_heads)
target_compile_definitions(test_virtio_gpu_heads PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_virtio_gpu_heads
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/virtio_gpu_heads.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/display_connector.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/modeset.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/gpu_domain.cpp"
)
target_link_libraries(test_virtio_gpu_heads PRIVATE Threads::Threads)

# L17-gpu-display: FaultDomain + Module lifecycle contracts (stop precedence
# over pending watchdog restart, init-Busy requeue, and seqlock-synchronized
# lifecycle status snapshots + ModuleRestart probe capture under concurrency).
# Uses GCC/Clang __atomic_* builtins in fault_domain.cpp / module.cpp.
if(NOT MSVC)
    add_host_test(fault_domain_lifecycle)
    target_compile_definitions(test_fault_domain_lifecycle PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_fault_domain_lifecycle
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/security/fault_domain.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/security/module.cpp"
    )
    target_link_libraries(test_fault_domain_lifecycle PRIVATE Threads::Threads)
endif()

# L10 (stat-no-timestamps): the real fs/file_times.cpp overlay driven through
# linux_stat_times.h (FILETIME/timespec, utimensat request rules, root-scoped
# case-sensitive keys, write/create/rename/forget, the 256-row cap) and the
# verbatim Stat144ToStatx (statx now carries the stat times).
# Uses GCC/Clang __attribute__((packed)) and kernel atomic headers.
if(NOT MSVC)
    add_host_test(linux_stat_times_l10)
    target_compile_definitions(test_linux_stat_times_l10 PRIVATE DUETOS_HOST_TEST=1)
    target_sources(test_linux_stat_times_l10 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/file_times.cpp")
    host_kernel_function(linux_stat_times_l10 subsystems/linux/extra_syscalls.cpp "void Stat144ToStatx" l10_stat144_to_statx)
    host_kernel_function(linux_stat_times_l10 subsystems/linux/syscall_file.cpp "void PutStatU64" l10_put_stat_u64)
    host_kernel_function(linux_stat_times_l10 subsystems/linux/syscall_file.cpp "void PutStatU32" l10_put_stat_u32)
    host_kernel_function(linux_stat_times_l10 subsystems/linux/syscall_file.cpp "void FillStatRaw" l10_fill_stat_raw)
    host_kernel_function(linux_stat_times_l10 subsystems/linux/syscall_file.cpp "void FillStatFromEntry" l10_fill_stat_from_entry)
    host_kernel_function(linux_stat_times_l10 subsystems/linux/syscall_file.cpp "bool LinuxFillStatFromSnapshot" l10_fill_stat_snapshot)
    host_kernel_function(linux_stat_times_l10 subsystems/linux/syscall_file.cpp "i64 LinuxStatCanonicalPath" l10_stat_canonical)
    host_kernel_function(linux_stat_times_l10 subsystems/linux/syscall_file.cpp "i64 DoNewFstatat" l10_do_newfstatat)
    host_kernel_function(linux_stat_times_l10 subsystems/linux/extra_syscalls.cpp "i64 DoStatx" l10_do_statx)
    host_kernel_function(linux_stat_times_l10 subsystems/linux/extra_syscalls.cpp "i64 DoOpenByHandleAt" l10_do_open_by_handle_at)
endif()

# L10 (memfd-seals): the pure seal rules (memfd_seal_rules.h) and the real memfd
# pool functions of extra_syscalls.cpp (F_ADD_SEALS / F_GET_SEALS, write /
# resize / MAP_SHARED enforcement, claim accounting, reaper, fork inheritance)
# compiled verbatim over fake frames, process refcounts and borrowed maps.
add_host_test(linux_memfd_seal_rules_l10)
add_host_test(linux_memfd_seal_state_l10)
target_compile_definitions(test_linux_memfd_seal_state_l10 PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "void MemfdReapExitedOwners" l10_memfd_reap)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i32 MemfdAlloc" l10_memfd_alloc)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "bool MemfdPagesForSize" l10_memfd_pages)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "void MemfdRetain" l10_memfd_retain)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "void MemfdRelease" l10_memfd_release)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "u64 MemfdSize" l10_memfd_size)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "bool MemfdEnsureCapacity" l10_memfd_ensure_cap)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "bool MemfdResize" l10_memfd_resize)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i64 MemfdRead" l10_memfd_read)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i64 MemfdWrite" l10_memfd_write)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i64 MemfdReserveMapShared" l10_memfd_reserve_map)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "void MemfdAbortMapShared" l10_memfd_abort_map)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i64 MemfdCommitMapShared" l10_memfd_commit_map)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i64 MemfdMapShared" l10_memfd_map)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i64 MemfdUnmapRangeWithSplitReserve" l10_memfd_unmap_split)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i64 MemfdUnmapRange" l10_memfd_unmap)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "void MemfdAllowSealing" l10_memfd_allow)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i64 MemfdAddSeals" l10_memfd_add)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i64 MemfdGetSeals" l10_memfd_get)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "bool MemfdRangeDeniesWrite" l10_memfd_denies)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "bool MemfdRangeOverlaps" l10_memfd_overlaps)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "bool MemfdHasBorrowedUserMappings" l10_memfd_has_borrowed)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "bool MemfdHasBusyMappings" l10_memfd_has_busy)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "i64 MemfdProtectPage" l10_memfd_protect)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "bool MemfdTeardownProcessMappings" l10_memfd_teardown)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "void MemfdDropProcessClaimsAfterAsDestroy" l10_memfd_drop_after_as)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/extra_syscalls.cpp "bool MemfdInheritClaimsForFork" l10_memfd_inherit)
host_kernel_function(linux_memfd_seal_state_l10 subsystems/linux/syscall_fd.cpp "i64 FcntlHandleSeals" l10_fcntl_handle_seals)

# L09 (C1): shared PE base-relocation block walker (kernel/loader/pe_reloc_block.h).
# The all-zero terminator must end the walk even when DataDirectory[5].Size covers padding.
add_host_test(pe_reloc_block)

# L09 (C2): test_thunk_retirement_policy scans the real thunk table text for
# fail-open access-decision / RNG fallback rows.
target_compile_definitions(
    test_thunk_retirement_policy
    PRIVATE "DUETOS_THUNKS_TABLE_INC=\"${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/thunks_table.inc\""
)

# L09 (C3): one __C_specific_handler — every CRT host DLL forwards it to ntdll.
add_test(
    NAME seh_handler_routing
    COMMAND bash "${CMAKE_SOURCE_DIR}/../../tools/test/check-seh-handler-routing.sh" "${CMAKE_SOURCE_DIR}/../.."
)

# L09 (C4a): Win32 static-TLS layout gate (kernel/proc/tls_layout_gate.h).
# Exhaustive interleavings of one loader vs two creating threads: the ungated
# (pre-fix) protocol must show the backfill race, the gated one none.
add_host_test(tls_layout_gate)

# L09 (C7, OD-15): with no FAT32 volume 0 the registry hive persists on the
# DuetFS system volume (kernel/subsystems/win32/registry_hive_store.h), and
# RegFlushKey fails while the registry is volatile. Real registry_hive.cpp
# with no FAT32 volume and a fault-injecting in-memory system-volume store.
add_host_test(registry_hive_sysvol)
target_compile_definitions(test_registry_hive_sysvol PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_registry_hive_sysvol
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/registry_hive.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/registry_hive_sysvol.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)

# L09 (C5): Win32 protection -> page-access policy (kernel/subsystems/win32/win32_page_prot.h).
# PAGE_NOACCESS and every PAGE_GUARD combination must deny ring-3 reads, not only writes.
add_host_test(win32_page_prot)

# L09 (C6): Win32 DPI awareness is one kernel-held per-process value
# (SYS_WIN32_DPI_AWARENESS). The pure policy, the verbatim DoDpiAwareness
# handler against a real core::Process (incl. a SET race and PE32 upper-half
# truncation), and the duet_dpi.h mirror; then the real shcore.c compiled
# against a fake syscall (fails on the old DLL-private default of 2).
# DoDpiAwareness uses GCC/Clang __atomic_* builtins; shcore test is pure C++.
if(NOT MSVC)
    add_host_test(win32_dpi_awareness)
    target_compile_definitions(test_win32_dpi_awareness PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(win32_dpi_awareness subsystems/win32/dpi_syscall.cpp "void DoDpiAwareness" w09_dpi_do_dpi_awareness)
    target_link_libraries(test_win32_dpi_awareness PRIVATE Threads::Threads)
endif()
add_host_test(win32_shcore_dpi)

# L09 (C4b): runtime_dll_lifecycle extracts PeSetupRuntimeDllTls /
# PeRollbackRuntimeDllTls / UnwindRuntimeTlsSlotBlocks, plus the thread-create
# static-TLS setup path from thread_syscall.cpp for slot-0 rollback hole +
# concurrent TSan/ASan integration testing.
target_link_libraries(test_runtime_dll_lifecycle PRIVATE Threads::Threads)
fuvm_extract_span(
    runtime_dll_lifecycle
    loader/pe_loader.cpp
    "class TlsLayoutChangeScope\n{"
    "\n};"
    dlc_tls_layout_change_scope
)
host_kernel_function(
    runtime_dll_lifecycle
    loader/pe_loader.cpp
    "void SnapshotTlsFixupThreads"
    dlc_snapshot_tls_fixup_threads
)
fuvm_extract_span(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "constexpr u64 kPerThreadTlsBase ="
    "constexpr u64 kTebOffTlsPtr = 0x58;"
    dlc_thread_tls_constants
)
fuvm_extract_span(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "struct ThreadSetupPages\n{"
    "\n};"
    dlc_thread_setup_pages
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "bool UserRangeIsValid"
    dlc_user_range_is_valid
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "bool ReadUserRange"
    dlc_read_user_range
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "mm::PhysAddr AllocateInitializedFrame"
    dlc_allocate_initialized_frame
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "bool ReplaceOwnedUserPageFromKernel"
    dlc_replace_owned_user_page_from_kernel
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "void ZeroPage"
    dlc_zero_page
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "bool SetupPerThreadTebPage"
    dlc_setup_per_thread_teb_page
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "bool LoadTlsPresent"
    dlc_load_tls_present
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "u32 SnapshotTlsModules"
    dlc_snapshot_tls_modules
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "bool HasActiveTlsModule"
    dlc_has_active_tls_module
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "void FillTlsSlotPointers"
    dlc_fill_tls_slot_pointers
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "bool SetupPerThreadTlsBlocks"
    dlc_setup_per_thread_tls_blocks
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "bool HasAnyTlsCallbacks"
    dlc_has_any_tls_callbacks
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "bool SetupPerThreadTls"
    dlc_setup_per_thread_tls
)
host_kernel_function(
    runtime_dll_lifecycle
    subsystems/win32/thread_syscall.cpp
    "bool SetupPerThreadTlsCommitted"
    dlc_setup_per_thread_tls_committed
)

# L15 (block-cookie-leak): a partition view's cookie is a value, not a heap
# object, so a full registry or an unregister leaks nothing (real block.cpp
# with a counting KMalloc/KFree shim).
if(NOT MSVC)
add_host_test(block_partition_cookie)
target_compile_definitions(test_block_partition_cookie PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1)
target_sources(test_block_partition_cookie PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/block.cpp")
host_kernel_function(block_partition_cookie fs/installer.cpp "Status PlanLayout" l15_installer_plan_layout)
endif()

# L15 (gpt-no-reprobe-after-settle): the frozen-selection tamper case runs in
# its own process (the freeze is one-way and process-wide), built from the
# system_volume_w2r source; the w2r binary runs the frozen contradiction case
# last.
add_executable(test_system_volume_frozen_tamper_l15 test_system_volume_w2r.cpp)
target_link_libraries(test_system_volume_frozen_tamper_l15 PRIVATE host_test_helper Threads::Threads)
add_test(NAME system_volume_frozen_tamper_l15 COMMAND test_system_volume_frozen_tamper_l15)
target_compile_definitions(
    test_system_volume_frozen_tamper_l15
    PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1 DUETOS_L15_FROZEN_TAMPER=1
)
target_sources(
    test_system_volume_frozen_tamper_l15
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_volume.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)

# L15 (bulk-out-timeout-no-reclaim, part a): xHCI endpoint reclaim sequencer
# and XhciEndpointRecover over a fake command / event ring (Stop / Reset
# Endpoint / Set TR Dequeue, orphan purge, CLEAR_FEATURE after a halt).
add_host_test(xhci_ep_recover)
target_compile_definitions(test_xhci_ep_recover PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_xhci_ep_recover
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_event.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_xfer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_control.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ep_recover.cpp"
)

# L15 (xhci-disable-slot-and-shutdown-leaks): controller-wide frame visitor
# (what XhciShutdown frees), the bounded auto-restart decision, and a failed
# Disable Slot posting exactly one controller-reset request (none when the
# controller vanished). Real xhci_{ring,event,xfer,control,ep_recover}.cpp.
# GCC/Clang __atomic builtins in the test body, so skipped under cl.exe.
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
add_host_test(xhci_controller_frames)
target_compile_definitions(test_xhci_controller_frames PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_xhci_controller_frames
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_event.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_xfer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_control.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ep_recover.cpp"
)
endif()

# L15 (usb-msc-unwired): USB mass storage Bulk-Only command engine over a
# mocked BOT stick (identify, chunked READ/WRITE(10)/(16), CSW / data-phase
# STALL, Reset Recovery, lost / wedged sessions fail closed, no-disk-write).
add_host_test(usb_msc_bot)
target_compile_definitions(test_usb_msc_bot PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_usb_msc_bot
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/msc_bot.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/msc_scsi.cpp"
)

# L15 (#33): real msc_usb.cpp lifecycle & race tests (timed-out detach frame
# lifetime, early-unplug quarantine reclaim, bounded detach_pending fallback,
# non-AC64 >4 GiB rejection, medium-change re-identify, multi-controller tokens).
# GCC/Clang __atomic builtins in msc_usb.cpp, so skipped under cl.exe.
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
add_host_test(usb_msc_lifecycle)
target_compile_definitions(test_usb_msc_lifecycle PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_usb_msc_lifecycle
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/msc_usb.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/msc_bot.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/msc_scsi.cpp"
)
target_link_libraries(test_usb_msc_lifecycle PRIVATE Threads::Threads)
endif()
# LG-win32-after-L09 (triage-B U14): kernel32!ReadDirectoryChangesW core wrapper.
add_host_test(kernel32_read_dir_changes)
target_include_directories(test_kernel32_read_dir_changes PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../userland/libs/kernel32")

# LG-win32-after-L09 (triage-C S28): GuiSendBroker + SYS_WIN_SEND_MSG wire ABI parity
# and multithreaded TSan coverage.
add_host_test(gui_send_broker)

# PR #3 merge audit B1 (L15 x L11): Linux DuetFS fds, page-cache identity,
# MAP_SHARED writeback, and sibling I/O / metadata paths pin block generation.
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
add_host_test(duetfs_block_gen_pinning_w6)
target_compile_definitions(
    test_duetfs_block_gen_pinning_w6
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_REPO_ROOT="${CMAKE_SOURCE_DIR}/../.."
)
host_kernel_function(duetfs_block_gen_pinning_w6 fs/duetfs.cpp "Device DeviceForMountHandle" w6bg_device_for_mount_handle)
host_kernel_function(duetfs_block_gen_pinning_w6 fs/duetfs.cpp "Device DeviceForMountHandleForGeneration" w6bg_device_for_mount_handle_for_gen)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/linux_file_mmap.cpp "mm::PageCacheFileIdentity IdentityOf" w6bg_identity_of)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/linux_file_mmap.cpp "bool DuetFsDevice" w6bg_duetfs_device)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/linux_file_mmap.cpp "bool LiveFat32Entry" w6bg_live_fat32_entry)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/linux_file_mmap.cpp "i64 FileCtxRead" w6bg_file_ctx_read)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/linux_file_mmap.cpp "i64 FileCtxWrite" w6bg_file_ctx_write)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/linux_file_mmap.cpp "void FileCtxDestroy" w6bg_file_ctx_destroy)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/linux_file_mmap.cpp "u64 LiveSize" w6bg_live_size)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/linux_file_mmap.cpp "i64 LinuxMmapFilePageCached" w6bg_linux_mmap_file_page_cached)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/syscall_io.cpp "bool LinuxDuetFsLiveSize" w6bg_linux_duetfs_live_size)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/syscall_io.cpp "i64 LinuxFlushDuetFsVolume" w6bg_linux_flush_duetfs_volume)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/syscall_fs_mut.cpp "i64 DuetFsChmodErrno" w6bg_duetfs_chmod_errno)
host_kernel_function(duetfs_block_gen_pinning_w6 subsystems/linux/syscall_fs_mut.cpp "i64 DuetFsChmodFd" w6bg_duetfs_chmod_fd)
target_link_libraries(test_duetfs_block_gen_pinning_w6 PRIVATE Threads::Threads)
endif()
target_link_libraries(test_gui_send_broker PRIVATE Threads::Threads)

# Deep Pass s22 (dual:s22:10+1, db:s22:07, gm:s22:00, dual:s22:8+10):
# exFAT epoch-pinned read/lookup under slot-reuse churn (TSan + ASan), VBR
# geometry + boot checksum, and SetChecksum validation.
if(NOT MSVC)
add_host_test(exfat_slot_reuse_tsan)
target_compile_definitions(test_exfat_slot_reuse_tsan PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_exfat_slot_reuse_tsan
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/exfat.cpp"
)
add_dependencies(test_exfat_slot_reuse_tsan duetos_exfat_host_rust)
target_link_libraries(
    test_exfat_slot_reuse_tsan
    PRIVATE
        "${DUETOS_EXFAT_HOST_STATICLIB}"
        Threads::Threads
)
set_property(
    TARGET test_exfat_slot_reuse_tsan
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_EXFAT_HOST_STATICLIB}"
)
endif()

# Static lockdep gate contract (repo-text + synthetic-log checks; needs bash).
find_program(DUETOS_BASH bash)
if(DUETOS_BASH)
    add_test(NAME lockdep_gate_contract
             COMMAND ${DUETOS_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/../../tools/test/lockdep-gate-test.sh)
    add_test(NAME lockdep_class_contract
             COMMAND ${DUETOS_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/../../tools/test/lockdep-class-contract.sh
                     ${CMAKE_CURRENT_SOURCE_DIR}/../..)
endif()

# Deep Pass FIX-dp-ci-tools: CI workflow, sync helpers, firmware kit,
# repo-template validate.py, and bochs-run/gui-fuzz security contracts.
add_test(NAME ci_tools_security_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-ci-tools-security-contract.py")

# FL-cstar-compat-syscall: compat-mode SYSCALL (IA32_CSTAR) refuse stub,
# KPTI/CET/S3/AP/runtime_checker wiring, and constant parity.
add_host_test(cstar_compat)
target_compile_definitions(test_cstar_compat PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
add_test(
    NAME cstar_compat_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-cstar-compat-contract.py"
)

# LG-proc-authz-time (B5, B27): confirm process.cpp samples TickCount() and
# MonotonicNs() inside g_authorization_lock using extracted production bodies.
add_host_test(authz_time_sampling)
target_link_libraries(test_authz_time_sampling PRIVATE Threads::Threads)
host_kernel_function(authz_time_sampling proc/process.cpp "CapSet ProcessCapsSnapshot" ats_process_caps_snapshot)
host_kernel_function(authz_time_sampling proc/process.cpp "bool ProcessInspectAuthorization" ats_process_inspect_authz)
host_kernel_function(authz_time_sampling proc/process.cpp "bool ProcessCapsGrantLease" ats_process_grant_lease)
host_kernel_function(authz_time_sampling proc/process.cpp "CapSet ProcessCapsDisableMask" ats_process_disable_mask)
host_kernel_function(authz_time_sampling proc/process.cpp "CapSet ProcessCapsDropMask" ats_process_drop_mask)
host_kernel_function(authz_time_sampling proc/process.cpp "i32 RecordFsChangeCheckLevel" ats_record_fs_write_level)

# LG-ramvol-vfs-quota: S12 (RamNode + symlink-target quota charging & caps),
# S17/B21 (shrink zeroes partial last frame), B10 (node-id-pinned Linux RamVol
# fds), and B49/U9 (QuotaBridge enforced on live Linux write/fallocate/ftruncate).
add_host_test(ramvol_vfs_quota_lg)
target_compile_definitions(test_ramvol_vfs_quota_lg PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_ramvol_vfs_quota_lg
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_bridge.cpp"
)
target_link_libraries(test_ramvol_vfs_quota_lg PRIVATE Threads::Threads)
host_kernel_function(ramvol_vfs_quota_lg fs/vfs.cpp "bool VfsQuotaIsEnforced" rvq_vfs_quota_enforced)
host_kernel_function(ramvol_vfs_quota_lg fs/vfs.cpp "bool VfsQuotaLockForWrite" rvq_vfs_quota_lock)
host_kernel_function(ramvol_vfs_quota_lg fs/vfs.cpp "i64 VfsQuotaReserveLocked" rvq_vfs_quota_reserve)
host_kernel_function(ramvol_vfs_quota_lg fs/vfs.cpp "i64 VfsQuotaFinishWrite" rvq_vfs_quota_finish)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_io.cpp "i64 FinishRegularIo" rvq_finish_io)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_io.cpp "i64 FinishRegularWrite" rvq_finish_write)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_io.cpp "bool LinuxRegularWriteClamp" rvq_write_clamp)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_io.cpp "i64 WriteRegularAcquired" rvq_write_regular)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_io.cpp "i64 DoLseek" rvq_do_lseek)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_io.cpp "i64 DoFallocate" rvq_do_fallocate)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_file.cpp "void FillStatRaw" rvq_fill_stat_raw)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_file.cpp "bool LinuxDirFdStat" rvq_dir_fd_stat)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_file.cpp "static bool FillStatFromSnapshotUntimed" rvq_fill_stat_snap_untimed)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_file.cpp "bool LinuxFillStatFromSnapshot" rvq_fill_stat_snap)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_file.cpp "i64 LinuxReadRegularVfsBytes" rvq_read_backing)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_file.cpp "constexpr u32 LinuxOpenStatusFlags" rvq_status_flags)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_file.cpp "i64 OpenCanonicalPath" rvq_open_canon)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_fs_mut.cpp "i64 DoTruncate" rvq_do_truncate)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_fs_mut.cpp "i64 DoFtruncate" rvq_do_ftruncate)
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_fs_mut.cpp "i64 DoFchmod" rvq_do_fchmod)

# L20 (OD #7): argon2id.cpp, password_hash.cpp, and seal_key.cpp gate kernel
# page-frame backing and low-RAM probing on !defined(DUETOS_HOST_TEST); ensure
# every host test compiling them receives DUETOS_HOST_TEST=1.
set_property(SOURCE
    "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/security/seal_key.cpp"
    APPEND PROPERTY COMPILE_DEFINITIONS DUETOS_HOST_TEST=1
)

# L20 (OD #8): RFC 9383 SPAKE2+ and DRSH v3 handshake + contract.
add_host_test(drsh_spake2p_l20)
target_sources(test_drsh_spake2p_l20 PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/spake2plus.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_auth.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_crypto.cpp"
)
target_link_libraries(test_drsh_spake2p_l20 PRIVATE Threads::Threads)
add_test(
    NAME drsh_spake2p_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-drsh-spake2p-contract.py"
            "${CMAKE_SOURCE_DIR}/../.."
)

# FIX-w7-pr4-ci (FL-auth-persist-wave22-64mib-budget): optimize the pure
# RFC 9106 Argon2id/Blake2b and PBKDF2-HMAC-SHA256 compute TUs under host
# sanitizers (keeping ASan+UBSan/TSan and -UNDEBUG active) so real 64 MiB t=3
# and 600k-iteration PBKDF2 tests stay well inside CTest TIMEOUT 300 and the
# CI job budget without weakening KDF cost or caching away real derivations.
if(NOT MSVC)
    set_property(SOURCE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/argon2id.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/blake2b.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        APPEND PROPERTY COMPILE_OPTIONS -O2
    )
endif()

# Deep Pass FIX-dp-apps-logout: apps data-loss, self-test safety, authz,
# collision-resistant user_scope, backup-rename, and browser logout/TSan suites.
add_host_test(dp_apps_regressions)
target_sources(
    test_dp_apps_regressions
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/user_scope.cpp"
)
target_include_directories(test_dp_apps_regressions PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")
target_compile_definitions(test_dp_apps_regressions PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
host_kernel_function(dp_apps_regressions apps/notes.cpp "u32 NotesReplaceAll" dp_apps_notes_replace_all)
host_kernel_function(dp_apps_regressions apps/files.cpp "bool TrashSelectedFat32" dp_apps_files_trash_selected)
host_kernel_function(dp_apps_regressions apps/browser.cpp "void CancelPendingDownloadLocked" dp_apps_browser_cancel_dl)
fuvm_extract_span(
    dp_apps_regressions
    apps/browser.cpp
    "void ActivateTab(u32 idx, bool save_outgoing_scroll)\n{"
    "    StartFetch(tmp);\n}"
    dp_apps_browser_activate_tab
)
host_kernel_function(dp_apps_regressions apps/browser.cpp "bool BrowserTick" dp_apps_browser_tick)
fuvm_extract_span(
    dp_apps_regressions
    apps/browser.cpp
    "                if (n != nullptr)\n                {\n                    duetos::web::Node* mutNode"
    "                if (!prevented && href != nullptr && href[0] != '\\0')\n                    FollowHref(href);"
    dp_apps_browser_click_span
)
fuvm_extract_span(
    dp_apps_regressions
    apps/browser.cpp
    "                if (n != nullptr)\n                {\n                    duetos::web::JsDomContextDispatchEvent(g_state.page_ctx, const_cast<duetos::web::Node*>(n),"
    "                        SaveActiveTabRuntime(ActiveTabHandleId());\n                    }\n                }"
    dp_apps_browser_mouseup_span
)

add_host_test(dp_browser_logout_tsan)
target_compile_definitions(test_dp_browser_logout_tsan PRIVATE DUETOS_HOST_TEST=1 DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
target_sources(
    test_dp_browser_logout_tsan
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/assistant_remote.cpp"
)
target_link_libraries(test_dp_browser_logout_tsan PRIVATE Threads::Threads)

# The navigation worker renders only a buffer it owns, with the fetch token and
# CompositorLock held after the logout-epoch check (DoFetch's publish block and
# FetchWorker, lifted), and the real parser keeps no pointer into that buffer.
add_host_test(browser_fetch_publish)
target_sources(
    test_browser_fetch_publish
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
)
fuvm_extract_span(
    browser_fetch_publish
    apps/browser.cpp
    "    // Everything the worker writes from here to the end of the navigation is"
    "FetchAndStoreActiveTabFavicon(epoch, effective_url);"
    browser_fetch_publish_span
)
fuvm_extract_span(
    browser_fetch_publish apps/browser.cpp "constexpr u32 kHtmlFetchCap" ";" browser_fetch_publish_cap
)
host_kernel_function(browser_fetch_publish apps/browser.cpp "void FetchWorker" browser_fetch_worker)
host_kernel_function(browser_fetch_publish apps/browser.cpp "bool StrEqI" browser_fetch_str_eqi)
host_kernel_function(browser_fetch_publish apps/browser.cpp "duetos::apps::LineEdit& UrlBar" browser_fetch_url_bar)

# AssistantWorker commits its reply only under CompositorLock after the logout
# epoch check of that same hold.
add_host_test(browser_assistant_commit)
fuvm_extract_span(
    browser_assistant_commit
    apps/browser.cpp
    "constexpr u32 kAssistRemotePromptCap"
    "    sched::SchedExit();\n}"
    browser_assistant_worker
)

# Shell submit from the palette, the quake dropdown and the Terminal app never
# runs with CompositorLock held (commands take it themselves).
add_host_test(compositor_submit_unlocked)
fuvm_extract_span(
    compositor_submit_unlocked
    core/boot_tasks.cpp
    "    case QuickLaunchCommand::RunShellCommand:\n    {"
    "SerialWrite(\"[ui] palette run-shell\\n\");\n        break;\n    }"
    submit_palette_case
)
fuvm_extract_span(
    compositor_submit_unlocked
    core/boot_tasks.cpp
    "        if (keys == OverlaySurface::QuakeShell)\n        {"
    "                if (consumed)\n                {\n                    continue;\n                }\n            }\n        }"
    submit_quake_block
)
fuvm_extract_span(
    compositor_submit_unlocked
    core/boot_tasks.cpp
    "                if (active == duetos::apps::terminal::TerminalWindow())\n                {"
    "return duetos::apps::terminal::TerminalFeedChar(ch);\n                }"
    submit_terminal_route
)
fuvm_extract_span(
    compositor_submit_unlocked
    core/boot_tasks.cpp
    "            duetos::drivers::video::CompositorUnlock();\n            if (defer_terminal_submit)"
    "(void)duetos::apps::terminal::TerminalFeedChar('\\n');\n            }"
    submit_terminal_after_unlock
)

# A task waiting on its own console-stdin queue is not reported as hung; every
# other wait still is.
add_host_test(sched_hung_task_stdin_exempt)
target_compile_definitions(test_sched_hung_task_stdin_exempt PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(sched_hung_task_stdin_exempt sched/sched.cpp "u64 SchedSnapshotBlockedTasks" sched_snapshot_blocked)

# KERNEL.FIX is rewritten by the 1 Hz tick only when the journal changed,
# including the audited bit (real journal + sink over an in-memory FAT32).
if(NOT MSVC)
add_host_test(fix_journal_dirty_skip)
target_compile_definitions(test_fix_journal_dirty_skip PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fix_journal_dirty_skip
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/fix_journal.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/fix_journal_persist.cpp"
)
target_compile_options(test_fix_journal_dirty_skip PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# L10b (flock-noop): pure fs/locks rules + OFD final-release hook + TSan, plus
# handler-level DoFlock / DoFcntl / linux_file_locks.cpp compiled verbatim.
add_host_test(linux_file_locks)
target_compile_definitions(test_linux_file_locks PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_linux_file_locks
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/locks.cpp"
)
target_link_libraries(test_linux_file_locks PRIVATE Threads::Threads)

add_host_test(linux_file_locks_handlers)
target_compile_definitions(test_linux_file_locks_handlers PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_linux_file_locks_handlers
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/locks.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/linux_file_locks.cpp"
)
host_kernel_function(linux_file_locks_handlers subsystems/linux/syscall_fd.cpp "i64 FcntlHandleSeals" lfl_fcntl_seals)
host_kernel_function(linux_file_locks_handlers subsystems/linux/syscall_fd.cpp "i64 DoFcntl" lfl_do_fcntl)
host_kernel_function(linux_file_locks_handlers subsystems/linux/syscall_misc.cpp "i64 DoFlock" lfl_do_flock)
host_kernel_function(linux_file_locks_handlers subsystems/linux/syscall_file.cpp "i64 OpenDirSnapshotFd" lfl_open_dir_fd)

# L10b (vfork + membarrier): pure rules + verbatim DoMembarrier and vfork
# completion-table primitives with TSan stress.
add_host_test(linux_membarrier_rules)

add_host_test(linux_membarrier_handler_l10b)
target_compile_definitions(test_linux_membarrier_handler_l10b PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_linux_membarrier_handler_l10b PRIVATE Threads::Threads)
host_kernel_function(linux_membarrier_handler_l10b subsystems/linux/syscall_mm.cpp "i64 DoMembarrier" lmb_do_membarrier)
host_kernel_function(linux_membarrier_handler_l10b subsystems/linux/syscall_clone.cpp "i32 VforkReserve" lmb_vfork_reserve)
host_kernel_function(linux_membarrier_handler_l10b subsystems/linux/syscall_clone.cpp "bool VforkReleased" lmb_vfork_released)
host_kernel_function(linux_membarrier_handler_l10b subsystems/linux/syscall_clone.cpp "void VforkFree" lmb_vfork_free)
host_kernel_function(linux_membarrier_handler_l10b subsystems/linux/syscall_clone.cpp "void LinuxVforkRelease" lmb_vfork_release)

# The CRT's one-operation strtod path is compiled out where doubles are x87.
add_test(
    NAME crt_strtod_guard_contract
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-crt-strtod-guard-contract.py"
)

# Deep Pass FIX-dp-net-tls-fw: gm:s29:00 (deferred firewall toasts), gm:s31:00/s38:00
# (fail-closed TLS 1.2 + wget X.509 verification), gm:s33:00 (no synthetic fixture roots
# in production X.509 trust store), gm:s31:01 (loopback pipe pin across SocketShutdown),
# gm:s31:02 (AF_UNIX peer family/generation validation + zeroed SocketDgram v6 fields).
add_test(
    NAME dp_net_tls_fw_contract
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-dp-net-tls-fw-contract.py"
)
if(NOT MSVC)
    add_host_test(dp_net_tls_fw)
    host_kernel_function(dp_net_tls_fw shell/shell_wget.cpp "bool WgetVerifyCertificateBody" dp_wget_verify_cert)
    target_compile_definitions(test_dp_net_tls_fw PRIVATE DUETOS_HOST_TEST=1)
    target_compile_options(
        test_dp_net_tls_fw
        PRIVATE
            -Wno-conversion
            -Wno-sign-conversion
            -Wno-unused-variable
            -Wno-unused-parameter
            -Wno-comment
    )
    target_include_directories(
        test_dp_net_tls_fw
        BEFORE
        PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim"
    )
    target_include_directories(
        test_dp_net_tls_fw
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_rust/include"
    )
    target_sources(
        test_dp_net_tls_fw
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/net/stack.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/dns_cache.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/firewall.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/socket.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_timer.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_cubic.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_bbr.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_sack.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/ipv6.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/tls.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/x509_verify.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
            $<TARGET_OBJECTS:tls_revocation_kernel_objs>
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
            "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
    )
    add_dependencies(test_dp_net_tls_fw duetos_net_security_host_rust)
    target_link_libraries(
        test_dp_net_tls_fw
        PRIVATE
            Threads::Threads
            "${DUETOS_NET_SECURITY_HOST_STATICLIB}"
    )
    set_property(
        TARGET test_dp_net_tls_fw
        APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_SECURITY_HOST_STATICLIB}"
    )
endif()

# LG-audio-power-sinks: HDA/HdaPcm/audio_backend port + HDMI hotplug + route verb
# timeout + print_spooler fail-closed + Deep Pass highs (gm:s11:00/02/05, gm:s38:02).
add_host_test(lg_audio_power_sinks)
target_compile_definitions(
    test_lg_audio_power_sinks
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)
target_sources(
    test_lg_audio_power_sinks
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_hdmi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_pcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_audio.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/audio/audio_backend.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/uvc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_printer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ipp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/print_spooler.cpp"
)
target_link_libraries(test_lg_audio_power_sinks PRIVATE Threads::Threads)

# LG-audio-power-sinks: verbatim power.cpp (periodic ACPI re-probe) & iwlwifi.cpp
# (driver_online gated on firmware upload).
add_host_test(lg_power_iwlwifi)
target_compile_definitions(test_lg_power_iwlwifi PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_lg_power_iwlwifi
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/power/power.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/net/iwlwifi.cpp"
)
target_link_libraries(test_lg_power_iwlwifi PRIVATE Threads::Threads)

# L30 (vmm-passthrough + gm:s51:05): QEMU VFIO passthrough, grub.cfg input
# sanitization, hw-passthrough smoke profile, and duetos-vmm Route B vPCI GAP.
add_test(NAME qemu_run_harness_self_test COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/qemu_run_harness.py" --self-test)
add_test(NAME qemu_run_vfio_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-qemu-run-vfio-contract.py")
add_test(NAME vmm_vpci_gap_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-vmm-vpci-gap-contract.py")

# L24 (userland-apps:libc-printf-u-signed): host-compiled freestanding userland
# libc stdio.c with write() renamed so output lands in the test capture buffer.
# Skipped on MSVC: relies on LP64 (unsigned long == 64-bit) and -ffreestanding.
if(NOT MSVC)
    add_library(duet_libc_stdio_host OBJECT "${CMAKE_SOURCE_DIR}/../../userland/libc/src/stdio.c")
    target_include_directories(duet_libc_stdio_host PRIVATE "${CMAKE_SOURCE_DIR}/../../userland/libc/include")
    target_compile_options(duet_libc_stdio_host PRIVATE -ffreestanding -fno-builtin)
    target_compile_definitions(duet_libc_stdio_host PRIVATE write=duet_stdio_host_write)
    add_executable(test_libc_stdio_fmt test_libc_stdio_fmt.c $<TARGET_OBJECTS:duet_libc_stdio_host>)
    add_test(NAME libc_stdio_fmt COMMAND test_libc_stdio_fmt)
endif()

# L24 (db:s66:00): least-privilege spawn matches CapSetUserLaunch() (no
# kCapFsWrite) and binds the child's namespace root to RamfsSandboxRoot().
add_host_test(spawn_least_priv_l24)
target_compile_definitions(test_spawn_least_priv_l24 PRIVATE DUETOS_HOST_TEST=1 DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
host_kernel_function(spawn_least_priv_l24 subsystems/win32/spawn_syscall.cpp "void ApplyLeastPrivilegeIfRequested" l24_apply_least_priv)
host_kernel_function_optional(spawn_least_priv_l24 subsystems/win32/spawn_syscall.cpp "const fs::RamfsNode* SelectLeastPrivilegeChildRoot" l24_select_child_root)
host_kernel_function(spawn_least_priv_l24 fs/file_route.cpp "bool FileWriteKindRequiresFsWriteCap" l24_file_write_cap_kind)

# L24 (userland-apps:duet-pkg-scaffold): pure SHA-256 + 64-hex pin verification
# (`duet_pkg_core.h`) and real `duet-pkg.c` CLI verify/install/selftest under an
# in-memory VFS + VM allocator shim.
add_host_test(duet_pkg_core)

# FIX-dp-a64-pci-psp: Deep Pass high-severity regressions (db:s05:00, db:s05:01,
# gm:s05:00, db:s15:00, db:s15:01, db:s15:02, gm:s01:01).
if(NOT MSVC)
add_host_test(dp_a64_virtio_blk_ro)
target_compile_definitions(test_dp_a64_virtio_blk_ro PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(dp_a64_virtio_blk_ro arch/aarch64/hw/virtio.cpp "bool Sector0Ok" dpa64_sector0_ok)
host_kernel_function_optional(dp_a64_virtio_blk_ro arch/aarch64/hw/virtio.cpp "bool BlkWriteSelfTestAllowed" dpa64_blk_write_allowed)
host_kernel_function(dp_a64_virtio_blk_ro arch/aarch64/hw/virtio.cpp "bool ProbeBlk" dpa64_probe_blk)

add_host_test(dp_a64_pci_bounds)
target_compile_definitions(test_dp_a64_pci_bounds PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(dp_a64_pci_bounds arch/aarch64/hw/pci.cpp "u64 SizeBar" dpa64_pci_size_bar)
host_kernel_function(dp_a64_pci_bounds arch/aarch64/hw/pci.cpp "void AssignBars" dpa64_pci_assign_bars)
host_kernel_function(dp_a64_pci_bounds arch/aarch64/hw/pci.cpp "bool ProbeVirtioPci" dpa64_pci_probe_virtio)

add_host_test(dp_a64_sched_join_uaf)
target_compile_definitions(test_dp_a64_sched_join_uaf PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_dp_a64_sched_join_uaf PRIVATE Threads::Threads)
host_kernel_function(dp_a64_sched_join_uaf arch/aarch64/hw/sched.cpp "void FreeThread" dpa64_sched_free_thread)
host_kernel_function(dp_a64_sched_join_uaf arch/aarch64/hw/sched.cpp "u32 ThreadWaitDead" dpa64_sched_wait_dead)
host_kernel_function(dp_a64_sched_join_uaf arch/aarch64/hw/sched.cpp "extern \"C\" void SchedFinishSwitchC" dpa64_sched_finish_switch)

add_host_test(dp_pci_msix_mcfg_bounds)
target_compile_definitions(test_dp_pci_msix_mcfg_bounds PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_dp_pci_msix_mcfg_bounds PRIVATE Threads::Threads)
host_kernel_function_optional(dp_pci_msix_mcfg_bounds drivers/pci/pci.cpp "void EnsurePhysicalMemoryMapLoaded" dppci_ensure_mmap)
host_kernel_function_optional(dp_pci_msix_mcfg_bounds drivers/pci/pci.cpp "bool PciValidateEcamRange" dppci_validate_ecam_range)
host_kernel_function_optional(dp_pci_msix_mcfg_bounds drivers/pci/pci.cpp "bool PciValidateMsixBar" dppci_validate_msix_bar)
host_kernel_function(dp_pci_msix_mcfg_bounds drivers/pci/pci.cpp "bool PciMsixFind" dppci_msix_find)
host_kernel_function(dp_pci_msix_mcfg_bounds drivers/pci/pci.cpp "::duetos::core::Result<MsixTableMap> MapMsixTable" dppci_map_msix_table)
host_kernel_function(dp_pci_msix_mcfg_bounds drivers/pci/pci.cpp "void MapMcfgRecord" dppci_map_mcfg_record)
host_kernel_function(dp_pci_msix_mcfg_bounds drivers/pci/pci.cpp "const Bar* EnumerationBars" dppci_enumeration_bars)
host_kernel_function(dp_pci_msix_mcfg_bounds drivers/pci/pci.cpp "void EnumerateHoldingCycle" dppci_enumerate)
host_kernel_function(dp_pci_msix_mcfg_bounds drivers/pci/pci.cpp "void TeardownHoldingCycle" dppci_teardown)
endif()

add_host_test(dp_psp_bme_fence)
target_compile_definitions(test_dp_psp_bme_fence PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(dp_psp_bme_fence drivers/psp/psp.cpp "void PspInit" dppsp_psp_init)

add_host_test(dp_acpi_mb2_rsdp)
target_compile_definitions(test_dp_acpi_mb2_rsdp PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(dp_acpi_mb2_rsdp acpi/acpi.cpp "const Rsdp* FindRsdpInMultiboot" dpacpi_find_rsdp)

# FIX-dp-gpu-video-console: GPU DMA timeout quarantine & MMIO/GGTT bounds (dual:s12:0+0, gm:s11:01/03/04).
# GPU/console/Vulkan host suites compile kernel TUs with GNU __atomic_* / __attribute__((noinline)).
if(NOT MSVC)
add_host_test(dp_gpu_dma_mmio_bounds)
target_compile_definitions(test_dp_gpu_dma_mmio_bounds PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_dp_gpu_dma_mmio_bounds
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_guc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/intel_ggtt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_gpu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_gpu_cmds.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_cp_ucode.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/amd_gfx_fw.cpp"
)
target_link_libraries(test_dp_gpu_dma_mmio_bounds PRIVATE Threads::Threads)

# FIX-dp-gpu-video-console: Intel backlight stack-UAR, ConsoleWriteKlog & ConsoleMux SMP races (db:s19:00, gm:s19:00, dual:s19:1+6, gm:s19:01).
add_host_test(dp_video_console_backlight)
target_compile_definitions(test_dp_video_console_backlight PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_dp_video_console_backlight
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/backlight/intel_backlight.cpp"
)
target_link_libraries(test_dp_video_console_backlight PRIVATE Threads::Threads)

# FIX-dp-gpu-video-console: Vulkan ICD concurrent submit UAF & SPIR-V descriptor race (gm:s39:00, gm:s39:01, gm:s39:02).
add_host_test(dp_vk_concurrency_uaf)
target_compile_definitions(test_dp_vk_concurrency_uaf PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_dp_vk_concurrency_uaf
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_commands.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_descriptors.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_shaderraster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
target_link_libraries(test_dp_vk_concurrency_uaf PRIVATE Threads::Threads)
if(NOT MSVC)
    target_compile_options(test_dp_vk_concurrency_uaf PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
endif()

# FIX-dp-gpu-video-console: OpPresentClient u64 multiply overflow & blit bounds (gm:s44:00).
add_host_test(dp_present_overflow)
target_compile_definitions(test_dp_present_overflow PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(dp_present_overflow syscall/syscall_vk.cpp "u64 OpPresentClient" dp_op_present_client)
host_kernel_function(dp_present_overflow syscall/syscall_vk.cpp "u64 OpClearFramebufferRgba" dp_op_clear_framebuffer)
host_kernel_function(dp_present_overflow drivers/video/widget.cpp "u32* WindowSwapPresentBuffer" dp_window_swap_present)
host_kernel_function(dp_present_overflow drivers/video/widget.cpp "void WindowClientBitBlt" dp_window_client_bitblt)
host_kernel_function(dp_present_overflow drivers/video/widget.cpp "bool WindowClientBitBltRop" dp_window_client_bitblt_rop)
host_kernel_function(dp_present_overflow drivers/video/framebuffer.cpp "void FramebufferBlit" dp_framebuffer_blit)

# FIX-dp-iommu-dma (db:s13:00..03, gm:s13:00..02, gm:s27:00..01, FL-mm-copytouser-cow)
add_test(
    NAME dp_iommu_dma_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-dp-iommu-dma-contract.py"
)

# Uses GNU __atomic_* intrinsics in iommu/amdvi/vtd/dma TUs.
if(NOT MSVC)
add_host_test(dp_iommu_amdvi_hardening)
target_compile_definitions(test_dp_iommu_amdvi_hardening PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_dp_iommu_amdvi_hardening
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/iommu.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/vtd_paging.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/amdvi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/dmar.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/iommu/ivrs.cpp"
)
target_link_libraries(test_dp_iommu_amdvi_hardening PRIVATE Threads::Threads)

add_host_test(dp_dma_detach_race)
target_compile_definitions(test_dp_dma_detach_race PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_dp_dma_detach_race
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/mm/dma.cpp"
)
target_link_libraries(test_dp_dma_detach_race PRIVATE Threads::Threads)
endif()

add_host_test(dp_frame_allocator_wrap)
target_compile_definitions(test_dp_frame_allocator_wrap PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(dp_frame_allocator_wrap mm/frame_allocator.cpp "inline u64 FrameCountCeil" dp_fa_frame_count_ceil)
host_kernel_function(dp_frame_allocator_wrap mm/frame_allocator.cpp "inline void ReserveRange" dp_fa_reserve_range)
host_kernel_function(dp_frame_allocator_wrap mm/frame_allocator.cpp "u64 ComputeHighestUsableAddr" dp_fa_compute_highest)
host_kernel_function(dp_frame_allocator_wrap mm/frame_allocator.cpp "bool SlidBlobRange" dp_fa_slid_blob_range)
host_kernel_function(dp_frame_allocator_wrap mm/frame_allocator.cpp "u64 FindBitmapHome" dp_fa_find_bitmap_home)
host_kernel_function(dp_frame_allocator_wrap mm/frame_allocator.cpp "void FreeAvailableMmapEntry" dp_fa_free_avail_entry)
host_kernel_function(dp_frame_allocator_wrap mm/frame_allocator.cpp "void FrameAllocatorBuildNumaRanges" dp_fa_build_numa)

add_host_test(dp_copytouser_cow)
target_compile_definitions(test_dp_copytouser_cow PRIVATE DUETOS_HOST_TEST=1)

# L16 (usb-audio-no-isoch): honest UsbAudioHasActiveOutput gate + UsbAudioIsochFillPacket
# pacer integration (drain, silence underrun, 44.1 kHz rate change, tight MPS clamp).
add_host_test(usb_audio_isoch_gate)
target_compile_definitions(test_usb_audio_isoch_gate PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_usb_audio_isoch_gate
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_audio.cpp"
)

# L16 (xhci isoch): unified IN/OUT xHCI isochronous transfer surface, context
# encoders, drop-endpoint Input Context, orphan Transfer Event filter, and
# in-order TD retire count.
add_host_test(xhci_isoch)
target_compile_definitions(test_xhci_isoch PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_xhci_isoch
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_event.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_xfer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_control.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ep_recover.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_context.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_isoch.cpp"
)
target_link_libraries(test_xhci_isoch PRIVATE Threads::Threads)

# L16 (btusb-fw-not-downloaded): Realtek epatch v1 project/chip selection,
# multi-record backward extension parser, 0xFC6D Read ROM Version, and 0xFC20
# download framing (wrap 0x7F -> 1, exact 252-byte empty final fragment).
add_host_test(btusb_rtl)
target_compile_definitions(test_btusb_rtl PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_btusb_rtl
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/btusb_rtl.cpp"
)

# L16 (sco-no-isoch): Bluetooth SCO-over-isoch reassembler, segmenter,
# ScoManager::SendAudio round-trip, and btusb interface-1 alt parser.
add_host_test(bt_sco_isoch)
target_compile_definitions(test_bt_sco_isoch PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_bt_sco_isoch
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/sco.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/btusb.cpp"
)

# FIX-dp-kshell: Deep Pass kernel shell security & memory-safety regressions
# (db:s37:00..02, gm:s37:00..06, gm:s38:01). Production handlers compiled
# verbatim against fakes under ASan+UBSan, plus structural wiring contract.
# Uses GNU __attribute__((noinline)) in test_shell_dp_kshell.cpp.
if(NOT MSVC)
add_host_test(shell_dp_kshell)
target_compile_definitions(test_shell_dp_kshell PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_shell_dp_kshell PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-function)
endif()
host_kernel_function(shell_dp_kshell shell/shell_pathutil.cpp "const char* TmpLeaf" dp_ks_tmp_leaf)
host_kernel_function(shell_dp_kshell shell/shell_pathutil.cpp "const char* FatLeaf" dp_ks_fat_leaf)
host_kernel_function(shell_dp_kshell shell/shell_pathutil.cpp "const char* DiskAliasPath" dp_ks_disk_alias)
host_kernel_function(shell_dp_kshell shell/shell_pathutil.cpp "bool ParseU64Str" dp_ks_parse_u64)
host_kernel_function(shell_dp_kshell shell/shell_display.cpp "void CmdAutonomic" dp_ks_cmd_autonomic)
host_kernel_function(shell_dp_kshell shell/shell_display.cpp "void B64EncodeTriple" dp_ks_b64_triple)
host_kernel_function(shell_dp_kshell shell/shell_display.cpp "bool EmitBase64Serial" dp_ks_emit_b64)
host_kernel_function(shell_dp_kshell shell/shell_display.cpp "u32 BuildPpmHeader" dp_ks_build_ppm)
host_kernel_function(shell_dp_kshell shell/shell_display.cpp "void CmdFbdump" dp_ks_cmd_fbdump)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "u16 LeU16" dp_ks_le_u16)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "u32 LeU32" dp_ks_le_u32)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "u64 LeU64" dp_ks_le_u64)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "const char* ElfTypeName" dp_ks_elf_type_name)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "const char* ElfMachineName" dp_ks_elf_machine_name)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "const char* ElfPtypeName" dp_ks_elf_ptype_name)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "void CmdReadelf" dp_ks_cmd_readelf)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "duetos::core::CapSet ShellPeerLaunchCaps" dp_ks_peer_launch_caps)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "const char* StripFatVolumePrefix" dp_ks_strip_fat_prefix)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "void FormatShellPeCmdline" dp_ks_format_pe_cmdline)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "bool ShellSpawnExternalStage" dp_ks_spawn_external_stage)
host_kernel_function(shell_dp_kshell shell/shell_exec.cpp "void CmdPeexec" dp_ks_cmd_peexec)
host_kernel_function(shell_dp_kshell shell/shell_filesystem.cpp "void CmdCat" dp_ks_cmd_cat)
host_kernel_function(shell_dp_kshell shell/shell_filesystem.cpp "void CmdFatcat" dp_ks_cmd_fatcat)
host_kernel_function(shell_dp_kshell shell/shell_fsio.cpp "bool ShellStreamFat32" dp_ks_stream_fat32)
host_kernel_function(shell_dp_kshell shell/shell_debug.cpp "void CmdTracerDump" dp_ks_cmd_tracer_dump)
host_kernel_function(shell_dp_kshell shell/shell_debug.cpp "u32 ParseTracerKind" dp_ks_parse_tracer_kind)
host_kernel_function(shell_dp_kshell shell/shell_debug.cpp "void CmdTracerKind" dp_ks_cmd_tracer_kind)
host_kernel_function(shell_dp_kshell shell/shell_debug.cpp "void CmdTracer" dp_ks_cmd_tracer)
host_kernel_function(shell_dp_kshell shell/shell_debug.cpp "void CmdPerfDump" dp_ks_cmd_perf_dump)
host_kernel_function(shell_dp_kshell shell/shell_debug.cpp "void CmdPerf" dp_ks_cmd_perf)
host_kernel_function(shell_dp_kshell shell/shell_complete.cpp "void ExtendLine" dp_ks_extend_line)
host_kernel_function(shell_dp_kshell shell/shell_complete.cpp "bool NamePrefixMatch" dp_ks_name_prefix_match)
fuvm_extract_span(
    shell_dp_kshell
    shell/shell_complete.cpp
    "struct CompleteCandidate\n{"
    "    Prompt();\n    ShellEchoInputMasked();\n}"
    dp_ks_complete_path
)
endif()

add_test(
    NAME shell_dp_kshell_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-shell-dp-kshell-contract.py"
)

# Deep Pass FIX-dp-win32-libs: behavioral host tests for Win32 userland DLL
# high-severity findings (advapi32/32, ntdll/32, ole32, msvcrt, ucrtbase/32,
# kernel32/32, steam_api/32, winhttp).
add_host_test(dp_win32_ole32)
if(NOT MSVC)
    target_compile_options(
        test_dp_win32_ole32
        PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function -Wno-unused-variable
                -Wno-pedantic -Wno-old-style-cast
    )
endif()

if(NOT MSVC)
    set(_dp_win32_c_flags
        -fno-builtin -Wno-conversion -Wno-sign-conversion -Wno-sign-compare -Wno-shadow -Wno-pedantic
        -Wno-incompatible-pointer-types -Wno-unused-function -Wno-unused-variable -Wno-unused-parameter
        -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast -Wno-cast-function-type -Wno-attributes
    )
    if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
        list(APPEND _dp_win32_c_flags -Wno-builtin-declaration-mismatch)
    endif()
    foreach(_dpw advapi32 advapi32_32 ntdll_32 winhttp wininet kernel32_32 kernel32_32_fs steam steam_32
                 kernel32_sync kernel32_locale kernel32_io kernel32_fs kernel32_core kernel32_mod shlwapi)
        add_executable(test_dp_win32_${_dpw} test_dp_win32_${_dpw}.c)
        target_compile_options(test_dp_win32_${_dpw} PRIVATE ${_dp_win32_c_flags})
        add_test(NAME dp_win32_${_dpw} COMMAND test_dp_win32_${_dpw})
    endforeach()

    # The current directory and the name resolver of kernel32, with the slot in
    # the proc-env page that holds the directory replaced by a buffer.
    set(_k32_path_src k32_path_unit.c)

    # Every kernel32 call that takes a file name, over every form of name: the
    # shipping sources linked together, only the syscalls replaced.
    add_executable(test_k32_names test_k32_names.c k32_names_fs_unit.c k32_names_io_unit.c k32_names_mod_unit.c
                                  ${_k32_path_src})
    target_compile_options(test_k32_names PRIVATE ${_dp_win32_c_flags} -ffunction-sections -fdata-sections)
    target_link_options(test_k32_names PRIVATE "-Wl,--gc-sections")
    add_test(NAME k32_names COMMAND test_k32_names)
    # The current directory, read by one thread while another one changes it.
    add_executable(test_k32_directory_threads test_k32_directory_threads.c ${_k32_path_src})
    target_compile_options(test_k32_directory_threads PRIVATE ${_dp_win32_c_flags})
    target_link_libraries(test_k32_directory_threads PRIVATE Threads::Threads)
    add_test(NAME k32_directory_threads COMMAND test_k32_directory_threads)
    # Timers and registered waits of kernel32, with real threads.
    add_executable(test_kernel32_timer test_kernel32_timer.c)
    target_compile_options(test_kernel32_timer PRIVATE ${_dp_win32_c_flags})
    target_link_libraries(test_kernel32_timer PRIVATE Threads::Threads)
    add_test(NAME kernel32_timer COMMAND test_kernel32_timer)
    add_executable(test_d3dcompile_file test_d3dcompile_file.c)
    target_compile_options(test_d3dcompile_file PRIVATE ${_dp_win32_c_flags})
    add_test(NAME d3dcompile_file COMMAND test_d3dcompile_file)

    # w-win-misc: registry text is UTF-8 in the store, 1252 for A and UTF-16 for W and Nt callers.
    foreach(_regt advapi32 advapi32_32 ntdll)
        string(REPLACE "_32" "" _regt_src ${_regt})
        add_executable(test_reg_text_${_regt} test_reg_text_${_regt_src}.c)
        target_compile_options(test_reg_text_${_regt} PRIVATE ${_dp_win32_c_flags})
        add_test(NAME reg_text_${_regt} COMMAND test_reg_text_${_regt})
    endforeach()
    target_compile_definitions(test_reg_text_advapi32_32 PRIVATE REG_TEXT_32=1)

    add_executable(test_kernel32_32_named_sync test_kernel32_32_named_sync.c)
    target_compile_options(test_kernel32_32_named_sync PRIVATE ${_dp_win32_c_flags})
    add_test(NAME kernel32_32_named_sync COMMAND test_kernel32_32_named_sync)

    add_executable(test_kernel32_32_pipe test_kernel32_32_pipe.c)
    target_compile_options(test_kernel32_32_pipe PRIVATE ${_dp_win32_c_flags})
    add_test(NAME kernel32_32_pipe COMMAND test_kernel32_32_pipe)

    # The Windows end of the "Linux ELF | Windows PE" boot smoke, on a mock kernel32.
    add_executable(test_interop_pe_consumer test_interop_pe_consumer.c)
    target_compile_options(test_interop_pe_consumer PRIVATE ${_dp_win32_c_flags})
    add_test(NAME interop_pe_consumer COMMAND test_interop_pe_consumer)

    add_executable(
        test_dp_win32_ntdll
        test_dp_win32_ntdll.c
        dp_win32_ntdll_info_unit.c
        dp_win32_ntdll_facades_unit.c
        dp_win32_ntdll_token_unit.c
    )
    target_compile_options(test_dp_win32_ntdll PRIVATE ${_dp_win32_c_flags})
    add_test(NAME dp_win32_ntdll COMMAND test_dp_win32_ntdll)

    # v-cve-win32: a PreviousState that is too small is reported as such by both advapi32 DLLs.
    add_executable(test_win32_token_prev_small test_win32_token_prev_small.c)
    target_compile_options(test_win32_token_prev_small PRIVATE ${_dp_win32_c_flags})
    add_test(NAME win32_token_prev_small COMMAND test_win32_token_prev_small)
    add_executable(test_win32_token_prev_small_32 test_win32_token_prev_small.c)
    target_compile_definitions(test_win32_token_prev_small_32 PRIVATE TOKEN_TEST_32=1)
    target_compile_options(test_win32_token_prev_small_32 PRIVATE ${_dp_win32_c_flags})
    add_test(NAME win32_token_prev_small_32 COMMAND test_win32_token_prev_small_32)

    add_executable(test_ntdll_object_names test_ntdll_object_names.c)
    target_compile_options(test_ntdll_object_names PRIVATE ${_dp_win32_c_flags})
    add_test(NAME ntdll_object_names COMMAND test_ntdll_object_names)

    add_executable(test_dp_win32_msvcrt test_dp_win32_msvcrt.c dp_win32_msvcrt_unit.c)
    target_compile_options(test_dp_win32_msvcrt PRIVATE ${_dp_win32_c_flags})
    add_test(NAME dp_win32_msvcrt COMMAND test_dp_win32_msvcrt)

    add_executable(test_dp_win32_ucrtbase test_dp_win32_ucrtbase.c dp_win32_ucrtbase_unit.c)
    target_compile_options(test_dp_win32_ucrtbase PRIVATE ${_dp_win32_c_flags})
    add_test(NAME dp_win32_ucrtbase COMMAND test_dp_win32_ucrtbase)

    add_executable(test_dp_win32_ucrtbase_32 test_dp_win32_ucrtbase_32.c dp_win32_ucrtbase_32_unit.c)
    target_compile_options(test_dp_win32_ucrtbase_32 PRIVATE ${_dp_win32_c_flags})
    add_test(NAME dp_win32_ucrtbase_32 COMMAND test_dp_win32_ucrtbase_32)

    add_executable(test_dp_win32_msvcrt_32 test_dp_win32_msvcrt_32.c dp_win32_msvcrt_32_unit.c
                   dp_win32_msvcrt_32_wide_unit.c)
    target_compile_options(test_dp_win32_msvcrt_32 PRIVATE ${_dp_win32_c_flags})
    add_test(NAME dp_win32_msvcrt_32 COMMAND test_dp_win32_msvcrt_32)

    # x64 process-fatal paths, observed as the syscalls they really issue
    # (dp_win32_int80_trap.h: seccomp on the i386 entry, x86-64 Linux only).
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        add_executable(
            test_dp_win32_fatal_exit
            test_dp_win32_fatal_exit.c
            dp_win32_fatal_vcruntime_unit.c
            dp_win32_fatal_msvcp140_unit.c
            dp_win32_fatal_ntdll_unit.c
            dp_win32_fatal_rpcrt4_unit.c
        )
        target_compile_options(test_dp_win32_fatal_exit PRIVATE ${_dp_win32_c_flags} -ffunction-sections -fdata-sections)
        target_link_options(test_dp_win32_fatal_exit PRIVATE -Wl,--gc-sections)
        add_test(NAME dp_win32_fatal_exit COMMAND test_dp_win32_fatal_exit)

        # The same for every PE32 way out (loader-2-1).
        set(_pe32_exit_srcs test_pe32_process_exit_dlls.c)
        foreach(_pe32u kernel32 kernel32_sync msvcrt ucrtbase ntdll vcruntime)
            list(APPEND _pe32_exit_srcs pe32_exit_${_pe32u}_unit.c)
        endforeach()
        add_executable(test_pe32_process_exit_dlls ${_pe32_exit_srcs})
        target_compile_options(test_pe32_process_exit_dlls PRIVATE ${_dp_win32_c_flags} -Wno-undefined-internal
                               -Wno-invalid-noreturn -ffunction-sections -fdata-sections)
        target_link_options(test_pe32_process_exit_dlls PRIVATE -Wl,--gc-sections)
        add_test(NAME pe32_process_exit_dlls COMMAND test_pe32_process_exit_dlls)
    endif()

    # DP-02: network byte order, localhost matching and the PE32 Winsock /
    # IP Helper layouts, on both ws2_32 sources. The third runs the overlapped
    # calls and their worker against a socket with SO_RCVTIMEO / SO_SNDTIMEO.
    foreach(_dpn ws2_32_addr ws2_32_32_layout ws2_32_overlapped_timeout)
        add_executable(test_dp_${_dpn} test_dp_${_dpn}.c)
        target_compile_options(test_dp_${_dpn} PRIVATE ${_dp_win32_c_flags})
        add_test(NAME dp_${_dpn} COMMAND test_dp_${_dpn})
    endforeach()
    # DP-03: the handle-allocation cases run threads.
    target_link_libraries(test_dp_win32_winhttp PRIVATE Threads::Threads)
    target_link_libraries(test_dp_win32_wininet PRIVATE Threads::Threads)
endif()

# Wave 9 LG-native-libc (B36/U18 + B39/U16/U17): kernel ProcessExitTimeSnapshot,
# ElfBuildNativeInitialStack, ComputeNativeStackPagesForBudget, native ELF
# cmdline tokenization, and userland/shell/shell.c main(argc, argv, envp) +
# DUET_PTS wiring.
# Uses GNU __atomic_load / __atomic_load_n in test_lg_native_libc.cpp & process.cpp.
if(NOT MSVC)
add_host_test(lg_native_libc)
target_compile_definitions(test_lg_native_libc PRIVATE DUETOS_HOST_TEST=1 DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
host_kernel_function(lg_native_libc proc/process.cpp "u32 ProcessWin32ExitCodeSnapshot" lg_win32_exit_code)
host_kernel_function_optional(lg_native_libc proc/process.cpp "i64 ProcessExitTimeSnapshot" lg_exit_time_snapshot)
host_kernel_function_optional(lg_native_libc proc/spawn.cpp "u64 ComputeNativeStackPagesForBudget" lg_native_stack_pages)
host_kernel_function(lg_native_libc subsystems/win32/spawn_syscall.cpp "u64 TokenizeCmdlineForElf" lg_tokenize_cmdline)
endif()

# Wave 9 LG-native-libc: real userland/libc/src/syscall.c (`duet_process_wait`
# exit-code-259 completion via ProcessTimes) + real assembled `crt0.S` execution
# on x86-64 hosts. Skipped on MSVC (GNU inline asm / LP64 / AT&T x86-64 .S).
if(NOT MSVC)
    add_library(duet_libc_syscall_host OBJECT "${CMAKE_SOURCE_DIR}/../../userland/libc/src/syscall.c")
    target_include_directories(duet_libc_syscall_host PRIVATE "${CMAKE_SOURCE_DIR}/../../userland/libc/include")
    target_compile_options(duet_libc_syscall_host PRIVATE -ffreestanding -fno-builtin -Wno-conversion -Wno-sign-conversion)
    target_compile_definitions(
        duet_libc_syscall_host
        PRIVATE
            DUET_LIBC_HOST_TEST=1
            read=duet_libc_host_read
            write=duet_libc_host_write
            close=duet_libc_host_close
            exit=duet_libc_host_exit
            getpid=duet_libc_host_getpid
    )
    set(LG_CRT0_TEST_OBJ "")
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        set(LG_CRT0_TEST_OBJ "${CMAKE_CURRENT_BINARY_DIR}/duet_crt0_test.o")
        add_custom_command(
            OUTPUT "${LG_CRT0_TEST_OBJ}"
            COMMAND "${CMAKE_C_COMPILER}" -c -D_start=duet_crt0_test_start -Dmain=duet_crt0_test_capture
                    "${CMAKE_SOURCE_DIR}/../../userland/libc/src/crt0.S" -o "${LG_CRT0_TEST_OBJ}"
            DEPENDS "${CMAKE_SOURCE_DIR}/../../userland/libc/src/crt0.S"
            COMMENT "Assembling userland/libc/src/crt0.S for host execution test"
            VERBATIM
        )
    endif()
    add_executable(test_lg_libc_wait_crt0 test_lg_libc_wait_crt0.c $<TARGET_OBJECTS:duet_libc_syscall_host> ${LG_CRT0_TEST_OBJ})
    if(LG_CRT0_TEST_OBJ)
        target_compile_definitions(test_lg_libc_wait_crt0 PRIVATE DUET_CRT0_EXEC_TEST=1)
    endif()
    add_test(NAME lg_libc_wait_crt0 COMMAND test_lg_libc_wait_crt0)
endif()

# FIX-dp-fat32-ntfs-route: FAT32 BPB escape (db:s23:00), overwrite-rename preservation
# (gm:s23:04), collision-free wired owned registry (gm:s23:05), replace alias rejection
# (gm:s23:11), and trim root-cluster guard (gm:s23:22).
# Uses GNU __atomic_* intrinsics in fat32_write.cpp.
if(NOT MSVC)
add_host_test(dp_fat32_security)
target_compile_definitions(
    test_dp_fat32_security
    PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1 DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)
target_sources(
    test_dp_fat32_security
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
)
target_link_libraries(test_dp_fat32_security PRIVATE Threads::Threads)
endif()

# FIX-dp-fat32-ntfs-route: NTFS rename-overwrite rollback (db:s24:01), $INDEX_ROOT
# splice/spill/large-dir bounds (gm:s24:00..02), GrowMftTable $BITMAP bounds (gm:s24:03),
# and initialized_size < size_bytes stale-data leak prevention (gm:s24:04).
if(NOT MSVC)
add_host_test(dp_ntfs_write_security)
target_compile_definitions(
    test_dp_ntfs_write_security
    PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1 DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)
target_include_directories(
    test_dp_ntfs_write_security
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs_rust/include"
)
target_sources(
    test_dp_ntfs_write_security
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/ntfs_write.cpp"
)
add_dependencies(test_dp_ntfs_write_security duetos_fs_ntfs_ext4_host_rust)
target_link_libraries(
    test_dp_ntfs_write_security
    PRIVATE "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}" Threads::Threads
)
set_property(
    TARGET test_dp_ntfs_write_security
    APPEND PROPERTY LINK_DEPENDS "${DUETOS_FS_NTFS_EXT4_HOST_STATICLIB}"
)
endif()

# d-rofs: the shell's cat reads exFAT, ext4 and NTFS files, VfsCatNode extracted
# verbatim from kernel/shell/shell_filesystem.cpp.
add_host_test(shell_cat_foreign_rofs)
target_compile_definitions(test_shell_cat_foreign_rofs PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(shell_cat_foreign_rofs shell/shell_filesystem.cpp "ShellReadStatus VfsStreamNode" scf_stream_node)
host_kernel_function(shell_cat_foreign_rofs shell/shell_fsio.cpp "ShellReadStatus ShellStreamFat32File" scf_stream_fat32_file)
host_kernel_function(shell_cat_foreign_rofs shell/shell_filesystem.cpp "bool VfsCatNode" scf_vfs_cat_node)
host_kernel_function(shell_cat_foreign_rofs shell/shell_fsio.cpp "bool ShellStreamFat32" scf_stream_fat32)
host_kernel_function(shell_cat_foreign_rofs shell/shell_filesystem.cpp "void CmdFatcat" scf_cmd_fatcat)
fuvm_extract_span(shell_cat_foreign_rofs shell/shell_wget.cpp "void WriteHex2Lower(u8 b)" "bool XxdChunkCb(const u8* data, u64 len, void* ctx)" scf_xxd_rows)
host_kernel_function(shell_cat_foreign_rofs shell/shell_wget.cpp "bool XxdChunkCb" scf_xxd_chunk)

# FL-1222-shell-512: no shell command acts on part of a file without saying so.
# The commands and the readers under them, extracted verbatim, over a fake mount
# table. A part that may not exist in a given design is extracted only if found.
function(swf_span source begin_marker end_marker output)
    set(path "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${source}")
    file(READ "${path}" contents)
    string(FIND "${contents}" "${begin_marker}" start)
    if(start LESS 0)
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${path}")
        file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${output}.inc" CONTENT "\n")
        target_include_directories(test_shell_whole_file PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    else()
        fuvm_extract_span(shell_whole_file ${source} "${begin_marker}" "${end_marker}" ${output})
    endif()
endfunction()
add_host_test(shell_whole_file)
target_compile_definitions(test_shell_whole_file PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_shell_whole_file PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-function)
endif()
target_sources(
    test_shell_whole_file
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_pathutil.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_depth.cpp"
)
target_link_libraries(test_shell_whole_file PRIVATE Threads::Threads)
host_kernel_function(shell_whole_file shell/shell_script.cpp "u32 ScriptSplitLines" swf_script_split)
host_kernel_function(shell_whole_file shell/shell_fsio.cpp "u32 ReadFileToBuf" swf_read_file_to_buf)
host_kernel_function(shell_whole_file shell/shell_fsio.cpp "bool ShellStreamFat32" swf_stream_fat32)
host_kernel_function(shell_whole_file shell/shell_fsio.cpp "u32 SliceLines" swf_slice_lines)
host_kernel_function_optional(shell_whole_file shell/shell_fsio.cpp "ShellReadStatus ShellStreamFat32File" swf_stream_fat32_file)
host_kernel_function_optional(shell_whole_file shell/shell_fsio.cpp "ShellReadStatus ShellStreamFile" swf_stream_file)
host_kernel_function_optional(shell_whole_file shell/shell_fsio.cpp "void ShellReportRead" swf_report_read)
host_kernel_function_optional(shell_whole_file shell/shell_fsio.cpp "ShellFileBody::~ShellFileBody" swf_body_dtor)
host_kernel_function_optional(shell_whole_file shell/shell_fsio.cpp "ShellAppend ShellFileBody::Append" swf_body_append)
host_kernel_function_optional(shell_whole_file shell/shell_fsio.cpp "bool ShellFileBody::Load" swf_body_load)
host_kernel_function_optional(shell_whole_file shell/shell_fsio.cpp "bool ShellPrintBytes" swf_print_bytes)
host_kernel_function_optional(shell_whole_file shell/shell_fsio.cpp "ShellLineTable::~ShellLineTable" swf_table_dtor)
host_kernel_function_optional(shell_whole_file shell/shell_fsio.cpp "bool ShellLineTable::Build" swf_table_build)
host_kernel_function_optional(shell_whole_file shell/shell_filesystem.cpp "ShellReadStatus VfsStreamNode" swf_stream_node)
host_kernel_function(shell_whole_file shell/shell_filesystem.cpp "u32 ParseLineCount" swf_line_count)
host_kernel_function(shell_whole_file shell/shell_filesystem.cpp "bool SubstringPresent" swf_substring)
host_kernel_function(shell_whole_file shell/shell_filesystem.cpp "int LineCompare" swf_line_compare)
swf_span(shell/shell_filesystem.cpp "struct HeadCtx" "\n};" swf_head_ctx)
host_kernel_function_optional(shell_whole_file shell/shell_filesystem.cpp "bool HeadChunkCb" swf_head_cb)
host_kernel_function(shell_whole_file shell/shell_filesystem.cpp "void CmdHead" swf_cmd_head)
host_kernel_function(shell_whole_file shell/shell_filesystem.cpp "void CmdSort" swf_cmd_sort)
host_kernel_function(shell_whole_file shell/shell_filesystem.cpp "void CmdUniq" swf_cmd_uniq)
swf_span(shell/shell_filesystem.cpp "struct GrepCtx" "\n};" swf_grep_ctx)
host_kernel_function_optional(shell_whole_file shell/shell_filesystem.cpp "void GrepFlushLine" swf_grep_flush)
host_kernel_function_optional(shell_whole_file shell/shell_filesystem.cpp "bool GrepChunkCb" swf_grep_cb)
host_kernel_function(shell_whole_file shell/shell_filesystem.cpp "void CmdGrep" swf_cmd_grep)
swf_span(shell/shell_utilities.cpp "static u32 Fnv1a32" "\n}" swf_fnv)
host_kernel_function_optional(shell_whole_file shell/shell_utilities.cpp "bool ChecksumChunkCb" swf_checksum_cb)
host_kernel_function(shell_whole_file shell/shell_utilities.cpp "void CmdChecksum" swf_cmd_checksum)
host_kernel_function(shell_whole_file shell/shell_utilities.cpp "void CmdTac" swf_cmd_tac)
host_kernel_function(shell_whole_file shell/shell_dispatch.cpp "void CmdSource" swf_cmd_source)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void WriteHexLower" swf_hex_lower)
swf_span(shell/shell_wget.cpp "struct Sha256StreamCtx" "\n};" swf_sha_ctx)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "bool Sha256ChunkCb" swf_sha_cb)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void CmdSha256Sum" swf_cmd_sha)
swf_span(shell/shell_wget.cpp "struct WcCtx" "\n};" swf_wc_ctx)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void WcAccumulate" swf_wc_accumulate)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "bool WcChunkCb" swf_wc_cb)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void CmdWc" swf_cmd_wc)
host_kernel_function_optional(shell_whole_file shell/shell_wget.cpp "u8* ReadAnyFile" swf_read_any)
swf_span(shell/shell_wget.cpp "struct CrcStreamCtx" "\n};" swf_crc_ctx)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "bool CrcChunkCb" swf_crc_cb)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void CmdCrc32" swf_cmd_crc)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void CmdCmp" swf_cmd_cmp)
host_kernel_function(shell_whole_file shell/shell_filesystem.cpp "void CmdTail" swf_cmd_tail)
swf_span(shell/shell_utilities.cpp "struct NlCtx" "\n};" swf_nl_ctx)
host_kernel_function(shell_whole_file shell/shell_utilities.cpp "void NlNumber" swf_nl_number)
host_kernel_function(shell_whole_file shell/shell_utilities.cpp "bool NlChunkCb" swf_nl_cb)
host_kernel_function(shell_whole_file shell/shell_utilities.cpp "void CmdNl" swf_cmd_nl)
host_kernel_function(shell_whole_file shell/shell_utilities.cpp "void CmdRev" swf_cmd_rev)
host_kernel_function(shell_whole_file shell/shell_utilities.cpp "void CmdHexdump" swf_cmd_hexdump)
host_kernel_function(shell_whole_file shell/shell_utilities.cpp "void CmdMan" swf_cmd_man)
host_kernel_function(shell_whole_file shell/shell_extra.cpp "void CmdDu" swf_cmd_du)
swf_span(shell/shell_wget.cpp "constexpr char kB64Alphabet" "\";" swf_b64_alphabet)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "i32 B64DecodeChar" swf_b64_char)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "u32 Base64Encode" swf_b64_encode)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "u32 Base64Decode" swf_b64_decode)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void CmdBase64" swf_cmd_base64)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void WriteHex2Lower" swf_hex2)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void WriteHex8Lower" swf_hex8)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void DumpXxdRow" swf_xxd_row)
swf_span(shell/shell_wget.cpp "struct XxdStreamCtx" "\n};" swf_xxd_ctx)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "bool XxdChunkCb" swf_xxd_cb)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void CmdXxd" swf_cmd_xxd)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "bool ContainsByte" swf_contains_byte)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "i32 IndexOfByte" swf_index_of_byte)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void CmdTr" swf_cmd_tr)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void CmdDd" swf_cmd_dd)
host_kernel_function(shell_whole_file shell/shell_wget.cpp "void CmdTee" swf_cmd_tee)
# Script block nesting is capped per chain (real shell_script.cpp).
add_host_test(shell_script_depth)
target_compile_definitions(test_shell_script_depth PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_shell_script_depth
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_script.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_depth.cpp"
)
host_kernel_function(shell_script_depth shell/shell_interrupt.cpp "bool ShellInterruptRequested" ssd_interrupt_requested)
host_kernel_function(shell_script_depth shell/shell_extra.cpp "void CmdPause" ssd_cmd_pause)
# drsh ends a running command when its session stops or the peer closes.
add_host_test(shell_drsh_stop)
target_compile_definitions(test_shell_drsh_stop PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_shell_drsh_stop PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_depth.cpp")
target_link_libraries(test_shell_drsh_stop PRIVATE Threads::Threads)
host_kernel_function(shell_drsh_stop shell/shell_interrupt.cpp "bool ShellStopRequested" sds_stop_requested)
fuvm_extract_span(shell_drsh_stop net/drsh/drsh_internal.h "struct DrshTransport" "\n};" sds_transport)
fuvm_extract_span(shell_drsh_stop net/drsh/drsh_shell.cpp "struct RemoteStop" "\n};" sds_remote_stop)
host_kernel_function(shell_drsh_stop net/drsh/drsh_shell.cpp "bool RemoteStopRequested" sds_remote_stop_fn)

# FL-1223-drsh-fin: a closed client ends a running command, a half-closed one gets its result.
add_host_test(drsh_fin_probe)
target_compile_definitions(test_drsh_fin_probe PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_drsh_fin_probe PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_auth.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_crypto.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_shell.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/net/drsh/drsh_transport.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_depth.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/p256.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/spake2plus.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)

# FIX-dp-fat32-ntfs-route: file_route read-only mount enforcement (gm:s23:00),
# canary/persistence + DuetFS inode canary tracking (gm:s23:01), and RamVol
# handle is_canary stamping (gm:s23:02), extracted verbatim from kernel/fs/file_route.cpp.
add_host_test(dp_file_route_security)
target_compile_definitions(test_dp_file_route_security PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(dp_file_route_security fs/file_route.cpp "u32 ApplyReadOnlyMountAccess" dpfr_ro_access_helper)
host_kernel_function_optional(dp_file_route_security fs/file_route.cpp "bool CheckOrNoteCanaryDuetNode" dpfr_canary_node_helpers)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool ParseDiskPath" dpfr_parse_disk_path)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool ParseDuetFsPathForOp" dpfr_parse_duetfs_path)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool DuetFsResolvedMatchesPin" dpfr_duetfs_matches_pin)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool ParseRamVolPath" dpfr_parse_ramvol_path)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool ParseNtfsPath" dpfr_parse_ntfs_path)
host_kernel_function_optional(dp_file_route_security fs/file_route.cpp "bool ParseExfatPath" dpfr_parse_exfat_path)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool IsLiveFileKind" dpfr_is_live_file_kind)
host_kernel_function(dp_file_route_security fs/file_route.cpp "u64 DeliverRegularRead" dpfr_deliver_regular_read)
host_kernel_function(dp_file_route_security fs/file_route.cpp "u64 HandleSize" dpfr_handle_size)
host_kernel_function(dp_file_route_security fs/file_route.cpp "static u64 ReadForProcessImpl" dpfr_read_for_process_impl)
host_kernel_function(dp_file_route_security fs/file_route.cpp "u64 ReadForProcess" dpfr_read_for_process)
host_kernel_function(dp_file_route_security fs/file_route.cpp "u64 DuplicateForChild" dpfr_duplicate_for_child)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool AllowRenameEndpoints" dpfr_allow_rename_endpoints)
host_kernel_function(dp_file_route_security fs/file_route.cpp "u64 OpenForProcess" dpfr_open_for_process)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool FileWriteKindRequiresFsWriteCap" dpfr_file_write_cap_kind)
host_kernel_function(dp_file_route_security fs/file_route.cpp "static u64 WriteForProcessImpl" dpfr_write_for_process_impl)
host_kernel_function(dp_file_route_security fs/file_route.cpp "u64 WriteForProcess" dpfr_write_for_process)
host_kernel_function(dp_file_route_security fs/file_route.cpp "u64 WriteAtForProcess" dpfr_write_at_for_process)
host_kernel_function(dp_file_route_security fs/file_route.cpp "u64 TruncateForProcess" dpfr_truncate_handle)
host_kernel_function(dp_file_route_security fs/file_route.cpp "u64 CreateForProcess" dpfr_create_for_process)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool FileTimesForProcess" dpfr_file_times)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool UnlinkForProcess" dpfr_unlink_for_process)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool RenameForProcess" dpfr_rename_for_process)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool MkdirForProcess" dpfr_mkdir_for_process)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool RmdirForProcess" dpfr_rmdir_for_process)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool TruncateForProcess" dpfr_truncate_path)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool SymlinkForProcess" dpfr_symlink_for_process)
host_kernel_function(dp_file_route_security fs/file_route.cpp "bool LinkForProcess" dpfr_link_for_process)

# FIX-w8-followup-hardening (gm:s25:00..01, FL-w7-pr4-merge-followups,
# FL-w6-pr3-merge-followups #4/#5, FL-x86-rflags-nt-exceptions, FL-ci-pci-rescan-gate-flake).
add_host_test(w8_vfs_mount_snapshot)
target_compile_definitions(test_w8_vfs_mount_snapshot PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_w8_vfs_mount_snapshot PRIVATE Threads::Threads)
host_kernel_function(w8_vfs_mount_snapshot fs/vfs.cpp "bool ConsiderVisibleMount" w8_vfs_consider_visible_mount)
host_kernel_function(w8_vfs_mount_snapshot fs/vfs.cpp "bool VfsMountResolveVisibleCopy" w8_vfs_resolve_visible_copy)

add_host_test(w8_runtime_checker_sfmask)
target_compile_definitions(test_w8_runtime_checker_sfmask PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(w8_runtime_checker_sfmask diag/runtime_checker.cpp "bool HealSyscallMsrs" w8_rc_heal_syscall_msrs)
host_kernel_function(w8_runtime_checker_sfmask diag/runtime_checker.cpp "bool CheckSyscallMsrs" w8_rc_check_syscall_msrs)

add_host_test(w8_linux_followup_handlers)
target_compile_definitions(test_w8_linux_followup_handlers PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(w8_linux_followup_handlers subsystems/linux/syscall_file.cpp "i64 DoClose" w8_linux_do_close)
host_kernel_function(w8_linux_followup_handlers subsystems/linux/syscall_fs_mut.cpp "i64 TouchFd" w8_linux_touch_fd)

if(Python3_FOUND)
    add_test(
        NAME w8_followup_hardening_contract
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-w8-followup-hardening-contract.py"
    )
endif()

# FIX-dp-xhci-usb (gm:s18:00..02): XhciShutdownLocked MMIO bounds + surprise-
# removal guard, AC64=0 Bulk/IntrIn/IntrOut pin, and locked/gen-checked poll
# ring dereference with TSan concurrency coverage. Uses __atomic builtins in
# xhci_init.cpp/test body, so skipped under cl.exe (matching xhci_controller_frames).
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
add_host_test(xhci_dp_s18)
target_compile_definitions(test_xhci_dp_s18 PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_xhci_dp_s18
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ring.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_event.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_xfer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_control.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ep_recover.cpp"
)
host_kernel_function(
    xhci_dp_s18
    drivers/usb/xhci_init.cpp
    "::duetos::core::Result<void> XhciShutdownLocked"
    xhci_shutdown_locked
)
target_link_libraries(test_xhci_dp_s18 PRIVATE Threads::Threads)
endif()

# FIX-dp-xhci-usb (FL-dp-kshell-followups / db:s37:00 secondary / gm:s21:15 /
# db:s21:06): synchronized single-word atomic PolicyConfigSnapshot publication
# for PolicyMode + ShieldConfig (coherence + TSan multi-thread race test).
add_host_test(policy_shield_snapshot)
target_compile_definitions(test_policy_shield_snapshot PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_policy_shield_snapshot
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/env/policy_shield.cpp"
)
target_link_libraries(test_policy_shield_snapshot PRIVATE Threads::Threads)

# FIX-dp-xhci-usb structural contract for xhci_init/xhci_xfer + policy_shield.
add_test(
    NAME xhci_dp_s18_contract
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-xhci-dp-s18-contract.py"
)

# Deep Pass FIX-dp-sec-core-diag: security/audit/diag, panic/hung-task,
# PE/sched/breakpoints, Linux syscalls, and Win32 CFG/input/BitBlt regressions.
# The first four targets compile/extract kernel TUs using GNU builtins
# (__builtin_memcpy, __atomic_*, __builtin_return_address), so gate them off MSVC.
if(NOT MSVC)
add_host_test(dp_sec_audit_diag)
target_compile_definitions(test_dp_sec_audit_diag PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_dp_sec_audit_diag
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/privilege/audit.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/privilege/scope.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/fix_journal_persist.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/introspect.cpp"
)
if(NOT MSVC)
    set_source_files_properties(
        "${CMAKE_SOURCE_DIR}/../../kernel/security/privilege/audit.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/privilege/scope.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/fix_journal_persist.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/diag/introspect.cpp"
        PROPERTIES COMPILE_OPTIONS "-Wno-conversion;-Wno-sign-conversion"
    )
endif()

add_host_test(dp_sec_panic_hung_task)
target_compile_definitions(test_dp_sec_panic_hung_task PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_link_libraries(test_dp_sec_panic_hung_task PRIVATE Threads::Threads)
if(NOT MSVC)
    target_compile_options(test_dp_sec_panic_hung_task PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow)
endif()
host_kernel_function(dp_sec_panic_hung_task core/panic.cpp "void Panic" dp_sec_panic_fn)
host_kernel_function(dp_sec_panic_hung_task core/panic.cpp "void PanicWithValue" dp_sec_panic_val_fn)
fuvm_extract_span(
    dp_sec_panic_hung_task
    diag/hung_task.cpp
    "struct SelfTestFixture"
    "    arch::SerialWrite(\"[hung-task] self-test OK (threshold + rate limit + probe).\\n\");\n}"
    dp_sec_hung_task_selftest
)

add_host_test(dp_sec_pe_sched_bp)
target_compile_definitions(test_dp_sec_pe_sched_bp PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_dp_sec_pe_sched_bp
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/dll_loader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/pe_exports.cpp"
)
if(NOT MSVC)
    set_source_files_properties(
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/dll_loader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/loader/pe_exports.cpp"
        PROPERTIES COMPILE_OPTIONS "-Wno-conversion;-Wno-sign-conversion"
    )
    target_compile_options(test_dp_sec_pe_sched_bp PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function -Wno-unused-variable)
endif()
fuvm_extract_span(dp_sec_pe_sched_bp loader/pe_loader.cpp "struct ForwarderBudget\n{" "    --budget.left;\n    return true;\n}" dp_sec_pe_resolve_budget)
host_kernel_function(dp_sec_pe_sched_bp loader/pe_loader.cpp "bool TryResolveViaPreloadedDllsImpl" dp_sec_pe_resolve_name)
fuvm_extract_span(
    dp_sec_pe_sched_bp
    loader/pe_loader.cpp
    "bool TryResolveViaPreloadedDllsByOrdinalImpl(const char* dll_name, u32 ordinal, const DllImage* dlls, u64 count,\n                                             u32 depth, ForwarderBudget& budget, u64* out_va)\n{"
    "    const char* canon = CanonicalizeDllAlias(dll_name);\n    if (canon != nullptr && canon != dll_name)\n        return try_target(canon);\n    return false;\n}"
    dp_sec_pe_resolve_ord
)
host_kernel_function(dp_sec_pe_sched_bp loader/pe_loader.cpp "bool MapSectionsStream" dp_sec_pe_map_stream)
host_kernel_function(dp_sec_pe_sched_bp sched/sched.cpp "void RunqueueOrSuspendPush" dp_sec_sched_or_suspend)
host_kernel_function(dp_sec_pe_sched_bp sched/sched.cpp "KillResult SignalTaskLocked" dp_sec_sched_signal)
host_kernel_function(dp_sec_pe_sched_bp sched/sched.cpp "SuspendResult SchedSuspendByTid" dp_sec_sched_suspend)
host_kernel_function(dp_sec_pe_sched_bp sched/sched.cpp "SuspendResult SchedResumeByTid" dp_sec_sched_resume)
host_kernel_function(dp_sec_pe_sched_bp sched/sched.cpp "ForkQuiesceStatus SchedQuiesceForkSiblings" dp_sec_sched_fork_quiesce)
host_kernel_function(dp_sec_pe_sched_bp sched/sched.cpp "void SchedResumeForkSiblings" dp_sec_sched_fork_resume)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "BpEntry* FindHwBySlot" dp_sec_bp_find_hw_slot)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "BpEntry* FindHwById" dp_sec_bp_find_hw_id)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "int AllocHwSlot" dp_sec_bp_alloc_hw)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "void WriteDrNumber" dp_sec_bp_write_dr)
host_kernel_function_optional(dp_sec_pe_sched_bp debug/breakpoints.cpp "u64 ReadDrNumber" dp_sec_bp_read_dr)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "u64 KindToRw" dp_sec_bp_kind_rw)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "u64 LenToDr7" dp_sec_bp_len_dr7)
host_kernel_function_optional(dp_sec_pe_sched_bp debug/breakpoints.cpp "void PublishHwDrSnapshotLocked" dp_sec_bp_publish_snap)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "void ApplyDrSlot" dp_sec_bp_apply_dr)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "void ClearDrSlot" dp_sec_bp_clear_dr)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "void DropHwEntry" dp_sec_bp_drop_hw)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "BreakpointId BpInstallHardware" dp_sec_bp_install_hw)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "BpError BpRemove" dp_sec_bp_remove)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "u32 BpRemoveAllForOwner" dp_sec_bp_remove_owner)
host_kernel_function(dp_sec_pe_sched_bp debug/breakpoints.cpp "bool BpHandleDebug" dp_sec_bp_handle_debug)
host_kernel_function(dp_sec_pe_sched_bp debug/bp_syscall.cpp "void DoBpInstall" dp_sec_bp_do_install)

add_host_test(dp_sec_linux)
target_compile_definitions(test_dp_sec_linux PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_dp_sec_linux
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/syscall_aux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/keyrings.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/fanotify.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/inotify.cpp"
)
if(NOT MSVC)
    set_source_files_properties(
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/syscall_aux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/keyrings.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/fanotify.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/inotify.cpp"
        PROPERTIES COMPILE_OPTIONS "-Wno-conversion;-Wno-sign-conversion"
    )
    target_compile_options(test_dp_sec_linux PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow)
endif()
host_kernel_function(dp_sec_linux subsystems/linux/linux_file_mmap.cpp "i64 FileCtxWrite" dp_sec_linux_file_ctx_write)
host_kernel_function(dp_sec_linux subsystems/linux/syscall_io.cpp "i64 DoFallocate" dp_sec_linux_do_fallocate)
endif()

add_host_test(dp_sec_win32_cfg_input)
target_compile_definitions(test_dp_sec_win32_cfg_input PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_dp_sec_win32_cfg_input
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/apc_syscall.cpp"
)
if(NOT MSVC)
    set_source_files_properties(
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/apc_syscall.cpp"
        PROPERTIES COMPILE_OPTIONS "-Wno-conversion;-Wno-sign-conversion"
    )
    target_compile_options(test_dp_sec_win32_cfg_input PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function)
endif()
host_kernel_function(dp_sec_win32_cfg_input syscall/syscall.cpp "bool ThreadStartCfgDenied" dp_sec_cfg_denied)
fuvm_extract_span(
    dp_sec_win32_cfg_input
    syscall/syscall.cpp
    "    case SYS_THREAD_GET_CONTEXT:\n    case SYS_THREAD_SET_CONTEXT:"
    "        result = sched::SchedWriteUserTrapFrameByTid(target_tid, &task_frame);\n        frame->rax = context_status(result);\n        return;\n    }"
    dp_sec_case_thread_ctx
)
fuvm_extract_span(
    dp_sec_win32_cfg_input
    syscall/syscall.cpp
    "    case SYS_QUEUE_USER_APC:"
    "        ::duetos::subsystems::win32::DoQueueUserApc(frame);\n        return;"
    dp_sec_case_queue_apc
)
host_kernel_function(dp_sec_win32_cfg_input subsystems/win32/window_syscall.cpp "void DoGdiBitBlt" dp_sec_win_bitblt)
host_kernel_function(dp_sec_win32_cfg_input subsystems/win32/window_syscall.cpp "void DoWinGetKeyState" dp_sec_win_get_keystate)
host_kernel_function(dp_sec_win32_cfg_input subsystems/win32/window_syscall.cpp "bool CallerMayUseInputLocked" dp_sec_win_caller_may)
fuvm_extract_span(
    dp_sec_win32_cfg_input
    core/boot_tasks.cpp
    "        // Track async keyboard state BEFORE the early"
    "        // Software auto-repeat suppression"
    dp_sec_boot_kbd_span
)
host_kernel_function(dp_sec_win32_cfg_input core/boot_tasks.cpp "void PostKeyUpLocked" dp_sec_boot_key_up)
host_kernel_function(dp_sec_win32_cfg_input core/boot_tasks.cpp "void LetGoWindowKeysLocked" dp_sec_boot_keys_let_go)
host_kernel_function(dp_sec_win32_cfg_input core/boot_tasks.cpp "void LetGoWindowKeys" dp_sec_boot_keys_let_go_all)
fuvm_extract_span(
    dp_sec_win32_cfg_input
    core/boot_tasks.cpp
    "        if (ev.code == kKeySecureAttention)"
    "        // Per-event diagnostic (DEBUG-gated)"
    dp_sec_boot_secure_attention
)
host_kernel_function(dp_sec_win32_cfg_input drivers/video/widget.cpp "void WindowInputTrackKey" dp_sec_track_key)
host_kernel_function(dp_sec_win32_cfg_input drivers/video/widget.cpp "void WindowInputReleaseAllKeys" dp_sec_release_all_keys)
host_kernel_function(dp_sec_win32_cfg_input drivers/video/widget.cpp "bool WindowKeyIsDown" dp_sec_key_is_down)
host_kernel_function(dp_sec_win32_cfg_input drivers/video/widget.cpp "bool WindowKeyIsOverlays" dp_sec_key_is_overlays)

add_test(
    NAME dp_sec_core_diag_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-dp-sec-core-diag-contract.py"
)

# FIX-dp-storage-virtio: Deep Pass storage/virtio/gpt/boot_slot hardening suites
# (dual:s16:6+4, db:s16:00..03, gm:s16:00..03/05/06, gm:s21:00..02, db:s23:01..02,
# gm:s23:03, FL-block-raw-cookie-ahci). Uses GNU __atomic / verbatim kernel
# extractions, so built on non-MSVC toolchains (Linux Clang ASan+UBSan & TSan).
if(NOT MSVC)
    add_host_test(dp_block_ram_cascade)
    target_compile_definitions(test_dp_block_ram_cascade PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_dp_block_ram_cascade
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/block.cpp"
    )
    target_link_libraries(test_dp_block_ram_cascade PRIVATE Threads::Threads)

    add_host_test(dp_ahci_hardening)
    target_compile_definitions(test_dp_ahci_hardening PRIVATE DUETOS_HOST_TEST=1)
    target_link_libraries(test_dp_ahci_hardening PRIVATE Threads::Threads)
    host_kernel_function_optional(dp_ahci_hardening drivers/storage/ahci.cpp "bool PortStop" dpa_port_stop_new)
    host_kernel_function_optional(dp_ahci_hardening drivers/storage/ahci.cpp "bool DisableControllerMsi" dpa_disable_msi_new)
    host_kernel_function_optional(dp_ahci_hardening drivers/storage/ahci.cpp "bool DisableControllerBusMasterVerified" dpa_disable_bme_verified)
    host_kernel_function_optional(dp_ahci_hardening drivers/storage/ahci.cpp "u32 NextAhciCookieGen" dpa_next_cookie_gen)
    host_kernel_function(dp_ahci_hardening drivers/storage/ahci.cpp "i32 AhciTransferChunked" dpa_ahci_chunked)
    host_kernel_function(dp_ahci_hardening drivers/storage/ahci.cpp "i32 AhciBlockRead" dpa_ahci_read)
    host_kernel_function(dp_ahci_hardening drivers/storage/ahci.cpp "i32 AhciBlockWrite" dpa_ahci_write)
    host_kernel_function(dp_ahci_hardening drivers/storage/ahci.cpp "i32 AhciBlockDiscard" dpa_ahci_discard)
    host_kernel_function(dp_ahci_hardening drivers/storage/ahci.cpp "bool BringUpPort" dpa_bringup_port)
    host_kernel_function(dp_ahci_hardening drivers/storage/ahci.cpp "void BringUpController" dpa_bringup_controller)
    host_kernel_function(dp_ahci_hardening drivers/storage/ahci.cpp "void AhciTeardown" dpa_ahci_teardown)
    host_kernel_function(dp_ahci_hardening drivers/storage/ahci.cpp "void AhciHealthPoll" dpa_ahci_health_poll)
    host_kernel_function(dp_ahci_hardening drivers/storage/ahci.cpp "void AhciHotplugPoll" dpa_ahci_hotplug_poll)

    add_host_test(dp_nvme_hardening)
    target_compile_definitions(test_dp_nvme_hardening PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(dp_nvme_hardening drivers/storage/nvme.cpp "bool WaitControllerNotReady" dpn_wait_not_ready)
    host_kernel_function(dp_nvme_hardening drivers/storage/nvme.cpp "void QuiesceController" dpn_quiesce)
    host_kernel_function(dp_nvme_hardening drivers/storage/nvme.cpp "void FreeControllerDmaResources" dpn_free_dma)
    host_kernel_function(dp_nvme_hardening drivers/storage/nvme.cpp "void StopControllerDma" dpn_stop_dma)
    host_kernel_function(dp_nvme_hardening drivers/storage/nvme.cpp "void AbortBringUp" dpn_abort_bringup)
    host_kernel_function(dp_nvme_hardening drivers/storage/nvme.cpp "bool BringUpControllerBound" dpn_bringup_bound)

    add_host_test(dp_sdhci_hardening)
    target_compile_definitions(
        test_dp_sdhci_hardening
        PRIVATE
            DUETOS_HOST_TEST=1
            DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
    )
    target_sources(
        test_dp_sdhci_hardening
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci_blk.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/sdhci_pci.cpp"
    )

    add_host_test(dp_virtio_net_hardening)
    target_compile_definitions(test_dp_virtio_net_hardening PRIVATE DUETOS_HOST_TEST=1)
    target_link_libraries(test_dp_virtio_net_hardening PRIVATE Threads::Threads)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "StartDisposition TryBeginStart" dpvn_try_begin_start)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool TryBeginStop" dpvn_try_begin_stop)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "void SetPhase" dpvn_set_phase)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool CompleteStart" dpvn_complete_start)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "void ClearRuntimeFields" dpvn_clear_runtime)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool SetBusMaster" dpvn_set_bme)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "u8 ReadDeviceStatus" dpvn_read_status)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "void WriteDeviceStatus" dpvn_write_status)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool ResetDevice" dpvn_reset_device)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "void FreeDmaStorage" dpvn_free_dma)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "void MarkDeviceFaulted" dpvn_mark_faulted)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool WaitForJoins" dpvn_wait_joins)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool UnbindStack" dpvn_unbind_stack)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool RetireUnstartedWorker" dpvn_retire_unstarted)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "void ReleaseIrqVector" dpvn_release_irq)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "contract::TeardownProof StopHardwareAndDisarm" dpvn_stop_hw)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool AbortBringUp" dpvn_abort_bringup)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool QuiesceStartedContext" dpvn_quiesce_started)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "void DropStagedTransport" dpvn_drop_staged)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool VirtioNetIsStaged" dpvn_is_staged)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool VirtioNetQuiesce" dpvn_quiesce)
    host_kernel_function(dp_virtio_net_hardening drivers/virtio/virtio_net.cpp "bool VirtioNetDetach" dpvn_detach)

    add_host_test(dp_gpt_bootslot_hardening)
    target_compile_definitions(test_dp_gpt_bootslot_hardening PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_dp_gpt_bootslot_hardening
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/storage/block.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/gpt.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/boot_slot.cpp"
    )
endif()

# L13b (no-hw-wdev-driver Slice 1): NIST SP 800-38C / RFC 3610 AES-128-CCM.
add_host_test(aes_ccm)
target_compile_definitions(test_aes_ccm PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_aes_ccm
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_ccm.cpp"
)

# L13b (no-hw-wdev-driver Slice 1): IEEE 802.11-2020 12.5.3 CCMP-128.
add_host_test(wifi_ccmp)
target_compile_definitions(test_wifi_ccmp PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_wifi_ccmp
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_ccm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/ccmp.cpp"
)

# L13b (no-hw-wdev-driver Slice 1): wnetif CCMP-128 + GCMP-128 cipher selection.
add_host_test(wnetif_cipher)
target_compile_definitions(test_wnetif_cipher PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_wnetif_cipher
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_ccm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/ccmp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/gcmp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wnetif.cpp"
)

# L13b (rust-hci-parsers-dead): every duetos_hci_parse_* export declared in
# kernel/net/hci_rust/include/hci_rust.h must have a non-crate kernel caller.
add_test(
    NAME hci_rust_adoption_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-hci-rust-adoption-contract.py"
)

# L13b (btuart-unwired): pure H:4 UART HCI link (Reset -> Read_Local_Version ->
# vendor baud switch, Command Status/Complete refusal fallback, byte-by-byte
# chunking, and shared PB START+CONT ACL reassembly matching btusb).
add_host_test(btuart_link)
target_compile_definitions(test_btuart_link PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_btuart_link
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/btuart.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/btuart_link.cpp"
)

# `bt` shell command: which subcommands need admin.
add_host_test(shell_bt_admin)
target_compile_definitions(test_shell_bt_admin PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_shell_bt_admin PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_sources(
    test_shell_bt_admin
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_bluetooth.cpp"
)

# L13b (btuart-unwired + db:s17:00 + gm:s28:00): real bt_host transport seam,
# single-controller policy, BtHostDetach HID authorization teardown + generation
# bump, and fail-closed LE encryption drop / failed key refresh.
add_host_test(bt_host_security)
target_compile_definitions(test_bt_host_security PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_bt_host_security PRIVATE Threads::Threads)
target_sources(
    test_bt_host_security
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/bt_host.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/bt_host_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/gatt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hci.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hci_flow.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/hid_report_desc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/l2cap.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/le_conn.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/sco.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/smp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/smp_crypto.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/ssp.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
)

# fx-ticker: clocks driven from the win-timer and ui-ticker threads follow
# elapsed ticks (WM_TIMER rate, toast, caret, periodic window repaint).
add_host_test(win_timer_cadence)
host_kernel_function(win_timer_cadence drivers/video/widget.cpp "u32 FindTimerSlot" wtc_find_timer_slot)
host_kernel_function(win_timer_cadence drivers/video/widget.cpp "u32 AllocTimerSlot" wtc_alloc_timer_slot)
host_kernel_function(win_timer_cadence drivers/video/widget.cpp "bool WindowTimerSet" wtc_window_timer_set)
host_kernel_function(win_timer_cadence drivers/video/widget.cpp "u32 WindowThreadTimerSet" wtc_thread_timer_set)
host_kernel_function(win_timer_cadence drivers/video/widget.cpp "void WindowTimerTick" wtc_window_timer_tick)
add_host_test(ui_cadence)
target_sources(
    test_ui_cadence
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/app_widgets/app_label.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/app_widgets/app_panel.cpp"
)
host_kernel_function_optional(ui_cadence drivers/video/widget.cpp "u64 CaretNextDue" uic_caret_next_due)
host_kernel_function_optional(ui_cadence drivers/video/widget.cpp "bool WindowCaretTick" uic_caret_tick)
host_kernel_function_optional(ui_cadence drivers/video/widget.cpp "void WindowSetRepaintPeriod" uic_set_repaint_period)
host_kernel_function_optional(ui_cadence drivers/video/widget.cpp "bool WindowRepaintDue" uic_repaint_due)

# fx-ticker: the whole win-timer loop on a virtual clock (kicks, deadlines and
# the pointer in each frame), and the pointer across a compose.
add_host_test(win_timer_loop)
host_kernel_function(win_timer_loop core/boot_tasks.cpp "void WinTimerTickerTask" wtl_task)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void CadenceKickLocked" wtl_kick)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void TooltipSchedule" wtl_tooltip_schedule)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool WidgetTooltipTrack" wtl_tooltip_track)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void WidgetTooltipRender" wtl_tooltip_render)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void WindowAnimate" wtl_animate)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool WindowAnimateStepOne" wtl_animate_step_one)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool WindowAnimateStepAll" wtl_animate_step_all)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool AnyWindowAnimating" wtl_any_animating)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool WindowAnimateAdvance" wtl_animate_advance)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void CompositorUnlock" wtl_unlock)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void CompositorUnlockOnly" wtl_unlock_only)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool CaretLiveRect" wtl_caret_live_rect)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void CaretComposePaint" wtl_caret_compose_paint)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool CaretFlipDirect" wtl_caret_flip_direct)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool QuakeShellAnimating" wtl_quake_animating)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void QuakeShellAdvance" wtl_quake_advance)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "u32 FindTimerSlot" wtl_find_timer_slot)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "u32 AllocTimerSlot" wtl_alloc_timer_slot)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool WindowTimerSet" wtl_timer_set)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "u32 WindowThreadTimerSet" wtl_thread_timer_set)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void WindowTimerTick" wtl_timer_tick)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void CaretChanged" wtl_caret_changed)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void WindowCaretCreate" wtl_caret_create)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void WindowCaretSetPos" wtl_caret_set_pos)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void WindowCaretShow" wtl_caret_show)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void WindowCaretDestroy" wtl_caret_destroy)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "u64 CaretNextDue" wtl_caret_next_due)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool WindowCaretTick" wtl_caret_tick)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "u64 WindowCadenceNextDue" wtl_next_due)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "bool WindowCadenceStep" wtl_step)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "u64 WindowCadenceSequence" wtl_sequence)
host_kernel_function(win_timer_loop drivers/video/widget.cpp "void WindowCadenceWait" wtl_wait)
# fx-ticker: what makes the 1 Hz ui-ticker compose, with the real narrator code.
add_host_test(ui_ticker_loop)
target_compile_definitions(test_ui_ticker_loop PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(ui_ticker_loop core/boot_tasks.cpp "void UiTickerTask" utl_task)
target_sources(
    test_ui_ticker_loop
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/render_stats.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/live_ui_hooks.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/locale_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/ime_input_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ime.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/screen_reader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/a11y_compositor.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/app_widgets/app_label.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/app_widgets/app_panel.cpp"
)
add_host_test(cursor_compose)
target_compile_definitions(test_cursor_compose PRIVATE DUETOS_HOST_TEST=1)
add_host_test(gfxdemo_cycle)
target_sources(
    test_gfxdemo_cycle
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/app_widgets/app_label.cpp"
)

# fx-ticker: shell output outside the compositor lock versus a grid resize.
add_host_test(terminal_grid_race)
host_kernel_function(terminal_grid_race apps/terminal.cpp "void RecomputeGridSize" tgr_recompute_grid_size)
target_compile_definitions(test_terminal_grid_race PRIVATE DUETOS_HOST_TEST=1)
target_link_libraries(test_terminal_grid_race PRIVATE Threads::Threads)
target_sources(
    test_terminal_grid_race
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ime.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/devpts.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/tty/pty.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/locale_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/screen_reader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/a11y_compositor.cpp"
)

# DP-01: a ring-3 program must not panic the kernel through a racing exception
# table lookup, nor get kernel memory copied into its crash dump or the kill
# log. Verbatim extable / hexdump / minidump bodies and the traps.cpp ring-3
# leg. Linux only (fixed low mapping, inline asm).
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_host_test(ring3_fault_containment)
    target_compile_definitions(test_ring3_fault_containment PRIVATE DUETOS_HOST_TEST=1)
    target_compile_options(test_ring3_fault_containment PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-function)
    target_link_libraries(test_ring3_fault_containment PRIVATE Threads::Threads)
    host_kernel_function(ring3_fault_containment debug/extable.cpp "bool KernelExtableRegisterWithDomain" r3fc_ext_register)
    host_kernel_function(ring3_fault_containment debug/extable.cpp "const ExtableEntry* KernelExtableFindEntry" r3fc_ext_find)
    host_kernel_function(ring3_fault_containment diag/hexdump.cpp "void WriteHexByte" r3fc_hd_write_hex_byte)
    host_kernel_function(ring3_fault_containment diag/hexdump.cpp "bool IsKernelPageMapped" r3fc_hd_is_mapped)
    host_kernel_function(ring3_fault_containment diag/hexdump.cpp "bool PlausibleKernelAddress" r3fc_hd_plausible)
    host_kernel_function(ring3_fault_containment diag/hexdump.cpp "void DumpInstructionBytes" r3fc_hd_instr)
    host_kernel_function_optional(ring3_fault_containment diag/hexdump.cpp "void DumpUserInstructionBytes" r3fc_hd_user_instr)
    fuvm_extract_span(ring3_fault_containment arch/x86_64/traps.cpp "        // Instruction-at-RIP dump." "        // Emit a Windows-format minidump for the faulting PE" r3fc_traps_user_instr)
    fuvm_extract_span(ring3_fault_containment diag/minidump.cpp "// ---------- Format constants" "\n// Last successfully-built minidump's byte count." r3fc_minidump_span)
endif()

# DP-14: firmware tables with odd values must not stop the boot or reach the
# wrong port. Verbatim acpi.cpp walkers / FADT cache / AcpiInit steps and
# aml_eval.cpp region access. Skipped under cl.exe (packed attribute).
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    add_host_test(acpi_hostile_tables)
    target_compile_definitions(test_acpi_hostile_tables PRIVATE DUETOS_HOST_TEST=1)
    target_compile_options(test_acpi_hostile_tables PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-function -Wno-address-of-packed-member)
    fuvm_extract_span(acpi_hostile_tables acpi/acpi.cpp "struct [[gnu::packed]] Rsdp\n" "\n};" aht_struct_rsdp)
    fuvm_extract_span(acpi_hostile_tables acpi/acpi.cpp "struct [[gnu::packed]] SdtHeader\n" "\n};" aht_struct_sdt)
    fuvm_extract_span(acpi_hostile_tables acpi/acpi.cpp "struct [[gnu::packed]] GenericAddress\n" "\n};" aht_struct_gas)
    fuvm_extract_span(acpi_hostile_tables acpi/acpi.cpp "struct [[gnu::packed]] Fadt\n" "\n};" aht_struct_fadt)
    fuvm_extract_span(acpi_hostile_tables acpi/acpi.cpp "struct [[gnu::packed]] HpetTable\n" "\n};" aht_struct_hpet)
    fuvm_extract_span(acpi_hostile_tables acpi/acpi.cpp "struct [[gnu::packed]] McfgTable\n" "\n};" aht_struct_mcfg)
    fuvm_extract_span(acpi_hostile_tables acpi/acpi.cpp "constinit u16 g_sci_vector" "constinit bool g_pm_tmr_32bit = false;" aht_fadt_cache)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "void TraceStep" aht_trace_step)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "bool BytesEqual" aht_bytes_equal)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "bool ChecksumOk" aht_checksum_ok)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "bool DsdtTableValid" aht_dsdt_valid)
    host_kernel_function_optional(acpi_hostile_tables acpi/acpi.cpp "const SdtHeader* TryPhysToHeader" aht_try_header)
    host_kernel_function_optional(acpi_hostile_tables acpi/acpi.cpp "void SignatureText" aht_signature_text)
    host_kernel_function_optional(acpi_hostile_tables acpi/acpi.cpp "AcpiTableLookup MatchRootEntry" aht_match_entry)
    host_kernel_function_optional(acpi_hostile_tables acpi/acpi.cpp "AcpiTableLookup AcpiLookupTable" aht_lookup_table)
    host_kernel_function(acpi_hostile_tables drivers/iommu/dmar.cpp "void DmarInit" aht_dmar_init)
    host_kernel_function(acpi_hostile_tables drivers/iommu/dmar.cpp "bool DmarPresent" aht_dmar_present)
    host_kernel_function(acpi_hostile_tables drivers/iommu/dmar.cpp "u8 DmarMaxPhysBits" aht_dmar_max_bits)
    host_kernel_function(acpi_hostile_tables drivers/iommu/dmar.cpp "bool DmarTableRejected" aht_dmar_rejected)
    host_kernel_function_optional(acpi_hostile_tables drivers/iommu/dmar.cpp "bool DmarTableUnreadable" aht_dmar_unreadable)
    host_kernel_function(acpi_hostile_tables drivers/iommu/ivrs.cpp "void IvrsInit" aht_ivrs_init)
    host_kernel_function(acpi_hostile_tables drivers/iommu/ivrs.cpp "bool IvrsPresent" aht_ivrs_present)
    host_kernel_function(acpi_hostile_tables drivers/iommu/ivrs.cpp "bool IvrsTableRejected" aht_ivrs_rejected)
    host_kernel_function_optional(acpi_hostile_tables drivers/iommu/ivrs.cpp "bool IvrsTableUnreadable" aht_ivrs_unreadable)
    host_kernel_function(acpi_hostile_tables drivers/iommu/iommu.cpp "IommuVendor IommuDetectedVendor" aht_detected_vendor)
    host_kernel_function_optional(acpi_hostile_tables drivers/iommu/iommu.cpp "bool IommuTableMaybeHidden" aht_maybe_hidden)
    host_kernel_function(acpi_hostile_tables drivers/iommu/iommu.cpp "::duetos::core::Result<void> IommuApplyFirmwareTableVerdict" aht_table_verdict)
    fuvm_extract_span(acpi_hostile_tables core/boot_bringup.cpp "!duetos::drivers::iommu::IommuApplyFirmwareTableVerdict(" ".has_value())" aht_boot_verdict)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "const SdtHeader* PhysToHeader" aht_header)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "inline u64 XsdtEntryAt" aht_xsdt_at)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "inline u32 RsdtEntryAt" aht_rsdt_at)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "const SdtHeader* FindTable" aht_find_table)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "void AcpiDiagDumpRoot" aht_diag_dump)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "void CacheSsdt" aht_cache_ssdt)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "void CollectSsdts" aht_collect_ssdts)
    host_kernel_function_optional(acpi_hostile_tables acpi/acpi.cpp "u32 FadtPortBlock" aht_fadt_port_block)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "void ParseFadt" aht_parse_fadt)
    host_kernel_function(acpi_hostile_tables acpi/acpi.cpp "bool AcpiFindTablePhys" aht_find_phys)
    fuvm_extract_span(acpi_hostile_tables acpi/acpi.cpp "    TraceStep(\"[acpi] step=find-fadt" "    TraceStep(\"[acpi] step=fadt-done\\n\");" aht_init_fadt)
    fuvm_extract_span(acpi_hostile_tables acpi/acpi.cpp "    TraceStep(\"[acpi] step=find-hpet" "    TraceStep(\"[acpi] step=hpet-done\\n\");" aht_init_hpet)
    fuvm_extract_span(acpi_hostile_tables acpi/acpi.cpp "    TraceStep(\"[acpi] step=find-mcfg" "    TraceStep(\"[acpi] step=mcfg-done\\n\");" aht_init_mcfg)
    host_kernel_function(acpi_hostile_tables acpi/aml_eval.cpp "bool DirectRegionAccess" aht_direct_region)
    host_kernel_function(acpi_hostile_tables acpi/aml_eval.cpp "bool RegionAccess" aht_region_access)
    host_kernel_function(acpi_hostile_tables acpi/aml_eval.cpp "u32 StrLen" aht_str_len)
    host_kernel_function(acpi_hostile_tables acpi/aml_eval.cpp "void DeriveParentScope" aht_derive_scope)
    host_kernel_function(acpi_hostile_tables acpi/aml_eval.cpp "bool ResolveRegionBounds" aht_region_bounds)
    host_kernel_function(acpi_hostile_tables acpi/aml_eval.cpp "bool FieldRead" aht_field_read)
    host_kernel_function(acpi_hostile_tables acpi/aml_eval.cpp "bool FieldWrite" aht_field_write)
endif()

# DP-10: console writes and RAM-file growth keep interrupts off only briefly.
# Verbatim serial.cpp SerialWriteN and the real tmpfs.cpp (included).
add_host_test(irq_off_windows)
target_compile_definitions(test_irq_off_windows PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(irq_off_windows arch/x86_64/serial.cpp "u64 SerialSliceLength" iow_slice_length)
host_kernel_function(irq_off_windows arch/x86_64/serial.cpp "void SerialWriteN" iow_serial_write_n)
host_kernel_function_optional(irq_off_windows arch/x86_64/serial.cpp "void SerialWriteFromTask" iow_serial_write_from_task)
host_kernel_function(irq_off_windows syscall/syscall.cpp "i64 DoWrite" iow_sys_write)
fuvm_extract_span(irq_off_windows syscall/syscall.cpp "        arch::SerialWrite(\"[odbg] \");" "        frame->rax = 0;" iow_debug_print)
fuvm_extract_span(irq_off_windows syscall/syscall.cpp "        arch::SerialWrite(\"[odbgw] \");" "        frame->rax = 0;" iow_debug_printw)
host_kernel_function(irq_off_windows sched/task_irq_window.cpp "bool TaskMayEnableIrqs" iow_may_enable)
host_kernel_function(irq_off_windows sched/task_irq_window.cpp "TaskIrqWindow::TaskIrqWindow" iow_window_open)
host_kernel_function(irq_off_windows sched/task_irq_window.cpp "TaskIrqWindow::~TaskIrqWindow" iow_window_close)
# The other tests that include tmpfs.cpp do not model IF.
foreach(ramvol_test ramvol_page_cache_gone_w2h ramvol_vfs_quota_lg shell_tmpfs_w2s w2j_rename_fswatch
        w3u_bd_fs_metadata)
    target_sources(test_${ramvol_test} PRIVATE fake_task_irq_window.cpp)
endforeach()

# fx-aa-glyph: glyph cache behaviour through the text entry points and the
# real fonts (review item VAA-1).
add_host_test(glyph_cache)
target_sources(test_glyph_cache PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf_raster.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/glyph_cache.cpp"
)
target_compile_definitions(test_glyph_cache PRIVATE
    DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)

# fx-aa-glyph: the glyph cache data structure on its own: bounded memory,
# first-in first-out eviction, exact contents across arena wraps.
add_host_test(glyph_cache_unit)
target_sources(test_glyph_cache_unit PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/glyph_cache.cpp"
)

# fx-aa-glyph: pixels of the line / path / arc strokes and of the wallpaper
# arcs (VAA-3, VAA-5, VAA-6). The production bodies are compiled verbatim; a
# helper that a tree does not have extracts as an empty fragment.
add_host_test(aa_line_pixels)
host_kernel_function(aa_line_pixels drivers/video/framebuffer.cpp "void FramebufferDrawLine" aa_fb_draw_line)
host_kernel_function_optional(aa_line_pixels drivers/video/framebuffer.cpp "void StampThick" aa_fb_stamp_thick)
host_kernel_function(aa_line_pixels drivers/video/framebuffer.cpp "void StrokeThickLine" aa_fb_stroke_thick_line)
host_kernel_function(aa_line_pixels drivers/video/framebuffer.cpp "void FlattenCubic" aa_fb_flatten_cubic)
host_kernel_function(aa_line_pixels drivers/video/framebuffer.cpp "void FramebufferStrokePath" aa_fb_stroke_path)

add_host_test(aa_arc_pixels)
host_kernel_function_optional(aa_arc_pixels drivers/video/framebuffer.cpp "i32 NormalizeDeg" aa_arc_normalize_deg)
host_kernel_function_optional(aa_arc_pixels drivers/video/framebuffer.cpp "i32 SinDegQ16" aa_arc_sin_deg)
host_kernel_function_optional(aa_arc_pixels drivers/video/framebuffer.cpp "i32 CosDegQ16" aa_arc_cos_deg)
host_kernel_function_optional(aa_arc_pixels drivers/video/framebuffer.cpp "static double SinDegF" aa_arc_sin_deg_f)
host_kernel_function_optional(aa_arc_pixels drivers/video/framebuffer.cpp "static double CosDegF" aa_arc_cos_deg_f)
host_kernel_function(aa_arc_pixels drivers/video/framebuffer.cpp "void FramebufferStrokeArc" aa_arc_stroke_arc)
host_kernel_function_optional(aa_arc_pixels drivers/video/framebuffer.cpp "void FramebufferStrokeArcFloat" aa_arc_stroke_arc_float)
host_kernel_function(aa_arc_pixels drivers/video/wallpaper.cpp "u32 LightenRgb" aa_arc_wp_lighten)
host_kernel_function(aa_arc_pixels drivers/video/wallpaper.cpp "u32 DarkenRgb" aa_arc_wp_darken)
host_kernel_function(aa_arc_pixels drivers/video/wallpaper.cpp "u32 AmbientStrokeRgb" aa_arc_wp_ambient)
host_kernel_function(aa_arc_pixels drivers/video/wallpaper.cpp "void PaintDuetArcs" aa_arc_wp_duet_arcs)
host_kernel_function(aa_arc_pixels drivers/video/wallpaper.cpp "void PaintAuroraArcs" aa_arc_wp_aurora_arcs)

# fx-aa-glyph: a text field's body follows its rounded focus ring (VAA-2).
add_host_test(field_frame_corners)
target_sources(test_field_frame_corners PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/app_widgets/app_input.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/field_frame.cpp"
)

# fx-aa-glyph: soft-shadow pixels, real shadow.cpp against the baked atlas
# (VAA-4, VAA-6). The atlas header is baked here the way the kernel build
# bakes it.
add_host_test(shadow_edge_join)
set(_fx_aa_shadow_atlas_dir "${CMAKE_CURRENT_BINARY_DIR}/fx_aa_shadow_atlas")
file(MAKE_DIRECTORY "${_fx_aa_shadow_atlas_dir}")
execute_process(
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_SOURCE_DIR}/../../tools/build/gen_shadow_atlas.py"
            "${_fx_aa_shadow_atlas_dir}/generated_shadow_atlas.h"
    RESULT_VARIABLE _fx_aa_shadow_atlas_rc
)
if(NOT _fx_aa_shadow_atlas_rc EQUAL 0)
    message(FATAL_ERROR "gen_shadow_atlas.py failed (${_fx_aa_shadow_atlas_rc})")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/../../tools/build/gen_shadow_atlas.py")
target_sources(test_shadow_edge_join PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/shadow.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp"
)
target_include_directories(test_shadow_edge_join PRIVATE "${_fx_aa_shadow_atlas_dir}")

# fx-aa-glyph: what WallpaperTick reports to the UI ticker and which regions
# it marks (AAG-3). The tick returned nothing before it reported; the fragment
# for the signature a tree does not have is empty.
add_host_test(wallpaper_tick_damage)
host_kernel_function(wallpaper_tick_damage drivers/video/wallpaper.cpp "inline double PulseAlphaBoost" wp_tick_pulse_boost)
host_kernel_function(wallpaper_tick_damage drivers/video/wallpaper.cpp "inline i32 TopoDriftOffsetPx" wp_tick_topo_drift)
host_kernel_function_optional(wallpaper_tick_damage drivers/video/wallpaper.cpp "void WallpaperTick" wp_tick_void)
host_kernel_function_optional(wallpaper_tick_damage drivers/video/wallpaper.cpp "bool WallpaperTick" wp_tick_bool)

# The fixtures above compile kernel bodies that the kernel build checks with
# its own warning set; the host harness's extra conversion / shadow warnings
# are relaxed for them, as for the other verbatim-body fixtures.
if(NOT MSVC)
    foreach(_fx_aa_target test_aa_line_pixels test_aa_arc_pixels test_field_frame_corners test_shadow_edge_join
            test_wallpaper_tick_damage)
        target_compile_options(${_fx_aa_target} PRIVATE
            -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function)
    endforeach()
endif()

# fx-solid-body: the real paint bodies of widget.cpp over the real theme
# table (widget_paint_fixture.h). A window with a content painter has a solid
# colour_client body on every theme, a window without one keeps its frost and
# the per-window opacity blends once; a button label reads at 4.5:1 on the
# face it is painted on, for every theme and state.
add_host_test(window_solid_body)
add_host_test(button_ink_contrast)
fuvm_extract_span(window_solid_body drivers/video/theme.cpp
    "constexpr Theme kClassic = {" "};\n\n// ---------------------------------------------------------------\n// Live state." wpf_theme_table)
fuvm_extract_span(window_solid_body drivers/video/theme.cpp "WidgetRethemeAll(t." ";" wpf_theme_retheme_call)
host_kernel_function(window_solid_body drivers/video/theme.cpp "bool ThemeTactilityEffective" wpf_theme_tactility)
host_kernel_function(window_solid_body drivers/video/theme.cpp "u8 ThemeIntensityEffective" wpf_theme_intensity)
fuvm_extract_span(window_solid_body drivers/video/widget.cpp "u32 LightenRgb(u32 rgb, u32 amount)\n{" "\n}" wpf_lighten_rgb)
fuvm_extract_span(window_solid_body drivers/video/widget.cpp "u32 DarkenRgb(u32 rgb, u32 amount)\n{" "\n}" wpf_darken_rgb)
host_kernel_function(window_solid_body drivers/video/widget.cpp "bool EffectiveButtonPos" wpf_effective_button_pos)
host_kernel_function(window_solid_body drivers/video/widget.cpp "bool PointInButton" wpf_point_in_button)
host_kernel_function(window_solid_body drivers/video/widget.cpp "u32 EffectiveTitleHeight" wpf_effective_title_height)
host_kernel_function(window_solid_body drivers/video/widget.cpp "TitlebarButtonRects EffectiveTitlebarButtons" wpf_effective_titlebar_buttons)
host_kernel_function(window_solid_body drivers/video/widget.cpp "void PaintButton" wpf_paint_button)
host_kernel_function(window_solid_body drivers/video/widget.cpp "void WidgetRethemeAll" wpf_widget_retheme_all)
host_kernel_function(window_solid_body drivers/video/widget.cpp "void PaintTitleSpecular" wpf_paint_title_specular)
host_kernel_function(window_solid_body drivers/video/widget.cpp "void PaintSheenHairline" wpf_paint_sheen_hairline)
host_kernel_function(window_solid_body drivers/video/widget.cpp "void WindowDrawInternal" wpf_window_draw_internal)
host_kernel_function(window_solid_body drivers/video/widget.cpp "void WindowDrawAllOrdered" wpf_window_draw_all_ordered)
# The fragments are generated once; the second fixture reads the same files.
target_include_directories(test_button_ink_contrast PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
if(NOT MSVC)
    foreach(_fx_sb_target test_window_solid_body test_button_ink_contrast)
        target_compile_options(${_fx_sb_target} PRIVATE
            -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function)
    endforeach()
endif()

# fx-solid-body (UX-1): the surface colour an app computes for itself
# (ResolveAppThemeSurface, the real AppPaletteFor) is the solid body colour
# WindowDrawInternal paints, for every theme and window role. Same fixture
# and fragments as window_solid_body.
add_host_test(app_surface_solid_body)
target_sources(test_app_surface_solid_body PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/app_widgets/app_palette.cpp"
)
target_include_directories(test_app_surface_solid_body PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
if(NOT MSVC)
    target_compile_options(test_app_surface_solid_body PRIVATE
        -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function)
endif()

# fx-modeset (M5): the Bochs VBE runtime-modeset logic
# (kernel/drivers/gpu/modeset_bochs.h) against a fake controller: probe,
# caps and VRAM refusals, apply, both rollbacks, the framebuffer-in-BAR
# check (M3) and the probe that must not cache a busy GPU table (M8).
add_host_test(modeset_bochs)
target_compile_definitions(test_modeset_bochs PRIVATE DUETOS_HOST_TEST=1)

# fx-modeset (M1, T6): the video mode the kernel is handed, from the order
# of statements in boot/grub/grub.cfg and in the grub.cfg the real
# kernel/fs/boot_slot.cpp generator writes for installed disks.
add_host_test(grub_video_mode)
target_sources(test_grub_video_mode PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/boot_slot.cpp")
target_compile_definitions(
    test_grub_video_mode
    PRIVATE
        FXM_GRUB_CFG="${CMAKE_SOURCE_DIR}/../../boot/grub/grub.cfg"
        FXM_BOOT_S="${CMAKE_SOURCE_DIR}/../../kernel/arch/x86_64/boot.S"
)
target_link_libraries(test_grub_video_mode PRIVATE Threads::Threads)

# fx-modeset (M6): where windows go when the screen geometry changes
# (kernel/drivers/video/window_refit.h, DesktopRelayoutAfterModeChange).
add_host_test(window_refit)

# fx-modeset (appux-08): SESSION.CFG `display.mode=WxH` value parser and the
# mode-list rule session restore applies to a saved resolution.
add_host_test(session_display_mode)
target_compile_definitions(test_session_display_mode PRIVATE DUETOS_HOST_TEST=1)

# fx-modeset (appux-08): the saved-resolution rules Settings > Display runs
# (kernel/apps/settings_saved_mode.h): Keep saves, an unlisted mode is
# dropped, the after-boot restore waits / retries / applies once and forgets
# a mode that fails to apply.
add_host_test(settings_saved_mode)
target_compile_definitions(test_settings_saved_mode PRIVATE DUETOS_HOST_TEST=1)

# fx-modeset: a runtime resolution change has one way in (DesktopSetResolution),
# so no caller can skip the window relayout or the compositor lock.
add_test(NAME modeset_single_path_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-modeset-single-path-contract.py")

# d-gpu: IA32_PAT is per-CPU, so AP bring-up and S3 resume both program it.
add_test(NAME pat_every_cpu_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-pat-every-cpu-contract.py")

# m-display: Settings > Display tries a resolution and takes it back. The real
# apply / keep / return, the relayout, the menu close and the TrackPopupMenu
# completion over a stand-in display: the return is on time and to the old
# size, an open popup is answered, the windows come back, a double click does
# not confirm, the session file does not record the trial layout, and the
# return does not ride on the task that does the disk work.
add_host_test(display_trial_return)
target_compile_definitions(test_display_trial_return PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(display_trial_return apps/settings_display.cpp "void ApplySelectedResolutionMode" dtr_apply_selected)
host_kernel_function(display_trial_return apps/settings_display.cpp "void KeepPendingResolutionMode" dtr_keep_pending)
host_kernel_function(display_trial_return apps/settings_display.cpp "u64 KeepClickGuardTicks" dtr_keep_click_guard_ticks)
host_kernel_function(display_trial_return apps/settings_display.cpp "u64 RevertSecondsLeft" dtr_revert_seconds_left)
fuvm_extract_span(display_trial_return apps/settings_display.cpp "constexpr u32 kModeActionH = " "constexpr u32 kTrialTextInset = 12U;\n" dtr_mode_action_metrics)
fuvm_extract_span(display_trial_return apps/settings_display.cpp "        const i64 act_sy_i = " "        cur_vy += kModeActionH;\n" dtr_action_line_paint)
fuvm_extract_span(display_trial_return core/boot_tasks.cpp "        if (!drag.active && !composed_this_iter &&\n" "            composed_this_iter = true;\n        }\n" dtr_mouse_packet_compose)
fuvm_extract_span(display_trial_return apps/settings_display.cpp "    if (g_hovered_mode != hit_mode)\n" "        g_hovered_mode_action = hit_mode_action;\n        changed = true;\n" dtr_hover_change)
host_kernel_function(display_trial_return apps/settings_display.cpp "u32 ModeActionWidth" dtr_mode_action_width)
host_kernel_function(display_trial_return apps/settings_display.cpp "void HitModeList" dtr_hit_mode_list)
host_kernel_function(display_trial_return apps/settings_display.cpp "void RehitModeHover" dtr_rehit_mode_hover)
host_kernel_function(display_trial_return apps/settings_display.cpp "bool SettingsDisplayRevertTick" dtr_revert_tick)
host_kernel_function(display_trial_return apps/settings_display.cpp "bool SettingsDisplayTrialTick" dtr_trial_tick)
host_kernel_function(display_trial_return apps/settings_display.cpp "bool SettingsDisplayTrialFrameDue" dtr_trial_frame_due)
host_kernel_function(display_trial_return apps/settings_display.cpp "u64 SettingsDisplayTrialNextDue" dtr_trial_next_due)
host_kernel_function(display_trial_return apps/settings_display.cpp "bool SettingsDisplayKeepTrial" dtr_keep_trial)
fuvm_extract_span(display_trial_return apps/settings_display.cpp "        else if (hit_mode_action && was_mode_action)\n" "            changed = true;\n        }\n" dtr_action_click)
host_kernel_function(display_trial_return drivers/video/widget.cpp "void RelayoutDesktopForGeometry" dtr_relayout_for_geometry)
host_kernel_function(display_trial_return drivers/video/widget.cpp "WindowLayout WindowLayoutOf" dtr_window_layout_of)
host_kernel_function(display_trial_return drivers/video/widget.cpp "void WindowLayoutPut" dtr_window_layout_put)
host_kernel_function(display_trial_return drivers/video/widget.cpp "void DesktopLayoutHoldBegin" dtr_layout_hold_begin)
host_kernel_function(display_trial_return drivers/video/widget.cpp "void DesktopLayoutHoldDrop" dtr_layout_hold_drop)
host_kernel_function(display_trial_return drivers/video/widget.cpp "bool DesktopLayoutHoldActive" dtr_layout_hold_active)
host_kernel_function(display_trial_return drivers/video/widget.cpp "bool DesktopRelayoutTakeHappened" dtr_relayout_take_happened)
host_kernel_function(display_trial_return drivers/video/widget.cpp "void DesktopRelayoutAfterModeChange" dtr_relayout_after_mode_change)
host_kernel_function(display_trial_return drivers/video/widget.cpp "gpu::DisplaySetModeResult DesktopSetResolution" dtr_desktop_set_resolution)
host_kernel_function(display_trial_return drivers/video/menu.cpp "void MenuClose" dtr_menu_close)
host_kernel_function(display_trial_return drivers/video/menu.cpp "void MenuSetCancelNotify" dtr_menu_set_cancel_notify)
host_kernel_function(display_trial_return drivers/video/menu.cpp "void MenuCloseAfterPick" dtr_menu_close_after_pick)
host_kernel_function(display_trial_return subsystems/win32/window_syscall.cpp "void TrackPopupMenuCancelled" dtr_tp_menu_cancelled)
host_kernel_function(display_trial_return drivers/video/menu.cpp "u32 MenuContext" dtr_menu_context)
host_kernel_function(display_trial_return drivers/video/menu.cpp "bool MenuIsOpen" dtr_menu_is_open)
host_kernel_function(display_trial_return subsystems/win32/window_syscall.cpp "void TrackPopupCompleteFromKernel" dtr_tp_complete_from_kernel)
fuvm_extract_span(display_trial_return subsystems/win32/window_syscall.cpp "    MenuOpen(g_tp_items, req.root_count," "    DesktopCompose(ThemeCurrent().desktop_bg, nullptr);\n" dtr_tp_open_menu)
host_kernel_function(display_trial_return core/session_restore.cpp "void SessionRestoreSave" dtr_session_restore_save)
fuvm_extract_span(display_trial_return core/session_restore.cpp "    const bool held = HeldWinArmed();\n" "        AppendU32(dst, &pos, cap, hgt);\n        Append(dst, &pos, cap, \"\\n\");\n    }\n" dtr_session_window_lines)
host_kernel_function(display_trial_return drivers/video/widget.cpp "u32 DesktopLayoutHoldEpoch" dtr_layout_hold_epoch)
host_kernel_function(display_trial_return drivers/video/widget.cpp "bool DesktopLayoutHoldBounds" dtr_layout_hold_bounds)
host_kernel_function(display_trial_return core/boot_tasks.cpp "void CloseOverlaysForQuickLauncher" dtr_close_overlays)
host_kernel_function(display_trial_return core/boot_tasks.cpp "void StartMenuToggleLocked" dtr_start_menu_toggle_locked)
host_kernel_function(display_trial_return core/boot_tasks.cpp "void WinTimerTickerTask" dtr_win_timer_ticker_task)
fuvm_extract_span(display_trial_return core/boot_tasks.cpp "        if (resize.active)\n        {\n            resize.window = duetos::drivers::video::WindowResolvePublicHandle(resize.window_identity);" "        if (sb_drag.active)\n" dtr_stale_resize)

# m-display (r3-2 of the looks review): a Bochs mode switch leaves black, DPMS
# and the capability query keep the picture. The real register sequences over a
# model of the controller.
add_host_test(bochs_vbe_clear)
fuvm_extract_span(bochs_vbe_clear drivers/gpu/bochs_vbe.cpp "constexpr u16 kVbeIndexPort" "    return (id & 0xFFF0) == 0xB0C0;\n}\n" bvc_registers)
host_kernel_function(bochs_vbe_clear drivers/gpu/bochs_vbe.cpp "VbeCaps VbeQuery" bvc_query)
host_kernel_function(bochs_vbe_clear drivers/gpu/bochs_vbe.cpp "bool VbeSetMode" bvc_set_mode)
host_kernel_function(bochs_vbe_clear drivers/gpu/bochs_vbe.cpp "bool VbeSetEnabled" bvc_set_enabled)

# m-display (video-core-4): a `framebuffer` driver-domain restart frees the
# compose shadow and the presented snapshot instead of forgetting them.
add_host_test(fb_restart_frames)
target_compile_definitions(test_fb_restart_frames PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(fb_restart_frames drivers/video/framebuffer.cpp "void FramebufferTeardown" fbr_teardown)
host_kernel_function(fb_restart_frames drivers/video/framebuffer.cpp "void FramebufferDropComposeBuffers" fbr_drop_compose_buffers)
fuvm_extract_span(fb_restart_frames core/boot_bringup.cpp "            duetos::drivers::video::CompositorLock();\n            duetos::drivers::video::FramebufferTeardown();" "            duetos::drivers::video::CompositorUnlock();\n" fbr_restart_hook)

# LG-02: UI sound cues are raised under the compositor lock, so a caller must
# never wait out the tone.
add_host_test(sound_cue)
target_sources(test_sound_cue PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/sound_cue.cpp")
target_include_directories(test_sound_cue PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")

# LG-03: the per-user calendar file survives interrupted saves and is never
# replaced while it holds something the event table does not.
add_host_test(calendar_persist)
target_sources(
    test_calendar_persist
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/user_scope.cpp"
)
target_include_directories(test_calendar_persist PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")
host_kernel_function(calendar_persist apps/calendar.cpp "bool ValidDate" calendar_persist_valid_date)
host_kernel_function(calendar_persist apps/calendar.cpp "bool CalendarAddEvent" calendar_persist_add_event)
fuvm_extract_span(
    calendar_persist
    apps/calendar.cpp
    "constexpr const char kUserCalendarDir[]"
    "constexpr u32 kFileBufCap = kMaxEvents * (kLineMax + 1) + 16;"
    calendar_persist_constants
)
host_kernel_function(calendar_persist apps/calendar.cpp "void EmitU32" calendar_persist_emit)
host_kernel_function(calendar_persist apps/calendar.cpp "bool ParseU32" calendar_persist_parse_u32)
host_kernel_function(calendar_persist apps/calendar.cpp "u32 SerialiseEvents" calendar_persist_serialise)
host_kernel_function(calendar_persist apps/calendar.cpp "bool SaveToPaths" calendar_persist_save_paths)
host_kernel_function(calendar_persist apps/calendar.cpp "bool ReadDocument" calendar_persist_read_document)
host_kernel_function(calendar_persist apps/calendar.cpp "bool ParseDocument" calendar_persist_parse_document)
host_kernel_function(calendar_persist apps/calendar.cpp "bool LoadFromPath" calendar_persist_load_path)
fuvm_extract_span(calendar_persist apps/calendar.cpp "struct StoredEvent" "};" calendar_persist_stored_event)
host_kernel_function(calendar_persist apps/calendar.cpp "bool CalendarFirstEventText" calendar_persist_first_event_text)
host_kernel_function(calendar_persist apps/calendar.cpp "void ScrubSlot" calendar_persist_scrub_slot)
host_kernel_function(calendar_persist apps/calendar.cpp "void RefreshFooterText" calendar_persist_footer)
host_kernel_function(calendar_persist apps/calendar.cpp "void CalendarResetForLogout" calendar_persist_reset)
host_kernel_function_optional(calendar_persist apps/calendar.cpp "bool KeptAsideName" calendar_persist_aside_name)
host_kernel_function(calendar_persist apps/calendar.cpp "bool SetAside" calendar_persist_set_aside)
host_kernel_function(calendar_persist apps/calendar.cpp "bool PrepareSave" calendar_persist_prepare_save)
host_kernel_function(calendar_persist apps/calendar.cpp "bool CalendarSave" calendar_persist_save)
host_kernel_function(calendar_persist apps/calendar.cpp "bool CalendarLoad" calendar_persist_load)
host_kernel_function(calendar_persist apps/calendar.cpp "void CalendarAnnounceSave" calendar_persist_announce)
fuvm_extract_span(
    calendar_persist
    core/boot_tasks.cpp
    "if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::calendar::CalendarWindow())"
    "[ui] ^S calendar save FAILED\\n\");"
    calendar_persist_ctrl_s
)

# Calendar date selection at the first and last month (grid click, Shift+arrow), cut from calendar.cpp.
add_host_test(calendar_dates)
fuvm_extract_span(
    calendar_dates
    apps/calendar.cpp
    "constexpr u32 kCellW = 36;"
    "\"NOVEMBER\", \"DECEMBER\",\n};"
    cal_dates_layout
)
fuvm_extract_span(calendar_dates apps/calendar.cpp "struct State\n" "false, 0, 0, 0};" cal_dates_state)
host_kernel_function(calendar_dates apps/calendar.cpp "u32 DayOfWeek" cal_dates_day_of_week)
host_kernel_function(calendar_dates apps/calendar.cpp "u32 DaysInMonth" cal_dates_days_in_month)
host_kernel_function(calendar_dates apps/calendar.cpp "void Step" cal_dates_step)
host_kernel_function_optional(calendar_dates apps/calendar.cpp "bool CellDate" cal_dates_cell)
host_kernel_function(calendar_dates apps/calendar.cpp "bool CalendarOnClick" cal_dates_click)
host_kernel_function(calendar_dates apps/calendar.cpp "void StepSelectionByDays" cal_dates_step_days)

# Shell commands with their own number parsing: nothing wraps (cut from kernel/shell/).
add_host_test(shell_numbers)
host_kernel_function(shell_numbers shell/shell_extra.cpp "void CmdExit" shnum_cmd_exit)
host_kernel_function(shell_numbers shell/shell_process.cpp "void CmdKill" shnum_cmd_kill)
host_kernel_function(shell_numbers shell/shell_security.cpp "void CmdSecEvents" shnum_cmd_sec_events)
host_kernel_function(shell_numbers shell/shell_utilities.cpp "void CmdSeq" shnum_cmd_seq)
host_kernel_function(shell_numbers shell/shell_filesystem.cpp "u32 ParseLineCount" shnum_line_count)
host_kernel_function(shell_numbers shell/shell_hardware.cpp "bool ParseBareHex64" shnum_parse_bare_hex)
host_kernel_function(shell_numbers shell/shell_leakcheck.cpp "bool ParseDecU64" shnum_parse_dec_u64)
host_kernel_function(shell_numbers shell/shell_process.cpp "bool ParseTid" shnum_parse_tid)
host_kernel_function(shell_numbers shell/shell_loadtest.cpp "bool ParseU32" shnum_parse_u32)
host_kernel_function(shell_numbers shell/shell_wget.cpp "bool ParseU64Dec" shnum_parse_u64_dec)
host_kernel_function(shell_numbers shell/shell_utilities.cpp "void CmdExpr" shnum_cmd_expr)
host_kernel_function(shell_numbers shell/shell_pathutil.cpp "bool ParseI64" shnum_parse_i64)
host_kernel_function(shell_numbers shell/shell_format.cpp "void WriteI64Dec" shnum_write_i64)

# Admin commands that keep a typed number in a u32 or smaller: refused, never
# zeroed or wrapped. The parsers are the real shell_pathutil.cpp.
add_host_test(shell_admin_numbers)
target_sources(test_shell_admin_numbers PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_pathutil.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_state.cpp"
)
target_compile_definitions(test_shell_admin_numbers PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_shell_admin_numbers PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
host_kernel_function(shell_admin_numbers shell/shell_debug.cpp "const char* BpErrName" shadm_bp_err_name)
host_kernel_function(shell_admin_numbers shell/shell_debug.cpp "const char* BpKindName" shadm_bp_kind_name)
host_kernel_function(shell_admin_numbers shell/shell_debug.cpp "void CmdBp" shadm_cmd_bp)
host_kernel_function(shell_admin_numbers shell/shell_network.cpp "void CmdCrTrace" shadm_cmd_crtrace)
host_kernel_function(shell_admin_numbers shell/shell_network.cpp "void CmdFirewall" shadm_cmd_firewall)
host_kernel_function(shell_admin_numbers shell/shell_network.cpp "void CmdFwTrace" shadm_cmd_fwtrace)
host_kernel_function(shell_admin_numbers shell/shell_security.cpp "void CmdGuardExcept" shadm_cmd_guard_except)
host_kernel_function(shell_admin_numbers shell/shell_security.cpp "void CmdIdleLock" shadm_cmd_idlelock)
host_kernel_function(shell_admin_numbers shell/shell_debug.cpp "void CmdInstr" shadm_cmd_instr)
host_kernel_function(shell_admin_numbers shell/shell_hardware.cpp "void CmdIo" shadm_cmd_io)
host_kernel_function(shell_admin_numbers shell/shell_logging.cpp "void CmdKdbg" shadm_cmd_kdbg)
host_kernel_function(shell_admin_numbers shell/shell_debug.cpp "void CmdMemDump" shadm_cmd_memdump)
host_kernel_function(shell_admin_numbers shell/shell_hardware.cpp "bool DangerConfirmed" shadm_danger_confirmed)
host_kernel_function(shell_admin_numbers shell/shell_hardware.cpp "bool ParseBareHex64" shadm_parse_bare_hex)
host_kernel_function(shell_admin_numbers shell/shell_network.cpp "bool ParseFwAction" shadm_parse_fw_action)
host_kernel_function(shell_admin_numbers shell/shell_network.cpp "bool ParseFwDirection" shadm_parse_fw_direction)
host_kernel_function(shell_admin_numbers shell/shell_network.cpp "bool ParseFwPortRange" shadm_parse_fw_port_range)
host_kernel_function(shell_admin_numbers shell/shell_network.cpp "bool ParseFwPrefix" shadm_parse_fw_prefix)
host_kernel_function(shell_admin_numbers shell/shell_network.cpp "bool ParseFwProto" shadm_parse_fw_proto)
host_kernel_function(shell_admin_numbers shell/shell_network.cpp "bool ParseIpv4" shadm_parse_ipv4)
host_kernel_function(shell_admin_numbers shell/shell_dbg.cpp "duetos::debug::BpKind ParseKind" shadm_parse_kind)
host_kernel_function(shell_admin_numbers shell/shell_dbg.cpp "bool ParsePidArg" shadm_parse_pid_arg)
host_kernel_function(shell_admin_numbers shell/shell_debug.cpp "u32 TakeSuspendFlag" shadm_take_suspend_flag)
host_kernel_function(shell_admin_numbers shell/shell_dbg.cpp "void DoBp" shadm_do_bp)
host_kernel_function(shell_admin_numbers shell/shell_dbg.cpp "void DoRegs" shadm_do_regs)
host_kernel_function(shell_admin_numbers shell/shell_dbg.cpp "void DoWatch" shadm_do_watch)

# LG-05: the hung-task detector keeps running while the heartbeat is stuck in
# block I/O.
add_host_test(hung_task_watch)
target_include_directories(test_hung_task_watch PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")
host_kernel_function(hung_task_watch diag/heartbeat.cpp "void StartHeartbeatThread" hung_task_watch_start)
host_kernel_function(hung_task_watch diag/heartbeat.cpp "[[noreturn]] void HungTaskWatchMain" hung_task_watch_main)

# LG-09: a replayed domain dump ends where its own record ends.
add_host_test(domain_dump_replay)
target_sources(test_domain_dump_replay PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/security/domain_dump.cpp")
target_include_directories(test_domain_dump_replay PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")

# a-memory: hosted runs of the kernel's own frame allocator / heap / slab code
# (mm_host_world.h). The kernel image bounds are absolute symbols, hence no PIE;
# the kernel sources use the GNU asm dialect, hence GCC/Clang on x86-64 only.
function(host_mm_world name)
    add_host_test(${name})
    target_compile_definitions(test_${name} PRIVATE DUETOS_HOST_TEST=1)
    target_compile_options(test_${name} PRIVATE -fno-pie -include "${CMAKE_CURRENT_SOURCE_DIR}/mm_host_cpu_shim.h")
    target_include_directories(test_${name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/mm/multiboot2_rust/include")
    target_link_options(test_${name} PRIVATE -no-pie)
    target_link_libraries(test_${name} PRIVATE Threads::Threads)
    foreach(source ${ARGN})
        target_sources(test_${name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/mm/${source}")
    endforeach()
endfunction()
if(UNIX AND NOT MSVC)
    # MEM-01: total/free frames describe RAM that exists and can be handed out.
    host_mm_world(mm_ram_accounting frame_allocator.cpp)
    # MEM-10: page fills happen outside the frame lock and are never skipped.
    host_mm_world(mm_frame_fill frame_allocator.cpp)
    # MEM-17: empty slab blocks go back to the kernel heap.
    host_mm_world(mm_slab_trim frame_allocator.cpp kheap.cpp slab.cpp)
    # MEM-03: the kernel heap grows on demand and gives memory back.
    host_mm_world(mm_kheap_growth frame_allocator.cpp kheap.cpp slab.cpp)
endif()

# MEM-06: Win32 memory-status functions report the kernel's figures (32/64-bit).
add_host_test(win32_memory_status)
host_kernel_function(win32_memory_status ../userland/libs/kernel32/kernel32_sync.c "__declspec(dllexport) BOOL GlobalMemoryStatusEx" wms_ex64)
host_kernel_function(win32_memory_status ../userland/libs/kernel32/kernel32_io.c "__declspec(dllexport) BOOL GetPhysicallyInstalledSystemMemory" wms_installed64)
host_kernel_function(win32_memory_status ../userland/libs/kernel32_32/kernel32_32_misc.c "__declspec(dllexport) BOOL __stdcall GlobalMemoryStatusEx" wms_ex32)
host_kernel_function(win32_memory_status ../userland/libs/kernel32_32/kernel32_32_misc.c "__declspec(dllexport) void __stdcall GlobalMemoryStatus" wms_legacy32)

# fx-shell: the Duet start menu's pure state machine and layout (open, type to find apps / windows / settings / paths,
# arrows, Enter, Esc, mouse, power section, paging the app list with the pointer alone, recently used).
add_host_test(duet_start_menu)

# fx-shell: popup menu geometry and label split, cap-height text centring, the island dock's gloss / shadow geometry,
# and the memory / uptime readouts that replaced the FPS figure.
add_host_test(shell_chrome_layout)

# fx-shell review: no hover tooltip arms or paints under any surface of the overlay list (overlay_surfaces.h). Compiles the kernel's own WidgetTooltipTrack / WidgetTooltipRender against recording stand-ins.
add_host_test(shell_overlay_guard)
host_kernel_function(shell_overlay_guard drivers/video/widget.cpp "void CadenceKickLocked" sog_cadence_kick)
host_kernel_function(shell_overlay_guard drivers/video/widget.cpp "void TooltipSchedule" sog_tooltip_schedule)
host_kernel_function(shell_overlay_guard drivers/video/widget.cpp "bool WidgetTooltipTrack" sog_tooltip_track)
host_kernel_function(shell_overlay_guard drivers/video/widget.cpp "void WidgetTooltipRender" sog_tooltip_render)

# fx-shell review: a path chosen in the start menu or the Quick Launcher is split into the folder names Files walks
# (kernel/apps/files_path.h); anything the breadcrumb cannot hold exactly is refused. The walk is the kernel's own
# FilesOpenPath and its helpers, run over a fake volume served through duetfs_readdir.
# Listing a DuetFS directory: few large pages, because every page checks the whole directory.
add_host_test(duetfs_listing_calls)
target_compile_definitions(test_duetfs_listing_calls PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(duetfs_listing_calls fs/dir_snapshot.cpp "i64 SnapshotDuetFs" dlc_snapshot_duetfs)
host_kernel_function(duetfs_listing_calls fs/mount.cpp "void StrCopyCapped" dlc_str_copy)
host_kernel_function(duetfs_listing_calls fs/mount.cpp "bool CopyBoundedSubpath" dlc_copy_bounded)
host_kernel_function(duetfs_listing_calls fs/mount.cpp "bool DuetFsLookupFromNode" dlc_duetfs_lookup_from_node)
host_kernel_function(duetfs_listing_calls shell/shell_filesystem.cpp "bool SubstringPresent" dlc_substring_present)
host_kernel_function(duetfs_listing_calls shell/shell_filesystem.cpp "void VfsLsDir" dlc_vfs_ls_dir)
host_kernel_function(duetfs_listing_calls shell/shell_filesystem.cpp "bool FindDuetFs" dlc_find_duetfs)

add_host_test(files_open_path)
host_kernel_function(files_open_path apps/files.cpp "void RescanDuetFs" fop_rescan_duetfs)
host_kernel_function(files_open_path apps/files.cpp "void EnterDriveRoot" fop_enter_drive_root)
host_kernel_function(files_open_path apps/files.cpp "bool DuetFsEnter" fop_duetfs_enter)
host_kernel_function(files_open_path apps/files.cpp "bool FilesOpenPath" fop_files_open_path)

# fx-shell review 2: the start menus and the Quick Launcher across a user switch (the gate closes them, the desktop
# handover resets them: a query staged by one user must not run on the next user's Enter), and which hidden windows
# their catalogs offer as minimized. The kernel's own overlay wrappers, LoginStart and the scrub table run over
# stand-ins; a function the tree lacks extracts empty and the behaviour fails at run time.
add_host_test(shell_overlay_handover)
target_compile_definitions(test_shell_overlay_handover PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(shell_overlay_handover drivers/video/quick_launcher.cpp "void SyncLauncherOpenAtomic" soh_ql_sync_open_atomic)
host_kernel_function(shell_overlay_handover drivers/video/quick_launcher.cpp "void QuickLauncherOpen" soh_ql_open)
host_kernel_function(shell_overlay_handover drivers/video/quick_launcher.cpp "void QuickLauncherOpenPalette" soh_ql_open_palette)
host_kernel_function(shell_overlay_handover drivers/video/quick_launcher.cpp "void QuickLauncherClose" soh_ql_close)
host_kernel_function(shell_overlay_handover drivers/video/quick_launcher.cpp "bool QuickLauncherIsOpen" soh_ql_is_open)
host_kernel_function(shell_overlay_handover drivers/video/quick_launcher.cpp "bool QuickLauncherFeedKey" soh_ql_feed_key)
host_kernel_function(shell_overlay_handover drivers/video/quick_launcher.cpp "bool QuickLauncherFeedChar" soh_ql_feed_char)
host_kernel_function(shell_overlay_handover drivers/video/quick_launcher.cpp "QuickLaunchAction QuickLauncherTakePendingAction" soh_ql_take_pending)
host_kernel_function_optional(shell_overlay_handover drivers/video/quick_launcher.cpp "void QuickLauncherResetForLogout" soh_ql_reset_for_logout)
host_kernel_function(shell_overlay_handover drivers/video/aero_start_menu.cpp "void AeroStartMenuOpen" soh_as_open)
host_kernel_function(shell_overlay_handover drivers/video/aero_start_menu.cpp "void AeroStartMenuClose" soh_as_close)
host_kernel_function(shell_overlay_handover drivers/video/aero_start_menu.cpp "bool AeroStartMenuIsOpen" soh_as_is_open)
host_kernel_function(shell_overlay_handover drivers/video/aero_start_menu.cpp "bool AeroStartMenuFeedKey" soh_as_feed_key)
host_kernel_function(shell_overlay_handover drivers/video/aero_start_menu.cpp "bool AeroStartMenuFeedChar" soh_as_feed_char)
host_kernel_function(shell_overlay_handover drivers/video/aero_start_menu.cpp "AeroStartAction AeroStartMenuTakePendingAction" soh_as_take_pending)
host_kernel_function_optional(shell_overlay_handover drivers/video/aero_start_menu.cpp "void AeroStartMenuResetForLogout" soh_as_reset_for_logout)
host_kernel_function(shell_overlay_handover drivers/video/duet_start_menu.cpp "void DuetSyncOpen" soh_ds_sync_open)
host_kernel_function(shell_overlay_handover drivers/video/duet_start_menu.cpp "void DuetAfterInput" soh_ds_after_input)
host_kernel_function(shell_overlay_handover drivers/video/duet_start_menu.cpp "void DuetStartMenuOpen" soh_ds_open)
host_kernel_function(shell_overlay_handover drivers/video/duet_start_menu.cpp "void DuetStartMenuClose" soh_ds_close)
host_kernel_function(shell_overlay_handover drivers/video/duet_start_menu.cpp "bool DuetStartMenuIsOpen" soh_ds_is_open)
host_kernel_function(shell_overlay_handover drivers/video/duet_start_menu.cpp "bool DuetStartMenuFeedKey" soh_ds_feed_key)
host_kernel_function(shell_overlay_handover drivers/video/duet_start_menu.cpp "bool DuetStartMenuFeedChar" soh_ds_feed_char)
host_kernel_function(shell_overlay_handover drivers/video/duet_start_menu.cpp "QuickLaunchAction DuetStartMenuTakePendingAction" soh_ds_take_pending)
host_kernel_function_optional(shell_overlay_handover drivers/video/duet_start_menu.cpp "void DuetStartMenuResetForLogout" soh_ds_reset_for_logout)
host_kernel_function(shell_overlay_handover core/boot_tasks.cpp "bool CloseFlyoutsExceptLocked" soh_close_flyouts)
host_kernel_function(shell_overlay_handover core/boot_tasks.cpp "void CloseOverlaysForQuickLauncher" soh_close_overlays)
host_kernel_function_optional(shell_overlay_handover core/boot_tasks.cpp "void ShellOverlaysCloseForGate" soh_overlays_close_for_gate)
host_kernel_function(shell_overlay_handover security/login.cpp "void LoginActiveStore" soh_login_active_store)
host_kernel_function(shell_overlay_handover security/login.cpp "void ClearField" soh_login_clear_field)
host_kernel_function(shell_overlay_handover security/login.cpp "void LoginStart" soh_login_start)
fuvm_extract_span(shell_overlay_handover security/login.cpp "struct DesktopScrubHook\n{" "\n};" soh_scrub_hook_struct)
fuvm_extract_span(shell_overlay_handover security/login.cpp "constexpr DesktopScrubHook kDesktopScrubHooks[] = {" "\n};" soh_scrub_hook_table)
host_kernel_function(shell_overlay_handover security/login.cpp "void ScrubDesktopAppState" soh_scrub_app_state)

# fx-shell review 2: the main-drive name index behind the start menu / Quick Launcher file search (bounded breadth-first
# walk, never a cut path, nothing deeper than Files walks), its catalog rows, and which hidden windows a catalog lists.
add_host_test(drive_index)
# The kernel half: the UI ticker walks the drive only after something was written to it.
add_host_test(drive_index_refresh)
target_compile_definitions(test_drive_index_refresh PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_drive_index_refresh PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/drive_index.cpp")

# fx-shell: static guard that the kernel still calls the pieces above (start routing and its input line, popup, dock,
# stats, wallpaper, the shared overlay predicate, FilesOpenPath). Runs without a build.
add_test(NAME shell_first_impression_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-shell-first-impression-contract.py")

# What DesktopCompose paints over the windows is in overlay_surfaces.h, in the same order.
add_test(NAME overlay_paint_order_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-overlay-paint-order-contract.py")

# fx-bar-shadow: no gap between an object and its soft shadow. Real
# shadow.cpp against the baked atlas (shared with shadow_edge_join), and the
# taskbar's own shadow call lifted out of taskbar.cpp.
add_host_test(shadow_no_gap)
target_sources(test_shadow_no_gap PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/shadow.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp"
)
target_include_directories(test_shadow_no_gap PRIVATE "${_fx_aa_shadow_atlas_dir}")
host_kernel_function(shadow_no_gap drivers/video/taskbar.cpp "void DrawTaskbarShadow" taskbar_shadow)
if(NOT MSVC)
    target_compile_options(test_shadow_no_gap PRIVATE
        -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function)
endif()

# b1-exfat-duetfs: exFAT cluster allocator cost, bounds and reuse. Same real
# driver + Rust parser as exfat_multisector (target duetos_exfat_host_rust).
if(NOT MSVC)
    add_host_test(exfat_allocator)
    target_compile_definitions(test_exfat_allocator PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_exfat_allocator
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/exfat.cpp"
    )
    add_dependencies(test_exfat_allocator duetos_exfat_host_rust)
    target_link_libraries(
        test_exfat_allocator
        PRIVATE
            "${DUETOS_EXFAT_HOST_STATICLIB}"
    )
    set_property(
        TARGET test_exfat_allocator
        APPEND PROPERTY LINK_DEPENDS "${DUETOS_EXFAT_HOST_STATICLIB}"
    )
endif()

# What the exFAT driver remembers of the FAT ends with the block generation.
if(NOT MSVC)
    add_host_test(exfat_device_change)
    target_compile_definitions(test_exfat_device_change PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_exfat_device_change
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/exfat.cpp"
    )
    add_dependencies(test_exfat_device_change duetos_exfat_host_rust)
    target_link_libraries(
        test_exfat_device_change
        PRIVATE
            "${DUETOS_EXFAT_HOST_STATICLIB}"
    )
    set_property(
        TARGET test_exfat_device_change
        APPEND PROPERTY LINK_DEPENDS "${DUETOS_EXFAT_HOST_STATICLIB}"
    )
endif()

# The DuetFS block-handle backend: runs of blocks, their bounds and cache_id.
add_host_test(duetfs_block_runs)
target_compile_definitions(test_duetfs_block_runs PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_duetfs_block_runs
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/duetfs_block_dev.cpp"
)

# b1-exfat-duetfs: laying another filesystem over a block device makes DuetFS
# forget the mount state it keeps.
add_host_test(duetfs_foreign_format)
target_compile_definitions(
    test_duetfs_foreign_format
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
)
host_kernel_function(duetfs_foreign_format shell/shell_storage.cpp "void CmdMkfs" b1_cmd_mkfs)

# b1-usb-input-net: USB absolute pointers, AltGr layouts, keyboard LEDs and
# USB class auto-bind. The real usbhid Rust crate is built once (same rlib +
# panic=abort staticlib recipe as duetos_exfat above).
set(DUETOS_USBHID_RLIB "${DUETOS_HOST_RUST_DIR}/libusbhid.rlib")
set(DUETOS_USBHID_HOST_STATICLIB "${DUETOS_HOST_RUST_DIR}/usbhid_host${CMAKE_STATIC_LIBRARY_SUFFIX}")
set(DUETOS_USBHID_SOURCE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/hid_rust/src/lib.rs")
set(DUETOS_USBHID_HOST_SHIM "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/usbhid_fuzz_shim.rs")
add_custom_command(
    OUTPUT "${DUETOS_USBHID_RLIB}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${DUETOS_HOST_RUST_DIR}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}" --edition=2021 -C panic=abort --crate-type=rlib --crate-name usbhid -O
            "${DUETOS_USBHID_SOURCE}" -o "${DUETOS_USBHID_RLIB}"
    DEPENDS "${DUETOS_USBHID_SOURCE}"
    COMMENT "Building hosted usbhid rlib"
    VERBATIM
)
add_custom_command(
    OUTPUT "${DUETOS_USBHID_HOST_STATICLIB}"
    COMMAND "${DUETOS_HOST_RUSTC_EXECUTABLE}" --edition=2021 -C panic=abort --crate-type=staticlib
            --extern "usbhid=${DUETOS_USBHID_RLIB}" "${DUETOS_USBHID_HOST_SHIM}" -o "${DUETOS_USBHID_HOST_STATICLIB}"
    DEPENDS "${DUETOS_USBHID_HOST_SHIM}" "${DUETOS_USBHID_RLIB}"
    COMMENT "Building hosted usbhid static library"
    VERBATIM
)
add_custom_target(duetos_usbhid_host_rust DEPENDS "${DUETOS_USBHID_HOST_STATICLIB}")

# hw-usb-abs-pointer: QEMU usb-tablet positions through the real descriptor
# walk, HidMouseInjectWithLayout and the packet coalescer.
add_host_test(hid_absolute_pointer)
target_compile_definitions(test_hid_absolute_pointer PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(
    test_hid_absolute_pointer PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/hid_rust/include"
)
target_sources(
    test_hid_absolute_pointer
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/hid_descriptor.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_input.cpp"
)
add_dependencies(test_hid_absolute_pointer duetos_usbhid_host_rust)
target_link_libraries(test_hid_absolute_pointer PRIVATE "${DUETOS_USBHID_HOST_STATICLIB}")
set_property(TARGET test_hid_absolute_pointer APPEND PROPERTY LINK_DEPENDS "${DUETOS_USBHID_HOST_STATICLIB}")
# The Rust crate's own unit tests (descriptor fields, limits).
add_test(
    NAME usbhid_rust_unit
    COMMAND "${CMAKE_COMMAND}" -E chdir "${DUETOS_HOST_RUST_DIR}" "${CMAKE_COMMAND}"
            "-DRUSTC=${DUETOS_HOST_RUSTC_EXECUTABLE}" "-DSRC=${DUETOS_USBHID_SOURCE}"
            -P "${CMAKE_SOURCE_DIR}/run_rust_unit_tests.cmake"
)

# x-a11y-03-altgr-iso-key: the real layout tables, the PS/2 event decoder and
# the HID decoder: AltGr level, the key next to left Shift, right Alt as AltGr.
add_host_test(keyboard_altgr_layouts)
target_compile_definitions(test_keyboard_altgr_layouts PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(
        test_keyboard_altgr_layouts PRIVATE -Wno-unused-const-variable -Wno-unused-variable -Wno-unused-function
    )
endif()
target_sources(
    test_keyboard_altgr_layouts
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/keymaps.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp"
)
fuvm_extract_span(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "constexpr u8 kScanExtendedPrefix = 0xE0;" "constexpr u8 kScanCapsLock = 0x3A;" altgr_scan_consts_a)
fuvm_extract_span(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "constexpr u8 kScanLCtrl = 0x1D;" "constexpr u8 kScanExtMetaRight = 0x5C;" altgr_scan_consts_b)
fuvm_extract_span(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "constexpr u64 kRingSize = 64;" "constinit u64 g_ring_tail = 0; // read cursor (task)" altgr_ring)
fuvm_extract_span(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "constinit sync::SpinLock g_ring_pop_lock{};" "    return !g_ring_captured && __atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE) != g_ring_tail;\n}" altgr_ring_pop)
fuvm_extract_span(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "// g_held_keys under its lock." "    return g_held_keys.ReleaseAny();\n}" altgr_held)
host_kernel_function(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "u8 CurrentModifiers" altgr_current_modifiers)
host_kernel_function(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "u8 DeleteModifiers" altgr_delete_modifiers)
host_kernel_function(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "u16 TranslateExtendedScan" altgr_translate_ext)
host_kernel_function(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "u16 TranslateFKey" altgr_translate_fkey)
fuvm_extract_span(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "constexpr u32 kAheadSize = 128;" "constinit u32 g_ahead_count = 0;" altgr_ahead)
host_kernel_function(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "KeyEvent ReadKeyRings" altgr_read_key_rings)
host_kernel_function(keyboard_altgr_layouts drivers/input/ps2kbd.cpp "KeyEvent Ps2KeyboardReadEvent" altgr_read_event)

# hw-usb-net-bt-autobind: the matcher over configuration descriptors, the bind
# task's pass, and the route choice between a PCI and a USB NIC.
add_host_test(usb_class_match)
target_compile_definitions(test_usb_class_match PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_usb_class_match PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_class_bind.cpp"
)
host_kernel_function(usb_class_match net/stack.cpp "bool ActiveIpv4ConfigRead" ucm_active_config)
host_kernel_function(usb_class_match net/stack.cpp "bool Ipv4ConfigForTargetRead" ucm_target_config)
host_kernel_function(usb_class_match drivers/usb/xhci_admin.cpp "u32 XhciEnumerateDeviceTokens" ucm_device_tokens)
host_kernel_function(usb_class_match drivers/usb/xhci_admin.cpp "UsbClassDriver XhciDeviceClassDriver" ucm_device_class_driver)
host_kernel_function(usb_class_match security/login.cpp "bool LoginActiveLoad" ucm_login_active_load)
host_kernel_function(usb_class_match security/login.cpp "void LoginActiveStore" ucm_login_active_store)
host_kernel_function(usb_class_match security/login.cpp "bool LoginIsActive" ucm_login_is_active)
if(TARGET test_xhci_lifecycle_w3sc2)
    host_kernel_function(xhci_lifecycle_w3sc2 drivers/usb/xhci_admin.cpp "UsbClassDriver XhciDeviceClassDriver" xlc_device_class_driver)
endif()

# hw-keyboard-leds: Caps Lock from any keyboard, its light on PS/2 and USB, and
# scan codes that arrive around the keyboard's acknowledgement.
add_host_test(keyboard_leds)
target_compile_definitions(test_keyboard_leds PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(
        test_keyboard_leds PRIVATE -Wno-unused-const-variable -Wno-unused-variable -Wno-unused-function
    )
endif()
target_sources(
    test_keyboard_leds
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/keymaps.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/keyboard_leds.cpp"
)
fuvm_extract_span(keyboard_leds drivers/input/ps2kbd.cpp "constexpr u16 kDataPort = 0x60;" "constexpr u16 kStatusPort = 0x64;" leds_ports)
fuvm_extract_span(keyboard_leds drivers/input/ps2kbd.cpp "constexpr u8 kStatusOutputFull = 1U << 0;" "constexpr u8 kStatusMouseData = 1U << 5;" leds_status)
fuvm_extract_span(keyboard_leds drivers/input/ps2kbd.cpp "constexpr u64 kRingSize = 64;" "constinit u64 g_ring_tail = 0; // read cursor (task)" leds_ring)
fuvm_extract_span(keyboard_leds drivers/input/ps2kbd.cpp "constinit sync::SpinLock g_ring_pop_lock{};" "    return !g_ring_captured && __atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE) != g_ring_tail;\n}" leds_ring_pop)
fuvm_extract_span(keyboard_leds drivers/input/ps2kbd.cpp "// g_held_keys under its lock." "    return g_held_keys.ReleaseAny();\n}" leds_held)
fuvm_extract_span(keyboard_leds drivers/input/ps2kbd.cpp "constexpr u8 kScanExtendedPrefix = 0xE0;" "constexpr u8 kScanCapsLock = 0x3A;" leds_scan_consts_a)
fuvm_extract_span(keyboard_leds drivers/input/ps2kbd.cpp "constexpr u8 kScanLCtrl = 0x1D;" "constexpr u8 kScanExtMetaRight = 0x5C;" leds_scan_consts_b)
fuvm_extract_span(keyboard_leds drivers/input/ps2kbd.cpp "constinit bool g_command_waiting = false;" "constexpr u8 kKbdResend = 0xFE;" leds_command_state)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "void WakeReader" leds_wake_reader)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "void IrqHandler" leds_irq_handler)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "u8 CurrentModifiers" leds_current_modifiers)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "u8 DeleteModifiers" leds_delete_modifiers)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "u16 TranslateExtendedScan" leds_translate_ext)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "u16 TranslateFKey" leds_translate_fkey)
fuvm_extract_span(keyboard_leds drivers/input/ps2kbd.cpp "constexpr u32 kAheadSize = 128;" "constinit u32 g_ahead_count = 0;" leds_ahead)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "KeyEvent ReadKeyRings" leds_read_key_rings)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "KeyEvent Ps2KeyboardReadEvent" leds_read_event)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "bool KbdCommand" leds_kbd_command)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "bool Ps2KeyboardSendTypematic" leds_send_typematic)
host_kernel_function(keyboard_leds drivers/input/ps2kbd.cpp "bool Ps2KeyboardSendLeds" leds_send_leds)
host_kernel_function(keyboard_leds drivers/usb/xhci_input.cpp "bool XhciKeyboardsSetLeds" leds_xhci_set)
host_kernel_function(keyboard_leds drivers/usb/xhci_enum.cpp "void ApplyHidKeyboardLayout" leds_apply_layout)

# m-usb-input: a restart of the "drivers/input" domain and a wake from sleep
# while the kbd-cmd task has a command for the keyboard (whole drivers).
add_host_test(ps2_restart)
target_compile_definitions(test_ps2_restart PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(test_ps2_restart BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/ps2_restart_shim")
target_sources(
    test_ps2_restart
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/keymaps.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/keyboard_leds.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ps2kbd.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ps2mouse.cpp"
)
target_link_libraries(test_ps2_restart PRIVATE Threads::Threads)
fuvm_extract_span(ps2_restart power/suspend.cpp "void ResumeSerial()" "// Re-establish the interrupt controllers" ps2r_participants)
host_kernel_function(ps2_restart power/suspend.cpp "void PowerSuspendInit" ps2r_suspend_init)

# c-pe32-cxx: the PE32 (i386) C++ exception personality (duet_cxx_frame32.h)
# on hand-built FuncInfo / ThrowInfo tables.
add_host_test(pe32_cxx_frame)
target_compile_definitions(test_pe32_cxx_frame PRIVATE DUETOS_HOST_TEST=1)

# fx-dll-base: the shared DLL base picker (kernel/loader/dll_base_picker.h).
add_host_test(dll_base_picker)

# boot-02: a release boot starts no probe program or demo listener (core/boot_optins.h).
add_host_test(boot_optins)

# boot-10: seeding the disabled guest account runs no password derivation and it still refuses every password at the
# cost of any refusal. Argon2idDerive is a counting stand-in inside the test.
add_host_test(auth_guest_record)
target_compile_definitions(
    test_auth_guest_record
    PRIVATE
        DUETOS_HOST_TEST=1
        DUETOS_FIX_JOURNAL_OFF=1
        DUETOS_W2G_AUTH_WINDOW_TEST=1
)
target_sources(
    test_auth_guest_record
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/security/auth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/password_hash.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/persistence.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/security/rbac_persist.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
)
if(NOT MSVC)
    target_compile_options(test_auth_guest_record PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_auth_guest_record PRIVATE Threads::Threads)

# boot-08: the boot cyclic self-test stops waiting once every test cyclic has fired (time/cyclic.h).
add_host_test(cyclic_selftest_wait)

# boot-06: the periodic KERNEL.THK flush writes only new causal records and never deletes the file first.
add_host_test(selfthink_persist_flush)
target_compile_definitions(test_selfthink_persist_flush PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_selfthink_persist_flush PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/diag/selfthink_persist.cpp")

# fx-net: browser fetch path against a hostile server (critical headers, 304 /
# 200 cache eviction, body checksums, render-or-save decision, fetch deadline).
add_host_test(http_fetch_hardening)
target_compile_definitions(test_http_fetch_hardening PRIVATE DUETOS_HOST_TEST=1)
target_include_directories(test_http_fetch_hardening BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
target_sources(
    test_http_fetch_hardening
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http_pool.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/http_content.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/adler32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/deflate.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/gzip.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/string.cpp"
)
target_link_libraries(test_http_fetch_hardening PRIVATE Threads::Threads)

# fx-net: browser ResolveHost and revocation ResolveIpv4, compiled verbatim,
# against a model with one DNS query slot, the worst case of the real table.
add_host_test(dns_retry_callers)
target_compile_definitions(test_dns_retry_callers PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(dns_retry_callers apps/browser.cpp "bool ResolveHost" fx_net_resolve_host)
host_kernel_function(dns_retry_callers net/tls_revocation_net.cpp "bool ResolveIpv4" fx_net_resolve_ipv4)
# fx-net: browser link resolution, compiled verbatim: a URL is whole or refused.
add_host_test(browser_resolve_url)
host_kernel_function(browser_resolve_url apps/browser.cpp "void StrCopyCap" fx_net_str_copy_cap)
host_kernel_function(browser_resolve_url apps/browser.cpp "bool StrAppend" fx_net_str_append)
host_kernel_function(browser_resolve_url apps/browser.cpp "ParsedUrl ParseUrl" fx_net_parse_url)
host_kernel_function(browser_resolve_url apps/browser.cpp "void NormalizeUrlPath" fx_net_normalize_url_path)
host_kernel_function(browser_resolve_url apps/browser.cpp "void AppendOrigin" fx_net_append_origin)
host_kernel_function(browser_resolve_url apps/browser.cpp "UrlRefStatus ResolveUrl" fx_net_resolve_url)
host_kernel_function(browser_resolve_url apps/browser.cpp "void FollowHref" fx_net_follow_href)
host_kernel_function(browser_resolve_url apps/browser.cpp "bool LandedUrlUsable" fx_net_landed_url_usable)
# fx-net: the assistant's HTTPS request against a slow, silent or cut-off peer.
add_host_test(browser_assistant_fetch)
target_compile_definitions(test_browser_assistant_fetch PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_browser_assistant_fetch PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/assistant_remote.cpp")
fuvm_extract_span(browser_assistant_fetch apps/browser.cpp "bool IsDisallowedRemoteLlmIp(" "    return parsed;\n}" fx_net_remote_llm_transport)
host_kernel_function(browser_assistant_fetch net/tls_socket.cpp "i64 SocketTransportRead" fx_net_tls_socket_read)
add_test(NAME browser_fetch_limits_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-browser-fetch-limits-contract.py")

# c-pcie-aer: PCIe AER status decode, read/clear against a fake register
# block, burst rate limiting and the HEST firmware-first check (header-only).
add_host_test(pci_aer)
# The poller TU itself, over a fake PCI table, config space and log ring.
add_host_test(pci_aer_poll)
target_sources(test_pci_aer_poll PRIVATE ../../kernel/drivers/pci/pci_aer.cpp)
# klog's own ring and `dmesg` renderer, so the test reads what the shell prints.
fuvm_extract_span(pci_aer_poll log/klog.cpp "struct LogEntry\n{" "\n};" aer_log_entry)
host_kernel_function(pci_aer_poll log/klog.cpp "inline void PushEntry" aer_push_entry)
host_kernel_function(pci_aer_poll log/klog.cpp "inline const char* LevelTag" aer_level_tag)
host_kernel_function(pci_aer_poll log/klog.cpp "void DumpLogRingToFiltered" aer_dmesg)
# The poller decides once per process who owns AER, so each HEST case is a run.
add_test(NAME pci_aer_poll_hest_unusable COMMAND test_pci_aer_poll hest-unusable)
add_test(NAME pci_aer_poll_hest_unreadable COMMAND test_pci_aer_poll hest-unreadable)
add_test(NAME pci_aer_poll_hest_firmware_first COMMAND test_pci_aer_poll hest-firmware-first)
add_test(NAME pci_aer_poll_hest_os_owned COMMAND test_pci_aer_poll hest-os-owned)

# c-simd: the vector row kernels of the compositor. test_blend runs the
# kernel's own kernel_simd.S (GNU assembler syntax, SysV calls) against
# BlendOver; kernel_simd_host.cpp stands in for the vector sections of
# arch/x86_64/fpu.cpp.
if(NOT MSVC AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
    set(_c_simd_obj "${CMAKE_CURRENT_BINARY_DIR}/c_simd_kernel_simd.o")
    add_custom_command(
        OUTPUT "${_c_simd_obj}"
        COMMAND "${CMAKE_C_COMPILER}" -c "${CMAKE_SOURCE_DIR}/../../kernel/arch/x86_64/kernel_simd.S" -o "${_c_simd_obj}"
        DEPENDS "${CMAKE_SOURCE_DIR}/../../kernel/arch/x86_64/kernel_simd.S"
        COMMENT "Assembling kernel/arch/x86_64/kernel_simd.S for the host tests"
        VERBATIM
    )
    # test_dp_present_overflow includes the FramebufferBlit body, which calls
    # SurfaceCopy (drivers/video/blend_rows.cpp).
    foreach(_c_simd_target test_blend test_dp_present_overflow)
        target_sources(${_c_simd_target} PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/blend_rows.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/kernel_simd_host.cpp"
            "${_c_simd_obj}")
        target_compile_definitions(${_c_simd_target} PRIVATE DUETOS_HOST_SIMD_ROWS=1)
    endforeach()
    # test_blend watches which copy row blend_rows.cpp calls.
    target_link_options(test_blend PRIVATE
        "LINKER:--wrap=KernelSimdCopySse2" "LINKER:--wrap=KernelSimdCopyAvx2")
endif()

# c-dma-alias (LG-14): the root buses the ACPI host bridges declare, read with
# the real AML evaluator. The resolver that uses them is test_pci_dma_alias,
# the plumbing through PciDmaAlias is test_pci_rescan_gate.
add_host_test(acpi_pci_roots)
target_compile_definitions(test_acpi_pci_roots PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_acpi_pci_roots
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/aml_eval.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/pci_roots.cpp"
)
host_kernel_function(pci_rescan_gate drivers/pci/pci.cpp "void LoadRootBuses" pcirg_load_root_buses)

# Firmware AML that leads the evaluator back into itself: one test per way in.
add_host_test(aml_eval_recursion)
# The test runs each case on a stack of about 4 MiB of its own.
target_compile_definitions(test_aml_eval_recursion PRIVATE DUETOS_HOST_TEST=1
    "DUETOS_AML_UNKNOWN_STACK_BUDGET=(2560u*1024u)")
target_sources(test_aml_eval_recursion PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/acpi/aml_eval.cpp")
target_link_libraries(test_aml_eval_recursion PRIVATE Threads::Threads)
set_tests_properties(aml_eval_recursion PROPERTIES TIMEOUT 120)
foreach(_aml_case name_self name_pair package_self method_self name_method alias_self region_self name_chain
        method_chain fan_out nested_loops deepest)
    add_test(NAME aml_eval_recursion_${_aml_case} COMMAND test_aml_eval_recursion ${_aml_case})
    set_tests_properties(aml_eval_recursion_${_aml_case} PROPERTIES TIMEOUT 60)
endforeach()

# The pointer events of a virtio-input device, any 32-bit value in them.
add_host_test(virtio_input_pointer)
target_compile_definitions(test_virtio_input_pointer PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_virtio_input_pointer PRIVATE -Wno-unused-const-variable -Wno-unused-variable -Wno-unused-function)
endif()
target_sources(test_virtio_input_pointer PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/keymaps.cpp")
fuvm_extract_span(virtio_input_pointer drivers/virtio/virtio_input.cpp "using duetos::drivers::input::KeyEvent;" "    ev.modifiers = ModMask(dev);\n    EmitEvent(ev);\n}" virtio_input_decoder)

# c-dma-alias (review SV-2): the namespace counts as ready when its tables have
# been walked, not when the walk starts.
add_host_test(aml_namespace_ready)
host_kernel_function(aml_namespace_ready acpi/aml.cpp "void AmlNamespaceBuild" anr_build)
host_kernel_function(aml_namespace_ready acpi/aml.cpp "::duetos::core::Result<void> AmlNamespaceShutdown" anr_shutdown)
host_kernel_function(aml_namespace_ready acpi/aml.cpp "bool AmlNamespaceReady" anr_ready)

# s-draw-scope: a program draws only into its own windows and reads no others.
# A window DC raster op combines with the window's own display list.
add_host_test(gdi_window_dc_rop2_scope)
target_compile_definitions(test_gdi_window_dc_rop2_scope PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_gdi_window_dc_rop2_scope PRIVATE -Wno-unused-function -Wno-unused-const-variable)
endif()
fuvm_extract_span(gdi_window_dc_rop2_scope drivers/video/widget.cpp "struct RegisteredWindow\n{" "constinit RegisteredWindow g_windows[kMaxWindows] = {};" rop2_scope_window_struct)
fuvm_extract_span(gdi_window_dc_rop2_scope drivers/video/widget.cpp "struct GdiShapeRec\n{" "// High-water mark over g_windows." rop2_scope_replay)
fuvm_extract_span(gdi_window_dc_rop2_scope drivers/video/widget.cpp "/// Reserve `bytes` of payload pool" "void WindowClearDisplayList(WindowHandle h)" rop2_scope_record)
host_kernel_function(gdi_window_dc_rop2_scope drivers/video/widget.cpp "void WindowClearDisplayList" rop2_scope_clear_list)
host_kernel_function(gdi_window_dc_rop2_scope drivers/video/widget.cpp "bool WindowGetClientRect" rop2_scope_client_rect)
host_kernel_function_optional(gdi_window_dc_rop2_scope subsystems/win32/gdi_objects.cpp "bool ClipRectToClient" rop2_scope_clip)
host_kernel_function(gdi_window_dc_rop2_scope subsystems/win32/gdi_objects.cpp "void GdiPaintRectOnBitmapRop" rop2_scope_bitmap_rect)
host_kernel_function(gdi_window_dc_rop2_scope subsystems/win32/gdi_objects.cpp "void PaintFilledEllipseOnBitmapRop" rop2_scope_bitmap_fill_ellipse)
host_kernel_function(gdi_window_dc_rop2_scope subsystems/win32/gdi_objects.cpp "void PaintEllipseOutlineOnBitmapRop" rop2_scope_bitmap_ellipse)
host_kernel_function(gdi_window_dc_rop2_scope subsystems/win32/gdi_objects.cpp "bool PaintWindowDcWithRop2" rop2_scope_paint)

# s-draw-scope: a submitted command buffer draws into its owner's images only
# and does a bounded amount of work.
add_host_test(vk_draw_scope)
target_compile_definitions(
    test_vk_draw_scope PRIVATE DUETOS_HOST_TEST=1 DUETOS_VK_REPLAY_WORK_PER_SUBMIT=0x400000
)
target_sources(
    test_vk_draw_scope
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_commands.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_depth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_descriptors.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_misc.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_raster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_shaderraster.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_exec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_wsi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/vk_depth_rt.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
target_link_libraries(test_vk_draw_scope PRIVATE Threads::Threads)

# w-gl-vk: small golden pictures. The shipping vulkan-1.dll source calls
# DoVkCall, which drives the in-kernel ICD. Off MSVC because the DLL source uses
# GNU attributes.
set(VK_ICD_SOURCES
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_commands.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_depth.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_descriptors.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_misc.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_raster.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_shaderraster.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_parse.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_spirv_exec.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/graphics_vk_wsi.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/vk_depth_rt.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/util/soft_float.cpp"
)
if(NOT MSVC)
    add_host_test(vulkan_program_pixels)
    target_compile_definitions(
        test_vulkan_program_pixels PRIVATE DUETOS_HOST_TEST=1 DUETOS_VK_REPLAY_WORK_PER_SUBMIT=0x400000
    )
    target_sources(
        test_vulkan_program_pixels
        PRIVATE ${VK_ICD_SOURCES} "${CMAKE_SOURCE_DIR}/../../kernel/syscall/syscall_vk.cpp" vulkan_1_host.c
    )
    set_source_files_properties(vulkan_1_host.c PROPERTIES COMPILE_OPTIONS "-w")
    target_link_libraries(test_vulkan_program_pixels PRIVATE Threads::Threads)
endif()

# w-gl-vk: the scratch memory and the image lookups of a shaded draw are per
# draw, not per pixel.
add_host_test(vk_draw_arena)
target_compile_definitions(test_vk_draw_arena PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_vk_draw_arena PRIVATE ${VK_ICD_SOURCES})
target_link_libraries(test_vk_draw_arena PRIVATE Threads::Threads)

# w-gl-vk: a command pool owns its command buffers.
add_host_test(vk_command_pools)
target_compile_definitions(test_vk_command_pools PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_vk_command_pools PRIVATE ${VK_ICD_SOURCES})
target_link_libraries(test_vk_command_pools PRIVATE Threads::Threads)

# s-draw-scope: the console line of a message box.
add_host_test(win_msgbox_console)
target_compile_definitions(test_win_msgbox_console PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(win_msgbox_console subsystems/win32/window_syscall.cpp "void DoWinMsgBox" win_msgbox_console_handler)

# g-svga2: VMware SVGA II display driver through GpuInit, the modeset
# coordinator, the present hook and DPMS, against a register + FIFO model.
if(NOT MSVC)
    add_host_test(svga2_display)
    target_compile_definitions(test_svga2_display PRIVATE DUETOS_HOST_TEST=1 DUETOS_HOST_TEST_SVGA2=1)
    target_sources(
        test_svga2_display
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/gpu.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/svga2.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/modeset.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/display_power.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/dpms.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/gpu_domain.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/gpu/display_connector.cpp"
    )
    target_link_libraries(test_svga2_display PRIVATE Threads::Threads)
endif()

# g-svga2: pointer motion between composes reaches a host that shows only
# presented rectangles (present-hook adapters). Real cursor.cpp.
add_host_test(cursor_present)
target_sources(test_cursor_present PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/cursor.cpp")

# g-svga2: the boot splash draws outside the compositor and must tell a
# present-hook adapter itself. (The guard prompt: desktop_compose_screen.)
add_host_test(direct_draw_present)
target_compile_definitions(test_direct_draw_present PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_direct_draw_present PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/splash.cpp")

# s-lease-unmap: a refused unmap never frees memory.
# The production io_uring.cpp over a page-table model that refuses leased pages, and the part of execve that drops the
# old image, in both exec system calls.
add_host_test(iouring_refused_unmap)
target_compile_definitions(test_iouring_refused_unmap PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_iouring_refused_unmap PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/io_uring.cpp")
fuvm_extract_span(
    iouring_refused_unmap
    subsystems/linux/syscall.cpp
    "    caller->stack = {};"
    "    mm::AddressSpaceClearUserMappings(caller->as);"
    iru_exec_drop_old_image
)
fuvm_extract_span(
    iouring_refused_unmap
    syscall/syscall.cpp
    "        caller->stack = {};"
    "        mm::AddressSpaceClearUserMappings(caller->as);"
    iru_native_exec_drop_old_image
)
# The production address_space.cpp on the hosted frame allocator and heap (host_mm_world above).
function(host_as_world name)
    # reclaim.cpp: page tables reclaim before they give up (AllocateTable).
    host_mm_world(${name} frame_allocator.cpp kheap.cpp slab.cpp address_space.cpp reclaim.cpp)
    target_sources(test_${name} PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/sched/task_irq_window.cpp")
    target_compile_options(test_${name} PRIVATE "SHELL:-include ${CMAKE_CURRENT_SOURCE_DIR}/mm_as_cpu_shim.h")
endfunction()
if(UNIX AND NOT MSVC)
    # A reservation given back while a kernel write lease covers part of it.
    host_as_world(as_reservation_lease)
    # Process exit while a truncate holds a reference on the address space, and the reaper's steps around it.
    host_as_world(exit_as_shared_ref)
    fuvm_extract_span(
        exit_as_shared_ref
        proc/process.cpp
        "    // Drop the AS reference we took at create."
        "TraceRelease(\"[proc] release: post-AS\\n\");"
        eas_teardown_as_step
    )
    host_kernel_function(
        exit_as_shared_ref proc/process.cpp "bool ProcessDeferExitFromReaper" eas_defer_exit)
    host_kernel_function(
        exit_as_shared_ref proc/process.cpp "bool ProcessRetryDeferredExitsFromReaper" eas_retry_exits)
    fuvm_extract_span(
        exit_as_shared_ref
        sched/sched.cpp
        "        const bool service_runtime_work_pending = DriveServiceRuntimeMaintenance();"
        "            ScheduleLockedHandoff(wait_flags);\n            continue;\n        }"
        eas_reaper_pass
    )
    fuvm_extract_span(
        exit_as_shared_ref
        sched/sched.cpp
        "                if (dead_was_last_process_task)\n                {"
        "                core::ProcessRelease(dead_process);"
        eas_reaper_completion
    )
endif()

# Storage driver throughput and latency (lost wakes, large and direct DMA, USB TRB chains, flush elision).
include("${CMAKE_CURRENT_SOURCE_DIR}/storage_io.cmake")

# a-fat32: FAT32 volumes with 8..64 KiB clusters on sparse 4..64 GiB fake disks
# (format, mount, round trips past the 4 KiB scratch, 2 MiB directory limit).
add_host_test(fat32_large_clusters)
target_compile_definitions(test_fat32_large_clusters PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_large_clusters
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_volume.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)
target_link_libraries(test_fat32_large_clusters PRIVATE Threads::Threads)

# a-fat32: the platform's shutdown hooks mark FAT32 volumes clean, last, and a
# power cut at any write leaves them dirty or really clean.
add_host_test(fat32_clean_shutdown)
target_compile_definitions(test_fat32_clean_shutdown PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_clean_shutdown
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_volume.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/power/shutdown_hooks.cpp"
)
target_link_libraries(test_fat32_clean_shutdown PRIVATE Threads::Threads)

# a-fat32: in-place folder rename / move (one directory record moves), with a
# power cut and a device error at every write, and again during the repair.
add_host_test(fat32_dir_move)
target_compile_definitions(test_fat32_dir_move PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_dir_move
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_volume.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/trash.cpp"
)
target_link_libraries(test_fat32_dir_move PRIVATE Threads::Threads)

# a-fat32: file reads fetch contiguous clusters with one command per 64 KiB
# (command counts, fragmented and damaged chains, bad sectors, full heap).
add_host_test(fat32_read_runs)
target_compile_definitions(test_fat32_read_runs PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_read_runs
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_volume.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)
target_link_libraries(test_fat32_read_runs PRIVATE Threads::Threads)

# a-fat32: growing a file reserves its clusters in one pass (command counts,
# power cut and device error at every write, full volume, full heap).
add_host_test(fat32_batched_append)
target_compile_definitions(test_fat32_batched_append PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_batched_append
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_reserved.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/system_volume.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/crc32.cpp"
)
target_link_libraries(test_fat32_batched_append PRIVATE Threads::Threads)
set_tests_properties(fat32_batched_append PROPERTIES TIMEOUT 300)

# A program-chosen task name cannot forge a field or a line in the scheduler's
# log (the exit line is what the boot-smoke gates parse).
add_host_test(sched_task_name_log)
target_compile_definitions(test_sched_task_name_log PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(sched_task_name_log sched/sched.cpp "void SerialWriteTaskName" sched_task_name_write)
host_kernel_function(sched_task_name_log sched/sched.cpp "const char* KillReasonName" sched_task_name_reason)
host_kernel_function(sched_task_name_log sched/sched.cpp "[[noreturn]] void FinalizeCurrentCancellation" sched_task_name_finalize)
host_kernel_function(sched_task_name_log sched/sched.cpp "StackHealth SchedCheckTaskStacks" sched_task_name_stacks)

# s-dirfd-owner: a directory descriptor's KFile works on the process that
# opened it (dirfd_owner_rig.h). The syscall tests include the whole
# production file; gc-sections drops the parts of it they do not reach.
function(add_dirfd_owner_test name)
    add_host_test(${name})
    target_sources(test_${name} PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kfile.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/kobject.cpp")
    target_compile_options(test_${name} PRIVATE -ffunction-sections -fdata-sections -Wno-conversion
        -Wno-sign-conversion)
    target_link_options(test_${name} PRIVATE "-Wl,--gc-sections")
endfunction()
if(NOT MSVC)
    add_dirfd_owner_test(linux_scm_rights_dirfd)
    add_dirfd_owner_test(linux_epoll_dirfd)
    add_dirfd_owner_test(kfile_owner_lifetime)
    add_dirfd_owner_test(dir_snapshot_exit_sweep)
    host_kernel_function(dir_snapshot_exit_sweep fs/dir_snapshot.cpp "void DirSnapshotFreeEntries" des_free_entries)
    host_kernel_function(dir_snapshot_exit_sweep fs/dir_snapshot.cpp "void* DirSnapshotDetachLocked" des_detach_locked)
    host_kernel_function(dir_snapshot_exit_sweep fs/dir_snapshot.cpp "void DirSnapshotClose" des_close)
    host_kernel_function(dir_snapshot_exit_sweep fs/dir_snapshot.cpp "void DirSnapshotCloseAll" des_close_all)
endif()

# s-tcp-peer: what a remote peer can do to a connection it does not own (ids, hash chains, destination address, ACK
# acceptability), over the wire harness. add_tcp_wire_test exists only off MSVC.
if(NOT MSVC)
    add_tcp_wire_test(tcp_peer_state)
endif()

# Lane d-nic: the wired NIC drivers' send and receive paths over fake rings.
include("${CMAKE_CURRENT_SOURCE_DIR}/nic_driver_paths.cmake")

# fx-toolbar-launcher: an app toolbar paints inside its own rectangle and ends
# in a hairline. Real app_toolbar.cpp, app_palette.cpp and shadow.cpp (baked
# atlas shared with shadow_edge_join) on a pixel buffer, over the twelve
# palettes lifted out of theme.cpp.
add_host_test(app_toolbar_paint)
target_sources(test_app_toolbar_paint PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/app_widgets/app_toolbar.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/app_widgets/app_palette.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/shadow.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp"
)
target_include_directories(test_app_toolbar_paint PRIVATE "${_fx_aa_shadow_atlas_dir}")
fuvm_extract_span(app_toolbar_paint drivers/video/theme.cpp
    "constexpr Theme kClassic = {" "constinit ThemeId g_current = ThemeId::Duet;" tb_theme_tables)
if(NOT MSVC)
    target_compile_options(test_app_toolbar_paint PRIVATE
        -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function)
endif()

# fx-toolbar-launcher: every piece of the Quick Launcher can be read on all
# twelve themes. QuickLauncherRender and its file-local helpers lifted out of
# quick_launcher.cpp, run against a recorder over theme.cpp's own palettes.
add_host_test(quick_launcher_ink)
fuvm_extract_span(quick_launcher_ink drivers/video/theme.cpp
    "constexpr Theme kClassic = {" "constinit ThemeId g_current = ThemeId::Duet;" qli_theme_tables)
host_kernel_function_optional(quick_launcher_ink drivers/video/quick_launcher.cpp "bool IsLightRgb" qli_is_light)
host_kernel_function_optional(quick_launcher_ink drivers/video/quick_launcher.cpp "void FormatUint" qli_format_uint)
host_kernel_function_optional(quick_launcher_ink drivers/video/quick_launcher.cpp "void AppendStr" qli_append_str)
host_kernel_function_optional(quick_launcher_ink drivers/video/quick_launcher.cpp "void DrawClippedText" qli_draw_clipped)
host_kernel_function_optional(quick_launcher_ink drivers/video/quick_launcher.cpp "void FillPanelShape" qli_fill_panel)
host_kernel_function_optional(quick_launcher_ink drivers/video/quick_launcher.cpp "void DrawPanelOutline" qli_draw_outline)
host_kernel_function_optional(quick_launcher_ink drivers/video/quick_launcher.cpp "const char* KindTagLabel" qli_kind_tag)
host_kernel_function_optional(quick_launcher_ink drivers/video/quick_launcher.cpp "const char* EnterHintFor" qli_enter_hint)
host_kernel_function(quick_launcher_ink drivers/video/quick_launcher.cpp "void QuickLauncherRender" qli_render)
if(NOT MSVC)
    target_compile_options(test_quick_launcher_ink PRIVATE
        -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function)
endif()

# fx-toolbar-launcher: desktop icon names stand on the wallpaper, not in bars.
# DesktopIconsPaint with its icon table and grid lifted out of
# desktop_icons.cpp, run against a recorder over theme.cpp's own palettes.
add_host_test(desktop_icon_labels)
fuvm_extract_span(desktop_icon_labels drivers/video/theme.cpp
    "constexpr Theme kClassic = {" "constinit ThemeId g_current = ThemeId::Duet;" dil_theme_tables)
fuvm_extract_span(desktop_icon_labels drivers/video/desktop_icons.cpp
    "struct Icon\n{" "int g_hover = -1;" dil_icon_table)
fuvm_extract_span(desktop_icon_labels drivers/video/desktop_icons.cpp
    "constexpr u32 kTopY = 24;" "constexpr u32 kAuroraRadius = 10;" dil_grid)
host_kernel_function(desktop_icon_labels drivers/video/desktop_icons.cpp "u32 Rec601Luma" dil_luma)
host_kernel_function(desktop_icon_labels drivers/video/desktop_icons.cpp "void IconCell" dil_icon_cell)
host_kernel_function(desktop_icon_labels drivers/video/desktop_icons.cpp "void DesktopIconsPaint" dil_paint)
if(NOT MSVC)
    target_compile_options(test_desktop_icon_labels PRIVATE
        -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function -Wno-unused-const-variable)
endif()

# Bold text on the 8x8 themes: ChromeTextDraw's second pass must not erase the
# first. The function is lifted out of chrome_text.cpp and paints into a buffer.
add_host_test(chrome_text_bold)
fuvm_extract_span(chrome_text_bold drivers/video/chrome_text.cpp "constexpr u32 kBitmapCutBytes = 256;" "\n}" ctb_bitmap_cut)
host_kernel_function(chrome_text_bold drivers/video/chrome_text.cpp "void DrawImpl" ctb_draw_impl)
host_kernel_function(chrome_text_bold drivers/video/chrome_text.cpp "void ChromeTextDraw" ctb_draw)

# fx-toolbar-launcher: an app's window is titled as the launcher lists the app
# (one program, one name). Static scan of the catalog and the WindowRegister
# calls; runs without a build.
add_test(NAME app_window_title_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-app-window-title-contract.py")

# c-cpu-power: MWAIT state selection from recorded CPUID tables and the
# write-to-wake line (kernel/sched/idle_policy.h), two real threads.
add_host_test(cpu_idle_policy)
find_package(Threads REQUIRED)
target_link_libraries(test_cpu_idle_policy PRIVATE Threads::Threads)

# c-cpu-power: `cpufreq=auto` (kernel/arch/x86_64/cpufreq_policy.h) against
# recorded CPUID and MSR tables; every register access is logged.
add_host_test(cpufreq_policy)

# g-win-audio: the Win32 audio DLLs (winmm, winmm_32, xaudio2_8, mmdevapi, dsound) against a model of the kernel's
# playback ring and a fake clock (duet_audio_fake_device.h). Each test compiles the shipping DLL source.
if(NOT MSVC)
    foreach(_gwa resampler winmm winmm_32 xaudio2 wasapi dsound two_dlls)
        add_executable(test_gwa_${_gwa} test_gwa_${_gwa}.c)
        target_compile_options(test_gwa_${_gwa} PRIVATE
            -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
            -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
            -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type)
        target_link_libraries(test_gwa_${_gwa} PRIVATE Threads::Threads)
        add_test(NAME gwa_${_gwa} COMMAND test_gwa_${_gwa})
        set_tests_properties(gwa_${_gwa} PROPERTIES TIMEOUT 60)
    endforeach()
    # Two DLLs in one process: each has its own copy of the engine, so each is a source file of its own.
    target_sources(test_gwa_two_dlls PRIVATE test_gwa_two_dlls_dsound.c)
endif()
add_host_test(gwa_usb_mix)
target_compile_definitions(test_gwa_usb_mix PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_gwa_usb_mix PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_hdmi.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_pcm.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_audio.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/audio/audio_backend.cpp")

# s-disk-safety: which disks the virtio-blk boot self-test may write to.
add_host_test(virtio_blk_selftest_scratch)
target_compile_definitions(test_virtio_blk_selftest_scratch PRIVATE DUETOS_HOST_TEST=1)
add_test(NAME vblk_scratch_marker COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-vblk-scratch-marker.py")

# s-disk-safety: the real exfat.cpp against a disk that is swapped under a
# mount, and against a root directory longer than the format allows.
if(NOT MSVC)
    foreach(exfat_case exfat_stale_device exfat_dir_bound)
        add_host_test(${exfat_case})
        target_compile_definitions(test_${exfat_case} PRIVATE DUETOS_HOST_TEST=1)
        target_sources(test_${exfat_case} PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/exfat.cpp")
        add_dependencies(test_${exfat_case} duetos_exfat_host_rust)
        target_link_libraries(test_${exfat_case} PRIVATE "${DUETOS_EXFAT_HOST_STATICLIB}")
        set_property(TARGET test_${exfat_case} APPEND PROPERTY LINK_DEPENDS "${DUETOS_EXFAT_HOST_STATICLIB}")
    endforeach()
    host_kernel_function(exfat_stale_device fs/mount.cpp "MountId VfsMountForeignExfatReadOnly" exfat_stale_mount_foreign)
endif()
if(TARGET test_dp_fat32_security)
    host_kernel_function(dp_fat32_security fs/mount.cpp "MountId VfsMountForeignFat32ReadOnly" dp_fat32_mount_foreign)
endif()

# m-usb-input: toasts are raised under the compositor lock, in every kernel file.
add_test(NAME notify_lock_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-notify-lock-contract.py")

# m-usb-input: keyboards from the port scan to the Caps Lock report on a model
# xHCI controller whose endpoint 0 halts on a STALL.
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    add_host_test(xhci_keyboard_ep0)
    target_compile_definitions(test_xhci_keyboard_ep0 PRIVATE DUETOS_HOST_TEST=1)
    target_include_directories(
        test_xhci_keyboard_ep0 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/hid_rust/include"
    )
    target_sources(
        test_xhci_keyboard_ep0
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/keymaps.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/hid_descriptor.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_context.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_control.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_descparse.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_enum.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ep_recover.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_event.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_input.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_speed.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_xfer.cpp"
    )
    host_kernel_function(xhci_keyboard_ep0 drivers/usb/xhci_ring.cpp "bool AllocZeroPageForAc64" xke_alloc_ac64)
    host_kernel_function(xhci_keyboard_ep0 drivers/usb/xhci_ring.cpp "bool AllocZeroPage" xke_alloc)
    host_kernel_function(xhci_keyboard_ep0 drivers/usb/xhci_ring.cpp "bool PollUntil" xke_poll_until)
    host_kernel_function(xhci_keyboard_ep0 drivers/usb/xhci_ring.cpp "u64 EnqueueRingTrb" xke_enqueue)
    host_kernel_function(xhci_keyboard_ep0 drivers/usb/xhci_ring.cpp "u64 SubmitCmd" xke_submit)
    host_kernel_function(xhci_keyboard_ep0 drivers/usb/xhci_ring.cpp "void AdvanceEventRing" xke_advance)
    add_dependencies(test_xhci_keyboard_ep0 duetos_usbhid_host_rust)
    target_link_libraries(test_xhci_keyboard_ep0 PRIVATE "${DUETOS_USBHID_HOST_STATICLIB}")
    set_property(TARGET test_xhci_keyboard_ep0 APPEND PROPERTY LINK_DEPENDS "${DUETOS_USBHID_HOST_STATICLIB}")
endif()

# m-usb-input: an expired SO_SNDTIMEO is EAGAIN for a Linux program (SO_RCVTIMEO: linux_recv_flags).
add_host_test(linux_socket_timeout)
target_compile_definitions(test_linux_socket_timeout PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(linux_socket_timeout subsystems/linux/syscall_socket.cpp "i64 SocketTimeoutToEagain" lst_result)
host_kernel_function(linux_socket_timeout subsystems/linux/syscall_socket.cpp "i64 SocketFdWrite" lst_fd_write)
host_kernel_function(linux_socket_timeout subsystems/linux/syscall_socket.cpp "static i64 SendBufferToSocket" lst_send_buffer)
host_kernel_function(linux_socket_timeout subsystems/linux/syscall_socket.cpp "i64 SocketFdSendKernel" lst_send_kernel)
fuvm_extract_span(linux_socket_timeout subsystems/linux/syscall_socket.cpp "constexpr i64 kEAfNoSupport" "    i32 cmsg_type;\n};" lst_types)
if(NOT MSVC)
    target_compile_options(test_linux_socket_timeout PRIVATE -Wno-unused-const-variable -Wno-unused-function)
endif()
# a-pollers: per-task wake-up rate table behind the heartbeat's task_wakes_top line (kernel/diag/wake_rate.h).
add_host_test(wake_rate)
# a-pollers: sleep gate of the interrupt-driven driver tasks (kernel/drivers/irq_poll_gate.h + irq_poll_policy.h).
add_host_test(irq_poll_gate)
# a-pollers: COM1 receive ring between the UART interrupt and the serial-input task.
add_host_test(serial_rx_ring)
# a-pollers: tcp-timer parks without connections and still serves a deadline armed while parked. Includes the real tcp_timer.cpp.
add_host_test(tcp_timer_park)
target_include_directories(test_tcp_timer_park PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")
target_compile_definitions(test_tcp_timer_park PRIVATE DUETOS_HOST_TEST=1)

# g-wifi: scanning for and joining real networks. The real beacon parser (with its Rust frame walker), scan table, MLME
# and 4-way handshake against software access points.
if(NOT MSVC)
    add_host_test(wifi_join_networks)
    target_compile_definitions(test_wifi_join_networks PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1)
    target_compile_options(test_wifi_join_networks PRIVATE -Wno-conversion -Wno-sign-conversion)
    target_include_directories(test_wifi_join_networks BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
    target_include_directories(
        test_wifi_join_networks PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/wifi80211_rust/include"
    )
    target_sources(
        test_wifi_join_networks
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/beacon.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/eapol.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/fourway.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wpa3_sae.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/mlme.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/wdev.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/wireless/test/fake_ap.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_keywrap.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hkdf.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/prf.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
    )
    add_dependencies(test_wifi_join_networks duetos_net_security_host_rust)
    target_link_libraries(test_wifi_join_networks PRIVATE "${DUETOS_NET_SECURITY_HOST_STATICLIB}")
    set_property(
        TARGET test_wifi_join_networks APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_SECURITY_HOST_STATICLIB}"
    )
endif()

# g-wifi: PBKDF2 hashes each HMAC key pad once per call. The test compiles sha1.cpp and sha256.cpp itself, behind
# counters, so they are not listed here.
add_host_test(pbkdf2_midstates)
target_compile_definitions(test_pbkdf2_midstates PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_pbkdf2_midstates
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/hmac.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/pbkdf2.cpp"
)

# d-security: the elevation broker's prompt against the login gate and against
# a requester that is killed or never answered. The whole request part of
# broker.cpp, verbatim, against a scripted keyboard and scheduler wait.
add_host_test(broker_prompt_gate)
target_compile_definitions(test_broker_prompt_gate PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_broker_prompt_gate PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()
target_link_libraries(test_broker_prompt_gate PRIVATE Threads::Threads)
fuvm_extract_span(broker_prompt_gate security/broker.cpp "BrokerPromptHook g_prompt_hook = nullptr;" "return LocalAdminResult::BadPassword;\n}" bpg_broker_requests)

# d-security: the image guard's import check judges the import directory of
# the whole file, also when only a header prefix is in memory.
add_host_test(guard_pe_imports)
target_compile_definitions(test_guard_pe_imports PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_guard_pe_imports PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-function)
endif()
fuvm_extract_span(guard_pe_imports security/guard.cpp "constexpr const char* kSuspiciousApis[] = {" "constexpr u32 kSuspiciousApiCount = sizeof(kSuspiciousApis) / sizeof(kSuspiciousApis[0]);" gpi_apis)
host_kernel_function(guard_pe_imports security/guard.cpp "bool BytesContain" gpi_bytes_contain)
host_kernel_function(guard_pe_imports security/guard.cpp "void AppendFinding" gpi_append_finding)
host_kernel_function(guard_pe_imports security/guard.cpp "Verdict CheckPeImports" gpi_check_pe_imports)
host_kernel_function_optional(guard_pe_imports security/guard.cpp "void SummarizePeImports" gpi_summarize)

# d-security: one load of a streamed PE through the guard: what "allow always"
# covers, and when its import tables are read at all.
add_host_test(guard_streamed_pe)
target_compile_definitions(test_guard_streamed_pe PRIVATE DUETOS_HOST_TEST=1)
if(NOT MSVC)
    target_compile_options(test_guard_streamed_pe PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-function)
endif()
fuvm_extract_span(guard_streamed_pe security/guard.cpp "constexpr const char* kSuspiciousApis[] = {" "constexpr u32 kSuspiciousApiCount = sizeof(kSuspiciousApis) / sizeof(kSuspiciousApis[0]);" gsp_apis)
fuvm_extract_span(guard_streamed_pe security/guard.cpp "bool DescriptorDigest(const ImageDescriptor& desc, u8 (&out)[32])\n{" "\n}" gsp_digest)
host_kernel_function(guard_streamed_pe security/guard.cpp "bool BytesContain" gsp_bytes_contain)
host_kernel_function(guard_streamed_pe security/guard.cpp "void AppendFinding" gsp_append_finding)
host_kernel_function(guard_streamed_pe security/guard.cpp "Verdict CheckPeImports" gsp_check_pe_imports)
fuvm_extract_span(guard_streamed_pe security/guard.cpp "struct GateOptions\n{" "\n};" gsp_gate_options)
host_kernel_function(guard_streamed_pe security/guard.cpp "bool PromptAndApply" gsp_prompt_and_apply)
host_kernel_function(guard_streamed_pe security/guard.cpp "Mode EffectiveMode" gsp_effective_mode)
host_kernel_function(guard_streamed_pe security/guard.cpp "void WriteImageName" gsp_write_image_name)
host_kernel_function(guard_streamed_pe security/guard.cpp "bool AdmittedUnseen" gsp_admitted_unseen)
host_kernel_function(guard_streamed_pe security/guard.cpp "bool JudgeImage" gsp_judge_image)
host_kernel_function(guard_streamed_pe security/guard.cpp "void SummarizePeImports" gsp_summarize)
host_kernel_function(guard_streamed_pe security/guard.cpp "bool GateStreamedPe" gsp_gate_streamed)
host_kernel_function(guard_streamed_pe security/guard.cpp "bool GateBoundPeImports" gsp_gate_bound)

# d-security: the loader binds every function of a DLL with thousands of
# imports, and refuses a file whose descriptors share one long table.
add_host_test(pe_import_limits)
if(NOT MSVC)
    target_compile_options(test_pe_import_limits PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-function -Wno-unused-variable)
endif()
host_kernel_function(pe_import_limits loader/pe_loader.cpp "const char* BoundedCString" pil_bounded_cstring)
host_kernel_function(pe_import_limits loader/pe_loader.cpp "bool DecodeThunkSymbol" pil_decode_thunk)
host_kernel_function(pe_import_limits loader/pe_loader.cpp "bool DecodeThunkSymbolFromMappedAs" pil_decode_thunk_mapped)
host_kernel_function(pe_import_limits loader/pe_loader.cpp "bool ResolveImports" pil_resolve_imports)
host_kernel_function(pe_import_limits loader/pe_loader.cpp "bool ResolveImportsFromMappedAs" pil_resolve_imports_mapped)
host_kernel_function(pe_import_limits loader/pe_loader.cpp "bool ResolveDelayImports" pil_resolve_delay)
host_kernel_function(pe_import_limits loader/pe_loader.cpp "bool ResolveDelayImportsFromMappedAs" pil_resolve_delay_mapped)
# Names bound after relocation go back to the guard.
fuvm_extract_span(pe_import_limits security/guard.cpp "constexpr const char* kSuspiciousApis[] = {" "constexpr u32 kSuspiciousApiCount = sizeof(kSuspiciousApis) / sizeof(kSuspiciousApis[0]);" pil_guard_apis)
host_kernel_function(pe_import_limits loader/pe_loader.cpp "bool ApplyRelocationsFromMappedAs" pil_relocate_mapped)
host_kernel_function(pe_import_limits security/guard.cpp "u32 GuardInjectionApis" pil_guard_api_mask)
host_kernel_function(pe_import_limits security/guard.cpp "bool GateBoundPeImports" pil_gate_bound)

# d-security: a policy profile is applied against the modes in force, not the
# ones the last `policy set` left behind.
add_host_test(policy_live_modes)
target_compile_definitions(test_policy_live_modes PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_policy_live_modes PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/security/policy.cpp")
host_kernel_function(policy_live_modes shell/shell_security.cpp "void CmdPolicy" plm_cmd_policy)

# d-security: `secevents` prints outside the event ring's spinlock.
add_host_test(security_event_dump)
target_compile_definitions(test_security_event_dump PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_security_event_dump PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/security/event_ring.cpp")
host_kernel_function(security_event_dump shell/shell_security.cpp "void CmdSecEvents" sed_cmd_secevents)
host_kernel_function(security_event_dump shell/shell_security.cpp "void CmdCaplog" sed_cmd_caplog)

# fx-theme-restore: a theme read back from SESSION.CFG (or named again in the
# shell) is published to every surface that keeps its own colours. Real
# theme.cpp; the restore path and the `theme` command are lifted out of their
# kernel files.
add_host_test(session_theme_apply)
target_sources(test_session_theme_apply PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/theme.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp"
)
fuvm_extract_span(session_theme_apply core/session_restore.cpp "constexpr const char kCfgPath[]" "    bool owns_ = false;\n};" sta_session_state)
host_kernel_function(session_theme_apply core/session_restore.cpp "bool ParseU32" sta_parse_u32)
host_kernel_function(session_theme_apply core/session_restore.cpp "bool ParseI32" sta_parse_i32)
host_kernel_function(session_theme_apply core/session_restore.cpp "bool ParseI64" sta_parse_i64)
host_kernel_function(session_theme_apply core/session_restore.cpp "bool KeyboardLayoutFromName" sta_layout_from_name)
host_kernel_function(session_theme_apply core/session_restore.cpp "bool ApplyOne" sta_apply_one)
host_kernel_function(session_theme_apply core/session_restore.cpp "void HeldWinForget" sta_held_win_forget)
host_kernel_function(session_theme_apply core/session_restore.cpp "void ApplyPayload" sta_apply_payload)
host_kernel_function_optional(session_theme_apply core/session_restore.cpp "void ApplySavedSession" sta_apply_saved_session)
host_kernel_function(session_theme_apply core/session_restore.cpp "void SessionRestoreApply" sta_session_restore_apply)
host_kernel_function(session_theme_apply shell/shell_dispatch.cpp "void ApplyThemeAndRepaint" sta_apply_theme_and_repaint)
host_kernel_function(session_theme_apply shell/shell_dispatch.cpp "void CmdTheme" sta_cmd_theme)
if(NOT MSVC)
    target_compile_options(test_session_theme_apply PRIVATE
        -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-unused-function)
endif()

# g-linux-events: the whole syscall_async_io.cpp (epoll, timerfd, signalfd) over the real pipe and eventfd pools,
# with a fake fd table and clocks (linux_async_io_rig.h).
function(add_linux_async_io_test name)
    add_host_test(${name})
    target_compile_definitions(test_${name} PRIVATE DUETOS_HOST_TEST=1)
    target_sources(test_${name} PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/ipc/pipe_pool.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/syscall_pipe.cpp")
    target_compile_options(test_${name} PRIVATE -Wno-sign-conversion)
endfunction()
if(NOT MSVC)
    add_linux_async_io_test(linux_epoll_trigger_modes)
    add_linux_async_io_test(linux_timerfd_clock)
    host_kernel_function(linux_timerfd_clock subsystems/linux/syscall_time.cpp "void SetRealtimeOffsetNs" ltfd_set_realtime_offset)
    add_linux_async_io_test(linux_timerfd_poll_latency)
    host_kernel_function(linux_timerfd_poll_latency subsystems/linux/syscall_misc.cpp "u64 MsToTicksCeil" ltip_ms_to_ticks)
    host_kernel_function(linux_timerfd_poll_latency subsystems/linux/syscall_misc.cpp "i64 SleepPollTimeoutMs" ltip_sleep)
    host_kernel_function(linux_timerfd_poll_latency subsystems/linux/syscall_misc.cpp "i64 DoSelectCommon" ltip_select)
    host_kernel_function(linux_timerfd_poll_latency subsystems/linux/syscall_misc.cpp "i64 DoPoll" ltip_poll)
    # w-linux-io: the same over the real descriptor core of process.cpp (linux_fd_core_rig.h), from several threads.
    add_linux_async_io_test(linux_epoll_close)
    target_compile_options(test_linux_epoll_close PRIVATE -Wno-conversion -Wno-shadow -Wno-unused-function)
    target_link_libraries(test_linux_epoll_close PRIVATE Threads::Threads)
    fuvm_extract_span(linux_epoll_close proc/process.cpp "constexpr u32 kLinuxFdHardCap" "return (lf.flags & Process::kLinuxFdFlagCloexec) != 0;\n}" lfc_fd_core)
    add_linux_async_io_test(linux_close_write)
    target_compile_options(test_linux_close_write PRIVATE -Wno-conversion -Wno-shadow -Wno-unused-function)
    fuvm_extract_span(linux_close_write proc/process.cpp "constexpr u32 kLinuxFdHardCap" "return (lf.flags & Process::kLinuxFdFlagCloexec) != 0;\n}" lcw_fd_core)
    target_compile_definitions(test_linux_close_write PRIVATE LFC_FD_CORE_INC="lcw_fd_core.inc")
    add_linux_async_io_test(linux_eventfd_wait)
    target_compile_options(test_linux_eventfd_wait PRIVATE -Wno-conversion -Wno-shadow -Wno-unused-function)
    target_link_libraries(test_linux_eventfd_wait PRIVATE Threads::Threads)
    fuvm_extract_span(linux_eventfd_wait proc/process.cpp "constexpr u32 kLinuxFdHardCap" "return (lf.flags & Process::kLinuxFdFlagCloexec) != 0;\n}" lew_fd_core)
    target_compile_definitions(test_linux_eventfd_wait PRIVATE LFC_FD_CORE_INC="lew_fd_core.inc")
    add_linux_async_io_test(linux_close_range)
    target_compile_options(test_linux_close_range PRIVATE -Wno-conversion -Wno-shadow -Wno-unused-function)
    fuvm_extract_span(linux_close_range proc/process.cpp "constexpr u32 kLinuxFdHardCap" "return (lf.flags & Process::kLinuxFdFlagCloexec) != 0;\n}" lcr_fd_core)
    host_kernel_function(linux_close_range subsystems/linux/extra_syscalls.cpp "i64 DoCloseRange" lcr_close_range)
    target_compile_definitions(test_linux_close_range PRIVATE LFC_FD_CORE_INC="lcr_fd_core.inc")
    add_linux_async_io_test(linux_poll_queues)
    target_sources(test_linux_poll_queues PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/fanotify.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/msg_queues.cpp")
    target_compile_options(test_linux_poll_queues PRIVATE -Wno-conversion -Wno-shadow -Wno-unused-function)
    fuvm_extract_span(linux_poll_queues proc/process.cpp "constexpr u32 kLinuxFdHardCap" "return (lf.flags & Process::kLinuxFdFlagCloexec) != 0;\n}" lpq_fd_core)
    target_compile_definitions(test_linux_poll_queues PRIVATE LFC_FD_CORE_INC="lpq_fd_core.inc")
endif()
if(NOT MSVC)
    add_host_test(linux_posix_timer_clock)
    target_compile_definitions(test_linux_posix_timer_clock PRIVATE DUETOS_HOST_TEST=1)
endif()
add_host_test(linux_xattr_identity)
target_compile_definitions(test_linux_xattr_identity PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_linux_xattr_identity PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/linux/syscall_xattr.cpp")

# g-native-small: SetEntriesInAcl carries object and callback ACEs over whole.
add_host_test(acl_set_entries)

# g-native-small: key wiping uses word stores and the SHA family wipes once per call.
add_host_test(crypto_wipe)
target_sources(
    test_crypto_wipe
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
)
target_compile_definitions(test_crypto_wipe PRIVATE DUETOS_WIPE_HOST_COUNT=1)

# g-native-small: ps and Task Manager list a task in a wait with no timeout.
add_host_test(sched_enumerate)
target_compile_definitions(test_sched_enumerate PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(sched_enumerate sched/sched.cpp "void SchedEnumerate" sched_enumerate)

# A JS String value never wraps a failed allocation (kernel/web).
add_test(NAME js_string_producer_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-js-string-producer-contract.py")

# CI installs packages through one script, without the recommendations that a slow mirror turned into killed jobs.
add_test(NAME ci_apt_install_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-ci-apt-install-contract.py")
add_test(NAME boot_flavor_reader COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-boot-flavor-reader.py")

# n-usb-smokes: the QEMU smokes take values only out of finished log lines.
add_test(NAME guest_log_reading_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-guest-log-reading-contract.py")

# n-usb-smokes: the sign-in screen's own repaint keeps the mouse pointer.
add_host_test(login_cursor)
target_compile_definitions(test_login_cursor PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(login_cursor security/login.cpp "void GuiPaintFrame" login_cursor_gui_paint)
host_kernel_function(login_cursor security/login.cpp "void GuiRepaint" login_cursor_gui_repaint)
add_test(NAME pointer_pictures_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-pointer-pictures-contract.py")

# n-ghash-san: the crypto known-answer tests (and kernel functions that wrap or used to) built the way the
# x86_64-debug-san kernel is, with every integer report fatal. Clang only; elsewhere the test reports SKIPPED.
add_host_test(ubsan_integer_kat)
set_tests_properties(ubsan_integer_kat PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT MSVC)
    target_compile_definitions(test_ubsan_integer_kat PRIVATE DUETOS_HOST_TEST=1 DUETOS_UBSAN=1)
    target_compile_options(test_ubsan_integer_kat PRIVATE -fsanitize=integer -fno-sanitize-recover=integer)
    target_link_options(test_ubsan_integer_kat PRIVATE -fsanitize=integer)
    foreach(source
            crypto/aes.cpp crypto/aes_ccm.cpp crypto/aes_cmac.cpp crypto/aes_gcm.cpp crypto/aes_keywrap.cpp
            crypto/asn1.cpp crypto/bigint.cpp crypto/blake2s.cpp crypto/chacha20_poly1305.cpp crypto/ed25519.cpp
            crypto/hkdf.cpp crypto/hmac.cpp crypto/pbkdf2.cpp crypto/prf.cpp crypto/rsa.cpp crypto/sha1.cpp
            crypto/sha256.cpp crypto/sha384.cpp crypto/sha512.cpp crypto/x25519.cpp crypto/x509.cpp
            crypto/p256.cpp crypto/spake2plus.cpp
            net/ec.cpp net/x509_verify.cpp net/wireless/ccmp.cpp net/wireless/gcmp.cpp
            net/tls.cpp net/tls13.cpp net/drsh/drsh_auth.cpp net/drsh/drsh_crypto.cpp net/bluetooth/smp_crypto.cpp
            security/argon2id.cpp security/blake2b.cpp security/chacha20_poly1305.cpp security/password_hash.cpp
            drivers/tpm/tpm_crb.cpp drivers/tpm/tpm_crb_fde.cpp util/datetime.cpp drivers/video/glyph_cache.cpp)
        target_sources(test_ubsan_integer_kat PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/${source}")
    endforeach()
    # The TLS code parses with the Rust crate.
    target_include_directories(test_ubsan_integer_kat PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/tls_rust/include")
    add_dependencies(test_ubsan_integer_kat duetos_tls13_host_rust)
    target_link_libraries(test_ubsan_integer_kat PRIVATE "${DUETOS_TLS13_HOST_STATICLIB}")
    set_property(TARGET test_ubsan_integer_kat APPEND PROPERTY LINK_DEPENDS "${DUETOS_TLS13_HOST_STATICLIB}")
    # NewestRange with whatever annotation stands before it, on the same line or the one above.
    set(ubsan_kat_tcp "${CMAKE_SOURCE_DIR}/../../kernel/net/tcp_segment.cpp")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${ubsan_kat_tcp}")
    file(READ "${ubsan_kat_tcp}" ubsan_kat_contents)
    string(REGEX MATCH "\n[A-Z_ \n]*static u32 NewestRange\\(" ubsan_kat_head "${ubsan_kat_contents}")
    if(ubsan_kat_head STREQUAL "")
        message(FATAL_ERROR "Cannot find NewestRange in ${ubsan_kat_tcp}")
    endif()
    string(FIND "${ubsan_kat_contents}" "${ubsan_kat_head}" ubsan_kat_start)
    string(SUBSTRING "${ubsan_kat_contents}" ${ubsan_kat_start} -1 ubsan_kat_tail)
    string(FIND "${ubsan_kat_tail}" "\n}" ubsan_kat_end)
    math(EXPR ubsan_kat_length "${ubsan_kat_end} + 2")
    string(SUBSTRING "${ubsan_kat_tail}" 0 ${ubsan_kat_length} ubsan_kat_body)
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/ubsan_kat_newest_range.inc" CONTENT "${ubsan_kat_body}\n")
    host_kernel_function(ubsan_integer_kat net/tcp_segment.cpp "static void PutBe32" ubsan_kat_put_be32)
    host_kernel_function(ubsan_integer_kat net/tcp_segment.cpp "static u32 BuildOptionsWithAccEcn" ubsan_kat_build_options)
    host_kernel_function(ubsan_integer_kat mm/frame_allocator.cpp "void CheckRunNotFree" ubsan_kat_check_run_not_free)
    fuvm_extract_span(ubsan_integer_kat mm/frame_allocator.cpp "struct FramePool\n" "};" ubsan_kat_frame_pool)
    fuvm_extract_span(ubsan_integer_kat mm/frame_allocator.cpp "struct FreeingRun\n" "};" ubsan_kat_freeing_run)
endif()

# n-ghash-san: no named block intermediate of GHASH is left on the stack. -O0 and no sanitizers: the test reads
# the stack it ran on. Clang only; elsewhere the test reports SKIPPED.
add_host_test(ghash_wipe)
set_tests_properties(ghash_wipe PROPERTIES SKIP_RETURN_CODE 77)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT MSVC)
    target_compile_options(test_ghash_wipe PRIVATE -O0 -fno-sanitize=address,thread,undefined)
    target_link_options(test_ghash_wipe PRIVATE -fno-sanitize=address,thread,undefined)
endif()

# LG-13: disk quotas applied by the mount registry (fs/quota_policy.cpp), with
# the mount / unmount bodies sliced from fs/mount.cpp.
add_host_test(quota_mount_policy)
target_compile_definitions(test_quota_mount_policy PRIVATE DUETOS_HOST_TEST=1)
# The sliced mount.cpp narrows StrLen to u32 as the kernel build allows.
target_compile_options(test_quota_mount_policy PRIVATE $<$<CXX_COMPILER_ID:Clang,AppleClang>:-Wno-shorten-64-to-32>)
target_sources(
    test_quota_mount_policy
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_policy.cpp"
)
host_kernel_function(quota_mount_policy fs/mount.cpp "void StrCopyCapped" qmp_str_copy_capped)
host_kernel_function(quota_mount_policy fs/mount.cpp "bool ValidMountPoint" qmp_valid_mount_point)
host_kernel_function(quota_mount_policy fs/mount.cpp "MountId MountPinnedImpl" qmp_mount_pinned_impl)
host_kernel_function(quota_mount_policy fs/mount.cpp "bool VfsUmount" qmp_vfs_umount)

# c-quota review: the real quota policy under the FAT32 mutators, with the
# caller's uid sliced from fs/quota_policy_kernel.cpp (CQ-1, CQ-3).
target_sources(
    test_fat32_concurrency_wave14
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_policy.cpp"
)
host_kernel_function(fat32_concurrency_wave14 fs/quota_policy_kernel.cpp "u32 QuotaPolicyCallerUid" cq_caller_uid)

# c-quota review: the Win32 routes' charges and refunds under the real quota
# policy (CQ-7, CQ-10).
target_sources(
    test_dp_file_route_security
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_policy.cpp"
)

# c-quota review: open(O_TRUNC) on FAT32 refunds the freed blocks (CQ-7).
host_kernel_function(ramvol_vfs_quota_lg subsystems/linux/syscall_file.cpp "i64 OpenOnFat32VolumeOnce" rvq_open_fat32_once)

# c-quota second review: the volume lookup and the system-write mark under the
# unlinked-while-open quota cases are the kernel's own.
host_kernel_function(fat32_concurrency_wave14 fs/quota_policy_kernel.cpp "u32 QuotaPolicyFat32Index" cq_fat32_index)
host_kernel_function(fat32_concurrency_wave14 fs/quota_policy_kernel.cpp "bool QuotaPolicySystemWrite" cq_system_write)
host_kernel_function(fat32_concurrency_wave14 fs/quota_policy_kernel.cpp "u64 QuotaPolicyOrphanBlocks" cq_orphan_blocks)

# truncate(2) on FAT32 under the real quota policy.
target_sources(test_ramvol_vfs_quota_lg PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_policy.cpp")

# The /QUOTA.DAT flush task: retry back-off, one warning per failure streak, and
# idle once there is nothing left to keep.
add_host_test(quota_flush_task)
target_compile_definitions(test_quota_flush_task PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_quota_flush_task
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_policy.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/quota_policy_kernel.cpp"
)

# s-usb-robust: control transfers to a device that refuses, stays silent or goes
# away. Real xHCI TUs against a controller thread. xhci_enum.cpp uses GCC/Clang
# __atomic builtins, so skipped under cl.exe.
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    add_host_test(xhci_ep0_robust)
    target_compile_definitions(test_xhci_ep0_robust PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_xhci_ep0_robust
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_complete.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_context.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_control.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_descparse.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_enum.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ep_recover.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_event.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_ring.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_speed.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/xhci_xfer.cpp"
    )
    target_link_libraries(test_xhci_ep0_robust PRIVATE Threads::Threads)
endif()

# s-usb-robust: `bt events` while the adapter is unplugged or replaced.
add_host_test(bt_diag_unplug)
target_compile_definitions(test_bt_diag_unplug PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_bt_diag_unplug PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/bluetooth/diag.cpp")
host_kernel_function(bt_diag_unplug shell/shell_bluetooth.cpp "void CmdBt" bdu_cmd_bt)

# s-usb-robust: a prompt that captures the keyboard gets the keys of every USB
# keyboard, boot report or NKRO.
add_host_test(hid_nkro_prompt)
target_compile_definitions(
    test_hid_nkro_prompt PRIVATE DUETOS_HOST_TEST=1 DUETOS_HOSTED_TEST=1 DUETOS_HOST_HID_CAPTURE=1
)
target_sources(
    test_hid_nkro_prompt
    PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_console.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp"
)
host_kernel_function(hid_nkro_prompt drivers/usb/xhci_input.cpp "void HidKeyboardReportInject" hnp_report_inject)

# A virtio keyboard that goes away with keys down.
add_host_test(virtio_input_unplug)
target_compile_definitions(test_virtio_input_unplug PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(virtio_input_unplug drivers/virtio/virtio_input.cpp "u8 ModMask" viu_mod_mask)
host_kernel_function_optional(virtio_input_unplug drivers/virtio/virtio_input.cpp "void ReleaseHeldInput" viu_release_held)
host_kernel_function(virtio_input_unplug drivers/virtio/virtio_input.cpp "void VirtioInputQuiesceSlot" viu_quiesce_slot)

# c-i2c-touchpad: AML a touchpad's _CRS / _DSM is written in (names and buffer
# fields inside a method, joined templates, Switch, UUID comparison).
add_host_test(aml_method_buffers)
target_compile_definitions(test_aml_method_buffers PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_aml_method_buffers PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/acpi/aml_eval.cpp")

# c-i2c-touchpad: the DesignWare I2C master and the HID-over-I2C touchpad on
# top of it, against a register-level fake controller and a fake device.
add_host_test(i2c_hid)
target_compile_definitions(test_i2c_hid PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_i2c_hid
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/pci/smbus_i2c.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/i2c_hid.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/touchpad.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/touchpad_hid.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/touchpad_pointer.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/touchpad_ptp.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp"
)

# c-i2c-touchpad: which I2C addresses ACPI may give that driver.
add_host_test(i2c_hid_acpi)
target_compile_definitions(test_i2c_hid_acpi PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_i2c_hid_acpi
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/acpi/aml_eval.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/i2c_hid_acpi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/pci/smbus_i2c.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp"
)

# c-i2c-touchpad: firmware bytecode decides how deep an AML evaluation nests;
# the evaluator has to stay inside a kernel stack all the same.
if(NOT MSVC)
    add_host_test(aml_eval_stack)
    # The host stack is no kernel stack; let the evaluator think it is small.
    # The thread sanitizer's frames need the most room past the last check.
    target_compile_definitions(test_aml_eval_stack PRIVATE DUETOS_HOST_TEST=1
        "DUETOS_AML_UNKNOWN_STACK_BUDGET=(88u*1024u)")
    target_sources(test_aml_eval_stack PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/acpi/aml_eval.cpp")
endif()

# c-narrator-speech: the narrator's voice (text to phonemes, phonemes to
# sound), which line is spoken, and what the live hooks hand to it.
add_host_test(speech_synth)
target_compile_definitions(test_speech_synth PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_speech_synth
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/speech_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/speech_synth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/speech_output.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/screen_reader.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/a11y_compositor.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/live_ui_hooks.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/locale_table.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/i18n/ime_input_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/ime.cpp"
)
# live_ui_hooks.cpp speaks through the same sources in the other tests that
# compile it. ui_ticker_loop comes from the lane fx-ticker; a tree without that
# lane does not have it.
foreach(_speech_target test_ime_a11y_live_hooks_wave22 test_ui_ticker_loop)
    if(TARGET ${_speech_target})
        target_sources(
            ${_speech_target}
            PRIVATE
                "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/speech_text.cpp"
                "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/speech_synth.cpp"
                "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/speech_output.cpp"
        )
    endif()
endforeach()
# The narrator's worker task over the real audio backend, USB ring and HD Audio
# ring; the test plays the scheduler and the device.
add_host_test(speech_usb_output)
target_compile_definitions(test_speech_usb_output PRIVATE DUETOS_HOST_TEST=1 DUETOS_SPEECH_WORKER_HOST_TEST=1)
target_sources(
    test_speech_usb_output
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/speech_text.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/speech_synth.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/accessibility/speech_output.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_hdmi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_pcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/usb/usb_audio.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/audio/audio_backend.cpp"
)

# An unresolved bcrypt / ncrypt / WinVerifyTrust import must report failure.
add_host_test(win32_miss_fail_closed)
target_sources(
    test_win32_miss_fail_closed PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/win32/thunks.cpp"
)
target_include_directories(test_win32_miss_fail_closed PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")
# The thunk table is hashed and checked at compile time; same limit as the kernel.
target_compile_options(
    test_win32_miss_fail_closed
    PRIVATE $<$<CXX_COMPILER_ID:Clang>:-fconstexpr-steps=20000000>
)

# win32-rng-one-kernel-source: the freestanding RNG DLLs, included by the test.
foreach(_rng_dll bcryptprimitives_prng bcrypt32_genrandom)
    add_executable(test_${_rng_dll} test_${_rng_dll}.c)
    target_compile_options(
        test_${_rng_dll}
        PRIVATE -Wno-pedantic -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
    )
    add_test(NAME ${_rng_dll} COMMAND test_${_rng_dll})
endforeach()

# rng-request-key-outside-lock: RandomFillBytes with a scripted CPU RNG.
add_host_test(random_request_key)
target_sources(
    test_random_request_key
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/util/random.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/chacha20_poly1305.cpp"
)
target_include_directories(test_random_request_key PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")
target_compile_definitions(
    test_random_request_key
    PRIVATE DUETOS_HOST_TEST=1 DUETOS_FIX_JOURNAL_OFF=1 DUETOS_RANDOM_HOST_CPU_STUB=1
)
target_link_libraries(test_random_request_key PRIVATE Threads::Threads)

# linux-getrandom-contract: DoGetRandom and the SYS_RANDOM_BYTES case, compiled verbatim.
add_host_test(linux_getrandom_contract)
target_compile_definitions(test_linux_getrandom_contract PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_getrandom_contract subsystems/linux/syscall_misc.cpp "i64 DoGetRandom" lgr_do_getrandom)
fuvm_extract_case(linux_getrandom_contract SYS_RANDOM_BYTES lgr_sys_random_bytes)
host_kernel_function(linux_getrandom_contract syscall/random_user.cpp "u64 RandomFillUser" lgr_random_fill_user)

# cert-ecdsa-der-and-edge-vectors: committed Wycheproof subset (tools/test/gen-wycheproof-header.py).
add_host_test(wycheproof_ecdsa)
target_compile_definitions(test_wycheproof_ecdsa PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_wycheproof_ecdsa
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/net/x509_verify.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/net/ec.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/bigint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/rsa.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/asn1.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x509.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha384.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha512.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/ed25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/util/datetime.cpp"
)
if(NOT MSVC)
    target_compile_options(test_wycheproof_ecdsa PRIVATE -Wno-comment)
endif()
add_host_test(wycheproof_primitives)
target_sources(
    test_wycheproof_primitives
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/x25519.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_gcm.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/crypto/aes_keywrap.cpp"
)

# d-linux-files: FIONBIO, FIOCLEX and FIONREAD work on every open file.
add_host_test(linux_ioctl_generic)
target_compile_definitions(test_linux_ioctl_generic PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_ioctl_generic subsystems/linux/syscall_io.cpp "i64 DoIoctl" lioc_do_ioctl)
host_kernel_function_optional(linux_ioctl_generic subsystems/linux/syscall_io.cpp "i64 IoctlSetNonblock" lioc_fionbio)
host_kernel_function_optional(linux_ioctl_generic subsystems/linux/syscall_io.cpp "i64 IoctlBytesReady" lioc_fionread)

# d-linux-files: copy_file_range works on the files its descriptors name.
add_host_test(linux_copy_file_range)
target_compile_definitions(test_linux_copy_file_range PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(linux_copy_file_range subsystems/linux/extra_syscalls.cpp "i64 DoCopyFileRange" lcfr_do_copy_file_range)

# d-linux-files: an open descriptor keeps an unlinked /tmp file alive.
add_host_test(linux_open_unlinked_tmp)
target_compile_definitions(test_linux_open_unlinked_tmp PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_linux_open_unlinked_tmp PRIVATE fake_task_irq_window.cpp)
host_kernel_function(linux_open_unlinked_tmp proc/process.cpp "u16 OfdAllocLocked" lout_ofd_alloc)
host_kernel_function(linux_open_unlinked_tmp proc/process.cpp "void LinuxFdClearSnapshot" lout_clear_snapshot)
host_kernel_function(linux_open_unlinked_tmp proc/process.cpp "void LinuxFdConsumePrepared" lout_consume_prepared)
host_kernel_function(linux_open_unlinked_tmp proc/process.cpp "void LinuxFdUnreserveLocked" lout_unreserve)
host_kernel_function(linux_open_unlinked_tmp proc/process.cpp "void LinuxFdReleaseOfd" lout_release_ofd)
host_kernel_function(linux_open_unlinked_tmp proc/process.cpp "bool LinuxFdPrepare" lout_prepare)
host_kernel_function(linux_open_unlinked_tmp proc/process.cpp "void LinuxFdPreparedRelease" lout_prepared_release)

# d-linux-files: open(O_CREAT) on FAT32 creates the file, with its errno, at once.
add_host_test(linux_fat32_create_open)
target_compile_definitions(test_linux_fat32_create_open PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_linux_fat32_create_open
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
)
host_kernel_function(linux_fat32_create_open subsystems/linux/syscall_file.cpp "void FillStatRaw" lfco_fill_stat_raw)
host_kernel_function(linux_fat32_create_open subsystems/linux/syscall_file.cpp "void FillStatFromEntry" lfco_fill_stat_entry)
host_kernel_function(linux_fat32_create_open subsystems/linux/syscall_file.cpp "i64 StatFat32Path" lfco_stat_path)
host_kernel_function(linux_fat32_create_open subsystems/linux/syscall_file.cpp "static bool FillStatFromSnapshotUntimed" lfco_fstat)
host_kernel_function(linux_fat32_create_open subsystems/linux/syscall_file.cpp "constexpr u32 LinuxOpenStatusFlags" lfco_status_flags)
host_kernel_function(linux_fat32_create_open subsystems/linux/syscall_file.cpp "i64 OpenOnFat32VolumeOnce" lfco_open_once)
host_kernel_function(linux_fat32_create_open subsystems/linux/syscall_file.cpp "i64 OpenOnFat32Volume" lfco_open)
host_kernel_function(linux_fat32_create_open proc/process.cpp "u32 LinuxFdEffectiveMaxLocal" lfco_effective_max)
host_kernel_function(linux_fat32_create_open proc/process.cpp "u16 OfdAllocLocked" lfco_ofd_alloc)
host_kernel_function(linux_fat32_create_open proc/process.cpp "bool LinuxFdNextGeneration" lfco_next_generation)
host_kernel_function(linux_fat32_create_open proc/process.cpp "void LinuxFdClearSnapshot" lfco_clear_snapshot)
host_kernel_function(linux_fat32_create_open proc/process.cpp "i32 LinuxFdFindLowestLocked" lfco_find_lowest)
host_kernel_function(linux_fat32_create_open proc/process.cpp "void LinuxFdReleaseOfd" lfco_release_ofd)
host_kernel_function(linux_fat32_create_open proc/process.cpp "bool LinuxFdReceiptValid" lfco_receipt_valid)
host_kernel_function(linux_fat32_create_open proc/process.cpp "void LinuxFdConsumePrepared" lfco_consume_prepared)
host_kernel_function(linux_fat32_create_open proc/process.cpp "bool LinuxFdPublishLocked" lfco_publish)
host_kernel_function(linux_fat32_create_open proc/process.cpp "bool LinuxFdPrepare" lfco_prepare)
host_kernel_function(linux_fat32_create_open proc/process.cpp "void LinuxFdPreparedRelease" lfco_prepared_release)
host_kernel_function(linux_fat32_create_open proc/process.cpp "i32 LinuxFdBindLowest" lfco_bind_lowest)
host_kernel_function(linux_fat32_create_open proc/process.cpp "bool LinuxFdSlotFreeLocked" lfco_slot_free)
host_kernel_function(linux_fat32_create_open proc/process.cpp "bool LinuxFdSlotUnpromisedLocked" lfco_slot_unpromised)
host_kernel_function(linux_fat32_create_open proc/process.cpp "void LinuxFdUnreserveLocked" lfco_unreserve)
host_kernel_function(linux_fat32_create_open proc/process.cpp "LinuxFdReserveStatus LinuxFdReserve" lfco_reserve)
host_kernel_function(linux_fat32_create_open proc/process.cpp "bool LinuxFdReservedSetFile" lfco_reserved_set_file)

# g-pkg: a program the service manifest names under /bin can be started by name.
add_test(NAME bin_manifest_nodes_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-bin-manifest-nodes-contract.py")

# g-pkg: the authority and the cleanup of the package tool `pkg install` starts.
add_host_test(shell_pkg_tool)
target_compile_definitions(test_shell_pkg_tool PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_shell_pkg_tool PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_pkg_tool.cpp")

# g-pkg: Ctrl+C reaches a child that prints nothing.
add_host_test(shell_child_wait)
target_compile_definitions(test_shell_child_wait PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(shell_child_wait shell/shell_dispatch.cpp "void KillPipelineChildren" shell_kill_children)
host_kernel_function(shell_child_wait shell/shell_dispatch.cpp "bool DrainPipeToBufferOrConsole" shell_drain_pipe)
host_kernel_function(shell_child_wait shell/shell_dispatch.cpp "void WaitForPipelineChildren" shell_wait_children)
host_kernel_function(shell_child_wait shell/shell_dispatch.cpp "i32 ShellDrainAndWaitChild" shell_drain_and_wait)
# w-gl-vk: both opengl32.dll builds export the OpenGL 1.1 API.
add_test(NAME gl11_exports_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-gl11-exports-contract.py")

# d-d3d: the shipping DirectX / OpenGL DLL sources compiled as C against dx_host_env.h, which replaces only their int-0x80 wrappers. Off MSVC because the sources use GNU attributes.
if(NOT MSVC)
    foreach(_dd3d d3d11_vk_tape gl_pixel_formats32 gl_pixel_formats64 gl_long_primitives32 gl_long_primitives64 gl_current_thread32 gl_current_thread64 gl_display_lists32 gl_display_lists64
                   d3d11_texture_storage d3d11_rendered_copy dx_present_crop d3d11_hidden_depth dxbc_opcodes
                   dxbc_signature_link d3d11_vertex_input dxbc_predecode d3d9_depth_texture vk_clear_colour
                   d3d_odd_colours dxbc_random_programs)
        add_executable(test_${_dd3d} test_${_dd3d}.c)
        target_compile_options(
            test_${_dd3d}
            PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                    -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                    -Wno-unused-parameter -Wno-missing-field-initializers
        )
        if(DUETOS_HOST_TESTS_SANITIZERS) # a colour, depth or LOD off its range is a program's to give; not in `undefined`
            target_compile_options(test_${_dd3d} PRIVATE -fsanitize=float-cast-overflow
                                                         -fno-sanitize-recover=float-cast-overflow)
            target_link_options(test_${_dd3d} PRIVATE -fsanitize=float-cast-overflow)
        endif()
        add_test(NAME ${_dd3d} COMMAND test_${_dd3d})
    endforeach()
    foreach(_glt gl_current_thread32 gl_current_thread64 gl_display_lists32 gl_display_lists64)
        target_link_libraries(test_${_glt} PRIVATE Threads::Threads)
    endforeach()
endif()

# n-audit-fs: a resolved node is read after its volume was unmounted and
# another one took the registry slot.
if(NOT MSVC)
    add_host_test(vfs_remount_read)
    target_compile_definitions(test_vfs_remount_read PRIVATE DUETOS_HOST_TEST=1)
    target_sources(test_vfs_remount_read PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/fs/exfat.cpp")
    add_dependencies(test_vfs_remount_read duetos_exfat_host_rust)
    target_link_libraries(test_vfs_remount_read PRIVATE "${DUETOS_EXFAT_HOST_STATICLIB}" Threads::Threads)
    set_property(TARGET test_vfs_remount_read APPEND PROPERTY LINK_DEPENDS "${DUETOS_EXFAT_HOST_STATICLIB}")
    host_kernel_function(vfs_remount_read fs/vfs.cpp "bool VfsNodeIsValid" vrr_node_is_valid)
    host_kernel_function(vfs_remount_read fs/vfs.cpp "bool VfsNodeIsDir" vrr_node_is_dir)
    host_kernel_function(vfs_remount_read fs/vfs.cpp "bool VfsNodeIsFile" vrr_node_is_file)
    host_kernel_function(vfs_remount_read fs/vfs.cpp "u64 VfsNodeSize" vrr_node_size)
    host_kernel_function(vfs_remount_read fs/mount.cpp "void StrCopyCapped" vrr_str_copy)
    host_kernel_function(vfs_remount_read fs/mount.cpp "MountId MountPinnedImpl" vrr_mount_pinned)
    host_kernel_function(vfs_remount_read fs/mount.cpp "void SetBackendPathCanonical" vrr_backend_path)
    host_kernel_function_optional(vfs_remount_read fs/mount.cpp "bool ExfatLookupPinned" vrr_exfat_lookup_pinned)
    host_kernel_function(vfs_remount_read fs/mount.cpp "bool ExfatLookup" vrr_exfat_lookup)
    host_kernel_function(vfs_remount_read fs/mount.cpp "bool ExfatLookupFromNode" vrr_exfat_lookup_from_node)
    host_kernel_function(vfs_remount_read fs/mount.cpp "void ResetVfsNode" vrr_reset_node)
    host_kernel_function(vfs_remount_read fs/mount.cpp "bool CopyBoundedSubpath" vrr_copy_bounded)
    host_kernel_function(vfs_remount_read fs/mount.cpp "bool Ext4LookupFromInode" vrr_ext4_lookup_from_inode)
    host_kernel_function(vfs_remount_read fs/mount.cpp "bool Ext4Lookup" vrr_ext4_lookup)
    host_kernel_function(vfs_remount_read fs/mount.cpp "bool Ext4LookupFromNode" vrr_ext4_lookup_from_node)
    host_kernel_function(vfs_remount_read fs/mount.cpp "u64 ResolveNtfsNodeSize" vrr_ntfs_node_size)
    host_kernel_function(vfs_remount_read fs/mount.cpp "bool NtfsLookup" vrr_ntfs_lookup)
    host_kernel_function(vfs_remount_read fs/mount.cpp "bool NtfsLookupFromNode" vrr_ntfs_lookup_from_node)
    host_kernel_function(vfs_remount_read fs/mount.cpp "MountId VfsMountForeignExfatReadOnly" vrr_mount_foreign)
    host_kernel_function(vfs_remount_read fs/mount.cpp "bool VfsUmount" vrr_umount)
    host_kernel_function(vfs_remount_read fs/mount.cpp "bool VfsMountLookupEntry" vrr_lookup_entry)
    host_kernel_function(vfs_remount_read fs/dir_snapshot.cpp "void CopySnapshotName" vrr_copy_snapshot_name)
    host_kernel_function(vfs_remount_read fs/dir_snapshot.cpp "u32 ClampSnapshotSize" vrr_clamp_snapshot_size)
    host_kernel_function(vfs_remount_read fs/dir_snapshot.cpp "i64 SnapshotExfat" vrr_snapshot_exfat)
    host_kernel_function(vfs_remount_read proc/spawn.cpp "bool ReadResolvedVfsFile" vrr_read_resolved)
    host_kernel_function(vfs_remount_read shell/shell_fsio.cpp "u32 ReadFileToBuf" vrr_read_file_to_buf)
endif()

# n-audit-fs: a FAT32 entry is used after another volume took its slot
# (launch from Files, `ls`, `find`).
add_host_test(fat32_remount_callers)
target_compile_definitions(test_fat32_remount_callers PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(fat32_remount_callers proc/spawn.cpp "u64 SpawnPeFromFat32" frc_spawn_pe_from_fat32)
host_kernel_function(fat32_remount_callers apps/files.cpp "bool EndsWithCi" frc_ends_with_ci)
host_kernel_function(fat32_remount_callers apps/files.cpp "bool MaybeLaunchFat32Entry" frc_launch_entry)
host_kernel_function(fat32_remount_callers shell/shell_filesystem.cpp "bool ListFat32Dir" frc_list_fat32_dir)
host_kernel_function(fat32_remount_callers shell/shell_filesystem.cpp "void VfsLsDir" frc_vfs_ls_dir)
host_kernel_function(fat32_remount_callers shell/shell_filesystem.cpp "bool FindFat32Dir" frc_find_fat32_dir)
host_kernel_function(fat32_remount_callers shell/shell_filesystem.cpp "bool FindFat32Mount" frc_find_fat32_mount)

# h-build-speed: every build does its work once.
add_test(NAME kernel_compile_once_contract
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-kernel-compile-once-contract.py")
add_test(NAME smoke_build_steps_contract
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-smoke-build-steps-contract.py")
add_test(NAME run_contract_tests_runner
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-run-contract-tests.py")
add_test(NAME rust_check_step_contract
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-rust-check-step-contract.py")
add_test(NAME build_info_contract
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-build-info-contract.py")

# Browser Assistant / omnibox / start page behaviour (review BA-2..BA-16).
add_host_test(browser_assistant_fixes)
target_sources(test_browser_assistant_fixes PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/assistant_heuristic.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/dock_surface.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/start_page.cpp"
)

# Per-tab page record the browser feeds to the Assistant and Save (review BA-1, BA-14).
add_host_test(browser_page_store)
# What browser.cpp hands the Assistant comes from the active tab's record.
add_test(
    NAME browser_assistant_context_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-browser-assistant-context-contract.py"
)

# Single-line text editing core (apps/text_edit_core.h): caret, selection, paste, bounds.
add_host_test(text_edit_core)

# Browser key routing and chrome text fitting (appux-01-browser-omnibox-editing).
add_host_test(browser_omnibox_keys)

# What the address bar shows and where Enter / Esc / Back / Reload / copy take it:
# the real functions out of apps/browser.cpp over a small stand-in state.
add_host_test(browser_address_bar)
target_sources(test_browser_address_bar PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/tab_strip.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/dock_surface.cpp"
)
host_kernel_function(browser_address_bar apps/browser.cpp "u32 StrLen" ab_str_len)
host_kernel_function(browser_address_bar apps/browser.cpp "bool StrEqI" ab_str_eqi)
host_kernel_function(browser_address_bar apps/browser.cpp "void StrCopyCap" ab_str_copy_cap)
host_kernel_function(browser_address_bar apps/browser.cpp "void HistoryPush" ab_history_push)
host_kernel_function(browser_address_bar apps/browser.cpp "duetos::apps::LineEdit& UrlBar" ab_url_bar)
host_kernel_function(browser_address_bar apps/browser.cpp "void UrlBarCommit" ab_url_bar_commit)
host_kernel_function(browser_address_bar apps/browser.cpp "void EnterUrlEdit" ab_enter_url_edit)
host_kernel_function(browser_address_bar apps/browser.cpp "void NavigateBackForward" ab_nav_back_forward)
host_kernel_function(browser_address_bar apps/browser.cpp "void SubmitUrlBar" ab_submit_url_bar)
host_kernel_function(browser_address_bar apps/browser.cpp "void CancelUrlBar" ab_cancel_url_bar)
host_kernel_function(browser_address_bar apps/browser.cpp "void UrlBarCopy" ab_url_bar_copy)
host_kernel_function(browser_address_bar apps/browser.cpp "void UrlBarPaste" ab_url_bar_paste)
host_kernel_function(browser_address_bar apps/browser.cpp "bool RunKeyRoute" ab_run_key_route)
host_kernel_function(browser_address_bar apps/browser.cpp "const char* ActiveTabAddress" ab_active_tab_address)
host_kernel_function(browser_address_bar apps/browser.cpp "void SetMode" ab_set_mode)
host_kernel_function(browser_address_bar apps/browser.cpp "void ForgetQueuedNavigation" ab_forget_queued)
host_kernel_function(browser_address_bar apps/browser.cpp "void NavigateTo" ab_navigate_to)
host_kernel_function(browser_address_bar apps/browser.cpp "void QueueNavigation" ab_queue_navigation)
host_kernel_function(browser_address_bar apps/browser.cpp "bool StartQueuedNavigationLocked" ab_start_queued)
host_kernel_function(browser_address_bar apps/browser.cpp "void BrowserNewTab" ab_new_tab)
host_kernel_function_optional(browser_address_bar apps/browser.cpp "void ResumeUrlEdit" ab_resume_url_edit)
host_kernel_function_optional(browser_address_bar apps/browser.cpp "bool OpenPendingNewTabLocked" ab_open_pending_new_tab)
# Third review: the History / Bookmarks lists, the bookmark, the lock and the tab switches.
host_kernel_function_optional(browser_address_bar apps/browser.cpp "void GoToAddress" ab_go_to_address)
host_kernel_function_optional(browser_address_bar apps/browser.cpp "bool BarNamesSecurePage" ab_bar_names_secure_page)
host_kernel_function(browser_address_bar apps/browser.cpp "ParsedUrl ParseUrl" ab_parse_url)
host_kernel_function(browser_address_bar apps/browser.cpp "bool BookmarkContains" ab_bookmark_contains)
host_kernel_function(browser_address_bar apps/browser.cpp "void BookmarkCurrent" ab_bookmark_current)
host_kernel_function_optional(browser_address_bar apps/browser.cpp "bool PageHearsKeys" ab_page_hears_keys)
host_kernel_function(browser_address_bar apps/browser.cpp "BrowserKeyState CurrentKeyState" ab_current_key_state)
host_kernel_function(browser_address_bar apps/browser.cpp "bool ShowStartPage" ab_show_start_page)
host_kernel_function(browser_address_bar apps/browser.cpp "bool BrowserFeedChar" ab_feed_char)
host_kernel_function(browser_address_bar apps/browser.cpp "bool BrowserOnDoubleClick" ab_double_click)
host_kernel_function(browser_address_bar apps/browser.cpp "void BrowserCloseTab" ab_close_tab)
host_kernel_function(browser_address_bar apps/browser.cpp "void BrowserCycleTab" ab_cycle_tab)
# Fourth review: the body pane DrawFn paints, the list geometry, the bookmark file and the toolbar's stop X.
host_kernel_function(browser_address_bar apps/browser.cpp "void BookmarkRemoveSelected" ab_bookmark_remove)
host_kernel_function(browser_address_bar apps/browser.cpp "void DrawList" ab_draw_list)
host_kernel_function(browser_address_bar apps/browser.cpp "u32 ListVisibleRows" ab_list_visible_rows)
host_kernel_function(browser_address_bar apps/browser.cpp "u32 ListFirstRow" ab_list_first_row)
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "    const Rect contentRect = DockSurface::ReflowContentRect(body, g_assistant, g_library);"
    "    // Dockable surfaces overlay/dock within `body`."
    ab_paint_body_span
)
# Fifth review: what is said under the page, and the presses of a double-click.
host_kernel_function(browser_address_bar apps/browser.cpp "bool StrAppend" ab_str_append)
host_kernel_function(browser_address_bar apps/browser.cpp "void RequestStopLocked" ab_request_stop)
host_kernel_function_optional(browser_address_bar apps/browser.cpp "void NoticeSet" ab_notice_set)
host_kernel_function_optional(browser_address_bar apps/browser.cpp "void DrawNotice" ab_draw_notice)
host_kernel_function_optional(browser_address_bar apps/browser.cpp "PressSpot PressSpotAt" ab_press_spot_at)
host_kernel_function_optional(browser_address_bar apps/browser.cpp "bool PressAdmitted" ab_press_admitted)
host_kernel_function(browser_address_bar apps/browser.cpp "u32 LibraryCurrentItemCount" ab_library_item_count)
host_kernel_function(browser_address_bar apps/browser.cpp "bool HandleLibraryClick" ab_library_click)
host_kernel_function(browser_address_bar apps/browser.cpp "Rect PrivConfirmDialogRect" ab_priv_dialog_rect)
host_kernel_function(browser_address_bar apps/browser.cpp "Rect PrivConfirmYesRect" ab_priv_yes_rect)
# BrowserMouseInput: whose press it is, and a press up to the modal dialog.
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "    const bool inside_window = ("
    "    // Track in-flight header drag"
    ab_inside_window_span
)
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "    if (press_edge && inside_window)\n    {"
    "        // Tab strip band (top)"
    ab_press_top_span
)
# These two have forward declarations, so they are cut by span.
fuvm_extract_span(browser_address_bar apps/browser.cpp "bool SaveBookmarks()\n{" "\n}" ab_save_bookmarks)
fuvm_extract_span(browser_address_bar apps/browser.cpp "void ClickReload()\n{" "\n}" ab_click_reload)
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "void ActivateTab(u32 idx, bool save_outgoing_scroll)\n{"
    "    StartFetch(tmp);\n}"
    ab_activate_tab
)
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "void ShowBlankTab()\n{"
    "    SaveActiveTabRuntime(ActiveTabHandleId());\n}"
    ab_show_blank_tab
)
# SaveActiveTabRuntime: the address a tab is saved under.
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "    TabRuntime* tr = FindOrAllocTabRuntime(tab_id);"
    "    tr->url_len = address_len;"
    ab_save_tab_address_span
)
# RenderWelcomePage: what it does to the tab's address and the bar.
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "    g_pages.SetUrl(ActiveTabHandleId(), \"duet://welcome\");"
    "    g_state.last_fetch_failed = false;"
    ab_welcome_span
)
# The toolbar painter: lock or globe beside the bar's text.
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "    const bool hasUrl = (g_state.url[0] != '\\0');"
    "    const i32 iconX = static_cast<i32>(pill.x + 14U);"
    ab_lock_span
)
# Reload and SyncActiveTabFromState have forward declarations, so they are cut by span.
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "void Reload()\n{"
    "    StartFetch(tmp);\n}"
    ab_reload
)
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "void SyncActiveTabFromState(const char* title_override)\n{"
    "    g_tabs.tabs[g_tabs.active].live = true;\n}"
    ab_sync_active_tab
)
# StartFetch: the lines that say what the bar and the tab show for a new navigation.
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "    StrCopyCap(g_state.url, kUrlCap, url);"
    "    StrCopyCap(g_state.fetch_url, kUrlCap, url);"
    ab_start_fetch_span
)
# StartFetch: the start of the worker and what happens when there is none.
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "    if (!sched::SchedCreate(FetchWorker, g_state.fetch_url, \"browser-fetch\").created)"
    "        StatusSet(\"Fetch failed: could not start worker\");\n    }"
    ab_start_fetch_worker_span
)
# BrowserTick: what it starts once no navigation owns the fetch token.
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "    // An address entered while the previous page was loading: go there now."
    "    if (StartQueuedNavigationLocked() || opened_tab)\n        return true;"
    ab_tick_span
)
# DoFetch: the lines that commit the address a response landed on.
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "    const char* effective_url = (final_url[0] != '\\0') ? final_url : url;"
    "        SyncActiveTabFromState(nullptr);\n    }"
    ab_landing_span
)
# BrowserMouseInput: a press outside the toolbar while the bar has the keyboard.
fuvm_extract_span(browser_address_bar apps/browser.cpp
    "        // Clicking outside the omnibox exits UrlEdit cleanly."
    "        // Armed warning ribbon band"
    ab_click_away_span
)

# Nothing the Assistant panel or the start page paints leaves the browser's window (real painters).
add_host_test(browser_surface_paint)
target_sources(
    test_browser_surface_paint
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/assistant_heuristic.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/assistant_paint.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/dock_surface.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/apps/browser/start_page.cpp"
)

# Two browser workers at their first HTTPS connection: neither goes on without a certificate verifier.
add_host_test(browser_tls_install)
target_link_libraries(test_browser_tls_install PRIVATE Threads::Threads)
host_kernel_function(browser_tls_install apps/browser.cpp "void InstallTlsVerifierOnce" browser_tls_install)

# The colour behind a web page: white by default, <html>/<body> backgrounds, light-dark().
add_host_test(browser_page_canvas)
target_sources(
    test_browser_page_canvas
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/web/dom.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/entities.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/html.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_parse.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_apply.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_values.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/web/css_ua.cpp"
)
if(NOT MSVC)
    target_compile_options(test_browser_page_canvas PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# A USB / Bluetooth keyboard delivers Home, End, Page Up, Page Down and Insert (real hid_keyboard.cpp).
add_host_test(hid_keyboard_nav_keys)
target_compile_definitions(test_hid_keyboard_nav_keys PRIVATE DUETOS_HOST_TEST=1 DUETOS_HOSTED_TEST=1)
target_sources(test_hid_keyboard_nav_keys PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/input/hid_keyboard.cpp")

# MouseReaderTask's own steps from a packet to the apps (tests/host/mouse_reader_steps.h).
function(mouse_reader_steps target)
    fuvm_extract_span(${target} core/boot_tasks.cpp
        "        // Apply primary/secondary button swap if enabled." "line_arbiter.desktop.Deliver(p.source, buttons_eff);"
        ${target}_steps/mrs_mask)
    fuvm_extract_span(${target} core/boot_tasks.cpp
        "        using duetos::drivers::video::OverlaySurface;\n        pointer.Step("
        "// a mouse press voids banked foreground grants"
        ${target}_steps/mrs_edges)
    fuvm_extract_span(${target} core/boot_tasks.cpp
        "        const auto pressed_on = [&](OverlaySurface surface)" "pointer.left.PressedOn(surface); };"
        ${target}_steps/mrs_pressed_on)
    fuvm_extract_span(${target} core/boot_tasks.cpp
        "        if (pressed_on(OverlaySurface::Desktop))\n        {\n            const auto hit ="
        "hit != duetos::drivers::video::kWindowInvalid)\n            {"
        ${target}_steps/mrs_window)
    fuvm_extract_span(${target} core/boot_tasks.cpp
        "        if (press_edge && menu_handled)\n        {\n            pointer.left.shell = true;" "\n        }"
        ${target}_steps/mrs_shell)
    fuvm_extract_span(${target} core/boot_tasks.cpp
        "        const bool moves_reach_below = " "pointer.BelowSeesMoves();"
        ${target}_steps/mrs_moves)
    fuvm_extract_span(${target} core/boot_tasks.cpp
        "        if ((moves_reach_below || line_arbiter.apps.Held()) && !apps_served" "\n        }"
        ${target}_steps/mrs_route)
    target_include_directories(test_${target} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/${target}_steps")
endfunction()
mouse_reader_steps(browser_address_bar)

# The "Save download" dialog opens when a server's answer lands: what was meant for the page does not answer it.
add_host_test(browser_download_dialog)
target_compile_definitions(test_browser_download_dialog PRIVATE DUETOS_HOST_TEST=1)
fuvm_extract_span(browser_download_dialog drivers/video/dialog.cpp
    "enum class DialogKind : u8\n{" "    return DialogComputeLayout(fb.width, fb.height);\n}" bdd_dialog_state)
fuvm_extract_span(browser_download_dialog drivers/video/dialog.cpp
    "void Resolve(DialogResult r)\n{" "    FramebufferDropSnapshot();\n}" bdd_dialog_resolve)
fuvm_extract_span(browser_download_dialog drivers/video/dialog.cpp
    "bool MessageBoxOpen(" "    return LoadKind() != DialogKind::None;\n}" bdd_dialog_open)
host_kernel_function(browser_download_dialog drivers/video/dialog.cpp "bool DialogDrainResolved" bdd_dialog_drain)
host_kernel_function(browser_download_dialog drivers/video/dialog.cpp "bool DialogFeedKey" bdd_dialog_feed_key)
host_kernel_function(browser_download_dialog drivers/video/dialog.cpp "bool DialogFeedChar" bdd_dialog_feed_char)
host_kernel_function(browser_download_dialog drivers/video/dialog.cpp "bool DialogOnPress" bdd_dialog_on_press)
host_kernel_function(browser_download_dialog drivers/video/dialog.cpp "void DialogDismiss" bdd_dialog_dismiss)
host_kernel_function(browser_download_dialog apps/browser.cpp "u32 StrLen" bdd_str_len)
host_kernel_function(browser_download_dialog apps/browser.cpp "bool StrAppend" bdd_str_append)
host_kernel_function(browser_download_dialog apps/browser.cpp "void StrCopyCap" bdd_str_copy_cap)
fuvm_extract_span(browser_download_dialog apps/browser.cpp
    "struct PendingDownload\n{" "constinit char g_pending_dl_body[128] = {};" bdd_pending)
host_kernel_function(browser_download_dialog apps/browser.cpp "void OnDownloadConfirm" bdd_on_confirm)
host_kernel_function(browser_download_dialog apps/browser.cpp "bool QueueDownloadConfirm" bdd_queue_confirm)
mouse_reader_steps(browser_download_dialog)

# A press a dialog, a menu or a drag took is not a press of the app behind it (real MouseReaderTask steps).
add_host_test(pointer_withheld_press)
target_compile_definitions(test_pointer_withheld_press PRIVATE DUETOS_HOST_TEST=1)
mouse_reader_steps(pointer_withheld_press)

# s-js-depth: the JS engine on a real 128 KiB kernel stack slot. The thread
# stack is the thing measured, so AddressSanitizer, which moves locals off it
# and pads the rest, stays out of these sources; -O2 and
# -fstack-protector-all are how the debug kernel builds the engine
# (kernel/CMakeLists.txt), and release frames are smaller. Another compiler
# still lays out other frames: the kernel's own come from
# tools/debug/native-recursion-report.py.
if(UNIX)
    add_host_test(web_js_native_stack)
    target_include_directories(test_web_js_native_stack BEFORE PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/kstack_shim")
    target_sources(test_web_js_native_stack PRIVATE ${DUETOS_HOST_WEB_JS_SOURCES})
    target_compile_options(
        test_web_js_native_stack
        PRIVATE -O2 -fstack-protector-all -fno-sanitize=address,thread -Wno-conversion -Wno-sign-conversion
    )
    target_link_libraries(test_web_js_native_stack PRIVATE Threads::Threads)
endif()
add_test(NAME js_engine_stack_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-js-engine-stack-contract.py")
# v-ci: the report that those margins cite keeps two functions of one name apart.
add_test(NAME native_recursion_report_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-native-recursion-report-contract.py")
# What indexing a non-ASCII string costs a page script.
add_host_test(web_js_string_index)
target_sources(test_web_js_string_index PRIVATE ${DUETOS_HOST_WEB_JS_SOURCES})
if(NOT MSVC)
    target_compile_options(test_web_js_string_index PRIVATE -Wno-conversion -Wno-sign-conversion)
endif()

# n-dns-bounds: every `bench` run ends by itself, whatever the server or the operator asks for.
add_host_test(shell_bench_limits)
target_compile_definitions(test_shell_bench_limits PRIVATE DUETOS_HOST_TEST=1 DUETOS_HOST_TICKS_EXTERNAL=1)
target_include_directories(test_shell_bench_limits BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
target_sources(test_shell_bench_limits PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_bench_net.cpp")
fuvm_extract_span(shell_bench_limits shell/shell_bench.cpp "constexpr u64 kDefaultKmallocIters" "constexpr u64 kKmallocSize = 64;" sbl_iters)
host_kernel_function(shell_bench_limits shell/shell_bench.cpp "void CmdBench" sbl_cmd_bench)

# g-vmm: which breakpoints duetos-vmm keeps, plants and refuses, and when its
# debug exits are on (tools/vmm/src/debug/breakpoints.h, no Windows types).
add_host_test(vmm_breakpoints)

# d-linux-proc: AF_UNIX sockets queued in sockets (bounded release, collection of unreachable ones, nesting limit) on the real socket syscall TU.
if(NOT MSVC)
    function(add_linux_socket_tu_test name)
        add_host_test(${name})
        target_compile_definitions(test_${name} PRIVATE DUETOS_HOST_TEST=1 DUETOS_NET_STUBS_EXTERNAL_PIPES=1 DUETOS_NET_STUBS_EXTERNAL_WAIT=1)
        target_compile_options(test_${name} PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-variable -Wno-unused-parameter)
        target_include_directories(test_${name} BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
        target_include_directories(test_${name} PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include" "${CMAKE_CURRENT_BINARY_DIR}")
        foreach(tu ipc/kfile ipc/pipe_pool net/stack net/dns_cache net/firewall net/socket net/tcp net/tcp_segment net/tcp_timer net/tcp_cubic net/tcp_bbr net/tcp_sack net/ipv6 net/ipv6_wire util/string)
            target_sources(test_${name} PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/${tu}.cpp")
        endforeach()
        target_sources(test_${name} PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp" "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp")
        add_dependencies(test_${name} duetos_net_parsers_host_rust)
        target_link_libraries(test_${name} PRIVATE Threads::Threads "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
        set_property(TARGET test_${name} APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
    endfunction()
    add_linux_socket_tu_test(linux_scm_rights_lifetime)
    # recv(2) flags: MSG_PEEK, MSG_WAITALL, MSG_TRUNC and the msg_flags result.
    add_linux_socket_tu_test(linux_recv_flags)
    # The rig's extracted functions, generated once for every test above.
    host_kernel_function(linux_scm_rights_lifetime ipc/kobject.cpp "bool KObjectAcquire" lsr_kobject_acquire)
    host_kernel_function(linux_scm_rights_lifetime ipc/kobject.cpp "void KObjectInit" lsr_kobject_init)
    host_kernel_function(linux_scm_rights_lifetime ipc/kobject.cpp "u32 KObjectRefcount" lsr_kobject_refcount)
    host_kernel_function(linux_scm_rights_lifetime ipc/kobject.cpp "void KObjectRelease" lsr_kobject_release)
    host_kernel_function(linux_scm_rights_lifetime proc/process.cpp "void LinuxFdConsumeTransfer" lsr_consume_transfer)
    host_kernel_function(linux_scm_rights_lifetime proc/process.cpp "void LinuxFdAcquiredRelease" lsr_acquired_release)
    host_kernel_function(linux_scm_rights_lifetime proc/process.cpp "void LinuxFdDetachedRelease" lsr_detached_release)
    host_kernel_function(linux_scm_rights_lifetime proc/process.cpp "bool LinuxFdExport" lsr_export)
    host_kernel_function(linux_scm_rights_lifetime proc/process.cpp "void LinuxFdTransferRelease" lsr_transfer_release)
endif()
# d-linux-proc: the real Linux memory syscalls (whole syscall_mm.cpp) on a model address space.
if(NOT MSVC)
    foreach(name linux_vm_range_walks linux_shared_pages linux_brk_shrink)
        add_host_test(${name})
        target_compile_definitions(test_${name} PRIVATE DUETOS_HOST_TEST=1)
        target_sources(test_${name} PRIVATE linux_mm_rig_absent.cpp)
    endforeach()
endif()
# d-linux-proc: futex words in shared pages wake waiters of other processes.
if(NOT MSVC)
    # signal(7): a caught signal ends wait4, waitid, futex, semop, msgsnd/msgrcv and the mq calls.
    add_host_test(linux_wait_signals)
    target_link_libraries(test_linux_wait_signals PRIVATE Threads::Threads)
    host_kernel_function(linux_wait_signals proc/process.cpp "void AdvanceStableEventSequenceAtomic" lws_advance_sequence)
    host_kernel_function_optional(linux_wait_signals proc/process.cpp "void WakeLinuxSignalWaits" lws_wake_waits)
    host_kernel_function(linux_wait_signals proc/process.cpp "void WakeLinuxSignalReaders" lws_wake_readers)
    host_kernel_function(linux_wait_signals proc/process.cpp "bool ProcessLinuxSignalRaisePending" lws_raise_pending)
    host_kernel_function_optional(linux_wait_signals proc/process.cpp "void ProcessLinuxSignalWaitRegister" lws_wait_register)
    host_kernel_function_optional(linux_wait_signals proc/process.cpp "void ProcessLinuxSignalWaitUnregister" lws_wait_unregister)
    host_kernel_function_optional(linux_wait_signals subsystems/linux/signal_deliver.cpp "LinuxWaitResult LinuxWaitOnObject" lws_wait_on_object)
    host_kernel_function(linux_wait_signals subsystems/linux/syscall_stub.cpp "i32 EncodeWStatus" lws_encode_wstatus)
    host_kernel_function_optional(linux_wait_signals subsystems/linux/syscall_stub.cpp "bool WaitForChildEvent" lws_child_event)
    host_kernel_function(linux_wait_signals subsystems/linux/syscall_stub.cpp "i64 DoWait4" lws_do_wait4)
    host_kernel_function(linux_wait_signals subsystems/linux/syscall_stub.cpp "i64 DoWaitid" lws_do_waitid)
    fuvm_extract_span(linux_wait_signals subsystems/linux/syscall_misc.cpp "constexpr u64 kFutexMaxWaiters" "u64 MsToTicksCeil" lws_waiter_pool)
    host_kernel_function(linux_wait_signals subsystems/linux/syscall_misc.cpp "u64 NsToTicksCeil" lws_ns_to_ticks)
    host_kernel_function(linux_wait_signals subsystems/linux/syscall_misc.cpp "i32 SignExtend12" lws_sign_extend12)
    host_kernel_function(linux_wait_signals subsystems/linux/syscall_misc.cpp "i64 DoFutex" lws_do_futex)
    fuvm_extract_span(linux_wait_signals subsystems/linux/sysv_ipc.cpp "struct SemDeadline\n" "\n}" lws_sem_deadline)
    host_kernel_function(linux_wait_signals subsystems/linux/sysv_ipc.cpp "i64 SemWaitCancellable" lws_sem_wait)
    host_kernel_function(linux_wait_signals subsystems/linux/msg_queues.cpp "void WaitSequencePublishLocked" lws_mq_publish)
    host_kernel_function(linux_wait_signals subsystems/linux/msg_queues.cpp "bool WaitForSequenceChangeCancellable" lws_mq_wait)
    host_kernel_function(linux_wait_signals subsystems/linux/msg_queues.cpp "i64 WaitWithDeadline" lws_mq_deadline)
    add_host_test(linux_futex_shared)
    target_link_libraries(test_linux_futex_shared PRIVATE Threads::Threads)
    fuvm_extract_span(linux_futex_shared subsystems/linux/syscall_misc.cpp "constexpr u64 kFutexMaxWaiters" "u64 MsToTicksCeil" lfs_waiter_pool)
    host_kernel_function(linux_futex_shared subsystems/linux/syscall_misc.cpp "u64 NsToTicksCeil" lfs_ns_to_ticks)
    host_kernel_function(linux_futex_shared subsystems/linux/syscall_misc.cpp "i32 SignExtend12" lfs_sign_extend12)
    fuvm_extract_span(linux_futex_shared subsystems/linux/syscall_misc.cpp "i64 LinuxFutexWakeAddress(core::Process* proc, u64 uaddr, u32 max_wake, u32 bitset)" "\n}\n" lfs_wake_address)
    host_kernel_function(linux_futex_shared subsystems/linux/syscall_misc.cpp "i64 DoFutex" lfs_do_futex)
    host_kernel_function(linux_futex_shared subsystems/linux/signal_deliver.cpp "LinuxWaitResult LinuxWaitOnObject" lfs_wait_on_object)
endif()
# d-linux-proc: clear_child_tid is zeroed and woken for a thread that is killed too.
add_host_test(linux_clear_tid_per_task)
host_kernel_function(linux_clear_tid_per_task subsystems/linux/syscall_misc.cpp "void LinuxOnThreadExitClearTid" lct_on_thread_exit)
host_kernel_function(linux_clear_tid_per_task subsystems/linux/syscall_misc.cpp "i64 DoSetTidAddress" lct_set_tid_address)
host_kernel_function(linux_clear_tid_per_task sched/sched.cpp "[[noreturn]] void FinalizeCurrentCancellation" lct_finalize)
# d-linux-proc: signal frames are found from the user stack pointer (whole signal_deliver.cpp).
if(NOT MSVC)
    add_host_test(linux_signal_frame_from_rsp)
    host_kernel_function(linux_signal_frame_from_rsp subsystems/linux/syscall.cpp "LinuxRestart SyscallRestartRule" lsf_restart_rule)
    fuvm_extract_span(linux_signal_frame_from_rsp subsystems/linux/syscall.cpp "    const LinuxRestart restart =" "// rt_sigsuspend: when" lsf_finish_syscall)
endif()
# d-linux-proc: SIGCHLD set to SIG_IGN or SA_NOCLDWAIT leaves no zombie row.
add_host_test(linux_sigchld_ignore)
host_kernel_function(linux_sigchld_ignore proc/process.cpp "void ClearLinuxChildRelationLocked" lsi_clear_relation)
host_kernel_function(linux_sigchld_ignore proc/process.cpp "LinuxChildWaitResult ProcessClaimLinuxChild" lsi_claim)
host_kernel_function(linux_sigchld_ignore proc/process.cpp "void LinuxFinalizeGroupExit" lsi_finalize)
host_kernel_function(linux_sigchld_ignore proc/process.cpp "LinuxGroupExitStatus ProcessLinuxGroupExitStatus" lsi_group_exit_status)
host_kernel_function(linux_sigchld_ignore proc/process.cpp "bool ProcessLinuxPublishGroupExit" lsi_publish)
host_kernel_function(linux_sigchld_ignore proc/process.cpp "Process* QueueLinuxParentExit" lsi_queue_exit)
host_kernel_function(linux_sigchld_ignore proc/process.cpp "bool ProcessRegisterLinuxChildRelation" lsi_register)
# d-linux-proc: a page protection change reads no rows of the owned-page ledger.
add_host_test(mm_protect_ledger_cost)
target_compile_definitions(test_mm_protect_ledger_cost PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(mm_protect_ledger_cost mm/address_space.cpp "bool ProtectOwnedUserLeaf" mpl_protect_owned_leaf)
host_kernel_function(mm_protect_ledger_cost mm/address_space.cpp "bool AddressSpaceMarkJitPage" mpl_mark_jit_page)
host_kernel_function(mm_protect_ledger_cost mm/address_space.cpp "bool AddressSpaceProtectBorrowedRangeExpected" mpl_protect_borrowed_range)
host_kernel_function(mm_protect_ledger_cost mm/address_space.cpp "bool AddressSpaceFlipJitPage" mpl_flip_jit_page)

# n-rv-pe32 (loader-2-1): SYS_PROCESS_TERMINATE knows the 32-bit self handle,
# and the page behind an unresolved PE32 import uses it.
add_host_test(pe32_process_exit)
target_compile_definitions(test_pe32_process_exit PRIVATE DUETOS_HOST_TEST=1)
fuvm_extract_span(pe32_process_exit syscall/syscall.cpp "constexpr u64 kStatusSuccess = 0;" "constexpr u64 kStatusProcessIsTerminating = 0xC000010AULL;" pe32_exit_status_constants)
fuvm_extract_case(pe32_process_exit SYS_PROCESS_TERMINATE pe32_exit_case_process_terminate)
fuvm_extract_span(pe32_process_exit subsystems/win32/thunks.cpp "constexpr u8 kThunks32Bytes[] = {" "};" pe32_exit_thunks32)

# n-rv-cat: a shell command that runs on the task that reads the keyboard or
# COM1 is stopped by Ctrl+C typed there (kernel/drivers/input/ps2kbd.cpp rings
# verbatim; kernel/core/serial_input.cpp whole).
add_host_test(shell_local_interrupt)
if(NOT MSVC)
    target_compile_options(test_shell_local_interrupt PRIVATE -Wno-unused-const-variable -Wno-unused-variable -Wno-unused-function)
endif()
fuvm_extract_span(shell_local_interrupt drivers/input/ps2kbd.cpp "constexpr u8 kScanExtendedPrefix = 0xE0;" "constexpr u8 kScanCapsLock = 0x3A;" sli_scan_consts_a)
fuvm_extract_span(shell_local_interrupt drivers/input/ps2kbd.cpp "constexpr u8 kScanLCtrl = 0x1D;" "constexpr u8 kScanExtMetaRight = 0x5C;" sli_scan_consts_b)
fuvm_extract_span(shell_local_interrupt drivers/input/ps2kbd.cpp "constexpr u64 kRingSize = 64;" "constinit u64 g_ring_tail = 0; // read cursor (task)" sli_scan_ring)
fuvm_extract_span(shell_local_interrupt drivers/input/ps2kbd.cpp "constinit sync::SpinLock g_ring_pop_lock{};" "    return !g_ring_captured && __atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE) != g_ring_tail;\n}" sli_ring_pop)
fuvm_extract_span(shell_local_interrupt drivers/input/ps2kbd.cpp "// g_held_keys under its lock." "    return g_held_keys.ReleaseAny();\n}" sli_held)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "void WakeReader" sli_wake_reader)
fuvm_extract_span(shell_local_interrupt drivers/input/ps2kbd.cpp "constexpr u64 kInjectRingSize = 32;" "    ++g_inject_tail;\n    return true;\n}" sli_inject_ring)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "u8 Ps2KeyboardRead" sli_ps2_read)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "u8 CurrentModifiers" sli_current_modifiers)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "u8 DeleteModifiers" sli_delete_modifiers)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "u16 TranslateExtendedScan" sli_translate_ext)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "u16 TranslateFKey" sli_translate_fkey)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "u8 TryReadScanCode" sli_try_read_scan)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "KeyEvent ReadKeyRings" sli_read_key_rings)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "KeyEvent Ps2KeyboardReadEvent" sli_read_event)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "void KeyboardInjectEvent" sli_inject_event)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "bool KeyboardLookAhead" sli_look_ahead)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "Ps2Stats Ps2KeyboardStats" sli_stats)
host_kernel_function(shell_local_interrupt drivers/input/ps2kbd.cpp "void KeyboardUnreadEvent" sli_unread_event)
target_compile_definitions(test_shell_local_interrupt PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_shell_local_interrupt PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_interrupt.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/core/ctrl_c.cpp"
)
add_host_test(serial_input_interrupt)
target_compile_definitions(test_serial_input_interrupt PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_serial_input_interrupt PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/core/serial_input.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_interrupt.cpp"
)
# n-rv-cat: `bench disk` ends at Ctrl+C and in bounded time (shell_bench_disk.cpp whole).
add_host_test(shell_bench_disk)
target_compile_definitions(test_shell_bench_disk PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_shell_bench_disk PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_bench_disk.cpp")
# n-rv-cat: Ctrl+C on the left of a pipe ends the whole pipe, with builtins and with external programs.
add_host_test(shell_pipeline_interrupt)
target_compile_definitions(test_shell_pipeline_interrupt PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_shell_pipeline_interrupt PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_pipe.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_interrupt.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_capture.cpp"
)
fuvm_extract_span(shell_pipeline_interrupt shell/shell_dispatch.cpp "constexpr u32 kMaxPipelineStages = 8;" "char capture_buf[duetos::fs::kTmpFsPrivateContentMax + 2];\n};" spi_scratch)
host_kernel_function(shell_pipeline_interrupt shell/shell_dispatch.cpp "u32 Tokenize" spi_tokenize)
host_kernel_function(shell_pipeline_interrupt shell/shell_dispatch.cpp "void ExpandStageAlias" spi_expand_alias)
host_kernel_function(shell_pipeline_interrupt shell/shell_dispatch.cpp "void FormatShellLastExit" spi_format_exit)
host_kernel_function(shell_pipeline_interrupt shell/shell_dispatch.cpp "u32 SplitPipelineStages" spi_split)
host_kernel_function(shell_pipeline_interrupt shell/shell_dispatch.cpp "void KillPipelineChildren" spi_kill_children)
host_kernel_function(shell_pipeline_interrupt shell/shell_dispatch.cpp "bool DrainPipeToBufferOrConsole" spi_drain)
host_kernel_function(shell_pipeline_interrupt shell/shell_dispatch.cpp "void WaitForPipelineChildren" spi_wait)
host_kernel_function(shell_pipeline_interrupt shell/shell_dispatch.cpp "void ExecuteMultiAbiPipeline" spi_execute)
host_kernel_function(shell_pipeline_interrupt shell/shell_extra.cpp "void CmdScript" spi_cmd_script)

# n-audit-screen: the whole shipped framebuffer.cpp over exact-size surfaces
# (framebuffer_surface_fixture.h), with the shipped DesktopCompose and image
# guard prompt on top (desktop_compose_fixture.h).
if(NOT MSVC AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
    foreach(_nas framebuffer_damage_bounds desktop_compose_screen guard_prompt_race)
        add_host_test(${_nas})
        target_include_directories(test_${_nas} BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
        target_compile_definitions(test_${_nas} PRIVATE DUETOS_HOST_TEST=1 DUETOS_HOST_SIMD_ROWS=1)
        target_link_libraries(test_${_nas} PRIVATE Threads::Threads)
        target_sources(test_${_nas} PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/blend_rows.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/render_stats.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/font8x8.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf_raster.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/glyph_cache.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/probe_fire_stub_lg.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/kernel_simd_host.cpp"
            "${_c_simd_obj}")
    endforeach()
    foreach(_nas desktop_compose_screen guard_prompt_race)
        target_sources(test_${_nas} PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/security/guard_prompt_screen.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/desktop_compose_theme.cpp")
    endforeach()
    target_sources(test_guard_prompt_race PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/cursor.cpp")
    target_include_directories(test_guard_prompt_race PRIVATE "${CMAKE_CURRENT_BINARY_DIR}") # the .inc files below
    host_kernel_function(desktop_compose_screen drivers/video/widget.cpp "void DesktopCompose" dcf_desktop_compose)
    host_kernel_function(desktop_compose_screen drivers/video/widget.cpp "void SetDisplayMode" dcf_set_display_mode)
    host_kernel_function(desktop_compose_screen drivers/video/widget.cpp "bool DesktopOwnsScreen" dcf_desktop_owns_screen)
    host_kernel_function(desktop_compose_screen security/login.cpp "void GuiRepaint" dcf_gui_repaint)
    host_kernel_function(desktop_compose_screen security/secure_attention.cpp "void SecureScreenPaintComposed" dcf_secure_paint)
    fuvm_extract_span(desktop_compose_screen drivers/input/ps2mouse.cpp "constexpr u64 kRingSize = 32;" "constinit CaptureButtons g_capture_buttons[2] = {};" dcf_mouse_ring)
    host_kernel_function(desktop_compose_screen drivers/input/ps2mouse.cpp "bool CaptureLetsThroughLocked" dcf_mouse_capture)
    host_kernel_function(desktop_compose_screen drivers/input/ps2mouse.cpp "bool PushPacketLocked" dcf_mouse_push)
    host_kernel_function(desktop_compose_screen drivers/input/ps2mouse.cpp "void PointerCaptureBegin" dcf_mouse_capture_begin)
    host_kernel_function(desktop_compose_screen drivers/input/ps2mouse.cpp "void PointerCaptureEnd" dcf_mouse_capture_end)
    host_kernel_function(desktop_compose_screen drivers/input/ps2mouse.cpp "void MouseInjectPacket" dcf_mouse_inject)
    host_kernel_function(desktop_compose_screen drivers/input/ps2mouse.cpp "bool Ps2MouseTryReadPacket" dcf_mouse_try_read)
    host_kernel_function(desktop_compose_screen drivers/gpu/svga2.cpp "bool Svga2Poll" dcf_svga2_poll)
    host_kernel_function(desktop_compose_screen drivers/gpu/svga2.cpp "bool Svga2SetEnabled" dcf_svga2_set_enabled)
    host_kernel_function(desktop_compose_screen security/guard.cpp "const char* KindName" dcf_kind_name)
    host_kernel_function(desktop_compose_screen security/guard.cpp "const char* VerdictName" dcf_verdict_name)
    host_kernel_function(desktop_compose_screen security/guard.cpp "const char* FindingName" dcf_finding_name)
    host_kernel_function(desktop_compose_screen security/guard.cpp "void ShowPromptDecision" dcf_show_prompt_decision)
    host_kernel_function(desktop_compose_screen security/guard.cpp "void FlushPromptInput" dcf_flush_prompt_input)
    host_kernel_function(desktop_compose_screen security/guard.cpp "PromptChoice PromptUser" dcf_prompt_user)
    host_kernel_function(desktop_compose_screen security/guard.cpp "bool GuardPromptActive" dcf_prompt_active)
    host_kernel_function(desktop_compose_screen security/guard.cpp "void GuardPromptHoldOffRaise" dcf_hold_off_raise)
    host_kernel_function(desktop_compose_screen security/guard.cpp "bool GuardPromptHoldOffBegin" dcf_hold_off_begin)
    host_kernel_function(desktop_compose_screen security/guard.cpp "void GuardPromptHoldOffEnd" dcf_hold_off_end)
endif()

# n-audit-screen: test_guard_prompt_gp, continued (fuvm_extract_span is defined
# after its own block).
if(NOT MSVC)
    # What a timer tick charges to the program: OnApTimerTick and OnTimerTick.
    fuvm_extract_span(guard_prompt_gp sched/sched.cpp "// IRQ context. The interrupted task consumes it only after its" "                SetNeedResched();\n            }\n        }" gp_ap_tick_charge)
    fuvm_extract_span(guard_prompt_gp sched/sched.cpp "::duetos::diag::EventTrace(::duetos::diag::kEventIrq, 32," "            SetNeedResched();\n        }\n    }" gp_bsp_tick_charge)
    host_kernel_function(guard_prompt_gp sched/sched.cpp "static inline bool TaskWaitsForUser" gp_task_waits)
    fuvm_extract_span(guard_prompt_gp sched/sched.cpp "ScopedPromptWait::ScopedPromptWait()" "depth - 1, __ATOMIC_RELAXED);\n}" gp_prompt_wait)
endif()

# n-audit-screen: the image guard's prompt takes the PS/2 keys from the keyboard
# reader. The shipped ring with both consumers, also on two threads.
add_host_test(ps2_prompt_capture)
target_link_libraries(test_ps2_prompt_capture PRIVATE Threads::Threads)
if(NOT MSVC)
    target_compile_options(test_ps2_prompt_capture PRIVATE -Wno-unused-const-variable -Wno-unused-variable -Wno-unused-function)
endif()
fuvm_extract_span(ps2_prompt_capture drivers/input/ps2kbd.cpp "constexpr u8 kScanExtendedPrefix = 0xE0;" "constexpr u8 kScanCapsLock = 0x3A;" ppc_scan_consts_a)
fuvm_extract_span(ps2_prompt_capture drivers/input/ps2kbd.cpp "constexpr u8 kScanLCtrl = 0x1D;" "constexpr u8 kScanExtMetaRight = 0x5C;" ppc_scan_consts_b)
fuvm_extract_span(ps2_prompt_capture drivers/input/ps2kbd.cpp "constexpr u64 kRingSize = 64;" "constinit u64 g_ring_tail = 0; // read cursor (task)" ppc_scan_ring)
fuvm_extract_span(ps2_prompt_capture drivers/input/ps2kbd.cpp "constinit sync::SpinLock g_ring_pop_lock{};" "    return !g_ring_captured && __atomic_load_n(&g_ring_head, __ATOMIC_ACQUIRE) != g_ring_tail;\n}" ppc_ring_pop)
fuvm_extract_span(ps2_prompt_capture drivers/input/ps2kbd.cpp "// g_held_keys under its lock." "    return g_held_keys.ReleaseAny();\n}" ppc_held)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "void WakeReader" ppc_wake_reader)
fuvm_extract_span(ps2_prompt_capture drivers/input/ps2kbd.cpp "constexpr u64 kInjectRingSize = 32;" "    ++g_inject_tail;\n    return true;\n}" ppc_inject_ring)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "u8 Ps2KeyboardRead" ppc_ps2_read)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "char DecodeAtPrompt" ppc_decode_at_prompt)
fuvm_extract_span(ps2_prompt_capture drivers/input/ps2kbd.cpp "void LetGoForReader(const ScanCode& sc)\n{" "    KeyboardInjectEvent(ev);\n}" ppc_let_go)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "char Ps2KeyboardTryReadChar" ppc_try_read_char)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "bool Ps2KeyboardRawPending" ppc_raw_pending)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "void Ps2KeyboardCaptureBegin" ppc_capture_begin)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "void Ps2KeyboardCaptureEnd" ppc_capture_end)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "u8 CurrentModifiers" ppc_current_modifiers)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "u8 DeleteModifiers" ppc_delete_modifiers)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "u16 TranslateExtendedScan" ppc_translate_ext)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "u16 TranslateFKey" ppc_translate_fkey)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "u8 TryReadScanCode" ppc_try_read_scan)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "KeyEvent ReadKeyRings" ppc_read_key_rings)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "KeyEvent Ps2KeyboardReadEvent" ppc_read_event)
host_kernel_function(ps2_prompt_capture drivers/input/ps2kbd.cpp "void KeyboardInjectEvent" ppc_inject_event)

# m-overlays: the overlay that is drawn on top gets the keys and the clicks, and nothing below sees the pointer.
# A span or function the tree does not have yet extracts as an empty fragment, so each fixture builds and the missing
# behaviour fails at run time.
function(host_kernel_span_optional target source begin_marker end_marker output)
    set(path "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${source}")
    file(READ "${path}" contents)
    string(FIND "${contents}" "${begin_marker}" start)
    if(start LESS 0)
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${path}")
        file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${output}.inc" CONTENT "\n")
        target_include_directories(test_${target} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    else()
        fuvm_extract_span(${target} ${source} "${begin_marker}" "${end_marker}" ${output})
    endif()
endfunction()
# The mouse reader's state and whole loop body and the keyboard reader's overlay branches (verbatim spans of
# kernel/core/boot_tasks.cpp), the start-menu toggle and the overlay closer, over stand-in surfaces that record who
# got what: a table of every surface times every input, made from the kernel's own list
# (drivers/video/overlay_surfaces.h). The spans that name the rule are optional, so the fixture also builds against
# a tree without it, and fails there at run time.
add_host_test(overlay_input_order)
# The readers are kernel code, which is not built with these.
target_compile_options(test_overlay_input_order PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/drivers/video/overlay_order.cpp")
    target_sources(test_overlay_input_order
        PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/drivers/video/overlay_order.cpp")
endif()
fuvm_extract_span(overlay_input_order core/boot_tasks.cpp
    "inline constexpr duetos::u32 kMenuCtxTaskbarTab" "kMenuActionCycleTheme = 77u;" oio_menu_ids)
fuvm_extract_span(overlay_input_order core/boot_tasks.cpp
    "    struct DragState\n" "    static PendingMousePacket pending" oio_reader_state)
host_kernel_span_optional(overlay_input_order core/boot_tasks.cpp
    "            continue;\n        }\n\n        // Apply primary/secondary button swap if enabled."
    "        line_arbiter.desktop.Deliver(p.source, buttons_eff);"
    oio_reader_buttons)
fuvm_extract_span(overlay_input_order core/boot_tasks.cpp
    "        // In TTY mode the cursor is hidden and windows aren't"
    "            ExecuteTopStripAction(top_strip_mouse_action);\n        }"
    oio_reader_body)
# UX2-2: the tail of DesktopCompose, for where the on-screen keyboard is painted while a dialog is up.
host_kernel_span_optional(overlay_input_order drivers/video/widget.cpp
    "    const bool osk_over_scrim" "    DialogComposeBox();" oio_compose_tail)
# The keyboard reader, from the drag-and-drop branch to the app chords, and the on-screen keyboard chord (UX-2).
host_kernel_span_optional(overlay_input_order core/boot_tasks.cpp
    "        using duetos::drivers::video::OverlaySurface;\n        const OverlaySurface keys" "            continue;\n        }"
    oio_key_owner)
fuvm_extract_span(overlay_input_order core/boot_tasks.cpp
    "        // DnD active: Esc cancels the drag, every other"
    "        // Ctrl+C / Ctrl+X / Ctrl+V in the Files disk view"
    oio_key_chain)
fuvm_extract_span(overlay_input_order core/boot_tasks.cpp
    "        if (ctrl && alt && !shift && !meta && (ev.code == 'o' || ev.code == 'O'))"
    "            continue;\n        }"
    oio_osk_chord)
fuvm_extract_span(overlay_input_order core/boot_tasks.cpp
    "\n        if (meta && !alt && !ctrl && (ev.code == '`' || ev.code == '~'))"
    "quake-shell toggle\\n\");\n            continue;\n        }"
    oio_quake_hotkey)
# Both edges of a key (sv4-1): the reader's release branch and the messages for the active window's program.
fuvm_extract_span(overlay_input_order core/boot_tasks.cpp
    "        if (ev.is_release && ev.code != kKeyNone)\n        {\n            last_release_code = ev.code;"
    "        // Software auto-repeat suppression" oio_key_release)
fuvm_extract_span(overlay_input_order core/boot_tasks.cpp
    "        // PE-routed keystrokes. When the active window belongs"
    "        // App-routed keystrokes. When the active window is an" oio_key_to_window)
fuvm_extract_span(overlay_input_order core/boot_tasks.cpp
    "        if (!ctrl && !alt && ev.code == kKeyF1)" "            continue;\n        }" oio_f1)
host_kernel_function_optional(overlay_input_order core/boot_tasks.cpp "void PostKeyUpLocked" oio_key_up)
host_kernel_function_optional(overlay_input_order core/boot_tasks.cpp "void LetGoWindowKeysLocked" oio_keys_let_go)
host_kernel_function(overlay_input_order drivers/video/widget.cpp "void SetDisplayMode" oio_set_display_mode)
# The top strip's drop-down is open only while it is on the screen (rv4-1): the strip's own predicate and press.
host_kernel_function(overlay_input_order drivers/video/top_strip.cpp "TopStripLayout CurrentTopLayout" oio_strip_layout)
host_kernel_function(overlay_input_order drivers/video/top_strip.cpp "bool TopStripIsMenuOpen" oio_strip_is_open)
host_kernel_function(overlay_input_order drivers/video/top_strip.cpp "void TopStripCloseMenu" oio_strip_close)
host_kernel_function(overlay_input_order drivers/video/top_strip.cpp "bool TopStripHandleClick" oio_strip_click)
host_kernel_function_optional(overlay_input_order core/boot_tasks.cpp "bool CloseFlyoutsExceptLocked" oio_close_flyouts)
host_kernel_function(overlay_input_order core/boot_tasks.cpp "void CloseOverlaysForQuickLauncher" oio_close_overlays)
host_kernel_function_optional(overlay_input_order core/boot_tasks.cpp "void QuakeShellToggleExclusive" oio_quake_toggle_exclusive)
host_kernel_function(overlay_input_order core/boot_tasks.cpp "void StartMenuToggleLocked" oio_start_menu_toggle)
# The modal dialog is the top of that order and belongs to the session that opened it: the gate and the desktop
# handover end it (rest-1, kernel-core-1). The dialog's own state machine, the gate and the scrub table, verbatim.
fuvm_extract_span(overlay_input_order drivers/video/dialog.cpp
    "enum class DialogKind : u8"
    "    return g_pending.pending || g_pending.firing;\n}"
    oio_dialog_state)
host_kernel_function(overlay_input_order drivers/video/dialog.cpp "void Resolve" oio_dialog_resolve)
host_kernel_function(overlay_input_order drivers/video/dialog.cpp "bool InputBoxOpen" oio_dialog_input_box_open)
host_kernel_function(overlay_input_order drivers/video/dialog.cpp "bool MessageBoxOpen" oio_dialog_message_box_open)
host_kernel_function(overlay_input_order drivers/video/dialog.cpp "bool DialogIsActive" oio_dialog_is_active)
host_kernel_function(overlay_input_order drivers/video/dialog.cpp "bool DialogDrainResolved" oio_dialog_drain)
host_kernel_function(overlay_input_order drivers/video/dialog.cpp "bool DialogFeedKey" oio_dialog_feed_key)
host_kernel_function(overlay_input_order drivers/video/dialog.cpp "bool DialogFeedChar" oio_dialog_feed_char)
host_kernel_function(overlay_input_order drivers/video/dialog.cpp "bool DialogOnPress" oio_dialog_on_press)
host_kernel_function_optional(overlay_input_order drivers/video/dialog.cpp "bool DialogContains" oio_dialog_contains)
host_kernel_function_optional(overlay_input_order drivers/video/dialog.cpp "void DialogCancelForSessionChange" oio_dialog_cancel_for_session_change)
host_kernel_function(overlay_input_order core/boot_tasks.cpp "void ShellOverlaysCloseForGate" oio_overlays_close_for_gate)
host_kernel_function(overlay_input_order security/login.cpp "void LoginActiveStore" oio_login_active_store)
host_kernel_function(overlay_input_order security/login.cpp "void ClearField" oio_login_clear_field)
host_kernel_function(overlay_input_order security/login.cpp "void LoginStart" oio_login_start)
fuvm_extract_span(overlay_input_order security/login.cpp "struct DesktopScrubHook\n{" "\n};" oio_scrub_hook_struct)
fuvm_extract_span(overlay_input_order security/login.cpp "constexpr DesktopScrubHook kDesktopScrubHooks[] = {" "\n};" oio_scrub_hook_table)
host_kernel_function(overlay_input_order security/login.cpp "void ScrubDesktopAppState" oio_scrub_app_state)
# UX-3: the gate's admission itself, for "the same account comes back after a keyboard lock" (a new session).
host_kernel_function(overlay_input_order security/login.cpp "void HandDesktopTo" oio_hand_desktop)
host_kernel_function_optional(overlay_input_order drivers/video/dialog.cpp "void DialogOpenerCameBack" oio_dialog_opener_came_back)
# video-ui-4: TrackPopupMenu aligns against the popup's real size (menu_layout.h), not a private copy of the old
# 22 px rows. The syscall's own alignment lines over the real layout helpers.
add_host_test(track_popup_align)
fuvm_extract_span(track_popup_align subsystems/win32/window_syscall.cpp
    "constexpr u32 kTpFlagCenterAlign = 0x0004;" "constexpr u32 kTpFlagBottomAlign = 0x0020;" tpa_flags)
host_kernel_span_optional(track_popup_align subsystems/win32/window_syscall.cpp
    "constexpr u32 kMenuWidth = 240;" "constexpr u32 kMenuVPadding = 4;" tpa_private_geometry)
fuvm_extract_span(track_popup_align subsystems/win32/window_syscall.cpp
    "    const u32 menu_h =" "        ay -= static_cast<i64>(menu_h);" tpa_align)
# video-ui-7: one TAB survives the syscall's label sanitiser, so "Copy\tCtrl+C" reaches the shortcut column.
fuvm_extract_span(track_popup_align subsystems/win32/window_syscall.cpp
    "\n        for (u32 c = 0" "        g_tp_labels[i][kTpLabelMax] = '\\0';" tpa_label_sanitise)
# sv2-3: a program may not take the kernel console down with a popup; the syscall's own opening lines.
fuvm_extract_span(track_popup_align subsystems/win32/window_syscall.cpp
    "    else if (ay > max_ay)" "    CompositorUnlock();" tpa_open)
# The sign-in gate covers the desktop on the themes whose wallpaper does not fill the frame.
add_host_test(login_gate_opaque)
fuvm_extract_span(login_gate_opaque security/login.cpp
    "    FramebufferBeginCompose();\n\n    // 1. Backdrop" "    WallpaperPaint(ThemeCurrent().desktop_bg);" lgo_backdrop)
# The gate in text mode hides the session's console and is painted itself; the console belongs to the session. The
# gate's own code over the real console.
add_host_test(login_text_mode_gate)
target_compile_definitions(test_login_text_mode_gate PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(test_login_text_mode_gate PRIVATE -Wno-unused-function)
target_sources(
    test_login_text_mode_gate
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_capture.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
)
target_link_libraries(test_login_text_mode_gate PRIVATE Threads::Threads)
fuvm_extract_span(login_text_mode_gate security/login.cpp "struct State\n{" "\n};" ltm_state)
host_kernel_function(login_text_mode_gate security/login.cpp "void LoginActiveStore" ltm_active_store)
host_kernel_function(login_text_mode_gate security/login.cpp "void ClearField" ltm_clear_field)
host_kernel_function(login_text_mode_gate security/login.cpp "void ScrubText" ltm_scrub_text)
fuvm_extract_span(login_text_mode_gate security/login.cpp
    "void ScrubConsoleOtp()\n{" "// GUI login UI" ltm_console_to_text_form)
host_kernel_function(login_text_mode_gate security/login.cpp "bool GuiTrySubmit" ltm_gui_try_submit)
host_kernel_function(login_text_mode_gate security/login.cpp "bool GuiFeedKey" ltm_gui_feed_key)
host_kernel_function(login_text_mode_gate security/login.cpp "void LoginStart" ltm_login_start)
host_kernel_function(login_text_mode_gate security/login.cpp "void LoginRepaint" ltm_login_repaint)
host_kernel_function(login_text_mode_gate security/login.cpp "bool FeedKeyImpl" ltm_feed_key)
host_kernel_function(login_text_mode_gate security/login.cpp "LoginMode GateModeForDisplay" ltm_gate_mode)
host_kernel_function(login_text_mode_gate security/login.cpp "void ReopenGateIn" ltm_reopen_in)
host_kernel_function(login_text_mode_gate security/login.cpp "void LoginLock" ltm_login_lock)
host_kernel_function(login_text_mode_gate security/login.cpp "void LoginReopenGate" ltm_reopen)
# What is on the screen in text mode, from the kernel's own console and its branch of DesktopCompose: the elevation
# prompt and the Ctrl+Alt+Del notice before anyone has to answer them.
add_host_test(text_mode_console)
target_compile_definitions(test_text_mode_console PRIVATE DUETOS_HOST_TEST=1)
target_compile_options(test_text_mode_console PRIVATE -Wno-unused-function)
target_sources(
    test_text_mode_console
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_capture.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/console_mux.cpp"
)
target_link_libraries(test_text_mode_console PRIVATE Threads::Threads)
host_kernel_function(text_mode_console drivers/video/widget.cpp "void SetDisplayMode" tmc_set_display_mode)
fuvm_extract_span(text_mode_console drivers/video/widget.cpp
    "    if (g_display_mode == DisplayMode::Tty)" "        return;\n    }" tmc_compose)
host_kernel_function_optional(text_mode_console security/secure_attention.cpp "void TextConsolePaint" tmc_text_paint)
fuvm_extract_span(text_mode_console security/secure_attention.cpp
    "    // take over. Say so, and run a waiting request's prompt right here.\n"
    "        return SakResult::Returned;\n    }" tmc_sak_notice)
host_kernel_function(text_mode_console security/broker.cpp "bool PromptYieldsToGate" tmc_yields_to_gate)
host_kernel_function(text_mode_console security/broker.cpp "bool DefaultPromptCli" tmc_prompt_cli)
fuvm_extract_span(text_mode_console security/broker.cpp "enum class PromptResult : u8" "};" tmc_prompt_result)
fuvm_extract_span(text_mode_console security/broker.cpp "enum class PromptRequest : u8" "return PromptRequest::Ended;\n}" tmc_prompt_request)
host_kernel_function(text_mode_console security/broker.cpp "PromptResult RunPrompt" tmc_run_prompt)
host_kernel_function(text_mode_console shell/shell_core.cpp "void CmdConsole" tmc_cmd_console)
host_kernel_function(text_mode_console drivers/video/theme.cpp "void ThemeApplyToAll" tmc_theme_apply)
# UX2-3: the flat toast's text is drawn in an ink that reads on the toast's own fill (white on High Contrast's
# yellow measured 1.07:1; m-display ux-1). KindPanelRgb and the lines of NotifyRedraw that bind fill, border and ink.
add_host_test(notify_toast_ink)
target_compile_definitions(test_notify_toast_ink PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(notify_toast_ink drivers/video/notify.cpp "u32 KindPanelRgb" nti_kind_panel)
fuvm_extract_span(notify_toast_ink drivers/video/notify.cpp
    "        const u32 panel_rgb = KindPanelRgb(" "        Compose compose_ctx{};" nti_flat_bind)
# sv2-5, sv3-2: the history ring, and the mute a dialog ended by a session change puts on its Cancel callback.
fuvm_extract_span(notify_toast_ink drivers/video/notify.cpp
    "struct HistorySlot\n{" "        ++g_history_count;\n    return true;\n}" nti_history)
host_kernel_function(notify_toast_ink drivers/video/notify.cpp "void NotifyMuteTask" nti_mute)
host_kernel_function(notify_toast_ink drivers/video/notify.cpp "void NotifyShowKindFor" nti_show)
# rv2-wget: a stalled, broken or short-closed wget download is not saved (both body loops, lifted).
add_host_test(shell_wget_transfer)
target_compile_definitions(test_shell_wget_transfer PRIVATE DUETOS_HOST_TEST=1)
fuvm_extract_span(shell_wget_transfer shell/shell_wget.cpp "bool StrCaseEqN(const char* a" "// Resolve `host` via the kernel DNS path." wget_xfer_url)
fuvm_extract_span(shell_wget_transfer shell/shell_wget.cpp "void AppendString" "    return code;\n}" wget_xfer_http_helpers)
host_kernel_function(shell_wget_transfer shell/shell_wget.cpp "void MkdirParents" wget_xfer_mkdir)
fuvm_extract_span(shell_wget_transfer shell/shell_wget.cpp "void WriteLocation(" "    ShellSetExit(0);\n}" wget_xfer_finish)
host_kernel_function(shell_wget_transfer shell/shell_wget.cpp "void DoHttpsFetch" wget_xfer_https)
host_kernel_function(shell_wget_transfer shell/shell_wget.cpp "void CmdWget" wget_xfer_cmd)

# ShellStopRequested asks the chain's stop hook, so every test linking
# shell_interrupt.cpp links the chain table too.
foreach(interrupt_test shell_local_interrupt serial_input_interrupt shell_pipeline_interrupt w3s_e2_shell)
    target_sources(test_${interrupt_test} PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_depth.cpp")
endforeach()
# g-win-answers: a Windows call does its job or fails; none reports success and
# leaves the caller's buffer unwritten.
add_test(NAME win32_thunk_answers_contract COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-win32-thunk-answers-contract.py")
add_host_test(gwa_qpc_sleep)
host_kernel_function(gwa_qpc_sleep syscall/time_syscall.cpp "void DoNowNs" gwa_do_now_ns)
host_kernel_function(gwa_qpc_sleep syscall/time_syscall.cpp "void DoPerfCounter" gwa_do_perf_counter)
if(NOT MSVC)
    foreach(_gwa env_expand kernel32_ansi module_name advapi32_answers msvcrt_names dwm_attributes)
        add_executable(test_gwa_${_gwa} test_gwa_${_gwa}.c)
        target_compile_options(test_gwa_${_gwa} PRIVATE ${_dp_win32_c_flags})
        add_test(NAME gwa_${_gwa} COMMAND test_gwa_${_gwa})
    endforeach()
    target_link_libraries(test_gwa_msvcrt_names PRIVATE m)
    host_kernel_function(gwa_module_name ../userland/libs/kernel32_32/kernel32_32.c "static DWORD k32_module_path" gwa_module_path32)
endif()
# b1-launch-time: launch phase clock (proc/launch_timing.h).
add_host_test(launch_timing)
# b1-launch-time: which built-in DLLs a launch maps (proc/dll_preload_policy.h).
add_host_test(dll_preload_policy)
target_sources(test_dll_preload_policy PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/loader/apiset_static.cpp")
host_kernel_function(dll_preload_policy loader/pe_loader.cpp "u64 FindPreloadedDllBaseForDelayHmod" dll_preload_policy_delay_hmod)
# b1-launch-time: a dependency named by its API set, against the real contract table.
target_sources(test_runtime_dll_lifecycle PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/loader/apiset_static.cpp")
# b1-launch-time: export lookups use the header shape kept by PeParseExports.
add_host_test(pe_exports_shape)
target_sources(test_pe_exports_shape PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/loader/pe_exports.cpp")
# b1-launch-time: a launched image is hashed once. Uses GNU assembler syntax to
# stand in for the linker script's .rodata bounds.
if(NOT MSVC)
    add_host_test(loader_single_hash)
    target_sources(
        test_loader_single_hash
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/loader/builtin_image.cpp"
    )
    target_compile_options(test_loader_single_hash PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow)
    host_kernel_function(loader_single_hash loader/pe_loader.cpp "bool MapSectionsStream" loader_single_hash_map)
    host_kernel_function(loader_single_hash loader/pe_loader.cpp "bool MapStreamThenAdmit" loader_single_hash_admit)
endif()
# b1-launch-time: a crash in a boot log fails every tool that reads boot logs.
find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_test(NAME boot_log_crash_filter_contract
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-boot-log-crash-filter-contract.py")
# b1-launch-time: side-by-side DLL lookup and file cache, the real loader/sxs_dll.cpp.
add_host_test(sxs_dll)
target_sources(test_sxs_dll PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/loader/sxs_dll.cpp")
host_kernel_function(sxs_dll syscall/syscall.cpp "void DiscardStagedDlls" sxs_dll_discard_staged)
host_kernel_function(sxs_dll syscall/syscall.cpp "u64 StageBuiltinDll" sxs_dll_stage_builtin)

# A zeroed spinlock has no owner: CPU 0 must not mistake another CPU's first acquisition for its own.
add_host_test(spinlock_unowned_init)
target_link_libraries(test_spinlock_unowned_init PRIVATE Threads::Threads)
host_kernel_function(spinlock_unowned_init sync/spinlock.cpp "inline bool LockIsHeld" sui_held)
host_kernel_function(spinlock_unowned_init sync/spinlock.cpp "inline bool HeldBySelf" sui_held_by_self)
host_kernel_function(spinlock_unowned_init sync/spinlock.cpp "IrqFlags SpinLockAcquire" sui_acquire)
host_kernel_function(spinlock_unowned_init sync/spinlock.cpp "void SpinLockRelease" sui_release)
host_kernel_function(spinlock_unowned_init sync/spinlock.cpp "core::Result<IrqFlags> TryAcquireImpl" sui_try_impl)
host_kernel_function(spinlock_unowned_init sync/spinlock.cpp "core::Result<IrqFlags> SpinLockTryAcquire" sui_try)

# Its rmdir test runs a second CPU on a thread.
target_link_libraries(test_linux_cgroup_rt_wave22 PRIVATE Threads::Threads)
# A native or Win32 spawn keeps the child in its creator's cgroup (the shared last step of the spawn paths).
host_kernel_function(linux_cgroup_rt_wave22 proc/spawn.cpp "bool SpawnCallerCgroupAllowsChild" lcr_spawn_allows)
host_kernel_function(linux_cgroup_rt_wave22 proc/spawn.cpp "sched::TaskCreateResult SpawnPublishPrimaryTask" lcr_spawn_publish)

# The SYS_READ and SYS_STAT cases, compiled verbatim: /proc diagnostic nodes need kCapDiag, paths are escaped in the log.
add_host_test(native_fs_path_syscalls)
target_compile_definitions(test_native_fs_path_syscalls PRIVATE DUETOS_HOST_TEST=1)
fuvm_extract_case(native_fs_path_syscalls SYS_READ nfp_sys_read)
fuvm_extract_case(native_fs_path_syscalls SYS_STAT nfp_sys_stat)

# ElfAdmit, lifted: what can refuse an ELF before execve gives up the caller's image.
add_host_test(elf_admission)
target_compile_definitions(test_elf_admission PRIVATE DUETOS_HOST_TEST=1)
fuvm_extract_span(elf_admission loader/elf_loader.cpp "constexpr u64 kMaxSegmentSpanBytes = " "constexpr u64 kMaxStackPages = 512;" ead_limits)
fuvm_extract_span(elf_admission loader/elf_loader.cpp "struct MinVaddrCtx" "// Format and W^X for one image" ead_layout)
host_kernel_function(elf_admission loader/elf_loader.cpp "ElfAdmitStatus AdmitImageFormat" ead_admit_image_format)
host_kernel_function(elf_admission loader/elf_loader.cpp "ElfAdmitStatus ElfAdmit" ead_elf_admit)
# Both execve paths ask ElfAdmit before they tear the caller's image down.
add_test(NAME execve_admission_order_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-execve-admission-order-contract.py")

# tidy-3: a program's or a DLL's name cannot forge a field or a line of the launch log.
add_host_test(launch_log_names)
fuvm_extract_span(launch_log_names proc/spawn.cpp "struct PendingLaunch" "\n};" lln_pending_launch)
fuvm_extract_span(launch_log_names proc/spawn.cpp "struct LaunchLine" "\n};" lln_launch_line)
host_kernel_function(launch_log_names proc/spawn.cpp "void ReportFirstRing3Entry" lln_first_entry)
host_kernel_function(launch_log_names proc/spawn.cpp "void ReportLaunchSlots" lln_slots)

# Lane b1-power-audio: power snapshot cache, power events, chipset watchdog.
add_host_test(power_snapshot_cache)
target_compile_definitions(test_power_snapshot_cache PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_power_snapshot_cache PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/drivers/power/power.cpp")
target_link_libraries(test_power_snapshot_cache PRIVATE Threads::Threads)
add_host_test(power_event_actions)
target_compile_definitions(test_power_event_actions PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_hda_audible_path
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_hdmi.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/audio/hda_pcm.cpp"
)
target_link_libraries(test_hda_audible_path PRIVATE Threads::Threads)
add_host_test(chipset_watchdog)
target_compile_definitions(test_chipset_watchdog PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "bool FindHardware" cw_find_hardware)
fuvm_extract_span(chipset_watchdog drivers/watchdog/watchdog.cpp "enum State : u32" "};" cw_state_enum)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "void ReloadNote" cw_reload_note)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "u64 ReadMaxReloadGapMs" cw_read_gap)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "void WatchdogPanicDone" cw_panic_done)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "bool WatchdogResetsAfterPanic" cw_resets_after)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "void WatchdogTick" cw_tick)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "bool Arm" cw_arm)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "power::SuspendVerdict SuspendPrepare" cw_suspend_prepare)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "void SuspendResume" cw_suspend_resume)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "void WatchdogInit" cw_init)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "void WatchdogPet" cw_pet)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "void WatchdogDisarm" cw_disarm)
host_kernel_function(chipset_watchdog drivers/watchdog/watchdog.cpp "void WatchdogPause" cw_pause)
# The endings of a panic outside core::Panic, and the key that its screen asks for.
if(NOT MSVC) # privileged instructions are caught with POSIX signals
    add_host_test(panic_endings)
    target_link_libraries(test_panic_endings PRIVATE Threads::Threads)
    host_kernel_function(panic_endings arch/x86_64/traps.cpp "bool PanicInProgress" pe_in_progress)
    host_kernel_function(panic_endings arch/x86_64/traps.cpp "bool PanicInProgressMark" pe_mark)
    host_kernel_function(panic_endings arch/x86_64/traps.cpp "bool PanicOwnedByThisCpu" pe_owned)
    host_kernel_function(panic_endings arch/x86_64/traps.cpp "void HaltOnRecursiveFault" pe_recursive_fault)
    fuvm_extract_span(panic_endings arch/x86_64/traps.cpp
        "if (frame->vector == 8)" "// Kernel-stack guard-page hit." pe_double_fault)
    fuvm_extract_span(panic_endings arch/x86_64/traps.cpp
        "const bool kmode = (frame->cs & 3) == 0;" "// DIAG: capture the interrupted kernel-mode RIP" pe_wild_rip)
    fuvm_extract_span(panic_endings arch/x86_64/traps.cpp
        "// Cross-CPU panic broadcast (or any unclaimed NMI)." "// #DF (Double Fault, vector 8)." pe_nmi_halt)
    fuvm_extract_span(panic_endings drivers/watchdog/watchdog.cpp "enum State : u32" "};" pe_state_enum)
    host_kernel_function(panic_endings drivers/watchdog/watchdog.cpp "void WatchdogPanicDone" pe_panic_done)
    host_kernel_function(panic_endings diag/panic_wait.cpp "void PanicWaitForDebugger" pe_wait)
endif()
add_host_test(panic_screen_key)
host_kernel_function(panic_screen_key diag/bsod.cpp "bool Read8042Byte" psk_read_byte)
host_kernel_function(panic_screen_key diag/bsod.cpp "[[noreturn]] void WaitForKeyAndReset" psk_wait)
host_kernel_function(panic_screen_key diag/bsod.cpp "void BsodWaitForKey" psk_wait_for_key)
host_kernel_function(panic_screen_key diag/bsod.cpp "const char* FooterText" psk_footer)
add_host_test(lid_lock)
host_kernel_function(lid_lock env/power_actions.cpp "bool LockForLid" ll_lock_for_lid)
add_host_test(tpm_after_shutdown)
target_compile_definitions(test_tpm_after_shutdown PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function(tpm_after_shutdown drivers/tpm/tpm.cpp "Result<u32> Transact" tas_transact)
host_kernel_function(tpm_after_shutdown drivers/tpm/tpm.cpp "void TpmShutdownThread" tas_shutdown_thread)
# The TCO's bases from the LPC bridge are believed only when they fit the machine.
add_host_test(watchdog_map_tco)
fuvm_extract_span(watchdog_map_tco drivers/watchdog/watchdog.cpp "constexpr u8 kPciCommand" "// from PMBASE\n" wmt_constants)
host_kernel_function(watchdog_map_tco drivers/watchdog/watchdog.cpp "bool MapTco" wmt_map_tco)
# A power button press is judged by when it happened, not by when it is drained.
add_host_test(power_button_wake)
host_kernel_function(power_button_wake env/power_actions.cpp "void NoteWakePass" pbw_note_wake)
host_kernel_function(power_button_wake env/power_actions.cpp "power::SuspendVerdict SleepBegins" pbw_sleep_begins)
host_kernel_function(power_button_wake env/power_actions.cpp "void SleepEnded" pbw_sleep_ended)
host_kernel_function(power_button_wake env/power_actions.cpp "void PowerButtonPressed" pbw_pressed)
# Sleep hooks registered from several tasks at once all land in the table.
add_host_test(suspend_register_race)
target_link_libraries(test_suspend_register_race PRIVATE Threads::Threads)
fuvm_extract_span(suspend_register_race power/suspend.cpp "constexpr u32 kMaxParticipants" "constinit u32 g_veto_count = 0;\n" srr_tables)
host_kernel_function(suspend_register_race power/suspend.cpp "bool PowerSuspendRegister" srr_register)
if(NOT MSVC)
    add_test(NAME watchdog_smoke_time_limit COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-watchdog-smoke-time-limit.py")
    add_test(NAME acpi_battery_smoke_sampling COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/../../tools/test/test-acpi-battery-smoke-sampling.py")
endif()

# b1-install: the real installer.cpp + boot_slot.cpp over an in-memory disk
# (installer_host_world.h): what is refused before the first write.
foreach(_b1_installer_test installer_no_kernel_refused installer_target_refused)
    add_host_test(${_b1_installer_test})
    target_compile_definitions(test_${_b1_installer_test} PRIVATE DUETOS_HOST_TEST=1)
    target_sources(
        test_${_b1_installer_test}
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/installer.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/fs/boot_slot.cpp"
    )
endforeach()
# b1-install: disk list / confirmation rules and progress / result text (pure headers).
add_host_test(installer_plan)
add_host_test(installer_report_text)
# b1-install: the real formatter on a sparse 500 GB disk (batched FAT writes).
add_host_test(fat32_format_large)
target_compile_definitions(test_fat32_format_large PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
target_sources(
    test_fat32_format_large
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_dir.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_lookup.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_read.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_write.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_create.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/fs/fat32_format.cpp"
)
target_link_libraries(test_fat32_format_large PRIVATE Threads::Threads)
add_test(
    NAME doc_qemu_command_contract
    COMMAND Python3::Interpreter -B
            "${CMAKE_SOURCE_DIR}/../../tools/test/test-doc-qemu-command-contract.py"
)
# b1-install: `mount -t` rows whose mount an install took away.
add_host_test(mount_attach_stale)
target_compile_definitions(test_mount_attach_stale PRIVATE DUETOS_HOST_TEST=1)
# The network attach paths, the only users of two helpers, are compiled out here.
if(NOT MSVC)
    target_compile_options(test_mount_attach_stale PRIVATE -Wno-unused-function)
endif()
target_sources(test_mount_attach_stale PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/shell/shell_netfs_mount.cpp")

# c-msi: msi.dll's portable core against packages generated at build time.
set(_msi_fixture_dir "${CMAKE_CURRENT_BINARY_DIR}/msi_fixture")
add_custom_command(
    OUTPUT "${_msi_fixture_dir}/msi_fixture.h"
    COMMAND Python3::Interpreter -B "${CMAKE_SOURCE_DIR}/../../tools/build/make-msi-fixture.py"
            --header "${_msi_fixture_dir}/msi_fixture.h"
    DEPENDS "${CMAKE_SOURCE_DIR}/../../tools/build/make-msi-fixture.py"
    VERBATIM)
add_custom_target(msi_fixture_header DEPENDS "${_msi_fixture_dir}/msi_fixture.h")
# msi_installer: the engine; msi_binding: msi.c over an in-memory Win32.
foreach(_t msi_installer msi_binding)
    add_host_test(${_t})
    add_dependencies(test_${_t} msi_fixture_header)
    target_include_directories(test_${_t} PRIVATE "${_msi_fixture_dir}")
endforeach()
# msi.c writes for Win32, where DWORD (unsigned long) has 32 bits.
target_compile_options(test_msi_binding PRIVATE $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wno-conversion -Wno-shorten-64-to-32>)
# msiexec's argument handling, its source compiled against stub imports.
add_host_test(msiexec_cmdline)

# Lane b1-win32-gui-basics: the shipping user32.c / comctl32.c against a fake
# kernel (int80_shim.h turns `int $0x80` into a call). Needs a GNU-style
# x86-64 assembler; the DLLs are LLP64 freestanding C, hence -w.
if(NOT MSVC AND CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    foreach(
        _b1
        win32_keystate_denied
        user32_clipboard
        user32_fillrect
        user32_menu_insert
        user32_msgbox
        comctl32_taskdialog
        user32_monitor
        d3d9_swapchain
        ddraw_surface
        gdi32_window_blit
        duet_term_paste
        d3d12_refcount_threads
    )
        add_executable(test_${_b1} test_${_b1}.c)
        set_target_properties(test_${_b1} PROPERTIES C_EXTENSIONS ON)
        target_compile_options(test_${_b1} PRIVATE -w -mno-red-zone)
        if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
            target_compile_options(test_${_b1} PRIVATE -fno-toplevel-reorder)
        endif()
        add_test(NAME ${_b1} COMMAND test_${_b1})
    endforeach()
    # COM methods are called through table slots with the caller's types.
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        target_compile_options(test_d3d9_swapchain PRIVATE -fno-sanitize=function)
        target_compile_options(test_ddraw_surface PRIVATE -fno-sanitize=function)
        target_compile_options(test_w2n_d3d12 PRIVATE -fno-sanitize=function)
        target_compile_options(test_d3d12_refcount_threads PRIVATE -fno-sanitize=function)
    endif()
    find_package(Threads REQUIRED)
    target_link_libraries(test_d3d12_refcount_threads PRIVATE Threads::Threads)
    # After the system headers: only <duet/...> comes from the DuetOS libc.
    target_compile_options(
        test_duet_term_paste
        PRIVATE "SHELL:-idirafter ${CMAKE_SOURCE_DIR}/../../userland/libc/include"
    )
endif()
add_host_test(win32_input_access)
target_compile_definitions(test_win32_input_access PRIVATE DUETOS_HOST_TEST=1)
host_kernel_function_optional(win32_input_access subsystems/win32/window_syscall.cpp "bool CallerMayUseInputLocked" win32_input_access_caller_may)
host_kernel_function(win32_input_access subsystems/win32/window_syscall.cpp "void DoWinGetKeyState" win32_input_access_keystate)
host_kernel_function(win32_input_access subsystems/win32/window_syscall.cpp "void DoWinClipSetText" win32_input_access_clip_set)
host_kernel_function(win32_input_access subsystems/win32/window_syscall.cpp "void DoWinClipGetText" win32_input_access_clip_get)
add_host_test(win32_first_paint)
host_kernel_function(win32_first_paint subsystems/win32/window_syscall.cpp "void DoWinShow" win32_first_paint_show)
add_host_test(clipboard_smoke_gate)
target_include_directories(test_clipboard_smoke_gate BEFORE PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/fake_win" "${CMAKE_SOURCE_DIR}/../../userland/apps")
add_host_test(pe_compat_skip)
host_kernel_function(pe_compat_skip proc/ring3_smoke.cpp "void PeCompatSmokeObserve" pe_compat_skip_observe)

# g-win-draw: the Windows drawing and theme DLLs draw, or say that they do not. Each test compiles the shipping DLL source
# with its int-0x80 helpers replaced by recorders; GNU inline asm keeps them off MSVC, like the w3eg4 loop above.
if(NOT MSVC)
    foreach(_gwd theme_dwm gdiplus gdiplus_load)
        add_executable(test_gwd_${_gwd} test_gwd_${_gwd}.c)
        target_compile_options(
            test_gwd_${_gwd}
            PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-incompatible-pointer-types
                    -Wno-unused-function -Wno-unused-variable -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
                    -Wno-unused-parameter -Wno-missing-field-initializers
        )
        add_test(NAME gwd_${_gwd} COMMAND test_gwd_${_gwd})
    endforeach()
endif()
# BitBlt with a window DC as its source, which gdiplus.dll needs to blend with what the window shows.
add_host_test(gwd_window_read)
host_kernel_function_optional(gwd_window_read subsystems/win32/gdi_objects.cpp "bool ReadWindowDcBlock" gwd_read_window_dc_block)
host_kernel_function(gwd_window_read subsystems/win32/gdi_objects.cpp "void DoGdiBitBltDC" gwd_bitblt_dc)
# Direct2D: d2d1.dll in front of the real kernel renderer, for a window larger than 256 x 256.
if(NOT MSVC)
    add_executable(
        test_gwd_d2d1
        test_gwd_d2d1.c
        gwd_d2d_kernel.cpp
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_syscall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_glyph.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_dwrite.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/vk_depth_rt.cpp"
    )
    target_include_directories(test_gwd_d2d1 PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel")
    target_compile_definitions(test_gwd_d2d1 PRIVATE DUETOS_HOST_TEST=1
                                                     DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")
    target_compile_options(
        test_gwd_d2d1
        PRIVATE
            -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-unused-function -Wno-unused-variable
            -Wno-unused-parameter
            $<$<COMPILE_LANGUAGE:C>:-Wno-incompatible-pointer-types -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast>
    )
    add_test(NAME gwd_d2d1 COMMAND test_gwd_d2d1)
endif()
# version.dll reads the version resource of the file it is asked about: the 64-bit and the i386 DLL.
if(NOT MSVC)
    foreach(_gwd version version_32)
        add_executable(test_gwd_${_gwd} test_gwd_version.c)
        target_compile_options(
            test_gwd_${_gwd}
            PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-shadow -Wno-pedantic -Wno-unused-function
                    -Wno-unused-variable -Wno-unused-parameter -Wno-pointer-to-int-cast -Wno-int-to-pointer-cast
        )
        add_test(NAME gwd_${_gwd} COMMAND test_gwd_${_gwd})
    endforeach()
    target_compile_definitions(test_gwd_version_32 PRIVATE GWD_VERSION_32=1)
endif()
# What a Direct2D shape or a line of text costs, counted in pixels.
add_host_test(gwd_d2d_cost)
target_compile_definitions(test_gwd_d2d_cost PRIVATE DUETOS_HOST_TEST=1)
target_sources(
    test_gwd_d2d_cost
    PRIVATE
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_syscall.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_bridge.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_glyph.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/ttf.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/d2d_dwrite.cpp"
        "${CMAKE_SOURCE_DIR}/../../kernel/subsystems/graphics/vk_depth_rt.cpp"
)
# Kernel pages held for a process and its mapped pages share one budget.
add_host_test(gwd_page_budget)
host_kernel_function(gwd_page_budget mm/address_space.cpp "bool AddressSpaceChargeKernelPages" gwd_charge_kernel_pages)
host_kernel_function(gwd_page_budget mm/address_space.cpp "void AddressSpaceUnchargeKernelPages" gwd_uncharge_kernel_pages)
host_kernel_function(gwd_page_budget mm/address_space.cpp "u64 AddressSpaceFrameBudgetFree" gwd_frame_budget_free)
host_kernel_function(gwd_page_budget mm/address_space.cpp "u64 AddressSpaceNewImageBudget" gwd_new_image_budget)

# b1-high-memory (MEM-02): the second kernel map of RAM above 1 GiB.
add_host_test(mm_high_alias)
target_sources(test_mm_high_alias PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/mm/page.cpp")
target_compile_definitions(test_mm_high_alias PRIVATE DUETOS_HOST_TEST=1)
if(UNIX AND NOT MSVC)
    # MEM-02: high frames go to AllocateUserFrame only.
    host_mm_world(mm_high_frames frame_allocator.cpp kheap.cpp slab.cpp page_ref.cpp)
    # MEM-07: caches give memory back when frames or the heap run out.
    host_mm_world(mm_reclaim frame_allocator.cpp kheap.cpp slab.cpp page_ref.cpp page_cache.cpp reclaim.cpp)
    fuvm_extract_span(mm_reclaim loader/sxs_dll.cpp "constexpr u32 kCacheSlots" "// ---- end of the file cache ----"
        mm_reclaim_cache)
    host_kernel_function(mm_reclaim loader/sxs_dll.cpp "void SxsCacheRelease" mm_reclaim_release)
    host_kernel_function(mm_reclaim loader/sxs_dll.cpp "u64 SxsCacheUnusedBytes" mm_reclaim_unused_bytes)
    host_kernel_function(mm_reclaim loader/sxs_dll.cpp "u64 SxsCacheEvictUnused" mm_reclaim_evict_unused)
endif()

# MEM-07: the last image of a side-by-side DLL gives its cached file bytes back.
target_sources(test_runtime_dll_lifecycle PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/loader/sxs_dll.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/loader/dll_place.cpp")
host_kernel_function(runtime_dll_lifecycle proc/process.cpp "void ProcessReleaseDllImages" dlc_release_images)
# v-cve-win32: a spawn gives back the files of the images it did not register; crash dumps copy the names.
fuvm_extract_span(runtime_dll_lifecycle proc/spawn.cpp "    struct ScopedPreloadArray" "\n    };" dlc_spawn_guard)
fuvm_extract_span(runtime_dll_lifecycle proc/spawn.cpp
    "        for (u64 i = 0; i < preloaded_count; ++i)\n        {\n            if (!ProcessRegisterDllImage"
    "preloaded_guard.handed_over = i + 1;\n        }" dlc_spawn_register)
host_kernel_function(runtime_dll_lifecycle proc/process.cpp "DllImageName DllImageNameCopy" dlc_image_name_copy)
host_kernel_function(runtime_dll_lifecycle proc/process.cpp "bool ProcessTrySnapshotDllImagesForPanic" dlc_snapshot_for_panic)

# MEM-07: the wallpaper shrinker leaves other people's deferred work alone.
add_host_test(wallpaper_shrink_unlock)
host_kernel_function(wallpaper_shrink_unlock drivers/video/widget.cpp "void CompositorLock" wsu_lock)
host_kernel_function(wallpaper_shrink_unlock drivers/video/widget.cpp "bool CompositorTryLock" wsu_try_lock)
host_kernel_function(wallpaper_shrink_unlock drivers/video/widget.cpp "void CompositorUnlock" wsu_unlock)
host_kernel_function(wallpaper_shrink_unlock drivers/video/widget.cpp "void CompositorUnlockOnly" wsu_unlock_only)
host_kernel_function(wallpaper_shrink_unlock drivers/video/wallpaper_aurora.cpp "u64 AuroraWallpaperReleaseUnused" wsu_release_unused)
host_kernel_function(wallpaper_shrink_unlock drivers/video/wallpaper_aurora.cpp "u64 AuroraWallpaperUnusedBytes" wsu_unused_bytes)
host_kernel_function(wallpaper_shrink_unlock drivers/video/wallpaper_aurora.cpp "u64 AuroraWallpaperShrink" wsu_shrink)

# b1-data-isolation: an app started by the user reads its own folder, writes its
# private data folder and reaches nothing else. The kernel's own path mapping,
# file routes, syscall gate and launch policy against an in-memory FAT32 tree.
add_host_test(app_path_grants)
target_compile_definitions(test_app_path_grants PRIVATE DUETOS_HOST_TEST=1 DUETOS_KDBG_OFF=1)
host_kernel_function(app_path_grants fs/vfs.cpp "bool FillTargetFromMount" apg_fill_target)
host_kernel_function(app_path_grants fs/vfs.cpp "bool MapPathByRoot" apg_map_by_root)
host_kernel_function(app_path_grants fs/vfs.cpp "bool MapPathThroughGrant" apg_map_through_grant)
host_kernel_function(app_path_grants fs/vfs.cpp "bool VfsMapPathForProcess" apg_vfs_map)
host_kernel_function(app_path_grants fs/vfs.cpp "VfsNode VfsResolveForProcess" apg_vfs_resolve)
host_kernel_function(app_path_grants fs/vfs.cpp "VfsNode VfsResolve" apg_vfs_resolve_root)
host_kernel_function(app_path_grants fs/file_route.cpp "u32 ApplyReadOnlyMountAccess" apg_ro_access)
host_kernel_function(app_path_grants fs/file_route.cpp "bool CheckOrNoteCanaryDuetNode" apg_canary_node)
host_kernel_function(app_path_grants fs/file_route.cpp "bool ParseDiskPath" apg_parse_disk)
host_kernel_function(app_path_grants fs/file_route.cpp "bool ParseDuetFsPathForOp" apg_parse_duetfs)
host_kernel_function(app_path_grants fs/file_route.cpp "bool DuetFsResolvedMatchesPin" apg_duetfs_pin)
host_kernel_function(app_path_grants fs/file_route.cpp "bool ParseRamVolPath" apg_parse_ramvol)
host_kernel_function(app_path_grants fs/file_route.cpp "bool ParseNtfsPath" apg_parse_ntfs)
host_kernel_function(app_path_grants fs/file_route.cpp "bool ParseExfatPath" apg_parse_exfat)
host_kernel_function(app_path_grants fs/file_route.cpp "bool AllowRenameEndpoints" apg_rename_endpoints)
host_kernel_function(app_path_grants fs/file_route.cpp "u64 OpenForProcess" apg_open)
host_kernel_function(app_path_grants fs/file_route.cpp "bool FileWriteKindRequiresFsWriteCap" apg_write_kind)
host_kernel_function(app_path_grants fs/file_route.cpp "static u64 WriteForProcessImpl" apg_write_impl)
host_kernel_function(app_path_grants fs/file_route.cpp "u64 WriteForProcessSyscall" apg_write_syscall)
host_kernel_function(app_path_grants fs/file_route.cpp "u64 WriteAtForProcess" apg_write_at)
host_kernel_function(app_path_grants fs/file_route.cpp "u64 TruncateForProcess" apg_truncate_handle)
host_kernel_function(app_path_grants fs/file_route.cpp "u64 CreateForProcess" apg_create)
host_kernel_function(app_path_grants fs/file_route.cpp "bool UnlinkForProcess" apg_unlink)
host_kernel_function(app_path_grants fs/file_route.cpp "bool RenameForProcess" apg_rename)
host_kernel_function(app_path_grants fs/file_route.cpp "bool MkdirForProcess" apg_mkdir)
host_kernel_function(app_path_grants fs/file_route.cpp "bool RmdirForProcess" apg_rmdir)
host_kernel_function(app_path_grants fs/file_route.cpp "bool StatPathForProcess" apg_stat)
host_kernel_function(app_path_grants syscall/cap_gate.cpp "Cap FirstMissingCap" apg_first_missing_cap)
host_kernel_function(app_path_grants syscall/cap_gate.cpp "bool GrantCoversGate" apg_grant_covers_gate)
host_kernel_function(app_path_grants syscall/cap_gate.cpp "u64 RequiredCapMask" apg_required_mask)
host_kernel_function(app_path_grants syscall/cap_gate.cpp "Result<void> SyscallGate" apg_syscall_gate)
host_kernel_function(app_path_grants proc/process.cpp "bool ProcessSetPathGrantsBeforePublish" apg_set_grants)
host_kernel_function(app_path_grants proc/process.cpp "Process* ProcessCreate" apg_process_create)
host_kernel_function(app_path_grants fs/file_route.cpp "u64 DuplicateForChild" apg_duplicate_for_child)
host_kernel_function(app_path_grants subsystems/win32/file_syscall.cpp "void DoFileUnlink" apg_do_file_unlink)
host_kernel_function(app_path_grants subsystems/win32/compat_ext_syscall.cpp "u64 OpRemoveDirectory" apg_op_remove_directory)
host_kernel_function(app_path_grants security/auth.cpp "void LocalAccountOpenedLocked" apg_local_account_opened)
host_kernel_function(app_path_grants shell/shell_exec.cpp "void ShellUserLaunchInit" apg_shell_launch_init)
host_kernel_function(app_path_grants proc/desktop_turn.cpp "bool DesktopTurnPrepareChild" apg_turn_prepare_child)
target_sources(test_app_path_grants PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/proc/user_launch.cpp"
    "${CMAKE_SOURCE_DIR}/../../kernel/crypto/sha256.cpp")

# b1-data-isolation: DP-09, a user switch leaves no file content in HexView, ImageView or Quick Look.
add_host_test(app_logout_scrub)
target_compile_definitions(test_app_logout_scrub PRIVATE DUETOS_HOST_TEST=1)
fuvm_extract_span(app_logout_scrub apps/hexview.cpp "constexpr u32 kMaxFiles" "constinit State g_state = {kWindowInvalid, {}, 0, 0, nullptr, 0, 0, 0, {}, false};" als_hex_state)
host_kernel_function(app_logout_scrub apps/hexview.cpp "void StatusSet" als_hex_status_set)
host_kernel_function(app_logout_scrub apps/hexview.cpp "void StatusAppendStr" als_hex_status_append)
host_kernel_function(app_logout_scrub apps/hexview.cpp "void StatusAppendDec" als_hex_status_dec)
host_kernel_function_optional(app_logout_scrub apps/hexview.cpp "void WipeAndFree" als_hex_wipe_free)
host_kernel_function(app_logout_scrub apps/hexview.cpp "void FreeBytes" als_hex_free)
host_kernel_function(app_logout_scrub apps/hexview.cpp "void RescanRoot" als_hex_rescan)
host_kernel_function(app_logout_scrub apps/hexview.cpp "bool LoadCurrent" als_hex_load)
host_kernel_function(app_logout_scrub apps/hexview.cpp "void OnOpenDialogResult" als_hex_open)
host_kernel_function_optional(app_logout_scrub apps/hexview.cpp "void HexViewResetForLogout" als_hex_reset)
fuvm_extract_span(app_logout_scrub apps/imageview.cpp "constexpr u32 kMaxFiles" "constexpr u32 kStatusCap = 96;" als_img_caps)
fuvm_extract_span(app_logout_scrub apps/imageview.cpp "constexpr u32 kZoomMin" "constinit State g_state = {kWindowInvalid, {}, 0, 0, nullptr, 0, 0, 0, 0, {}, false, kZoomFit, 0, 0, {}};" als_img_state)
host_kernel_function(app_logout_scrub apps/imageview.cpp "void CommitRootImages" als_img_commit_root)
host_kernel_function(app_logout_scrub apps/imageview.cpp "bool SelectByNameLocked" als_img_select)
host_kernel_function(app_logout_scrub apps/imageview.cpp "void OpenDropPathLocked" als_img_open_drop)
host_kernel_function(app_logout_scrub apps/imageview.cpp "void FreePixels" als_img_free)
fuvm_extract_span(app_logout_scrub apps/imageview.cpp "enum class ImageFormat" "    Jpeg = 4,\n};" als_img_format)
host_kernel_function(app_logout_scrub apps/imageview.cpp "void RescanRoot" als_img_rescan)
host_kernel_function(app_logout_scrub apps/imageview.cpp "bool DecodeCurrent" als_img_decode)
host_kernel_function(app_logout_scrub apps/imageview.cpp "void ImageViewInit" als_img_init)
host_kernel_function(app_logout_scrub apps/imageview.cpp "void ImageViewClose" als_img_close)
host_kernel_function_optional(app_logout_scrub apps/imageview.cpp "void ImageViewResetForLogout" als_img_reset)
fuvm_extract_span(app_logout_scrub apps/files.cpp "struct FilesClip" "constinit FilesClip g_clip = {};" als_files_clip)
fuvm_extract_span(app_logout_scrub apps/files.cpp "struct QuickLookCacheKey" "constinit QuickLookCacheKey g_ql_cache = {};" als_files_ql_key)
host_kernel_function(app_logout_scrub apps/files.cpp "void FilesResetForLogout" als_files_reset)
host_kernel_function(app_logout_scrub apps/notes.cpp "bool NotesOnDrop" als_notes_drop)
fuvm_extract_span(app_logout_scrub security/login.cpp "struct DesktopScrubHook" "&duetos::drivers::video::ConsoleResetForLogout},\n};" als_scrub_table)
host_kernel_function(app_logout_scrub security/login.cpp "void ScrubDesktopAppState" als_scrub_run)
add_test(
    NAME app_scrub_hook_contract
    COMMAND Python3::Interpreter -B "${CMAKE_SOURCE_DIR}/../../tools/test/test-app-scrub-hook-contract.py"
)

# b1-type-chrome: the shared UI pieces (metrics table, cap-band centring,
# colour roles, kerned text, one scrollbar painter, boot splash). These link
# the real theme tables through tests/host/ui_theme_host.h.
set(_b1tc_video "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video")
add_host_test(ui_metrics)
target_sources(test_ui_metrics PRIVATE
    "${_b1tc_video}/theme.cpp"
    "${_b1tc_video}/chrome_text.cpp"
    "${_b1tc_video}/chrome_text_layout.cpp"
    "${_b1tc_video}/ui_metrics.cpp"
    "${_b1tc_video}/ttf.cpp"
    "${_b1tc_video}/ttf_raster.cpp"
    "${_b1tc_video}/glyph_cache.cpp"
    "${_b1tc_video}/app_widgets/app_label.cpp"
    "${_b1tc_video}/app_widgets/app_button.cpp"
    "${_b1tc_video}/app_widgets/app_palette.cpp"
)
target_compile_definitions(test_ui_metrics PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")

add_host_test(ttf_kerning)
target_sources(test_ttf_kerning PRIVATE
    "${_b1tc_video}/ttf.cpp"
    "${_b1tc_video}/ttf_raster.cpp"
    "${_b1tc_video}/glyph_cache.cpp"
)
target_compile_definitions(test_ttf_kerning PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")

add_host_test(scrollbar_theme)
target_sources(test_scrollbar_theme PRIVATE
    "${_b1tc_video}/theme.cpp"
    "${_b1tc_video}/scrollbar.cpp"
    "${_b1tc_video}/ui_metrics.cpp"
    "${_b1tc_video}/app_widgets/app_scrollbar.cpp"
)

add_host_test(splash_layout)
target_sources(test_splash_layout PRIVATE
    "${_b1tc_video}/theme.cpp"
    "${_b1tc_video}/splash.cpp"
    "${_b1tc_video}/chrome_text.cpp"
    "${_b1tc_video}/chrome_text_layout.cpp"
    "${_b1tc_video}/ui_metrics.cpp"
    "${_b1tc_video}/ttf.cpp"
    "${_b1tc_video}/ttf_raster.cpp"
    "${_b1tc_video}/glyph_cache.cpp"
)

# test_app_palette (registered further up) reads the client fills from the
# real theme tables.
target_sources(test_app_palette PRIVATE
    "${_b1tc_video}/theme.cpp"
    "${_b1tc_video}/app_widgets/app_palette.cpp"
)

# b1-type-chrome: shell layouts that hold text follow the UI metrics step
# (dock reserve, gadget card heights), and nobody tells the font path from a
# role height.
add_host_test(ui_step_layout)
add_test(NAME app_button_hover_wash_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-app-button-hover-wash-contract.py")
add_test(NAME chrome_text_size_literal_contract COMMAND "${Python3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/../../tools/test/test-chrome-text-size-literal-contract.py")

# b1-type-chrome: each letter's ink sits where the font puts it (pen plus
# left side bearing, to a quarter pixel), measured on the rendered coverage.
add_host_test(ttf_subpixel)
target_sources(test_ttf_subpixel PRIVATE
    "${_b1tc_video}/ttf.cpp"
    "${_b1tc_video}/ttf_raster.cpp"
    "${_b1tc_video}/glyph_cache.cpp"
)
target_compile_definitions(test_ttf_subpixel PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")

# b1-type-chrome: hover and pressed fills of the shared app key follow the
# UI metrics table's state washes.
add_host_test(app_button_states)
target_sources(test_app_button_states PRIVATE
    "${_b1tc_video}/theme.cpp"
    "${_b1tc_video}/ui_metrics.cpp"
    "${_b1tc_video}/chrome_text.cpp"
    "${_b1tc_video}/chrome_text_layout.cpp"
    "${_b1tc_video}/ttf.cpp"
    "${_b1tc_video}/ttf_raster.cpp"
    "${_b1tc_video}/glyph_cache.cpp"
    "${_b1tc_video}/app_widgets/app_button.cpp"
    "${_b1tc_video}/app_widgets/app_palette.cpp"
)
target_compile_definitions(test_app_button_states PRIVATE DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../..")

# The accent as text reads on every client fill of every theme.
add_host_test(accent_text_contrast)
target_sources(test_accent_text_contrast PRIVATE
    "${_b1tc_video}/theme.cpp"
    "${_b1tc_video}/ui_metrics.cpp"
    "${_b1tc_video}/chrome_text.cpp"
    "${_b1tc_video}/chrome_text_layout.cpp"
    "${_b1tc_video}/ttf.cpp"
    "${_b1tc_video}/ttf_raster.cpp"
    "${_b1tc_video}/glyph_cache.cpp"
    "${_b1tc_video}/app_widgets/app_palette.cpp"
    "${_b1tc_video}/app_widgets/app_text.cpp"
)

# b1-glass-wallpaper: when the Aurora wallpaper's pictures are built, by whom,
# and when their memory goes back. Real wallpaper_aurora.cpp over stand-ins.
if(NOT MSVC)
add_host_test(wallpaper_release)
target_compile_definitions(test_wallpaper_release PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_wallpaper_release PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/wallpaper_aurora.cpp"
)
target_link_libraries(test_wallpaper_release PRIVATE Threads::Threads)
target_compile_options(test_wallpaper_release PRIVATE
    -Wno-conversion -Wno-sign-conversion -Wno-shadow)
endif()

# b1-glass-wallpaper: the desktop gadget cards use the pre-blurred wallpaper,
# say plain things and hold their text. Real desktop_gadgets.cpp.
if(NOT MSVC)
add_host_test(gadget_glass_path)
target_compile_definitions(test_gadget_glass_path PRIVATE DUETOS_HOST_TEST=1)
target_sources(test_gadget_glass_path PRIVATE
    "${CMAKE_SOURCE_DIR}/../../kernel/drivers/video/desktop_gadgets.cpp"
)
target_compile_options(test_gadget_glass_path PRIVATE
    -Wno-conversion -Wno-sign-conversion -Wno-shadow)
endif()
