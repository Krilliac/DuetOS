# DuetOS kernel Rust link unit.
#
# Cargo builds one staticlib containing every Rust subsystem rlib. Linking a
# single Rust-produced archive keeps core/alloc/compiler_builtins and the panic
# runtime unique in the final C++ kernel link.

include("${CMAKE_SOURCE_DIR}/cmake/DuetOSRust.cmake")

duetos_rust_sandbox_paths(
    duetos-kernel-rust
    DUETOS_RUST_CONTROLLED_HOME
    DUETOS_RUST_CONTROLLED_WORKING_DIRECTORY
)

duetos_collect_rust_workspace_depends(
    AGGREGATE_MANIFEST "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml"
    CHECKER "${CMAKE_SOURCE_DIR}/tools/test/check-rust-ffi.py"
    CARGO_HOME "${DUETOS_RUST_CONTROLLED_HOME}"
    CARGO_WORKING_DIRECTORY "${DUETOS_RUST_CONTROLLED_WORKING_DIRECTORY}"
    OUTPUT_VAR DUETOS_RUST_WORKSPACE_DEPENDS
)

# The check of the Rust/C boundary is part of the Cargo step, right before Cargo
# starts: Cargo never runs unchecked, and a build that has nothing for Cargo to
# do does not run the check. Its inputs are inputs of that step. What the step
# cannot know is a file that is new, so every file in a crate is globbed: one
# that appears configures again, and configuring runs the checker (above).
foreach(_duetos_rust_input IN LISTS DUETOS_RUST_WORKSPACE_DEPENDS)
    if(_duetos_rust_input MATCHES "^(.+)/Cargo\\.toml$" AND NOT CMAKE_MATCH_1 STREQUAL CMAKE_SOURCE_DIR)
        file(GLOB_RECURSE _duetos_rust_member_files CONFIGURE_DEPENDS "${CMAKE_MATCH_1}/*")
    endif()
endforeach()

duetos_add_rust_staticlib(
    NAME duetos-kernel-rust
    MANIFEST_PATH "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml"
    OUTPUT_NAME duetos_kernel_rust
    INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include"
    CARGO_HOME "${DUETOS_RUST_CONTROLLED_HOME}"
    CARGO_WORKING_DIRECTORY "${DUETOS_RUST_CONTROLLED_WORKING_DIRECTORY}"
    LIB_VAR DUETOS_KERNEL_RUST_STATIC_LIB
    INCLUDE_VAR DUETOS_KERNEL_RUST_INCLUDE_DIR
    TARGET_VAR DUETOS_KERNEL_RUST_TARGET
    CHECK_COMMAND
        "${Python3_EXECUTABLE}"
        "${CMAKE_SOURCE_DIR}/tools/test/check-rust-ffi.py"
        --repo-root "${CMAKE_SOURCE_DIR}"
        --aggregate-manifest "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml"
        --cargo-working-directory "${DUETOS_RUST_CONTROLLED_WORKING_DIRECTORY}"
        --cargo-home "${DUETOS_RUST_CONTROLLED_HOME}"
    EXTRA_DEPENDS
        ${DUETOS_RUST_WORKSPACE_DEPENDS}
        "${CMAKE_SOURCE_DIR}/tools/test/check-rust-ffi-signatures.py"
)

set(DUETOS_KERNEL_RUST_STATIC_LIB "${DUETOS_KERNEL_RUST_STATIC_LIB}" PARENT_SCOPE)
set(DUETOS_KERNEL_RUST_TARGET "${DUETOS_KERNEL_RUST_TARGET}" PARENT_SCOPE)
