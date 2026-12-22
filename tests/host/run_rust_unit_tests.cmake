# Build one Rust source file as a unit-test binary and run it.
#   cmake -DRUSTC=<rustc> -DSRC=<lib.rs> -P run_rust_unit_tests.cmake
# Runs in the current directory. Fails when the build, any test, or a run that
# matched no test fails.
get_filename_component(crate_dir "${SRC}" DIRECTORY)
get_filename_component(crate_dir "${crate_dir}" DIRECTORY)
get_filename_component(crate "${crate_dir}" NAME)
set(bin "${CMAKE_CURRENT_BINARY_DIR}/${crate}_unit${CMAKE_EXECUTABLE_SUFFIX}")
execute_process(COMMAND "${RUSTC}" --edition=2021 --test "${SRC}" -o "${bin}" RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "rustc --test ${SRC} failed: ${rc}")
endif()
execute_process(COMMAND "${bin}" RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE out)
message(STATUS "${out}")
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "${crate} unit tests failed: ${rc}")
endif()
if(NOT out MATCHES "test result: ok\\. ([1-9][0-9]*) passed")
    message(FATAL_ERROR "${crate} unit tests: no test ran")
endif()
