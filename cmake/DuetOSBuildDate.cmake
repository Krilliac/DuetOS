# The build time of a kernel image.
#
# It is the time at which the newest part of the image was built, so it is taken
# when the other parts are ready, not when CMake configures: configuring again
# then changes nothing in an image that is up to date, and an image that is
# linked from new objects never carries an older time.
#
# This file is also the script of the build step (cmake -DOUT=<file> -P).

if(CMAKE_SCRIPT_MODE_FILE)
    # SOURCE_DATE_EPOCH, if set, replaces the time of day (string(TIMESTAMP) reads it).
    string(TIMESTAMP _date "%Y-%m-%dT%H:%M:%SZ" UTC)
    file(WRITE "${OUT}" "// Written by cmake/DuetOSBuildDate.cmake right before the kernel is linked.
#include \"util/build_config.h\"

namespace duetos::core
{

const char* BuildDate()
{
    return \"${_date}\";
}

} // namespace duetos::core
")
    return()
endif()

include_guard(GLOBAL)
set(DUETOS_BUILD_DATE_SCRIPT "${CMAKE_CURRENT_LIST_FILE}")

# duetos_add_build_date(<target> DEPENDS <every other input of the link>...)
#
# <target> is an OBJECT library with one source, which defines
# duetos::core::BuildDate(). The caller links its include directories and flags.
function(duetos_add_build_date target)
    cmake_parse_arguments(BD "" "" "DEPENDS" ${ARGN})
    set(_source "${CMAKE_CURRENT_BINARY_DIR}/build_date_generated.cpp")
    add_custom_command(
        OUTPUT "${_source}"
        COMMAND "${CMAKE_COMMAND}" "-DOUT=${_source}" -P "${DUETOS_BUILD_DATE_SCRIPT}"
        DEPENDS ${BD_DEPENDS} "${DUETOS_BUILD_DATE_SCRIPT}"
        COMMENT "Taking the build time of the image"
        VERBATIM)
    add_library(${target} OBJECT "${_source}")
endfunction()
