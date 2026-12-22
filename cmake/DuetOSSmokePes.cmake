# One build step per Win32 smoke program.
#
# userland/apps/build-smokes.sh keeps the table of programs. The names are read
# from it at configure time (an edit of the script configures again), and each
# program gets a step of its own whose headers come from the compiler's depfile.

include_guard(GLOBAL)

# duetos_add_smoke_pes(SCRIPT <build-smokes.sh> OUT_DIR <dir> COMPILER <mingw gcc>)
#
# Without a compiler the table is still checked, but nothing is built.
# Defines the target duetos-smoke-pes. It is part of `all`, so that a program
# that is not embedded in the kernel still has to compile.
function(duetos_add_smoke_pes)
    cmake_parse_arguments(SP "" "SCRIPT;OUT_DIR;COMPILER" "" ${ARGN})
    get_filename_component(_apps_dir "${SP_SCRIPT}" DIRECTORY)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${SP_SCRIPT}")
    # A source that appears or disappears configures again; --list then compares it with the table.
    file(GLOB _sources CONFIGURE_DEPENDS "${_apps_dir}/*/*.c")

    # One line per program: name|source|image below OUT_DIR.
    execute_process(COMMAND bash "${SP_SCRIPT}" --list
        OUTPUT_VARIABLE _rows ERROR_VARIABLE _error RESULT_VARIABLE _rc OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(NOT _rc EQUAL 0 OR _rows STREQUAL "")
        message(FATAL_ERROR "The table of smoke programs in ${SP_SCRIPT} is not usable:\n${_error}")
    endif()
    string(REPLACE "\n" ";" _rows "${_rows}")

    set(_images)
    foreach(_row IN LISTS _rows)
        string(REPLACE "|" ";" _row "${_row}")
        list(GET _row 0 _name)
        list(GET _row 1 _source)
        list(GET _row 2 _image)
        set(_image "${SP_OUT_DIR}/${_image}")
        set_property(GLOBAL PROPERTY "DUETOS_SMOKE_PE_${_name}" "${_image}")
        if(SP_COMPILER)
            add_custom_command(
                OUTPUT "${_image}"
                COMMAND "${CMAKE_COMMAND}" -E env "CC=${SP_COMPILER}"
                        bash "${SP_SCRIPT}" --out-dir "${SP_OUT_DIR}" --app "${_name}"
                DEPENDS "${SP_SCRIPT}" "${_apps_dir}/${_source}"
                DEPFILE "${_image}.d"
                COMMENT "Compiling smoke program ${_name}"
                VERBATIM)
            list(APPEND _images "${_image}")
        endif()
    endforeach()
    add_custom_target(duetos-smoke-pes ALL DEPENDS ${_images})
endfunction()

# duetos_smoke_pe_path(<variable> <program>): the image of a program in the table.
function(duetos_smoke_pe_path out_var name)
    get_property(_image GLOBAL PROPERTY "DUETOS_SMOKE_PE_${name}")
    if(NOT _image)
        message(FATAL_ERROR "Smoke program ${name} has no row in the APPS table of userland/apps/build-smokes.sh")
    endif()
    set(${out_var} "${_image}" PARENT_SCOPE)
endfunction()
