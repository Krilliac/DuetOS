#!/usr/bin/env bash
# tools/build/build-ucrtbase-dll.sh
#
# Compiles userland/libs/ucrtbase/ucrtbase.c into a
# freestanding x86_64 Windows PE DLL. Retires the prior
# UCRT runtime stubs — heap, exit, CRT startup shims,
# string intrinsics.
#
# Usage:
#     build-ucrtbase-dll.sh <repo_root> <out_header>

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC_DIR="${REPO_ROOT}/userland/libs/ucrtbase"
SRC_C="${SRC_DIR}/ucrtbase.c"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"

WORK_DIR="$(dirname "${OUT_HEADER}")/ucrtbase"
mkdir -p "${WORK_DIR}"
OBJ="${WORK_DIR}/ucrtbase.obj"
DLL="${WORK_DIR}/ucrtbase.dll"

CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"

"${CLANG}" \
    --target=x86_64-pc-windows-msvc \
    -c \
    -ffreestanding \
    -nostdlib \
    -fno-stack-protector \
    -fno-builtin \
    -fno-builtin-malloc \
    -fno-builtin-free \
    -fno-builtin-calloc \
    -fno-builtin-realloc \
    -fno-builtin-exit \
    -fno-builtin-strlen \
    -fno-builtin-strcmp \
    -fno-builtin-strcpy \
    -fno-builtin-strchr \
    -mno-red-zone \
    -fno-asynchronous-unwind-tables \
    -O2 \
    -Wall -Wextra \
    "${SRC_C}" \
    -o "${OBJ}"

rm -f "${DLL}"

# /base:0x10480000 — moved out of 0x10050000 because ucrtbase with full
# IEEE-754 transcendental math exceeds 64 KiB SizeOfImage and would
# otherwise overlap ntdll.dll at 0x10060000. 256 KiB slot 0x10480000..0x104BFFFF.
set +e
"${LLD_LINK}" \
    /dll \
    /noentry \
    /nodefaultlib \
    /base:0x10480000 \
    /export:malloc \
    /export:free \
    /export:calloc \
    /export:realloc \
    /export:_aligned_malloc \
    /export:_aligned_free \
    /export:exit \
    /export:_exit \
    /export:_initterm \
    /export:_initterm_e \
    /export:_cexit \
    /export:_c_exit \
    /export:_set_app_type \
    /export:__setusermatherr \
    /export:_configthreadlocale \
    /export:strlen \
    /export:strcmp \
    /export:strcpy \
    /export:strchr \
    /export:atoi \
    /export:atol \
    /export:strtol \
    /export:strtoul \
    /export:terminate \
    /export:_invalid_parameter_noinfo_noreturn \
    `# x64 SEH personality: PE forwarder to the one real walker (ntdll_dispatch.c),` \
    `# same as vcruntime140/msvcrt. tools/test/check-seh-handler-routing.sh pins it.` \
    /export:__C_specific_handler=ntdll.__C_specific_handler \
    /export:vsnprintf /export:snprintf /export:sprintf /export:_vsnprintf \
    /export:printf /export:puts /export:putchar \
    /export:vprintf /export:vfprintf /export:fprintf \
    /export:__acrt_iob_func \
    /export:fopen /export:_wfopen /export:fclose \
    /export:fread /export:fwrite /export:fflush \
    /export:fputs /export:fputc /export:putc /export:fgets /export:fgetc /export:getc /export:ungetc \
    /export:fseek /export:ftell /export:fgetpos /export:fsetpos /export:feof /export:ferror /export:clearerr \
    /export:setvbuf /export:setbuf /export:tmpfile /export:tmpnam /export:tmpnam_s \
    /export:_lock_file /export:_unlock_file \
    /export:strncmp /export:strncpy /export:strcat /export:strncat /export:strnlen /export:wcsnlen /export:_strdup /export:strcpy_s \
    /export:_stricmp /export:_strnicmp /export:_stricoll /export:strcoll /export:_strnicoll /export:_strncoll \
    /export:_wcsicoll /export:wcscoll /export:_wcsnicoll /export:_wcsncoll \
    /export:abs /export:labs /export:llabs \
    /export:isalpha /export:isdigit /export:isspace /export:isprint /export:isalnum \
    /export:toupper /export:tolower \
    /export:qsort /export:bsearch \
    /export:sscanf /export:vsscanf \
    /export:rand /export:srand \
    /export:getenv /export:_putenv /export:_putenv_s \
    /export:_errno /export:strerror /export:perror \
    /export:_beginthread /export:_beginthreadex \
    /export:_endthread /export:_endthreadex \
    /export:__p___argv /export:__p___argc /export:__p__commode /export:__p__fmode \
    /export:__p___wargv /export:__p__environ /export:__p__wenviron \
    /export:_get_initial_narrow_environment /export:_get_initial_wide_environment /export:_initialize_narrow_environment \
    /export:_configure_narrow_argv /export:_initialize_wide_environment /export:_configure_wide_argv \
    /export:_get_wide_winmain_command_line /export:_get_narrow_winmain_command_line \
    /export:_initialize_onexit_table /export:_register_onexit_function /export:_execute_onexit_table \
    /export:_crt_atexit /export:_callnewh \
    /export:_set_fmode /export:_get_fmode /export:_set_new_mode /export:_setmode \
    /export:_seh_filter_exe /export:_invalid_parameter_noinfo /export:_purecall \
    /export:_open_osfhandle /export:_get_osfhandle /export:_fileno /export:_isatty \
    /export:_open /export:_wopen /export:_read /export:_write /export:_lseek /export:_lseeki64 /export:_fdopen /export:_filelengthi64 \
    /export:_stat64 /export:_stat64i32 /export:_fstat64 /export:_fstat64i32 /export:remove /export:_unlink \
    /export:_tell /export:_pipe /export:_pclose /export:_popen /export:_wpopen /export:_close /export:_dup /export:_dup2 /export:_getch \
    /export:_ultoa /export:_ultoa_s \
    /export:_wcsicmp /export:_wcsnicmp /export:_wcslwr /export:_wcsupr \
    /export:_wtol /export:wcsspn /export:setlocale /export:localeconv /export:___lc_codepage_func \
    /export:mbrtowc /export:mbsrtowcs /export:wcrtomb /export:mbrlen /export:strftime \
    /export:iswalpha /export:iswdigit /export:iswspace /export:iswxdigit \
    /export:towlower /export:towupper /export:_time32 /export:_time64 /export:_localtime64 /export:_mktime64 /export:_ctime64 \
    /export:__stdio_common_vfprintf /export:__stdio_common_vfwprintf \
    /export:__stdio_common_vsprintf /export:__stdio_common_vsprintf_s \
    /export:__stdio_common_vsnprintf_s /export:__stdio_common_vsscanf \
    /export:__stdio_common_vswprintf \
    /export:__stdio_common_vswprintf_s /export:__stdio_common_vsnwprintf_s \
    /export:__stdio_common_vswscanf \
    /export:_vscwprintf /export:vswprintf_s /export:fwprintf \
    /export:sin /export:cos /export:tan /export:asin /export:acos /export:atan /export:atan2 \
    /export:sinh /export:cosh /export:tanh /export:asinh /export:acosh /export:atanh \
    /export:exp /export:exp2 /export:expm1 /export:log /export:log2 /export:log10 /export:log1p \
    /export:pow /export:hypot /export:cbrt /export:erf /export:erfc /export:fma /export:nextafter \
    /export:trunc /export:rint /export:nearbyint \
    /export:_dclass /export:_fdclass /export:_dsign /export:_fdsign \
    /export:sinf /export:cosf /export:tanf /export:asinf /export:acosf /export:atanf /export:atan2f \
    /export:sinhf /export:coshf /export:tanhf /export:expf /export:exp2f \
    /export:logf /export:log2f /export:log10f /export:powf /export:hypotf \
    /export:sqrtf /export:fabsf /export:floorf /export:ceilf /export:roundf /export:truncf \
    /export:fmodf /export:copysignf /export:cbrtf /export:fmaf \
    /export:abort /export:signal /export:raise /export:_wgetenv \
    /export:wcstol /export:wcstoul /export:wcstoll /export:wcstoull \
    /export:_wcstoi64 /export:_wcstoui64 /export:strtoll /export:strtoull /export:_strtoi64 /export:_strtoui64 \
    /export:strtod /export:strtof /export:wcstod \
    /export:wcscpy_s /export:wcsncpy_s /export:isxdigit /export:iscntrl /export:isgraph /export:ispunct \
    /export:isupper /export:islower /export:strspn /export:strerror_s \
    /export:_tzset /export:clock /export:_chsize_s /export:_chsize \
    /export:_fseeki64 /export:_ftelli64 /export:_get_stream_buffer_pointers \
    /export:_wfopen_s /export:freopen_s /export:fgetwc /export:fputwc /export:ungetwc \
    /export:_Exit /export:_invoke_watson /export:_register_thread_local_exe_atexit_callback \
    /export:_crt_at_quick_exit /export:_CrtDbgReport /export:_CrtDbgReportW /export:_wassert \
    /export:_malloc_dbg /export:_calloc_dbg /export:_realloc_dbg /export:_free_dbg \
    /export:_ldclass /export:_ldsign /export:_fdtest /export:atof /export:fmaxf /export:fminf \
    /export:lround /export:llround /export:lroundf /export:_rotl=ucrt_rotl \
    /export:_wstat64 /export:_gmtime64 /export:strcat_s /export:strtok /export:wcscpy /export:wcslen \
    /export:_mbschr /export:_mbsrchr /export:_mbscmp /export:_mbsicmp /export:_mbsnbicmp \
    /export:_wsplitpath_s /export:_wmakepath_s \
    /out:"${DLL}" \
    "${OBJ}" 2>&1 | grep -v "align specified without /driver"
LINK_RC=${PIPESTATUS[0]}
set -e
if [[ ${LINK_RC} -ne 0 ]]; then
    echo "build-ucrtbase-dll.sh: lld-link failed (rc=${LINK_RC})" >&2
    exit ${LINK_RC}
fi

if [[ ! -s "${DLL}" ]]; then
    echo "build-ucrtbase-dll.sh: lld-link produced no output" >&2
    exit 1
fi

python3 "${EMBED}" \
    "${DLL}" \
    "${OUT_HEADER}" \
    kBinUcrtbaseDllBytes \
    --namespace "duetos::fs::generated"

echo "build-ucrtbase-dll.sh: wrote ${OUT_HEADER} (DLL $(stat -c%s "${DLL}") bytes)"
