#!/usr/bin/env bash
# tools/build/build-msvcrt-dll.sh
#
# Compiles userland/libs/msvcrt/msvcrt.c into a freestanding
# x86_64 Windows PE DLL. Retires the prior string-intrinsic
# stubs from kernel/subsystems/win32/stubs.cpp.
#
# Usage:
#     build-msvcrt-dll.sh <repo_root> <out_header>

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

REPO_ROOT="$1"
OUT_HEADER="$2"
SRC_DIR="${REPO_ROOT}/userland/libs/msvcrt"
SRC_C="${SRC_DIR}/msvcrt.c"
EMBED="${REPO_ROOT}/tools/build/embed-blob.py"

WORK_DIR="$(dirname "${OUT_HEADER}")/msvcrt"
mkdir -p "${WORK_DIR}"
OBJ="${WORK_DIR}/msvcrt.obj"
DLL="${WORK_DIR}/msvcrt.dll"

CLANG="${CLANG:-clang}"
LLD_LINK="${LLD_LINK:-lld-link}"

"${CLANG}" \
    --target=x86_64-pc-windows-msvc \
    -c \
    -ffreestanding \
    -nostdlib \
    -fno-stack-protector \
    -fno-builtin \
    -fno-builtin-strlen \
    -fno-builtin-strcmp \
    -fno-builtin-strcpy \
    -fno-builtin-strchr \
    -fno-builtin-wcslen \
    -fno-builtin-wcscmp \
    -mno-red-zone \
    -fno-asynchronous-unwind-tables \
    -O2 \
    -Wall -Wextra \
    "${SRC_C}" \
    -o "${OBJ}"

rm -f "${DLL}"

set +e
"${LLD_LINK}" \
    /dll \
    /noentry \
    /nodefaultlib \
    /base:0x10040000 \
    /export:strlen \
    /export:strcmp \
    /export:strcpy \
    /export:strcat \
    /export:strncat \
    /export:strncmp \
    /export:strncpy \
    /export:strchr \
    /export:strrchr \
    /export:strstr \
    /export:strspn \
    /export:strcspn \
    /export:strpbrk \
    /export:_stricmp \
    /export:_strnicmp \
    /export:wcslen \
    /export:wcscmp \
    /export:wcscpy \
    /export:wcschr \
    /export:wcsncmp \
    /export:wcsncpy \
    /export:wcsrchr \
    /export:wcsstr \
    /export:memcmp \
    /export:memchr \
    /export:atoi \
    /export:atol \
    /export:atoll \
    /export:abs \
    /export:labs \
    /export:llabs \
    /export:qsort \
    /export:bsearch \
    /export:isalpha \
    /export:isdigit \
    /export:isalnum \
    /export:isspace \
    /export:isupper \
    /export:islower \
    /export:isxdigit \
    /export:isprint \
    /export:ispunct \
    /export:iscntrl \
    /export:tolower \
    /export:toupper \
    /export:mbstowcs \
    /export:wcstombs \
    /export:_wtoi \
    /export:_wtol \
    /export:_wtoll \
    /export:wcstol \
    /export:wcstoul \
    /export:_getmbcp \
    /export:_putch \
    /export:_putwch \
    /export:_kbhit \
    /export:_cputs \
    /export:signal \
    /export:fopen \
    /export:fclose \
    /export:fread \
    /export:fwrite \
    /export:fputs \
    /export:fputc \
    /export:puts \
    /export:fflush \
    /export:fseek \
    /export:ftell \
    /export:rewind \
    /export:feof \
    /export:ferror \
    /export:__iob_func \
    /export:_iob,DATA \
    /export:_fileno \
    /export:_get_osfhandle \
    /export:fprintf \
    /export:vfprintf \
    /export:printf \
    /export:vprintf \
    /export:vsnprintf \
    /export:snprintf \
    /export:_vsnprintf \
    /export:_vsnwprintf \
    /export:_aligned_malloc \
    /export:_aligned_free \
    /export:memcpy \
    /export:memmove \
    /export:memset \
    /export:__getmainargs \
    /export:__wgetmainargs \
    /export:__p___argc \
    /export:__p___argv \
    /export:__p___wargv \
    /export:__p__commode \
    /export:__p__fmode \
    /export:atexit \
    /export:setvbuf \
    /export:setbuf \
    /export:clearerr \
    /export:_lock_file \
    /export:_unlock_file \
    /export:putc \
    /export:getc \
    /export:fgetc \
    /export:ungetc \
    /export:fgets \
    /export:fgetpos \
    /export:fsetpos \
    /export:tmpnam \
    /export:tmpfile \
    /export:remove \
    /export:_unlink \
    /export:_isatty \
    /export:_setmode \
    /export:_open_osfhandle \
    /export:_open \
    /export:_wopen \
    /export:_read \
    /export:_write \
    /export:_close \
    /export:_lseek \
    /export:_lseeki64 \
    /export:_fdopen \
    /export:_filelengthi64 \
    /export:_filelength \
    /export:srand \
    /export:rand \
    /export:_snprintf_s \
    /export:strncpy_s \
    /export:strncat_s \
    /export:_stat64 \
    /export:_stat64i32 \
    /export:_fstat64 \
    /export:_fstat64i32 \
    /export:_beginthread \
    /export:_beginthreadex \
    /export:_endthread \
    /export:_endthreadex \
    /export:_strdup \
    /export:strnlen \
    /export:wcsnlen \
    /export:strerror \
    /export:perror \
    /export:strcpy_s \
    /export:strcoll \
    /export:_strncoll \
    /export:_stricoll \
    /export:_strnicoll \
    /export:wcscoll \
    /export:_wcsncoll \
    /export:_wcsicoll \
    /export:_wcsnicoll \
    /export:setlocale \
    /export:localeconv \
    /export:___lc_codepage_func \
    /export:_time32 \
    /export:_time64 \
    /export:_localtime64 \
    /export:_mktime64 \
    /export:_ctime64 \
    /export:strftime \
    /export:_vscwprintf \
    /export:vswprintf_s \
    /export:fwprintf \
    /export:mbrtowc \
    /export:mbrlen \
    /export:mbsrtowcs \
    /export:wcrtomb \
    `# C++ / SEH personality. A PE that imports these from msvcrt` \
    `# (mingw-w64 and older MSVC link lines do) used to get the` \
    `# ExceptionContinueSearch / terminate fallback thunks, so its` \
    `# catch blocks never ran even though the real engine was` \
    `# already loaded. Forwarders bind those importers to the one` \
    `# implementation each: the MSVC C++ personality + throw entry` \
    `# live in vcruntime140, the SEH personality in ntdll.` \
    /export:__CxxFrameHandler=vcruntime140.__CxxFrameHandler3 \
    /export:__CxxFrameHandler3=vcruntime140.__CxxFrameHandler3 \
    /export:__CxxFrameHandler4=vcruntime140.__CxxFrameHandler4 \
    /export:_CxxThrowException=vcruntime140._CxxThrowException \
    /export:__C_specific_handler=ntdll.__C_specific_handler \
    /out:"${DLL}" \
    "${OBJ}" 2>&1 | grep -v "align specified without /driver"
LINK_RC=${PIPESTATUS[0]}
set -e
if [[ ${LINK_RC} -ne 0 ]]; then
    echo "build-msvcrt-dll.sh: lld-link failed (rc=${LINK_RC})" >&2
    exit ${LINK_RC}
fi

if [[ ! -s "${DLL}" ]]; then
    echo "build-msvcrt-dll.sh: lld-link produced no output" >&2
    exit 1
fi

python3 "${EMBED}" \
    "${DLL}" \
    "${OUT_HEADER}" \
    kBinMsvcrtDllBytes \
    --namespace "duetos::fs::generated"

echo "build-msvcrt-dll.sh: wrote ${OUT_HEADER} (DLL $(stat -c%s "${DLL}") bytes)"
