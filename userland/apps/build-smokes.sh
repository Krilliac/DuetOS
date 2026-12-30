#!/usr/bin/env bash
#
# Rebuild every PE smoke app via mingw-w64. By default this writes
# beside each source for local manual testing; CMake passes --out-dir
# so kernel builds consume generated PEs from the build tree instead
# of tracked executable artifacts.
#
# Usage: build-smokes.sh [--out-dir DIR] [--app NAME]
#        build-smokes.sh --list
#
# Without --app every program is built, several at a time. The CMake build has
# one step per program: it reads the table with --list (name|source|image) and
# runs --app for a program that changed (cmake/DuetOSSmokePes.cmake).
#
# Required: gcc-mingw-w64-x86-64 (Ubuntu: apt-get install gcc-mingw-w64-x86-64).
#
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR=""
ONLY_APP=""
LIST=0
usage() {
    echo "usage: $0 [--out-dir DIR] [--app NAME] | --list" >&2
    exit 64
}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir | --app)
            [[ $# -ge 2 && -n "$2" ]] || usage
            if [[ "$1" == "--app" ]]; then ONLY_APP="$2"; else OUT_DIR="$2"; fi
            shift 2
            ;;
        --list) LIST=1; shift ;;
        *) usage ;;
    esac
done
if [[ -n "$OUT_DIR" ]]; then
    mkdir -p "$OUT_DIR"
    OUT_DIR="$(cd "$OUT_DIR" && pwd)"
fi

cd "${SCRIPT_DIR}"

# A PE file carries its link time. Fixed to zero, so that an unchanged program
# stays byte-identical and nothing that embeds it is built again.
COMMON_FLAGS=(
    -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe
    -I"${SCRIPT_DIR}"
    -e mainCRTStartup -Wl,--subsystem,console -Wl,--entry,mainCRTStartup
    -Wl,--no-insert-timestamp
)

declare -A APPS=(
    [mini_browser]="-lkernel32 -lws2_32"
    [browser_pe]="-lkernel32 -lwininet"
    [tls_pe]="-lkernel32"
    [seh_pe]="-lkernel32 -lntdll"
    [sync_smoke]="-lkernel32 -lsynchronization"
    [crypto_smoke]="-lkernel32 -lbcrypt -ladvapi32"
    [paths_smoke]="-lkernel32 -lshlwapi"
    [time_smoke]="-lkernel32 -lwinmm"
    [wininet_smoke]="-lkernel32 -lwininet"
    [iphlpapi_smoke]="-lkernel32 -liphlpapi"
    [string_smoke]="-lkernel32 -luser32"
    [mem_smoke]="-lkernel32"
    [fs_smoke]="-lkernel32"
    [registry_smoke]="-lkernel32 -ladvapi32"
    [handle_smoke]="-lkernel32"
    [process_smoke]="-lkernel32"
    [module_smoke]="-lkernel32"
    [dll_trim_smoke]="-lkernel32"
    [env_smoke]="-lkernel32"
    [debug_smoke]="-lkernel32"
    [codepage_smoke]="-lkernel32"
    [rng_smoke]="-lkernel32 -lbcrypt -ladvapi32"
    [version_smoke]="-lkernel32 -lversion"
    [psapi_smoke]="-lkernel32 -lpsapi"
    [com_smoke]="-lkernel32 -lole32"
    [dbghelp_smoke]="-lkernel32 -ldbghelp"
    [winhttp_smoke]="-lkernel32 -lwinhttp"
    [crt_smoke]="-lkernel32 -lmsvcrt"
    [critsec_smoke]="-lkernel32"
    [tls_smoke]="-lkernel32"
    [atom_smoke]="-lkernel32 -luser32"
    [console_smoke]="-lkernel32"
    [datetime_smoke]="-lkernel32"
    [locale_smoke]="-lkernel32"
    [gdi_smoke]="-lkernel32 -luser32 -lgdi32"
    # Interactive check of the GUI basics; built, not in the boot battery.
    [gui_basics]="-lkernel32 -luser32 -lgdi32 -lcomctl32"
    [surface_smoke]="-lkernel32 -luser32 -lgdi32"
    [msg_smoke]="-lkernel32 -luser32"
    [pipe_smoke]="-lkernel32"
    [resource_smoke]="-lkernel32 -luser32"
    [ntdll_smoke]="-lkernel32 -lntdll"
    [shell_smoke]="-lkernel32 -lshell32"
    [userenv_smoke]="-lkernel32 -luserenv -ladvapi32"
    [interlock_smoke]="-lkernel32"
    [fiber_smoke]="-lkernel32"
    [profile_smoke]="-lkernel32"
    [clipboard_smoke]="-lkernel32 -luser32"
    [windowclass_smoke]="-lkernel32 -luser32"
    [wow64_smoke]="-lkernel32"
    [mathlib_smoke]="-lkernel32"
    [stdio_smoke]="-lkernel32 -lmsvcrt"
    [nls_smoke]="-lkernel32"
    [services_smoke]="-lkernel32 -ladvapi32"
    [eventlog_smoke]="-lkernel32 -ladvapi32"
    [sound_smoke]="-lkernel32 -lwinmm"
    [multimon_smoke]="-lkernel32 -luser32"
    [power_smoke]="-lkernel32"
    [heap_smoke]="-lkernel32"
    [thread2_smoke]="-lkernel32"
    [ipc_smoke]="-lkernel32"
    [answers_smoke]="-lkernel32 -ladvapi32 -luser32"
    [jobobj_smoke]="-lkernel32"
    [console2_smoke]="-lkernel32"
    [dns_smoke]="-lkernel32 -lws2_32"
    [network2_smoke]="-lkernel32 -lws2_32"
    [dxgi_smoke]="-lkernel32 -ldxgi"
    [dwm_smoke]="-lkernel32 -ldwmapi"
    [uxtheme_smoke]="-lkernel32 -luxtheme"
    [token_smoke]="-lkernel32 -ladvapi32"
    [security_smoke]="-lkernel32 -ladvapi32"
    [perf_smoke]="-lkernel32"
    [accel_smoke]="-lkernel32 -luser32"
    [wts_smoke]="-lkernel32 -lwtsapi32"
    [winerr_smoke]="-lkernel32"
    [sleep_smoke]="-lkernel32"
    [nt_smoke]="-lkernel32 -lntdll"
    [vol_smoke]="-lkernel32"
    [drive_smoke]="-lkernel32"
    [conio_smoke]="-lkernel32 -lmsvcrt"
    [mbcs_smoke]="-lkernel32 -lmsvcrt"
    [fpcontrol_smoke]="-lkernel32 -lmsvcrt"
    [locale2_smoke]="-lkernel32"
    [gdiplus_smoke]="-lkernel32 -luser32 -lgdi32 -lgdiplus"
    [dde_smoke]="-lkernel32 -luser32"
    [stream_smoke]="-lkernel32"
    [setupapi_smoke]="-lkernel32 -lsetupapi"
    [asyn_smoke]="-lkernel32"
    [wndmsg_smoke]="-lkernel32 -luser32"
    [dialog_smoke]="-lkernel32 -luser32 -lcomctl32"
    [scrap_smoke]="-lkernel32 -luser32"
    [trace_smoke]="-lkernel32 -ladvapi32"
    [wmi_smoke]="-lkernel32 -lole32"
    [enviro_smoke]="-lkernel32"
    [select_smoke]="-lkernel32 -lws2_32"
    [proc2_smoke]="-lkernel32"
    [find_smoke]="-lkernel32"
    [iocp2_smoke]="-lkernel32"
    [iocp_overlapped_smoke]="-lkernel32"
    [signal_smoke]="-lkernel32 -lmsvcrt"
    [timer_smoke]="-lkernel32 -luser32 -lwinmm"
    [pe_stress]="-lkernel32 -ladvapi32"
    [net_loopback_smoke]="-lkernel32 -lws2_32"
    [winsock_ext_smoke]="-lkernel32 -lws2_32 -luser32"
    [key_smoke]="-lkernel32 -luser32"
    [reg2_smoke]="-lkernel32 -ladvapi32"
    [paths2_smoke]="-lkernel32 -lshlwapi"
    [advapi_smoke]="-lkernel32 -ladvapi32"
    [heap3_smoke]="-lkernel32 -lmsvcrt"
    [thread3_smoke]="-lkernel32"
    [wait_smoke]="-lkernel32 -lntdll"
    [wstr_smoke]="-lkernel32 -lmsvcrt -lshlwapi"
    [intl_smoke]="-lkernel32"
    [disp_smoke]="-lkernel32 -luser32"
    [svc_ctrl_smoke]="-lkernel32 -ladvapi32"
    [sysinfo_smoke]="-lkernel32"
    [mem2_smoke]="-lkernel32"
    [fs2_smoke]="-lkernel32"
    [console3_smoke]="-lkernel32"
    [xml_smoke]="-lkernel32 -lole32"
    [reg3_smoke]="-lkernel32 -ladvapi32"
    [proc3_smoke]="-lkernel32 -ladvapi32"
    [com2_smoke]="-lkernel32 -lole32 -lmsvcrt"
    [com3_smoke]="-lkernel32 -lole32"
    [advmem_smoke]="-lkernel32"
    [wstr2_smoke]="-lkernel32 -lmsvcrt"
    [fs3_smoke]="-lkernel32 -lshlwapi"
    [cap_smoke]="-lkernel32 -ladvapi32"
    [utf16_smoke]="-lkernel32"
    [handle2_smoke]="-lkernel32"
    [sock_opt_smoke]="-lkernel32 -lws2_32"
    [prio_smoke]="-lkernel32"
    [debug2_smoke]="-lkernel32"
    [d3d11_smoke]="-lkernel32 -ld3d11 -luser32"
    [d3d12_smoke]="-lkernel32 -ld3d12"
    [d3d9_smoke]="-lkernel32 -ld3d9"
    [dinput8_smoke]="-lkernel32 -ldinput8"
    [xinput_smoke]="-lkernel32 -lxinput1_4"
    [xaudio2_smoke]="-lkernel32 -lxaudio2_8"
    [dsound_smoke]="-lkernel32 -ldsound"
    [ddraw_smoke]="-lkernel32 -lddraw"
    [d2d1_smoke]="-lkernel32 -luser32 -lgdi32 -ld2d1"
    [dwrite_smoke]="-lkernel32 -ldwrite"
    [dx_demo]="-lkernel32 -ld3d9 -ld3d11 -ld3d12 -ldxgi -ld2d1 -ldwrite -ldinput8 -lxinput1_4"
    [dx_demo_window]="-lkernel32 -luser32 -ld3d11"
    # Demand-grown ring-3 stack proof. --stack pins the Optional Header
    # SizeOfStackReserve/Commit to the Windows default (1 MiB / 4 KiB) so
    # the fixture exercises a known reservation rather than the mingw
    # default.
    [stackgrow_smoke]="-lkernel32 -Xlinker --stack -Xlinker 1048576,4096"
    # Guard-region proof. A SMALL reservation (128 KiB) keeps the runaway
    # short: it reaches the guard in ~60 frames instead of ~500, so the
    # boot cost of the row is negligible.
    [stackguard_smoke]="-lkernel32 -Xlinker --stack -Xlinker 131072,4096"
    [console4_smoke]="-lkernel32"
    [guard_smoke]="-lkernel32 -lntdll"
    [gl_thread_smoke]="-lkernel32 -lopengl32"
    [dpi_smoke]="-lkernel32"
    [msi_smoke]="-lkernel32 -ladvapi32 -lmsi"
)

# The one source of a program; a row that does not match the sources is an error.
source_of() {
    local sources=("$1"/*.c)
    if [[ -z "${APPS[$1]+set}" ]]; then
        echo "error: smoke program $1 has no row in the APPS table" >&2
        return 1
    fi
    if [[ ${#sources[@]} -ne 1 || ! -f "${sources[0]}" ]]; then
        echo "error: smoke program $1 needs exactly one source, found: ${sources[*]}" >&2
        return 1
    fi
    echo "${sources[0]}"
}

# The kernel embeds <app>/<app>.exe; mini_browser predates that convention.
image_of() {
    if [[ "$1" == "mini_browser" ]]; then echo "$1/browser.exe"; else echo "$1/$1.exe"; fi
}

build_app() {
    local app="$1" src out new gen fixture extra=()
    src="$(source_of "$app")"
    out="${OUT_DIR:-$SCRIPT_DIR}/$(image_of "$app")"
    new="${out%.exe}.new.exe"
    mkdir -p "${out%/*}"
    # msi_smoke compiles its packages in, from the generator the host tests use too.
    if [[ "$app" == "msi_smoke" ]]; then
        gen="${SCRIPT_DIR%/userland/apps}/tools/build/make-msi-fixture.py"
        fixture="${out%/*}/msi_fixture.h"
        python3 -B "$gen" --header "$fixture"
        extra=(-I"${out%/*}")
    fi
    # shellcheck disable=SC2086  # a row holds several words
    if ! "$CC" "${COMMON_FLAGS[@]}" -MMD -MF "$new.d" -MT "$out" "${extra[@]}" -o "$new" "$src" ${APPS[$app]}; then
        rm -f -- "$new" "$new.d"
        echo "error: smoke program $app failed to build" >&2
        return 1
    fi
    if [[ -n "$OUT_DIR" ]]; then
        # The compiler ran in the source folder: make its relative names absolute.
        sed -E "s#(^|[^\\]) +([^/ \\])#\\1 ${SCRIPT_DIR}/\\2#g" "$new.d" > "$out.d"
        # The generated header is an output of this step; what it depends on is the generator.
        if [[ -n "${fixture:-}" ]]; then sed -i "s#${fixture}#${gen}#g" "$out.d"; fi
    fi
    rm -f -- "$new.d"
    # Keep the old file, and its time, if nothing changed.
    if cmp -s "$new" "$out"; then rm -f -- "$new"; else mv -f -- "$new" "$out"; fi
    printf '  %-16s %d bytes\n' "$app" "$(stat -c%s "$out")"
}

mapfile -t NAMES < <(printf '%s\n' "${!APPS[@]}" | sort)

if [[ $LIST -eq 1 ]]; then
    status=0
    for app in "${NAMES[@]}"; do
        if src="$(source_of "$app")"; then echo "$app|$src|$(image_of "$app")"; else status=1; fi
    done
    exit $status
fi

CC=${CC:-x86_64-w64-mingw32-gcc}
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "error: $CC is required to build smoke PE fixtures" >&2
    echo "hint: install gcc-mingw-w64-x86-64 or set CC to a compatible cross compiler" >&2
    exit 127
fi

if [[ -n "$ONLY_APP" ]]; then
    build_app "$ONLY_APP"
    exit
fi

export CC
if ! printf '%s\n' "${NAMES[@]}" |
    xargs -P "$(nproc)" -I{} bash "${SCRIPT_DIR}/${0##*/}" ${OUT_DIR:+--out-dir "$OUT_DIR"} --app {}; then
    echo "error: not all smoke PEs were built" >&2
    exit 1
fi
echo "All smoke PEs built."
