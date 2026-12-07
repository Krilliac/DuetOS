# Shared QMP socket path resolution for QEMU host runner and QMP clients.
# Relocates off non-socket filesystems (v9fs/9p/drvfs/cifs/etc.) so server
# and client scripts agree on the relocated unix socket path automatically.

duetos_resolve_qmp_sock() {
    local repo_root="$1"
    local preset="${DUETOS_PRESET:-x86_64-debug}"
    local build_dir="${DUETOS_BUILD_DIR:-${repo_root}/build/${preset}}"
    local sock="${DUETOS_QMP_SOCK:-${build_dir}/qmp.sock}"
    local sock_dir fstype fallback_dir tag
    sock_dir="$(dirname -- "${sock}")"
    fstype="$(stat -f -c '%T' "${sock_dir}" 2>/dev/null || echo unknown)"
    DUETOS_QMP_RELOCATED=0
    DUETOS_QMP_SOCK_ORIG_DIR="${sock_dir}"
    DUETOS_QMP_SOCK_FSTYPE="${fstype}"
    case "${fstype}" in
        v9fs|9p|drvfs|cifs|smb|smb2|nfs|nfs4|fuseblk|msdos|vfat|exfat|ntfs)
            fallback_dir="${XDG_RUNTIME_DIR:-/tmp}"
            tag="$(printf '%s' "${sock}" | cksum | cut -d' ' -f1)"
            sock="${fallback_dir}/duetos-qmp-${tag}.sock"
            DUETOS_QMP_RELOCATED=1
            ;;
    esac
    DUETOS_QMP_RESOLVED_SOCK="${sock}"
}
